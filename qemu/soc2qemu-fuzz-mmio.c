/* SPDX-License-Identifier: MIT */
/*
 * soc2qemu-fuzz MMIO input device, for QEMU trees based on qemu-libafl-bridge.
 *
 * Answers firmware reads of peripheral registers with the current fuzz input. The input lives
 * in a small RAM window at `buf`, which the harness fills with write_phys_mem before each
 * run:
 *
 *   +0  magic  'S2QF' (0x46513253); anything else = disarmed
 *   +4  len    input length in bytes
 *   +8  pos    bytes consumed so far (the harness writes 0, the device advances it)
 *   +12 idle   ready/empty reads answered "no data" since the input ran out, or with
 *              grace-us, when it ran out (virtual us, bit 0 set) (the harness writes 0)
 *   +16 data
 *
 * What it overlays, either or both:
 *   addr, size  a whole window; every read consumes `size of the access` bytes (little-endian)
 *   regs        individual 4-byte registers with a role, "ADDR:ROLE,ADDR:ROLE,...":
 *                 data   consumes the access size, like the window
 *                 data1  consumes one byte, zero-extended (a UART RX data register)
 *                 ready  reads 1 while input remains (an "RX ready" event/status bit), then 0
 *                        for `ready-grace` more reads, so the firmware gets to act on what
 *                        it received before the run ends; `ready=V` reads V instead of 1
 *                 empty  the inverse, for "RX FIFO empty" status registers: reads 0 while
 *                        input remains, then 1 (grace and end of run as for ready);
 *                        `empty=V` reads V instead of 1, e.g. empty=0x10 for PL011 FR.RXFE
 *                 rxdata=V  data and empty flag in one register (SiFive RXFIFO): one byte per
 *                        read while input remains, then V, with grace and end of run as for empty
 *               With `grace-us` set, the grace is that much virtual time after the input runs
 *               out instead of `ready-grace` reads. Needed when the status register is also
 *               polled for TX (PL011 FR has RXFE and TXFF): every echoed character would use
 *               up a read.
 *               Registers not listed stay with the board's own model, so a UART can keep
 *               transmitting while its receive side is fuzzed.
 * Writes to overlaid registers are ignored.
 *
 * Keeping the cursor in RAM makes the device stateless, so snapshots don't need to know
 * about it. Running out of input (a data read past the end, or a ready read with nothing
 * left and no grace reads left) asks libafl_qemu for a synchronous exit (QemuExitReason::SyncExit), which the harness
 * treats as a clean end of the run. Before the harness arms it (boot up to the snapshot
 * point), data reads return 0, ready reads 0, empty and rxdata read their value, as if no input were
 * pending.
 *
 *   -device soc2qemu-fuzz-mmio,addr=0x40024000,size=0x400,buf=0xf0000000
 *   -device soc2qemu-fuzz-mmio,regs=0x40002108:ready,0x40002518:data1,buf=0xf0000000
 *     (QEMU option syntax needs the commas inside regs doubled: regs=A:ready,,B:data1)
 *
 * Also exports soc2qemu_fuzz_reg_index() for the harness: the gdb register number of a named
 * register (e.g. Cortex-M "psp"), which libafl_qemu's register enums don't cover.
 *
 * Installed into the port's QEMU tree by soc2qemu-fuzz's fuzz.sh; not part of QEMU.
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/cutils.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "qapi/error.h"
#include "hw/qdev-properties.h"
#include "system/address-spaces.h"
#include "system/memory.h"
#include "hw/core/cpu.h"
#include "exec/gdbstub.h"
#include "libafl/exit.h"

#define TYPE_SOC2QEMU_FUZZ_MMIO "soc2qemu-fuzz-mmio"
OBJECT_DECLARE_SIMPLE_TYPE(Soc2qemuFuzzMmioState, SOC2QEMU_FUZZ_MMIO)

#define FUZZ_MAGIC 0x46513253u /* "S2QF" */
#define HDR_SIZE 16
#define MAX_REGS 32

typedef enum { ROLE_DATA, ROLE_DATA1, ROLE_READY, ROLE_EMPTY, ROLE_RXDATA } FuzzRole;

typedef struct {
    Soc2qemuFuzzMmioState *s;
    MemoryRegion mr;
    FuzzRole role;
    uint32_t value;     /* ready/empty: what the "pending"/"empty" state reads as */
} FuzzReg;

struct Soc2qemuFuzzMmioState {
    DeviceState parent_obj;

    MemoryRegion buf_ram;
    FuzzReg window;
    FuzzReg regs[MAX_REGS];
    unsigned nregs;

    uint64_t addr;
    uint64_t size;
    char *regs_spec;
    uint64_t buf;
    uint64_t buf_size;
    uint32_t ready_grace;
    uint32_t grace_us;
};

/* Out of input: end the run. Only returns when there's no CPU to stop. */
static void fuzz_mmio_exhausted(void)
{
    if (current_cpu) {
        /* Unwinds to libafl_qemu's run loop. */
        libafl_exit_request_custom_insn(current_cpu, 0, LIBAFL_CUSTOM_INSN_UNDEFINED);
    }
}

static uint64_t fuzz_mmio_read(void *opaque, hwaddr offset, unsigned size)
{
    FuzzReg *r = opaque;
    Soc2qemuFuzzMmioState *s = r->s;
    uint8_t *ram = memory_region_get_ram_ptr(&s->buf_ram);
    uint32_t len, pos, n;
    uint64_t value = 0;

    if (ldl_le_p(ram) != FUZZ_MAGIC) {
        return r->role == ROLE_EMPTY || r->role == ROLE_RXDATA ? r->value : 0;
    }
    len = MIN(ldl_le_p(ram + 4), s->buf_size - HDR_SIZE);
    pos = ldl_le_p(ram + 8);
    if (r->role == ROLE_READY || r->role == ROLE_EMPTY || r->role == ROLE_RXDATA) {
        uint32_t idle = ldl_le_p(ram + 12);
        uint32_t none = r->role == ROLE_READY ? 0 : r->value;

        if (pos < len && r->role == ROLE_RXDATA) {
            stl_le_p(ram + 8, pos + 1);
            return ram[HDR_SIZE + pos];
        }
        if (pos < len) {
            return r->role == ROLE_READY ? r->value : 0;
        }
        /*
         * A polling driver drains the receiver until it reads "not ready", then hands the data
         * on (e.g. to a shell thread). Ending the run at that first read would cut the firmware
         * off before it processes anything.
         */
        if (s->grace_us) {
            uint32_t now = (uint32_t)(qemu_clock_get_us(QEMU_CLOCK_VIRTUAL) | 1);

            if (!idle) {
                stl_le_p(ram + 12, now);
                return none;
            }
            if (now - idle < s->grace_us) {
                return none;
            }
        } else if (idle < s->ready_grace) {
            stl_le_p(ram + 12, idle + 1);
            return none;
        }
        fuzz_mmio_exhausted();
        return none;
    }
    n = r->role == ROLE_DATA1 ? 1 : size;
    if (pos + n > len) {
        fuzz_mmio_exhausted();
        return 0;
    }
    for (unsigned i = 0; i < n; i++) {
        value |= (uint64_t)ram[HDR_SIZE + pos + i] << (8 * i);
    }
    stl_le_p(ram + 8, pos + n);
    return value;
}

static void fuzz_mmio_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
}

static const MemoryRegionOps fuzz_mmio_ops = {
    .read = fuzz_mmio_read,
    .write = fuzz_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 8,
    .impl.min_access_size = 1,
    .impl.max_access_size = 8,
};

static void fuzz_mmio_map(Soc2qemuFuzzMmioState *s, FuzzReg *r, FuzzRole role,
                          uint32_t value, hwaddr addr, uint64_t size)
{
    r->s = s;
    r->role = role;
    r->value = value;
    memory_region_init_io(&r->mr, OBJECT(s), &fuzz_mmio_ops, r, TYPE_SOC2QEMU_FUZZ_MMIO, size);
    /*
     * Ending a run unwinds out of fuzz_mmio_read, so the region's re-entrancy guard would stay
     * engaged and block every later access. The device does no DMA, so it can't re-enter.
     */
    r->mr.disable_reentrancy_guard = true;
    /* Above the unimplemented-device stub (-1000) and the board's own model (0). */
    memory_region_add_subregion_overlap(get_system_memory(), addr, &r->mr, 10);
}

/* "ADDR:ROLE,..." -> s->regs. */
static bool fuzz_mmio_parse_regs(Soc2qemuFuzzMmioState *s, Error **errp)
{
    g_auto(GStrv) items = g_strsplit(s->regs_spec, ",", -1);

    for (char **it = items; *it; it++) {
        g_auto(GStrv) f = g_strsplit(*it, ":", 2);
        g_auto(GStrv) rv = NULL;
        uint64_t addr, value = 1;
        FuzzRole role;

        if (!f[0] || !f[1] || qemu_strtou64(f[0], NULL, 0, &addr)) {
            error_setg(errp, "regs: bad entry '%s' (want ADDR:ROLE)", *it);
            return false;
        }
        rv = g_strsplit(f[1], "=", 2);
        if (rv[1] && (qemu_strtou64(rv[1], NULL, 0, &value) || value > UINT32_MAX)) {
            error_setg(errp, "regs: bad value in '%s'", *it);
            return false;
        }
        if (!strcmp(rv[0], "data") && !rv[1]) {
            role = ROLE_DATA;
        } else if (!strcmp(rv[0], "data1") && !rv[1]) {
            role = ROLE_DATA1;
        } else if (!strcmp(rv[0], "ready")) {
            role = ROLE_READY;
        } else if (!strcmp(rv[0], "empty")) {
            role = ROLE_EMPTY;
        } else if (!strcmp(rv[0], "rxdata") && rv[1]) {
            role = ROLE_RXDATA;
        } else {
            error_setg(errp, "regs: unknown role '%s' (data, data1, ready[=V], empty[=V], rxdata=V)",
                       f[1]);
            return false;
        }
        if (s->nregs == MAX_REGS) {
            error_setg(errp, "regs: more than %d registers", MAX_REGS);
            return false;
        }
        fuzz_mmio_map(s, &s->regs[s->nregs++], role, value, addr, 4);
    }
    return true;
}

static void fuzz_mmio_realize(DeviceState *dev, Error **errp)
{
    Soc2qemuFuzzMmioState *s = SOC2QEMU_FUZZ_MMIO(dev);
    MemoryRegionSection sec;

    if (!s->size && !s->regs_spec) {
        error_setg(errp, "set addr and size, or regs");
        return;
    }
    if (s->buf_size <= HDR_SIZE) {
        error_setg(errp, "buf-size must be larger than %d", HDR_SIZE);
        return;
    }
    /* The input window must not shadow anything the machine maps there. */
    sec = memory_region_find(get_system_memory(), s->buf, s->buf_size);
    if (sec.mr) {
        error_setg(errp, "buf 0x%" PRIx64 " overlaps %s; pick an unused address",
                   s->buf, memory_region_name(sec.mr));
        memory_region_unref(sec.mr);
        return;
    }
    if (!memory_region_init_ram(&s->buf_ram, OBJECT(dev), TYPE_SOC2QEMU_FUZZ_MMIO ".buf",
                                s->buf_size, errp)) {
        return;
    }
    memory_region_add_subregion(get_system_memory(), s->buf, &s->buf_ram);

    if (s->size) {
        fuzz_mmio_map(s, &s->window, ROLE_DATA, 0, s->addr, s->size);
    }
    if (s->regs_spec) {
        fuzz_mmio_parse_regs(s, errp);
    }
}

static const Property fuzz_mmio_props[] = {
    DEFINE_PROP_UINT64("addr", Soc2qemuFuzzMmioState, addr, 0),
    DEFINE_PROP_UINT64("size", Soc2qemuFuzzMmioState, size, 0),
    DEFINE_PROP_STRING("regs", Soc2qemuFuzzMmioState, regs_spec),
    DEFINE_PROP_UINT64("buf", Soc2qemuFuzzMmioState, buf, 0),
    DEFINE_PROP_UINT64("buf-size", Soc2qemuFuzzMmioState, buf_size, 0x10000),
    DEFINE_PROP_UINT32("ready-grace", Soc2qemuFuzzMmioState, ready_grace, 2),
    DEFINE_PROP_UINT32("grace-us", Soc2qemuFuzzMmioState, grace_us, 0),
};

static void fuzz_mmio_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = fuzz_mmio_realize;
    device_class_set_props(dc, fuzz_mmio_props);
    dc->desc = "soc2qemu-fuzz MMIO input";
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo fuzz_mmio_info = {
    .name = TYPE_SOC2QEMU_FUZZ_MMIO,
    .parent = TYPE_DEVICE,
    .instance_size = sizeof(Soc2qemuFuzzMmioState),
    .class_init = fuzz_mmio_class_init,
};

static void fuzz_mmio_register_types(void)
{
    type_register_static(&fuzz_mmio_info);
}

type_init(fuzz_mmio_register_types)

/* For the harness: gdb register number of `name` on CPU `cpu_index`, or -1. */
int soc2qemu_fuzz_reg_index(int cpu_index, const char *name);
int soc2qemu_fuzz_reg_index(int cpu_index, const char *name)
{
    CPUState *cpu = qemu_get_cpu(cpu_index);
    g_autoptr(GArray) regs = NULL;

    if (!cpu) {
        return -1;
    }
    regs = gdb_get_register_list(cpu);
    for (guint i = 0; i < regs->len; i++) {
        GDBRegDesc *d = &g_array_index(regs, GDBRegDesc, i);
        if (d->name && !strcmp(d->name, name)) {
            return d->gdb_reg;
        }
    }
    return -1;
}
