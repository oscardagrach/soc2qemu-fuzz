/* SPDX-License-Identifier: MIT */
/*
 * MMIO-mode fuzz target for sifive_e that reads its input from UART0 like a polled console
 * driver: it drains RXFIFO (+0x4; bit 31 set = empty) into a 4-byte command and acts on the
 * command when the FIFO reads empty. The harness overlays RXFIFO with soc2qemu-fuzz-mmio's
 * rxdata role, taken from the profile (gen.py --mmio-regs), so a bug is only reached if the
 * register keeps reading "empty" for a while after the input runs out instead of ending the
 * run at once. Same planted bugs as selftest-rv32-buffer:
 *   "SOC!" executes an illegal instruction   (mcause 2)
 *   "BAD!" loads from an unmapped address    (mcause 5, load access fault)
 */
#include <stdint.h>

#define REG(a) (*(volatile uint32_t *)(a))
#define UART0_RXFIFO 0x10013004u
#define RXFIFO_EMPTY 0x80000000u
#define UNMAPPED 0x70000000u    /* nothing is mapped there on sifive_e */

/* Direct-mode mtvec needs a 4-byte aligned address. */
__attribute__((noinline, aligned(4))) void trap_handler(void) { for (;;) { } }

/* One branch per byte so edge coverage can guide the fuzzer to each magic value. */
__attribute__((noinline)) static int parse(const uint8_t *p)
{
    if (p[0] == 'S') {
        if (p[1] != 'O') return 1;
        if (p[2] != 'C') return 2;
        if (p[3] != '!') return 3;
        __builtin_trap();       /* unimp: illegal instruction */
    }
    if (p[0] == 'B') {
        if (p[1] != 'A') return 4;
        if (p[2] != 'D') return 5;
        if (p[3] != '!') return 6;
        return (int)*(volatile uint32_t *)UNMAPPED;
    }
    return 0;
}

int main(void)
{
    uint8_t cmd[4];
    unsigned n = 0;

    for (;;) {
        uint32_t v = REG(UART0_RXFIFO);

        if (!(v & RXFIFO_EMPTY)) {
            if (n < sizeof(cmd))
                cmd[n++] = (uint8_t)v;
            continue;
        }
        if (n) {                /* receiver idle: act on what arrived */
            while (n < sizeof(cmd))
                cmd[n++] = 0;
            parse(cmd);
            n = 0;
        }
    }
}

/* sifive_e's mask ROM jumps to 0x20400000 (XIP flash), where this is linked. */
__attribute__((naked, section(".text.start"))) void _start(void)
{
    __asm__ volatile("la sp, _stack_top\n\t"
                     "la t0, trap_handler\n\t"
                     "csrw mtvec, t0\n\t"
                     "call main\n"
                     "1:\tj 1b");
}
