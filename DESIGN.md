# soc2qemu-fuzz design sketch

Fuzz firmware on SoCs ported with [soc2qemu](https://github.com/oscardagrach/soc2qemu), using
libafl_qemu in full-system mode. soc2qemu does the port; this project turns a port plus its
`fuzz/profile.yaml` into a running fuzzer.

Status: milestones 1, 2, the Cortex-M half of 3 and 4 (RISC-V) done, plus input registers
from the profile and a shell dictionary; the rest is a sketch. Facts about LibAFL below were checked against LibAFL 0.16.1 (and `main`) on 2026-10-18;
everything marked **open** is unverified.

## Inputs

- A soc2qemu port started with `scripts/new-soc.sh <soc> --base libafl`, so the QEMU tree is
  `qemu-libafl-bridge` at the commit libafl_qemu pins (`LIBAFL_QEMU_GIT_REV`, QEMU 10.2.0 today).
- `socs/<soc>/fuzz/profile.yaml` (schema `soc2qemu-fuzz-profile/1`): QEMU tree and boot
  arguments, address map, `input_candidates` (MMIO reads no model answered; `polled` ones
  first), `input_registers` (receive registers of modelled UARTs with their roles; console
  first), `snapshot_candidates` (milestones reached, hot PCs), `baseline_log_messages`, and
  `targets` (start/end PC, input buffer), which firmware analysis fills in.
- The firmware image(s) and, when available, symbols.

## How libafl_qemu full-system fuzzing works (verified)

From `fuzzers/full_system/qemu_baremetal` (runs on `mps2-an385` with the `arm` + `systemmode`
features):

1. Build QEMU from a tree you provide: `LIBAFL_QEMU_DIR=<path>` (build.rs also supports
   cloning the pinned fork itself).
2. Configure the machine with `QemuConfig::builder()` (`machine`, `kernel`, `snapshot`, a
   qcow2 drive for snapshots, `start_cpu(false)`).
3. Run to a start breakpoint, take `create_fast_snapshot`, then per input:
   `write_phys_mem(input_addr, buf)`, run to the end breakpoint, restore the snapshot.
4. Any stop other than the end breakpoint is a crash. Coverage comes from the edges map.

## Harness generation

`soc2qemu-fuzz gen <profile.yaml>` produces a Rust crate per SoC:

- **QEMU config** from `profile.qemu` (`machine`, boot `args`), with `LIBAFL_QEMU_DIR` set to
  `profile.qemu.tree`. Refuse to run when `libafl_compatible` is false.
- **Start/end points** from `profile.targets`. When empty, propose them: the PC of the
  loop that reads the top `polled` input candidate (from `hot_pcs`) is usually just past the
  last good state, a good snapshot point. Confirming them is a firmware-analysis step (the
  soc2qemu `qemu-firmware-re` skill and Ghidra), not something to guess silently.
- **Input delivery**, two modes:
  - *Buffer mode* (verified pattern): the firmware reads input from a RAM buffer
    (`targets.input_buffer`), written with `write_phys_mem`. Fits parsers, protocol
    handlers, anything fed from a known buffer.
  - *MMIO mode* (milestone 2): feed fuzz bytes when firmware reads `input_candidates`
    registers (UART RX, SPI/I2C data, status registers). This is where soc2qemu's data is
    most useful. libafl_qemu 0.16.1's read hooks can't do it: they see the PC and address of a
    load, not its value, and can't change it. So a small QEMU device does it; see the
    implementation notes.
- **Crash oracle:** unexpected stops (fault handlers, `HardFault`/exception vectors, panic
  symbols), watchdog/reset requests, and new QEMU log messages that aren't in
  `baseline_log_messages`. Timeouts become hangs.

## Milestones

1. **Done (2026-10-18).** Buffer-mode fuzzing on mps2-an385 (`selftest.sh`): soc2qemu's
   `selftest-m3-libafl` port + `targets/selftest-m3-buffer` (planted "SOC!" bug). The bug is
   found in about 13 s / ~100k executions at ~7.4k exec/s on one core. A buffer-mode target
   is used instead of soc2qemu's own fixture because that one has no input to fuzz.
2. **Done (2026-10-19).** MMIO mode: `targets/selftest-m3-mmio` polls `i2s +0x4` like
   soc2qemu's fixture, then reads a command from `i2s +0x8`, with the same planted bugs as
   milestone 1. Both are found through the i2s registers at ~7.3k exec/s on one core, but
   more slowly than in buffer mode: of 6 runs, 3 found both in 34-118 s and 3 missed one
   within 120-180 s (buffer mode: 3 of 3 within 25-50 s). Status polls and command bytes
   share one input stream, so mutations that change the poll count move the command. Fixed in
   milestone 3 by register roles: with i2s status as `ready` and data as `data1`, both bugs in
   16-77 s over 4 runs, and the self-test uses that. soc2qemu's fixture itself has no bug after the
   poll, so a target of our own is used again.
3. A real Cortex-M port, then a Cortex-A port (`aarch64` feature).
   **Cortex-M done (2026-10-20).** nRF52840 (no upstream QEMU model), ported by soc2qemu's
   `soc-port` workflow from the Zephyr build's DTS, Nordic's MDK (SVD, headers), nrfx and the
   Zephyr drivers: 32 agents, ~21 min, shell prompt reached after the devices phase (2 new
   models, clock/power and RTC; UART reused from nrf51). Firmware: Zephyr v4.3.0
   `shell_module` with the legacy register UART and the polled shell backend. Harness: snapshot
   at `uart_nrfx_poll_in`, input via UART0 RXDRDY (ready) + RXD (data1). In 120 s on one core:
   ~720 exec/s, 1270 edges, 3 unique crashes, all from `devmem` (arbitrary memory access by
   design): `sys_read8`, `sys_read32` PRECISERR and `sys_write8` DACCVIOL, with real PCs from
   the shell thread's process stack. The port and firmware build are local (not in either
   repo); the steps are in this entry.

4. RISC-V, fuzzer side first (planned 2026-11-30). **Done (2026-12-01)**: steps a-d on
   2026-11-30, step e (RP2350) on 2026-12-01; see the implementation notes below. soc2qemu ports RISC-V since 2026-11-30
   (`--arch riscv32|riscv64`; first port RP2350/Hazard3 on upstream QEMU 11.1). Checked
   locally: libafl_qemu 0.16.1 has `riscv32`/`riscv64` features (systemmode bindings include
   `RISCVCPU`/`CPURISCVState`; `Regs` has `Pc`, `Sp`, `Ra`, `A0`-`A7`, no CSRs), and the pinned
   qemu-libafl-bridge (QEMU 10.2) has `hw/riscv/sifive_e.c`. Steps:
   a. `fuzzer/Cargo.toml`: features `riscv32`, `riscv64`. `main.rs`: gate the Cortex-M
      signature (`Regs::Lr`, CFSR at 0xE000ED28) to Arm builds so RISC-V compiles.
   b. RISC-V signature: at a crash breakpoint, `mepc` + `mcause` (+ `mtval`), read through
      `soc2qemu_fuzz_reg_index` by gdb CSR name. Unverified: that QEMU 10.2's
      `gdb_get_register_list` includes the generated CSR feature; fallback is reading
      `CPURISCVState` fields through the bindings.
   c. `gen.py`: `EM_RISCV` -> `riscv32`/`riscv64` (ELF class); crash symbols for RISC-V
      (bare metal `trap_handler`; Zephyr `z_riscv_fatal_error`, `k_sys_fatal_error_handler`.
      Not `_isr_wrapper`, which also takes every interrupt). `--mmio-buf` default 0xf0000000
      is unmapped on `sifive_e` and RP2350.
   d. Self-test on `sifive_e`: soc2qemu's `selftest-rv32` workspace re-created on
      `--base libafl` (never built on that base yet), a `targets/selftest-rv32-buffer` with
      the same two planted bugs (illegal instruction -> mcause 2, misaligned/unmapped access ->
      mcause 4-7), built with clang `--target=riscv32 -march=rv32imac` like soc2qemu's
      `tests/fixture-rv32`. Pass = both found, one crash each, triage agrees.
   e. Then a real port: RP2350 on `--base libafl`. Its Hazard3 CPU model was written against
      QEMU 11.1's `target/riscv`; carrying it to 10.2 is the unknown-size part.

## Implementation notes (milestone 1)

- One generic fuzzer (`fuzzer/`) driven by a generated `harness.toml`, rather than generated
  Rust per SoC. One build per QEMU tree and architecture (`target/<tree>-<arch>/`).
- libafl_qemu builds QEMU in `<LIBAFL_QEMU_DIR>/build`; soc2qemu builds libafl-based ports in
  `build-kit/` so the two don't collide.
- libafl_qemu forces `--enable-fdt=internal` and takes no extra configure flags. QEMU 10.2's
  bundled dtc and one unit test fail under GCC 16 `-Werror`, so `fuzz.sh` sets CC/CXX to
  `tools/cc-compat`, which downgrades exactly those two warnings.
- Crash = any stop other than the end breakpoint (crash handlers are breakpoints too).
  Timed runs must SIGINT only the broker: killing QEMU mid-input records a bogus crash.
  The broker leaves its client running after SIGINT, so `fuzz.sh` SIGKILLs the session.
- Crash dedup: the harness writes a signature hash to a `ValueObserver`, and the objective is
  `(Crash or Timeout) and NewHashFeedback`, so only unseen signatures are saved. Cortex-M
  signature = stacked PC (exception frame at SP+24, read through the CPU so the System Control
  Space is visible) + CFSR. Faults taken on PSP only got the CFSR at first, because libafl_qemu 0.16.1
  doesn't expose PSP (fixed in milestone 3). The seen-set lives in each client's state, so with several cores each
  client saves its own first copy. Fast snapshot restore resets CFSR between inputs.
  `--triage` applies the same signature by replay.

## Implementation notes (milestone 2)

- `qemu/soc2qemu-fuzz-mmio.c` (`-device soc2qemu-fuzz-mmio,addr=,size=,buf=,buf-size=`): a
  bus-less, user-creatable device (like `generic-loader`), so no machine code changes. It
  maps an I/O region over the peripheral at priority 10, above the board's model or
  unimplemented-device stub, and a RAM input window at `buf`. Realize fails if `buf` is
  already mapped.
- Window layout: magic `S2QF`, length, cursor, reserved, then data. The harness writes the
  whole header per input; the cursor lives in guest RAM, so the device has no state of its own
  for snapshots to save. Without the magic (boot up to the snapshot point), reads return 0.
- Reads consume `size` bytes, little-endian; writes are ignored. Reading past the end calls
  `libafl_exit_request_custom_insn`, which unwinds out of the access (`cpu_loop_exit`) and
  surfaces as `QemuExitReason::SyncExit`; the harness counts it as a clean end of input.
  Because the access never returns, the region's re-entrancy guard would stay engaged and
  every later access would be blocked ("Blocked re-entrant IO", then a BusFault), so the
  device sets `disable_reentrancy_guard`.
- `fuzz.sh build` installs the device into the port tree and sets `LIBAFL_QEMU_FORCE_BUILD` to
  a hash of it: libafl_qemu's build script only reruns QEMU's build when its known sources or
  its environment variables change.
- The device file is MIT, which is compatible with QEMU's GPL-2.0, so it can be built into QEMU.

## Implementation notes (milestone 3, Cortex-M)

- Whole-peripheral MMIO mode doesn't fit a UART: the polled driver reads RXDRDY twice and RXD
  once per character (12 input bytes for 1 useful one), and the overlay swallows the TX side.
  So the device also takes `regs=ADDR:ROLE,...` with per-register roles (`data`, `data1`,
  `ready`), each a 4-byte overlay; other registers stay with the board's model.
- `ready` can't end the run at the first "no data" read: Zephyr's polled backend drains the
  receiver in a timer callback and only then wakes the shell thread, so the run ended before
  any command ran (every input "ok" in ~35 ms, including fault-inducing ones). After the input
  runs out, `ready` returns 0 for `ready-grace` (default 2) more reads, counted in the window
  header's spare word, then ends the run.
- PSP: the device file also exports `soc2qemu_fuzz_reg_index(cpu, name)`, which looks the
  register up with QEMU's `gdb_get_register_list`; libafl_qemu's `read_reg` accepts any gdb
  register number. The harness declares it `extern "C"`; it links because the device is built
  into every tree `fuzz.sh` builds.
- Crash points are fault vector entries (`z_arm_hard_fault` for Zephyr), where LR still holds
  EXC_RETURN; deeper handlers like `z_arm_fault` have lost it.
- soc2qemu side: on the libafl base (QEMU 10.2), machines need `DEFINE_MACHINE_ARM`; plain
  `DEFINE_MACHINE` builds but isn't listed by `qemu-system-aarch64` (now in soc2qemu's
  conventions). Shell input candidates don't come from soc2qemu's profile here, because they
  are only collected from unimplemented-device accesses and UART0 is a real model; the
  registers were picked from the driver's disassembly.

## Implementation notes (milestone 4, RISC-V)

- QEMU 10.2 registers the RISC-V CSRs as a dynamic gdb feature (`org.gnu.gdb.riscv.csr`,
  names from `csr_ops`) when the CPU has Zicsr, so `soc2qemu_fuzz_reg_index` finds `mepc` and
  `mcause` by name, like the Cortex-M PSP. No bindings work was needed.
- The fork's `target/riscv/cpu.c` trips GCC 16 `-Werror=format-truncation`; `tools/cc-compat`
  and soc2qemu's `QEMU_LIBAFL_CONFIGURE_EXTRA` downgrade it.
- Self-test (`rv32-buffer`): both bugs in 9 s and 25 s (two 120 s runs) at ~43k exec/s on one
  core (16/16 edges),
  signatures `mepc=0x204000a6 mcause 2` (the `unimp`) and `mepc=0x204000a0 mcause 5` (the `lw`
  from 0x70000000), one saved crash each.
- RP2350 on the libafl base (soc2qemu workspace `rp2350-libafl`): the five `soc/rp2350`
  commits cherry-picked onto QEMU 10.2. The Hazard3 model carried over with relocation only:
  `h3_csr.c` and a new `h3_csr.h` in `target/riscv/` (11.1 moved the TCG files to
  `target/riscv/tcg/`, 10.2 has the same `RISCVCSR` list mechanism in `cpu.h`), `hw/core/*.h`
  includes back to `hw/*.h`, and no `num_triggers` (10.2 has a fixed 2, Hazard3 has 4). Zephyr
  reaches the shell prompt with the same unimplemented accesses as the upstream port.
- Firmware: Zephyr's shell with the PL011 and the polled serial backend
  (`polling_rx_timeout_handler` every 10 ms calls `pl011_poll_in`). PL011 FR holds both RXFE
  (bit 4, set when empty) and TXFF, and DR is both RX and TX. So: an `empty=V` role (0 while
  input remains, V after and before the harness arms the device), and `grace-us`, a grace in
  virtual time, because `pl011_poll_out` reads FR for every echoed character and used up the
  two grace reads before the shell ran the command. TX writes to the overlaid DR are dropped,
  so a replay prints nothing; that doesn't affect fuzzing.
- `-icount`: `gen.py` used to add `shift=auto` next to the port's own `-icount shift=3`, which
  RP2350 needs (without it the first MTIMECMP tick comes before Zephyr's IRQ stack exists). It
  now keeps the port's shift and adds `align=off,sleep=off`.
- Harness: snapshot at `pl011_poll_in`, `--mmio-regs uart0+0x18:empty=0x10,uart0+0x0:data1
  --grace-us 30000`, seeds from the nRF52840 shell corpus. 120 s on one core: ~460 exec/s,
  2201 edges, 1 unique crash, `devmem` reading unmapped memory (`mepc=0x20004ef8`, mcause 5),
  the same trap as typing `devmem 0xe0000000` at the shell.

## Implementation notes (input registers, dictionary; 2026-12-01)

- soc2qemu's profile has `input_registers`: per enabled peripheral whose QEMU model is in its
  `reference/input-regs.yaml` (or whose spec entry has `fuzz_input`), the receive registers
  with soc2qemu-fuzz roles and a `tx_polls_status` flag. `gen.py --mmio-regs [PERIPHERAL]`
  uses them, with `--grace-us 30000` when the flag is set. For RP2350 (PL011) and nRF52840
  (nrf51 UART) this gives the same harness as the registers picked by hand before.
- New role `rxdata=V` for the SiFive UART, where RXFIFO is data plus an empty flag (bit 31).
  Self-test `rv32-uart`: `targets/selftest-rv32-uart` drains RXFIFO and acts on the command
  when it reads empty, so a bug is only reached through the grace. Both bugs in 120 s.
- Dictionary: `gen.py` reads a Zephyr shell's command tree from the ELF (`shell_root_cmds_area`
  -> `struct shell_static_entry` {syntax, help, subcmd, handler, args}; subcommand sets either
  through a union in rodata or as a null marker entry in `shell_subcmds_area` followed by the
  set) and writes `dict.txt`; the fuzzer adds `tokens_mutations()` to havoc and loads the file
  as `Tokens`. RP2350 shell (75 names), zero seed, 300 s on one core each: with the
  dictionary 11 saved inputs, without none. Edges were about the same (2358 and 2407).
- Of those 11, 10 were timeouts from commands that stop reading input (`resize`,
  `shell_uart_release`), each saved as "unique" because a timeout's signature held the PC
  where it stopped, and `--triage` hung on them (replay had no timeout). Now all timeouts
  are one signature, `--replay`/`--triage` stop an input after `timeout_ms` (a watchdog thread
  calls `libafl_exit_request_timeout`, as the executor's timer signal does), and triage lists
  timeouts apart from crashes.
- The 11th, a jump to `0xaaaaaaaa` (Zephyr's stack fill), doesn't reproduce alone: it
  showed up only on a second run of the input right after a timed-out run, and not every
  time. Likely cause: a fast snapshot restore doesn't rewind QEMU's virtual clock, and the
  RP2350 SIO machine timer is `base + (virtual now - latch time)`, so every run starts later
  in virtual time than the last, by a lot after a timeout. Not fixed; see below.

## Next

- Cortex-A signatures (ELR/ESR) with the Cortex-A milestone.
- Runs that depend on earlier runs: virtual time (`QEMU_CLOCK_VIRTUAL`, icount) keeps going
  across snapshot restores, so timer models see time jump. Rewind it on restore, or give
  each run the same starting time.
- MMIO mode: more than one input stream (today all overlaid registers share one), e.g. for
  firmware that reads several peripherals.
- Crash minimization (saved inputs are whatever the mutator produced, e.g. 59-72 bytes for a
  4-byte trigger).

## Open questions

- Cortex-A with a firmware chain: snapshot after DDR init and the MMU is on; TrustZone/EL3 state
  in snapshots.
- Keeping `QEMU_LIBAFL_REF` in soc2qemu in step with the LibAFL release this project pins.
