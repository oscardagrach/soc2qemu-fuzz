# soc2qemu-fuzz

Full-system fuzzing for SoCs ported with [soc2qemu](https://github.com/oscardagrach/soc2qemu),
built on [LibAFL](https://github.com/AFLplusplus/LibAFL)'s libafl_qemu (0.16.1).

**Status: early.** What works: Cortex-M firmware, bare-metal or RTOS (tested on a Zephyr
shell on a soc2qemu nRF52840 port), RISC-V firmware, bare-metal or RTOS (self-test on
`sifive_e`; a Zephyr shell on a soc2qemu RP2350 Hazard3 port), fuzz input written to a RAM
buffer ("buffer mode") or returned by peripheral registers ("MMIO mode"), crash deduplication
and triage. Not yet: Cortex-A, crash minimization. See [DESIGN.md](DESIGN.md) for the plan.

## Requirements
- A soc2qemu port started on the libafl base (`scripts/new-soc.sh <soc> --base libafl`),
  built, with at least one bring-up run, and its profile exported
  (`scripts/fuzz-profile.py <soc>`).
- Linux (libafl_qemu is Linux-only), Rust 1.93.1 or newer, clang/libclang, `uv`, and the
  toolchain soc2qemu needs.
- A firmware ELF with symbols (or addresses on the command line).
- For the self-test: `make`, `arm-none-eabi-gcc`, and clang/lld with the RISC-V target.

## Use
```
./gen.py <soc2qemu>/socs/<soc>/fuzz/profile.yaml --elf firmware.elf     # -> harnesses/<soc>-<elf>/
./gen.py ... --mmio [PERIPHERAL|ADDR:SIZE]                                # MMIO mode: a whole peripheral
./gen.py ... --mmio-regs [uart0]                                          # MMIO mode: a UART's receive registers from the profile
./gen.py ... --mmio-regs uart0+0x108:ready,uart0+0x518:data1              # MMIO mode: chosen registers
./gen.py ... --mmio-regs uart0+0x18:empty=0x10,uart0+0x0:data1 --grace-us 30000   # PL011 receiver
./gen.py ... --dict tokens.dict                                           # extra dictionary (AFL format)
./fuzz.sh build harnesses/<soc>-<elf>     # first build compiles QEMU from the port tree (~1 min)
./fuzz.sh run   harnesses/<soc>-<elf> [seconds]
target/<tree>-<arch>/release/soc2qemu-fuzz harnesses/<soc>-<elf>/harness.toml --replay <input>
target/<tree>-<arch>/release/soc2qemu-fuzz harnesses/<soc>-<elf>/harness.toml --triage <dir>
```

Environment: `CORES` (LibAFL core list, default `1`, e.g. `0-7`) and `BROKER_PORT` (default
1338; give each concurrently running fuzzer its own).

`gen.py` takes the snapshot point, end point, input buffer and crash handlers from the
profile's `targets`, from `--start/--end/--input/--crash`, or from conventional symbol names
(`main`, `fuzz_end`/`BREAKPOINT`, `FUZZ_INPUT`, `fault_handler`/`HardFault_Handler`/`trap_handler`,
and Zephyr's `z_arm_hard_fault`/`z_riscv_fatal_error`/`k_sys_fatal_error_handler`). The
architecture (`arm`, `aarch64`, `riscv32`, `riscv64`) comes from the ELF.
Crashes are deduplicated while fuzzing: `harnesses/<name>/crashes/` gets the first input for
each crash signature. On Cortex-M the signature is the faulting PC from the exception frame
plus the fault status register (CFSR), including faults in RTOS threads (frame on the process
stack). On RISC-V it is `mepc` plus `mcause` (read as CSRs at the crash breakpoint; `mtval` is
left out so one bug reached through different addresses stays one signature). Elsewhere it's
the PC where execution stopped.
MMIO mode feeds the input through peripheral registers instead of a RAM buffer, and a run ends
cleanly when the input runs out (no end point needed). `--mmio` takes over a whole peripheral:
every read returns the next input bytes and writes are ignored; alone, it picks the peripheral
of the profile's top polled input candidate (the register the firmware was stuck polling
during bring-up). `--mmio-regs` takes over single registers, each with a role, and leaves the
rest of the peripheral to the board's model, e.g. for a polled UART receiver that should keep
transmitting: `data` (next input bytes), `data1` (one byte per read), `ready` (1 while input
remains; then 0 for two more reads, so the firmware gets to act on what it received, and the
run ends at the next one), `empty` (the inverse, for "RX FIFO empty" bits) and `rxdata=V`
(data and empty flag in one register: one byte per read, then V, e.g. `rxdata=0x80000000` for
the SiFive UART's RXFIFO). `ready=V` and `empty=V` read V instead of 1, e.g. `empty=0x10` for
PL011 FR.RXFE. When TX polls the same status register (PL011 FR also has TXFF), every echoed
character would use up one of the two reads, so `--grace-us` makes the grace that much
virtual time instead. `--mmio-regs` alone, or with a peripheral name, takes the registers
and roles from the profile's `input_registers`: soc2qemu knows them for the UART models it
reuses (its `reference/input-regs.yaml`: PL011, CMSDK, nRF51/52, SiFive, STM32F2/L4, Cadence,
Exynos, i.MX) and for new models that declare them; alone it picks the boot console. Those
registers come with a flag for "TX polls the same status register", and then `--grace-us`
defaults to 30000 (`--grace-us 0` turns it off). This uses a small QEMU device,
`qemu/soc2qemu-fuzz-mmio.c`, which `fuzz.sh build` copies into the port's QEMU tree
(`hw/misc/`, plus one line in `hw/misc/meson.build`), so the port's worktree shows those two
changes. The device also needs 64 KB of unused physical address space for its input window
(`--mmio-buf`, default `0xf0000000`); `gen.py` and QEMU both refuse an address that's in use.

`gen.py` also writes a dictionary for LibAFL's token mutations (`dict.txt`, AFL format): the
files given with `--dict`, plus, when the ELF has a Zephyr shell, its command and subcommand
names, read from the shell's sections (`--no-shell-dict` leaves them out).

The harness runs QEMU with `-icount` (no sleeping, no host clock alignment); it keeps the
port's own shift from the profile if it has one (RP2350 needs `shift=3`), else `shift=auto`.

`--replay` shows one input's signature (with `SERIAL=<file>` in the environment, the first serial
port is written to that file); `--triage <dir>` groups any directory of crashing
inputs by signature and copies the smallest of each to `crashes-unique/`. Both stop an input
after the harness's `timeout_ms`, like fuzzing does. Timeouts are saved too, all under one
signature (`timeout`), and triage lists them apart from crashes: a timeout is a hang, or
firmware that stopped reading input (on a Zephyr shell, e.g. `resize`, which waits for a
terminal reply).

## Self-test
`./selftest.sh [path/to/soc2qemu] [seconds]` fuzzes four targets: on soc2qemu's
`selftest-m3-libafl` port (mps2-an385), `targets/selftest-m3-buffer` in buffer mode and
`targets/selftest-m3-mmio` in MMIO mode (input through the i2s registers it polls, as `ready`
and `data1`); on `selftest-rv32-libafl` (sifive_e), `targets/selftest-rv32-buffer` in buffer
mode and `targets/selftest-rv32-uart` in MMIO mode (input through UART0's RXFIFO, registers
from the profile). It finds
soc2qemu next to this repo (`../soc2qemu` or `../qemu`) unless you pass a path, and runs each
mode for 180 s by default (`MODES=mmio` runs one; modes: `buffer mmio rv32-buffer rv32-uart`); the
first run also clones and builds QEMU.
Each target has two planted bugs with different fault types; a mode passes when each is saved
exactly once and `--triage` agrees. Timing varies from run to run, so a short run can miss one
bug.

## License

MIT; see [LICENSE](LICENSE). Includes code adapted from LibAFL; see [NOTICE](NOTICE).
A built fuzzer contains QEMU (mostly GPL-2.0-or-later), so distributing binaries is also
subject to QEMU's license. LibAFL and other Rust dependencies keep their own licenses (see
`fuzzer/Cargo.lock`), and soc2qemu ports and firmware you fuzz remain under their owners' terms.
