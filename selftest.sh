#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Acceptance check on soc2qemu's self-test ports on the libafl base, once per mode:
#   buffer       selftest-m3-libafl, targets/selftest-m3-buffer
#   mmio         selftest-m3-libafl, targets/selftest-m3-mmio (input through the soc2qemu-fuzz-mmio
#                device: i2s status register as `ready`, data register as `data1`)
#   rv32-buffer  selftest-rv32-libafl (sifive_e), targets/selftest-rv32-buffer
#   rv32-uart    selftest-rv32-libafl, targets/selftest-rv32-uart (input through UART0's RXFIFO,
#                registers and role taken from the profile's input_registers)
# In each, both planted bugs ("SOC!" and "BAD!": UNDEFINSTR/INVSTATE on Cortex-M, illegal
# instruction/load access fault on RISC-V) must be found, deduplicated to exactly one saved
# crash each, and confirmed by --triage; nothing else may be reported.
#   ./selftest.sh [path/to/soc2qemu] [seconds per mode]   (default: ../soc2qemu or ../qemu, 180 s)
#   MODES="mmio" ./selftest.sh ...                         (default: all four)
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd)"
secs_arg="${2:-}"
# soc2qemu checkout: the argument, else a sibling directory named soc2qemu (a GitHub clone) or qemu.
kit="${1:-}"
if [[ -z "$kit" ]]; then
  for d in "$root/../soc2qemu" "$root/../qemu"; do
    [[ -x "$d/scripts/new-soc.sh" ]] && { kit="$(cd "$d" && pwd)"; break; }
  done
fi
[[ -n "$kit" && -x "$kit/scripts/new-soc.sh" ]] ||
  { echo "usage: selftest.sh <path/to/soc2qemu> [seconds] (no soc2qemu checkout found next to this repo)" >&2; exit 2; }
# Make sure a soc2qemu self-test port exists, is built, and has a fuzz profile.
port() {  # <soc> <arch> <qemu binary> <fixture dir>
  local soc="$1" arch="$2" qbin="$3" fixture="$4"
  [[ -f "$kit/worktrees/$soc/build-kit/$qbin" ]] ||
    "$kit/scripts/new-soc.sh" "$soc" --arch "$arch" --base libafl >/dev/null
  "$kit/scripts/build.sh" "$soc" >/dev/null
  # soc2qemu's fixture is a build product (gitignored there); its profile needs one bring-up run.
  make -s -C "$kit/tests/$fixture"
  [[ -d "$kit/socs/$soc/bringup/runs" ]] ||
    "$kit/scripts/bringup-run.py" "$soc" --label selftest >/dev/null || true
  "$kit/scripts/fuzz-profile.py" "$soc" >/dev/null 2>&1
}

fail=0
check() {  # <mode> <soc> <arch> <target dir> <bug1 regex> <bug2 regex> [gen.py args...]
  local mode="$1" soc="$2" arch="$3" tdir="$4" bug1="$5" bug2="$6"; shift 6
  local secs="${secs_arg:-180}"
  local h="$root/harnesses/selftest-$mode"
  local bin="$root/target/$soc-$arch/release/soc2qemu-fuzz"
  make -s -C "$root/targets/$tdir"
  "$root/gen.py" "$kit/socs/$soc/fuzz/profile.yaml" --elf "$root/targets/$tdir/target.elf" -o "$h" "$@" >/dev/null
  "$root/fuzz.sh" build "$h" >/dev/null
  rm -rf "$h/crashes" "$h/crashes-unique"
  "$root/fuzz.sh" run "$h" "$secs" >"$h/selftest.log" 2>&1

  local n triage ok=1
  n=$(find "$h/crashes" -type f ! -name '.*' 2>/dev/null | wc -l)
  [[ $n -eq 2 ]] || { echo "FAIL [$mode]: expected 2 saved crashes, got $n in ${secs}s (log: $h/selftest.log)"; ok=0; }
  triage="$("$bin" "$h/harness.toml" --triage "$h/crashes" 2>/dev/null | grep -v '^\[' || true)"
  echo "$triage" | grep -q "^2 unique crash signature" &&
    echo "$triage" | grep -q "$bug1" && echo "$triage" | grep -q "$bug2" ||
    { echo "FAIL [$mode]: triage:"; echo "$triage"; ok=0; }
  grep -q panicked "$h/selftest.log" && { echo "FAIL [$mode]: panic in fuzzer log"; ok=0; }
  if [[ $ok -eq 1 ]]; then
    echo "PASS [$mode]: both bugs found in ${secs}s, one crash each, triage agrees"; echo "$triage" | sed 's/^/  /'
  else
    fail=1
  fi
}
M3_BUGS=("pc=0x.* (UNDEFINSTR)" "pc=0x100 .* (INVSTATE)")
RV_BUGS=("mcause=0x2 (illegal instruction)" "mcause=0x5 (load access fault)")
for mode in ${MODES:-buffer mmio rv32-buffer rv32-uart}; do
  case "$mode" in
    buffer|mmio) port selftest-m3-libafl arm qemu-system-aarch64 fixture-m3 ;;
    rv32-*) port selftest-rv32-libafl riscv32 qemu-system-riscv32 fixture-rv32 ;;
  esac
  case "$mode" in
    buffer) check buffer selftest-m3-libafl arm selftest-m3-buffer "${M3_BUGS[@]}" ;;
    mmio) check mmio selftest-m3-libafl arm selftest-m3-mmio "${M3_BUGS[@]}" --mmio-regs i2s+0x4:ready,i2s+0x8:data1 ;;
    rv32-buffer) check rv32-buffer selftest-rv32-libafl riscv32 selftest-rv32-buffer "${RV_BUGS[@]}" ;;
    rv32-uart) check rv32-uart selftest-rv32-libafl riscv32 selftest-rv32-uart "${RV_BUGS[@]}" --mmio-regs ;;
    *) echo "unknown mode $mode" >&2; exit 2 ;;
  esac
done
exit $fail
