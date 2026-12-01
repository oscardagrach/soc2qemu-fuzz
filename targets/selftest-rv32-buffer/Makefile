# SPDX-License-Identifier: MIT
# clang/lld, so no RISC-V GCC is needed (same flags as soc2qemu's tests/fixture-rv32).
target.elf: main.c link.ld
	clang --target=riscv32 -march=rv32imac -mabi=ilp32 -O1 -g -nostdlib -ffreestanding -fuse-ld=lld -Wl,-T,link.ld -o $@ main.c
