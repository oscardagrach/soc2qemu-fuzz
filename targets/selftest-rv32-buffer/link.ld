/* SPDX-License-Identifier: MIT */
ENTRY(_start)
MEMORY { FLASH (rx) : ORIGIN = 0x20400000, LENGTH = 4M  DTIM (rwx) : ORIGIN = 0x80000000, LENGTH = 16K }
SECTIONS {
  .text : { KEEP(*(.text.start)) *(.text*) *(.rodata*) *(.srodata*) } > FLASH
  .bss (NOLOAD) : { *(.sbss*) *(.bss*) *(COMMON) } > DTIM
  _stack_top = ORIGIN(DTIM) + LENGTH(DTIM);
}
