/* SPDX-License-Identifier: MIT */
/*
 * Buffer-mode fuzz target for sifive_e (the board of soc2qemu's selftest-rv32-libafl).
 * The harness snapshots at main, writes each input into FUZZ_INPUT, and runs until
 * fuzz_end (ok) or trap_handler (crash; mtvec points there). Two planted bugs with different
 * trap causes, so crash deduplication has something to tell apart:
 *   "SOC!..." executes an illegal instruction   (mcause 2)
 *   "BAD!..." loads from an unmapped address    (mcause 5, load access fault)
 */
#include <stdint.h>

#define FUZZ_INPUT_SIZE 64
#define UNMAPPED 0x70000000u    /* nothing is mapped there on sifive_e */

volatile uint8_t FUZZ_INPUT[FUZZ_INPUT_SIZE];

__attribute__((noinline)) void fuzz_end(void) { for (;;) { } }
/* Direct-mode mtvec needs a 4-byte aligned address. */
__attribute__((noinline, aligned(4))) void trap_handler(void) { for (;;) { } }

/* One branch per byte so edge coverage can guide the fuzzer to each magic value. */
__attribute__((noinline)) static int parse(const volatile uint8_t *p)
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
    parse(FUZZ_INPUT);
    fuzz_end();
    return 0;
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
