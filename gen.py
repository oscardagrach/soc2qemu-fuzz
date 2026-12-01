#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml", "pyelftools"]
# ///
"""Generate a buffer-mode harness from a soc2qemu fuzz profile and a firmware ELF.

    ./gen.py <profile.yaml> --elf <firmware.elf> [-o harnesses/<name>]
             [--start SYM|ADDR] [--end SYM|ADDR] [--input SYM|ADDR] [--input-len N]
             [--crash SYM|ADDR ...] [--timeout-ms N]
             [--mmio [PERIPHERAL|ADDR:SIZE]] [--mmio-regs [PERIPHERAL|REG:ROLE,...]] [--mmio-buf ADDR]
             [--grace-us N] [--dict FILE ...] [--no-shell-dict]

Writes <out>/harness.toml (read by the fuzzer at runtime), <out>/corpus/seed, and
<out>/dummy.qcow2 (scratch drive QEMU needs for snapshots, created with the kit's qemu-img).

Input delivery is buffer mode (input written to RAM at --input) unless --mmio is given. MMIO
mode puts the soc2qemu-fuzz-mmio device over one peripheral so its register reads return the
input: --mmio alone picks the peripheral of the profile's top polled input candidate.
--mmio-regs overlays single registers instead, each with a role (see
qemu/soc2qemu-fuzz-mmio.c). Alone or with a peripheral name, it takes them from the profile's
input_registers (receive registers soc2qemu knows for the UART model; alone: the console).
Or name them: REG is ADDR or PERIPHERAL+OFFSET, ROLE is data, data1 (one byte per read),
ready (1 while input remains), empty (0 while input remains, 1 after) or rxdata=V (one byte
per read, then V); ready=V and empty=V read V instead of 1. E.g.
uart0+0x108:ready,uart0+0x518:data1 for a polled nRF UART receiver,
uart0+0x18:empty=0x10,uart0+0x0:data1 for a PL011 (FR.RXFE, DR); registers not listed stay
with the board's model. In MMIO mode the end point is optional: running out of input ends a
run. A ready/empty/rxdata register keeps answering "no data" for 2 more reads after the input
runs out, or for --grace-us of virtual time (use it when TX polls the same status register,
as on a PL011; registers from the profile default to 30000 there, --grace-us 0 turns it off).
--mmio-buf is where the device's input
window goes (default 0xf0000000; it must be unmapped).

--dict adds an AFL-format dictionary (`"token"` lines) for the fuzzer's token mutations. When
the ELF has a Zephyr shell, its command and subcommand names are added too (--no-shell-dict
turns that off). The result is <out>/dict.txt.

Values come from, in order: command line, profile `targets`, conventional symbol names
(start: main; end: fuzz_end, BREAKPOINT; input: FUZZ_INPUT; crash: fault_handler,
HardFault_Handler, trap_handler, and the Zephyr fatal-error paths). Symbols resolve through the ELF symbol table; Thumb bit 0 is cleared
for 32-bit Arm functions so breakpoints land on the instruction.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent
# Grace for --mmio-regs from the profile when TX polls the receive status register: 3 rounds of
# Zephyr's 10 ms polled-UART timer (RP2350 PL011 shell; see DESIGN.md).
DEFAULT_GRACE_US = 30000
DEFAULTS = {
    "start": ["main"],
    "end": ["fuzz_end", "BREAKPOINT"],
    "input": ["FUZZ_INPUT"],
    # Bare-metal names, then Zephyr (z_arm_hard_fault is the vector entry for every Cortex-M
    # fault; z_riscv_fatal_error is where RISC-V exceptions end up, while _isr_wrapper is not
    # usable because it also takes every interrupt; k_sys_fatal_error_handler catches software
    # fatal errors such as asserts).
    "crash": ["fault_handler", "HardFault_Handler", "trap_handler", "z_arm_hard_fault",
              "z_riscv_fatal_error", "k_sys_fatal_error_handler"],
}


def die(msg: str):
    sys.exit(f"error: {msg}")


class Symbols:
    def __init__(self, path: Path):
        self.path = path
        with open(path, "rb") as f:
            elf = ELFFile(f)
            self.machine = elf["e_machine"]
            self.elfclass = elf.elfclass
            self.syms = {}
            tab = elf.get_section_by_name(".symtab")
            if tab is None:
                die(f"{path} has no symbol table; pass addresses instead of names")
            for s in tab.iter_symbols():
                if s.name and s["st_value"]:
                    self.syms[s.name] = (s["st_value"], s["st_size"], s["st_info"]["type"])

    def addr(self, name: str) -> int:
        value, _, kind = self.syms[name]
        if self.machine == "EM_ARM" and kind == "STT_FUNC":
            value &= ~1
        return value

    def size(self, name: str) -> int:
        return self.syms[name][1]


SHELL_WORD = re.compile(rb"[A-Za-z_][A-Za-z0-9_.-]{0,31}")


def zephyr_shell_words(path: Path) -> list[str]:
    """Command and subcommand names of a Zephyr shell, from the ELF's shell sections.

    shell_root_cmds_area holds pointers to `struct shell_static_entry` {syntax, help, subcmd,
    handler, args}: 5 words. subcmd points either to a union in rodata whose one member points
    to a null-terminated entry array (SHELL_STATIC_SUBCMD_SET_CREATE), or to a null marker entry
    in shell_subcmds_area that the set's entries follow (SHELL_SUBCMD_SET_CREATE). Subcommands
    in shell_dynamic_subcmds_area are produced at run time and skipped."""
    with open(path, "rb") as f:
        elf = ELFFile(f)
        root = elf.get_section_by_name("shell_root_cmds_area")
        if root is None:
            return []
        w = elf.elfclass // 8
        secs = [(s["sh_addr"], s.data()) for s in elf.iter_sections()
                if s["sh_flags"] & 2 and s["sh_type"] == "SHT_PROGBITS"]

        def span(name):
            s = elf.get_section_by_name(name)
            return (s["sh_addr"], s["sh_addr"] + s["sh_size"]) if s else (0, 0)
        sub, dyn = span("shell_subcmds_area"), span("shell_dynamic_subcmds_area")

        def word(a):
            for b, d in secs:
                if b <= a and a + w <= b + len(d):
                    return int.from_bytes(d[a - b:a - b + w], "little")
            return None

        def cstr(a):
            for b, d in secs:
                if a and b <= a < b + len(d):
                    s = d[a - b:d.find(b"\0", a - b)]
                    return s.decode() if SHELL_WORD.fullmatch(s) else None
            return None

        out, seen = [], set()

        def visit(e, depth):
            if not e or e in seen or depth > 4:
                return
            seen.add(e)
            name = cstr(word(e) or 0)
            if not name:
                return
            out.append(name)
            sc = word(e + 2 * w)
            if not sc or dyn[0] <= sc < dyn[1]:
                return
            arr = sc + 5 * w if sub[0] <= sc < sub[1] else word(sc)
            while arr and word(arr):
                visit(arr, depth + 1)
                arr += 5 * w

        for i in range(0, root.data_size, w):
            visit(word(root["sh_addr"] + i), 0)
        return list(dict.fromkeys(out))


def resolve(spec, syms: Symbols, what: str):
    """spec: CLI/profile value (symbol name or int/hex string) or None -> (addr, name)."""
    candidates = [spec] if spec not in (None, "") else DEFAULTS[what]
    for c in candidates:
        if isinstance(c, int):
            return c, None
        if isinstance(c, str) and c.lower().startswith("0x"):
            return int(c, 16), None
        if c in syms.syms:
            return syms.addr(c), c
    die(f"no {what} point: tried {candidates} in {syms.path}")


def mmio_window(prof, spec: str):
    """--mmio value -> (name, base, size): a peripheral name, ADDR:SIZE, or '' for the
    peripheral of the top polled input candidate."""
    if ":" in spec:
        base, size = (int(x, 0) for x in spec.split(":", 1))
        return (f"{base:#x}", base, size)
    if not spec:
        cands = sorted(prof.get("input_candidates") or [], key=lambda c: not c.get("polled"))
        if not cands:
            die("profile has no input_candidates; pass --mmio PERIPHERAL or ADDR:SIZE")
        spec = cands[0].get("peripheral") or cands[0]["device"]
    for r in prof.get("mmio") or []:
        if r["name"] == spec:
            return (spec, int(str(r["base"]), 0), int(str(r["size"]), 0))
    die(f"no peripheral {spec!r} in the profile's mmio list")


ROLE = r"data1?|(ready|empty)(=(0x[0-9a-fA-F]+|[0-9]+))?|rxdata=(0x[0-9a-fA-F]+|[0-9]+)"


def mmio_regs(prof, spec: str):
    """--mmio-regs value -> ([(addr, role)], tx_polls_status). REG:ROLE items (REG is ADDR or
    PERIPHERAL+OFFSET), or a peripheral from the profile's input_registers ('' = the first,
    which is the console when it has an entry)."""
    if ":" not in spec:
        sets = prof.get("input_registers") or []
        e = next((e for e in sets if not spec or e["peripheral"] == spec), None)
        if e is None:
            die(f"--mmio-regs {spec!r}: no such peripheral in the profile's input_registers "
                f"({[e['peripheral'] for e in sets] or 'none; regenerate the profile with soc2qemu'}); "
                "pass REG:ROLE,... instead")
        return [(int(r["address"], 0), r["role"]) for r in e["regs"]], bool(e.get("tx_polls_status"))
    bases = {r["name"]: int(str(r["base"]), 0) for r in prof.get("mmio") or []}
    out = []
    for item in spec.split(","):
        reg, _, role = item.partition(":")
        if not re.fullmatch(ROLE, role):
            die(f"--mmio-regs {item!r}: role must be data, data1, ready[=V], empty[=V] or rxdata=V")
        if "+" in reg:
            name, off = reg.split("+", 1)
            if name not in bases:
                die(f"--mmio-regs {item!r}: no peripheral {name!r} in the profile's mmio list")
            out.append((bases[name] + int(off, 0), role))
        else:
            out.append((int(reg, 0), role))
    return out, False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("profile", type=Path)
    ap.add_argument("--elf", type=Path, required=True)
    ap.add_argument("-o", dest="out", type=Path)
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--input")
    ap.add_argument("--input-len", type=int)
    ap.add_argument("--crash", action="append")
    ap.add_argument("--timeout-ms", type=int, default=1000)
    ap.add_argument("--mmio", nargs="?", const="", default=None)
    ap.add_argument("--mmio-regs", nargs="?", const="", default=None)
    ap.add_argument("--mmio-buf", default="0xf0000000")
    ap.add_argument("--grace-us", type=int)
    ap.add_argument("--dict", action="append", type=Path, default=[])
    ap.add_argument("--no-shell-dict", action="store_true")
    a = ap.parse_args()

    prof = yaml.safe_load(a.profile.read_text())
    if prof.get("schema") != "soc2qemu-fuzz-profile/1":
        die(f"unsupported profile schema {prof.get('schema')!r}")
    q = prof["qemu"]
    if not q.get("libafl_compatible"):
        die(f"{prof['soc']} is on the {q.get('base')} QEMU base; libafl_qemu needs a port started "
            "with `scripts/new-soc.sh <soc> --base libafl` in soc2qemu")
    tree = Path(q["tree"])
    if not (tree / "VERSION").exists():
        die(f"QEMU tree {tree} not found")

    syms = Symbols(a.elf.resolve())
    t = prof.get("targets") or {}
    start, start_sym = resolve(a.start or t.get("start_pc"), syms, "start")
    mmio = None if a.mmio is None else mmio_window(prof, a.mmio)
    regs, tx_polls = mmio_regs(prof, a.mmio_regs) if a.mmio_regs is not None else (None, False)
    grace_us = a.grace_us if a.grace_us is not None else (DEFAULT_GRACE_US if tx_polls else 0)
    end_spec = a.end or t.get("end_pc")
    if (mmio or regs) and (end_spec == "none" or (not end_spec and not any(n in syms.syms for n in DEFAULTS["end"]))):
        end, end_sym = 0, "none"
    else:
        end, end_sym = resolve(end_spec, syms, "end")
    if mmio or regs:
        inp, inp_sym = None, None
    else:
        inp, inp_sym = resolve(a.input or t.get("input_buffer"), syms, "input")
    crash_specs = a.crash or t.get("crash_pcs") or []
    crashes = []
    for c in crash_specs or [d for d in DEFAULTS["crash"] if d in syms.syms] or DEFAULTS["crash"][:1]:
        try:
            crashes.append(resolve(c, syms, "crash")[0])
        except SystemExit:
            if crash_specs:
                raise
    input_len = a.input_len or t.get("input_max_len") or (syms.size(inp_sym) if inp_sym else 0) or (256 if mmio or regs else 0)
    if not input_len:
        die("input length unknown: pass --input-len")

    # libafl_qemu feature / QEMU target follows the firmware: AArch64 ELF -> aarch64, Arm -> arm,
    # RISC-V -> riscv32/riscv64 by ELF class.
    arch = {"EM_AARCH64": "aarch64", "EM_ARM": "arm",
            "EM_RISCV": f"riscv{syms.elfclass}"}.get(syms.machine) or die(f"unsupported ELF machine {syms.machine}")

    name = prof["soc"] + "-" + a.elf.stem
    out = (a.out or ROOT / "harnesses" / name).resolve()
    (out / "corpus").mkdir(parents=True, exist_ok=True)
    (out / "corpus" / "seed").write_bytes(b"\0" * min(input_len, 16))

    # Dictionary (AFL format): the given files, then the firmware's Zephyr shell commands.
    dict_lines = []
    for d in a.dict:
        dict_lines += [l for l in d.read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]
    words = [] if a.no_shell_dict else zephyr_shell_words(syms.path)
    dict_lines += [f'"{w}"' for w in words]
    dict_path = out / "dict.txt"
    if dict_lines:
        dict_path.write_text("# Generated by soc2qemu-fuzz gen.py\n" + "\n".join(dict_lines) + "\n")
    elif dict_path.exists():
        dict_path.unlink()

    qemu_img = next((p for p in (tree / "build-kit" / "qemu-img", tree / "build" / "qemu-img") if p.exists()), None)
    if qemu_img is None:
        die(f"no qemu-img in {tree}/build-kit; build the soc2qemu port first (scripts/build.sh {prof['soc']})")
    drive = out / "dummy.qcow2"
    if not drive.exists():
        subprocess.run([str(qemu_img), "create", "-q", "-f", "qcow2", str(drive), "32M"], check=True)

    # Boot args from the profile, minus anything the harness controls itself.
    skip_with_value = {"-kernel", "-serial", "-monitor", "-display", "-qmp", "-d", "-D", "-M", "-machine"}
    extra, args = [], list(q.get("args") or [])
    # The port's -icount shift stays (a SoC can depend on it, e.g. RP2350 needs shift=3 for its
    # first timer tick to come late enough); without one, shift=auto. Either way the harness
    # never sleeps or aligns to the host clock.
    icount = "shift=auto"
    i = 0
    while i < len(args):
        if args[i] == "-icount" and i + 1 < len(args):
            icount = args[i + 1]
            i += 2
            continue
        if args[i] in skip_with_value:
            i += 2
            continue
        extra.append(args[i])
        i += 1
    opts = icount.split(",")
    icount = ",".join(opts + [o for o in ("align=off", "sleep=off") if o.split("=")[0] + "=" not in icount])
    if any("${" in x for x in extra):
        die(f"profile args still contain kit variables: {extra}")
    if mmio or regs:
        buf = int(a.mmio_buf, 0)
        buf_size = 0x10000
        if input_len > buf_size - 16:
            die(f"--input-len {input_len} exceeds the MMIO input window ({buf_size - 16} bytes)")
        for r in (prof.get("memory") or []) + (prof.get("mmio") or []):
            b, n = int(str(r["base"]), 0), int(str(r["size"]), 0)
            if buf < b + n and b < buf + buf_size:
                die(f"--mmio-buf {buf:#x} overlaps {r['name']}; pick an unused address")
        dev = [f"buf={buf:#x}", f"buf-size={buf_size:#x}"]
        if grace_us:
            dev.append(f"grace-us={grace_us}")
        if mmio:
            dev += [f"addr={mmio[1]:#x}", f"size={mmio[2]:#x}"]
        if regs:
            # QEMU option syntax: a literal comma inside a value is written twice.
            dev.append("regs=" + ",,".join(f"{r:#x}:{role}" for r, role in regs))
        extra += ["-device", "soc2qemu-fuzz-mmio," + ",".join(dev)]

    qemu_args = [f"qemu-system-{arch}", "-machine", q["machine"], "-kernel", str(syms.path),
                 "-monitor", "null", "-serial", "null", "-nographic", "-snapshot", "-S",
                 "-icount", icount,
                 "-drive", f"if=none,format=qcow2,file={drive}", *extra]

    # TOML basic strings take JSON's escapes, so json.dumps quotes paths safely.
    def q_(x):
        return json.dumps(str(x))

    def toml_list(xs):
        return "[" + ", ".join(q_(x) if isinstance(x, str) else hex(x) for x in xs) + "]"

    if mmio or regs:
        what = ", ".join(([f"{mmio[0]} {mmio[1]:#x}+{mmio[2]:#x}"] if mmio else [])
                         + [f"{r:#x}:{role}" for r, role in regs or []])
        delivery = f'mode = "mmio"\nmmio_buf = {hex(buf)}  # soc2qemu-fuzz-mmio window; device over {what}'
    else:
        delivery = f'mode = "buffer"\ninput = {hex(inp)}  # {inp_sym or "address"}'

    (out / "harness.toml").write_text(f"""# Generated by soc2qemu-fuzz gen.py; regenerate rather than edit.
# profile: {a.profile.resolve()}
# elf:     {syms.path}
soc = {q_(prof['soc'])}
profile = {q_(prof.get('profile') or '')}  # soc2qemu spec profile; "m" enables Cortex-M fault signatures
arch = {q_(arch)}
qemu_dir = {q_(tree)}
qemu_args = {toml_list(qemu_args)}
{f"dict = {q_(dict_path)}  # {len(dict_lines)} tokens" if dict_lines else "# dict: none"}

[target]
start = {hex(start)}        # {start_sym or 'address'}: snapshot point
end = {hex(end)}          # {end_sym or 'address'}: input fully processed (0: none)
crashes = {toml_list(crashes)}
{delivery}
input_max_len = {input_len}
timeout_ms = {a.timeout_ms}
""")
    print(f"{out}/harness.toml: {arch}, machine {q['machine']}, start {hex(start)}, end {hex(end)}, "
          f"crashes {[hex(c) for c in crashes]}, "
          + ("mmio" if mmio or regs else f"input {hex(inp)}") + f" ({input_len} bytes)"
          + (f", dict {len(dict_lines)} tokens ({len(words)} shell commands)" if dict_lines else ""))


if __name__ == "__main__":
    main()
