#!/usr/bin/env python3
"""Decode EcIoDxe's 0x2870 language table and evaluate 0xcc3..0xeaf -> EC_RAM[0x0B]."""

import argparse
import re
import struct
from pathlib import Path

TABLE_OFFSET = 0x2870
TABLE_SIZE = 0x390
ENTRY_SIZE = 0x18


def read_utf16le(data: bytes, off: int) -> str:
    chars: list[str] = []
    while off + 1 < len(data):
        (ch,) = struct.unpack_from("<H", data, off)
        if ch == 0:
            break
        chars.append(chr(ch))
        off += 2
    return "".join(chars)


def parse_lang_table(pe: bytes) -> dict[int, tuple[int, str, str]]:
    """Return {lang_id: (setup_idx, display_name, locale)} from EcIoDxe."""
    langs: dict[int, tuple[int, str, str]] = {}
    for off in range(0, TABLE_SIZE, ENTRY_SIZE):
        idx, lang_id, _pad, p_name, p_locale = struct.unpack_from("<HHIQQ", pe, TABLE_OFFSET + off)
        langs[lang_id] = (idx, read_utf16le(pe, p_name), read_utf16le(pe, p_locale))
    return langs


def parse_switch_insns(disasm_path: Path) -> dict[int, str]:
    insns: dict[int, str] = {}
    for line in disasm_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2}\s)+\s*(.+)$", line)
        if m:
            addr = int(m.group(1), 16)
            if 0xCC3 <= addr <= 0xEAF:
                insns[addr] = m.group(2).strip()
    return insns


def eval_lcid(insns: dict[int, str], addrs: list[int], idx_map: dict[int, int], lcid: int) -> int:
    """Execute the integer switch block 0xcc3..0xeaf for a 16-bit Language ID."""
    pc = 0xCC3
    ecx = lcid & 0xFFFF
    eax = 0
    r8b = -1
    zf = cf = False
    while pc != 0xEAF:
        op = insns[pc]
        nxt = addrs[idx_map[pc] + 1]
        if op.startswith("mov    $0x"):
            imm, reg = re.match(r"mov\s+\$(0x[0-9a-f]+),%(\w+)", op).groups()
            val = int(imm, 16)
            if reg == "eax":
                eax = val
            elif reg == "r8b":
                r8b = val
        elif op == "cmp    %eax,%ecx":
            res = (ecx - eax) & 0xFFFFFFFF
            zf, cf = (res == 0), (ecx < eax)
        elif op.startswith("cmp    $0x"):
            imm = int(re.match(r"cmp\s+\$(0x[0-9a-f]+),%ecx", op).group(1), 16)
            res = (ecx - imm) & 0xFFFFFFFF
            zf, cf = (res == 0), (ecx < imm)
        elif op == "sub    %eax,%ecx":
            res = (ecx - eax) & 0xFFFFFFFF
            zf, cf, ecx = (res == 0), (ecx < eax), res
        elif op.startswith("sub    $0x"):
            imm = int(re.match(r"sub\s+\$(0x[0-9a-f]+),%ecx", op).group(1), 16)
            res = (ecx - imm) & 0xFFFFFFFF
            zf, cf, ecx = (res == 0), (ecx < imm), res
        elif op == "lea    -0x380a(%rcx),%eax":
            eax = (ecx - 0x380A) & 0xFFFFFFFF
        elif op == "test   $0xffffe3ff,%eax":
            zf, cf = ((eax & 0xFFFFE3FF) == 0), False
        elif op.startswith("je "):
            pc = int(op.split()[-1], 16) if zf else nxt
            continue
        elif op.startswith("jne "):
            pc = int(op.split()[-1], 16) if not zf else nxt
            continue
        elif op.startswith("ja "):
            pc = int(op.split()[-1], 16) if (not cf and not zf) else nxt
            continue
        elif op.startswith("jmp "):
            pc = int(op.split()[-1], 16)
            continue
        else:
            raise RuntimeError(f"Unhandled instruction at {pc:#x}: {op}")
        pc = nxt
    return r8b


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe", type=Path, default=Path("extracted/dxe_ec_pe.bin"))
    parser.add_argument("--disasm", type=Path, default=Path("extracted/dxe_ec_pe_disasm.txt"))
    args = parser.parse_args()

    langs = parse_lang_table(args.pe.read_bytes())
    insns = parse_switch_insns(args.disasm)
    addrs = sorted(insns)
    idx_map = {a: i for i, a in enumerate(addrs)}

    by_ec_val: dict[int, list[tuple[int, int, str, str]]] = {}
    for lcid, (setup_idx, name, locale) in sorted(langs.items()):
        ec_val = eval_lcid(insns, addrs, idx_map, lcid)
        by_ec_val.setdefault(ec_val, []).append((lcid, setup_idx, name, locale))

    for ec_val, entries in sorted(by_ec_val.items()):
        print(f"EC_RAM[0x0B] = {ec_val:#04x}:")
        for lcid, setup_idx, name, locale in entries:
            print(f"  LCID {lcid:#06x} (setup idx {setup_idx:#04x}): {name} [{locale}]")


if __name__ == "__main__":
    main()
