#!/usr/bin/env python3
"""Audit all reads/writes of EC_RAM[0x0B] (0x800a0b) in ec_disasm.txt and scancode tables."""

import argparse
import re
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("disasm", type=Path, nargs="?", default=Path("extracted/ec_disasm.txt"))
    parser.add_argument("--ec-bin", type=Path, default=Path("extracted/ec_N4DHT36W.bin"))
    args = parser.parse_args()

    lines = args.disasm.read_text(encoding="utf-8", errors="replace").splitlines()

    print("=== 1. Direct accesses to -0x5f5(0x801000) == 0x800a0b (EC_RAM[0x0B]) ===")
    for i, line in enumerate(lines, 1):
        if "-0x5f5(" in line:
            print(f"  Line {i}: {line.strip()}")

    print("\n=== 2. Direct stores to EC_RAM[0x00..0x0F] (-0x600..-0x5f1) ===")
    store_re = re.compile(r"\bs[bhw]\s+.*,\s*-0x(5f[0-9a-f]|600)\(")
    for i, line in enumerate(lines, 1):
        if store_re.search(line):
            print(f"  Line {i}: {line.strip()}")

    print("\n=== 3. Indirect EC_RAM[idx] accesses via -0x600(reg) ===")
    for i, line in enumerate(lines, 1):
        if "-0x600(" in line and ("sb\t" in line or "sb " in line):
            print(f"  Line {i}: {line.strip()}")

    if args.ec_bin.exists():
        ec = args.ec_bin.read_bytes()
        print("\n=== 4. 0-terminated PS/2 scancode strings in 0x2eaf8..0x2eb80 ===")
        off = 0x2EAF8
        while off < 0x2EB80:
            end = ec.find(b"\x00", off)
            if end == -1:
                break
            seq = ec[off:end]
            if seq:
                print(f"  {off:#07x} (0x2f000 - {0x2F000 - off:#x}): {seq.hex(' ')}")
            off = end + 1


if __name__ == "__main__":
    main()
