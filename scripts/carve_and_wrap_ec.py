#!/usr/bin/env python3
"""Carve the ThinkPad X9 ITE RISC-V EC image from firmware.bin and wrap it in an ELF32."""

import argparse
import struct
from pathlib import Path

EC_BASE_OFFSET = 0x8868
EC_END_OFFSET = 0x3A000


def build_riscv32_elf(code: bytes) -> bytes:
    """Wrap raw RV32IMAC binary code in a minimal ELF32 ET_EXEC image mapped at vaddr 0x0."""
    ehdr_sz, phdr_sz, shdr_sz = 52, 32, 40
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    code_off = 0x1000
    shstr_off = code_off + len(code)
    shdr_off = (shstr_off + len(shstrtab) + 3) & ~3

    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        2,         # ET_EXEC
        0xF3,      # EM_RISCV
        1,         # EV_CURRENT
        0,         # e_entry
        ehdr_sz,   # e_phoff
        shdr_off,  # e_shoff
        0x1,       # e_flags (EF_RISCV_RVC)
        ehdr_sz,
        phdr_sz,
        1,
        shdr_sz,
        3,
        2,
    )
    phdr = struct.pack(
        "<IIIIIIII",
        1,  # PT_LOAD
        0,
        0,
        0,
        code_off + len(code),
        code_off + len(code),
        5,  # PF_R | PF_X
        0x1000,
    )
    sh0 = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack("<IIIIIIIIII", 1, 1, 6, 0, code_off, len(code), 0, 0, 4, 0)
    sh_str = struct.pack("<IIIIIIIIII", 7, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)

    return (
        ehdr
        + phdr
        + b"\x00" * (code_off - ehdr_sz - phdr_sz)
        + code
        + shstrtab
        + b"\x00" * (shdr_off - shstr_off - len(shstrtab))
        + sh0
        + sh_text
        + sh_str
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capsule", type=Path, nargs="?", default=Path("extracted/firmware.bin"))
    parser.add_argument("--out-bin", type=Path, default=Path("extracted/ec_N4DHT36W.bin"))
    parser.add_argument("--out-elf", type=Path, default=Path("extracted/ec_N4DHT36W.elf"))
    parser.add_argument("--start", type=lambda x: int(x, 0), default=EC_BASE_OFFSET)
    parser.add_argument("--end", type=lambda x: int(x, 0), default=EC_END_OFFSET)
    args = parser.parse_args()

    fw = args.capsule.read_bytes()
    ec = fw[args.start : args.end]
    args.out_bin.parent.mkdir(parents=True, exist_ok=True)
    args.out_bin.write_bytes(ec)
    args.out_elf.write_bytes(build_riscv32_elf(ec))

    print(f"Carved {args.out_bin} ({len(ec):#x} bytes, version tag at 0x1000: {ec[0x1000:0x1008]!r})")
    print(f"Wrote  {args.out_elf}; disassemble with:")
    print(f"  llvm-objdump -d --mattr=+m,+c,+a {args.out_elf} > extracted/ec_disasm.txt")


if __name__ == "__main__":
    main()
