#!/usr/bin/env python3
"""Scan a UEFI firmware capsule for non-empty blocks, _FVH volumes, and EC markers."""

import argparse
import re
import struct
from pathlib import Path

DEFAULT_MARKERS = [
    b"N4DHT",
    b"N4DET",
    b"UUITELA1S",
    b"_FVH",
    b"MEC",
    b"NPCX",
    b"IT8",
    b"ENE",
]


def map_non_empty_regions(data: bytes, block_size: int = 0x10000) -> list[tuple[int, int]]:
    """Return contiguous (start, end) ranges not filled with all 0x00 or all 0xFF."""
    regions: list[tuple[int, int]] = []
    in_block = False
    start = 0
    for off in range(0, len(data), block_size):
        blk = data[off : off + block_size]
        empty = (blk == b"\x00" * len(blk)) or (blk == b"\xff" * len(blk))
        if not empty and not in_block:
            start = off
            in_block = True
        elif empty and in_block:
            regions.append((start, off))
            in_block = False
    if in_block:
        regions.append((start, len(data)))
    return regions


def find_fvs(data: bytes) -> list[tuple[int, int]]:
    """Locate UEFI Firmware Volume headers (_FVH at +0x28) and return (offset, length)."""
    fvs: list[tuple[int, int]] = []
    off = 0
    while True:
        idx = data.find(b"_FVH", off)
        if idx == -1:
            break
        if idx >= 0x28:
            fv_base = idx - 0x28
            (fv_len,) = struct.unpack_from("<Q", data, fv_base + 0x20)
            fvs.append((fv_base, fv_len))
        off = idx + 4
    return fvs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capsule", type=Path, nargs="?", default=Path("extracted/firmware.bin"))
    parser.add_argument("--strings-end", type=lambda x: int(x, 0), default=0x68000)
    args = parser.parse_args()

    data = args.capsule.read_bytes()
    print(f"Capsule: {args.capsule} ({len(data):#x} bytes)")

    print("\n=== Non-empty 64 KiB regions ===")
    for start, end in map_non_empty_regions(data):
        print(f"  {start:#010x} .. {end:#010x} (size {end - start:#x})")

    print("\n=== UEFI Firmware Volumes (_FVH) ===")
    for base, size in find_fvs(data):
        print(f"  FV at {base:#010x}, size {size:#x}, end {base + size:#010x}")

    print("\n=== Marker hits ===")
    for pat in DEFAULT_MARKERS:
        hits = [m.start() for m in re.finditer(re.escape(pat), data)]
        print(f"  {pat.decode('ascii', 'replace'):10s}: {len(hits):3d} hits {[hex(h) for h in hits[:10]]}")

    print(f"\n=== Printable ASCII strings in 0x8000..{args.strings_end:#x} (first 40) ===")
    ec_slice = data[0x8000 : args.strings_end]
    for i, m in enumerate(re.finditer(rb"[ -~]{5,}", ec_slice)):
        if i >= 40:
            break
        print(f"  {0x8000 + m.start():#07x}: {m.group().decode('ascii', 'replace')}")


if __name__ == "__main__":
    main()
