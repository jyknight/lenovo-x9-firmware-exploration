#!/usr/bin/env python3
"""Locate the PS/2 Set 2 keyboard matrix in raw EC firmware and decode key/handler tables."""

import argparse
import struct
from pathlib import Path

QWERTY_SET2 = {0x15, 0x1D, 0x24, 0x2D, 0x2C, 0x35, 0x3C, 0x43, 0x44, 0x4D}
ASDF_SET2 = {0x1C, 0x1B, 0x23, 0x2B, 0x34, 0x33, 0x3B, 0x42, 0x4B, 0x4C}
FKEYS_SET2 = {0x76, 0x05, 0x06, 0x04, 0x0C, 0x03, 0x0B, 0x83, 0x0A, 0x01, 0x09, 0x78, 0x07}

# Verified table offsets inside N4DHT36W (ec_N4DHT36W.bin)
MATRIX_OFFSET = 0x30694     # 19 rows x 8 cols
SPEC_TABLE_OFFSET = 0x3072C # (arg, handler) pairs for codes 0x80..0xeb
FN_TABLE_OFFSET = 0x30804   # (normal, fn) pairs for matrix entries >= 0xe0
H7_JUMP_OFFSET = 0x30928    # u32 handler-7 function pointers


def scan_keymap_candidates(ec: bytes) -> list[int]:
    """Return offsets whose 256-byte window contains dense PS/2 Set 2 keycode clusters."""
    hits: list[int] = []
    for off in range(0, len(ec) - 256, 16):
        win = set(ec[off : off + 256])
        if len(QWERTY_SET2 & win) >= 9 and len(ASDF_SET2 & win) >= 9 and len(FKEYS_SET2 & win) >= 10:
            hits.append(off)
    return hits


def describe_code(ec: bytes, code: int) -> str:
    """Format an internal matrix keycode using the special-key and handler-7 tables."""
    if code == 0:
        return "----"
    if code < 0x80:
        return f"Set2:{code:02x}"
    if code >= 0xE0:
        fn_idx = code - 0xE0
        normal, fn_code = ec[FN_TABLE_OFFSET + fn_idx * 2 : FN_TABLE_OFFSET + fn_idx * 2 + 2]
        return f"FnPair({code:02x}->norm:{normal:02x}/fn:{fn_code:02x})"
    idx = code - 0x80
    arg, handler = ec[SPEC_TABLE_OFFSET + idx * 2 : SPEC_TABLE_OFFSET + idx * 2 + 2]
    if handler == 7:
        (target,) = struct.unpack_from("<I", ec, H7_JUMP_OFFSET + arg * 4)
        return f"Spec({code:02x}->h7[{arg}]={target:#x})"
    return f"Spec({code:02x}->h{handler},arg={arg:02x})"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ec_bin", type=Path, nargs="?", default=Path("extracted/ec_N4DHT36W.bin"))
    args = parser.parse_args()

    ec = args.ec_bin.read_bytes()
    print("=== PS/2 Set 2 candidate windows ===")
    for off in scan_keymap_candidates(ec):
        print(f"  {off:#07x}")

    print(f"\n=== 19x8 Matrix at {MATRIX_OFFSET:#x} ===")
    for row in range(19):
        cols = ec[MATRIX_OFFSET + row * 8 : MATRIX_OFFSET + (row + 1) * 8]
        print(f"  R{row:02d}: " + " ".join(f"{c:02x}" for c in cols))

    print("\n=== Copilot key path (R03 C5 -> 0xe0 -> 0xe5 / 0x8d) ===")
    r3c5 = ec[MATRIX_OFFSET + 3 * 8 + 5]
    print(f"  R03 C5 = {r3c5:#04x} -> {describe_code(ec, r3c5)}")
    print(f"  0xe5   -> {describe_code(ec, 0xE5)}")
    print(f"  0x8d   -> {describe_code(ec, 0x8D)}")
    print(f"  0xdb   -> {describe_code(ec, 0xDB)} (Fn+F12)")


if __name__ == "__main__":
    main()
