#!/usr/bin/env python3
"""Decode the UEFI HII String Package and IFR ONE_OF question for 'Keyboard Layout'."""

import argparse
import struct
from pathlib import Path


def parse_hii_strings(img: bytes, pkg_off: int) -> dict[int, str]:
    """Decode EFI_HII_STRING_PACKAGE_HDR string blocks starting at pkg_off."""
    plen = int.from_bytes(img[pkg_off : pkg_off + 3], "little")
    p = pkg_off + struct.unpack_from("<I", img, pkg_off + 8)[0]
    sid = 1
    strings: dict[int, str] = {}
    while p < pkg_off + plen:
        btype = img[p]
        if btype == 0x00:
            break
        if btype == 0x14:  # EFI_HII_SIBT_STRING_UCS2
            q = p + 1
            chars: list[str] = []
            while q + 1 < pkg_off + plen:
                (ch,) = struct.unpack_from("<H", img, q)
                q += 2
                if ch == 0:
                    break
                chars.append(chr(ch))
            strings[sid] = "".join(chars)
            sid += 1
            p = q
        elif btype == 0x20:  # EFI_HII_SIBT_DUPLICATE
            sid += 1
            p += 3
        elif btype == 0x21:  # EFI_HII_SIBT_SKIP2
            sid += struct.unpack_from("<H", img, p + 1)[0]
            p += 3
        elif btype == 0x22:  # EFI_HII_SIBT_SKIP1
            sid += img[p + 1]
            p += 2
        else:
            break
    return strings


def find_en_us_string_pkg(img: bytes) -> int:
    """Locate the en-US EFI_HII_STRING_PACKAGE_HDR offset inside LenovoSetupConfigDxe."""
    pos = img.find("Keyboard Layout".encode("utf-16le"))
    if pos < 0:
        raise RuntimeError("Could not find 'Keyboard Layout' in driver image")
    en_us = img.rfind(b"en-US\x00", 0, pos)
    if en_us < 0:
        raise RuntimeError("Could not find 'en-US' HII language header")
    # StringInfoOffset sits 0x2c bytes before Language ('en-US'), header is 0x34 bytes
    pkg_off = en_us - 0x2E
    if img[pkg_off + 3] != 0x04:
        # Fallback scan for type 0x04 package enclosing 'Keyboard Layout'
        for off in range(max(0, en_us - 0x80), en_us):
            plen = int.from_bytes(img[off : off + 3], "little")
            if img[off + 3] == 0x04 and off + plen > pos:
                return off
        raise RuntimeError("Could not locate HII string package header")
    return pkg_off


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver_pe", type=Path, nargs="?", default=Path("extracted/LenovoSetupConfigDxe.bin"))
    parser.add_argument("--qid", type=lambda x: int(x, 0), default=0xA3)
    args = parser.parse_args()

    img = args.driver_pe.read_bytes()
    pkg_off = find_en_us_string_pkg(img)
    strings = parse_hii_strings(img, pkg_off)

    for i in range(len(img) - 18):
        if img[i] == 0x05 and (img[i + 1] & 0x7F) in (0x11, 0x12, 0x13):
            pr, hp, qid, vsid, voff = struct.unpack_from("<HHHHH", img, i + 2)
            if qid != args.qid:
                continue
            print(f"IFR EFI_IFR_ONE_OF at {i:#x}: qid={qid:#x} varstore={vsid:#x} offset={voff:#x}")
            print(f"  Prompt ({pr:#x}): {strings.get(pr)!r}")
            print(f"  Help   ({hp:#x}): {strings.get(hp)!r}")
            p = i + (img[i + 1] & 0x7F)
            while p < len(img) - 4:
                op, length = img[p], img[p + 1] & 0x7F
                if op == 0x29 or length < 2:  # EFI_IFR_END
                    break
                if op == 0x09 and length >= 7:  # EFI_IFR_ONE_OF_OPTION
                    opt_str, _flags, _vtype = struct.unpack_from("<HBB", img, p + 2)
                    val = img[p + 6]
                    print(f"  Option {val:#04x}: {strings.get(opt_str)!r}")
                p += length
            break


if __name__ == "__main__":
    main()
