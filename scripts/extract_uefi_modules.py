#!/usr/bin/env python3
"""Decompress UEFI LZMA sections, flag DSDT markers, extract PE32+ drivers, and search GUIDs."""

import argparse
import lzma
import struct
import uuid
from pathlib import Path

LZMA_SECTION_GUID = bytes.fromhex("98584eee143959429d6edc7bd79403cf")

KNOWN_GUIDS = {
    "gPcdProtocolGuid": uuid.UUID("11b34006-d85b-4d0a-a290-d5a571310ef7").bytes_le,
    "EmulatedEepromDxe": uuid.UUID("82b244dc-8503-454b-a96a-d0d2e00bf86a").bytes_le,
    "EcIoDxeProtocol": uuid.UUID("3161ddab-9600-4301-aab2-93006395824a").bytes_le,
    "LenovoRuntimeConfig": uuid.UUID("580020c3-6c9c-4f93-8008-7fadc1fcfedd").bytes_le,
    "LenovoMultipleKeyboardService": uuid.UUID("ffc8f17b-15e3-468f-9d2b-3a315bd2d54f").bytes_le,
}


def iter_lzma_volumes(fw: bytes):
    """Yield (section_hdr_off, stream_off, decompressed_bytes) for UEFI LZMA sections."""
    pos = 0
    while True:
        idx = fw.find(LZMA_SECTION_GUID, pos)
        if idx < 0:
            break
        sec_hdr = idx - 4
        if sec_hdr >= 0:
            sz = int.from_bytes(fw[sec_hdr : sec_hdr + 3], "little")
            data_off, _ = struct.unpack_from("<HH", fw, sec_hdr + 20)
            stream_off = sec_hdr + data_off
            try:
                dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(
                    fw[stream_off : sec_hdr + sz]
                )
                yield sec_hdr, stream_off, dec
            except Exception:
                pass
        pos = idx + 16


def find_enclosing_pe(buf: bytes, hit_off: int) -> tuple[int, int] | None:
    """Walk backward from hit_off to locate (mz_offset, pe_file_size) of the enclosing PE."""
    p = hit_off
    while p >= 0:
        p = buf.rfind(b"MZ", 0, p)
        if p < 0 or p + 0x40 > len(buf):
            break
        (pe_off,) = struct.unpack_from("<I", buf, p + 0x3C)
        if 0x40 <= pe_off < 0x1000 and p + pe_off + 4 <= len(buf) and buf[p + pe_off : p + pe_off + 4] == b"PE\x00\x00":
            num_sec, = struct.unpack_from("<H", buf, p + pe_off + 6)
            opt_sz, = struct.unpack_from("<H", buf, p + pe_off + 0x14)
            sec_tbl = p + pe_off + 0x18 + opt_sz
            max_end = max(
                struct.unpack_from("<II", buf, sec_tbl + i * 40 + 16)[1]
                + struct.unpack_from("<II", buf, sec_tbl + i * 40 + 16)[0]
                for i in range(num_sec)
            )
            return p, max_end
        if hit_off - p > 0x200000:
            break
    return None


def get_ffs_ui_name(buf: bytes, pe_start: int, pe_size: int) -> str | None:
    """Read the EFI_SECTION_USER_INTERFACE (type 0x15) UTF-16LE name following a PE."""
    pos = pe_start + ((pe_size + 3) & ~3)
    for _ in range(10):
        if pos + 4 > len(buf):
            break
        sz = int.from_bytes(buf[pos : pos + 3], "little")
        stype = buf[pos + 3]
        if sz < 4 or sz > 0x10000 or pos + sz > len(buf):
            break
        if stype == 0x15:
            raw = buf[pos + 4 : pos + sz]
            if raw.endswith(b"\x00\x00"):
                raw = raw[:-2]
            return raw.decode("utf-16le", "replace")
        pos += (sz + 3) & ~3
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capsule", type=Path, nargs="?", default=Path("extracted/firmware.bin"))
    parser.add_argument("--extract-dir", type=Path, help="Optional dir to dump key PE drivers")
    args = parser.parse_args()

    fw = args.capsule.read_bytes()
    targets = dict(KNOWN_GUIDS)
    targets["MMIO_0xFE0B0A0D"] = b"\x0d\x0a\x0b\xfe"

    extracted: dict[str, bytes] = {}
    for sec_hdr, stream_off, dec in iter_lzma_volumes(fw):
        print(f"LZMA section {sec_hdr:#x} (stream {stream_off:#x}) -> {len(dec):#x} bytes")
        if b"_Q6E" in dec and b"_Q62" in dec:
            print("  Contains DSDT markers (_Q6E / _Q62)")
        for label, pat in targets.items():
            idx = 0
            hits = []
            while True:
                idx = dec.find(pat, idx)
                if idx < 0:
                    break
                pe = find_enclosing_pe(dec, idx)
                if pe:
                    pe_start, pe_sz = pe
                    ui = get_ffs_ui_name(dec, pe_start, pe_sz)
                    hits.append((hex(pe_start), ui))
                    if ui in {
                        "EcIoDxe",
                        "EmulatedEepromDxe",
                        "LenovoSmmKbdConfig",
                        "LenovoMultipleKeyboardService",
                        "LenovoSetupConfigDxe",
                    }:
                        extracted[ui] = dec[pe_start : pe_start + pe_sz]
                idx += 1
            if hits:
                dedup = sorted(set(hits))
                print(f"  {label}: {dedup[:12]}" + (" ..." if len(dedup) > 12 else ""))

    if args.extract_dir:
        args.extract_dir.mkdir(parents=True, exist_ok=True)
        for name, blob in sorted(extracted.items()):
            out = args.extract_dir / f"{name}.bin"
            out.write_bytes(blob)
            print(f"Wrote {out} ({len(blob):#x} bytes)")


if __name__ == "__main__":
    main()
