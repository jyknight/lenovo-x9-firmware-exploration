#!/usr/bin/env python3
"""Safely read or update only EC RAM byte 0x0B on ThinkPad X9-14 Gen 1.

In EC firmware N4DHT36W (1.19), EC RAM offset 0x0B controls whether the
physical Copilot key emits Win+Shift+F23 (0x80) or Right Ctrl (0x81 / 0x82),
with Fn/Media+F12 swapping between ACPI _Q62 and Win+Shift+F23 accordingly.
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
from pathlib import Path

DEV_EC_PATH = Path("/dev/ec")
EC_SYS_PATH = Path("/sys/kernel/debug/ec/ec0/io")
EC_WRITE_SUPPORT_PATH = Path("/sys/module/ec_sys/parameters/write_support")
LOCKDOWN_PATH = Path("/sys/kernel/security/lockdown")
DMI_DIR = Path("/sys/class/dmi/id")

# Fixed 1-byte target: EC RAM offset 0x0B (EC internal address 0x800a0b).
TARGET_OFFSET = 0x0B

EXPECTED_DMI = {
    "sys_vendor": "LENOVO",
    "product_family": "ThinkPad X9-14 Gen 1",
    "ec_firmware_release": "1.19",
}

MODE_ALIASES = {
    "copilot": 0x80,
    "default": 0x80,
    "0x80": 0x80,
    "80": 0x80,
    "rctrl": 0x81,
    "right-ctrl": 0x81,
    "0x81": 0x81,
    "81": 0x81,
    "0x82": 0x82,
    "82": 0x82,
}

SAFE_CURRENT_VALUES = {0x80, 0x81, 0x82, 0x84}


def read_text_if_exists(path: Path) -> str | None:
    """Return stripped text from a sysfs/securityfs file, or None if unavailable."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def describe_value(val: int) -> str:
    """Return human-readable behavior for EC RAM[0x0B]."""
    if val == 0x80:
        return "copilot-default (Copilot -> Win+Shift+F23, Fn+F12 -> _Q62)"
    if val in (0x81, 0x82):
        return "right-ctrl (Copilot -> Right Ctrl, Fn+F12 -> Win+Shift+F23)"
    if val == 0x84:
        return "fn-ralt-remap (Copilot -> Win+Shift+F23, Fn+RAlt -> Right Ctrl)"
    return "unrecognized/layout-specific value"


def check_hardware(force_hardware: bool) -> None:
    """Verify DMI strings match the verified ThinkPad X9-14 Gen 1 / EC 1.19."""
    mismatches = []
    for key, expected in EXPECTED_DMI.items():
        actual = read_text_if_exists(DMI_DIR / key)
        if actual != expected:
            mismatches.append(f"{key}={actual!r} (expected {expected!r})")

    if mismatches and not force_hardware:
        raise RuntimeError(
            "Hardware/EC mismatch: "
            + ", ".join(mismatches)
            + ". Re-run with --force-hardware only if you verified EC RAM[0x0B] for this firmware."
        )


def resolve_ec_path(backend: str) -> tuple[str, Path]:
    """Select the EC backend ('dev-ec' or 'ec-sys') and return (backend_name, path)."""
    if backend == "dev-ec":
        return "dev-ec", DEV_EC_PATH
    if backend == "ec-sys":
        return "ec-sys", EC_SYS_PATH
    if DEV_EC_PATH.exists():
        return "dev-ec", DEV_EC_PATH
    return "ec-sys", EC_SYS_PATH


def check_ec_device(backend: str, ec_path: Path, for_write: bool) -> None:
    """Validate the EC device node and, for ec-sys writes, lockdown/write_support."""
    if not ec_path.exists():
        if backend == "dev-ec":
            raise RuntimeError(f"{ec_path} not found. Ensure the out-of-tree ec module is loaded.")
        raise RuntimeError(
            f"{ec_path} not found. Run as root and ensure debugfs is mounted "
            "(sudo mount -t debugfs none /sys/kernel/debug)."
        )

    st = ec_path.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"Refusing to access symlink: {ec_path}")

    if backend == "dev-ec":
        if not stat.S_ISCHR(st.st_mode):
            raise RuntimeError(f"Refusing to access non-character device: {ec_path}")
        return

    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"Refusing to access non-regular file: {ec_path}")

    if not for_write:
        return

    lockdown = read_text_if_exists(LOCKDOWN_PATH)
    if lockdown is not None and "[none]" not in lockdown:
        raise RuntimeError(
            f"Kernel lockdown is active ({lockdown}); EC writes via debugfs will be blocked."
        )

    ws = read_text_if_exists(EC_WRITE_SUPPORT_PATH)
    if ws != "Y":
        raise RuntimeError(
            f"ec_sys write_support is {ws!r} (expected 'Y'). "
            "Boot with kernel parameter ec_sys.write_support=1."
        )

    if not os.access(ec_path, os.W_OK):
        raise RuntimeError(f"{ec_path} is not writable (try running with sudo).")


def pread_byte(ec_path: Path) -> int:
    """Read only the single byte at TARGET_OFFSET."""
    fd = os.open(ec_path, os.O_RDONLY)
    try:
        data = os.pread(fd, 1, TARGET_OFFSET)
    finally:
        os.close(fd)
    if len(data) != 1:
        raise RuntimeError(f"Short read at offset {TARGET_OFFSET:#04x}: got {len(data)} bytes")
    return data[0]


def pwrite_byte(ec_path: Path, value: int, dry_run: bool) -> int:
    """Safely read, validate, and update only TARGET_OFFSET."""
    if value not in (0x80, 0x81, 0x82):
        raise ValueError(f"Refusing unsupported value {value:#04x}; allowed: 0x80, 0x81, 0x82")

    current = pread_byte(ec_path)
    if current not in SAFE_CURRENT_VALUES:
        raise RuntimeError(
            f"Current EC RAM[0x0B] is unexpected ({current:#04x}); aborting without writing."
        )

    if current == value:
        return current

    if dry_run:
        return current

    fd = os.open(ec_path, os.O_RDWR)
    try:
        written = os.pwrite(fd, bytes([value]), TARGET_OFFSET)
        if written != 1:
            raise RuntimeError(f"Short write at offset {TARGET_OFFSET:#04x}: wrote {written} bytes")
        readback = os.pread(fd, 1, TARGET_OFFSET)
    finally:
        os.close(fd)

    if len(readback) != 1 or readback[0] != value:
        got = f"{readback[0]:#04x}" if readback else "EOF"
        raise RuntimeError(f"Read-back verification failed: expected {value:#04x}, got {got}")
    return current


def parse_mode(raw: str) -> int:
    """Parse a mode name or allowed hex byte into an integer."""
    key = raw.strip().lower()
    if key not in MODE_ALIASES:
        allowed = ", ".join(["copilot", "rctrl", "0x80", "0x81", "0x82"])
        raise argparse.ArgumentTypeError(f"Invalid target {raw!r}; choose from: {allowed}")
    return MODE_ALIASES[key]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read or safely write only EC RAM byte 0x0B on ThinkPad X9-14 Gen 1."
    )
    parser.add_argument(
        "--backend",
        choices=("auto", "dev-ec", "ec-sys"),
        default="auto",
        help="EC interface backend: auto (prefer /dev/ec), dev-ec (/dev/ec), or ec-sys (/sys/kernel/debug/ec/ec0/io).",
    )
    parser.add_argument(
        "--force-hardware",
        action="store_true",
        help="Bypass the DMI model/EC-version check (use with caution).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("read", help="Read EC RAM byte 0x0B and decode its mode.")

    set_p = sub.add_parser(
        "set",
        help="Write EC RAM byte 0x0B (copilot/0x80 or rctrl/0x81 or 0x82).",
    )
    set_p.add_argument(
        "target",
        type=parse_mode,
        help="Target mode or value: copilot (0x80), rctrl (0x81), or 0x82.",
    )
    set_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate state and permissions without writing EC RAM.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        check_hardware(args.force_hardware)
        backend, ec_path = resolve_ec_path(args.backend)
        if args.command == "read":
            check_ec_device(backend, ec_path, for_write=False)
            val = pread_byte(ec_path)
            print(f"[{backend}] EC RAM[0x{TARGET_OFFSET:02X}] = 0x{val:02x} ({describe_value(val)})")
            return 0

        check_ec_device(backend, ec_path, for_write=not args.dry_run)
        before = pwrite_byte(ec_path, args.target, dry_run=args.dry_run)
        if args.dry_run:
            print(
                f"[{backend} dry-run] Would change EC RAM[0x{TARGET_OFFSET:02X}] "
                f"0x{before:02x} -> 0x{args.target:02x} ({describe_value(args.target)})"
            )
        elif before == args.target:
            print(
                f"[{backend}] EC RAM[0x{TARGET_OFFSET:02X}] already 0x{args.target:02x} "
                f"({describe_value(args.target)})"
            )
        else:
            print(
                f"[{backend}] Updated EC RAM[0x{TARGET_OFFSET:02X}]: "
                f"0x{before:02x} -> 0x{args.target:02x} ({describe_value(args.target)})"
            )
        return 0
    except PermissionError as exc:
        print(f"Permission error: {exc}. Run with sudo.", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
