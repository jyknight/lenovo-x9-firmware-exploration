#!/usr/bin/env python3
"""Match local fwupd device GUIDs against cached LVFS metadata to find firmware URLs."""

import argparse
import json
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

LVFS_DOWNLOAD_BASE = "https://fwupd.org/downloads/"


def load_device_guids(devices_path: Path) -> dict[str, str]:
    """Return {guid_lower: 'Device Name (Version)'} from fwupd's cached devices.json."""
    with devices_path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    guids: dict[str, str] = {}
    for dev in data.get("Devices", []):
        label = f"{dev.get('Name')} ({dev.get('Version')})"
        for guid in dev.get("Guid") or []:
            guids[guid.lower()] = label
    return guids


def search_lvfs_xml(metadata_path: Path, guids: dict[str, str], query: str | None) -> None:
    """Decompress firmware.xml.zst and print matching components and release URLs."""
    xml_bytes = subprocess.check_output(["zstd", "-dc", str(metadata_path)])
    root = ET.fromstring(xml_bytes)
    for comp in root.findall(".//component"):
        provides = [p.text.lower() for p in comp.findall(".//provides/firmware") if p.text]
        matched = [g for g in provides if g in guids]
        xml_text = ET.tostring(comp, encoding="unicode") if query else ""
        if not matched and not (query and query in xml_text):
            continue
        name = comp.findtext("name")
        cid = comp.findtext("id")
        print(f"=== {name} ({cid}) ===")
        if matched:
            print("  Matched local GUIDs:", [f"{g} -> {guids[g]}" for g in matched])
        for rel in comp.findall(".//releases/release"):
            ver = rel.attrib.get("version")
            loc = rel.findtext("location") or ""
            url = loc if loc.startswith("http") else LVFS_DOWNLOAD_BASE + loc
            print(f"  ver={ver} url={url}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--devices", type=Path, default=Path("/var/cache/fwupd/devices.json"))
    parser.add_argument(
        "--metadata", type=Path, default=Path("/var/lib/fwupd/metadata/lvfs/firmware.xml.zst")
    )
    parser.add_argument("--query", help="Optional substring filter in component XML (e.g. N4D)")
    args = parser.parse_args()

    guids = load_device_guids(args.devices) if args.devices.exists() else {}
    search_lvfs_xml(args.metadata, guids, args.query)


if __name__ == "__main__":
    main()
