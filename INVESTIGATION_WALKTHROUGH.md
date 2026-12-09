# Reverse Engineering the ThinkPad X9 EC & BIOS Firmware for Copilot Key Behavior

This repository documents how to extract, disassemble, and analyze the Embedded Controller (EC) and UEFI BIOS firmware for the **Lenovo ThinkPad X9-14 Gen 1** (`21QA0035US`, BIOS `N4DET39W` / `1.22`, EC `N4DHT36W` / `1.19`) in order to understand—and safely override—the Copilot key sequence.

Because Lenovo's proprietary firmware binaries and full disassemblies cannot be redistributed here, this report includes the relevant instruction excerpts, data tables, and standalone analysis scripts under [`scripts/`](scripts/) so you can follow the full reasoning directly or reproduce every step locally against your own LVFS download.

---

## Repository Contents

- [`INVESTIGATION_WALKTHROUGH.md`](INVESTIGATION_WALKTHROUGH.md) — This end-to-end investigation report.
- [`ec_copilot_flag.py`](ec_copilot_flag.py) — Safe single-byte CLI to read/write **only** `EC_RAM[0x0B]` via `/dev/ec` or `/sys/kernel/debug/ec/ec0/io` (`ec_sys`).
- [`scripts/find_lvfs_url.py`](scripts/find_lvfs_url.py) — Matches `/var/cache/fwupd/devices.json` GUIDs against `/var/lib/fwupd/metadata/lvfs/firmware.xml.zst`.
- [`scripts/map_capsule.py`](scripts/map_capsule.py) — Maps non-empty 64 KiB regions, `_FVH` firmware volumes, and EC marker strings in `firmware.bin`.
- [`scripts/carve_and_wrap_ec.py`](scripts/carve_and_wrap_ec.py) — Carves the EC firmware at `0x8868..0x3a000` and wraps it in a minimal 32-bit RISC-V ELF for `llvm-objdump`.
- [`scripts/find_ec_keymap.py`](scripts/find_ec_keymap.py) — Finds PS/2 Set 2 tables via sliding-window clustering and decodes the 19×8 keyboard matrix and handler jump tables.
- [`scripts/audit_ec_ram_0b.py`](scripts/audit_ec_ram_0b.py) — Audits all direct and indirect accesses to `EC_RAM[0x0B]` (`0x800a0b`) in `ec_disasm.txt` and dumps scancode strings.
- [`scripts/extract_uefi_modules.py`](scripts/extract_uefi_modules.py) — Decompresses UEFI LZMA sections, locates PE32+ DXE/SMM drivers by GUID/MMIO pattern, and resolves their FFS UI names.
- [`scripts/decode_lcid_to_ec0b.py`](scripts/decode_lcid_to_ec0b.py) — Decodes `EcIoDxe`'s keyboard language table and statically evaluates its switch logic (`LCID -> EC_RAM[0x0B]`).
- [`scripts/decode_setup_hii_kbd.py`](scripts/decode_setup_hii_kbd.py) — Decodes `LenovoSetupConfigDxe`'s HII strings and IFR `ONE_OF` question for `"Keyboard Layout"`.
- [`.gitignore`](.gitignore) — Excludes `.cab`, `.bin`, `.elf`, `.aml`, `.dsl`, `*_disasm.txt`, and `extracted/` so Lenovo artifacts are not committed accidentally.

---

## Tooling Overview

Standard heavy reverse-engineering suites (`binwalk`, `ghidra`, `radare2`, `capstone`, `pyelftools`, `uefi_firmware`) were **not** used in this investigation. Everything was done with standard Linux/compiler CLI tools plus small, focused Python scripts:

- **Existing CLI Tools:**
  - `fwupd` (`/var/cache/fwupd/devices.json`, `/var/lib/fwupd/metadata/lvfs/firmware.xml.zst`) + `zstd` to resolve the exact LVFS firmware URL.
  - `curl` + `cabextract` to fetch and unpack the UEFI capsule cabinet.
  - `llvm-objdump` to disassemble the **32-bit RISC-V (`RV32IMAC`)** EC firmware.
  - GNU `objdump` to disassemble **x86-64** UEFI PE32+ DXE/SMM modules.
  - Intel `iasl` (`iasl -d`) to decompile extracted ACPI AML tables (`DSDT`).
  - Linux `sysfs` (`/sys/class/dmi/id/*`) and `ec_sys` / `/dev/ec` for live verification.

---

## Phase 1: Finding, Unpacking, and Disassembling the EC Firmware

### 1.1 Identify Exact Machine & Firmware Versions
Start by reading DMI identifiers from Linux `sysfs` and checking `fwupdmgr`:
```bash
cat /sys/class/dmi/id/product_name /sys/class/dmi/id/bios_version /sys/class/dmi/id/ec_firmware_release
# 21QA0035US
# N4DET39W (1.22 )
# 1.19

fwupdmgr get-devices --no-authenticate
```
Checking Lenovo's release notes for `N4DET39W` (1.22) confirms it ships with Embedded Controller Program (ECP) ID **`N4DHT36W`** (`1.19`).

### 1.2 Locate and Download the Capsule from Local LVFS Metadata
Rather than guessing vendor download URLs, `fwupd` already caches both your device GUIDs (`/var/cache/fwupd/devices.json`) and the LVFS catalog (`/var/lib/fwupd/metadata/lvfs/firmware.xml.zst`).

Using [`scripts/find_lvfs_url.py`](scripts/find_lvfs_url.py):
```bash
python3 scripts/find_lvfs_url.py
```
This decompresses `firmware.xml.zst` via `zstd -dc`, matches the System Firmware GUID `db077d3d-744a-4d2b-b7b1-e277a2dfbec2` (version `0.1.22`), and locates the exact cabinet on `fwupd.org`:
```bash
curl -fL -o N4DSG22W.cab \
  "https://fwupd.org/downloads/91d12e8209980d5fefd5604d5c07593a16416e5836e235245c2de15aadbfa113-N4DSG22W.cab"
mkdir -p extracted
cabextract -d extracted N4DSG22W.cab
```
Inside the cabinet, `firmware.metainfo.xml` confirms `0.1.22` (`N4DSG22W`, `Update ECFW to N4DHT36W`), alongside the `44,167,168`-byte UEFI capsule `extracted/firmware.bin`.

### 1.3 Locate and Carve the EC Image Inside `firmware.bin`
To locate where the EC binary lives inside `firmware.bin` without `binwalk`, we mapped `firmware.bin` in Python using [`scripts/map_capsule.py`](scripts/map_capsule.py):
```bash
python3 scripts/map_capsule.py extracted/firmware.bin
```
[`scripts/map_capsule.py`](scripts/map_capsule.py) scans for:
1. **Non-empty 64 KiB regions** (blocks that are neither all `0x00` nor all `0xFF`),
2. **UEFI Firmware Volume headers** (`_FVH` at header offset `+0x28`), and
3. **Signature/marker strings** (`N4DHT`, `N4DET`, `UUITELA1S`, `IT8`, `MEC`, `NPCX`, `ENE`) plus ASCII strings in `0x8000..0x68000`.

This revealed an isolated region at `0x0..0x70000` ahead of the BIOS firmware volumes containing:
- `0x88b6`: `"UUITELA1S-EC-CODE V.001-20230423"`
- `0x9868`: `"N4DHT36WN4CHTREV0_BYTE6W$"` and build timestamp `"Feb 11 2026"`

#### Finding the True Load Base (`0x8868`, not `0x8000`)
An initial test slice starting at `0x8000` placed `N4DHT36W` at `0x1868`, and 32-bit pointer tables inside the binary did not land on valid function prologues. Shifting the slice start to **`0x8868`** (exactly `0x1000` bytes before `0x9868`) immediately made everything line up:
- Offset `0x0000`: RISC-V reset jump/header (`c5 a8 01 a0 6f 00 c0 3f`)
- Offset `0x0040`: EC header pattern (`a5 a5 a5 a5 a5 a5 a4 b5 85 12 5a 5a aa 00 55 55`)
- Offset `0x1000`: `"N4DHT36WN4CHTREV..."` cleanly page-aligned
- Pointer table targets (`0xdca0`, `0xdd02`, etc.) landed directly on valid RISC-V function prologues.

### 1.4 Identify the Architecture (`RV32IMAC`) and Disassemble via a Minimal ELF Wrapper
The `UUITELA1S` / ITE signature and interleaved 16-bit compressed / 32-bit instruction encodings indicated a **32-bit RISC-V (`RV32IMAC`)** ITE EC core. Because `llvm-objdump` rejected raw `-b binary` input, we wrote [`scripts/carve_and_wrap_ec.py`](scripts/carve_and_wrap_ec.py) to carve `firmware.bin[0x8868:0x3a000]` (`0x31798` bytes) and prepend a minimal 32-bit ELF `ET_EXEC` header (`e_machine = 0xF3`, `e_flags = 0x1` for RVC, one `PT_LOAD` segment, `.text` at vaddr `0x0`):
```bash
python3 scripts/carve_and_wrap_ec.py extracted/firmware.bin
llvm-objdump -d --mattr=+m,+c,+a extracted/ec_N4DHT36W.elf > extracted/ec_disasm.txt
```
This yielded 60,240 lines of clean disassembly where every `lui`/`addi`, `jal`, and pointer-table target aligned properly.

---

## Phase 2: Finding `EC_RAM[0x0B]` and Proving `0x81` Behavior

### 2.1 Locate the Keyboard Tables Without Symbols
Without symbol names, the fastest anchor in EC keyboard firmware is a table of **PS/2 Set 2 scan codes**. [`scripts/find_ec_keymap.py`](scripts/find_ec_keymap.py) slides a 256-byte window over the EC binary looking for clusters of standard Set 2 codes (`Q..P`, `A..;`, `F1..F12`).

That heuristic hit `0x064a0..0x0651f` (the PS/2 Set 2 ↔ Set 1 translation table). Tracing `lui 0x6` + `0x4a0` in `ec_disasm.txt` led to the KBC output routine (`0x62f4`) and from there to the main keyboard lookup tables at **`0x30694..0x30a00`**, which [`scripts/find_ec_keymap.py`](scripts/find_ec_keymap.py) decodes directly:

```bash
python3 scripts/find_ec_keymap.py extracted/ec_N4DHT36W.bin
```

Four tables work together:
1. **`0x30694` (19×8 physical scan matrix):** Maps `(row, col)` to an internal keycode. Row 3, Col 5 (`R03 C5`) holds **`0xe0`** (the physical Copilot key).
2. **`0x30804` (`Fn`-layer pair table for matrix codes `>= 0xe0`):** Entry `0` (for `0xe0`) holds `(normal=0xe5, fn=0x84)`.
3. **`0x3072c` (Special-key `(arg, handler)` table for codes `0x80..0xeb`):**
   - `0x8d` → `arg=0x10, handler=6` (`0xa8c4`, **Right Ctrl**)
   - `0xe5` → `arg=0x15 (21), handler=7` (indirect jump via `0x30928`)
   - `0xdb` (`Fn+F12`) → `arg=0x0b (11), handler=7`
4. **`0x30928` (`uint32_t` handler-7 function pointer table):**
   - Index `21` (`0xe5`, Copilot) → **`0x1b9b0`**
   - Index `11` (`0xdb`, `Fn+F12`) → **`0x1d006`**

### 2.2 Cross-Reference Tables in RISC-V Disassembly
To search for table/RAM references in `ec_disasm.txt`, remember RISC-V's signed 12-bit immediate rule: `lui` loads the upper 20 bits and `addi`/`lbu`/`sb` adds a **signed** 12-bit offset (`-0x800..+0x7ff`). Whenever the low 12 bits are `>= 0x800`, the compiler increments the `lui` immediate by `1` and uses a negative offset:
- `0x30804` → `lui a5, 0x31` + `addi a5, a5, -0x7fc`
- `0x800a0b` → `lui a5, 0x801` + `lbu a4, -0x5f5(a5)` (`0x801000 - 0x5f5 = 0x800a0b`)

### 2.3 Spot the `0x81`/`0x82` Flag Check in `0xa12e` and `0x1b9b0`
Tracing the keycode pipeline from `0x30804` led to **`0xa12e`**, the pre-dispatch hook for keycodes before `0x3072c`:
```asm
   a12e: lui    a5, 0x801
   a132: lbu    a4, -0x5f5(a5)    # read byte at 0x800a0b
   a136: li     a3, 1
   a138: addi   a5, a4, 0x7f
   a13c: zext.b a5, a5            # a5 = (uint8_t)(val + 0x7f)
   a140: bltu   a3, a5, 0xa184    # branch if 1 < a5  (i.e. val not in {0x81, 0x82})
   a144: li     a5, 0xe5          # Copilot internal keycode
   a148: beq    a0, a5, 0xa1de    # if a0 == 0xe5 -> rewrite a0 = 0x8d (Right Ctrl)
...
   a1de: li     a0, 0x8d          # Right Ctrl
```
Notice the compiler idiom `((uint8_t)(val + 0x7f)) <= 1`:
- `0x80 + 0x7f = 0xff` (`> 1`, branch taken — default Copilot key)
- `0x81 + 0x7f = 0x00` (`<= 1`, **falls through — rewrites Copilot `0xe5` to Right Ctrl `0x8d`**)
- `0x82 + 0x7f = 0x01` (`<= 1`, **falls through — identical to `0x81`**)

The Copilot handler **`0x1b9b0`** (`0x30928[21]`) performs the exact same check at `0x1b9bc`:
```asm
  1b9b0: lui    a4, 0x801
  ...
  1b9bc: lbu    a5, -0x5f5(a4)    # read 0x800a0b
  1b9c0: li     a4, 1
  1b9c2: addi   a5, a5, 0x7f
  1b9c6: zext.b a5, a5
  1b9ca: bgeu   a4, a5, 0x1ba24   # if val in {0x81, 0x82}, skip Win+Shift+F23
  ...                             # otherwise emit 0x1f (E0 1F LWin), 0x12 (LShift), 0x57 (F23)
```
Meanwhile, **`0x1d006`** (`0xdb`, `Fn+F12`) checks `(uint8_t)(val + 0x7f) <= 1` at `0x1d020` in the opposite sense: under `0x80` it sends ACPI Q-event `0x62` (`_Q62`), whereas under `0x81`/`0x82` it emits `Win + Shift + F23` (`0x1f`, `0x12`, `0x57`).

### 2.4 Prove `0x800a0b` Is Host-Accessible `EC_RAM[0x0B]`
To confirm that EC internal address `0x800a0b` maps to offset `0x0B` of the ACPI EC RAM space:
1. **EC host interface handlers (`-0x600(`):** Running [`scripts/audit_ec_ram_0b.py`](scripts/audit_ec_ram_0b.py) showed `-0x600(reg)` stores in two generic host-write functions:
   - `0x0e5d4` (ACPI I/O ports `0x62`/`0x66` `EC_WRITE` command `0x81`)
   - `0x0d47c` (ports `0x68`/`0x6c` command `0xB1`)
   Both compute `(0x801000 + offset) - 0x600 = 0x800a00 + offset`, proving `0x800a00` is `EC_RAM[0x00]`, so `0x800a0b` is **`EC_RAM[0x0B]`**.
2. **ACPI `DSDT` cross-check:** Decompressing the BIOS DXE LZMA volume (`0x11a0c30`) and decompiling its `DSDT` with `iasl -d` confirmed `OperationRegion (ECOR, SystemMemory, 0xFE0B0A00, 0x0100)` (`EmbeddedControl` fields at `0x0C` `HLCL`, `0x0D` `CALM`, `0x0E` `HFNS`), leaving offset `0x0B` unnamed/undocumented in ACPI.

### 2.5 Exhaustive Audit & Single-Byte Verification Tool
Running [`scripts/audit_ec_ram_0b.py`](scripts/audit_ec_ram_0b.py) against `extracted/ec_disasm.txt`:
```bash
python3 scripts/audit_ec_ram_0b.py extracted/ec_disasm.txt --ec-bin extracted/ec_N4DHT36W.bin
```
confirmed:
- **Exactly 6 direct reads** of `-0x5f5(0x801000)` exist in the entire EC firmware (`0xa132`, `0x1b88c`, `0x1b9bc`, `0x1bc08`, `0x1d020`, `0x1d0d0`), and **zero** direct EC writes (`sb`/`sh`/`sw`).
- Across all 6 read sites, `0x81` and `0x82` behave identically (changing Copilot vs. `Fn+F12`, and leaving unrelated behavior untouched).
- For safe hardware testing, [`ec_copilot_flag.py`](ec_copilot_flag.py) locks `os.pread`/`os.pwrite` to `TARGET_OFFSET = 0x0B` (1 byte only), verifies DMI vendor/model/EC version, and supports both `/dev/ec` and `/sys/kernel/debug/ec/ec0/io` (`ec_sys`).

---

## Phase 3: Tracing How `EC_RAM[0x0B]` Is Initialized

Because `ec_N4DHT36W.bin` contains **no internal writes** to `0x800a0b`, the initial `0x80` value observed on a live machine had to be written by the **host UEFI BIOS** during boot.

### 3.1 Decompress UEFI LZMA Volumes and Pivot on `0xFE0B0A00`
UEFI capsules pack DXE/SMM/PEI drivers inside `EFI_GUID_DEFINED_SECTION` blocks tagged with LZMA GUID `ee4e5898-3914-4259-9d6e-dc7bd79403cf`, where the LZMA-alone stream starts `+0x18` bytes after the section header (for example, `0x11a0c48` decompresses to a `0x1350010`-byte DXE Firmware Volume).

Knowing from the DSDT that the host BIOS accesses EC RAM via memory-mapped window `0xFE0B0A00`, we wrote [`scripts/extract_uefi_modules.py`](scripts/extract_uefi_modules.py) to:
1. Decompress every LZMA section in `firmware.bin` using Python's `lzma.FORMAT_ALONE`,
2. Search for `0xFE0B0A0D` (`0d 0a 0b fe`) and related Lenovo UEFI GUIDs,
3. Walk backward to each enclosing `MZ` / `PE\0\0` header and parse its section table, and
4. Read the following `EFI_SECTION_USER_INTERFACE` (`0x15`) UTF-16LE section to name each driver:

```bash
python3 scripts/extract_uefi_modules.py extracted/firmware.bin --extract-dir extracted/mods
objdump -d extracted/mods/EcIoDxe.bin > extracted/dxe_ec_pe_disasm.txt
```

This immediately identified **`EcIoDxe`** (with `SizeOfImage = 0x3920`).

### 3.2 Trace `EcIoDxe` (`0xc9c` & `0x2284`)
Disassembling `EcIoDxe` revealed boot callback `0xbec` → `0xec4` → `0xc9c` (`call 0xc9c` at `0x109c`). Function `0xc9c` ends at **`0xeaf`**:
```asm
   ea7: mov    $0x80,%r8b              # default / US English
   ...
   eaf: mov    $0xb,%dl                # EC RAM offset 0x0B
   eb1: lea    0x2548(%rip),%rcx       # &0x3400 (EC protocol)
   eb8: add    $0x28,%rsp
   ebc: rex.W jmp *0x2545(%rip)        # EC_Write(0x0B, r8b)
```
At the top of `0xc9c`, it calls **`0x2284(&lang_id, &idx)`** to obtain a 16-bit **Windows Keyboard Language ID (LCID)**:
1. **PCD lookup (`0x22ab`):** Queries `gPcdProtocolGuid` (`11b34006-d85b-4d0a-a290-d5a571310ef7`) `Get16(Token=0x168)`. If non-zero, it uses that value.
2. **Emulated EEPROM fallback (`0x22c4`–`0x2352`):** If PCD `0x168` is `0`, it calls protocol `82b244dc-8503-454b-a96a-d0d2e00bf86a` to read device `0x57` at offset **`0x6a`** (high byte) and **`0x6b`** (low byte).
3. **38-entry lookup table (`0x2870`):** Matches the 16-bit LCID against UTF-16LE entries (`0x0409` `"English (United States)"`, `0x0416` `"Portuguese (Brazil)"`, `0x0c0c` `"Canadian French Multilingual"`, `0x0412` `"Korean"`, etc.). If the read fails or the ID is unprogrammed (`0x0000` / `0xFFFF`), `0xc9c` defaults to **`0x0409`** (`0x80`).

Running [`scripts/decode_lcid_to_ec0b.py`](scripts/decode_lcid_to_ec0b.py) statically evaluates `0xcc3..0xeaf` against the `0x2870` table to recover the complete mapping:

| `EC_RAM[0x0B]` | Mapped Keyboard Language IDs (`0x2870` table & switch cases) |
|---|---|
| **`0x80`** | **Fallback default**, `0x0409` US English, `0x0809` UK English, `0x1009`/`0x9009` Canadian French / English, `0x8409` US English Euro, `0x4009` India English, `0x8406` Finnish, `0x841f` Turkish-F, `0x0401` Arabic, `0x0402` Bulgarian, `0x0404` Traditional Chinese, `0x0408` Greek, `0x040d` Hebrew, `0x0419` Russian, `0x041e` Thai, `0x0422` Ukrainian, `0x0481` Maori |
| **`0x81`** | `0x0416` Portuguese (Brazil) |
| **`0x82`** | `0x0c0c` Canadian French Multilingual |
| **`0x84`** | `0x0412` Korean |
| **`0x01`** | `0x0406` Danish, `0x0407` German, `0x040a` Spanish, `0x040b` Swedish, `0x040f` Icelandic, `0x0410` Italian, `0x0414` Norwegian, `0x041f` Turkish, `0x0424` Slovenian, `0x0425` Estonian, `0x0807` Swiss, `0x080a` Spanish (LatAm), `0x0816` Portuguese (plus additional sub-LCIDs in the switch) |
| **`0x02`** | `0x0813` Belgian (`0x080c` in switch) |
| **`0x03`** | `0x0405` Czech |
| **`0x04`** | `0x041b` Slovak (in switch) |
| **`0x08`** | `0x040c` French (`0x180c` in switch) |
| **`0x10`** | `0x040e` Hungarian |
| **`0x20`** | `0x0413` Dutch (in switch) |
| **`0x40`** | `0x0411` Japanese |

### 3.3 Follow the Protocol GUIDs to Storage, Provisioning, and BIOS Setup
Using [`scripts/extract_uefi_modules.py`](scripts/extract_uefi_modules.py) to trace every driver referencing `82b244dc-...`, `580020c3-...` (`LenovoRuntimeConfig`), and `ffc8f17b-...` (`LenovoMultipleKeyboardService`) completed the picture:

1. **Where the LCID lives on flash (`EmulatedEepromDxe` → EC `0x0ea36a..0x0ea36b`):**
   Disassembling `EmulatedEepromDxe` (`82b244dc-...`) showed that reading `dev=0x57, off=0x6a/0x6b` issues EC port `0x6c` command `0x01` for logical EEPROM address `0x036a`/`0x036b`. Following command `0x01` back into `ec_disasm.txt` (`0xdf6c` → `0xd36c` → `0x2c6e6` → `0x15a56`) showed it reads persistent flash offset `0x0ea36a`/`0x0ea36b`.
2. **Factory / planar repair provisioning (`LenovoMultipleKeyboardService`):**
   `LenovoMultipleKeyboardService` (`ffc8f17b-...`) exposes the update API consumed by `PlanarSelfRepairApplication` / `SelfRepairApplication` to write the 16-bit LCID into Emulated EEPROM `0x57` (`0x6a`/`0x6b`) and `PcdSet16(0x168)`.
3. **Runtime SMM updates (`LenovoSmmKbdConfig`):**
   Registers an SW SMI handler (`0x14d4`) that reads `(buf[2] << 8) | buf[1]` from UEFI variable `LenovoRuntimeConfig` (`580020c3-...`) and, if non-zero, writes the same mapped byte to `EC_RAM[0x0B]`.
4. **BIOS Setup UI (`LenovoSetupConfigDxe`):**
   Decoding the HII String Package and IFR opcodes with [`scripts/decode_setup_hii_kbd.py`](scripts/decode_setup_hii_kbd.py):
   ```bash
   python3 scripts/decode_setup_hii_kbd.py extracted/mods/LenovoSetupConfigDxe.bin
   ```
   confirmed that `QuestionId = 0x00a3` is the **`"Keyboard Layout"`** setting (whose help text says *"Select keyboard layout in pre-OS environment. This configuration does not affect OS."*). Despite that disclaimer, saving a change calls `0x3950` → `0x4a50` → `0x9d00` in `LenovoSetupConfigDxe`, writing the selected LCID to Emulated EEPROM `0x57` (`0x6a`/`0x6b`) and `PcdSet16(0x168)`—so `EcIoDxe` programs `EC_RAM[0x0B]` accordingly on every subsequent boot, directly affecting EC-handled keys (including the Copilot key) inside the OS.
