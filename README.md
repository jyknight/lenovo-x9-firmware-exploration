# ThinkPad X9 Copilot Key → Right Ctrl (EC & BIOS Discovery)

## Background

I bought a Lenovo ThinkPad X9-14 in March 2026, knowing it had a Copilot key on the keyboard where the Control key should be. I figured that since I run Linux I'd obviously be able to remap the key to a Control key. However, I was dismayed to discover the key didn't emit a proper keycode: the keyboard hardware instead emits a multi-key macro (`Win + Shift + F23`), which can't cleanly be remapped into a modifier key on the OS side.

I kept the laptop, since it's a great laptop in every other way, but that useless key was a constant low-level irritation.

So, I finally got around to digging into the problem. I was pleasantly surprised that asking Google's Antigravity AI assistant to look into the firmware immediately discovered a trivial solution!

_Everything else_ in this repo is purely AI written, as a result of me asking it to document its investigation and results.

---

On Lenovo's **ThinkPad X9-14 Gen 1**, the physical Copilot key can be switched at the **Embedded Controller (EC) firmware level** to emit **Right Ctrl** (`E0 14`) instead of `Win + Shift + F23`—with no OS-level remappers required, working identically across Linux (TTY, Wayland, X11), Windows, and pre-OS environments.

Even better: **you can make this change persistently through BIOS Setup without flashing custom firmware or patching your kernel.**

---

## Quick Summary for Users

1. **Reboot into BIOS Setup** (`F1` at the Lenovo splash screen).
2. Find **Keyboard Layout** (under Keyboard/Mouse settings).
3. Change it from `English (United States)` to either:
   - **`Portuguese (Brazil)`** *(sets `EC_RAM[0x0B] = 0x81`)*, or
   - **`Canadian French Multilingual`** *(sets `EC_RAM[0x0B] = 0x82`)*
4. Save and exit.

> **Why this works despite what BIOS Setup says:** The BIOS Setup help text states *"Select keyboard layout in pre-OS environment. This configuration does not affect OS."* While it does not alter your OS's software keymap for normal typing (QWERTY stays QWERTY), saving this option writes a Windows keyboard language ID (LCID) to EC-backed flash. On every boot, the BIOS copies the mapped flag into **`EC_RAM[0x0B]`**, which the EC reads at runtime inside the OS.

### Exact Key Behavior When Enabled (`0x81` or `0x82`)
- **Copilot key** → emits **Right Ctrl** (`E0 14`) instead of `Win + Shift + F23`.
- **`Fn + F12` (`Media + F12`)** → emits **`Win + Shift + F23`** instead of the ThinkPad Favorites/Star event (ACPI `_Q62`).
- **Everything else** → unchanged. An exhaustive audit of all 6 reads of `EC_RAM[0x0B]` in EC firmware `N4DHT36W` confirms `0x81` and `0x82` behave identically and affect nothing else.

---

## Known Applicable Hardware & Firmware

Confirmed directly on:
- **Laptop:** Lenovo ThinkPad X9-14 Gen 1 (`21QA0035US`)
- **UEFI BIOS:** `N4DET39W` (`1.22`, LVFS release `N4DSG22W` / `0.1.22`)
- **EC Firmware:** `N4DHT36W` (`1.19`)

Other ThinkPad models using the same ITE RISC-V (`RV32IMAC`) EC generation and Lenovo `EcIoDxe` / `LenovoSetupConfigDxe` firmware architecture may share this behavior, but only the configuration above has been verified directly.

---

## Runtime Method on Linux (Non-Persistent)

If you want to test or toggle the flag from Linux without rebooting (resets on reboot/power-off), this repo provides [`ec_copilot_flag.py`](ec_copilot_flag.py), which uses positioned 1-byte `pread`/`pwrite` strictly at offset `0x0B` and verifies DMI model/EC strings before touching EC RAM:

```bash
# Read current EC_RAM[0x0B] value and mode
sudo ./ec_copilot_flag.py read

# Switch Copilot key to Right Ctrl (writes 0x81)
sudo ./ec_copilot_flag.py set rctrl

# Restore default Copilot key sequence (writes 0x80)
sudo ./ec_copilot_flag.py set copilot
```

- **Backends (`--backend {auto,dev-ec,ec-sys}`):**
  - `dev-ec`: Uses `/dev/ec` (out-of-tree EC module).
  - `ec-sys`: Uses `/sys/kernel/debug/ec/ec0/io` (requires booting with `ec_sys.write_support=1` and kernel lockdown disabled/`[none]`).
  - `auto` (default): Prefers `/dev/ec` if present, otherwise uses `/sys/kernel/debug/ec/ec0/io`.
- Use `--dry-run` with `set` to validate permissions and current state without writing.

---

## Complete `EC_RAM[0x0B]` Values & Meanings

During boot, `EcIoDxe` reads the stored 16-bit LCID (from PCD `0x168` or Emulated EEPROM `0x57` offsets `0x6a`/`0x6b`, defaulting to `0x0409` if unprogrammed) and writes one of the following values to `EC_RAM[0x0B]`:

| `EC_RAM[0x0B]` | Mapped BIOS "Keyboard Layout" / LCID(s) | EC Runtime Effect (`N4DHT36W`) |
|---|---|---|
| **`0x80`** | **Default / Fallback**, `0x0409` US English, `0x0809` UK English, `0x1009`/`0x9009` Canadian French / English, `0x8409` US English Euro, `0x4009` India English, `0x8406` Finnish, `0x841f` Turkish-F, `0x0401` Arabic, `0x0402` Bulgarian, `0x0404` Traditional Chinese, `0x0408` Greek, `0x040d` Hebrew, `0x0419` Russian, `0x041e` Thai, `0x0422` Ukrainian, `0x0481` Maori | Standard US/ANSI behavior: Copilot key → `Win + Shift + F23`; `Fn + F12` → ACPI `_Q62`. |
| **`0x81`** | `0x0416` **Portuguese (Brazil)** | **Copilot key → Right Ctrl (`E0 14`)**; `Fn + F12` → `Win + Shift + F23`. |
| **`0x82`** | `0x0c0c` **Canadian French Multilingual** | Identical to `0x81` (**Copilot key → Right Ctrl (`E0 14`)**; `Fn + F12` → `Win + Shift + F23`). |
| **`0x84`** | `0x0412` **Korean** | Copilot key remains `Win + Shift + F23`; remaps keycode `0x8b` (`R15 C5`, when EC state `0x8000bd` bit 6 is set) to Right Ctrl (`0x8d`). |
| **`0x01`** | `0x0406` Danish, `0x0407` German, `0x040a` Spanish, `0x040b` Swedish, `0x040f` Icelandic, `0x0410` Italian, `0x0414` Norwegian, `0x041f` Turkish, `0x0424` Slovenian, `0x0425` Estonian, `0x0807` Swiss, `0x080a` Spanish (LatAm), `0x0816` Portuguese *(and additional ISO sub-LCIDs)* | ISO regional layout mode: Copilot remains `Win + Shift + F23`; `0x1d0c0` emits regional scancode sequences for `0xdd`/`0xde`/`0xdf`. |
| **`0x02`** | `0x0813` Belgian *(plus `0x080c` in switch)* | Belgian layout: Copilot remains `Win + Shift + F23`; adjusts `0x1d0c0` scancodes and swaps `_Q6E` handling (`0x1b880` / `0x1bbfc`). |
| **`0x03`** | `0x0405` Czech | Czech layout: Copilot remains `Win + Shift + F23`; `0x1d0c0` regional scancodes. |
| **`0x04`** | `0x041b` Slovak *(in `EcIoDxe` switch)* | Slovak layout: Copilot remains `Win + Shift + F23`; `0x1d0c0` regional scancodes. |
| **`0x08`** | `0x040c` French *(plus `0x180c` in switch)* | French layout: Copilot remains `Win + Shift + F23`; adjusts `0x1d0c0` scancodes and swaps `_Q6E` handling (`0x1b880` / `0x1bbfc`). |
| **`0x10`** | `0x040e` Hungarian | Hungarian layout: Copilot remains `Win + Shift + F23`; `0x1d0c0` regional scancodes. |
| **`0x20`** | `0x0413` Dutch *(in `EcIoDxe` switch)* | Dutch layout: Copilot remains `Win + Shift + F23`; `0x1d0c0` regional scancodes. |
| **`0x40`** | `0x0411` Japanese | Japanese layout: Copilot remains `Win + Shift + F23`; `0x1d0c0` regional scancodes. |

*(Note: Setting `0x01`–`0x40` or `0x84` does **not** remap the Copilot key to Right Ctrl—only `0x81` and `0x82` pass the EC's `(uint8_t)(val + 0x7f) <= 1` check.)*

---

## Full Reverse Engineering Report & Reproducible Scripts

For the full methodology—how the firmware was pulled from LVFS, carved and disassembled as `RV32IMAC`, analyzed to discover `EC_RAM[0x0B]`, and traced back through `EcIoDxe`, `EmulatedEepromDxe`, and `LenovoSetupConfigDxe`—see:

- **[INVESTIGATION_WALKTHROUGH.md](INVESTIGATION_WALKTHROUGH.md)**
- **[`scripts/`](scripts/)** — Standalone Python tools to reproduce every extraction, disassembly, audit, and HII/LCID decoding step locally.

---

## Credits

This investigation was conducted 100% by **Gemini 4 Hydrogen High**, driven by two primary prompts:

1. *"I would like to investigate the Embedded controller firmware for my laptop (Lenovo X9), to determine if there's an undocumented flag to change the key sequence the copilot key emits"*. After 10 minutes of AI investigation, this reported the result that writing `0x81` to `EC_RAM[0x0B]` would swap copilot to a right-control key.
2. *"How does this value get initialized to 0x80 (or, possibly, to something else in some circumstance) by the firmware in the first place?"*. After 5 minutes more, this reported the result that switching the keyboard layout in the BIOS would set the correct value at boot!

Follow-up conversation verified the findings, built the single-byte runtime tool, and documented the investigation steps and scripts used by the AI.
