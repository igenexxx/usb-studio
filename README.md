# USB Studio (`usb-studio` v0.1.0) — USB Security Forensics, BadUSB `HIDShield`, Cable/Power Profiler & Flash Honesty Lab for CardputerZero

A pure-Go (`CGO_ENABLED=0`) **non-root USB security forensics tool, BadUSB `HIDShield` keystroke quarantine engine, USB cable & VBUS power-sag profiler, non-destructive counterfeit flash honesty lab, ALSA USB-MIDI / serial monitor, and 3-model INT8 `.czml` AI assistant** built for **M5Stack CardputerZero** (`320×170` RGB565 `/dev/fb0`, 46-key internal TCA8418 keyboard, Raspberry Pi CM0 ARM64 Linux, with deterministic 7-scene `--sim` fallback).

> [!CAUTION]
> **Security, Containment & Non-Destructive Safety Invariants:**
> - **Internal-Keyboard Isolation**: `usb-studio` strictly reads ONLY CardputerZero's internal non-USB TCA8418 keyboard (`/dev/input/cardputer-zero-internal` / verified `bustype != 0x0003`) — a plugged-in BadUSB / Rubber Ducky can **never** control the UI or disable `HIDShield`.
> - **`HIDShield` Default-ON & Zero-Keylogging**: `HIDShield` defaults to **ON** (`hid_shield_enabled: true`), quarantines external USB HID keyboards via reversible `EVIOCGRAB`, redacts plaintext keystrokes on trusted keyboards, and unconditionally releases all grabs on unplug, exit, or signal.
> - **Non-Destructive Clamped Flash Honesty**: `auto_mount_inspect` defaults to **OFF**, raw `/dev/sd*` devices are NEVER opened for writing, and fake-flash probes write/verify only a temporary file inside an explicitly mounted user directory clamped strictly to **`16 | 64 | 256 MB`** (automatically deleted on completion or cancellation).
> - **Default-Deny Opt-In MCP**: `mcp_enabled` defaults to **`false`** in `~/.config/usb-studio/config.json`.

Explore the step-by-step CardputerZero field guide, USB protocol & BadUSB forensics theory, 3-model Neural Suite deep dive, and interactive browser lab in **[../learning-portal/](../learning-portal/)**.

---

## CardputerZero `USB-SW` Switch: `HOST` vs. `ADB / DEVICE`

CardputerZero's physical **`USB-SW`** slide switch next to the USB-C port routes the Raspberry Pi CM0 USB controller between **Host (OTG)** and **Device / ADB** roles:

| `USB-SW` Position | USB Role | What Works | Recommended Workflow |
| --- | --- | --- | --- |
| **`HOST`** | CM0 acts as USB Host (OTG) | Plugged-in flash drives, keyboards, mice, BadUSB sticks, MIDI controllers, USB-UART adapters, and cables enumerate under `/sys/bus/usb/devices/*` without root. | Flip `USB-SW` to **`HOST`** before plugging in any peripheral to audit. Use **Wi-Fi SSH** (`ssh cardputer /usr/share/APPLaunch/bin/usb-studio --mcp`) for remote AI agent automation while hosting USB devices. |
| **`ADB / DEVICE`** | CM0 acts as USB Device / ADB Gadget | Connects CardputerZero to your laptop/PC over USB-C for ADB, SSH, and charging (`ADB_CHARGING`). Downstream USB-C peripherals are electrically disconnected. | `usb-studio` detects `ADB_DEVICE` mode automatically via UDC state and prompts you to flip `USB-SW` to **`HOST`** when ready to inspect hardware. |

---

## On-Device 3-Model INT8 `.czml` Neural Suite (Domains `30–32`, `0 allocs/op`)

All three pure-Go INT8 models are embedded via `//go:embed`, SHA-256 verified on load, and execute with **`0 B/op, 0 allocs/op`** using caller-owned workspaces on CardputerZero's ARM Cortex-A53:

| Model | `.czml` Domain | Architecture & Input | Purpose |
| --- | --- | --- | --- |
| **`USBThreatNet-1D`** | Domain `30` | INT8 1D-CNN + Tabular Fusion over `USBDeviceNode` descriptor, VID/PID, interface, and power features | Classifies USB peripherals into threat archetypes alongside **`USBThreatGrade (A–F)`** and emits a **16D SupCon device embedding** for `KnownUSBStore`. |
| **`HIDBurstNet-1D`** | Domain `31` | INT8 Dilated 1D-TCN over rolling external USB HID inter-keystroke interval (IKI), jitter, and modifier-chord trajectories | Classifies external USB HID streams (`Human_Typing`, `Macro_Pad`, `BadUSB_Fast_Inject`, `BadUSB_Jittered_Stealth`, `Hardware_Bounce`) to catch robotic injection bursts. |
| **`USBPowerFlashAE`** | Domain `32` | Unsupervised Symmetric INT8 Autoencoder over `bq27220` / `m5ioe1` VBUS voltage sag, current draw, cable resistance, and flash write/verify telemetry | Flags power anomalies, high-resistance cables, overcurrent faults, and counterfeit flash wraparound profiles (`AnomalyZ >= 3.2σ`) with plain-English `FaultReason`. |

- **Hot-Swap Model Overrides**: Drop SHA-256-verified `.czml v1` binaries into `~/.config/usb-studio/models/` (`usbthreatnet_v1.czml`, `hidburstnet_v1.czml`, `usbpowerae_v1.czml`) to override embedded weights without recompiling. Inspect loaded models and digests via **`AI ADVISOR`** or **`usb_neural_suite`**.

---

## Features & 12 Tabs (`7` Simple + `5` Expert)

### Simple Mode (`7` Everyday Security & Testing Tabs)
1. **`USB STUDIO` (Home)**: Live `HOST` vs `ADB / DEVICE` posture card, worst `USBThreatGrade (A–F)`, `HIDShield` badge, `CableVerdict`, `HomeVerdict` banner, and instant actions.
2. **`MISSIONS` (6 Guided Field Missions)**:
   - **#1 BadUSB & Cable X-Ray** (`USB RADAR`): Flip `USB-SW` → `HOST`, confirm `HIDShield ON`, inspect `USBThreatGrade` & descriptors.
   - **#2 Catch Key Injection** (`HID SNIFFER`): Keep `HIDShield` armed, watch live IKI timing bars (`< 25 ms`), verify `HIDBurstNet-1D` verdict.
   - **#3 Data vs Charge Cable** (`POWER & CBL`): Press **`4 TARE`** with no load, plug cable & load, verify `DATA_POWER` vs `CHARGE_ONLY` vs `SAG_FAULT`.
   - **#4 Fake Flash Honesty** (`FLASH X-RAY`): Run read-only FS + risk scan, choose `16 | 64 | 256 MB` tier, execute 2-step confirmed non-destructive write/readback hash probe.
   - **#5 Gamepad & MIDI Test** (`MIDI & SER`): Plug USB-MIDI synth or gamepad, verify live notes, 24 PPQN BPM clock, and `/dev/ttyUSB*`/`/dev/ttyACM*` serial ports.
   - **#6 Whitelist Trusted Gear** (`KNOWN USB`): Audit everyday carry (EDC) peripherals and enroll their `VID:PID:Serial`, descriptor hash, and 16D embedding into `KnownUSBStore`.
3. **`USB RADAR`**: Live USB Host device list with `USBThreatGrade (A–F)`, vendor lookup, composite BadUSB/RNDIS flags, `USBThreatNet-1D` risk score, and trust enrollment.
4. **`HID SNIFFER`**: External-only USB HID device list, `HIDShield` (`EVIOCGRAB`) toggle, live burst WPM / IKI / chord metrics, `HIDBurstNet-1D` verdict, and trusted-keyboard redaction.
5. **`POWER & CBL`**: `bq27220` battery & `m5ioe1` IIO ADC VBUS monitor, `TARE` baseline zeroing, `ΔI`/`ΔV` sag sparklines, `CableVerdict`, and `USBPowerFlashAE` fault monitor.
6. **`FLASH X-RAY`**: Non-root `/sys/block/sd*` enumeration, read-only filesystem & suspicious filename risk scan (`autorun.inf`, double extensions), and 2-step confirmed `16 | 64 | 256 MB` fake-flash wraparound test.
7. **`SETTINGS`**: Simple vs Expert Mode, `HIDShield` default-ON toggle, `AutoMountInspect` (default OFF), `DefaultProbeSizeMB` (`16 | 64 | 256`), Black-Box Auto-Save, and **MCP Server (`--mcp`, OFF by default)**.

### Expert Mode (`+5` Deep Forensics Tabs)
8. **`DESC TREE`**: Raw USB Device, Configuration, Interface, and Endpoint descriptor hierarchy with SHA-256 descriptor fingerprint and bound Linux drivers.
9. **`MIDI & SER`**: Non-root ALSA raw USB MIDI (`/dev/snd/midiC*D*`) Note/CC/Clock decoder, 24 PPQN BPM detector, and enumerated USB serial ports.
10. **`KNOWN USB`**: Manage trusted EDC peripherals stored atomically (`0600`) in `~/.config/usb-studio/known_usb.json`.
11. **`SAVED`**: Browse, inspect, export (`.usbjson` / RFC 4180 `.csv`), and manage sandboxed captures and `bb_*.usbjson` Black-Box dumps under `~/usb-studio/{captures,exports}/`.
12. **`AI ADVISOR`**: Ranked plain-English `USBAdvisor` findings with one-press tab jumps plus full 3-model `.czml` neural suite health & SHA-256 status.

---

## Controls (`320×170` CardputerZero)

| Key | Action |
| --- | --- |
| `F` / `X` | Move up / down (lists, missions, descriptor tree, settings, advisor findings) |
| `Z` / `C` | Switch tabs left / right (or page inside Help modal / overlays) |
| `Enter` | Open / select / confirm highlighted item or gated action |
| `4`..`8` | Context-sensitive bottom softkeys aligned above physical keys `4`–`8` (`SCAN`, `SHLD`, `TARE`, `TEST`, `TRST`, `EXP`, `HELP`, etc.) |
| `H` | **Context-Aware Help Modal**: displays exact purpose and color-coded keycap badges for the active tab (`Z`/`C` to page, `H`/`Enter`/`Esc` to close) |
| `R` | Cycle deterministic `--sim` scenario (`adb` → `benign` → `badusb` → `rndis` → `charge_only` → `fake_flash` → `genuine_flash`) |
| `Esc` / `Q` | Close modal / back to Home / Quit cleanly (unconditionally releases all `HIDShield` grabs) |

---

## Non-Root Hardware Interfaces

`usb-studio` requires **zero root privileges, zero `sudo`, and zero `CGO`/`libusb`**:
- USB Host & UDC topology: `/sys/bus/usb/devices/*`, `/sys/class/udc/*`
- External USB HID monitoring: `/dev/input/event*` (strictly filtered to external `BUS_USB = 0x0003`; internal TCA8418 excluded) + `/dev/hidraw*`
- USB MIDI & Serial: `/dev/snd/midiC*D*`, `/dev/ttyUSB*`, `/dev/ttyACM*`
- Power & VBUS Telemetry: `/sys/class/power_supply/bq27220*`, `/sys/bus/iio/devices/iio:device*` (`m5ioe1`)
- USB Mass Storage: `/sys/block/sd*` (read-only metadata) + user-mounted filesystems via `udisksctl`/`gio`

---

## Opt-In MCP Server (`24` Tools over SSH)

Disabled by default (`mcp_enabled: false` in `~/.config/usb-studio/config.json`). Enable **MCP Server (`--mcp`)** in **Settings**, then invoke over SSH (use Wi-Fi SSH while `USB-SW` is in `HOST`):

```bash
# Connect AI agent via newline-delimited JSON-RPC 2.0 stdio over SSH
ssh cardputer /usr/share/APPLaunch/bin/usb-studio --mcp

# Deterministic simulation mode (no external USB hardware required)
ssh cardputer /usr/share/APPLaunch/bin/usb-studio --mcp --sim --scene badusb

# Quick hardware & 3-model .czml JSON probe
/usr/share/APPLaunch/bin/usb-studio --probe
```

### Exposed MCP Tools (`24`)

| Group | Tool Name | Parameters & Safety Gates | Description |
| --- | --- | --- | --- |
| **Status, Advisor, ML & Events (4)** | `usb_status` | *(none)* | Full backend/SIM posture, USB-SW host state, device count, `HIDShield`, `CableVerdict`, 3-model `.czml` status, advisor, black-box, and settings |
| | `usb_advisor_diagnose` | `focus` *(optional: `all\|home\|topology\|hid\|power\|storage`)* | Ranked plain-English `USBAdvisor` security, cable, and storage recommendations |
| | `usb_neural_suite` | *(none)* | Inspects `USBThreatNet-1D`, `HIDBurstNet-1D`, and `USBPowerFlashAE` (Domains `30–32`), SHA-256 digests, sizes, classes, and `override_dir` |
| | `usb_events_poll` | `after_seq`, `limit` | Monotonic cursor-indexed `USBEventBus` feed (`USB_ATTACHED`, `BADUSB_ALERT`, `HID_INJECTION`, `POWER_SAG`, `FAKE_FLASH_DETECTED`, `BLACKBOX_SAVED`) |
| **Topology, Descriptors & BadUSB Audit (5)** | `usb_host_state` | *(none)* | Reports physical `USB-SW` mode (`HOST` vs `ADB_DEVICE`), UDC state, root hubs, and non-root probe flags |
| | `usb_scan_devices` | *(none)* | Scans USB sysfs topology, runs BadUSB rules + `USBThreatNet-1D`, and checks `KnownUSBStore` |
| | `usb_descriptor_tree` | `bus_id` *(optional)* | Full parsed Device/Config/Interface/Endpoint descriptor tree and SHA-256 hash |
| | `usb_badusb_audit` | `bus_id` *(optional)* | Deterministic `USBThreatGrade (A–F)`, risk score, flags, and `USBThreatNet-1D` verdict for one or all devices |
| | `usb_whitelist_manage` | `action` (`list\|trust\|remove\|clear`), `bus_id`, `label`, `id`, **`confirm: true`** (for `clear`) | Manages trusted EDC devices in `~/.config/usb-studio/known_usb.json` (`0600`) |
| **HID Shield, Sniffer & MIDI (5)** | `usb_hid_devices` | *(none)* | Lists external USB HID evdev devices (internal keyboard excluded) and `HIDShield` state |
| | `usb_hid_shield_set` | `enabled` *(required bool)* | Enables or releases reversible `EVIOCGRAB` quarantine on external USB HID keyboards |
| | `usb_hid_sniffer_read` | `clear` *(optional bool)* | Reads external HID timing events, burst metrics, `HIDBurstNet-1D` result, and blocked key count |
| | `usb_hid_burst_analyze` | *(none)* | Evaluates external USB HID timing window with deterministic WPM/IKI/chord rules + `HIDBurstNet-1D` |
| | `usb_midi_read` | `clear` *(optional bool)* | Reads ALSA raw USB MIDI devices, Note/CC/Clock events, 24 PPQN BPM, and USB serial ports |
| **Power, Cable & Black-Box (4)** | `usb_power_status` | *(none)* | Reads `bq27220` + `m5ioe1` VBUS voltage/current, tare deltas, `CableVerdict`, and `USBPowerFlashAE` score |
| | `usb_power_tare` | *(none)* | Zeros VBUS voltage and current baseline to the current live reading |
| | `usb_cable_test` | *(none)* | Runs immediate topology + VBUS load/sag test (`DATA_POWER`, `CHARGE_ONLY`, `SAG_FAULT`, `IDLE_NO_LOAD`, `ADB_CHARGING`) |
| | `usb_blackbox_control` | `action` (`status\|arm\|disarm\|dump\|clear`) | Controls the `PreTriggerRing` forensic recorder and flushes atomic `bb_*.usbjson` dumps |
| **Storage X-Ray, Fake-Flash & Captures (6)** | `usb_storage_list` | *(none)* | Enumerates USB-backed `/sys/block/sd*` devices and mounted partitions |
| | `usb_storage_inspect_fs` | `device` *(optional)* | Read-only partition table and filesystem metadata inspection |
| | `usb_storage_risk_scan` | `target` *(optional)* | Read-only suspicious filename scan (`autorun.inf`, double extensions, scripts) |
| | `usb_storage_fake_test` | `target`, `size_mb` (clamped `{16, 64, 256}`), **`confirm_storage: true`** *(required)* | Non-destructive temporary-file write/readback flash capacity honesty test |
| | `usb_export_report` | `format` (`json\|csv`), `name` | Exports sandboxed `.usbjson` or RFC 4180 `.csv` strictly inside `~/usb-studio/{captures,exports}/` |
| | `usb_captures_manage` | `action` (`list\|load\|delete`), `name`, **`confirm: true`** (for `delete`) | Lists, loads, or deletes sandboxed `.usbjson` captures (rejects path traversal) |

---

## Build & Verify

```bash
go vet ./...
go test -race -cover ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/usb-studio-arm64 ./cmd/usb-studio
```
