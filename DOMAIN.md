# `usb-studio` Domain Model & Bounded Contexts (`DOMAIN.md`)

This document is the authoritative **Domain-Driven Design (DDD)** contract for `usb-studio` (`v0.1.0`), the pure-Go USB Security Forensics, BadUSB `HIDShield`, Cable/Power Profiler, and Flash Honesty Lab for M5Stack CardputerZero (`320×170` RGB565 `/dev/fb0`, 46-key internal TCA8418 keyboard, ARM64 Linux `CGO_ENABLED=0`).

All engineers and AI agents working on `usb-studio` MUST preserve **Bounded Context J**, the **Ubiquitous Language**, and the **7 Domain Invariants** below — never collapse domain concepts into generic `Manager`/`Helper`/`Data`/`Utils` code.

---

## 1. Context Map (Bounded Context J: `usb-studio`)

```mermaid
flowchart LR
    subgraph USBDrv["Hardware ACL (internal/usbdrv)"]
        SYS["Sysfs USB Tree & Power\n(/sys/bus/usb, bq27220, m5ioe1)"]
        HIDM["External USB HID Monitor\n(/dev/input/event* USB-only)"]
        BLK["Read-Only Block & Safe Mount\n(/sys/block, user mount probe)"]
    end

    subgraph USBParse["Pure Domain Analysis (internal/usbparse)"]
        DESC["USBDeviceNode & Descriptor\nTree + USBThreatGrade (A-F)"]
        BURST["KeystrokeBurstMetrics &\nCableVerdict + FlashHonestyReport"]
    end

    subgraph USBML["On-Device INT8 ML Suite (internal/usbml)"]
        TNET["USBThreatNet-1D\n(.czml Domain 30)"]
        HNET["HIDBurstNet-1D\n(.czml Domain 31)"]
        PFAE["USBPowerFlashAE\n(.czml Domain 32)"]
    end

    subgraph USBEngine["Runtime Coordinator (internal/usbengine)"]
        SHLD["HIDShield Containment &\nUSBEventBus (Cursor Ring)"]
    end

    subgraph USBStore["Sandboxed Persistence (internal/usbstore)"]
        KUSB["KnownUSBStore\n(~/.config/usb-studio/known_usb.json)"]
        CAPS["CaptureRecord & CSV Exports\n(~/usb-studio/{captures,exports}/)"]
    end

    subgraph USBMCP["Opt-In Automation (internal/config + internal/mcpserver)"]
        CFG["Settings (0600 Atomic)\nDefault-Deny MCP + Shield ON"]
        MCP["Stdio JSON-RPC 2.0\nMCP Server (--mcp)"]
    end

    subgraph USBUI["320x170 LCD & Internal Input (internal/fb + internal/input + internal/ui)"]
        UI["CardputerZero FB0 UI &\nInternal-Only TCA8418 Input"]
    end

    SYS --> DESC
    HIDM --> BURST
    BLK --> BURST
    DESC --> TNET
    BURST --> HNET
    BURST --> PFAE
    TNET --> SHLD
    HNET --> SHLD
    PFAE --> SHLD
    SHLD --> KUSB
    SHLD --> CAPS
    CFG --> MCP
    MCP --> SHLD
    MCP --> KUSB
    MCP --> CAPS
    UI --> SHLD
    UI --> KUSB
    UI --> CAPS
    UI --> CFG
```

---

## 2. Bounded Context J Scope & Module Boundaries

- **In Scope**:
  - Non-root Linux USB Host topology inspection via `/sys/bus/usb/devices/*` (CardputerZero `USB-SW` in `HOST` mode), full `USBDeviceNode` descriptor dissection (VID/PID, bDeviceClass/SubClass/Protocol, interfaces, composite HID+Mass-Storage/CDC anomalies, power negotiation, USB-C eMarker/cable hints), and plain-English **`USBThreatGrade` (`A–F`)** posture scoring.
  - Real-time BadUSB / Rubber Ducky / O.MG Cable defense via **`HIDShield`** monitoring external USB HID `evdev` nodes, extracting zero-alloc **`KeystrokeBurstMetrics`** (inter-keystroke intervals, burst WPM, timing entropy, modifier-combo velocity), and supporting non-destructive `EVIOCGRAB` containment while strictly isolating CardputerZero's internal TCA8418 keyboard.
  - USB cable & power-drop characterization (**`CableVerdict`** via `bq27220` / `m5ioe1` voltage sag & bus current telemetry, data-line presence vs charge-only cable detection).
  - Non-destructive fake-capacity USB flash drive auditing (**`FlashHonestyReport`** via temporary probe-file write/readback hashing with clamped `16 | 64 | 256 MB` probes on explicitly mounted user storage).
  - 3-model Pure-Go INT8 `.czml` Neural Suite (Domains `30–32`: **`USBThreatNet-1D`**, **`HIDBurstNet-1D`**, **`USBPowerFlashAE`**) with SHA-256 verified hot-swap overrides (`~/.config/usb-studio/models/`).
  - Persistent trusted-device baseline (**`KnownUSBStore`**), sandboxed `.usbjson` captures & RFC 4180 CSV exports (`~/usb-studio/{captures,exports}/`), monotonic cursor-indexed **`USBEventBus`** for `radio-bridge` & MCP agents, deterministic `--sim` backend, and an opt-in JSON-RPC 2.0 stdio MCP server.
- **Out of Scope**:
  - Root raw `usbfs` write/fuzz ioctls, CGO `libusb` bindings, offensive BadUSB/HID payload injection or USB gadget spoofing, destructive raw `/dev/sd*` block wipes or partition formatting, keylogging/persisting plaintext passwords typed on trusted keyboards, and external Python/ONNX runtimes on device.

---

## 3. The 7 Domain Invariants (NEVER Violate)

1. **Non-Root Sysfs, Evdev & Read-Only Block Invariant**:
   - `usb-studio` MUST operate exclusively via non-root Linux interfaces (`/sys/bus/usb/devices/*`, `/dev/input/event*`, `/sys/class/power_supply/*`, `bq27220`/`m5ioe1` telemetry, `/sys/block/*`, and user-mounted filesystems, with deterministic `--sim` fallback) — never requiring `root`, `sudo`, `CAP_SYS_ADMIN`, CGO, or `libusb`.
2. **Internal-Keyboard Isolation Invariant**:
   - `usb-studio`'s UI keyboard reader (`internal/input`) MUST ALWAYS target CardputerZero's internal non-USB keyboard (`/dev/input/cardputer-zero-internal` or `/dev/input/by-path/*i2c*-event` / verified non-USB `bustype != 0x0003`) and MUST NEVER open external USB keyboards — guaranteeing a plugged-in BadUSB device can never control `usb-studio` UI or disable `HIDShield`.
3. **HIDShield Default-On & Zero-Keylogging Containment Invariant**:
   - `Settings.HIDShieldEnabled` MUST default to `true`. `HIDShield` MUST analyze external USB HID keystroke timing (`KeystrokeBurstMetrics` + `HIDBurstNet-1D`) without ever logging or persisting plaintext keystrokes from trusted keyboards, and MUST unconditionally release any active `EVIOCGRAB` quarantine upon device unplug, mode leave, or process exit/signal.
4. **Non-Destructive Storage & Clamped Flash Honesty Invariant**:
   - `Settings.AutoMountInspect` MUST default to `false` and `Settings.DefaultProbeSizeMB` MUST default to `16` and clamp strictly to `{16, 64, 256}`. Flash capacity honesty audits (`FlashHonestyReport`) MUST NEVER open raw `/dev/sd*` devices for writing or modify existing user files; probes MUST write only to a dedicated temporary probe file in an explicitly mounted directory, require explicit confirmation (`confirm_storage: true` in MCP), and unconditionally delete the temporary probe file on completion or cancellation.
5. **Zero-Allocation Real-Time Signal & ML Hot-Path Invariant**:
   - All 3 pure-Go INT8 `.czml` neural models (`USBThreatNet-1D`, `HIDBurstNet-1D`, `USBPowerFlashAE`) plus descriptor feature extraction, `KeystrokeBurstMetrics` updates, `CableVerdict` classification, and `USBThreatGrade` scoring MUST execute with `0 B/op, 0 allocs/op` using caller-owned stack/struct workspaces.
6. **Sandboxed Captures, Exports & Trusted Baseline Invariant**:
   - All `CaptureRecord` (`.usbjson`) and CSV export files MUST remain strictly sandboxed inside `~/usb-studio/{captures,exports}/` (rejecting `..`, `/`, `\`, and NUL bytes) with atomic `0600` writes and bounded `bb_*.usbjson` black-box auto-pruning; `KnownUSBStore` (`~/.config/usb-studio/known_usb.json`) MUST persist atomically with `0600` permissions and gate destructive deletes/clears behind explicit `confirm: true`.
7. **Default-Deny Opt-In MCP Invariant**:
   - `Settings.MCPEnabled` MUST default to `false` in `~/.config/usb-studio/config.json`. Invoking `usb-studio --mcp` while `mcp_enabled == false` MUST exit non-zero with a clear English instruction directing the user to enable MCP in `usb-studio` Settings.

---

## 4. Ubiquitous Language (Canonical Glossary — Do NOT Substitute)

| Domain Term | Exact Meaning | Forbidden Generic Synonyms |
| --- | --- | --- |
| **`USBDeviceNode`** | Structured representation of an enumerated USB Host device parsed from sysfs (bus/port topology, `VID:PID`, serial, descriptor hash, interfaces, speed, power draw, bound kernel drivers). | `UsbItem`, `DevInfo` |
| **`USBThreatGrade`** | Plain-English `A–F` USB security posture rating (`A` trusted single-function peripheral through `F` high-risk composite BadUSB/HID-injection or anomalous VID/PID spoof) combining static descriptor rules and `USBThreatNet-1D`. | `RiskScore`, `SafetyRank` |
| **`HIDShield`** | Default-on BadUSB defense subsystem monitoring external USB HID `evdev` timing streams, classifying inhuman keystroke injection bursts via `HIDBurstNet-1D`, and optionally quarantining rogue HID interfaces via reversible `EVIOCGRAB`. | `KeyBlocker`, `GuardHelper` |
| **`KeystrokeBurstMetrics`** | Zero-allocation timing telemetry computed over external USB HID key-press intervals: burst WPM, median/min inter-keystroke interval (`ms`), timing jitter/Shannon entropy, modifier-shortcut ratio, and inhuman-burst score. | `TypeStats`, `KeyData` |
| **`CableVerdict`** | Plain-English USB cable and power-path diagnosis (`Data_Good`, `Charge_Only`, `High_Resistance_Drop`, `Suspect_Active_Cable`, `Overcurrent_Fault`) derived from bus enumeration, `bq27220`/`m5ioe1` voltage sag (`ΔV/ΔI`), and `USBPowerFlashAE`. | `WireCheck`, `PowerResult` |
| **`FlashHonestyReport`** | Non-destructive USB flash capacity verification report comparing advertised size against verified write/readback block hashes across a clamped `16 | 64 | 256 MB` temporary probe file to detect counterfeit/wraparound flash controllers. | `DiskTest`, `DriveReport` |
| **`USBThreatNet-1D`** | Pure-Go zero-allocation INT8 1D-CNN + Tabular Fusion neural model (`.czml` Domain `30`) classifying `USBDeviceNode` descriptor and interface signatures into threat archetypes plus a 16D SupCon device embedding for `KnownUSBStore`. | `UsbAI`, `DeviceNN` |
| **`HIDBurstNet-1D`** | Pure-Go zero-allocation INT8 dilated 1D-TCN (`.czml` Domain `31`) classifying rolling external USB HID inter-keystroke timing trajectories into `Human_Typing`, `Macro_Pad`, `BadUSB_Fast_Inject`, `BadUSB_Jittered_Stealth`, and `Hardware_Bounce`. | `BurstAI`, `KeyNN` |
| **`USBPowerFlashAE`** | Pure-Go zero-allocation INT8 unsupervised symmetric Autoencoder (`.czml` Domain `32`) scoring USB bus voltage/current sag, cable resistance, and flash write-latency/wraparound profiles (`AnomalyZ >= 3.2σ`) with per-feature fault attribution. | `CableAE`, `PowerHelper` |
| **`KnownUSBStore`** | Atomic `0600` trusted USB device baseline (`~/.config/usb-studio/known_usb.json`) indexing `TrustedUSBDevice` records by canonical key (`VID:PID:Serial`, descriptor hash, and 16D `USBThreatNet-1D` embedding) for `NEW ONLY` alerts and spoof detection. | `Whitelist`, `TrustCache` |
| **`USBEventBus`** | Monotonic cursor-indexed USB security & hardware event ring exposed via `usb_events_poll(since_id, limit)` to deliver `USB_DEVICE_ATTACHED`, `BADUSB_BURST_ALERT`, `HID_SHIELD_BLOCKED`, `CABLE_POWER_ANOMALY`, `FLASH_FAKE_DETECTED`, and `BLACKBOX_SAVED` events to `radio-bridge` and MCP agents without loss or duplication. | `EventList`, `AlertQueue` |

---

## 5. Entities, Value Objects & Anti-Patterns

- **Value Objects (immutable, stack-friendly, zero-alloc on hot paths)**: `USBDeviceNode`, `USBThreatGrade`, `KeystrokeBurstMetrics`, `CableVerdict`, `FlashHonestyReport`, `TrustedUSBDevice`, `CaptureRecord`, `Settings`.
- **Stateful Aggregates & Services**: `KnownUSBStore`, `usbstore.Store`, `HIDShield`, `USBEventBus`, `fb.Canvas`, `input.EvdevReader`.
- **Strict Anti-Patterns**:
  - **NEVER** open `/dev/input/event*` blindly in `internal/input` — always verify non-USB internal keyboard ownership.
  - **NEVER** write outside `~/usb-studio/{captures,exports}/` or `~/.config/usb-studio/`.
  - **NEVER** let any non-test source file exceed `~350` lines or any function exceed `~40` lines.
