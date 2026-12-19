package mcpserver

// ToolSchema describes one MCP tool definition (SSOT).
type ToolSchema struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func objSchema(props map[string]any, req ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(req) > 0 {
		s["required"] = req
	}
	return s
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

// ToolSchemas returns all 24 canonical usb-studio MCP tool definitions (SSOT).
func ToolSchemas() []ToolSchema {
	out := make([]ToolSchema, 0, totalToolCount)
	out = append(out, statusAdvisorSchemas()...)
	out = append(out, topologyAuditSchemas()...)
	out = append(out, hidMidiSchemas()...)
	out = append(out, powerBlackBoxSchemas()...)
	out = append(out, storageSchemas()...)
	out = append(out, captureSchemas()...)
	return out
}

func statusAdvisorSchemas() []ToolSchema {
	return []ToolSchema{
		{
			Name:        "usb_status",
			Description: "Inspect hardware/SIM backend status, USB-SW host vs ADB mode, attached device count, HIDShield quarantine status, cable/power verdict, 3-model .czml neural suite, advisor headline, black-box status, and settings.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_advisor_diagnose",
			Description: "Run Smart USBAdvisor across USB topology, BadUSB descriptors, HIDShield bursts, VBUS cable health, and flash honesty reports for ranked plain-English recommendations.",
			InputSchema: objSchema(map[string]any{
				"focus": strProp("Optional focus filter: all | home | topology | hid | power | storage (default all)"),
			}),
		},
		{
			Name:        "usb_neural_suite",
			Description: "Inspect all 3 embedded .czml INT8 neural models (Domains 30-32: USBThreatNet-1D, HIDBurstNet-1D, USBPowerFlashAE), versions, SHA-256 digests, byte sizes, class lists, and hot-swap override_dir.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_events_poll",
			Description: "Poll cursor-indexed USBEventBus events (USB_ATTACHED, USB_DETACHED, BADUSB_ALERT, HID_INJECTION, POWER_SAG, CABLE_VERDICT, FAKE_FLASH_DETECTED, BLACKBOX_SAVED) without loss or duplication.",
			InputSchema: objSchema(map[string]any{
				"after_seq": intProp("Optional monotonic sequence cursor; returns events with seq > after_seq"),
				"limit":     intProp("Optional maximum number of events to return (default 64, max 256)"),
			}),
		},
	}
}

func topologyAuditSchemas() []ToolSchema {
	return []ToolSchema{
		{
			Name:        "usb_host_state",
			Description: "Inspect CardputerZero USB-SW physical mode (HOST vs ADB_DEVICE), UDC state, root hub count, attached device count, and non-root Linux probe flags.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_scan_devices",
			Description: "Scan non-root USB sysfs topology, run deterministic BadUSB descriptor rules + USBThreatNet-1D inference, match KnownUSBStore trust baseline, and return audited devices.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_descriptor_tree",
			Description: "Return the full parsed USB descriptor tree (device, configs, interfaces, endpoints, HID/storage/network flags, SHA-256 hash) for a specific device.",
			InputSchema: objSchema(map[string]any{
				"bus_id": strProp("USB sysfs bus ID (e.g. '1-1') or VID:PID (e.g. '03eb:2401'); defaults to first enumerated device if omitted"),
			}),
		},
		{
			Name:        "usb_badusb_audit",
			Description: "Return deterministic BadUSB grade (A-F), risk score, composite/spoof flags, USBThreatNet-1D verdict, and KnownUSBStore trust match for one bus_id or all attached devices.",
			InputSchema: objSchema(map[string]any{
				"bus_id": strProp("Optional USB sysfs bus ID or VID:PID to audit one device; omit to audit all attached devices"),
			}),
		},
		{
			Name:        "usb_whitelist_manage",
			Description: "List, trust, remove, or clear devices in KnownUSBStore (~/.config/usb-studio/known_usb.json). Clearing requires confirm=true.",
			InputSchema: objSchema(map[string]any{
				"action":  strProp("Action: list | trust | remove | clear (default list)"),
				"bus_id":  strProp("USB sysfs bus ID or VID:PID to enroll (required when action=trust)"),
				"label":   strProp("Optional human-readable label when action=trust"),
				"id":      strProp("Canonical KnownUSBStore device key to delete (required when action=remove)"),
				"confirm": boolProp("REQUIRED (must be true) when action is clear"),
			}),
		},
	}
}

func hidMidiSchemas() []ToolSchema {
	return []ToolSchema{
		{
			Name:        "usb_hid_devices",
			Description: "List verified external USB HID evdev interfaces (strictly excluding CardputerZero internal TCA8418 keyboard) and current HIDShield quarantine status.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_hid_shield_set",
			Description: "Enable or disable reversible EVIOCGRAB HIDShield quarantine on external USB HID keyboards without ever touching the internal keyboard.",
			InputSchema: objSchema(map[string]any{
				"enabled": boolProp("True to enable HIDShield quarantine, false to release grabs"),
			}, "enabled"),
		},
		{
			Name:        "usb_hid_sniffer_read",
			Description: "Read recent external USB HID timing events, burst metrics, HIDBurstNet-1D classification, blocked keystroke count, and redacted preview.",
			InputSchema: objSchema(map[string]any{
				"clear": boolProp("If true, clear buffered HID events and burst counters after reading"),
			}),
		},
		{
			Name:        "usb_hid_burst_analyze",
			Description: "Evaluate the external USB HID keystroke timing window with deterministic WPM/IKI/chord rules and HIDBurstNet-1D (Domain 31).",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_midi_read",
			Description: "Read non-root ALSA raw USB MIDI devices, decoded Note/CC/Clock events, detected BPM, and enumerated USB serial ports.",
			InputSchema: objSchema(map[string]any{
				"clear": boolProp("If true, clear buffered MIDI events and tempo history after reading"),
			}),
		},
	}
}

func powerBlackBoxSchemas() []ToolSchema {
	return []ToolSchema{
		{
			Name:        "usb_power_status",
			Description: "Read live BQ27220 battery and M5IOE1 IIO ADC VBUS telemetry, tare deltas, declared power sum, CableVerdict, and USBPowerFlashAE anomaly score.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_power_tare",
			Description: "Zero the VBUS voltage and current baseline to the current live reading for accurate per-device load and voltage-sag measurement.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_cable_test",
			Description: "Run an immediate topology scan + VBUS load/sag test to classify the attached USB cable (DATA_POWER, CHARGE_ONLY, SAG_FAULT, IDLE_NO_LOAD, ADB_CHARGING).",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_blackbox_control",
			Description: "Inspect, arm, disarm, manually dump, or clear the PreTriggerRing forensic Black-Box recorder.",
			InputSchema: objSchema(map[string]any{
				"action": strProp("Action: status | arm | disarm | dump | clear (default status)"),
			}),
		},
	}
}

func storageSchemas() []ToolSchema {
	return []ToolSchema{
		{
			Name:        "usb_storage_list",
			Description: "Enumerate USB-backed mass-storage block devices (/sys/block/sd*) and mounted partition metadata without root.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "usb_storage_inspect_fs",
			Description: "Inspect read-only partition table and filesystem metadata for a USB block device (defaults to first attached USB disk).",
			InputSchema: objSchema(map[string]any{
				"device": strProp("Optional USB block device name (e.g. 'sda') or /dev/sdX path"),
			}),
		},
		{
			Name:        "usb_storage_risk_scan",
			Description: "Run a read-only suspicious filename scan (autorun.inf, double extensions, scripts) on an explicitly mounted USB storage partition.",
			InputSchema: objSchema(map[string]any{
				"target": strProp("Optional mount path or USB block device/partition name (defaults to first mounted USB partition)"),
			}),
		},
		{
			Name:        "usb_storage_fake_test",
			Description: "Run a non-destructive temporary-file write/readback flash capacity honesty test (clamped strictly to 16 | 64 | 256 MB). Requires confirm_storage=true.",
			InputSchema: objSchema(map[string]any{
				"target":          strProp("Optional mount path or USB block device/partition (defaults to first mounted USB partition)"),
				"size_mb":         intProp("Probe size in MiB, clamped strictly to {16, 64, 256} (defaults to Settings.DefaultProbeSizeMB)"),
				"confirm_storage": boolProp("REQUIRED (must be true) to authorize writing and deleting a temporary probe file on mounted USB storage"),
			}, "confirm_storage"),
		},
	}
}

func captureSchemas() []ToolSchema {
	return []ToolSchema{
		{
			Name:        "usb_export_report",
			Description: "Export the current USB audit snapshot as sandboxed .usbjson or RFC 4180 .csv strictly inside ~/usb-studio/{captures,exports}/ (0600).",
			InputSchema: objSchema(map[string]any{
				"format": strProp("Export format: json | csv (default json)"),
				"name":   strProp("Optional sandboxed output filename (path traversal rejected)"),
			}),
		},
		{
			Name:        "usb_captures_manage",
			Description: "List, load, or delete sandboxed .usbjson captures under ~/usb-studio/captures/. Deletion requires confirm=true and rejects path traversal.",
			InputSchema: objSchema(map[string]any{
				"action":  strProp("Action: list | load | delete (default list)"),
				"name":    strProp("Exact sandboxed capture filename (required when action=load or delete)"),
				"confirm": boolProp("REQUIRED (must be true) when action is delete"),
			}),
		},
	}
}
