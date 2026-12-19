package ui

// tabHelpTable is the SSOT context-aware help registry for all 12 USB Studio screens.
var tabHelpTable = [tabCount]ScreenHelp{
	TabHome: {
		ScreenTitle: "USB STUDIO HOME",
		Summary: [2]string{
			"Live USB security verdict, 4 KPI cards & dI spark.",
			"Safety: HID Shield blocks untrusted BadUSB keys.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 SCAN", Desc: "Rescan USB topology & audit BadUSB rules", Softkey: true},
			{Key: "5 SHLD", Desc: "Toggle EVIOCGRAB HID Shield ON/OFF", Softkey: true},
			{Key: "6 TARE", Desc: "Zero live VBUS current & sag baseline", Softkey: true},
			{Key: "7 HELP", Desc: "Open context-aware Help for this screen", Softkey: true},
			{Key: "8 NEXT", Desc: "Switch to next tab (Tab / Left / Right)", Softkey: true},
			{Key: "Enter", Desc: "Open Smart Action Sheet quick menu"},
			{Key: "R", Desc: "Cycle deterministic SIM scene (--sim)"},
			{Key: "Esc", Desc: "Confirm exit USB Studio"},
		},
	},
	TabMissions: {
		ScreenTitle: "GUIDED MISSIONS (6)",
		Summary: [2]string{
			"Six 3-step workflows for USB X-Ray & defense.",
			"Pick a mission and press Enter/4 GO to jump.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 GO", Desc: "Jump straight to mission target tab", Softkey: true},
			{Key: "5 SCAN", Desc: "Rescan USB devices & update checklist", Softkey: true},
			{Key: "6 SHLD", Desc: "Toggle HID Shield quarantine ON/OFF", Softkey: true},
			{Key: "7 HELP", Desc: "Show mission workflow tips", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next USB Studio tab", Softkey: true},
			{Key: "Up/Dn", Desc: "Select guided mission #1..#6"},
			{Key: "Enter", Desc: "Launch selected mission target tab"},
		},
	},
	TabRadar: {
		ScreenTitle: "USB RADAR & BADUSB",
		Summary: [2]string{
			"Enumerated USB devices with Grade A-F & ML risk.",
			"Chips: MSC, HID-KB, RNDIS, CDC, MIDI, HUB.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 SCAN", Desc: "Rescan USB sysfs & re-run ThreatNet-1D", Softkey: true},
			{Key: "5 SHLD", Desc: "Toggle HID Shield BadUSB quarantine", Softkey: true},
			{Key: "6 TRST", Desc: "Add selected device to Known USB store", Softkey: true},
			{Key: "7 TREE", Desc: "Inspect binary USB Descriptor Tree", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
			{Key: "Up/Dn", Desc: "Select attached USB peripheral"},
			{Key: "Enter", Desc: "Open Radar Smart Action Sheet"},
		},
	},
	TabHID: {
		ScreenTitle: "HID SNIFFER & SHIELD",
		Summary: [2]string{
			"Monitors external USB keyboards/mice/gamepads.",
			"Internal Cardputer keyboard is NEVER touched.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 SHLD", Desc: "Toggle reversible EVIOCGRAB quarantine", Softkey: true},
			{Key: "5 CLR", Desc: "Clear IKI histogram & event buffer", Softkey: true},
			{Key: "6 MODE", Desc: "Filter stream: ALL / KEY / PAD", Softkey: true},
			{Key: "7 SAVE", Desc: "Export .usbjson forensic HID report", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
			{Key: "Enter", Desc: "Open HID Smart Action Sheet"},
			{Key: "Safety", Desc: "Red IKI bars (<25ms) = robotic Ducky!"},
		},
	},
	TabPower: {
		ScreenTitle: "POWER & CABLE X-RAY",
		Summary: [2]string{
			"Dual-trace V(mV) + dI(mA) scope & cable verdict.",
			"Detects CHARGE-ONLY cables & VBUS sag faults.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 TARE", Desc: "Zero baseline before plugging USB load", Softkey: true},
			{Key: "5 TEST", Desc: "Run immediate cable & VBUS X-Ray test", Softkey: true},
			{Key: "6 DUMP", Desc: "Save Black-Box ring buffer .usbjson", Softkey: true},
			{Key: "7 HELP", Desc: "Show cable & power safety tips", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
			{Key: "Enter", Desc: "Open Power Smart Action Sheet"},
			{Key: "Safety", Desc: "Unplug cables with SAG FAULT (<4.7V)"},
		},
	},
	TabStorage: {
		ScreenTitle: "FLASH X-RAY & PROBE",
		Summary: [2]string{
			"Read-only MBR/GPT/FS inspection & risk file scan.",
			"2-step confirm guards non-destructive flash test.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 SCAN", Desc: "Read-only FS, partition & risk scan", Softkey: true},
			{Key: "5 TEST", Desc: "2-step confirm -> Fake-Flash probe", Softkey: true},
			{Key: "6 SIZE", Desc: "Cycle probe size: 16 / 64 / 256 MB", Softkey: true},
			{Key: "7 MNT", Desc: "Explicit non-root partition mount", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
			{Key: "Esc", Desc: "Cancel armed probe or return Home"},
			{Key: "Safety", Desc: "Probe cleans .usb_studio_probe on exit"},
		},
	},
	TabSettings: {
		ScreenTitle: "SETTINGS & OPT-IN",
		Summary: [2]string{
			"Persisted atomically in ~/.config/usb-studio.",
			"MCP --mcp defaults OFF SAFE; HID Shield ON.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 TGL", Desc: "Toggle or cycle highlighted setting", Softkey: true},
			{Key: "5 PREV", Desc: "Step setting value backward", Softkey: true},
			{Key: "6 NEXT", Desc: "Step setting value forward", Softkey: true},
			{Key: "7 RSET", Desc: "Restore safe defaults (MCP OFF)", Softkey: true},
			{Key: "8 HOME", Desc: "Return to Home dashboard", Softkey: true},
			{Key: "Up/Dn", Desc: "Move cursor across settings rows"},
			{Key: "Enter", Desc: "Toggle selected option & save (0600)"},
		},
	},
	TabTree: {
		ScreenTitle: "BINARY DESCRIPTOR TREE",
		Summary: [2]string{
			"Parsed DEV->CFG->IAD->IF->HID->EP hierarchy.",
			"Includes raw descriptor length & SHA-256 hash.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 DEV", Desc: "Switch between attached USB devices", Softkey: true},
			{Key: "5 TOP", Desc: "Jump scroll back to Device descriptor", Softkey: true},
			{Key: "6 SCAN", Desc: "Rescan USB topology", Softkey: true},
			{Key: "7 HELP", Desc: "Show Descriptor Tree help", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
			{Key: "Up/Dn", Desc: "Scroll descriptor nodes & hex dump"},
		},
	},
	TabMIDI: {
		ScreenTitle: "USB-MIDI & SERIAL",
		Summary: [2]string{
			"Live USB-MIDI piano roll, CC bars & 24-PPQN BPM.",
			"Lists detected USB-Serial ttyUSB/ttyACM ports.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 SCAN", Desc: "Rescan USB MIDI & serial bridge ports", Softkey: true},
			{Key: "5 CLR", Desc: "Clear MIDI event history & BPM clock", Softkey: true},
			{Key: "6 EXP", Desc: "Export snapshot report (.usbjson)", Softkey: true},
			{Key: "7 HELP", Desc: "Show MIDI & Serial help", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
		},
	},
	TabWhitelist: {
		ScreenTitle: "KNOWN USB WHITELIST",
		Summary: [2]string{
			"Manage trusted EDC gear (VID:PID + hash/serial).",
			"Trusted devices lower false-positive risk grades.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 TRST", Desc: "Trust currently selected USB device", Softkey: true},
			{Key: "5 DEL", Desc: "Remove highlighted trusted entry", Softkey: true},
			{Key: "6 CLR", Desc: "2-step confirm -> clear all trusted", Softkey: true},
			{Key: "7 HELP", Desc: "Show Whitelist help", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
			{Key: "Up/Dn", Desc: "Select trusted device entry"},
		},
	},
	TabSaved: {
		ScreenTitle: "SAVED REPORTS & DUMPS",
		Summary: [2]string{
			"Browse sandboxed ~/usb-studio/captures/*.usbjson.",
			"Includes manual exports & Black-Box dumps.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 EXP", Desc: "Export live snapshot as .usbjson", Softkey: true},
			{Key: "5 VIEW", Desc: "Inspect highlighted capture summary", Softkey: true},
			{Key: "6 DEL", Desc: "2-step confirm -> delete capture", Softkey: true},
			{Key: "7 HELP", Desc: "Show Saved Reports help", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
			{Key: "Up/Dn", Desc: "Select capture file (newest first)"},
		},
	},
	TabAI: {
		ScreenTitle: "AI ADVISOR & 3 MODELS",
		Summary: [2]string{
			"Ranked USBAdvisor findings & jump-to-tab links.",
			"Shows D30 ThreatNet, D31 HIDBurst, D32 PowerAE.",
		},
		Keys: []HelpKeyHint{
			{Key: "4 JUMP", Desc: "Jump to finding's target screen", Softkey: true},
			{Key: "5 SCAN", Desc: "Rescan bus & refresh AI diagnostics", Softkey: true},
			{Key: "6 EXP", Desc: "Save AI diagnostic report (.usbjson)", Softkey: true},
			{Key: "7 HELP", Desc: "Show AI Advisor help", Softkey: true},
			{Key: "8 NEXT", Desc: "Advance to next tab", Softkey: true},
			{Key: "Up/Dn", Desc: "Select ranked USBAdvisor finding"},
			{Key: "Enter", Desc: "Jump to selected finding target tab"},
		},
	},
}
