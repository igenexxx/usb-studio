package usbparse

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// --- Synthetic USB descriptor builders (test fixtures) ---

func makeDeviceDesc(bcdUSB, vid, pid uint16, cls uint8) []byte {
	b := make([]byte, 18)
	b[0], b[1] = 18, DescTypeDevice
	binary.LittleEndian.PutUint16(b[2:4], bcdUSB)
	b[4], b[7] = cls, 64
	binary.LittleEndian.PutUint16(b[8:10], vid)
	binary.LittleEndian.PutUint16(b[10:12], pid)
	binary.LittleEndian.PutUint16(b[12:14], 0x0100)
	b[14], b[15], b[16], b[17] = 1, 2, 3, 1
	return b
}

func makeConfigDesc(numIfaces, maxPowerRaw uint8) []byte {
	b := make([]byte, 9)
	b[0], b[1] = 9, DescTypeConfig
	binary.LittleEndian.PutUint16(b[2:4], 64)
	b[4], b[5], b[7], b[8] = numIfaces, 1, 0x80, maxPowerRaw
	return b
}

func makeIADDesc(first, count, cls, sub, proto uint8) []byte {
	return []byte{8, DescTypeIAD, first, count, cls, sub, proto, 0}
}

func makeInterfaceDesc(num, eps, cls, sub, proto uint8) []byte {
	return []byte{9, DescTypeInterface, num, 0, eps, cls, sub, proto, 0}
}

func makeHIDDesc(reportLen uint16) []byte {
	b := []byte{9, DescTypeHID, 0x11, 0x01, 0, 1, 0x22, 0, 0}
	binary.LittleEndian.PutUint16(b[7:9], reportLen)
	return b
}

func makeEndpointDesc(addr, attr uint8, maxPkt uint16, interval uint8) []byte {
	b := []byte{7, DescTypeEndpoint, addr, attr, 0, 0, interval}
	binary.LittleEndian.PutUint16(b[4:6], maxPkt)
	return b
}

func concatBytes(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// --- 1. Descriptor Parser Tests ---

func TestParseDescriptors_ValidAndAdversarial(t *testing.T) {
	compositeBadUSB := concatBytes(
		makeDeviceDesc(0x0200, 0xF000, 0xFF01, 0xEF),
		makeConfigDesc(3, 50), // 100 mA
		makeIADDesc(0, 2, ClassMisc, 0x04, 0x01),
		makeInterfaceDesc(0, 1, ClassHID, 0x01, 0x01), // Boot KB
		makeHIDDesc(63),
		makeEndpointDesc(0x81, 0x03, 8, 10),
		makeInterfaceDesc(1, 2, ClassStorage, 0x06, 0x50), // MSC
		makeEndpointDesc(0x82, 0x02, 512, 0),
		makeEndpointDesc(0x02, 0x02, 512, 0),
		makeInterfaceDesc(2, 1, ClassCDC, 0x06, 0x00), // ECM
		[]byte{4, 0x99, 0xAA, 0xBB},                   // Unknown descriptor
	)
	usb3AudioMIDI := concatBytes(
		makeDeviceDesc(0x0300, 0x09E8, 0x0049, 0x00),
		makeConfigDesc(2, 50), // 50 * 8 = 400 mA for USB 3.0
		makeInterfaceDesc(0, 0, ClassAudio, 0x01, 0x00),
		makeInterfaceDesc(1, 2, ClassAudio, 0x03, 0x00),
		makeInterfaceDesc(2, 1, ClassHID, 0x01, 0x02), // Boot Mouse
		makeInterfaceDesc(3, 1, ClassCDC, 0x02, 0x01), // CDC ACM
		makeInterfaceDesc(4, 1, ClassHub, 0x00, 0x00), // Hub
	)

	cases := []struct {
		name      string
		raw       []byte
		wantErr   error
		wantTrunc bool
		check     func(t *testing.T, tr DescriptorTree)
	}{
		{
			name:    "empty buffer returns ErrEmptyDescriptors",
			raw:     nil,
			wantErr: ErrEmptyDescriptors,
		},
		{
			name: "composite BadUSB with IAD+HID+MSC+ECM+unknown",
			raw:  compositeBadUSB,
			check: func(t *testing.T, tr DescriptorTree) {
				if !tr.HasDevice || tr.Device.VendorID != 0xF000 || tr.Device.ProductID != 0xFF01 {
					t.Fatalf("unexpected device: %+v", tr.Device)
				}
				if !tr.HasHIDKeyboard || !tr.HasMassStorage || !tr.HasNetworkTap || tr.HIDBootCount != 1 {
					t.Fatalf("unexpected caps: %+v", tr.DescriptorCaps)
				}
				if tr.MaxDeclaredMA != 100 || tr.UnknownCount != 1 || len(tr.DescriptorHash) != 64 {
					t.Fatalf("unexpected metadata: mA=%d unk=%d hashLen=%d", tr.MaxDeclaredMA, tr.UnknownCount, len(tr.DescriptorHash))
				}
				if len(tr.Endpoints) != 3 || !tr.Endpoints[0].IsIn() || tr.Endpoints[0].Number() != 1 || tr.Endpoints[0].TransferType() != "Interrupt" {
					t.Fatalf("unexpected endpoint[0]: %+v", tr.Endpoints[0])
				}
				if tr.Endpoints[1].TransferType() != "Bulk" || tr.Endpoints[2].IsIn() {
					t.Fatalf("unexpected bulk endpoints: %+v", tr.Endpoints[1:])
				}
				if len(tr.HIDs) != 1 || tr.HIDs[0].ReportDescLen != 63 {
					t.Fatalf("unexpected HID desc: %+v", tr.HIDs)
				}
				if len(tr.InterfaceClasses) != 3 {
					t.Fatalf("expected 3 unique interface classes, got %v", tr.InterfaceClasses)
				}
			},
		},
		{
			name: "USB 3.0 8mA scaling + Audio + MIDI + Mouse + Serial + Hub",
			raw:  usb3AudioMIDI,
			check: func(t *testing.T, tr DescriptorTree) {
				if tr.MaxDeclaredMA != 400 {
					t.Fatalf("USB3 MaxDeclaredMA = %d, want 400", tr.MaxDeclaredMA)
				}
				if !tr.HasAudio || !tr.HasMIDI || !tr.HasHIDMouse || !tr.HasSerial || !tr.HasHub {
					t.Fatalf("missing caps: %+v", tr.DescriptorCaps)
				}
			},
		},
		{
			name:      "zero-length descriptor terminates safely without infinite loop",
			raw:       append(makeDeviceDesc(0x0200, 0x046D, 0xC52B, 0), 0x00, 0x02, 0x00),
			wantTrunc: true,
			check: func(t *testing.T, tr DescriptorTree) {
				if !tr.HasDevice {
					t.Fatal("device descriptor before corrupt byte should still parse")
				}
			},
		},
		{
			name:      "length=1 descriptor terminates safely",
			raw:       []byte{1, DescTypeDevice},
			wantTrunc: true,
		},
		{
			name:      "single trailing byte sets Truncated",
			raw:       []byte{0xFF},
			wantTrunc: true,
		},
		{
			name:      "oversized bLength past EOF sets Truncated",
			raw:       []byte{50, DescTypeConfig, 1, 2, 3},
			wantTrunc: true,
		},
		{
			name:      "undersized known descriptor types set Truncated without panic",
			raw:       []byte{4, DescTypeDevice, 0, 0, 4, DescTypeConfig, 0, 0, 4, DescTypeInterface, 0, 0, 4, DescTypeEndpoint, 0, 0, 4, DescTypeIAD, 0, 0, 4, DescTypeHID, 0, 0},
			wantTrunc: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseDescriptors(tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got.Truncated != tc.wantTrunc {
				t.Fatalf("Truncated = %v, want %v", got.Truncated, tc.wantTrunc)
			}
			if tc.check != nil {
				tc.check(t, got)
			}
		})
	}
}

func TestUSBClassNameAndShortTag(t *testing.T) {
	cases := []struct {
		cls, sub, proto uint8
		wantTag         string
		wantNameSub     string
	}{
		{ClassHID, 0x01, 0x01, "HID-KB", "Keyboard"},
		{ClassHID, 0x01, 0x02, "HID-MS", "Mouse"},
		{ClassHID, 0x00, 0x00, "HID", "Generic"},
		{ClassStorage, 0x06, 0x50, "MSC", "Mass Storage"},
		{ClassCDC, 0x02, 0xFF, "RNDIS", "RNDIS"},
		{ClassWireless, 0x01, 0x03, "RNDIS", "RNDIS"},
		{ClassMisc, 0x04, 0x01, "RNDIS", "RNDIS"},
		{ClassCDC, 0x06, 0x00, "ECM", "ECM"},
		{ClassCDC, 0x0D, 0x00, "NCM", "NCM"},
		{ClassCDC, 0x02, 0x01, "CDC", "ACM"},
		{ClassCDC, 0x09, 0x00, "CDC", "Communications"},
		{ClassAudio, 0x03, 0x00, "MIDI", "MIDI"},
		{ClassAudio, 0x01, 0x00, "AUD", "Audio"},
		{ClassHub, 0x00, 0x00, "HUB", "Hub"},
		{ClassVideo, 0x01, 0x00, "VID", "Video"},
		{ClassAppSpec, 0x01, 0x01, "DFU", "DFU"},
		{ClassAppSpec, 0x02, 0x00, "APP", "Application"},
		{ClassVendorSpec, 0x00, 0x00, "VND", "Vendor"},
		{0x99, 0x00, 0x00, "UNK", "Unknown"},
	}
	for _, tc := range cases {
		tag := InterfaceShortTag(tc.cls, tc.sub, tc.proto)
		name := USBClassName(tc.cls, tc.sub, tc.proto)
		if tag != tc.wantTag {
			t.Errorf("InterfaceShortTag(%02x,%02x,%02x) = %q, want %q", tc.cls, tc.sub, tc.proto, tag, tc.wantTag)
		}
		if !strings.Contains(name, tc.wantNameSub) {
			t.Errorf("USBClassName(%02x,%02x,%02x) = %q, want substring %q", tc.cls, tc.sub, tc.proto, name, tc.wantNameSub)
		}
	}
	// Endpoint TransferType coverage for all 4 transfer types.
	for attr, want := range [4]string{"Control", "Isochronous", "Bulk", "Interrupt"} {
		if got := (EndpointDescriptor{Attributes: uint8(attr)}).TransferType(); got != want {
			t.Errorf("TransferType(%d) = %q, want %q", attr, got, want)
		}
	}
}

// --- 2. Vendor DB Tests ---

func TestVendorDB_CoverageAndLookups(t *testing.T) {
	if n := DefaultVendorDB.VendorCount(); n < 150 {
		t.Fatalf("VendorCount = %d, want >= 150", n)
	}
	if n := DefaultVendorDB.SignatureCount(); n < 50 {
		t.Fatalf("SignatureCount = %d, want >= 50", n)
	}
	var nilDB *USBVendorDB
	if nilDB.LookupVendor(0x046D) != "" {
		t.Fatal("nil DB LookupVendor should return empty")
	}
	if _, ok := nilDB.LookupSignature(0x046D, 0xC52B); ok {
		t.Fatal("nil DB LookupSignature should return false")
	}

	sigs := []struct {
		vid, pid uint16
		wantCat  string
		wantSub  string
	}{
		{0x03EB, 0x2401, "offensive", "Rubber Ducky"},
		{0xF000, 0xFF01, "offensive", "Bash Bunny"},
		{0xD3C0, 0x1234, "offensive", "O.MG"}, // Wildcard VID match
		{0x0483, 0x5740, "programmable", "Flipper Zero"},
		{0x16D0, 0x0753, "offensive", "Digispark"},
		{0x16C0, 0x0482, "programmable", "Teensy"},
		{0x2341, 0x8036, "programmable", "Leonardo"},
		{0x2341, 0x8037, "programmable", "Micro"},
		{0x2E8A, 0x9999, "programmable", "RP2040"}, // Wildcard
		{0x303A, 0x1001, "programmable", "ESP32-S3"},
		{0x03EB, 0x2FF4, "programmable", "DFU"},
		{0x046D, 0xC52B, "hid", "Logitech"},
		{0x1050, 0x0407, "security_key", "YubiKey"},
		{0x0781, 0x5581, "storage", "SanDisk"},
		{0x0403, 0x6001, "serial", "FTDI"},
		{0x10C4, 0xEA60, "serial", "CP2102"},
		{0x1A86, 0x7523, "serial", "CH340"},
		{0x054C, 0x0CE6, "gamepad", "DualSense"},
		{0x045E, 0x0B12, "gamepad", "Xbox"},
		{0x2DC8, 0x6003, "gamepad", "8BitDo"},
		{0x09E8, 0x0049, "midi", "Akai"},
		{0x0BDA, 0x8153, "network", "Realtek"},
		{0x0B95, 0x1790, "network", "ASIX"},
	}
	for _, tc := range sigs {
		sig, ok := LookupSignature(tc.vid, tc.pid)
		if !ok {
			t.Errorf("LookupSignature(%04x:%04x) not found", tc.vid, tc.pid)
			continue
		}
		if sig.Category != tc.wantCat || !strings.Contains(sig.Name, tc.wantSub) {
			t.Errorf("sig(%04x:%04x) = %+v, want cat=%s sub=%s", tc.vid, tc.pid, sig, tc.wantCat, tc.wantSub)
		}
		if LookupVendor(tc.vid) == "" {
			t.Errorf("LookupVendor(%04x) empty", tc.vid)
		}
	}
}

// --- 3. BadUSB Audit Tests ---

func TestAuditUSBDevice_Scenarios(t *testing.T) {
	mustParse := func(raw []byte) DescriptorTree {
		t.Helper()
		tr, err := ParseDescriptors(raw)
		if err != nil {
			t.Fatalf("ParseDescriptors: %v", err)
		}
		return tr
	}

	benignLogitech := USBDeviceInfo{
		Descriptors: mustParse(concatBytes(
			makeDeviceDesc(0x0200, 0x046D, 0xC31C, 0),
			makeConfigDesc(1, 50),
			makeInterfaceDesc(0, 1, ClassHID, 0x01, 0x01),
		)),
		Manufacturer:    "Logitech, Inc.",
		SpeedMbps:       1.5,
		MeasuredDeltaMA: 85,
	}

	benignRealtekNIC := USBDeviceInfo{
		Descriptors: mustParse(concatBytes(
			makeDeviceDesc(0x0300, 0x0BDA, 0x8153, 0),
			makeConfigDesc(1, 20),
			makeInterfaceDesc(0, 2, ClassCDC, 0x06, 0x00),
		)),
		Manufacturer: "Realtek",
		SpeedMbps:    5000,
	}

	bashBunnyImplant := USBDeviceInfo{
		Descriptors: mustParse(concatBytes(
			makeDeviceDesc(0x0200, 0xF000, 0xFF01, 0xEF),
			makeConfigDesc(3, 50), // 100 mA declared
			makeInterfaceDesc(0, 1, ClassHID, 0x01, 0x01),
			makeInterfaceDesc(1, 1, ClassHID, 0x01, 0x02),
			makeInterfaceDesc(2, 2, ClassStorage, 0x06, 0x50),
			makeInterfaceDesc(3, 1, ClassCDC, 0x02, 0xFF), // RNDIS
		)),
		Manufacturer:    "Apple Inc.", // Spoofed brand!
		SpeedMbps:       480,          // High-speed HID keyboard anomaly!
		MeasuredDeltaMA: 420,          // Power lie (> 250 mA)!
	}

	unknownVIDKeyboard := USBDeviceInfo{
		Descriptors: mustParse(concatBytes(
			makeDeviceDesc(0x0200, 0xBEEF, 0x1337, 0),
			makeConfigDesc(1, 0), // 0 mA declared
			makeInterfaceDesc(0, 1, ClassHID, 0x01, 0x01),
		)),
		SpeedMbps:       12,
		MeasuredDeltaMA: 260, // Power lie on 0 mA declared
	}

	cases := []struct {
		name       string
		dev        USBDeviceInfo
		trusted    bool
		wantGrade  string
		wantShield bool
		wantFlags  uint32
	}{
		{"clean Logitech keyboard", benignLogitech, false, "A", false, 0},
		{"clean Realtek Ethernet NIC not flagged as covert tap", benignRealtekNIC, false, "A", false, 0},
		{
			name:       "Bash Bunny triggers composite + tap + VID + mismatch + power + multi-HID + HS-HID",
			dev:        bashBunnyImplant,
			trusted:    false,
			wantGrade:  "F",
			wantShield: true,
			wantFlags: FlagCompositeStorageHID | FlagCovertNetworkTap | FlagProgrammableBadUSBVID |
				FlagVendorStringMismatch | FlagPowerLie | FlagMultiHIDBoot | FlagHighSpeedHIDAnomaly,
		},
		{
			name:       "trusted Bash Bunny suppresses shield and lowers score",
			dev:        bashBunnyImplant,
			trusted:    true,
			wantGrade:  "B",
			wantShield: false,
			wantFlags: FlagCompositeStorageHID | FlagCovertNetworkTap | FlagProgrammableBadUSBVID |
				FlagVendorStringMismatch | FlagPowerLie | FlagMultiHIDBoot | FlagHighSpeedHIDAnomaly,
		},
		{
			name:       "unknown VID HID keyboard with power lie shields",
			dev:        unknownVIDKeyboard,
			trusted:    false,
			wantGrade:  "C",
			wantShield: true,
			wantFlags:  FlagUnknownVendorHID | FlagPowerLie,
		},
		{
			name:       "trusted benign device has clean trusted summary",
			dev:        benignLogitech,
			trusted:    true,
			wantGrade:  "A",
			wantShield: false,
			wantFlags:  0,
		},
		{
			name: "programmable ESP32-S3 serial only scores Grade B without shield",
			dev: USBDeviceInfo{
				Descriptors: mustParse(concatBytes(
					makeDeviceDesc(0x0200, 0x303A, 0x1001, 0),
					makeConfigDesc(1, 50),
					makeInterfaceDesc(0, 2, ClassCDC, 0x02, 0x01),
				)),
				Manufacturer: "Espressif",
				SpeedMbps:    12,
			},
			trusted:    false,
			wantGrade:  "B",
			wantShield: false,
			wantFlags:  FlagProgrammableBadUSBVID,
		},
		{
			name: "programmable Flipper Zero HID keyboard scores Grade C and shields",
			dev: USBDeviceInfo{
				Descriptors: mustParse(concatBytes(
					makeDeviceDesc(0x0200, 0x0483, 0x5740, 0),
					makeConfigDesc(1, 50),
					makeInterfaceDesc(0, 1, ClassHID, 0x01, 0x01),
				)),
				Manufacturer: "Flipper Devices",
				SpeedMbps:    12,
			},
			trusted:    false,
			wantGrade:  "C",
			wantShield: true,
			wantFlags:  FlagProgrammableBadUSBVID,
		},
		{
			name: "programmable Digispark bootloader without HID scores Grade C and shields",
			dev: USBDeviceInfo{
				Descriptors: mustParse(concatBytes(
					makeDeviceDesc(0x0110, 0x16D0, 0x0753, 0xFF),
					makeConfigDesc(1, 50),
					makeInterfaceDesc(0, 0, ClassVendorSpec, 0, 0),
				)),
				Manufacturer: "Mystery Maker",
				SpeedMbps:    1.5,
			},
			trusted:    false,
			wantGrade:  "D",
			wantShield: true,
			wantFlags:  FlagProgrammableBadUSBVID | FlagVendorStringMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AuditUSBDevice(tc.dev, tc.trusted)
			if got.Grade != tc.wantGrade {
				t.Errorf("Grade = %q, want %q (score=%d flags=%#x)", got.Grade, tc.wantGrade, got.RiskScore, got.Flags)
			}
			if got.ShouldShield != tc.wantShield {
				t.Errorf("ShouldShield = %v, want %v", got.ShouldShield, tc.wantShield)
			}
			if got.Flags != tc.wantFlags {
				t.Errorf("Flags = %#x, want %#x", got.Flags, tc.wantFlags)
			}
			if tc.wantFlags != 0 && len(got.Findings) == 0 {
				t.Error("expected non-empty Findings when Flags != 0")
			}
			if got.Summary == "" {
				t.Error("Summary must never be empty")
			}
		})
	}
}

// --- 4. HID Burst Tracker Tests ---

func TestHIDBurstTracker_RoboticVsHumanAndChords(t *testing.T) {
	var tr HIDBurstTracker

	// Test suspicious chords: GUI+R, CTRL+ALT+T, ALT+F2, GUI+SPACE.
	chordSeq := []struct {
		modCode uint16
		mod2    uint16
		keyCode uint16
		want    string
	}{
		{125, 0, 19, "GUI+R"},
		{29, 56, 20, "CTRL+ALT+T"},
		{56, 0, 60, "ALT+F2"},
		{125, 0, 57, "GUI+SPACE"},
	}
	ts := int64(1_000_000)
	for _, c := range chordSeq {
		tr.Reset()
		tr.Observe(HIDEvent{TimestampUs: ts, Type: EvKey, Code: c.modCode, Value: 1})
		if c.mod2 != 0 {
			tr.Observe(HIDEvent{TimestampUs: ts + 5000, Type: EvKey, Code: c.mod2, Value: 1})
		}
		m := tr.Observe(HIDEvent{TimestampUs: ts + 10000, Type: EvKey, Code: c.keyCode, Value: 1})
		if m.SuspiciousChord != c.want {
			t.Errorf("chord got %q, want %q", m.SuspiciousChord, c.want)
		}
		// Release modifiers and confirm ChordFlags clears.
		tr.Observe(HIDEvent{TimestampUs: ts + 20000, Type: EvKey, Code: c.modCode, Value: 0})
		if c.mod2 != 0 {
			tr.Observe(HIDEvent{TimestampUs: ts + 21000, Type: EvKey, Code: c.mod2, Value: 0})
		}
		if m2 := tr.Observe(HIDEvent{TimestampUs: ts + 22000, Type: EvSyn}); m2.ChordFlags != 0 {
			t.Errorf("ChordFlags = %#x after release, want 0", m2.ChordFlags)
		}
	}

	// Simulate human typing (120..260 ms variable IKI) -> NOT robotic.
	tr.Reset()
	humanDelays := []int64{150_000, 210_000, 130_000, 260_000, 175_000, 240_000, 145_000, 195_000}
	ts = 1_000_000
	var last HIDBurstMetrics
	for i, d := range humanDelays {
		ts += d
		last = tr.Observe(HIDEvent{TimestampUs: ts, Type: EvKey, Code: uint16(30 + (i % 8)), Value: 1})
	}
	if last.IsRoboticBurst {
		t.Fatalf("human typing flagged robotic: mean=%.1f cv=%.2f", last.MeanIKIMs, last.CV)
	}

	// Idle pause (5 s) followed by BadUSB burst (12 ms metronomic IKI) -> MUST detect robotic!
	ts += 5_000_000
	// Shift + 'a' -> 'A', then 'b', 'c', backspace, enter, plus rapid burst.
	tr.Observe(HIDEvent{TimestampUs: ts, Type: EvKey, Code: 42, Value: 1})
	tr.Observe(HIDEvent{TimestampUs: ts + 5_000, Type: EvKey, Code: 30, Value: 1}) // 'A'
	tr.Observe(HIDEvent{TimestampUs: ts + 10_000, Type: EvKey, Code: 42, Value: 0})
	tr.Observe(HIDEvent{TimestampUs: ts + 15_000, Type: EvKey, Code: 14, Value: 1}) // BKSP
	for i := range 12 {
		ts += 12_000 // 12 ms
		last = tr.Observe(HIDEvent{TimestampUs: ts, Type: EvKey, Code: uint16(16 + (i % 10)), Value: 1})
	}
	if !last.IsRoboticBurst {
		t.Fatalf("BadUSB 12ms burst not flagged robotic: mean=%.1f cv=%.3f wpm=%.1f", last.MeanIKIMs, last.CV, last.BurstWPM)
	}
	if last.PreviewASCII == "" || last.LastKeyName == "" {
		t.Fatalf("expected non-empty preview and LastKeyName: %+v", last)
	}

	// Pointer, wheel, gamepad axes & buttons (including release + preview ring overflow >48 chars).
	for i := range 60 {
		ts += 15_000
		tr.Observe(HIDEvent{TimestampUs: ts, Type: EvKey, Code: uint16(30 + (i % 8)), Value: 1})
	}
	tr.Observe(HIDEvent{Type: EvRel, Code: RelX, Value: 15})
	tr.Observe(HIDEvent{Type: EvRel, Code: RelY, Value: -8})
	tr.Observe(HIDEvent{Type: EvRel, Code: RelWheel, Value: 2})
	tr.Observe(HIDEvent{Type: EvAbs, Code: 0, Value: 1024})
	tr.Observe(HIDEvent{Type: EvKey, Code: 0x110, Value: 1})      // BTN_LEFT
	tr.Observe(HIDEvent{Type: EvKey, Code: 0x111, Value: 1})      // BTN_RIGHT
	tr.Observe(HIDEvent{Type: EvKey, Code: 0x111, Value: 0})      // release BTN_RIGHT
	m := tr.Observe(HIDEvent{Type: EvKey, Code: 0x130, Value: 1}) // BTN_SOUTH
	if m.RelX != 15 || m.RelY != -8 || m.Wheel != 2 || m.GamepadAxes[0] != 1024 {
		t.Fatalf("unexpected pointer/gamepad metrics: %+v", m)
	}
	if m.ButtonsMask != ((1 << 0) | (1 << 16)) {
		t.Fatalf("ButtonsMask = %#x, want bit0|bit16", m.ButtonsMask)
	}
	if len(m.PreviewASCII) != hidPreviewCap {
		t.Fatalf("PreviewASCII len = %d, want capped %d", len(m.PreviewASCII), hidPreviewCap)
	}

	// RecentWindow feature tensor bounds check.
	var win [4 * 32]float32
	tr.RecentWindow(&win)
	nonZero := false
	for _, v := range win {
		if v < 0 || v > 1 || math.IsNaN(float64(v)) {
			t.Fatalf("RecentWindow feature out of [0,1]: %v", v)
		}
		if v > 0 {
			nonZero = true
		}
	}
	if !nonZero {
		t.Fatal("RecentWindow produced all zeros after events")
	}

	// Unknown keycode fallback.
	if name, ascii := KeyCodeName(999); name != "KEY_UNK" || ascii != 0 {
		t.Fatalf("KeyCodeName(999) = (%q, %d)", name, ascii)
	}
}

// --- 5. MIDI Parser Tests ---

func TestMIDIParser_StreamRunningStatusRealtimeAndBPM(t *testing.T) {
	var p MIDIParser
	if MIDINoteName(60) != "C4" || MIDINoteName(69) != "A4" || MIDINoteName(0) != "C-1" || MIDINoteName(127) != "G9" {
		t.Fatalf("unexpected note names: %s %s %s %s", MIDINoteName(60), MIDINoteName(69), MIDINoteName(0), MIDINoteName(127))
	}

	// Interleave realtime 0xF8 inside a running-status NoteOn + NoteOn vel=0 (NoteOff) + CC + PitchBend + ProgChange + SysEx.
	stream := []byte{
		0x40,                // orphan data before any status -> ignored
		0x90, 60, 0xF8, 100, // CH1 NoteOn C4 v100 with interleaved Clock!
		64, 0, // Running status -> NoteOn vel=0 => NoteOff E4
		0xB1, 74, 64, // CH2 CC#74=64
		0xC0, 5, // CH1 ProgChange 5
		0xD0, 80, // CH1 Aftertouch 80
		0xE0, 0x00, 0x60, // CH1 PitchBend +4096
		0xE0, 0x00, 0x20, // CH1 PitchBend -4096
		0xA0, 60, 90, // CH1 PolyAT
		0x80, 60, 0, // CH1 explicit NoteOff
		0xF1, 0x01, // MTC quarter frame (System Common, clears running status)
		0xF2, 0x00, 0x01, // Song Position Pointer (2 data bytes)
		0xF3, 0x02, // Song Select (1 data byte)
		0xF7,                   // Stray SysEx End ignored
		0xF0, 0x7E, 0x7F, 0xF7, // SysEx (2 payload bytes)
		0xFA, 0xFB, 0xFC, 0xFE, 0xFF, // Start, Continue, Stop, ActiveSense, Reset
	}
	var gotKinds []string
	n := p.FeedSlice(stream, func(ev MIDIEvent) {
		gotKinds = append(gotKinds, ev.Kind)
		if ev.Summary == "" {
			t.Errorf("empty Summary for event %+v", ev)
		}
	})
	wantKinds := []string{
		"Clock", "NoteOn", "NoteOff", "CC", "ProgChange", "Aftertouch",
		"PitchBend", "PitchBend", "PolyAT", "NoteOff", "SysEx", "Start", "Continue", "Stop", "ActiveSense", "Reset",
	}
	if n != len(wantKinds) || !slices.Equal(gotKinds, wantKinds) {
		t.Fatalf("got kinds %v (n=%d), want %v", gotKinds, n, wantKinds)
	}

	// Deterministic 120 BPM clock test: 120 BPM => 500,000 us / beat => 20,833.33 us / tick (24 PPQN).
	p.Reset()
	if p.BPM() != 0 {
		t.Fatalf("empty BPM = %v, want 0", p.BPM())
	}
	for i := range 25 {
		p.FeedAt(MIDIStatusClock, int64(1_000_000+i*20_833))
	}
	bpm := p.BPM()
	if bpm < 119.5 || bpm > 120.5 {
		t.Fatalf("BPM = %.2f, want ~120.0", bpm)
	}
}

// --- 6. Storage / Partition / Filesystem / Udev / Risk Scan Tests ---

func TestStorageFS_MBR_GPT_Superblocks_Udev_RiskFiles(t *testing.T) {
	// MBR valid & invalid.
	lba0 := make([]byte, 512)
	lba0[510], lba0[511] = 0x55, 0xAA
	lba0[446] = 0x80 // bootable
	lba0[446+4] = 0x0C
	binary.LittleEndian.PutUint32(lba0[446+8:446+12], 2048)
	binary.LittleEndian.PutUint32(lba0[446+12:446+16], 100000)
	parts, ok := ParseMBR(lba0)
	if !ok || len(parts) != 1 || !parts[0].Bootable || parts[0].TypeName != "FAT32 LBA" || parts[0].SizeBytes != 100000*512 {
		t.Fatalf("ParseMBR failed: ok=%v parts=%+v", ok, parts)
	}
	if _, ok := ParseMBR(make([]byte, 100)); ok {
		t.Fatal("short buffer should fail ParseMBR")
	}
	// Raw FAT32 VBR with 55 AA signature and empty partition table should not be mistaken for MBR.
	rawVBR := make([]byte, 512)
	rawVBR[510], rawVBR[511] = 0x55, 0xAA
	copy(rawVBR[82:90], "FAT32   ")
	if _, ok := ParseMBR(rawVBR); ok {
		t.Fatal("raw FAT32 VBR should return false from ParseMBR")
	}
	// Unknown MBR type code formatting.
	lba0[446+4] = 0x42
	if p2, ok := ParseMBR(lba0); !ok || p2[0].TypeName != "MBR 0x42" {
		t.Fatalf("unknown MBR type got %+v", p2)
	}

	// GPT valid & invalid.
	lba1 := make([]byte, 512)
	copy(lba1[0:8], "EFI PART")
	binary.LittleEndian.PutUint32(lba1[12:16], 92)
	binary.LittleEndian.PutUint64(lba1[48:56], 1_000_000)
	binary.LittleEndian.PutUint32(lba1[80:84], 4)
	binary.LittleEndian.PutUint32(lba1[84:88], 128)
	entries := make([]byte, 4*128)
	// Microsoft Basic Data GUID in UEFI mixed-endian: ebd0a0a2-b9e5-4433-87c0-68b6b72699c7
	msGUID := []byte{0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7}
	copy(entries[0:16], msGUID)
	binary.LittleEndian.PutUint64(entries[32:40], 2048)
	binary.LittleEndian.PutUint64(entries[40:48], 4095)
	// UTF-16LE name "USB_DATA"
	for i, r := range "USB_DATA" {
		binary.LittleEndian.PutUint16(entries[56+i*2:58+i*2], uint16(r))
	}
	gpt, ok := ParseGPT(lba1, entries)
	if !ok || gpt.TableType != "GPT" || len(gpt.Partitions) != 1 || gpt.Partitions[0].Name != "USB_DATA" || gpt.Partitions[0].TypeName != "Microsoft Basic Data" {
		t.Fatalf("ParseGPT failed: ok=%v rep=%+v", ok, gpt)
	}
	if _, ok := ParseGPT(make([]byte, 16), nil); ok {
		t.Fatal("invalid GPT header should fail")
	}

	// Superblocks: FAT32, exFAT, NTFS, ext4, UNKNOWN.
	fat32 := make([]byte, 512)
	copy(fat32[82:90], "FAT32   ")
	copy(fat32[71:82], "CARDPUTER  ")
	if fs, lbl := DetectFSSuperblock(fat32, nil); fs != "FAT32" || lbl != "CARDPUTER" {
		t.Fatalf("FAT32 got (%q, %q)", fs, lbl)
	}
	exfat := make([]byte, 512)
	copy(exfat[3:11], "EXFAT   ")
	if fs, _ := DetectFSSuperblock(exfat, nil); fs != "exFAT" {
		t.Fatalf("exFAT got %q", fs)
	}
	ntfs := make([]byte, 512)
	copy(ntfs[3:11], "NTFS    ")
	if fs, _ := DetectFSSuperblock(ntfs, nil); fs != "NTFS" {
		t.Fatalf("NTFS got %q", fs)
	}
	ext4 := make([]byte, 1024)
	binary.LittleEndian.PutUint16(ext4[56:58], 0xEF53)
	copy(ext4[120:136], "LINUX_ROOT\x00")
	if fs, lbl := DetectFSSuperblock(nil, ext4); fs != "ext4" || lbl != "LINUX_ROOT" {
		t.Fatalf("ext4 got (%q, %q)", fs, lbl)
	}
	// Full 2048-byte boot buffer containing ext4 superblock at offset 1024.
	ext4InBoot := make([]byte, 2048)
	binary.LittleEndian.PutUint16(ext4InBoot[1024+56:1024+58], 0xEF53)
	copy(ext4InBoot[1024+120:1024+136], "BOOT_EXT4\x00")
	if fs, lbl := DetectFSSuperblock(ext4InBoot, nil); fs != "ext4" || lbl != "BOOT_EXT4" {
		t.Fatalf("ext4 in boot got (%q, %q)", fs, lbl)
	}
	// FAT16 with NO NAME label and FAT12.
	fat16 := make([]byte, 512)
	copy(fat16[54:59], "FAT16")
	copy(fat16[43:54], "NO NAME    ")
	if fs, lbl := DetectFSSuperblock(fat16, nil); fs != "FAT16" || lbl != "" {
		t.Fatalf("FAT16 got (%q, %q)", fs, lbl)
	}
	fat12 := make([]byte, 512)
	copy(fat12[54:59], "FAT12")
	copy(fat12[43:54], "FLOPPY     ")
	if fs, lbl := DetectFSSuperblock(fat12, nil); fs != "FAT12" || lbl != "FLOPPY" {
		t.Fatalf("FAT12 got (%q, %q)", fs, lbl)
	}
	if fs, _ := DetectFSSuperblock(nil, nil); fs != "UNKNOWN" {
		t.Fatalf("empty got %q", fs)
	}

	// Udev parsing with \x20 escape.
	udev := ParseUdevBlockData("N:sda1\nE:DEVNAME=/dev/sda1\nE:ID_FS_TYPE=vfat\nE:ID_FS_LABEL_ENC=MY\\x20USB\nE:ID_FS_UUID=1234-ABCD\nE:ID_PART_TABLE_TYPE=dos\nE:ID_VENDOR=SanDisk\nE:ID_MODEL=Ultra\nE:ID_SERIAL_SHORT=SN42\nE:ID_BUS=usb\n")
	if udev.FSType != "vfat" || udev.Label != "MY USB" || udev.Serial != "SN42" || udev.Bus != "usb" {
		t.Fatalf("ParseUdevBlockData got %+v", udev)
	}

	// Read-only mounted risk file scanner.
	dir := t.TempDir()
	mustWrite := func(rel string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"AUTORUN.INF", "notes.txt", "invoice.pdf.exe", "doc.pdf.cmd", "sub/run.ps1", "sub/link.lnk", "sub/drop.vbs", "sub/clean.jpg"} {
		mustWrite(f)
	}
	// Create symlink loop to prove scanner ignores symlinks safely.
	_ = os.Symlink(dir, filepath.Join(dir, "loop_link"))

	risks, err := ScanMountedRiskFiles(dir, 500)
	if err != nil {
		t.Fatalf("ScanMountedRiskFiles: %v", err)
	}
	wantRisks := []string{"AUTORUN.INF", "doc.pdf.cmd", "invoice.pdf.exe", "sub/drop.vbs", "sub/link.lnk", "sub/run.ps1"}
	if !slices.Equal(risks, wantRisks) {
		t.Fatalf("risks = %v, want %v", risks, wantRisks)
	}
	if _, err := ScanMountedRiskFiles(filepath.Join(dir, "missing"), 10); !errors.Is(err, ErrInvalidMountDir) {
		t.Fatalf("missing dir err = %v, want ErrInvalidMountDir", err)
	}
}

// --- 7. Flash Honesty Probe Tests (Genuine, Wrap-Around, Black-Hole, Bitflip, Cancel) ---

func TestRunFlashHonestyProbe_AllVerdictsAndCleanup(t *testing.T) {
	t.Run("genuine flash passes and removes probe directory", func(t *testing.T) {
		dir := t.TempDir()
		rep, err := RunFlashHonestyProbe(context.Background(), FlashProbeOptions{
			MountDir: dir, TotalMB: 1, ChunkSize: 256 << 10,
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if rep.Verdict != VerdictGenuine || rep.CorruptBlockIdx != -1 || rep.VerifiedMB < 1 {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if _, err := os.Stat(filepath.Join(dir, probeDirName)); !os.IsNotExist(err) {
			t.Fatalf("probe directory was not cleaned up: %v", err)
		}
	})

	t.Run("simulated wrap-around alias detects FAKE_WRAPAROUND", func(t *testing.T) {
		dir := t.TempDir()
		rep, err := RunFlashHonestyProbe(context.Background(), FlashProbeOptions{
			MountDir: dir, TotalMB: 1, ChunkSize: 256 << 10, // 4 blocks: 0..3
			ProgressFn: func(phase string, doneMB, totalMB int) {
				if phase == "verify" && doneMB == 0 {
					// Simulate controller overwriting block 0 with block 3!
					b3, err := os.ReadFile(filepath.Join(dir, probeDirName, "blk_0003.bin"))
					if err != nil {
						t.Errorf("read blk_0003: %v", err)
						return
					}
					_ = os.WriteFile(filepath.Join(dir, probeDirName, "blk_0000.bin"), b3, 0o600)
				}
			},
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if rep.Verdict != VerdictFakeWraparound || rep.CorruptBlockIdx != 0 {
			t.Fatalf("got %+v, want FAKE_WRAPAROUND at block 0", rep)
		}
		if _, err := os.Stat(filepath.Join(dir, probeDirName)); !os.IsNotExist(err) {
			t.Fatal("probe dir must be removed after FAKE_WRAPAROUND")
		}
	})

	t.Run("simulated zeroed black-hole detects FAKE_BLACKHOLE", func(t *testing.T) {
		dir := t.TempDir()
		rep, err := RunFlashHonestyProbe(context.Background(), FlashProbeOptions{
			MountDir: dir, TotalMB: 1, ChunkSize: 256 << 10,
			ProgressFn: func(phase string, doneMB, totalMB int) {
				if phase == "verify" && doneMB == 0 {
					zeros := make([]byte, 256<<10)
					_ = os.WriteFile(filepath.Join(dir, probeDirName, "blk_0002.bin"), zeros, 0o600)
				}
			},
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if rep.Verdict != VerdictFakeBlackhole || rep.CorruptBlockIdx != 2 {
			t.Fatalf("got %+v, want FAKE_BLACKHOLE at block 2", rep)
		}
		if _, err := os.Stat(filepath.Join(dir, probeDirName)); !os.IsNotExist(err) {
			t.Fatal("probe dir must be removed after FAKE_BLACKHOLE")
		}
	})

	t.Run("simulated 0xFF black-hole detects FAKE_BLACKHOLE", func(t *testing.T) {
		dir := t.TempDir()
		rep, err := RunFlashHonestyProbe(context.Background(), FlashProbeOptions{
			MountDir: dir, TotalMB: 1, ChunkSize: 256 << 10,
			ProgressFn: func(phase string, doneMB, totalMB int) {
				if phase == "verify" && doneMB == 0 {
					ffs := bytes.Repeat([]byte{0xFF}, 256<<10)
					_ = os.WriteFile(filepath.Join(dir, probeDirName, "blk_0001.bin"), ffs, 0o600)
				}
			},
		})
		if err != nil || rep.Verdict != VerdictFakeBlackhole || rep.CorruptBlockIdx != 1 {
			t.Fatalf("got rep=%+v err=%v, want FAKE_BLACKHOLE at block 1", rep, err)
		}
	})

	t.Run("simulated random bitflip detects NAND_IO_ERROR", func(t *testing.T) {
		dir := t.TempDir()
		rep, err := RunFlashHonestyProbe(context.Background(), FlashProbeOptions{
			MountDir: dir, TotalMB: 1, ChunkSize: 256 << 10,
			ProgressFn: func(phase string, doneMB, totalMB int) {
				if phase == "verify" && doneMB == 0 {
					p := filepath.Join(dir, probeDirName, "blk_0001.bin")
					data, _ := os.ReadFile(p)
					data[100] ^= 0x55
					_ = os.WriteFile(p, data, 0o600)
				}
			},
		})
		if err != nil || rep.Verdict != VerdictNANDIOError || rep.CorruptBlockIdx != 1 {
			t.Fatalf("got rep=%+v err=%v, want NAND_IO_ERROR at block 1", rep, err)
		}
	})

	t.Run("cancelled context returns VerdictCancelled and cleans up", func(t *testing.T) {
		dir := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rep, err := RunFlashHonestyProbe(ctx, FlashProbeOptions{MountDir: dir, TotalMB: 1, ChunkSize: 256 << 10})
		if !errors.Is(err, context.Canceled) || rep.Verdict != VerdictCancelled {
			t.Fatalf("got rep=%+v err=%v, want VerdictCancelled", rep, err)
		}
		if _, err := os.Stat(filepath.Join(dir, probeDirName)); !os.IsNotExist(err) {
			t.Fatal("probe dir must be removed after cancellation")
		}
	})

	t.Run("cancelled during verify phase returns VerdictCancelled and cleans up", func(t *testing.T) {
		dir := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		rep, err := RunFlashHonestyProbe(ctx, FlashProbeOptions{
			MountDir: dir, TotalMB: 1, ChunkSize: 256 << 10,
			ProgressFn: func(phase string, doneMB, totalMB int) {
				if phase == "verify" && doneMB == 0 {
					cancel()
				}
			},
		})
		if !errors.Is(err, context.Canceled) || rep.Verdict != VerdictCancelled {
			t.Fatalf("got rep=%+v err=%v, want VerdictCancelled", rep, err)
		}
		if _, err := os.Stat(filepath.Join(dir, probeDirName)); !os.IsNotExist(err) {
			t.Fatal("probe dir must be removed after verify cancellation")
		}
	})

	t.Run("missing file during verify returns NAND_IO_ERROR", func(t *testing.T) {
		dir := t.TempDir()
		rep, err := RunFlashHonestyProbe(context.Background(), FlashProbeOptions{
			MountDir: dir, TotalMB: 1, ChunkSize: 256 << 10,
			ProgressFn: func(phase string, doneMB, totalMB int) {
				if phase == "verify" && doneMB == 0 {
					_ = os.Remove(filepath.Join(dir, probeDirName, "blk_0003.bin"))
				}
			},
		})
		if err == nil || rep.Verdict != VerdictNANDIOError || rep.CorruptBlockIdx != 3 {
			t.Fatalf("got rep=%+v err=%v, want NAND_IO_ERROR at block 3", rep, err)
		}
	})

	t.Run("invalid mount dir returns ErrInvalidProbeMount", func(t *testing.T) {
		if _, err := RunFlashHonestyProbe(context.Background(), FlashProbeOptions{MountDir: ""}); !errors.Is(err, ErrInvalidProbeMount) {
			t.Fatalf("err = %v, want ErrInvalidProbeMount", err)
		}
	})
}

// --- 8. Fuzz Test ---

func FuzzParseUSBDescriptors(f *testing.F) {
	f.Add(makeDeviceDesc(0x0200, 0x046D, 0xC52B, 0))
	f.Add(concatBytes(makeDeviceDesc(0x0200, 0xF000, 0xFF01, 0xEF), makeConfigDesc(1, 50), makeInterfaceDesc(0, 1, ClassHID, 1, 1)))
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{1, 1, 2, 2, 255, 255})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		tree, err := ParseDescriptors(data)
		if len(data) == 0 {
			if !errors.Is(err, ErrEmptyDescriptors) {
				t.Fatalf("expected ErrEmptyDescriptors for empty input, got %v", err)
			}
			return
		}
		if err != nil {
			t.Fatalf("unexpected error on non-empty input: %v", err)
		}
		if len(tree.DescriptorHash) != 64 {
			t.Fatalf("bad hash len %d", len(tree.DescriptorHash))
		}
		// Audit must never panic on any parsed descriptor tree.
		_ = AuditUSBDevice(USBDeviceInfo{Descriptors: tree, Manufacturer: "Apple Inc.", SpeedMbps: 480}, false)
	})
}

// --- 9. Zero-Allocation Benchmarks (0 B/op, 0 allocs/op) ---

func BenchmarkUSBParseZeroAlloc(b *testing.B) {
	raw := concatBytes(
		makeDeviceDesc(0x0200, 0xF000, 0xFF01, 0xEF),
		makeConfigDesc(3, 50),
		makeIADDesc(0, 2, ClassMisc, 0x04, 0x01),
		makeInterfaceDesc(0, 1, ClassHID, 0x01, 0x01),
		makeHIDDesc(63),
		makeEndpointDesc(0x81, 0x03, 8, 10),
		makeInterfaceDesc(1, 2, ClassStorage, 0x06, 0x50),
		makeEndpointDesc(0x82, 0x02, 512, 0),
		makeInterfaceDesc(2, 1, ClassCDC, 0x06, 0x00),
	)

	b.Run("ParseDescriptorsInto", func(b *testing.B) {
		var tree DescriptorTree
		_ = ParseDescriptorsInto(raw, &tree) // warm slice capacities once
		b.ReportAllocs()
		for b.Loop() {
			if err := ParseDescriptorsInto(raw, &tree); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("AuditUSBDevice", func(b *testing.B) {
		tree, _ := ParseDescriptors(raw)
		dev := USBDeviceInfo{
			Descriptors:     tree,
			Manufacturer:    "Apple Inc.",
			SpeedMbps:       480,
			MeasuredDeltaMA: 420,
		}
		b.ReportAllocs()
		var sink BadUSBAudit
		for b.Loop() {
			sink = AuditUSBDevice(dev, false)
		}
		if sink.Grade != "F" {
			b.Fatalf("unexpected grade %s", sink.Grade)
		}
	})

	b.Run("HIDBurstTracker_Observe", func(b *testing.B) {
		var tracker HIDBurstTracker
		var win [4 * 32]float32
		ev := HIDEvent{TimestampUs: 1_000_000, Type: EvKey, Code: 30, Value: 1}
		b.ReportAllocs()
		var sink HIDBurstMetrics
		for b.Loop() {
			ev.TimestampUs += 12_000
			sink = tracker.Observe(ev)
			tracker.RecentWindow(&win)
		}
		if sink.KeyCount == 0 {
			b.Fatal("expected keys observed")
		}
	})

	b.Run("MIDIParser_Feed", func(b *testing.B) {
		var parser MIDIParser
		msg := [4]byte{0x90, 60, 100, 0xF8}
		b.ReportAllocs()
		idx := 0
		var sink MIDIEvent
		for b.Loop() {
			if ev, ok := parser.Feed(msg[idx&3]); ok {
				sink = ev
			}
			idx++
		}
		if sink.Status == 0 {
			b.Fatal("expected midi events")
		}
	})
}
