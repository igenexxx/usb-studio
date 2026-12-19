package usbdrv

import (
	"time"

	"usb-studio/internal/usbparse"
)

type simSceneSpec struct {
	host       HostState
	devices    []USBDeviceNode
	hidDevs    []ExternalHIDDevice
	midiDevs   []MIDIDevice
	power      PowerSample
	storage    []StorageDeviceInfo
	fsReport   usbparse.StorageFSReport
	riskFiles  []string
	flashRep   usbparse.FlashHonestyReport
	hidStream  []usbparse.HIDEvent
	midiStream []byte
}

func buildSimSceneSpec(scene SimScene) simSceneSpec {
	switch scene {
	case SceneADBDeviceMode:
		return sceneADBDeviceModeSpec()
	case SceneBadUSBDucky:
		return sceneBadUSBDuckySpec()
	case SceneCovertRNDISTap:
		return sceneCovertRNDISSpec()
	case SceneChargeOnlyCable:
		return sceneChargeOnlyCableSpec()
	case SceneFakeAliExpressFlash:
		return sceneFakeFlashSpec()
	case SceneGenuineFlashDrive:
		return sceneGenuineFlashSpec()
	default:
		return sceneBenignMouseMIDISpec()
	}
}

func mustParseSimNode(id USBDeviceIdentity, topo USBDeviceTopology, blob []byte, deltaMA int) USBDeviceNode {
	tree, _ := usbparse.ParseDescriptors(blob)
	if id.BMaxPowerMA == 0 {
		id.BMaxPowerMA = tree.MaxDeclaredMA
	}
	return USBDeviceNode{
		USBDeviceIdentity: id,
		USBDeviceTopology: topo,
		Descriptors:       tree,
		RawDescriptors:    blob,
		MeasuredDeltaMA:   deltaMA,
	}
}

func sceneADBDeviceModeSpec() simSceneSpec {
	return simSceneSpec{
		host: HostState{
			Mode: HostModeADBDevice, UDCName: preferredUDCName, UDCState: "configured",
			CurrentSpeed: "high-speed", RootHubCount: 0, AttachedCount: 0,
			Hint: "USB-SW is in Device/ADB mode; flip USB-SW to HOST to inspect peripherals",
		},
		power: PowerSample{
			BatteryMV: 4185, CurrentMA: 420, PowerMW: 1757.7, CapacityPct: 84,
			BatTempC: 31.2, Status: "Charging", VBUSRawADC: 2540, VBUSMV: 5080,
		},
	}
}

func sceneBenignMouseMIDISpec() simSceneSpec {
	mouse := mustParseSimNode(
		USBDeviceIdentity{VID: 0x046D, PID: 0xC08B, Manufacturer: "Logitech Inc.", Product: "G502 HERO Gaming Mouse", Serial: "LG502-001122", BMaxPowerMA: 100},
		USBDeviceTopology{SysName: "1-1", DevPath: "1", BusNum: 1, DevNum: 2, SpeedMbps: 12, NumInterfaces: 1, DriverNames: []string{"usbhid"},
			Bindings: []USBInterfaceBinding{{SysName: "1-1:1.0", InterfaceClass: 0x03, InterfaceSubClass: 0x01, InterfaceProtocol: 0x02, Driver: "usbhid"}}},
		simMouseDescriptorBlob(), 48,
	)
	midi := mustParseSimNode(
		USBDeviceIdentity{VID: 0x09E8, PID: 0x0049, Manufacturer: "AKAI Professional", Product: "MPK mini 3", Serial: "AKAI-MPK3-9901", BMaxPowerMA: 100},
		USBDeviceTopology{SysName: "1-2", DevPath: "2", BusNum: 1, DevNum: 3, SpeedMbps: 12, NumInterfaces: 2, DriverNames: []string{"snd-usb-audio"},
			Bindings: []USBInterfaceBinding{
				{SysName: "1-2:1.0", InterfaceClass: 0x01, InterfaceSubClass: 0x01, Driver: "snd-usb-audio"},
				{SysName: "1-2:1.1", InterfaceClass: 0x01, InterfaceSubClass: 0x03, Driver: "snd-usb-audio"},
			}},
		simMIDIDescriptorBlob(), 62,
	)
	return simSceneSpec{
		host: HostState{Mode: HostModeHost, UDCName: preferredUDCName, UDCState: "not attached", RootHubCount: 1, AttachedCount: 2, Hint: "USB Host active (2 peripheral(s) attached)"},
		devices: []USBDeviceNode{mouse, midi},
		hidDevs: []ExternalHIDDevice{{
			EventName: "event3", DevPath: "/dev/input/event3", SysPath: "/sys/bus/usb/devices/1-1/1-1:1.0/input/input3",
			Name: "Logitech G502 HERO Gaming Mouse", BusType: busTypeUSB, VID: 0x046D, PID: 0xC08B, HasRelCap: true,
		}},
		midiDevs: []MIDIDevice{{Name: "midiC1D0", DevPath: "/dev/snd/midiC1D0", Card: 1, Device: 0}},
		power: PowerSample{
			BatteryMV: 3980, CurrentMA: -290, PowerMW: -1154.2, CapacityPct: 79,
			BatTempC: 30.5, Status: "Discharging", VBUSRawADC: 2510, VBUSMV: 5020, DeltaCurrent: 110, VoltageSagMV: 40,
		},
		hidStream:  buildBenignHIDStream(),
		midiStream: buildBenignMIDIStream(),
	}
}

func sceneBadUSBDuckySpec() simSceneSpec {
	ducky := mustParseSimNode(
		USBDeviceIdentity{VID: 0x03EB, PID: 0x2401, Manufacturer: "SanDisk Corp.", Product: "Ultra USB 3.0", Serial: "DKY0001337", BMaxPowerMA: 100},
		USBDeviceTopology{SysName: "1-1", DevPath: "1", BusNum: 1, DevNum: 4, SpeedMbps: 480, NumInterfaces: 2, DriverNames: []string{"usb-storage", "usbhid"},
			Bindings: []USBInterfaceBinding{
				{SysName: "1-1:1.0", InterfaceClass: 0x08, InterfaceSubClass: 0x06, InterfaceProtocol: 0x50, Driver: "usb-storage"},
				{SysName: "1-1:1.1", InterfaceClass: 0x03, InterfaceSubClass: 0x01, InterfaceProtocol: 0x01, Driver: "usbhid"},
			}},
		simBadUSBDuckyDescriptorBlob(), 340, // power lie vs 100 mA declared
	)
	risks := []string{"autorun.inf", "invoice.pdf.exe"}
	return simSceneSpec{
		host:    HostState{Mode: HostModeHost, UDCName: preferredUDCName, UDCState: "not attached", RootHubCount: 1, AttachedCount: 1, Hint: "USB Host active (1 peripheral(s) attached)"},
		devices: []USBDeviceNode{ducky},
		hidDevs: []ExternalHIDDevice{{
			EventName: "event4", DevPath: "/dev/input/event4", SysPath: "/sys/bus/usb/devices/1-1/1-1:1.1/input/input4",
			Name: "Atmel USB HID Keyboard", BusType: busTypeUSB, VID: 0x03EB, PID: 0x2401, HasKeyCap: true,
		}},
		power: PowerSample{
			BatteryMV: 3840, CurrentMA: -520, PowerMW: -1996.8, CapacityPct: 76,
			BatTempC: 32.8, Status: "Discharging", VBUSRawADC: 2430, VBUSMV: 4860, DeltaCurrent: 340, VoltageSagMV: 140,
		},
		storage: []StorageDeviceInfo{{
			Name: "sda", DevNode: "/dev/sda", Vendor: "SanDisk", Model: "Ultra USB 3.0", Serial: "DKY0001337",
			Removable: true, SizeBytes: 4_000_000_000, PartTableType: "MBR",
			Partitions: []StoragePartitionInfo{{
				Name: "sda1", DevNode: "/dev/sda1", SizeBytes: 3_999_000_000, FSType: "FAT32",
				Label: "DUCKY_DATA", UUID: "4D53-1337", MountPoint: "/media/sim/badusb", Mounted: true,
			}},
		}},
		fsReport: usbparse.StorageFSReport{
			TableType: "MBR", PrimaryFS: "FAT32", Label: "DUCKY_DATA", UUID: "4D53-1337", TotalBytes: 4_000_000_000,
			Partitions:      []usbparse.PartitionEntry{{Index: 1, Bootable: true, TypeCode: 0x0C, TypeName: "FAT32 LBA", StartLBA: 2048, Sectors: 7810546, SizeBytes: 3_999_000_000}},
			SuspiciousFiles: risks, RiskCount: len(risks),
		},
		riskFiles: risks,
		hidStream: buildBadUSBDuckyHIDStream(),
	}
}

func sceneCovertRNDISSpec() simSceneSpec {
	tap := mustParseSimNode(
		USBDeviceIdentity{VID: 0x0525, PID: 0xA4A2, Manufacturer: "Apple Inc.", Product: "USB-C Charge Adapter", Serial: "PTAP-0042", BMaxPowerMA: 250},
		USBDeviceTopology{SysName: "1-1", DevPath: "1", BusNum: 1, DevNum: 5, SpeedMbps: 480, NumInterfaces: 3,
			DriverNames: []string{"rndis_host", "usbhid"}, NetInterfaces: []string{"usb0"},
			Bindings: []USBInterfaceBinding{
				{SysName: "1-1:1.0", InterfaceClass: 0x02, InterfaceSubClass: 0x02, InterfaceProtocol: 0xFF, Driver: "rndis_host", NetIfName: "usb0"},
				{SysName: "1-1:1.1", InterfaceClass: 0x0A, Driver: "rndis_host"},
				{SysName: "1-1:1.2", InterfaceClass: 0x03, InterfaceSubClass: 0x01, InterfaceProtocol: 0x01, Driver: "usbhid"},
			}},
		simRNDISTapDescriptorBlob(), 215,
	)
	return simSceneSpec{
		host:    HostState{Mode: HostModeHost, UDCName: preferredUDCName, UDCState: "not attached", RootHubCount: 1, AttachedCount: 1, Hint: "USB Host active (1 peripheral(s) attached)"},
		devices: []USBDeviceNode{tap},
		hidDevs: []ExternalHIDDevice{{
			EventName: "event5", DevPath: "/dev/input/event5", SysPath: "/sys/bus/usb/devices/1-1/1-1:1.2/input/input5",
			Name: "Linux Gadget HID Keyboard", BusType: busTypeUSB, VID: 0x0525, PID: 0xA4A2, HasKeyCap: true,
		}},
		power: PowerSample{
			BatteryMV: 3910, CurrentMA: -395, PowerMW: -1544.5, CapacityPct: 74,
			BatTempC: 32.1, Status: "Discharging", VBUSRawADC: 2452, VBUSMV: 4905, DeltaCurrent: 215, VoltageSagMV: 95,
		},
	}
}

func sceneChargeOnlyCableSpec() simSceneSpec {
	return simSceneSpec{
		host: HostState{
			Mode: HostModeHost, UDCName: preferredUDCName, UDCState: "not attached",
			RootHubCount: 1, AttachedCount: 0,
			Hint: "VBUS load detected without USB data enumeration (charge-only or damaged cable)",
		},
		power: PowerSample{
			BatteryMV: 3620, CurrentMA: -660, PowerMW: -2389.2, CapacityPct: 68,
			BatTempC: 34.6, Status: "Discharging", VBUSRawADC: 2310, VBUSMV: 4620, DeltaCurrent: 480, VoltageSagMV: 380,
		},
	}
}

func sceneFakeFlashSpec() simSceneSpec {
	flash := mustParseSimNode(
		USBDeviceIdentity{VID: 0xABCD, PID: 0x1234, Manufacturer: "SanDisk Corp.", Product: "Extreme 2TB USB 3.0", Serial: "000000000000", BMaxPowerMA: 200},
		USBDeviceTopology{SysName: "1-1", DevPath: "1", BusNum: 1, DevNum: 6, SpeedMbps: 480, NumInterfaces: 1, DriverNames: []string{"usb-storage"},
			Bindings: []USBInterfaceBinding{{SysName: "1-1:1.0", InterfaceClass: 0x08, InterfaceSubClass: 0x06, InterfaceProtocol: 0x50, Driver: "usb-storage"}}},
		simFakeFlashDescriptorBlob(), 165,
	)
	risks := []string{"autorun.inf", "invoice.pdf.exe"}
	return simSceneSpec{
		host:    HostState{Mode: HostModeHost, UDCName: preferredUDCName, UDCState: "not attached", RootHubCount: 1, AttachedCount: 1, Hint: "USB Host active (1 peripheral(s) attached)"},
		devices: []USBDeviceNode{flash},
		power: PowerSample{
			BatteryMV: 3950, CurrentMA: -345, PowerMW: -1362.8, CapacityPct: 72,
			BatTempC: 31.8, Status: "Discharging", VBUSRawADC: 2468, VBUSMV: 4935, DeltaCurrent: 165, VoltageSagMV: 65,
		},
		storage: []StorageDeviceInfo{{
			Name: "sda", DevNode: "/dev/sda", Vendor: "SanDisk", Model: "Extreme 2TB", Serial: "000000000000",
			Removable: true, SizeBytes: 2_000_000_000_000, PartTableType: "MBR",
			Partitions: []StoragePartitionInfo{{
				Name: "sda1", DevNode: "/dev/sda1", SizeBytes: 1_999_990_000_000, FSType: "FAT32",
				Label: "2TB_PRO", UUID: "DEAD-BEEF", MountPoint: "/media/sim/fake_flash", Mounted: true,
			}},
		}},
		fsReport: usbparse.StorageFSReport{
			TableType: "MBR", PrimaryFS: "FAT32", Label: "2TB_PRO", UUID: "DEAD-BEEF", TotalBytes: 2_000_000_000_000,
			Partitions:      []usbparse.PartitionEntry{{Index: 1, TypeCode: 0x0C, TypeName: "FAT32 LBA", StartLBA: 2048, Sectors: 3906230468, SizeBytes: 1_999_990_000_000}},
			SuspiciousFiles: risks, RiskCount: len(risks),
		},
		riskFiles: risks,
		flashRep: usbparse.FlashHonestyReport{
			Verdict: usbparse.VerdictFakeWraparound, TestedMB: 16, VerifiedMB: 4, CorruptBlockIdx: 4,
			WriteMBs: 6.2, ReadMBs: 9.4, LatencySpikeMs: 412.5,
			Summary: "FAKE WRAPAROUND: Block 4 aliased by later block 12 (counterfeit flash controller)",
		},
	}
}

func sceneGenuineFlashSpec() simSceneSpec {
	flash := mustParseSimNode(
		USBDeviceIdentity{VID: 0x0781, PID: 0x5581, Manufacturer: "SanDisk Corp.", Product: "Ultra USB 3.0", Serial: "4C530001280914118493", BMaxPowerMA: 224},
		USBDeviceTopology{SysName: "1-1", DevPath: "1", BusNum: 1, DevNum: 7, SpeedMbps: 5000, NumInterfaces: 1, DriverNames: []string{"usb-storage"},
			Bindings: []USBInterfaceBinding{{SysName: "1-1:1.0", InterfaceClass: 0x08, InterfaceSubClass: 0x06, InterfaceProtocol: 0x50, Driver: "usb-storage"}}},
		simGenuineFlashDescriptorBlob(), 140,
	)
	return simSceneSpec{
		host:    HostState{Mode: HostModeHost, UDCName: preferredUDCName, UDCState: "not attached", RootHubCount: 1, AttachedCount: 1, Hint: "USB Host active (1 peripheral(s) attached)"},
		devices: []USBDeviceNode{flash},
		power: PowerSample{
			BatteryMV: 3990, CurrentMA: -320, PowerMW: -1276.8, CapacityPct: 81,
			BatTempC: 30.1, Status: "Discharging", VBUSRawADC: 2478, VBUSMV: 4955, DeltaCurrent: 140, VoltageSagMV: 45,
		},
		storage: []StorageDeviceInfo{{
			Name: "sda", DevNode: "/dev/sda", Vendor: "SanDisk", Model: "Ultra USB 3.0", Serial: "4C530001280914118493",
			Removable: true, SizeBytes: 64_000_000_000, PartTableType: "GPT",
			Partitions: []StoragePartitionInfo{{
				Name: "sda1", DevNode: "/dev/sda1", SizeBytes: 63_990_000_000, FSType: "exFAT",
				Label: "SANDISK_64G", UUID: "7810-5581", MountPoint: "/media/sim/genuine_flash", Mounted: true,
			}},
		}},
		fsReport: usbparse.StorageFSReport{
			TableType: "GPT", DiskGUID: "12345678-1234-5678-9abc-def012345678", PrimaryFS: "exFAT",
			Label: "SANDISK_64G", UUID: "7810-5581", TotalBytes: 64_000_000_000,
			Partitions: []usbparse.PartitionEntry{{Index: 1, TypeName: "Microsoft Basic Data", Name: "SANDISK_64G", StartLBA: 2048, Sectors: 124980468, SizeBytes: 63_990_000_000}},
		},
		flashRep: usbparse.FlashHonestyReport{
			Verdict: usbparse.VerdictGenuine, TestedMB: 16, VerifiedMB: 16, CorruptBlockIdx: -1,
			WriteMBs: 38.4, ReadMBs: 96.2, LatencySpikeMs: 14.2,
			Summary: "GENUINE: Verified 16/16 MB (W 38.4 MB/s, R 96.2 MB/s)",
		},
	}
}

func buildBenignHIDStream() []usbparse.HIDEvent {
	base := int64(1_700_000_000_000_000)
	return []usbparse.HIDEvent{
		{TimestampUs: base + 0, Type: usbparse.EvRel, Code: usbparse.RelX, Value: 14},
		{TimestampUs: base + 8_000, Type: usbparse.EvRel, Code: usbparse.RelY, Value: -6},
		{TimestampUs: base + 16_000, Type: usbparse.EvRel, Code: usbparse.RelWheel, Value: 1},
		{TimestampUs: base + 195_000, Type: usbparse.EvKey, Code: 35, Value: 1}, // H
		{TimestampUs: base + 255_000, Type: usbparse.EvKey, Code: 35, Value: 0},
		{TimestampUs: base + 370_000, Type: usbparse.EvKey, Code: 18, Value: 1}, // E
		{TimestampUs: base + 420_000, Type: usbparse.EvKey, Code: 18, Value: 0},
		{TimestampUs: base + 585_000, Type: usbparse.EvKey, Code: 38, Value: 1}, // L
		{TimestampUs: base + 640_000, Type: usbparse.EvKey, Code: 38, Value: 0},
		{TimestampUs: base + 790_000, Type: usbparse.EvKey, Code: 24, Value: 1}, // O
		{TimestampUs: base + 850_000, Type: usbparse.EvKey, Code: 24, Value: 0},
	}
}

func buildBadUSBDuckyHIDStream() []usbparse.HIDEvent {
	// 11 ms inter-keystroke robotic burst: GUI+R then "powershell -w hidden" + ENTER.
	ts := int64(1_700_000_100_000_000)
	const stepUs = int64(11_000)
	out := []usbparse.HIDEvent{
		{TimestampUs: ts, Type: usbparse.EvKey, Code: 125, Value: 1},           // LGUI down
		{TimestampUs: ts + stepUs, Type: usbparse.EvKey, Code: 19, Value: 1},   // R down (GUI+R)
		{TimestampUs: ts + 2*stepUs, Type: usbparse.EvKey, Code: 19, Value: 0}, // R up
		{TimestampUs: ts + 3*stepUs, Type: usbparse.EvKey, Code: 125, Value: 0},
	}
	ts += 4 * stepUs
	// Linux evdev keycodes for "powershell -w hidden" + ENTER.
	payload := []uint16{25, 24, 17, 18, 19, 31, 35, 18, 38, 38, 57, 12, 17, 57, 35, 23, 32, 32, 18, 49, 28}
	for _, code := range payload {
		out = append(out,
			usbparse.HIDEvent{TimestampUs: ts, Type: usbparse.EvKey, Code: code, Value: 1},
			usbparse.HIDEvent{TimestampUs: ts + 4_000, Type: usbparse.EvKey, Code: code, Value: 0},
		)
		ts += stepUs
	}
	return out
}

func buildBenignMIDIStream() []byte {
	return []byte{
		0xF8,             // MIDI Clock
		0x90, 60, 100,    // CH01 NoteOn C4 v100
		0xB0, 74, 88,     // CH01 CC#74=88 (Filter Cutoff)
		0xF8,             // MIDI Clock
		0x80, 60, 0,      // CH01 NoteOff C4
		0x90, 64, 96,     // CH01 NoteOn E4 v96
		0xB0, 74, 104,    // CH01 CC#74=104
		0x90, 67, 108,    // CH01 NoteOn G4 v108
		0x80, 64, 0,      // CH01 NoteOff E4
		0x80, 67, 0,      // CH01 NoteOff G4
	}
}

func stampPowerSample(p PowerSample) PowerSample {
	p.Timestamp = time.Now().UTC()
	return p
}
