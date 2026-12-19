package usbdrv

import (
	"context"
	"errors"
	"strings"
	"time"

	"usb-studio/internal/usbparse"
)

// Sentinel errors returned by Linux hardware and simulated USB drivers.
var (
	// ErrInternalKeyboardForbidden is returned if any call attempts to touch CardputerZero's internal keyboard.
	ErrInternalKeyboardForbidden = errors.New("usbdrv: internal CardputerZero keyboard access is forbidden")
	// ErrNotUSBDevice is returned when a target input or block node is not backed by external USB.
	ErrNotUSBDevice = errors.New("usbdrv: device is not an external USB device")
	// ErrNoHardware is returned when required Linux sysfs/devfs nodes are unavailable.
	ErrNoHardware = errors.New("usbdrv: required Linux hardware interface unavailable")
	// ErrMountFailed is returned when explicit user-level partition mounting fails.
	ErrMountFailed = errors.New("usbdrv: partition mount failed")
	// ErrInvalidDevicePath is returned when a block device node fails path validation.
	ErrInvalidDevicePath = errors.New("usbdrv: invalid block device path")
	// ErrClosed is returned when operating on a closed transport.
	ErrClosed = errors.New("usbdrv: transport closed")
)

// USBHostMode represents the detected operating mode of CardputerZero's USB-SW controller.
type USBHostMode string

const (
	HostModeHost      USBHostMode = "HOST"
	HostModeADBDevice USBHostMode = "ADB_DEVICE"
	HostModeUnknown   USBHostMode = "UNKNOWN"
)

// SimScene identifies one of the 7 deterministic usb-studio simulation scenes.
type SimScene int

const (
	SceneADBDeviceMode SimScene = iota
	SceneBenignMouseMIDI
	SceneBadUSBDucky
	SceneCovertRNDISTap
	SceneChargeOnlyCable
	SceneFakeAliExpressFlash
	SceneGenuineFlashDrive
)

var simSceneNames = [...]string{
	SceneADBDeviceMode:       "adb",
	SceneBenignMouseMIDI:     "benign",
	SceneBadUSBDucky:         "badusb",
	SceneCovertRNDISTap:      "rndis",
	SceneChargeOnlyCable:     "charge_only",
	SceneFakeAliExpressFlash: "fake_flash",
	SceneGenuineFlashDrive:   "genuine_flash",
}

// String returns the canonical CLI/MCP slug for the simulation scene.
func (s SimScene) String() string {
	if s < 0 || int(s) >= len(simSceneNames) {
		return simSceneNames[SceneBenignMouseMIDI]
	}
	return simSceneNames[s]
}

// AllSimScenes returns all 7 simulation scenes in canonical order.
func AllSimScenes() []SimScene {
	out := make([]SimScene, len(simSceneNames))
	for i := range simSceneNames {
		out[i] = SimScene(i)
	}
	return out
}

// ParseSimScene parses a scene slug (case-insensitive) into its SimScene value.
func ParseSimScene(s string) (SimScene, bool) {
	norm := strings.ToLower(strings.TrimSpace(s))
	for i, name := range simSceneNames {
		if norm == name {
			return SimScene(i), true
		}
	}
	return SceneBenignMouseMIDI, false
}

// ClampProbeSizeMB clamps flash honesty probe size strictly to {16, 64, 256} MB (Domain Invariant #4).
func ClampProbeSizeMB(sizeMB int) int {
	switch {
	case sizeMB <= 16:
		return 16
	case sizeMB <= 64:
		return 64
	default:
		return 256
	}
}

// HostState reports the current USB-SW Host vs ADB/Device controller state.
type HostState struct {
	Mode          USBHostMode `json:"mode"`
	UDCName       string      `json:"udc_name,omitempty"`
	UDCState      string      `json:"udc_state,omitempty"`
	CurrentSpeed  string      `json:"current_speed,omitempty"`
	RootHubCount  int         `json:"root_hub_count"`
	AttachedCount int         `json:"attached_count"`
	Hint          string      `json:"hint,omitempty"`
}

// ProbeResult summarizes non-root Linux USB, power, HID, and MIDI hardware availability.
type ProbeResult struct {
	HasUSBSysfs    bool        `json:"has_usb_sysfs"`
	HasRootHub     bool        `json:"has_root_hub"`
	HasPowerSupply bool        `json:"has_power_supply"`
	HasIIOADC      bool        `json:"has_iio_adc"`
	HasEvdev       bool        `json:"has_evdev"`
	HasMIDI        bool        `json:"has_midi"`
	HostMode       USBHostMode `json:"host_mode"`
	ReadableHIDRaw []string    `json:"readable_hidraw,omitempty"`
}

// USBInterfaceBinding captures one sysfs USB interface directory and bound kernel driver/nodes.
type USBInterfaceBinding struct {
	SysName           string `json:"sys_name"`
	InterfaceClass    uint8  `json:"interface_class"`
	InterfaceSubClass uint8  `json:"interface_sub_class"`
	InterfaceProtocol uint8  `json:"interface_protocol"`
	Driver            string `json:"driver,omitempty"`
	TTYName           string `json:"tty_name,omitempty"`
	NetIfName         string `json:"net_if_name,omitempty"`
}

// USBDeviceIdentity holds VID/PID, descriptor strings, and declared bus power budget.
type USBDeviceIdentity struct {
	VID          uint16 `json:"vid"`
	PID          uint16 `json:"pid"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Product      string `json:"product,omitempty"`
	Serial       string `json:"serial,omitempty"`
	BMaxPowerMA  int    `json:"b_max_power_ma"`
}

// USBDeviceTopology holds bus/port topology, link speed, and bound Linux interface names.
type USBDeviceTopology struct {
	SysName       string                `json:"sys_name"`
	DevPath       string                `json:"dev_path,omitempty"`
	BusNum        int                   `json:"bus_num"`
	DevNum        int                   `json:"dev_num"`
	SpeedMbps     float32               `json:"speed_mbps"`
	NumInterfaces int                   `json:"num_interfaces"`
	DriverNames   []string              `json:"driver_names,omitempty"`
	SerialPorts   []string              `json:"serial_ports,omitempty"`
	NetInterfaces []string              `json:"net_interfaces,omitempty"`
	Bindings      []USBInterfaceBinding `json:"bindings,omitempty"`
}

// USBDeviceNode is the canonical Ubiquitous Language entity representing an enumerated USB device.
type USBDeviceNode struct {
	USBDeviceIdentity
	USBDeviceTopology
	Descriptors     usbparse.DescriptorTree `json:"descriptors"`
	RawDescriptors  []byte                  `json:"-"`
	MeasuredDeltaMA int                     `json:"measured_delta_ma,omitempty"`
}

// ToUSBDeviceInfo adapts USBDeviceNode for zero-allocation BadUSB auditing in internal/usbparse.
func (n USBDeviceNode) ToUSBDeviceInfo() usbparse.USBDeviceInfo {
	return usbparse.USBDeviceInfo{
		Descriptors:     n.Descriptors,
		Manufacturer:    n.Manufacturer,
		Product:         n.Product,
		Serial:          n.Serial,
		SpeedMbps:       n.SpeedMbps,
		BusNum:          n.BusNum,
		DevNum:          n.DevNum,
		DevPath:         n.DevPath,
		SysName:         n.SysName,
		DriverNames:     n.DriverNames,
		MeasuredDeltaMA: n.MeasuredDeltaMA,
	}
}

// HotplugEvent represents a Linux USB kobject uevent or topology poll change notification.
type HotplugEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	Subsystem string    `json:"subsystem"`
	DevPath   string    `json:"dev_path"`
	SysName   string    `json:"sys_name,omitempty"`
	DevType   string    `json:"dev_type,omitempty"`
}

// ExternalHIDDevice describes a verified external USB evdev node (never internal TCA8418).
type ExternalHIDDevice struct {
	EventName string `json:"event_name"`
	DevPath   string `json:"dev_path"`
	SysPath   string `json:"sys_path"`
	Name      string `json:"name"`
	BusType   string `json:"bus_type"`
	VID       uint16 `json:"vid"`
	PID       uint16 `json:"pid"`
	HasKeyCap bool   `json:"has_key_cap"`
	HasRelCap bool   `json:"has_rel_cap"`
	HasAbsCap bool   `json:"has_abs_cap"`
	Shielded  bool   `json:"shielded"`
}

// MIDIDevice describes a non-root ALSA raw USB MIDI device under /dev/snd/midiC*D*.
type MIDIDevice struct {
	Name    string `json:"name"`
	DevPath string `json:"dev_path"`
	Card    int    `json:"card"`
	Device  int    `json:"device"`
}

// PowerSample captures one CardputerZero BQ27220 battery and M5IOE1 IIO ADC VBUS snapshot.
type PowerSample struct {
	Timestamp    time.Time `json:"timestamp"`
	BatteryMV    float32   `json:"battery_mv"`
	CurrentMA    float32   `json:"current_ma"`
	PowerMW      float32   `json:"power_mw"`
	CapacityPct  int       `json:"capacity_pct"`
	BatTempC     float32   `json:"bat_temp_c"`
	Status       string    `json:"status"`
	VBUSRawADC   float32   `json:"vbus_raw_adc"`
	VBUSMV       float32   `json:"vbus_mv"`
	DeltaCurrent float32   `json:"delta_current_ma"`
	VoltageSagMV float32   `json:"voltage_sag_mv"`
}

// StoragePartitionInfo describes one partition on a USB-backed block device.
type StoragePartitionInfo struct {
	Name       string `json:"name"`
	DevNode    string `json:"dev_node"`
	SizeBytes  uint64 `json:"size_bytes"`
	FSType     string `json:"fs_type,omitempty"`
	Label      string `json:"label,omitempty"`
	UUID       string `json:"uuid,omitempty"`
	MountPoint string `json:"mount_point,omitempty"`
	Mounted    bool   `json:"mounted"`
}

// StorageDeviceInfo describes one USB-backed /sys/block/sd* mass-storage device.
type StorageDeviceInfo struct {
	Name          string                 `json:"name"`
	DevNode       string                 `json:"dev_node"`
	Vendor        string                 `json:"vendor,omitempty"`
	Model         string                 `json:"model,omitempty"`
	Serial        string                 `json:"serial,omitempty"`
	Removable     bool                   `json:"removable"`
	SizeBytes     uint64                 `json:"size_bytes"`
	PartTableType string                 `json:"part_table_type,omitempty"`
	Partitions    []StoragePartitionInfo `json:"partitions,omitempty"`
}

// USBTopologyDriver inspects non-root USB Host mode, sysfs devices, and hotplug events.
type USBTopologyDriver interface {
	ProbeHardware() ProbeResult
	HostState() HostState
	ScanDevices() ([]USBDeviceNode, error)
	WatchHotplug(ctx context.Context) (<-chan HotplugEvent, error)
}

// HIDSnifferDriver monitors external USB HID evdev streams and manages reversible EVIOCGRAB.
type HIDSnifferDriver interface {
	ListHIDDevices() ([]ExternalHIDDevice, error)
	SetHIDShield(enabled bool) error
	HIDShieldEnabled() bool
	PollHIDEvents() ([]usbparse.HIDEvent, error)
	ReleaseAllHIDGrabs() error
}

// MIDIDriver enumerates and polls non-root ALSA raw USB MIDI devices.
type MIDIDriver interface {
	ListMIDIDevices() ([]MIDIDevice, error)
	PollMIDIEvents() ([]usbparse.MIDIEvent, error)
}

// PowerCableDriver reads CardputerZero BQ27220 battery and IIO VBUS telemetry.
type PowerCableDriver interface {
	ReadPower() (PowerSample, error)
}

// StorageDriver inspects USB block storage, risk files, explicit user mounts, and flash honesty.
type StorageDriver interface {
	ListStorage() ([]StorageDeviceInfo, error)
	InspectStorageFS(devName string) (usbparse.StorageFSReport, error)
	ScanStorageRisk(mountPoint string) ([]string, error)
	MountPartition(devNode string) (string, error)
	RunFakeFlashProbe(ctx context.Context, mountPoint string, sizeMB int, progress func(phase string, doneMB, totalMB int)) (usbparse.FlashHonestyReport, error)
}

// Transport is the unified CardputerZero USB hardware/simulation Anti-Corruption Layer.
type Transport interface {
	IsSim() bool
	SceneName() string
	SetScene(s SimScene)
	USBTopologyDriver
	HIDSnifferDriver
	MIDIDriver
	PowerCableDriver
	StorageDriver
	Close() error
}
