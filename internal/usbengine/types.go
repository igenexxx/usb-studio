package usbengine

import (
	"errors"
	"time"

	"usb-studio/internal/config"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
)

// CableVerdict classifies USB cable data integrity and VBUS power delivery health.
type CableVerdict string

const (
	CableVerdictDataPower   CableVerdict = "DATA_POWER"
	CableVerdictChargeOnly  CableVerdict = "CHARGE_ONLY"
	CableVerdictSagFault    CableVerdict = "SAG_FAULT"
	CableVerdictIdleNoLoad  CableVerdict = "IDLE_NO_LOAD"
	CableVerdictADBCharging CableVerdict = "ADB_CHARGING"
)

// Status levels for HomeVerdict and severities for USBAdvisor findings.
const (
	StatusSafe     = "SAFE"
	StatusWarn     = "WARN"
	StatusCritical = "CRITICAL"
	StatusADBMode  = "ADB_MODE"

	SevInfo     = "INFO"
	SevWarn     = "WARN"
	SevCritical = "CRITICAL"
)

// Sentinel errors returned by Engine operations.
var (
	ErrNoTransport           = errors.New("usbengine: usb transport is required")
	ErrNoStore               = errors.New("usbengine: persistence store unavailable")
	ErrConfirmRequired       = errors.New("usbengine: explicit confirmation required")
	ErrInvalidProbeSize      = errors.New("usbengine: invalid flash probe size (must be 16, 64, or 256 MB)")
	ErrInvalidBlackBoxAction = errors.New("usbengine: invalid black-box action")
	ErrInvalidExportFormat   = errors.New("usbengine: invalid export format")
	ErrDeviceNotFound        = errors.New("usbengine: usb device not found")
	ErrInvalidScene          = errors.New("usbengine: invalid simulation scene")
	ErrStorageNotMounted     = errors.New("usbengine: no mounted usb storage partition available")
)

// AuditedDevice combines raw USB sysfs enumeration with deterministic BadUSB rules,
// USBThreatNet-1D inference, and KnownUSBStore trust status.
type AuditedDevice struct {
	Node         usbdrv.USBDeviceNode `json:"node"`
	Audit        usbparse.BadUSBAudit `json:"audit"`
	ThreatML     usbml.ThreatResult   `json:"threat_ml"`
	KnownTrusted bool                 `json:"known_trusted"`
	KnownLabel   string               `json:"known_label,omitempty"`
	TrustKey     string               `json:"trust_key,omitempty"`
	VendorName   string               `json:"vendor_name,omitempty"`
}

// HomeVerdict summarizes the overall USB security and hardware posture for the Home screen.
type HomeVerdict struct {
	Headline     string       `json:"headline"`
	StatusLevel  string       `json:"status_level"`
	Summary      string       `json:"summary"`
	WorstGrade   string       `json:"worst_grade"`
	DeviceCount  int          `json:"device_count"`
	ShieldActive bool         `json:"shield_active"`
	CableVerdict CableVerdict `json:"cable_verdict"`
	FlashVerdict string       `json:"flash_verdict,omitempty"`
}

// TopologySnapshot captures the latest USB Host mode and audited device tree.
type TopologySnapshot struct {
	HostState   usbdrv.HostState `json:"host_state"`
	Devices     []AuditedDevice  `json:"devices,omitempty"`
	SelectedIdx int              `json:"selected_idx"`
	LastScanAt  time.Time        `json:"last_scan_at"`
}

// HIDSnapshot captures external USB HID devices, HIDShield containment, and burst ML posture.
type HIDSnapshot struct {
	Devices         []usbdrv.ExternalHIDDevice `json:"devices,omitempty"`
	ShieldEnabled   bool                       `json:"shield_enabled"`
	BlockedKeyCount int                        `json:"blocked_key_count"`
	Events          []usbparse.HIDEvent        `json:"events,omitempty"`
	Burst           usbparse.HIDBurstMetrics   `json:"burst"`
	BurstML         usbml.HIDBurstResult       `json:"burst_ml"`
	RecentKeys      string                     `json:"recent_keys,omitempty"`
}

// MIDISnapshot captures USB MIDI devices, decoded events, tempo, and enumerated USB serial ports.
type MIDISnapshot struct {
	Devices     []usbdrv.MIDIDevice  `json:"devices,omitempty"`
	Events      []usbparse.MIDIEvent `json:"events,omitempty"`
	BPM         float64              `json:"bpm"`
	LastNote    string               `json:"last_note,omitempty"`
	SerialPorts []string             `json:"serial_ports,omitempty"`
}

// PowerCableSnapshot captures live VBUS/battery telemetry, tare baselines, cable verdict, and history.
type PowerCableSnapshot struct {
	Sample         usbdrv.PowerSample      `json:"sample"`
	TareBaselineMA float64                 `json:"tare_baseline_ma"`
	TareBaselineMV float64                 `json:"tare_baseline_mv"`
	DeltaMA        float64                 `json:"delta_ma"`
	DeltaMV        float64                 `json:"delta_mv"`
	PeakInrushMA   float64                 `json:"peak_inrush_ma"`
	DeclaredMaxMA  int                     `json:"declared_max_ma"`
	CableVerdict   CableVerdict            `json:"cable_verdict"`
	CableSummary   string                  `json:"cable_summary,omitempty"`
	PowerML        usbml.PowerFlashAnomaly `json:"power_ml"`
	HistoryMV      []float64               `json:"history_mv,omitempty"`
	HistoryMA      []float64               `json:"history_ma,omitempty"`
}

// RiskScanReport summarizes read-only suspicious filename findings on mounted USB storage.
type RiskScanReport struct {
	Target          string    `json:"target"`
	SuspiciousFiles []string  `json:"suspicious_files,omitempty"`
	RiskCount       int       `json:"risk_count"`
	ScannedAt       time.Time `json:"scanned_at"`
}

// StorageSnapshot captures USB mass-storage enumeration, filesystem info, risk scan, and flash probe state.
type StorageSnapshot struct {
	Devices       []usbdrv.StorageDeviceInfo   `json:"devices,omitempty"`
	SelectedFS    *usbparse.StorageFSReport    `json:"selected_fs,omitempty"`
	RiskReport    *RiskScanReport              `json:"risk_report,omitempty"`
	ProbeReport   *usbparse.FlashHonestyReport `json:"probe_report,omitempty"`
	ProbeRunning  bool                         `json:"probe_running"`
	ProbeProgress float64                      `json:"probe_progress"`
	ProbeSizeMB   int                          `json:"probe_size_mb"`
}

// BlackBoxSnapshot tracks the pre-trigger forensic ring buffer and auto-dump state.
type BlackBoxSnapshot struct {
	Armed           bool   `json:"armed"`
	AutoSave        bool   `json:"auto_save"`
	BufferedSamples int    `json:"buffered_samples"`
	DumpCount       int    `json:"dump_count"`
	LastDumpFile    string `json:"last_dump_file,omitempty"`
}

// NeuralModelStatus reports load state, version, source, and digest for one .czml model.
type NeuralModelStatus struct {
	Name       string   `json:"name"`
	Domain     uint16   `json:"domain"`
	Loaded     bool     `json:"loaded"`
	Version    uint16   `json:"version,omitempty"`
	Source     string   `json:"source,omitempty"`
	IsOverride bool     `json:"is_override"`
	SHA256     string   `json:"sha256,omitempty"`
	Classes    []string `json:"classes,omitempty"`
	ByteSize   int      `json:"byte_size,omitempty"`
}

// NeuralSuiteStatus summarizes all 3 usb-studio INT8 .czml neural models (Domains 30–32).
type NeuralSuiteStatus struct {
	ThreatNet   NeuralModelStatus `json:"threat_net"`
	HIDBurstNet NeuralModelStatus `json:"hid_burst_net"`
	PowerAE     NeuralModelStatus `json:"power_ae"`
	AllLoaded   bool              `json:"all_loaded"`
	Models      []usbml.ModelInfo `json:"models,omitempty"`
}

// AdvisorFinding represents one ranked, actionable plain-English recommendation from USBAdvisor.
type AdvisorFinding struct {
	Severity  string `json:"severity"`
	Code      string `json:"code"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Action    string `json:"action,omitempty"`
	TargetTab string `json:"target_tab,omitempty"`
}

// AdvisorReport aggregates ranked USBAdvisor findings with a concise headline.
type AdvisorReport struct {
	Headline string           `json:"headline"`
	Findings []AdvisorFinding `json:"findings,omitempty"`
}

// EngineSnapshot is the immutable, thread-safe top-level view consumed by UI and MCP tools.
type EngineSnapshot struct {
	SimMode    bool               `json:"sim_mode"`
	SimScene   string             `json:"sim_scene,omitempty"`
	Probe      usbdrv.ProbeResult `json:"probe"`
	Home       HomeVerdict        `json:"home"`
	Topology   TopologySnapshot   `json:"topology"`
	HID        HIDSnapshot        `json:"hid"`
	MIDI       MIDISnapshot       `json:"midi"`
	Power      PowerCableSnapshot `json:"power"`
	Storage    StorageSnapshot    `json:"storage"`
	BlackBox   BlackBoxSnapshot   `json:"blackbox"`
	Neural     NeuralSuiteStatus  `json:"neural"`
	Advisor    AdvisorReport      `json:"advisor"`
	KnownCount int                `json:"known_count"`
	SavedCount int                `json:"saved_count"`
	Settings   config.Settings    `json:"settings"`
	UpdatedAt  time.Time          `json:"updated_at"`
}
