package usbengine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"usb-studio/internal/usbstore"
)

// TrustDevice adds the enumerated USB device identified by busID (SysName or VID:PID)
// to KnownUSBStore and rescans topology to update its posture grade.
func (e *Engine) TrustDevice(busID, label string) error {
	if e.deps.known == nil {
		return ErrNoStore
	}
	dev, ok := e.AuditDeviceByBusID(busID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrDeviceNotFound, busID)
	}
	name := strings.TrimSpace(label)
	if name == "" {
		name = deviceDisplayName(dev.Node)
	}
	trusted := usbstore.TrustedUSBDevice{
		Key:            dev.TrustKey,
		VID:            fmt.Sprintf("%04x", dev.Node.VID),
		PID:            fmt.Sprintf("%04x", dev.Node.PID),
		Serial:         dev.Node.Serial,
		Name:           name,
		Vendor:         dev.VendorName,
		DescriptorHash: dev.Node.Descriptors.DescriptorHash,
		Embedding:      dev.ThreatML.Embedding,
	}
	if _, err := e.deps.known.Trust(trusted); err != nil {
		return err
	}
	_, _ = e.ScanNow(context.Background())
	return nil
}

// RemoveTrustedDevice removes one trusted USB device key from KnownUSBStore and rescans.
func (e *Engine) RemoveTrustedDevice(id string) error {
	if e.deps.known == nil {
		return ErrNoStore
	}
	if err := e.deps.known.Remove(id); err != nil {
		return err
	}
	_, _ = e.ScanNow(context.Background())
	return nil
}

// ClearTrustedDevices removes all trusted USB devices when confirm == true (Domain Invariant #6).
func (e *Engine) ClearTrustedDevices(confirm bool) error {
	if !confirm {
		return ErrConfirmRequired
	}
	if e.deps.known == nil {
		return ErrNoStore
	}
	if err := e.deps.known.Clear(); err != nil {
		return err
	}
	_, _ = e.ScanNow(context.Background())
	return nil
}

// ListTrustedDevices returns a defensive copy of all trusted USB devices in KnownUSBStore.
func (e *Engine) ListTrustedDevices() []usbstore.TrustedUSBDevice {
	if e.deps.known == nil {
		return nil
	}
	return e.deps.known.List()
}

// ExportReport exports the current EngineSnapshot as sandboxed .usbjson ("json"/"usbjson")
// or RFC 4180 CSV ("csv") under ~/usb-studio/{captures,exports}/ and returns the output path.
func (e *Engine) ExportReport(format, name string) (string, error) {
	if e.deps.captures == nil {
		return "", ErrNoStore
	}
	snap := e.Snapshot()
	baseName := strings.TrimSpace(name)
	if baseName == "" {
		baseName = fmt.Sprintf("usb_report_%s", time.Now().UTC().Format("20060102_150405"))
	}

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "usbjson":
		return e.exportJSONReport(baseName, snap)
	case "csv":
		return e.exportCSVReport(baseName, snap)
	default:
		return "", fmt.Errorf("%w: %q (want json or csv)", ErrInvalidExportFormat, format)
	}
}

func (e *Engine) exportJSONReport(name string, snap EngineSnapshot) (string, error) {
	payload, err := json.Marshal(snap)
	if err != nil {
		return "", fmt.Errorf("usbengine: marshal snapshot report: %w", err)
	}
	rec, err := e.deps.captures.SaveCapture(usbstore.CaptureRecord{
		Name:        name,
		Kind:        usbstore.KindAudit,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		Scene:       snap.SimScene,
		Summary:     snap.Home.Summary,
		ThreatGrade: snap.Home.WorstGrade,
		Payload:     payload,
	})
	if err != nil {
		return "", err
	}
	return filepath.Join(e.deps.captures.CapturesDir(), rec.Name), nil
}

func (e *Engine) exportCSVReport(name string, snap EngineSnapshot) (string, error) {
	header := []string{
		"bus_id", "vid_pid", "vendor", "product", "serial",
		"grade", "risk_score", "trusted", "ml_label", "ml_risk",
		"cable_verdict", "vbus_mv", "delta_ma",
	}
	rows := make([][]string, 0, max(len(snap.Topology.Devices), 1))
	for _, dev := range snap.Topology.Devices {
		rows = append(rows, []string{
			dev.Node.SysName,
			formatVIDPID(dev.Node.VID, dev.Node.PID),
			dev.VendorName,
			dev.Node.Product,
			dev.Node.Serial,
			dev.Audit.Grade,
			strconv.Itoa(dev.Audit.RiskScore),
			strconv.FormatBool(dev.KnownTrusted),
			dev.ThreatML.Label,
			fmt.Sprintf("%.3f", dev.ThreatML.ThreatRisk),
			string(snap.Power.CableVerdict),
			fmt.Sprintf("%.1f", snap.Power.Sample.VBUSMV),
			fmt.Sprintf("%.1f", snap.Power.DeltaMA),
		})
	}
	if len(rows) == 0 {
		rows = append(rows, []string{
			"-", "-", "-", "-", "-",
			snap.Home.WorstGrade, "0", "false", "", "0.000",
			string(snap.Power.CableVerdict),
			fmt.Sprintf("%.1f", snap.Power.Sample.VBUSMV),
			fmt.Sprintf("%.1f", snap.Power.DeltaMA),
		})
	}
	return e.deps.captures.ExportCSV(name, header, rows)
}

// ListCaptures returns saved .usbjson capture file entries sorted newest-first.
func (e *Engine) ListCaptures() ([]usbstore.FileEntry, error) {
	if e.deps.captures == nil {
		return nil, ErrNoStore
	}
	return e.deps.captures.ListFiles(usbstore.CategoryCaptures)
}

// LoadCapture reads one sandboxed .usbjson capture by filename.
func (e *Engine) LoadCapture(name string) (*usbstore.CaptureRecord, error) {
	if e.deps.captures == nil {
		return nil, ErrNoStore
	}
	rec, err := e.deps.captures.LoadCapture(name)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// DeleteCapture deletes one sandboxed .usbjson capture when confirm == true (Domain Invariant #6).
func (e *Engine) DeleteCapture(name string, confirm bool) error {
	if !confirm {
		return ErrConfirmRequired
	}
	if e.deps.captures == nil {
		return ErrNoStore
	}
	return e.deps.captures.DeleteFile(usbstore.CategoryCaptures, name)
}
