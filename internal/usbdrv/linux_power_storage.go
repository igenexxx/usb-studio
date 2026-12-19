package usbdrv

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"usb-studio/internal/usbparse"
)

const (
	sectorSizeBytes = 512
	defaultRiskCap  = 2000
)

// ReadPower reads CardputerZero BQ27220 battery gauge and M5IOE1 IIO ADC VBUS telemetry.
func (t *LinuxTransport) ReadPower() (PowerSample, error) {
	sample := PowerSample{Timestamp: time.Now().UTC(), Status: "Unknown"}
	psyDir := filepath.Join(t.cfg.SysRoot, "class", "power_supply", "bq27220-0")
	if _, err := os.Stat(psyDir); err != nil {
		return sample, fmt.Errorf("%w: power supply %s unavailable", ErrNoHardware, psyDir)
	}
	sample.BatteryMV = readFloat32File(filepath.Join(psyDir, "voltage_now")) / 1000.0
	sample.CurrentMA = readFloat32File(filepath.Join(psyDir, "current_now")) / 1000.0
	if pwrUW, ok := readOptionalFloat32(filepath.Join(psyDir, "power_avg")); ok {
		sample.PowerMW = pwrUW / 1000.0
	} else {
		sample.PowerMW = sample.BatteryMV * sample.CurrentMA / 1000.0
	}
	sample.CapacityPct = readIntFile(filepath.Join(psyDir, "capacity"))
	sample.BatTempC = readFloat32File(filepath.Join(psyDir, "temp")) / 10.0
	if st := readTrimmed(filepath.Join(psyDir, "status")); st != "" {
		sample.Status = st
	}
	t.applyPowerDeltas(&sample)
	t.readIIOVBUS(&sample)
	return sample, nil
}

const (
	vbusNominalMV  float32 = 5000.0
	vbusDirectMinM float32 = 3800.0
	vbusDirectMaxM float32 = 5800.0
)

func (t *LinuxTransport) readIIOVBUS(sample *PowerSample) {
	iioDir := filepath.Join(t.cfg.SysRoot, "bus", "iio", "devices", "iio:device0")
	raw, okRaw := readOptionalFloat32(filepath.Join(iioDir, "in_voltage0_raw"))
	if !okRaw {
		sample.VBUSMV = max(float32(0), vbusNominalMV-sample.VoltageSagMV)
		return
	}
	sample.VBUSRawADC = raw
	mv := raw
	if scale, okScale := readOptionalFloat32(filepath.Join(iioDir, "in_voltage0_scale")); okScale && scale > 0 {
		mv = raw * scale
	}
	if mv >= vbusDirectMinM && mv <= vbusDirectMaxM {
		sample.VBUSMV = mv
		return
	}
	// CardputerZero m5ioe1 in_voltage0 is a ~2.0V divided aux/VBAT rail rather than direct 5V VBUS.
	// Derive nominal 5V VBUS rail from BQ27220 load sag so idle/nominal host mode never triggers false sag faults.
	sample.VBUSMV = max(float32(0), vbusNominalMV-sample.VoltageSagMV)
}

func (t *LinuxTransport) applyPowerDeltas(sample *PowerSample) {
	t.power.mu.Lock()
	defer t.power.mu.Unlock()
	if !t.power.hasBaseline {
		t.power.hasBaseline = true
		t.power.baseBatMV = sample.BatteryMV
		t.power.baseCurrentM = sample.CurrentMA
		return
	}
	if sag := t.power.baseBatMV - sample.BatteryMV; sag > 0 {
		sample.VoltageSagMV = sag
	}
	// Discharging currents are negative on bq27220; additional load makes CurrentMA more negative.
	if delta := t.power.baseCurrentM - sample.CurrentMA; delta > 0 {
		sample.DeltaCurrent = delta
	}
}

// ListStorage enumerates USB-backed /sys/block/sd* mass-storage devices, udev metadata, and active mounts.
func (t *LinuxTransport) ListStorage() ([]StorageDeviceInfo, error) {
	blockDir := filepath.Join(t.cfg.SysRoot, "block")
	entries, err := os.ReadDir(blockDir)
	if err != nil {
		return nil, nil
	}
	mounts := t.loadProcMounts()
	var out []StorageDeviceInfo
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, "sd") {
			continue
		}
		devDir := filepath.Join(blockDir, name)
		if info, ok := t.inspectBlockDevice(name, devDir, mounts); ok {
			out = append(out, info)
		}
	}
	slices.SortFunc(out, func(a, b StorageDeviceInfo) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

func (t *LinuxTransport) inspectBlockDevice(name, devDir string, mounts map[string]string) (StorageDeviceInfo, bool) {
	udev := t.readUdevBlock(filepath.Join(devDir, "dev"))
	if !isUSBBackedBlock(devDir, udev) {
		return StorageDeviceInfo{}, false
	}
	vendor := readTrimmed(filepath.Join(devDir, "device", "vendor"))
	if vendor == "" {
		vendor = udev.Vendor
	}
	model := readTrimmed(filepath.Join(devDir, "device", "model"))
	if model == "" {
		model = udev.Model
	}
	info := StorageDeviceInfo{
		Name: name, DevNode: filepath.Join(t.cfg.DevRoot, name),
		Vendor: vendor, Model: model, Serial: udev.Serial,
		Removable:     readTrimmed(filepath.Join(devDir, "removable")) == "1",
		SizeBytes:     readUint64File(filepath.Join(devDir, "size")) * sectorSizeBytes,
		PartTableType: strings.ToUpper(udev.PartTableType),
	}
	info.Partitions = t.scanBlockPartitions(name, devDir, udev, info.SizeBytes, mounts)
	return info, true
}

func isUSBBackedBlock(devDir string, udev usbparse.UdevBlockInfo) bool {
	if strings.EqualFold(udev.Bus, "usb") {
		return true
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(devDir, "device"))
	if err != nil {
		return false
	}
	lower := strings.ToLower(resolved)
	return strings.Contains(lower, "/usb") || strings.Contains(lower, "/bus/usb/")
}

func (t *LinuxTransport) scanBlockPartitions(
	diskName, devDir string, diskUdev usbparse.UdevBlockInfo,
	diskBytes uint64, mounts map[string]string,
) []StoragePartitionInfo {
	entries, _ := os.ReadDir(devDir)
	var parts []StoragePartitionInfo
	for _, ent := range entries {
		pName := ent.Name()
		if !isChildPartitionName(diskName, pName) {
			continue
		}
		pDir := filepath.Join(devDir, pName)
		pUdev := t.readUdevBlock(filepath.Join(pDir, "dev"))
		parts = append(parts, t.buildPartitionInfo(pName, readUint64File(filepath.Join(pDir, "size"))*sectorSizeBytes, pUdev, mounts))
	}
	slices.SortFunc(parts, func(a, b StoragePartitionInfo) int { return cmp.Compare(a.Name, b.Name) })
	if len(parts) == 0 && (diskUdev.FSType != "" || lookupMountPoint(mounts, filepath.Join(t.cfg.DevRoot, diskName), diskName) != "") {
		parts = append(parts, t.buildPartitionInfo(diskName, diskBytes, diskUdev, mounts))
	}
	return parts
}

func isChildPartitionName(diskName, name string) bool {
	return strings.HasPrefix(name, diskName) && len(name) > len(diskName) &&
		name[len(diskName)] >= '0' && name[len(diskName)] <= '9'
}

func (t *LinuxTransport) buildPartitionInfo(name string, sizeBytes uint64, udev usbparse.UdevBlockInfo, mounts map[string]string) StoragePartitionInfo {
	devNode := filepath.Join(t.cfg.DevRoot, name)
	mp := lookupMountPoint(mounts, devNode, name)
	return StoragePartitionInfo{
		Name: name, DevNode: devNode, SizeBytes: sizeBytes,
		FSType: udev.FSType, Label: udev.Label, UUID: udev.UUID,
		MountPoint: mp, Mounted: mp != "",
	}
}

func (t *LinuxTransport) readUdevBlock(devNumFile string) usbparse.UdevBlockInfo {
	majMin := readTrimmed(devNumFile)
	if majMin == "" {
		return usbparse.UdevBlockInfo{}
	}
	raw, err := os.ReadFile(filepath.Join(t.cfg.RunRoot, "udev", "data", "b"+majMin))
	if err != nil {
		return usbparse.UdevBlockInfo{}
	}
	return usbparse.ParseUdevBlockData(string(raw))
}

func (t *LinuxTransport) loadProcMounts() map[string]string {
	raw, err := os.ReadFile(t.cfg.ProcMountsPath)
	mounts := make(map[string]string)
	if err != nil {
		return mounts
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		mounts[fields[0]] = strings.ReplaceAll(fields[1], `\040`, " ")
	}
	return mounts
}

func lookupMountPoint(mounts map[string]string, devNode, devName string) string {
	if mp, ok := mounts[devNode]; ok {
		return mp
	}
	return mounts["/dev/"+devName]
}

// InspectStorageFS compiles partition layout, filesystem identity, and read-only risk files for devName.
func (t *LinuxTransport) InspectStorageFS(devName string) (usbparse.StorageFSReport, error) {
	base := filepath.Base(strings.TrimSpace(devName))
	devs, err := t.ListStorage()
	if err != nil {
		return usbparse.StorageFSReport{}, err
	}
	for _, d := range devs {
		if d.Name == base || strings.HasPrefix(base, d.Name) {
			return t.buildStorageFSReport(d), nil
		}
	}
	return usbparse.StorageFSReport{}, fmt.Errorf("%w: %s", ErrNotUSBDevice, devName)
}

func (t *LinuxTransport) buildStorageFSReport(d StorageDeviceInfo) usbparse.StorageFSReport {
	table := d.PartTableType
	switch table {
	case "":
		table = "UNKNOWN"
	case "DOS":
		table = "MBR"
	}
	rep := usbparse.StorageFSReport{TableType: table, PrimaryFS: "UNKNOWN", TotalBytes: d.SizeBytes}
	for i, p := range d.Partitions {
		rep.Partitions = append(rep.Partitions, usbparse.PartitionEntry{
			Index: i + 1, TypeName: p.FSType, Name: p.Label,
			Sectors: p.SizeBytes / sectorSizeBytes, SizeBytes: p.SizeBytes,
		})
		if rep.PrimaryFS == "UNKNOWN" && p.FSType != "" {
			rep.PrimaryFS, rep.Label, rep.UUID = p.FSType, p.Label, p.UUID
		}
		if p.Mounted {
			if risky, err := usbparse.ScanMountedRiskFiles(p.MountPoint, defaultRiskCap); err == nil {
				rep.SuspiciousFiles = append(rep.SuspiciousFiles, risky...)
			}
		}
	}
	slices.Sort(rep.SuspiciousFiles)
	rep.RiskCount = len(rep.SuspiciousFiles)
	return rep
}

// ScanStorageRisk performs a strictly read-only suspicious filename scan on mountPoint.
func (t *LinuxTransport) ScanStorageRisk(mountPoint string) ([]string, error) {
	return usbparse.ScanMountedRiskFiles(mountPoint, defaultRiskCap)
}

// MountPartition explicitly mounts a USB block partition via non-root udisksctl (never invoked automatically).
func (t *LinuxTransport) MountPartition(devNode string) (string, error) {
	clean, err := validateBlockDevNode(devNode)
	if err != nil {
		return "", err
	}
	if mp := lookupMountPoint(t.loadProcMounts(), clean, filepath.Base(clean)); mp != "" {
		return mp, nil
	}
	mp, err := t.mountExec(clean)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrMountFailed, err)
	}
	if mp == "" {
		mp = lookupMountPoint(t.loadProcMounts(), clean, filepath.Base(clean))
	}
	if mp == "" {
		return "", fmt.Errorf("%w: mountpoint not found after mount", ErrMountFailed)
	}
	return mp, nil
}

func validateBlockDevNode(devNode string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(devNode))
	base := filepath.Base(clean)
	if filepath.Dir(clean) != "/dev" || !strings.HasPrefix(base, "sd") || len(base) < 3 {
		return "", fmt.Errorf("%w: %s", ErrInvalidDevicePath, devNode)
	}
	if base[2] < 'a' || base[2] > 'z' {
		return "", fmt.Errorf("%w: %s", ErrInvalidDevicePath, devNode)
	}
	for i := 3; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			return "", fmt.Errorf("%w: %s", ErrInvalidDevicePath, devNode)
		}
	}
	return clean, nil
}

func execUdisksMount(devNode string) (string, error) {
	out, err := exec.Command("udisksctl", "mount", "--no-user-interaction", "-b", devNode).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	return parseUdisksMountOutput(string(out)), nil
}

func parseUdisksMountOutput(out string) string {
	_, after, ok := strings.Cut(strings.TrimSpace(out), " at ")
	if !ok {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(after), ".")
}

// RunFakeFlashProbe runs a non-destructive clamped (16|64|256 MB) temporary-file honesty probe on mountPoint.
func (t *LinuxTransport) RunFakeFlashProbe(
	ctx context.Context, mountPoint string, sizeMB int,
	progress func(phase string, doneMB, totalMB int),
) (usbparse.FlashHonestyReport, error) {
	return usbparse.RunFlashHonestyProbe(ctx, usbparse.FlashProbeOptions{
		MountDir:   mountPoint,
		TotalMB:    ClampProbeSizeMB(sizeMB),
		ProgressFn: progress,
	})
}
