package usbengine

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"usb-studio/internal/config"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbparse"
)

// RefreshStorage enumerates attached USB-backed mass-storage block devices.
func (e *Engine) RefreshStorage(ctx context.Context) ([]usbdrv.StorageDeviceInfo, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.hwMu.Lock()
	devs, err := e.deps.tr.ListStorage()
	e.hwMu.Unlock()
	if err != nil {
		return nil, err
	}

	e.mu.Lock()
	e.state.storage.snap.Devices = devs
	e.state.updatedAt = time.Now().UTC()
	e.mu.Unlock()
	return slices.Clone(devs), nil
}

// InspectStorageFS parses partition table and filesystem metadata for devName (or first USB disk if empty).
func (e *Engine) InspectStorageFS(ctx context.Context, devName string) (*usbparse.StorageFSReport, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	target := strings.TrimSpace(devName)
	if target == "" {
		target = e.firstStorageDeviceName(ctx)
	}
	if target == "" {
		return nil, usbdrv.ErrNotUSBDevice
	}

	e.hwMu.Lock()
	rep, err := e.deps.tr.InspectStorageFS(target)
	e.hwMu.Unlock()
	if err != nil {
		return nil, err
	}

	cp := rep
	cp.Partitions = slices.Clone(rep.Partitions)
	cp.SuspiciousFiles = slices.Clone(rep.SuspiciousFiles)

	e.mu.Lock()
	e.state.storage.snap.SelectedFS = &cp
	e.state.updatedAt = time.Now().UTC()
	e.mu.Unlock()
	return &cp, nil
}

// ScanStorageRisk performs a read-only suspicious filename scan on mountOrDev.
func (e *Engine) ScanStorageRisk(ctx context.Context, mountOrDev string) (*RiskScanReport, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	mountPoint := e.resolveStorageMountPoint(ctx, mountOrDev)
	if mountPoint == "" {
		return nil, ErrStorageNotMounted
	}

	e.hwMu.Lock()
	files, err := e.deps.tr.ScanStorageRisk(mountPoint)
	e.hwMu.Unlock()
	if err != nil {
		return nil, err
	}

	rep := &RiskScanReport{
		Target:          mountPoint,
		SuspiciousFiles: slices.Clone(files),
		RiskCount:       len(files),
		ScannedAt:       time.Now().UTC(),
	}
	e.mu.Lock()
	e.state.storage.snap.RiskReport = rep
	e.state.updatedAt = rep.ScannedAt
	e.mu.Unlock()
	return rep, nil
}

// MountStoragePartition explicitly mounts a USB storage partition via non-root udisksctl/gio.
func (e *Engine) MountStoragePartition(ctx context.Context, devNode string) (string, error) {
	if ctx != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	e.hwMu.Lock()
	mountPoint, err := e.deps.tr.MountPartition(devNode)
	e.hwMu.Unlock()
	if err != nil {
		return "", err
	}
	_, _ = e.RefreshStorage(ctx)
	return mountPoint, nil
}

// RunFakeFlashTest runs a non-destructive clamped (16|64|256 MB) write/readback flash honesty probe.
// Domain Invariant #4: strictly requires confirmStorage == true.
func (e *Engine) RunFakeFlashTest(
	ctx context.Context,
	mountOrDev string,
	sizeMB int,
	confirmStorage bool,
) (*usbparse.FlashHonestyReport, error) {
	if !confirmStorage {
		return nil, ErrConfirmRequired
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	clamped := e.resolveClampedProbeSize(sizeMB)
	mountPoint := e.resolveStorageMountPoint(ctx, mountOrDev)
	if mountPoint == "" {
		return nil, ErrStorageNotMounted
	}

	e.setProbeRunning(true, 0, clamped)
	defer e.setProbeRunning(false, 1.0, clamped)

	rep, err := e.deps.tr.RunFakeFlashProbe(ctx, mountPoint, clamped, e.onFlashProbeProgress)
	if err != nil {
		return nil, err
	}

	cp := rep
	now := time.Now().UTC()
	e.mu.Lock()
	e.state.storage.snap.ProbeReport = &cp
	e.state.storage.snap.ProbeProgress = 1.0
	e.state.updatedAt = now
	e.mu.Unlock()

	e.samplePowerOnce(now)
	if isFakeFlashReport(&cp) {
		e.publishAndMaybeDump(USBEvent{
			Type:         EventFakeFlashDetected,
			FlashVerdict: cp.Verdict,
			Summary:      cp.Summary,
			Details: map[string]any{
				"mount_point": mountPoint,
				"tested_mb":   cp.TestedMB,
				"verified_mb": cp.VerifiedMB,
				"corrupt_blk": cp.CorruptBlockIdx,
			},
		}, now)
	}
	return &cp, nil
}

// SetProbeSizeMB validates and persists the default flash honesty probe size ({16, 64, 256} MB).
func (e *Engine) SetProbeSizeMB(sizeMB int) error {
	if !config.IsValidProbeSizeMB(sizeMB) {
		return fmt.Errorf("%w: got %d", ErrInvalidProbeSize, sizeMB)
	}
	return e.UpdateSettings(func(s *config.Settings) {
		s.DefaultProbeSizeMB = sizeMB
	})
}

func (e *Engine) onFlashProbeProgress(phase string, doneMB, totalMB int) {
	if totalMB <= 0 {
		return
	}
	frac := float64(doneMB) / float64(totalMB)
	if phase == "write" {
		frac *= 0.5
	} else {
		frac = 0.5 + frac*0.5
	}
	frac = max(0.0, min(frac, 1.0))

	e.mu.Lock()
	e.state.storage.snap.ProbeProgress = frac
	e.mu.Unlock()
}

func (e *Engine) setProbeRunning(running bool, progress float64, sizeMB int) {
	e.mu.Lock()
	e.state.storage.snap.ProbeRunning = running
	e.state.storage.snap.ProbeSizeMB = sizeMB
	if running {
		e.state.storage.snap.ProbeProgress = progress
	}
	e.mu.Unlock()
}

func (e *Engine) resolveClampedProbeSize(sizeMB int) int {
	if sizeMB <= 0 {
		e.mu.Lock()
		sizeMB = e.state.settings.DefaultProbeSizeMB
		e.mu.Unlock()
	}
	return config.ClampProbeSizeMB(sizeMB)
}

func (e *Engine) firstStorageDeviceName(ctx context.Context) string {
	devs := e.cachedOrRefreshedStorage(ctx)
	if len(devs) == 0 {
		return ""
	}
	return devs[0].Name
}

func (e *Engine) resolveStorageMountPoint(ctx context.Context, mountOrDev string) string {
	target := strings.TrimSpace(mountOrDev)
	devs := e.cachedOrRefreshedStorage(ctx)
	if target == "" {
		return firstMountedPartition(devs)
	}
	if mp := matchStorageDeviceMount(devs, target); mp != "" {
		return mp
	}
	if strings.HasPrefix(target, "/dev/") {
		return ""
	}
	return target
}

func (e *Engine) cachedOrRefreshedStorage(ctx context.Context) []usbdrv.StorageDeviceInfo {
	e.mu.Lock()
	devs := slices.Clone(e.state.storage.snap.Devices)
	e.mu.Unlock()
	if len(devs) > 0 {
		return devs
	}
	refreshed, _ := e.RefreshStorage(ctx)
	return refreshed
}

func firstMountedPartition(devs []usbdrv.StorageDeviceInfo) string {
	for _, d := range devs {
		for _, p := range d.Partitions {
			if p.Mounted && p.MountPoint != "" {
				return p.MountPoint
			}
		}
	}
	return ""
}

func matchStorageDeviceMount(devs []usbdrv.StorageDeviceInfo, target string) string {
	base := filepath.Base(target)
	for _, d := range devs {
		matchDisk := d.Name == base || d.DevNode == target
		for _, p := range d.Partitions {
			if !p.Mounted || p.MountPoint == "" {
				continue
			}
			if matchDisk || p.Name == base || p.DevNode == target || p.MountPoint == target {
				return p.MountPoint
			}
		}
	}
	return ""
}
