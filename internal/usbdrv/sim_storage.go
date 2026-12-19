package usbdrv

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"usb-studio/internal/usbparse"
)

// ListStorage returns simulated USB mass-storage devices for the active scene.
func (t *SimTransport) ListStorage() ([]StorageDeviceInfo, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	out := make([]StorageDeviceInfo, len(t.spec.storage))
	copy(out, t.spec.storage)
	return out, nil
}

// InspectStorageFS returns the simulated StorageFSReport for devName.
func (t *SimTransport) InspectStorageFS(devName string) (usbparse.StorageFSReport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return usbparse.StorageFSReport{}, ErrClosed
	}
	base := filepath.Base(strings.TrimSpace(devName))
	for _, d := range t.spec.storage {
		if d.Name == base || strings.HasPrefix(base, d.Name) {
			return t.spec.fsReport, nil
		}
	}
	return usbparse.StorageFSReport{}, fmt.Errorf("%w: %s", ErrNotUSBDevice, devName)
}

// ScanStorageRisk scans a real directory if mountPoint exists on disk, else returns simulated scene risk files.
func (t *SimTransport) ScanStorageRisk(mountPoint string) ([]string, error) {
	if st, err := os.Stat(mountPoint); err == nil && st.IsDir() {
		return usbparse.ScanMountedRiskFiles(mountPoint, defaultRiskCap)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	return slices.Clone(t.spec.riskFiles), nil
}

// MountPartition marks a matching simulated partition mounted and returns its mountpoint.
func (t *SimTransport) MountPartition(devNode string) (string, error) {
	clean, err := validateBlockDevNode(devNode)
	if err != nil {
		return "", err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return "", ErrClosed
	}
	for di := range t.spec.storage {
		for pi := range t.spec.storage[di].Partitions {
			p := &t.spec.storage[di].Partitions[pi]
			if p.DevNode == clean {
				if p.MountPoint == "" {
					p.MountPoint = "/media/sim/" + p.Name
				}
				p.Mounted = true
				return p.MountPoint, nil
			}
		}
	}
	return "", fmt.Errorf("%w: %s", ErrNotUSBDevice, clean)
}

// RunFakeFlashProbe runs a real usbparse.RunFlashHonestyProbe if mountPoint is an existing local directory,
// or returns the deterministic simulated flash-honesty verdict for virtual sim mount paths.
func (t *SimTransport) RunFakeFlashProbe(
	ctx context.Context, mountPoint string, sizeMB int,
	progress func(phase string, doneMB, totalMB int),
) (usbparse.FlashHonestyReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return usbparse.FlashHonestyReport{Verdict: usbparse.VerdictCancelled, CorruptBlockIdx: -1, Summary: "Flash honesty probe cancelled"}, err
	}
	clamped := ClampProbeSizeMB(sizeMB)
	if st, err := os.Stat(mountPoint); err == nil && st.IsDir() {
		return usbparse.RunFlashHonestyProbe(ctx, usbparse.FlashProbeOptions{
			MountDir: mountPoint, TotalMB: clamped, ProgressFn: progress,
		})
	}
	return t.runSimulatedFlashProbe(clamped, progress)
}

func (t *SimTransport) runSimulatedFlashProbe(clamped int, progress func(phase string, doneMB, totalMB int)) (usbparse.FlashHonestyReport, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return usbparse.FlashHonestyReport{}, ErrClosed
	}
	rep := t.spec.flashRep
	t.mu.Unlock()

	if rep.Verdict == "" {
		return usbparse.FlashHonestyReport{Verdict: usbparse.VerdictNANDIOError, CorruptBlockIdx: -1, Summary: "No USB storage device attached"}, ErrNotUSBDevice
	}
	rep.TestedMB = clamped
	if rep.Verdict == usbparse.VerdictGenuine {
		rep.VerifiedMB = clamped
		rep.Summary = fmt.Sprintf("GENUINE: Verified %d/%d MB (W %.1f MB/s, R %.1f MB/s)", clamped, clamped, rep.WriteMBs, rep.ReadMBs)
	}
	if progress != nil {
		progress("write", clamped/2, clamped)
		progress("write", clamped, clamped)
		progress("verify", min(rep.VerifiedMB, clamped), clamped)
	}
	return rep, nil
}
