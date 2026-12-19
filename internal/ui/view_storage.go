package ui

import (
	"context"
	"fmt"
	"strings"

	"usb-studio/internal/config"
	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbengine"
	"usb-studio/internal/usbparse"
)

func (a *App) handleStorageKey(act input.KeyAction) {
	switch act {
	case input.KeyEnter:
		a.OpenActionSheet()
	case input.KeySoft4:
		a.views.storage.ConfirmProbe = false
		a.actionScanStorage()
	case input.KeySoft5:
		a.actionArmOrRunFlashProbe()
	case input.KeySoft6:
		a.views.storage.ConfirmProbe = false
		a.actionCycleProbeSize()
	case input.KeySoft7:
		a.views.storage.ConfirmProbe = false
		a.actionMountStorage()
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeyLeft:
		a.CycleTab(-1)
	}
}

func (a *App) actionScanStorage() {
	if a.engine == nil {
		return
	}
	ctx := context.Background()
	_, _ = a.engine.RefreshStorage(ctx)
	_, _ = a.engine.InspectStorageFS(ctx, "")
	_, _ = a.engine.ScanStorageRisk(ctx, "")
	a.RefreshSnapshot()
	a.SetToast("RO FS & risk scan complete", fb.ColCyan)
}

func (a *App) actionArmOrRunFlashProbe() {
	if a.engine == nil {
		return
	}
	if !a.views.storage.ConfirmProbe {
		a.views.storage.ConfirmProbe = true
		sz := a.snap.Storage.ProbeSizeMB
		a.SetToast(fmt.Sprintf("Press 5 TEST again for %dMB probe", sz), fb.ColAmber)
		return
	}
	a.views.storage.ConfirmProbe = false
	sz := a.snap.Storage.ProbeSizeMB
	rep, err := a.engine.RunFakeFlashTest(context.Background(), "", sz, true)
	if err != nil {
		a.SetToast("Probe err: "+err.Error(), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	col := fb.ColEmerald
	if rep.Verdict != usbparse.VerdictGenuine {
		col = fb.ColRed
	}
	a.SetToast("Flash Probe: "+rep.Verdict, col)
}

func (a *App) actionCycleProbeSize() {
	if a.engine == nil {
		return
	}
	sizes := config.AllowedProbeSizesMB
	cur := a.snap.Storage.ProbeSizeMB
	next := sizes[0]
	for i, s := range sizes {
		if s == cur {
			next = sizes[(i+1)%len(sizes)]
			break
		}
	}
	if err := a.engine.SetProbeSizeMB(next); err != nil {
		a.SetToast("Size err: "+err.Error(), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	a.SetToast(fmt.Sprintf("Probe size: %d MB", next), fb.ColCyan)
}

func (a *App) actionMountStorage() {
	if a.engine == nil {
		return
	}
	devNode := a.firstUnmountedPartition()
	if devNode == "" {
		a.SetToast("Partition already mounted or none", fb.ColAmber)
		return
	}
	mp, err := a.engine.MountStoragePartition(context.Background(), devNode)
	if err != nil {
		a.SetToast("Mount err: "+err.Error(), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	a.SetToast("Mounted "+truncate(mp, 26), fb.ColEmerald)
}

func (a *App) firstUnmountedPartition() string {
	for _, d := range a.snap.Storage.Devices {
		for _, p := range d.Partitions {
			if !p.Mounted && p.DevNode != "" {
				return p.DevNode
			}
		}
	}
	return ""
}

func (a *App) drawStorage(c *fb.Canvas) {
	st := a.snap.Storage
	if len(st.Devices) == 0 {
		a.drawStorageEmpty(c)
	} else {
		a.drawStorageDriveCard(c)
		a.drawStoragePartAndRisk(c)
		a.drawStorageProbeCard(c)
	}
	testCol := fb.ColAmber
	if a.views.storage.ConfirmProbe {
		testCol = fb.ColRed
	}
	a.drawNavBarStyled(c,
		[5]string{"SCAN", "TEST", "SIZE", "MNT", "NEXT"},
		[5]uint16{fb.ColCyan, testCol, fb.ColMagenta, fb.ColEmerald, fb.ColCyan},
	)
}

func (a *App) drawStorageEmpty(c *fb.Canvas) {
	drawPanel(c, 4, 20, 312, 128, fb.ColBorder)
	c.DrawTextCentered(fb.ScreenW/2, 56, "NO USB MASS STORAGE DETECTED", fb.ColAmber, 1)
	c.DrawTextCentered(fb.ScreenW/2, 74, "Attach a USB flash drive or SD reader", fb.ColFg, 1)
	c.DrawTextCentered(fb.ScreenW/2, 92, "Press 4 SCAN for read-only X-Ray", fb.ColCyan, 1)
}

func (a *App) drawStorageDriveCard(c *fb.Canvas) {
	d := a.snap.Storage.Devices[0]
	drawPanel(c, 4, 19, 312, 26, fb.ColBorder)
	title := fmt.Sprintf("%s %s (%s)", d.Vendor, d.Model, formatBytes(d.SizeBytes))
	c.DrawText(8, 22, truncate(asciiClean(title), 36), fb.ColFg, 1)

	pt := d.PartTableType
	if a.snap.Storage.SelectedFS != nil && a.snap.Storage.SelectedFS.TableType != "" {
		pt = a.snap.Storage.SelectedFS.TableType
	}
	if pt == "" {
		pt = "RAW"
	}
	c.DrawBadge(234, 21, truncate(pt, 4), fb.ColBg, fb.ColCyan)

	fs := storagePrimaryFS(a.snap.Storage)
	c.DrawBadge(272, 21, truncate(fs, 5), fb.ColBg, fb.ColEmerald)

	mnt := "UNMOUNTED (RO Safe)"
	if len(d.Partitions) > 0 && d.Partitions[0].Mounted {
		mnt = "MNT: " + d.Partitions[0].MountPoint
	}
	c.DrawText(8, 34, truncate(asciiClean(mnt), 48), fb.ColMuted, 1)
}

func storagePrimaryFS(st usbengine.StorageSnapshot) string {
	if st.SelectedFS != nil && st.SelectedFS.PrimaryFS != "" {
		return st.SelectedFS.PrimaryFS
	}
	if len(st.Devices) > 0 && len(st.Devices[0].Partitions) > 0 && st.Devices[0].Partitions[0].FSType != "" {
		return st.Devices[0].Partitions[0].FSType
	}
	return "RAW"
}

func (a *App) drawStoragePartAndRisk(c *fb.Canvas) {
	st := a.snap.Storage
	drawPanel(c, 4, 47, 312, 24, fb.ColBorder)

	// Visual MBR/GPT partition bar
	c.FillRect(8, 50, 140, 8, fb.ColSurfaceAlt)
	c.FillRect(9, 51, 134, 6, fb.ColCyan)
	c.DrawRect(8, 50, 140, 8, fb.ColBorder)

	risks := a.collectStorageRiskFiles()
	if len(risks) > 0 {
		c.DrawBadge(154, 49, fmt.Sprintf("RISK:%d", len(risks)), fb.ColBg, fb.ColRed)
		c.DrawText(206, 51, truncate(strings.Join(risks, ","), 17), fb.ColAmber, 1)
	} else {
		c.DrawBadge(154, 49, "RISK:0", fb.ColBg, fb.ColEmerald)
		c.DrawText(206, 51, "No autorun/.exe", fb.ColMuted, 1)
	}
	c.DrawText(8, 61, fmt.Sprintf("Probe Tier: %d MB   Non-destructive temp test", st.ProbeSizeMB), fb.ColMuted, 1)
}

func (a *App) collectStorageRiskFiles() []string {
	if a.snap.Storage.RiskReport != nil && len(a.snap.Storage.RiskReport.SuspiciousFiles) > 0 {
		return a.snap.Storage.RiskReport.SuspiciousFiles
	}
	if a.snap.Storage.SelectedFS != nil && len(a.snap.Storage.SelectedFS.SuspiciousFiles) > 0 {
		return a.snap.Storage.SelectedFS.SuspiciousFiles
	}
	return nil
}

func (a *App) drawStorageProbeCard(c *fb.Canvas) {
	st := a.snap.Storage
	rep := st.ProbeReport
	verdict, vCol := flashVerdictBadge(rep)
	drawPanel(c, 4, 73, 312, 76, vCol)

	c.FillRect(5, 74, 92, 16, vCol)
	c.DrawTextCentered(51, 79, verdict, fb.ColBg, 1)

	if rep != nil {
		spd := fmt.Sprintf("W:%.1f R:%.1f MB/s", rep.WriteMBs, rep.ReadMBs)
		c.DrawText(102, 79, spd, fb.ColFg, 1)
		frac := float32(rep.VerifiedMB) / float32(max(1, rep.TestedMB))
		c.DrawBarGauge(8, 95, 224, 10, frac, vCol, fb.ColBg, fb.ColBorder)
		c.DrawText(238, 96, fmt.Sprintf("%d/%d MB", rep.VerifiedMB, rep.TestedMB), vCol, 1)
		c.DrawText(8, 111, truncate(asciiClean(rep.Summary), 49), fb.ColFg, 1)
		lat := fmt.Sprintf("Peak Latency: %.1f ms   Corrupt Blk: %d", rep.LatencySpikeMs, rep.CorruptBlockIdx)
		c.DrawText(8, 123, truncate(lat, 49), fb.ColMuted, 1)
	} else {
		c.DrawText(102, 79, fmt.Sprintf("Tier: %d MB Ready", st.ProbeSizeMB), fb.ColCyan, 1)
		c.DrawBarGauge(8, 95, 224, 10, float32(st.ProbeProgress), fb.ColCyan, fb.ColBg, fb.ColBorder)
		c.DrawText(238, 96, fmt.Sprintf("%3.0f%%", st.ProbeProgress*100), fb.ColMuted, 1)
		c.DrawText(8, 111, "Press 5 TEST twice to run PRNG+CRC32 check", fb.ColFg, 1)
		c.DrawText(8, 123, "Writes .usb_studio_probe & deletes on exit", fb.ColMuted, 1)
	}

	if a.views.storage.ConfirmProbe {
		drawConfirmBanner(c, fmt.Sprintf("ARMED: Press 5 TEST again (%d MB) / Esc cancel", st.ProbeSizeMB))
	}
}

func flashVerdictBadge(rep *usbparse.FlashHonestyReport) (string, uint16) {
	if rep == nil {
		return "READY", fb.ColCyan
	}
	switch rep.Verdict {
	case usbparse.VerdictGenuine:
		return "GENUINE", fb.ColEmerald
	case usbparse.VerdictFakeWraparound:
		return "FAKE WRAP!", fb.ColRed
	case usbparse.VerdictFakeBlackhole:
		return "BLACKHOLE!", fb.ColRed
	case usbparse.VerdictNANDIOError:
		return "NAND ERR!", fb.ColRed
	default:
		return truncate(rep.Verdict, 10), fb.ColAmber
	}
}
