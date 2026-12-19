package ui

import (
	"fmt"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbengine"
)

func (a *App) handleHomeKey(act input.KeyAction) {
	switch act {
	case input.KeyEnter:
		a.OpenActionSheet()
	case input.KeyLeft:
		a.CycleTab(-1)
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeySoft4:
		a.actionScanNow()
	case input.KeySoft5:
		a.actionToggleShield()
	case input.KeySoft6:
		a.actionTarePower()
	case input.KeySoft7:
		a.OpenHelp()
	}
}

func (a *App) drawHome(c *fb.Canvas) {
	a.drawHomeVerdict(c)
	a.drawHomeKPIs(c)
	a.drawHomePowerSpark(c)
	a.drawHomeAdvisorStrip(c)
	shldCol := fb.ColEmerald
	if !a.snap.HID.ShieldEnabled {
		shldCol = fb.ColRed
	}
	a.drawNavBarStyled(c,
		[5]string{"SCAN", "SHLD", "TARE", "HELP", "NEXT"},
		[5]uint16{fb.ColCyan, shldCol, fb.ColAmber, 0, fb.ColCyan},
	)
}

func (a *App) drawHomeVerdict(c *fb.Canvas) {
	h := a.snap.Home
	badge, col := homeVerdictBadge(h)
	drawPanel(c, 4, 19, 312, 20, col)
	c.FillRect(5, 20, 54, 18, col)
	c.DrawTextCentered(32, 25, badge, fb.ColBg, 1)
	c.DrawText(63, 21, truncate(asciiClean(h.Headline), 31), col, 1)
	c.DrawText(63, 30, truncate(asciiClean(h.Summary), 41), fb.ColMuted, 1)
}

func homeVerdictBadge(h usbengine.HomeVerdict) (string, uint16) {
	switch h.StatusLevel {
	case usbengine.StatusCritical:
		return "BADUSB!", fb.ColRed
	case usbengine.StatusWarn:
		return "WARN", fb.ColAmber
	case usbengine.StatusADBMode:
		return "ADB MODE", fb.ColCyan
	default:
		return "SAFE", fb.ColEmerald
	}
}

func (a *App) drawHomeKPIs(c *fb.Canvas) {
	a.drawHomeHostCard(c, 4, 41, 154, 23)
	a.drawHomeThreatCard(c, 162, 41, 154, 23)
	a.drawHomeCableCard(c, 4, 66, 154, 23)
	a.drawHomeStorageHIDCard(c, 162, 66, 154, 23)
}

func (a *App) drawHomeHostCard(c *fb.Canvas, x, y, w, h int) {
	host := a.snap.Topology.HostState
	col := fb.ColEmerald
	modeTxt := "HOST OTG"
	if host.Mode == usbdrv.HostModeADBDevice {
		col = fb.ColCyan
		modeTxt = "ADB/DEV"
	} else if host.Mode == usbdrv.HostModeUnknown {
		col = fb.ColAmber
		modeTxt = "UNKNOWN"
	}
	drawPanel(c, x, y, w, h, fb.ColBorder)
	c.DrawText(x+4, y+3, "HOST/OTG", fb.ColMuted, 1)
	c.DrawText(x+w-len(modeTxt)*6-4, y+3, modeTxt, col, 1)
	detail := fmt.Sprintf("%d USB dev  %d trusted", len(a.snap.Topology.Devices), a.snap.KnownCount)
	if host.Mode == usbdrv.HostModeADBDevice {
		detail = "Flip USB-SW to HOST"
	}
	c.DrawText(x+4, y+13, truncate(detail, 24), fb.ColFg, 1)
}

func (a *App) drawHomeThreatCard(c *fb.Canvas, x, y, w, h int) {
	grade := a.snap.Home.WorstGrade
	if grade == "" {
		grade = "-"
	}
	col := gradeColor(grade)
	drawPanel(c, x, y, w, h, fb.ColBorder)
	c.DrawText(x+4, y+3, "THREAT GRADE", fb.ColMuted, 1)
	c.DrawBadge(x+w-30, y+2, "G:"+grade, fb.ColBg, col)
	shld := "SHIELD:ON"
	sCol := fb.ColEmerald
	if !a.snap.HID.ShieldEnabled {
		shld = "SHIELD:OFF!"
		sCol = fb.ColRed
	}
	c.DrawText(x+4, y+13, shld, sCol, 1)
	if a.snap.HID.BlockedKeyCount > 0 {
		c.DrawText(x+82, y+13, fmt.Sprintf("BLK:%d", a.snap.HID.BlockedKeyCount), fb.ColAmber, 1)
	}
}

func (a *App) drawHomeCableCard(c *fb.Canvas, x, y, w, h int) {
	p := a.snap.Power
	col := cableColor(p.CableVerdict)
	drawPanel(c, x, y, w, h, fb.ColBorder)
	c.DrawText(x+4, y+3, "CABLE", fb.ColMuted, 1)
	lbl := cableShortLabel(p.CableVerdict)
	c.DrawText(x+w-len(lbl)*6-4, y+3, lbl, col, 1)
	c.DrawText(x+4, y+13, fmt.Sprintf("%.2fV dI:%+.0fmA", p.Sample.VBUSMV/1000.0, p.DeltaMA), fb.ColFg, 1)
}

func (a *App) drawHomeStorageHIDCard(c *fb.Canvas, x, y, w, h int) {
	drawPanel(c, x, y, w, h, fb.ColBorder)
	c.DrawText(x+4, y+3, "STORAGE/HID", fb.ColMuted, 1)
	if rep := a.snap.Storage.ProbeReport; rep != nil {
		col := fb.ColEmerald
		if rep.Verdict != "GENUINE" {
			col = fb.ColRed
		}
		c.DrawText(x+4, y+13, truncate(rep.Verdict, 24), col, 1)
		return
	}
	if a.snap.HID.Burst.IsRoboticBurst {
		c.DrawText(x+4, y+13, fmt.Sprintf("DUCKY! %.0fWPM %.0fms", a.snap.HID.Burst.BurstWPM, a.snap.HID.Burst.MeanIKIMs), fb.ColRed, 1)
		return
	}
	if len(a.snap.Storage.Devices) > 0 {
		d := a.snap.Storage.Devices[0]
		c.DrawText(x+4, y+13, truncate(fmt.Sprintf("%s %s", formatBytes(d.SizeBytes), d.Model), 24), fb.ColCyan, 1)
		return
	}
	c.DrawText(x+4, y+13, fmt.Sprintf("HID:%d MIDI:%d", len(a.snap.HID.Devices), len(a.snap.MIDI.Devices)), fb.ColFg, 1)
}

func (a *App) drawHomePowerSpark(c *fb.Canvas) {
	x, y, w, h := 4, 91, 312, 39
	drawPanel(c, x, y, w, h, fb.ColBorder)
	p := a.snap.Power
	c.DrawText(x+4, y+3, "VBUS dI", fb.ColMuted, 1)
	c.DrawText(x+52, y+3, fmt.Sprintf("%+.0fmA", p.DeltaMA), fb.ColAmber, 1)
	c.DrawText(x+106, y+3, fmt.Sprintf("V:%.2fV", p.Sample.VBUSMV/1000.0), fb.ColCyan, 1)

	aeTxt, aeCol := fmt.Sprintf("AE Z=%.1f", p.PowerML.AnomalyZ), fb.ColEmerald
	if p.PowerML.IsAnomaly {
		aeTxt, aeCol = fmt.Sprintf("AE Z=%.1f!", p.PowerML.AnomalyZ), fb.ColRed
	}
	c.DrawText(x+w-len(aeTxt)*6-4, y+3, aeTxt, aeCol, 1)

	hist := float64SliceTo32(p.HistoryMA)
	c.HLine(x+4, y+25, w-8, fb.ColSurfaceAlt)
	if len(hist) >= 2 {
		lo, hi := minMaxF32(hist, 0, 500)
		c.DrawSparkline(x+4, y+13, w-8, 22, hist, min(0, lo-10), hi+20, fb.ColCyan)
	} else {
		c.DrawTextCentered(x+w/2, y+20, "Sampling VBUS current trace...", fb.ColMuted, 1)
	}
}

func (a *App) drawHomeAdvisorStrip(c *fb.Canvas) {
	adv := a.snap.Advisor
	col := statusColor(a.snap.Home.StatusLevel)
	c.FillRect(4, 133, 312, 15, fb.ColSurfaceAlt)
	c.DrawRect(4, 133, 312, 15, col)
	c.FillRect(5, 134, 24, 13, col)
	c.DrawText(7, 137, "AI>", fb.ColBg, 1)
	txt := adv.Headline
	if len(adv.Findings) > 0 && adv.Findings[0].Action != "" {
		txt = adv.Findings[0].Action + " - " + adv.Findings[0].Title
	}
	c.DrawText(33, 137, truncate(asciiClean(txt), 46), fb.ColFg, 1)
}
