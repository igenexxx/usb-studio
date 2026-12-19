package ui

import (
	"context"
	"fmt"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
)

func (a *App) handlePowerKey(act input.KeyAction) {
	switch act {
	case input.KeyEnter:
		a.OpenActionSheet()
	case input.KeySoft4:
		a.actionTarePower()
	case input.KeySoft5:
		a.actionRunCableTest()
	case input.KeySoft6:
		a.actionDumpBlackBox()
	case input.KeySoft7:
		a.OpenHelp()
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeyLeft:
		a.CycleTab(-1)
	}
}

func (a *App) actionRunCableTest() {
	if a.engine == nil {
		return
	}
	p := a.engine.RunCableTest(context.Background())
	a.RefreshSnapshot()
	a.SetToast("Cable: "+cableShortLabel(p.CableVerdict), cableColor(p.CableVerdict))
}

func (a *App) actionDumpBlackBox() {
	if a.engine == nil {
		return
	}
	bb, err := a.engine.ControlBlackBox("dump")
	if err != nil {
		a.SetToast("Black-Box err: "+err.Error(), fb.ColRed)
		return
	}
	a.reloadSaved()
	a.RefreshSnapshot()
	a.SetToast("Saved "+truncate(bb.LastDumpFile, 28), fb.ColAmber)
}

func (a *App) drawPower(c *fb.Canvas) {
	a.drawPowerVerdictBanner(c)
	a.drawPowerOscillograph(c, 4, 41, 312, 74)
	a.drawPowerFooter(c)
	a.drawNavBarStyled(c,
		[5]string{"TARE", "TEST", "DUMP", "HELP", "NEXT"},
		[5]uint16{fb.ColCyan, fb.ColEmerald, fb.ColAmber, 0, fb.ColCyan},
	)
}

func (a *App) drawPowerVerdictBanner(c *fb.Canvas) {
	p := a.snap.Power
	col := cableColor(p.CableVerdict)
	lbl := cableShortLabel(p.CableVerdict)
	drawPanel(c, 4, 19, 312, 20, col)

	bw := max(68, len(lbl)*6+8)
	c.FillRect(5, 20, bw, 18, col)
	c.DrawTextCentered(5+bw/2, 25, lbl, fb.ColBg, 1)

	line1 := fmt.Sprintf("VBUS %.2fV (sag %.0fmV)  dI %+.0fmA", p.Sample.VBUSMV/1000.0, p.DeltaMV, p.DeltaMA)
	c.DrawText(bw+10, 21, truncate(line1, 36), fb.ColFg, 1)
	line2 := fmt.Sprintf("bMaxPwr:%dmA  Peak:%.0fmA  Bat:%d%%", p.DeclaredMaxMA, p.PeakInrushMA, p.Sample.CapacityPct)
	c.DrawText(bw+10, 30, truncate(line2, 36), fb.ColMuted, 1)
}

func (a *App) drawPowerOscillograph(c *fb.Canvas, x, y, w, h int) {
	p := a.snap.Power
	drawPanel(c, x, y, w, h, fb.ColBorder)
	c.DrawText(x+4, y+3, "V(mV)", fb.ColCyan, 1)
	c.DrawText(x+40, y+3, fmt.Sprintf("%.0fmV", p.Sample.VBUSMV), fb.ColFg, 1)
	c.DrawText(x+96, y+3, "dI(mA)", fb.ColAmber, 1)
	c.DrawText(x+138, y+3, fmt.Sprintf("%+.0fmA", p.DeltaMA), fb.ColFg, 1)

	histV := float64SliceTo32(p.HistoryMV)
	histI := float64SliceTo32(p.HistoryMA)

	px, py, pw, ph := x+34, y+15, w-39, h-20
	c.DrawRect(px, py, pw, ph, fb.ColSurfaceAlt)
	c.DrawText(x+4, py+2, "5.2V", fb.ColMuted, 1)
	c.DrawText(x+4, py+ph/2-3, "4.8V", fb.ColMuted, 1)
	c.DrawText(x+4, py+ph-8, "4.4V", fb.ColMuted, 1)

	if len(histV) < 2 && len(histI) < 2 {
		c.DrawTextCentered(px+pw/2, py+ph/2-3, "Collecting BQ27220 / VBUS samples...", fb.ColMuted, 1)
		return
	}
	_, hiI := minMaxF32(histI, 0, 500)
	maxI := max(float32(500), hiI*1.15)
	c.DrawDualSparkline(px+1, py+1, pw-2, ph-2,
		histV, 4400, 5250, fb.ColCyan,
		histI, 0, maxI, fb.ColAmber,
	)
}

func (a *App) drawPowerFooter(c *fb.Canvas) {
	p := a.snap.Power
	ae := p.PowerML
	bdr := fb.ColBorder
	aeCol := fb.ColEmerald
	aeLbl := fmt.Sprintf("PowerAE Z=%.1f OK", ae.AnomalyZ)
	if ae.IsAnomaly {
		bdr, aeCol = fb.ColRed, fb.ColRed
		aeLbl = fmt.Sprintf("PowerAE Z=%.1f ANOM!", ae.AnomalyZ)
	}
	drawPanel(c, 4, 117, 312, 32, bdr)
	c.DrawText(8, 121, aeLbl, aeCol, 1)

	reason := p.CableSummary
	if ae.IsAnomaly && ae.FaultReason != "" {
		reason = ae.FaultReason
	}
	c.DrawText(8, 131, truncate(asciiClean(reason), 49), fb.ColFg, 1)

	bat := fmt.Sprintf("BAT %.2fV %.1fC  BB:%d/%d",
		p.Sample.BatteryMV/1000.0, p.Sample.BatTempC, a.snap.BlackBox.BufferedSamples, a.snap.BlackBox.DumpCount)
	c.DrawText(8, 140, truncate(bat, 49), fb.ColMuted, 1)
}
