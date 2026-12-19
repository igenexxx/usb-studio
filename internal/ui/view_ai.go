package ui

import (
	"fmt"

	"usb-studio/internal/config"
	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbengine"
)

func (a *App) handleAIKey(act input.KeyAction) {
	findings := a.snap.Advisor.Findings
	switch act {
	case input.KeyUp:
		if len(findings) > 0 {
			a.views.ai.Cursor = (a.views.ai.Cursor + len(findings) - 1) % len(findings)
		}
	case input.KeyDown:
		if len(findings) > 0 {
			a.views.ai.Cursor = (a.views.ai.Cursor + 1) % len(findings)
		}
	case input.KeyEnter, input.KeySoft4:
		a.jumpToSelectedFinding()
	case input.KeySoft5:
		a.actionScanNow()
	case input.KeySoft6:
		a.actionExportJSON()
	case input.KeySoft7:
		a.OpenHelp()
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeyLeft:
		a.CycleTab(-1)
	}
}

func (a *App) jumpToSelectedFinding() {
	findings := a.snap.Advisor.Findings
	if len(findings) == 0 {
		return
	}
	f := findings[a.views.ai.Cursor%len(findings)]
	target, ok := TabFromName(f.TargetTab)
	if !ok {
		target = TabHome
	}
	if target >= TabTree && !a.snap.Settings.ExpertMode && a.engine != nil {
		_ = a.engine.UpdateSettings(func(s *config.Settings) { s.ExpertMode = true })
		a.RefreshSnapshot()
	}
	a.SetTab(target)
	a.SetToast("Jump -> "+target.Title(), severityColor(f.Severity))
}

func (a *App) drawAI(c *fb.Canvas) {
	a.drawAIFindings(c, 4, 19, 312, 76)
	a.drawAIModelsPanel(c, 4, 97, 312, 52)
	a.drawNavBarStyled(c,
		[5]string{"JUMP", "SCAN", "EXP", "HELP", "NEXT"},
		[5]uint16{fb.ColMagenta, fb.ColCyan, fb.ColEmerald, 0, fb.ColCyan},
	)
}

func (a *App) drawAIFindings(c *fb.Canvas, x, y, w, h int) {
	drawPanel(c, x, y, w, h, fb.ColBorder)
	findings := a.snap.Advisor.Findings
	if len(findings) == 0 {
		c.DrawTextCentered(x+w/2, y+h/2-4, "USBAdvisor: All systems nominal", fb.ColEmerald, 1)
		return
	}
	const maxRows = 3
	cur := a.views.ai.Cursor % len(findings)
	start := 0
	if cur >= maxRows {
		start = cur - maxRows + 1
	}
	ry := y + 3
	for i := start; i < min(len(findings), start+maxRows); i++ {
		f := findings[i]
		sel := i == cur
		sCol := severityColor(f.Severity)
		bg, bdr := fb.ColSurfaceAlt, fb.ColBorder
		if sel {
			bg, bdr = fb.ColNavActive, fb.ColCyan
		}
		c.FillRect(x+3, ry, w-6, 22, bg)
		c.DrawRect(x+3, ry, w-6, 22, bdr)

		c.DrawBadge(x+6, ry+2, severityShort(f.Severity), fb.ColBg, sCol)
		c.DrawText(x+38, ry+3, truncate(asciiClean(f.Title), 36), fb.ColFg, 1)
		actTxt := f.Action
		if actTxt == "" {
			actTxt = f.Detail
		}
		c.DrawText(x+38, ry+13, truncate(asciiClean(actTxt), 42), fb.ColMuted, 1)
		ry += 24
	}
}

func severityShort(sev string) string {
	switch sev {
	case usbengine.SevCritical:
		return "CRIT"
	case usbengine.SevWarn:
		return "WARN"
	default:
		return "INFO"
	}
}

func (a *App) drawAIModelsPanel(c *fb.Canvas, x, y, w, h int) {
	n := a.snap.Neural
	bdr := fb.ColMagenta
	if !n.AllLoaded {
		bdr = fb.ColAmber
	}
	drawPanel(c, x, y, w, h, bdr)
	c.DrawText(x+5, y+3, "ON-DEVICE INT8 .CZML MODELS (3)", fb.ColMagenta, 1)

	models := [3]usbengine.NeuralModelStatus{n.ThreatNet, n.HIDBurstNet, n.PowerAE}
	ry := y + 15
	for _, m := range models {
		drawModelStatusRow(c, x+5, ry, w-10, m)
		ry += 12
	}
}

func drawModelStatusRow(c *fb.Canvas, x, y, w int, m usbengine.NeuralModelStatus) {
	dotCol := fb.ColRed
	if m.Loaded {
		dotCol = fb.ColEmerald
	}
	c.FillCircle(x+4, y+4, 2, dotCol)
	lbl := fmt.Sprintf("D%d %s", m.Domain, truncate(m.Name, 17))
	c.DrawText(x+10, y+1, lbl, fb.ColFg, 1)

	src, srcCol := "EMB", fb.ColCyan
	if m.IsOverride {
		src, srcCol = "OVR", fb.ColAmber
	} else if !m.Loaded {
		src, srcCol = "OFF", fb.ColRed
	}
	c.DrawText(x+164, y+1, src, srcCol, 1)

	meta := fmt.Sprintf("v%d %s", m.Version, formatBytes(uint64(max(0, m.ByteSize))))
	if !m.Loaded {
		meta = "not loaded"
	}
	c.DrawText(x+w-len(meta)*6, y+1, meta, fb.ColMuted, 1)
}
