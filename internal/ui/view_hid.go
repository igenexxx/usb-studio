package ui

import (
	"fmt"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
)

// SetHIDFilter sets the HID Sniffer stream filter (0=ALL, 1=KEY, 2=PAD).
func (a *App) SetHIDFilter(mode int) {
	a.views.hid.FilterMode = ((mode % 3) + 3) % 3
}

func (a *App) handleHIDKey(act input.KeyAction) {
	switch act {
	case input.KeyEnter:
		a.OpenActionSheet()
	case input.KeySoft4:
		a.actionToggleShield()
	case input.KeySoft5:
		a.actionClearHID()
	case input.KeySoft6:
		a.actionCycleHIDFilter()
	case input.KeySoft7:
		a.actionExportJSON()
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeyLeft:
		a.CycleTab(-1)
	}
}

func (a *App) actionClearHID() {
	if a.engine == nil {
		return
	}
	a.engine.ClearHIDBuffer()
	a.RefreshSnapshot()
	a.SetToast("HID buffer & metrics cleared", fb.ColCyan)
}

func (a *App) actionCycleHIDFilter() {
	a.views.hid.FilterMode = (a.views.hid.FilterMode + 1) % 3
	a.SetToast("HID Filter: "+hidFilterName(a.views.hid.FilterMode), fb.ColCyan)
}

func hidFilterName(mode int) string {
	switch mode {
	case hidFilterKey:
		return "KEY"
	case hidFilterPad:
		return "PAD"
	default:
		return "ALL"
	}
}

func (a *App) drawHID(c *fb.Canvas) {
	a.drawHIDStatusBar(c)
	a.drawHIDIKIChart(c, 4, 38, 162, 82)
	a.drawHIDEventStream(c, 169, 38, 147, 82)
	a.drawHIDPreviewStrip(c)

	shldCol := fb.ColEmerald
	if !a.snap.HID.ShieldEnabled {
		shldCol = fb.ColRed
	}
	a.drawNavBarStyled(c,
		[5]string{"SHLD", "CLR", "MODE", "SAVE", "NEXT"},
		[5]uint16{shldCol, fb.ColAmber, fb.ColCyan, fb.ColMagenta, fb.ColCyan},
	)
}

func (a *App) drawHIDStatusBar(c *fb.Canvas) {
	h := a.snap.HID
	drawPanel(c, 4, 19, 312, 17, fb.ColBorder)

	shldLbl, shldCol := "HID SHIELD [ON]", fb.ColEmerald
	if !h.ShieldEnabled {
		shldLbl, shldCol = "SHIELD [OFF!]", fb.ColRed
	}
	c.DrawBadge(7, 22, shldLbl, fb.ColBg, shldCol)

	mlLbl, mlCol := hidBurstBadge(h.Burst, h.BurstML)
	c.DrawBadge(108, 22, mlLbl, fb.ColBg, mlCol)

	modeLbl := hidFilterName(a.views.hid.FilterMode)
	c.DrawBadge(200, 22, modeLbl, fb.ColCyan, fb.ColSurfaceAlt)

	blk := fmt.Sprintf("BLK:%d", h.BlockedKeyCount)
	c.DrawText(312-len(blk)*6-3, 24, blk, fb.ColAmber, 1)
}

func hidBurstBadge(b usbparse.HIDBurstMetrics, ml usbml.HIDBurstResult) (string, uint16) {
	isDucky := b.IsRoboticBurst || (ml.Valid && (ml.InjectionProb >= 0.60 || ml.ClassIdx == usbml.HIDBurstInjectionClassIdx))
	if isDucky {
		if ml.Valid {
			return fmt.Sprintf("DUCKY! %.0f%%", max(ml.InjectionProb, ml.Confidence)*100), fb.ColRed
		}
		return "DUCKY! BURST", fb.ColRed
	}
	if b.KeyCount > 0 {
		return "HUMAN OK", fb.ColEmerald
	}
	return "IDLE HID", fb.ColMuted
}

func (a *App) drawHIDIKIChart(c *fb.Canvas, x, y, w, h int) {
	b := a.snap.HID.Burst
	drawPanel(c, x, y, w, h, fb.ColBorder)
	c.DrawText(x+4, y+3, "IKI ms", fb.ColMuted, 1)
	stat := fmt.Sprintf("%.0fms %.0fWPM", b.MeanIKIMs, b.BurstWPM)
	col := fb.ColCyan
	if b.IsRoboticBurst {
		col = fb.ColRed
	}
	c.DrawText(x+w-len(stat)*6-4, y+3, stat, col, 1)

	ikis := extractIKIBars(a.snap.HID.Events, 24)
	plotX, plotY, plotW, plotH := x+4, y+15, w-8, h-28
	c.HLine(plotX, plotY+plotH-1, plotW, fb.ColBorder)
	if len(ikis) == 0 {
		c.DrawTextCentered(x+w/2, plotY+plotH/2-4, "Awaiting keystrokes...", fb.ColMuted, 1)
	} else {
		barW := max(3, plotW/len(ikis)-1)
		for i, ms := range ikis {
			norm := min(float32(1.0), ms/180.0)
			bh := max(2, int(norm*float32(plotH-2)))
			bCol := fb.ColEmerald
			if ms < 25 {
				bCol = fb.ColRed
			} else if ms < 60 {
				bCol = fb.ColAmber
			}
			bx := plotX + i*(barW+1)
			c.FillRect(bx, plotY+plotH-1-bh, barW, bh, bCol)
		}
	}
	c.DrawText(x+4, y+h-10, fmt.Sprintf("Keys:%d CV:%.2f", b.KeyCount, b.CV), fb.ColMuted, 1)
}

func extractIKIBars(evs []usbparse.HIDEvent, limit int) []float32 {
	var bars []float32
	var lastTs int64
	hasLast := false
	for _, ev := range evs {
		if ev.Type != usbparse.EvKey || ev.Value != 1 {
			continue
		}
		if hasLast && ev.TimestampUs > lastTs {
			ms := float32(ev.TimestampUs-lastTs) / 1000.0
			bars = append(bars, ms)
		}
		lastTs = ev.TimestampUs
		hasLast = true
	}
	if len(bars) > limit {
		bars = bars[len(bars)-limit:]
	}
	return bars
}

func (a *App) drawHIDEventStream(c *fb.Canvas, x, y, w, h int) {
	drawPanel(c, x, y, w, h, fb.ColBorder)
	c.DrawText(x+4, y+3, "EXT HID STREAM", fb.ColCyan, 1)

	evs := filterHIDEvents(a.snap.HID.Events, a.views.hid.FilterMode)
	if len(evs) == 0 {
		c.DrawTextCentered(x+w/2, y+h/2-4, "No external events", fb.ColMuted, 1)
		return
	}
	const maxRows = 6
	start := max(0, len(evs)-maxRows)
	ry := y + 14
	for i := start; i < len(evs); i++ {
		lbl, col := formatHIDEventLine(evs[i])
		c.DrawText(x+4, ry, truncate(lbl, 23), col, 1)
		ry += 11
	}
}

func filterHIDEvents(evs []usbparse.HIDEvent, mode int) []usbparse.HIDEvent {
	var out []usbparse.HIDEvent
	for _, ev := range evs {
		switch mode {
		case hidFilterKey:
			if ev.Type == usbparse.EvKey && ev.Value == 1 {
				out = append(out, ev)
			}
		case hidFilterPad:
			if ev.Type == usbparse.EvAbs || ev.Type == usbparse.EvRel {
				out = append(out, ev)
			}
		default:
			if ev.Type == usbparse.EvKey && ev.Value != 1 {
				continue
			}
			out = append(out, ev)
		}
	}
	return out
}

func formatHIDEventLine(ev usbparse.HIDEvent) (string, uint16) {
	switch ev.Type {
	case usbparse.EvKey:
		name, _ := usbparse.KeyCodeName(ev.Code)
		if name == "" {
			name = fmt.Sprintf("KEY_%d", ev.Code)
		}
		return "KEY " + name, fb.ColFg
	case usbparse.EvRel:
		return fmt.Sprintf("REL c=%d v=%+d", ev.Code, ev.Value), fb.ColCyan
	case usbparse.EvAbs:
		return fmt.Sprintf("PAD ax%d=%d", ev.Code, ev.Value), fb.ColEmerald
	default:
		return fmt.Sprintf("EV t=%d c=%d", ev.Type, ev.Code), fb.ColMuted
	}
}

func (a *App) drawHIDPreviewStrip(c *fb.Canvas) {
	h := a.snap.HID
	bdr := fb.ColBorder
	if h.Burst.SuspiciousChord != "" || h.Burst.IsRoboticBurst {
		bdr = fb.ColRed
	}
	drawPanel(c, 4, 122, 312, 27, bdr)

	chord := h.Burst.SuspiciousChord
	if chord != "" {
		c.DrawBadge(8, 124, "CHORD:"+chord, fb.ColBg, fb.ColRed)
		c.DrawText(104, 126, truncate(asciiClean(h.BurstML.Label), 32), fb.ColMagenta, 1)
	} else {
		devName := "No external HID keyboard"
		if len(h.Devices) > 0 {
			devName = h.Devices[0].Name
		}
		c.DrawText(8, 125, truncate(asciiClean(devName), 48), fb.ColMuted, 1)
	}

	preview := h.RecentKeys
	if preview == "" {
		preview = "(empty)"
	}
	c.DrawText(8, 137, "TXT: "+truncate(asciiClean(preview), 44), fb.ColFg, 1)
}
