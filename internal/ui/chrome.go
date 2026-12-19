package ui

import (
	"fmt"
	"strings"

	"usb-studio/internal/fb"
	"usb-studio/internal/usbengine"
)

const (
	topBarH = 18 // y = 0..17
	mainY   = 18 // y = 18..150
	navBarY = 151
)

// navCentersX aligns the 5 contextual softkey tiles (4..8) to CardputerZero physical keys.
var navCentersX = [5]int{49, 105, 161, 217, 273}

func (a *App) drawHeader(c *fb.Canvas) {
	c.FillRect(0, 0, fb.ScreenW, topBarH, fb.ColNavBg)
	c.HLine(0, topBarH-1, fb.ScreenW, fb.ColBorder)

	x := fb.ScreenW - 3
	modeLbl, modeCol := "LIVE", fb.ColEmerald
	if a.nav.SimMode {
		modeLbl, modeCol = "SIM", fb.ColAmber
	}
	x -= 28
	drawTopPill(c, x, 3, 28, modeLbl, modeCol, fb.ColSurfaceAlt)

	x = a.drawHeaderBattery(c, x-3)
	x = a.drawHeaderShield(c, x-3)
	x = a.drawHeaderAI(c, x-3)

	maxChars := max(8, (x-8)/6)
	c.DrawText(4, 5, truncate(a.nav.Tab.Title(), maxChars), fb.ColCyan, 1)
}

func (a *App) drawHeaderBattery(c *fb.Canvas, rightX int) int {
	s := a.snap.Power.Sample
	lbl := fmt.Sprintf("%d%% %.1fV", s.CapacityPct, s.VBUSMV/1000.0)
	if s.VBUSMV <= 0 && s.BatteryMV <= 0 {
		lbl = "--% -.--V"
	} else if s.VBUSMV <= 0 {
		lbl = fmt.Sprintf("%d%% %.1fV", s.CapacityPct, s.BatteryMV/1000.0)
	}
	col := fb.ColEmerald
	if s.VBUSMV > 0 && s.VBUSMV < 4700 {
		col = fb.ColRed
	} else if s.CapacityPct > 0 && s.CapacityPct < 30 {
		col = fb.ColAmber
	}
	w := len(lbl)*6 + 4
	x := rightX - w
	drawTopPill(c, x, 3, w, lbl, col, fb.ColSurfaceAlt)
	return x
}

func (a *App) drawHeaderShield(c *fb.Canvas, rightX int) int {
	const w = 30
	x := rightX - w
	if a.snap.HID.ShieldEnabled {
		drawTopPill(c, x, 3, w, "SHLD", fb.ColEmerald, fb.ColSurfaceAlt)
	} else {
		drawTopPill(c, x, 3, w, "OPEN", fb.ColRed, fb.ColSurfaceAlt)
	}
	return x
}

func (a *App) drawHeaderAI(c *fb.Canvas, rightX int) int {
	const w = 22
	x := rightX - w
	col := statusColor(a.snap.Home.StatusLevel)
	c.FillRect(x, 3, w, 11, fb.ColSurfaceAlt)
	c.DrawRect(x, 3, w, 11, fb.ColBorder)
	c.FillCircle(x+5, 8, 2, col)
	c.DrawText(x+9, 5, "AI", col, 1)
	return x
}

func drawTopPill(c *fb.Canvas, x, y, w int, text string, fg, bg uint16) {
	c.FillRect(x, y, w, 11, bg)
	c.DrawRect(x, y, w, 11, fg)
	c.DrawTextCentered(x+w/2, y+2, text, fg, 1)
}

func (a *App) drawNavBarStyled(c *fb.Canvas, labels [5]string, accents [5]uint16) {
	c.FillRect(0, navBarY, fb.ScreenW, fb.ScreenH-navBarY, fb.ColNavBg)
	c.HLine(0, navBarY, fb.ScreenW, fb.ColBorder)

	tabs := VisibleTabs(a.snap.Settings.ExpertMode)
	idx := 1
	for i, t := range tabs {
		if t == a.nav.Tab {
			idx = i + 1
			break
		}
	}
	c.DrawText(2, 153, fmt.Sprintf("%2d", idx), fb.ColMuted, 1)
	c.DrawText(2, 161, fmt.Sprintf("/%d", len(tabs)), fb.ColBorder, 1)

	for i, lbl := range labels {
		cx := navCentersX[i]
		x0 := cx - 26
		border, fg := fb.ColBorder, fb.ColFg
		if accents[i] != 0 {
			border, fg = accents[i], accents[i]
		}
		c.FillRect(x0, 152, 52, 17, fb.ColSurface)
		c.DrawRect(x0, 152, 52, 17, border)
		c.FillRect(x0+1, 153, 9, 9, fb.ColNavActive)
		c.DrawText(x0+3, 154, fmt.Sprintf("%d", i+4), fb.ColCyan, 1)
		if lbl != "" {
			c.DrawTextCentered(cx+5, 157, truncate(lbl, 6), fg, 1)
		}
	}
}

func (a *App) drawToast(c *fb.Canvas) {
	if a.nav.ToastTicks <= 0 || a.nav.ToastText == "" {
		return
	}
	txt := truncate(asciiClean(a.nav.ToastText), 46)
	w := min(fb.ScreenW-16, len(txt)*6+14)
	x0 := (fb.ScreenW - w) / 2
	c.FillRect(x0, 21, w, 14, fb.ColSurfaceAlt)
	c.DrawRect(x0, 21, w, 14, a.nav.ToastCol)
	c.DrawTextCentered(fb.ScreenW/2, 25, txt, a.nav.ToastCol, 1)
}

func drawConfirmBanner(c *fb.Canvas, msg string) {
	c.FillRect(8, 130, fb.ScreenW-16, 16, fb.ColSurface)
	c.DrawRect(8, 130, fb.ScreenW-16, 16, fb.ColRed)
	c.DrawTextCentered(fb.ScreenW/2, 135, truncate(asciiClean(msg), 48), fb.ColRed, 1)
}

func drawPanel(c *fb.Canvas, x, y, w, h int, border uint16) {
	c.FillRect(x, y, w, h, fb.ColSurface)
	c.DrawRect(x, y, w, h, border)
}

func statusColor(status string) uint16 {
	switch strings.ToUpper(status) {
	case usbengine.StatusCritical:
		return fb.ColRed
	case usbengine.StatusWarn:
		return fb.ColAmber
	case usbengine.StatusADBMode:
		return fb.ColCyan
	default:
		return fb.ColEmerald
	}
}

func gradeColor(grade string) uint16 {
	switch strings.ToUpper(grade) {
	case "F", "D":
		return fb.ColRed
	case "C":
		return fb.ColAmber
	case "B":
		return fb.ColCyan
	case "A":
		return fb.ColEmerald
	default:
		return fb.ColMuted
	}
}

func severityColor(sev string) uint16 {
	switch strings.ToUpper(sev) {
	case usbengine.SevCritical:
		return fb.ColRed
	case usbengine.SevWarn:
		return fb.ColAmber
	default:
		return fb.ColEmerald
	}
}

func cableColor(v usbengine.CableVerdict) uint16 {
	switch v {
	case usbengine.CableVerdictSagFault:
		return fb.ColRed
	case usbengine.CableVerdictChargeOnly:
		return fb.ColAmber
	case usbengine.CableVerdictADBCharging:
		return fb.ColCyan
	case usbengine.CableVerdictDataPower:
		return fb.ColEmerald
	default:
		return fb.ColMuted
	}
}

func cableShortLabel(v usbengine.CableVerdict) string {
	switch v {
	case usbengine.CableVerdictDataPower:
		return "DATA+PWR"
	case usbengine.CableVerdictChargeOnly:
		return "CHARGE-ONLY"
	case usbengine.CableVerdictSagFault:
		return "SAG FAULT"
	case usbengine.CableVerdictADBCharging:
		return "ADB CHG"
	default:
		return "IDLE"
	}
}

func truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if len(s) <= maxLen {
		return s
	}
	if maxLen == 1 {
		return s[:1]
	}
	return s[:maxLen-1] + "."
}

func asciiClean(s string) string {
	s = strings.ReplaceAll(s, "\u2014", "-")
	s = strings.ReplaceAll(s, "\u2013", "-")
	s = strings.ReplaceAll(s, "\u0394", "d")
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		ch := s[i]
		if ch >= 0x20 && ch <= 0x7E {
			b.WriteByte(ch)
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

func float64SliceTo32(in []float64) []float32 {
	out := make([]float32, len(in))
	for i, v := range in {
		out[i] = float32(v)
	}
	return out
}

func minMaxF32(vals []float32, defMin, defMax float32) (float32, float32) {
	if len(vals) == 0 {
		return defMin, defMax
	}
	lo, hi := vals[0], vals[0]
	for _, v := range vals[1:] {
		lo = min(lo, v)
		hi = max(hi, v)
	}
	if hi-lo < 1e-3 {
		return lo - 1, hi + 1
	}
	return lo, hi
}

func formatBytes(b uint64) string {
	const (
		kb = 1_000
		mb = 1_000_000
		gb = 1_000_000_000
		tb = 1_000_000_000_000
	)
	switch {
	case b >= tb:
		return fmt.Sprintf("%.1fTB", float64(b)/tb)
	case b >= gb:
		return fmt.Sprintf("%.0fGB", float64(b)/gb)
	case b >= mb:
		return fmt.Sprintf("%.0fMB", float64(b)/mb)
	case b >= kb:
		return fmt.Sprintf("%.0fKB", float64(b)/kb)
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func formatSpeed(mbps float32) string {
	switch {
	case mbps >= 5000:
		return "5G"
	case mbps >= 480:
		return "480M"
	case mbps >= 12:
		return "12M"
	case mbps > 0:
		return "1.5M"
	default:
		return "--"
	}
}
