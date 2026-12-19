package ui

import (
	"context"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
)

func (a *App) drawActionSheet(c *fb.Canvas) {
	items := a.currentActions()
	if len(items) == 0 {
		return
	}
	h := 22 + len(items)*15 + 14
	y0 := max(19, (fb.ScreenH-h)/2)
	x0, w := 34, fb.ScreenW-68
	c.FillRect(x0, y0, w, h, fb.ColSurface)
	c.DrawRect(x0, y0, w, h, fb.ColCyan)
	c.FillRect(x0+1, y0+1, w-2, 13, fb.ColSurfaceAlt)
	c.DrawText(x0+6, y0+4, "SMART ACTIONS", fb.ColCyan, 1)
	c.DrawText(x0+w-56, y0+4, "F/X ENT", fb.ColMuted, 1)

	y := y0 + 19
	for i, it := range items {
		sel := i == a.nav.ActionCursor%len(items)
		fg := it.Col
		if fg == 0 {
			fg = fb.ColFg
		}
		if sel {
			c.FillRect(x0+4, y-2, w-8, 13, fb.ColNavActive)
			c.DrawRect(x0+4, y-2, w-8, 13, fb.ColCyan)
		}
		c.DrawText(x0+8, y+1, truncate(it.Label, 26), fg, 1)
		if it.Hint != "" {
			c.DrawText(x0+w-len(it.Hint)*6-8, y+1, it.Hint, fb.ColMuted, 1)
		}
		y += 15
	}
	c.DrawTextCentered(fb.ScreenW/2, y0+h-11, "Enter: Run   Esc: Close", fb.ColAmber, 1)
}

func (a *App) handleActionSheetKey(act input.KeyAction) {
	items := a.currentActions()
	if len(items) == 0 {
		a.nav.ActionOpen = false
		return
	}
	switch act {
	case input.KeyUp:
		a.nav.ActionCursor = (a.nav.ActionCursor + len(items) - 1) % len(items)
	case input.KeyDown:
		a.nav.ActionCursor = (a.nav.ActionCursor + 1) % len(items)
	case input.KeyEnter, input.KeySpace:
		fn := items[a.nav.ActionCursor%len(items)].Run
		a.nav.ActionOpen = false
		if fn != nil {
			fn()
		}
	case input.KeyBack:
		a.nav.ActionOpen = false
	}
}

func (a *App) currentActions() []actionItem {
	switch a.nav.Tab {
	case TabRadar, TabTree:
		return a.radarActions()
	case TabHID:
		return a.hidActions()
	case TabPower:
		return a.powerActions()
	case TabStorage:
		return a.storageActions()
	default:
		return a.homeActions()
	}
}

func (a *App) homeActions() []actionItem {
	return []actionItem{
		{Label: "Scan USB Bus Now", Hint: "4", Col: fb.ColCyan, Run: a.actionScanNow},
		{Label: "Toggle HID Shield", Hint: "5", Col: fb.ColEmerald, Run: a.actionToggleShield},
		{Label: "Tare VBUS Power Zero", Hint: "6", Col: fb.ColAmber, Run: a.actionTarePower},
		{Label: "Guided Missions (6)", Hint: "MIS", Col: fb.ColMagenta, Run: func() { a.SetTab(TabMissions) }},
		{Label: "Export .usbjson Report", Hint: "EXP", Col: fb.ColFg, Run: a.actionExportJSON},
	}
}

func (a *App) radarActions() []actionItem {
	return []actionItem{
		{Label: "Scan USB Bus Now", Hint: "4", Col: fb.ColCyan, Run: a.actionScanNow},
		{Label: "Trust Selected Device", Hint: "6", Col: fb.ColEmerald, Run: a.actionTrustSelectedRadar},
		{Label: "Inspect Descriptor Tree", Hint: "7", Col: fb.ColMagenta, Run: a.actionOpenSelectedTree},
		{Label: "Toggle HID Shield", Hint: "5", Col: fb.ColAmber, Run: a.actionToggleShield},
	}
}

func (a *App) hidActions() []actionItem {
	return []actionItem{
		{Label: "Toggle HID Shield", Hint: "4", Col: fb.ColEmerald, Run: a.actionToggleShield},
		{Label: "Clear HID Stream", Hint: "5", Col: fb.ColAmber, Run: a.actionClearHID},
		{Label: "Cycle Filter All/Key/Pad", Hint: "6", Col: fb.ColCyan, Run: a.actionCycleHIDFilter},
		{Label: "Save Forensic Report", Hint: "7", Col: fb.ColMagenta, Run: a.actionExportJSON},
	}
}

func (a *App) powerActions() []actionItem {
	return []actionItem{
		{Label: "Tare Power Baseline", Hint: "4", Col: fb.ColCyan, Run: a.actionTarePower},
		{Label: "Run Cable X-Ray Test", Hint: "5", Col: fb.ColEmerald, Run: a.actionRunCableTest},
		{Label: "Save Black-Box Dump", Hint: "6", Col: fb.ColAmber, Run: a.actionDumpBlackBox},
		{Label: "Export CSV Telemetry", Hint: "CSV", Col: fb.ColMagenta, Run: a.actionExportCSV},
	}
}

func (a *App) storageActions() []actionItem {
	return []actionItem{
		{Label: "RO FS & Risk Scan", Hint: "4", Col: fb.ColCyan, Run: a.actionScanStorage},
		{Label: "Arm Fake-Flash Probe", Hint: "5", Col: fb.ColAmber, Run: a.actionArmOrRunFlashProbe},
		{Label: "Cycle Probe Size MB", Hint: "6", Col: fb.ColEmerald, Run: a.actionCycleProbeSize},
		{Label: "Mount USB Partition", Hint: "7", Col: fb.ColMagenta, Run: a.actionMountStorage},
	}
}

func (a *App) actionScanNow() {
	if a.engine == nil {
		return
	}
	devs, err := a.engine.ScanNow(context.Background())
	if err != nil {
		a.SetToast("Scan err: "+err.Error(), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	if len(devs) == 0 {
		a.SetToast("Scan complete: 0 devices", fb.ColAmber)
		return
	}
	a.SetToast("Scan complete: updated radar", fb.ColCyan)
}

func (a *App) actionToggleShield() {
	if a.engine == nil {
		return
	}
	next := !a.snap.HID.ShieldEnabled
	if err := a.engine.SetHIDShield(next); err != nil {
		a.SetToast("Shield err: "+err.Error(), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	if next {
		a.SetToast("HID Shield ON (BadUSB blocked)", fb.ColEmerald)
	} else {
		a.SetToast("HID Shield OFF (passthrough)", fb.ColAmber)
	}
}

func (a *App) actionTarePower() {
	if a.engine == nil {
		return
	}
	a.engine.TarePower()
	a.RefreshSnapshot()
	a.SetToast("Power baseline tared to 0 mA", fb.ColCyan)
}

func (a *App) actionExportJSON() {
	if a.engine == nil {
		return
	}
	p, err := a.engine.ExportReport("json", "")
	if err != nil {
		a.SetToast("Export err: "+err.Error(), fb.ColRed)
		return
	}
	a.reloadSaved()
	a.RefreshSnapshot()
	a.SetToast("Saved "+truncate(p, 26), fb.ColEmerald)
}

func (a *App) actionExportCSV() {
	if a.engine == nil {
		return
	}
	p, err := a.engine.ExportReport("csv", "")
	if err != nil {
		a.SetToast("CSV err: "+err.Error(), fb.ColRed)
		return
	}
	a.SetToast("Exported "+truncate(p, 24), fb.ColEmerald)
}
