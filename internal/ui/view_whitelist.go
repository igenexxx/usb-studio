package ui

import (
	"fmt"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
)

func (a *App) reloadWhitelist() {
	if a.engine == nil {
		return
	}
	a.views.whitelist.Entries = a.engine.ListTrustedDevices()
	if len(a.views.whitelist.Entries) == 0 {
		a.views.whitelist.Cursor = 0
	} else if a.views.whitelist.Cursor >= len(a.views.whitelist.Entries) {
		a.views.whitelist.Cursor = len(a.views.whitelist.Entries) - 1
	}
}

func (a *App) handleWhitelistKey(act input.KeyAction) {
	entries := a.views.whitelist.Entries
	switch act {
	case input.KeyUp:
		a.views.whitelist.ConfirmClear = false
		if len(entries) > 0 {
			a.views.whitelist.Cursor = (a.views.whitelist.Cursor + len(entries) - 1) % len(entries)
		}
	case input.KeyDown:
		a.views.whitelist.ConfirmClear = false
		if len(entries) > 0 {
			a.views.whitelist.Cursor = (a.views.whitelist.Cursor + 1) % len(entries)
		}
	case input.KeySoft4:
		a.views.whitelist.ConfirmClear = false
		a.actionTrustSelectedRadar()
	case input.KeySoft5:
		a.views.whitelist.ConfirmClear = false
		a.actionRemoveSelectedTrusted()
	case input.KeySoft6:
		a.actionClearTrustedConfirm()
	case input.KeySoft7:
		a.OpenHelp()
	case input.KeyEnter:
		a.OpenActionSheet()
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeyLeft:
		a.CycleTab(-1)
	}
}

func (a *App) actionRemoveSelectedTrusted() {
	if a.engine == nil || len(a.views.whitelist.Entries) == 0 {
		a.SetToast("Whitelist is empty", fb.ColAmber)
		return
	}
	entry := a.views.whitelist.Entries[a.views.whitelist.Cursor%len(a.views.whitelist.Entries)]
	if err := a.engine.RemoveTrustedDevice(entry.Key); err != nil {
		a.SetToast("Remove err: "+err.Error(), fb.ColRed)
		return
	}
	a.reloadWhitelist()
	a.RefreshSnapshot()
	a.SetToast("Removed "+truncate(entry.Name, 20), fb.ColAmber)
}

func (a *App) actionClearTrustedConfirm() {
	if a.engine == nil {
		return
	}
	if !a.views.whitelist.ConfirmClear {
		a.views.whitelist.ConfirmClear = true
		a.SetToast("Press 6 CLR again to wipe whitelist", fb.ColRed)
		return
	}
	a.views.whitelist.ConfirmClear = false
	if err := a.engine.ClearTrustedDevices(true); err != nil {
		a.SetToast("Clear err: "+err.Error(), fb.ColRed)
		return
	}
	a.reloadWhitelist()
	a.RefreshSnapshot()
	a.SetToast("Known USB whitelist cleared", fb.ColAmber)
}

func (a *App) drawWhitelist(c *fb.Canvas) {
	a.drawWhitelistHeader(c)
	entries := a.views.whitelist.Entries
	if len(entries) == 0 {
		drawPanel(c, 4, 38, 312, 111, fb.ColBorder)
		c.DrawTextCentered(fb.ScreenW/2, 74, "No trusted USB devices enrolled", fb.ColAmber, 1)
		c.DrawTextCentered(fb.ScreenW/2, 92, "Attach EDC gear & press 4 TRST", fb.ColMuted, 1)
	} else {
		a.drawWhitelistRows(c)
	}
	if a.views.whitelist.ConfirmClear {
		drawConfirmBanner(c, "CLEAR ALL TRUSTED USB? [6 CLR=YES / Esc=NO]")
	}
	clrCol := fb.ColAmber
	if a.views.whitelist.ConfirmClear {
		clrCol = fb.ColRed
	}
	a.drawNavBarStyled(c,
		[5]string{"TRST", "DEL", "CLR", "HELP", "NEXT"},
		[5]uint16{fb.ColEmerald, fb.ColAmber, clrCol, 0, fb.ColCyan},
	)
}

func (a *App) drawWhitelistHeader(c *fb.Canvas) {
	drawPanel(c, 4, 19, 312, 17, fb.ColBorder)
	c.DrawText(8, 24, fmt.Sprintf("TRUSTED GEAR: %d", len(a.views.whitelist.Entries)), fb.ColEmerald, 1)
	if dev, ok := a.selectedRadarDevice(); ok {
		cur := fmt.Sprintf("BUS: %04x:%04x %s", dev.Node.VID, dev.Node.PID, dev.Node.Product)
		c.DrawText(120, 24, truncate(asciiClean(cur), 31), fb.ColCyan, 1)
	} else {
		c.DrawText(120, 24, "No active USB device on bus", fb.ColMuted, 1)
	}
}

func (a *App) drawWhitelistRows(c *fb.Canvas) {
	entries := a.views.whitelist.Entries
	const maxRows = 4
	cur := a.views.whitelist.Cursor % len(entries)
	start := 0
	if cur >= maxRows {
		start = cur - maxRows + 1
	}
	y := 38
	for i := start; i < min(len(entries), start+maxRows); i++ {
		e := entries[i]
		sel := i == cur
		bg, bdr := fb.ColSurface, fb.ColBorder
		if sel {
			bg, bdr = fb.ColNavActive, fb.ColCyan
		}
		c.FillRect(4, y, 312, 26, bg)
		c.DrawRect(4, y, 312, 26, bdr)

		c.DrawBadge(8, y+3, e.VID+":"+e.PID, fb.ColBg, fb.ColEmerald)
		c.DrawText(72, y+5, truncate(asciiClean(e.Name), 36), fb.ColFg, 1)
		sub := fmt.Sprintf("Vendor:%s  Ser:%s  Hash:%s",
			truncate(e.Vendor, 12), truncate(e.Serial, 12), truncate(e.DescriptorHash, 8))
		c.DrawText(8, y+16, truncate(asciiClean(sub), 49), fb.ColMuted, 1)
		y += 28
	}
}
