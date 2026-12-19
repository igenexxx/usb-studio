package ui

import (
	"fmt"
	"strings"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbstore"
)

func (a *App) reloadSaved() {
	if a.engine == nil {
		return
	}
	files, err := a.engine.ListCaptures()
	if err != nil {
		return
	}
	a.views.saved.Files = files
	if len(files) == 0 {
		a.views.saved.Cursor = 0
	} else if a.views.saved.Cursor >= len(files) {
		a.views.saved.Cursor = len(files) - 1
	}
}

func (a *App) handleSavedKey(act input.KeyAction) {
	files := a.views.saved.Files
	switch act {
	case input.KeyUp:
		a.views.saved.ConfirmDel = false
		if len(files) > 0 {
			a.views.saved.Cursor = (a.views.saved.Cursor + len(files) - 1) % len(files)
		}
	case input.KeyDown:
		a.views.saved.ConfirmDel = false
		if len(files) > 0 {
			a.views.saved.Cursor = (a.views.saved.Cursor + 1) % len(files)
		}
	case input.KeySoft4:
		a.views.saved.ConfirmDel = false
		a.actionExportJSON()
	case input.KeySoft5, input.KeyEnter:
		a.views.saved.ConfirmDel = false
		a.actionToggleViewSaved()
	case input.KeySoft6:
		a.actionDeleteSavedConfirm()
	case input.KeySoft7:
		a.OpenHelp()
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeyLeft:
		a.CycleTab(-1)
	}
}

func (a *App) actionToggleViewSaved() {
	if a.views.saved.Viewing {
		a.views.saved.Viewing = false
		return
	}
	if a.engine == nil || len(a.views.saved.Files) == 0 {
		a.SetToast("No saved capture to view", fb.ColAmber)
		return
	}
	f := a.views.saved.Files[a.views.saved.Cursor%len(a.views.saved.Files)]
	rec, err := a.engine.LoadCapture(f.Name)
	if err != nil {
		a.SetToast("Load err: "+err.Error(), fb.ColRed)
		return
	}
	a.views.saved.ViewRec = rec
	a.views.saved.Viewing = true
}

func (a *App) actionDeleteSavedConfirm() {
	if a.engine == nil || len(a.views.saved.Files) == 0 {
		a.SetToast("No capture to delete", fb.ColAmber)
		return
	}
	if !a.views.saved.ConfirmDel {
		a.views.saved.ConfirmDel = true
		a.SetToast("Press 6 DEL again to delete file", fb.ColRed)
		return
	}
	a.views.saved.ConfirmDel = false
	f := a.views.saved.Files[a.views.saved.Cursor%len(a.views.saved.Files)]
	if err := a.engine.DeleteCapture(f.Name, true); err != nil {
		a.SetToast("Delete err: "+err.Error(), fb.ColRed)
		return
	}
	a.views.saved.Viewing = false
	a.reloadSaved()
	a.RefreshSnapshot()
	a.SetToast("Deleted "+truncate(f.Name, 24), fb.ColAmber)
}

func (a *App) drawSaved(c *fb.Canvas) {
	if a.views.saved.Viewing && a.views.saved.ViewRec != nil {
		a.drawSavedDetail(c, a.views.saved.ViewRec)
	} else {
		a.drawSavedList(c)
	}
	if a.views.saved.ConfirmDel {
		drawConfirmBanner(c, "DELETE SELECTED REPORT? [6 DEL=YES / Esc=NO]")
	}
	delCol := fb.ColAmber
	if a.views.saved.ConfirmDel {
		delCol = fb.ColRed
	}
	viewLbl := "VIEW"
	if a.views.saved.Viewing {
		viewLbl = "LIST"
	}
	a.drawNavBarStyled(c,
		[5]string{"EXP", viewLbl, "DEL", "HELP", "NEXT"},
		[5]uint16{fb.ColEmerald, fb.ColCyan, delCol, 0, fb.ColCyan},
	)
}

func (a *App) drawSavedList(c *fb.Canvas) {
	drawPanel(c, 4, 19, 312, 16, fb.ColBorder)
	c.DrawText(8, 24, fmt.Sprintf("CAPTURES: %d  (~/usb-studio/captures)", len(a.views.saved.Files)), fb.ColCyan, 1)

	files := a.views.saved.Files
	if len(files) == 0 {
		drawPanel(c, 4, 37, 312, 112, fb.ColBorder)
		c.DrawTextCentered(fb.ScreenW/2, 74, "No saved .usbjson reports yet", fb.ColAmber, 1)
		c.DrawTextCentered(fb.ScreenW/2, 92, "Press 4 EXP to export current audit", fb.ColMuted, 1)
		return
	}

	const maxRows = 5
	cur := a.views.saved.Cursor % len(files)
	start := 0
	if cur >= maxRows {
		start = cur - maxRows + 1
	}
	y := 37
	for i := start; i < min(len(files), start+maxRows); i++ {
		f := files[i]
		sel := i == cur
		bg, bdr := fb.ColSurface, fb.ColBorder
		if sel {
			bg, bdr = fb.ColNavActive, fb.ColCyan
		}
		c.FillRect(4, y, 312, 20, bg)
		c.DrawRect(4, y, 312, 20, bdr)

		tag, tCol := "AUD", fb.ColCyan
		if strings.HasPrefix(f.Name, usbstore.BlackBoxPrefix) {
			tag, tCol = "BB", fb.ColAmber
		}
		c.DrawBadge(8, y+4, tag, fb.ColBg, tCol)
		c.DrawText(36, y+6, truncate(asciiClean(f.Name), 34), fb.ColFg, 1)
		sz := formatBytes(uint64(max(int64(0), f.SizeBytes)))
		c.DrawText(312-len(sz)*6-4, y+6, sz, fb.ColMuted, 1)
		y += 22
	}
}

func (a *App) drawSavedDetail(c *fb.Canvas, rec *usbstore.CaptureRecord) {
	drawPanel(c, 4, 19, 312, 130, fb.ColCyan)
	c.FillRect(5, 20, 310, 15, fb.ColSurfaceAlt)
	c.DrawText(9, 24, truncate(asciiClean(rec.Name), 42), fb.ColCyan, 1)

	gCol := gradeColor(rec.ThreatGrade)
	c.DrawBadge(8, 40, "KIND:"+strings.ToUpper(rec.Kind), fb.ColBg, fb.ColAmber)
	if rec.ThreatGrade != "" {
		c.DrawBadge(100, 40, "GRADE:"+rec.ThreatGrade, fb.ColBg, gCol)
	}
	if rec.Scene != "" {
		c.DrawBadge(172, 40, "SCN:"+rec.Scene, fb.ColBg, fb.ColMagenta)
	}
	c.DrawText(8, 58, "Time: "+truncate(rec.CreatedAt, 40), fb.ColMuted, 1)
	c.DrawText(8, 72, "Summary:", fb.ColCyan, 1)
	c.DrawText(8, 84, truncate(asciiClean(rec.Summary), 49), fb.ColFg, 1)
	if len(rec.Summary) > 49 {
		c.DrawText(8, 96, truncate(asciiClean(rec.Summary[49:]), 49), fb.ColFg, 1)
	}
	c.DrawText(8, 128, fmt.Sprintf("Payload JSON: %d bytes   [5 LIST / Esc Back]", len(rec.Payload)), fb.ColMuted, 1)
}
