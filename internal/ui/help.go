package ui

import (
	"fmt"
	"strings"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
)

const (
	helpPage1MaxKeys = 6
	helpPageNMaxKeys = 8
	helpSummaryMaxCh = 48
	helpDescMaxCh    = 41
)

// HelpKeyHint describes one control or softkey for the active screen.
type HelpKeyHint struct {
	Key     string
	Desc    string
	Softkey bool
}

// ScreenHelp holds context-aware documentation for one USB Studio tab.
type ScreenHelp struct {
	ScreenTitle string
	Summary     [2]string
	Keys        []HelpKeyHint
}

// PageCount returns how many modal pages are needed to display s cleanly on 320x170.
func (s ScreenHelp) PageCount() int {
	if len(s.Keys) <= helpPage1MaxKeys {
		return 1
	}
	rem := len(s.Keys) - helpPage1MaxKeys
	return 1 + (rem+helpPageNMaxKeys-1)/helpPageNMaxKeys
}

// ActiveScreenHelp returns exact context-aware help for the currently active tab.
func (a *App) ActiveScreenHelp() ScreenHelp {
	if a.nav.Tab >= 0 && a.nav.Tab < tabCount {
		return tabHelpTable[a.nav.Tab]
	}
	return tabHelpTable[TabHome]
}

func (a *App) handleHelpKey(act input.KeyAction) {
	pages := a.ActiveScreenHelp().PageCount()
	switch act {
	case input.KeyLeft, input.KeyUp:
		if pages > 1 {
			a.nav.HelpPage = (a.nav.HelpPage + pages - 1) % pages
		}
	case input.KeyRight, input.KeyDown, input.KeySpace, input.KeyTab, input.KeySoft5:
		if pages > 1 {
			a.nav.HelpPage = (a.nav.HelpPage + 1) % pages
		}
	case input.KeyH, input.KeyQuit, input.KeyBack, input.KeyEnter, input.KeySoft4, input.KeySoft8:
		a.nav.HelpOpen = false
	}
}

func (a *App) drawHelpModal(c *fb.Canvas) {
	h := a.ActiveScreenHelp()
	totalPages := h.PageCount()
	page := a.nav.HelpPage % totalPages

	c.Clear(fb.ColBg)

	const mx, my, mw, mh = 4, 4, 312, 162
	c.FillRect(mx, my, mw, mh, fb.ColSurface)
	c.DrawRect(mx, my, mw, mh, fb.ColCyan)
	c.FillRect(mx+1, my+1, mw-2, 14, fb.ColNavActive)

	title := "HELP: " + truncate(h.ScreenTitle, 32)
	c.DrawText(mx+6, my+4, title, fb.ColFg, 1)
	pageLbl := fmt.Sprintf("%d/%d", page+1, totalPages)
	c.DrawText(mx+mw-len(pageLbl)*6-6, my+4, pageLbl, fb.ColAmber, 1)

	if page == 0 {
		drawHelpPageOne(c, h, mx, my)
	} else {
		drawHelpOverflowPage(c, h, page, mx, my)
	}

	c.HLine(mx+2, my+mh-17, mw-4, fb.ColBorder)
	footer := "[H / Enter / Esc] Close Help"
	if totalPages > 1 {
		footer = "[Left/Right] Page  [H / Esc] Close"
	}
	c.DrawTextCentered(fb.ScreenW/2, my+mh-12, footer, fb.ColAmber, 1)
}

func drawHelpPageOne(c *fb.Canvas, h ScreenHelp, mx, my int) {
	c.FillRect(mx+5, my+18, 302, 26, fb.ColSurfaceAlt)
	c.FillRect(mx+5, my+18, 2, 26, fb.ColCyan)
	c.DrawText(mx+10, my+21, truncate(h.Summary[0], helpSummaryMaxCh), fb.ColFg, 1)
	if strings.TrimSpace(h.Summary[1]) != "" {
		c.DrawText(mx+10, my+32, truncate(h.Summary[1], helpSummaryMaxCh), fb.ColMuted, 1)
	}

	c.DrawText(mx+6, my+48, "CONTROLS & SAFETY", fb.ColCyan, 1)
	c.HLine(mx+112, my+51, 194, fb.ColBorder)

	end := min(len(h.Keys), helpPage1MaxKeys)
	for i := range end {
		drawHelpKeyRow(c, mx+5, my+59+i*14, h.Keys[i])
	}
}

func drawHelpOverflowPage(c *fb.Canvas, h ScreenHelp, page, mx, my int) {
	c.DrawText(mx+6, my+19, "MORE CONTROLS", fb.ColCyan, 1)
	c.HLine(mx+88, my+22, 218, fb.ColBorder)

	start := helpPage1MaxKeys + (page-1)*helpPageNMaxKeys
	end := min(len(h.Keys), start+helpPageNMaxKeys)
	for i := start; i < end; i++ {
		drawHelpKeyRow(c, mx+5, my+31+(i-start)*14, h.Keys[i])
	}
}

func drawHelpKeyRow(c *fb.Canvas, x, y int, k HelpKeyHint) {
	const badgeW = 46
	borderCol, keyCol := fb.ColAmber, fb.ColAmber
	if k.Softkey {
		borderCol, keyCol = fb.ColCyan, fb.ColCyan
	}
	c.FillRect(x, y, badgeW, 11, fb.ColBg)
	c.DrawRect(x, y, badgeW, 11, borderCol)
	c.DrawTextCentered(x+badgeW/2, y+2, truncate(k.Key, 7), keyCol, 1)
	c.DrawText(x+badgeW+5, y+2, truncate(k.Desc, helpDescMaxCh), fb.ColFg, 1)
}
