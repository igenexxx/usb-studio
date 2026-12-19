package ui

import (
	"fmt"

	"usb-studio/internal/config"
	"usb-studio/internal/fb"
	"usb-studio/internal/input"
)

func (a *App) settingsRowCount() int {
	if a.nav.SimMode {
		return 6
	}
	return 5
}

func (a *App) handleSettingsKey(act input.KeyAction) {
	n := a.settingsRowCount()
	switch act {
	case input.KeyUp:
		a.views.set.Cursor = (a.views.set.Cursor + n - 1) % n
	case input.KeyDown:
		a.views.set.Cursor = (a.views.set.Cursor + 1) % n
	case input.KeyLeft, input.KeySoft5:
		a.mutateSetting(-1)
	case input.KeyRight, input.KeySoft6, input.KeySoft4, input.KeyEnter, input.KeySpace:
		a.mutateSetting(1)
	case input.KeySoft7:
		a.resetDefaultSettings()
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) mutateSetting(dir int) {
	if a.engine == nil {
		return
	}
	cursor := a.views.set.Cursor % a.settingsRowCount()
	if cursor == 5 && a.nav.SimMode {
		a.stepSimScene(dir)
		return
	}
	var mcpNow bool
	err := a.engine.UpdateSettings(func(s *config.Settings) {
		applySettingMutation(s, cursor, dir)
		mcpNow = s.MCPEnabled
	})
	if err != nil {
		a.SetToast("Save err: "+err.Error(), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	if cursor == 4 {
		if mcpNow {
			a.SetToast("MCP --mcp ENABLED (SSH opt-in)", fb.ColEmerald)
		} else {
			a.SetToast("MCP --mcp DISABLED (OFF SAFE)", fb.ColAmber)
		}
		return
	}
	a.SetToast("Settings saved", fb.ColCyan)
}

func applySettingMutation(s *config.Settings, cursor, dir int) {
	switch cursor {
	case 0:
		s.ExpertMode = !s.ExpertMode
	case 1:
		s.HIDShieldEnabled = !s.HIDShieldEnabled
	case 2:
		sizes := config.AllowedProbeSizesMB
		idx := 0
		for i, v := range sizes {
			if v == s.DefaultProbeSizeMB {
				idx = i
				break
			}
		}
		s.DefaultProbeSizeMB = sizes[(idx+dir+len(sizes))%len(sizes)]
	case 3:
		s.BlackBoxAuto = !s.BlackBoxAuto
	case 4:
		s.MCPEnabled = !s.MCPEnabled
	}
}

func (a *App) resetDefaultSettings() {
	if a.engine == nil {
		return
	}
	def := config.DefaultSettings()
	if err := a.engine.UpdateSettings(func(s *config.Settings) { *s = def }); err != nil {
		a.SetToast("Reset err: "+err.Error(), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	a.SetToast("Restored safe defaults (MCP OFF)", fb.ColAmber)
}

type settingRow struct {
	label string
	val   string
	col   uint16
	pill  bool
}

func (a *App) drawSettings(c *fb.Canvas) {
	rows := a.buildSettingsRows()
	y := 20
	for i, r := range rows {
		sel := i == a.views.set.Cursor%len(rows)
		bg, border := fb.ColSurface, fb.ColBorder
		if sel {
			bg, border = fb.ColNavActive, fb.ColCyan
		}
		c.FillRect(4, y, 312, 16, bg)
		c.DrawRect(4, y, 312, 16, border)
		c.DrawText(10, y+5, r.label, fb.ColFg, 1)
		if r.pill {
			w := len(r.val)*6 + 8
			px := 312 - w - 4
			c.FillRect(px, y+3, w, 11, r.col)
			c.DrawTextCentered(px+w/2, y+5, r.val, fb.ColBg, 1)
		} else {
			c.DrawText(312-len(r.val)*6-8, y+5, r.val, r.col, 1)
		}
		y += 18
	}

	c.DrawText(6, 136, "Config: ~/.config/usb-studio/config.json (0600)", fb.ColMuted, 1)
	a.drawNavBarStyled(c,
		[5]string{"TGL", "PREV", "NEXT", "RSET", "HOME"},
		[5]uint16{fb.ColEmerald, 0, fb.ColCyan, fb.ColAmber, 0},
	)
}

func (a *App) buildSettingsRows() []settingRow {
	s := a.snap.Settings
	rows := []settingRow{
		{"Expert Mode (12 Tabs)", boolLabel(s.ExpertMode, "EXPERT 12", "SIMPLE 7"), boolCol(s.ExpertMode, fb.ColMagenta, fb.ColCyan), true},
		{"HID Shield (BadUSB Block)", boolLabel(s.HIDShieldEnabled, "ON SAFE", "OFF RISK"), boolCol(s.HIDShieldEnabled, fb.ColEmerald, fb.ColRed), true},
		{"Default Probe Size", fmt.Sprintf("%d MB", s.DefaultProbeSizeMB), fb.ColCyan, false},
		{"Black-Box Auto Dump", boolLabel(s.BlackBoxAuto, "ON", "OFF"), boolCol(s.BlackBoxAuto, fb.ColEmerald, fb.ColMuted), true},
		{"MCP Server (--mcp)", boolLabel(s.MCPEnabled, "ON (SSH)", "OFF SAFE"), boolCol(s.MCPEnabled, fb.ColEmerald, fb.ColAmber), true},
	}
	if a.nav.SimMode {
		rows = append(rows, settingRow{"Sim Scene (Live)", a.snap.SimScene, fb.ColAmber, true})
	}
	return rows
}

func boolLabel(v bool, on, off string) string {
	if v {
		return on
	}
	return off
}

func boolCol(v bool, onCol, offCol uint16) uint16 {
	if v {
		return onCol
	}
	return offCol
}
