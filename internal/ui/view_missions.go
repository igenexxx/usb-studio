package ui

import (
	"fmt"

	"usb-studio/internal/config"
	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbengine"
)

type missionDef struct {
	Num       int
	ShortName string
	Title     string
	Tag       string
	TagCol    uint16
	Target    Tab
	Steps     [3]string
	Tip       string
}

var usbMissions = [6]missionDef{
	{
		Num: 1, ShortName: "BadUSB X-Ray", Title: "BadUSB & Cable X-Ray",
		Tag: "SEC", TagCol: fb.ColRed, Target: TabRadar,
		Steps: [3]string{"Switch USB-SW to HOST", "Confirm HID Shield ON", "Audit Grade & Descriptors"},
		Tip:   "Never trust unknown USB!",
	},
	{
		Num: 2, ShortName: "HID Injection", Title: "Catch Key Injection",
		Tag: "HID", TagCol: fb.ColAmber, Target: TabHID,
		Steps: [3]string{"Keep HID Shield armed", "Watch IKI bars (<25ms)", "Check HIDBurstNet verdict"},
		Tip:   "Internal kbd stays isolated",
	},
	{
		Num: 3, ShortName: "Data vs Charge", Title: "Data vs Charge Cable",
		Tag: "CBL", TagCol: fb.ColCyan, Target: TabPower,
		Steps: [3]string{"Press 4 TARE with no load", "Plug cable & target load", "Check DATA+PWR / SAG"},
		Tip:   "Sag >300mV = poor cable",
	},
	{
		Num: 4, ShortName: "Fake Flash", Title: "Fake Flash Honesty",
		Tag: "MEM", TagCol: fb.ColMagenta, Target: TabStorage,
		Steps: [3]string{"Run 4 SCAN (RO FS+risk)", "Pick 16/64/256 MB tier", "2-step 5 TEST flash probe"},
		Tip:   "Non-destructive temp files",
	},
	{
		Num: 5, ShortName: "Pad & MIDI", Title: "Gamepad & MIDI Test",
		Tag: "MID", TagCol: fb.ColEmerald, Target: TabMIDI,
		Steps: [3]string{"Plug USB-MIDI / Gamepad", "Verify notes & 24PPQN BPM", "Inspect ttyUSB/ACM ports"},
		Tip:   "Works with zero root perms",
	},
	{
		Num: 6, ShortName: "Whitelist EDC", Title: "Whitelist Trusted Gear",
		Tag: "KEY", TagCol: fb.ColCyan, Target: TabWhitelist,
		Steps: [3]string{"Audit your EDC peripheral", "Press 4 TRST to enroll", "Verify Known USB hash"},
		Tip:   "Stored in known_usb.json",
	},
}

// SetMission sets the highlighted guided mission index (0..5).
func (a *App) SetMission(idx int) {
	if idx < 0 || idx >= len(usbMissions) {
		idx = 0
	}
	a.views.mission.Cursor = idx
}

func (a *App) handleMissionsKey(act input.KeyAction) {
	n := len(usbMissions)
	switch act {
	case input.KeyUp:
		a.views.mission.Cursor = (a.views.mission.Cursor + n - 1) % n
	case input.KeyDown:
		a.views.mission.Cursor = (a.views.mission.Cursor + 1) % n
	case input.KeyEnter, input.KeySoft4:
		a.launchSelectedMission()
	case input.KeySoft5:
		a.actionScanNow()
	case input.KeySoft6:
		a.actionToggleShield()
	case input.KeySoft7:
		a.OpenHelp()
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeyLeft:
		a.CycleTab(-1)
	}
}

func (a *App) launchSelectedMission() {
	m := usbMissions[a.views.mission.Cursor%len(usbMissions)]
	if m.Target >= TabTree && !a.snap.Settings.ExpertMode && a.engine != nil {
		_ = a.engine.UpdateSettings(func(s *config.Settings) {
			s.ExpertMode = true
		})
		a.RefreshSnapshot()
	}
	a.SetTab(m.Target)
	a.SetToast(fmt.Sprintf("Mission #%d -> %s", m.Num, m.Target.Title()), m.TagCol)
}

func (a *App) drawMissions(c *fb.Canvas) {
	a.drawMissionListPane(c, 4, 19, 144, 130)
	a.drawMissionDetailPane(c, 151, 19, 165, 130)
	a.drawNavBarStyled(c,
		[5]string{"GO", "SCAN", "SHLD", "HELP", "NEXT"},
		[5]uint16{fb.ColEmerald, fb.ColCyan, fb.ColAmber, 0, fb.ColCyan},
	)
}

func (a *App) drawMissionListPane(c *fb.Canvas, x, y, w, h int) {
	drawPanel(c, x, y, w, h, fb.ColBorder)
	rowH := 21
	for i, m := range usbMissions {
		ry := y + 2 + i*rowH
		sel := i == a.views.mission.Cursor%len(usbMissions)
		if sel {
			c.FillRect(x+2, ry, w-4, rowH-2, fb.ColNavActive)
			c.DrawRect(x+2, ry, w-4, rowH-2, fb.ColCyan)
		}
		c.FillRect(x+4, ry+4, 22, 11, m.TagCol)
		c.DrawTextCentered(x+15, ry+6, m.Tag, fb.ColBg, 1)
		fg := fb.ColFg
		if sel {
			fg = fb.ColCyan
		}
		lbl := fmt.Sprintf("#%d %s", m.Num, m.ShortName)
		c.DrawText(x+29, ry+6, truncate(lbl, 18), fg, 1)
	}
}

func (a *App) drawMissionDetailPane(c *fb.Canvas, x, y, w, h int) {
	m := usbMissions[a.views.mission.Cursor%len(usbMissions)]
	drawPanel(c, x, y, w, h, m.TagCol)
	c.FillRect(x+1, y+1, w-2, 15, fb.ColSurfaceAlt)
	c.DrawText(x+5, y+5, truncate(fmt.Sprintf("#%d %s", m.Num, m.Title), 25), m.TagCol, 1)

	states := a.missionStepStatus(m.Num)
	for i := range 3 {
		sy := y + 22 + i*25
		badge, col := missionStateBadge(states[i])
		c.FillRect(x+5, sy, 24, 11, col)
		c.DrawTextCentered(x+17, sy+2, badge, fb.ColBg, 1)
		c.DrawText(x+32, sy+2, fmt.Sprintf("STEP %d", i+1), fb.ColMuted, 1)
		c.DrawText(x+5, sy+13, truncate(m.Steps[i], 25), fb.ColFg, 1)
	}

	c.HLine(x+4, y+99, w-8, fb.ColBorder)
	c.DrawText(x+5, y+104, truncate(m.Tip, 25), fb.ColAmber, 1)
	c.DrawText(x+5, y+116, "Enter / 4 GO -> "+truncate(m.Target.Title(), 11), fb.ColEmerald, 1)
}

func (a *App) missionStepStatus(num int) [3]int {
	hostOK := boolInt(a.snap.Topology.HostState.Mode == usbdrv.HostModeHost)
	shldOK := boolInt(a.snap.HID.ShieldEnabled)
	switch num {
	case 1:
		return [3]int{hostOK, shldOK, a.missionBadUSBStep3()}
	case 2:
		return [3]int{shldOK, boolInt(len(a.snap.HID.Events) > 0), a.missionHIDStep3()}
	case 3:
		return [3]int{boolInt(a.snap.Power.TareBaselineMV > 0), boolInt(len(a.snap.Power.HistoryMV) > 0), a.missionCableStep3()}
	case 4:
		return a.missionStorageSteps()
	case 5:
		return [3]int{
			boolInt(len(a.snap.MIDI.Devices) > 0 || len(a.snap.HID.Devices) > 0),
			boolInt(len(a.snap.MIDI.Events) > 0),
			boolInt(len(a.snap.MIDI.SerialPorts) > 0),
		}
	default:
		return [3]int{hostOK, boolInt(a.snap.KnownCount > 0), boolInt(a.snap.KnownCount > 0)}
	}
}

func (a *App) missionBadUSBStep3() int {
	if a.snap.Home.StatusLevel == usbengine.StatusCritical {
		return 2
	}
	return boolInt(len(a.snap.Topology.Devices) > 0)
}

func (a *App) missionHIDStep3() int {
	if a.snap.HID.Burst.IsRoboticBurst {
		return 2
	}
	return boolInt(a.snap.HID.BurstML.Valid)
}

func (a *App) missionCableStep3() int {
	v := a.snap.Power.CableVerdict
	if v == usbengine.CableVerdictChargeOnly || v == usbengine.CableVerdictSagFault {
		return 2
	}
	return boolInt(v == usbengine.CableVerdictDataPower)
}

func (a *App) missionStorageSteps() [3]int {
	s1 := boolInt(a.snap.Storage.SelectedFS != nil || len(a.snap.Storage.Devices) > 0)
	s2 := boolInt(a.snap.Storage.ProbeSizeMB > 0)
	s3 := boolInt(a.snap.Storage.ProbeReport != nil)
	if a.snap.Storage.ProbeReport != nil && a.snap.Storage.ProbeReport.Verdict != "GENUINE" {
		s3 = 2
	}
	return [3]int{s1, s2, s3}
}

func missionStateBadge(st int) (string, uint16) {
	switch st {
	case 1:
		return "OK", fb.ColEmerald
	case 2:
		return "!", fb.ColRed
	default:
		return "..", fb.ColMuted
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
