package ui

import (
	"fmt"
	"strings"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbparse"
)

func (a *App) handleMIDIKey(act input.KeyAction) {
	switch act {
	case input.KeyEnter:
		a.OpenActionSheet()
	case input.KeySoft4:
		a.actionScanNow()
	case input.KeySoft5:
		a.actionClearMIDI()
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

func (a *App) actionClearMIDI() {
	if a.engine == nil {
		return
	}
	a.engine.ClearMIDIBuffer()
	a.RefreshSnapshot()
	a.SetToast("MIDI events & BPM cleared", fb.ColCyan)
}

func (a *App) drawMIDI(c *fb.Canvas) {
	a.drawMIDIHeader(c)
	a.drawMIDIPiano(c, 4, 38, 312, 42)
	a.drawMIDICCAndLog(c, 4, 82, 312, 46)
	a.drawSerialPortsStrip(c, 4, 130, 312, 19)
	a.drawNavBarStyled(c,
		[5]string{"SCAN", "CLR", "EXP", "HELP", "NEXT"},
		[5]uint16{fb.ColCyan, fb.ColAmber, fb.ColEmerald, 0, fb.ColCyan},
	)
}

func (a *App) drawMIDIHeader(c *fb.Canvas) {
	m := a.snap.MIDI
	drawPanel(c, 4, 19, 312, 17, fb.ColBorder)

	devName := "No USB-MIDI attached"
	devCol := fb.ColMuted
	if len(m.Devices) > 0 {
		devName = m.Devices[0].Name
		devCol = fb.ColEmerald
	}
	c.DrawText(8, 24, "MIDI: "+truncate(asciiClean(devName), 18), devCol, 1)

	bpmTxt := "BPM:--"
	if m.BPM > 0 {
		bpmTxt = fmt.Sprintf("BPM:%.0f", m.BPM)
	}
	c.DrawBadge(162, 22, bpmTxt, fb.ColBg, fb.ColCyan)

	noteTxt := "NOTE:--"
	if m.LastNote != "" {
		noteTxt = "NOTE:" + m.LastNote
	}
	c.DrawBadge(234, 22, truncate(noteTxt, 10), fb.ColBg, fb.ColMagenta)
}

func (a *App) drawMIDIPiano(c *fb.Canvas, x, y, w, h int) {
	drawPanel(c, x, y, w, h, fb.ColBorder)
	activeNotes := collectActiveMIDINotes(a.snap.MIDI.Events)

	// 2 octaves starting at C3 (MIDI 48..71): 14 white keys
	const (
		startNote  = 48
		whiteCount = 14
	)
	whiteOffsets := [14]int{0, 2, 4, 5, 7, 9, 11, 12, 14, 16, 17, 19, 21, 23}
	keyW := (w - 8) / whiteCount
	kx0 := x + 4
	ky0 := y + 4
	kh := h - 8

	for i, off := range whiteOffsets {
		note := uint8(startNote + off)
		col := fb.ColFg
		if activeNotes[note] {
			col = fb.ColCyan
		}
		kx := kx0 + i*keyW
		c.FillRect(kx, ky0, keyW-2, kh, col)
		c.DrawRect(kx, ky0, keyW-2, kh, fb.ColBg)
	}
	drawBlackPianoKeys(c, kx0, ky0, keyW, (kh*6)/10, startNote, activeNotes)
}

func drawBlackPianoKeys(c *fb.Canvas, kx0, ky0, keyW, bh, startNote int, active map[uint8]bool) {
	// Black key slots after white indices 0,1, 3,4,5, 7,8, 10,11,12
	slots := [][2]int{
		{0, 1}, {1, 3}, {3, 6}, {4, 8}, {5, 10},
		{7, 13}, {8, 15}, {10, 18}, {11, 20}, {12, 22},
	}
	bw := max(8, (keyW*6)/10)
	for _, sl := range slots {
		note := uint8(startNote + sl[1])
		col := fb.ColBg
		if active[note] {
			col = fb.ColMagenta
		}
		bx := kx0 + (sl[0]+1)*keyW - bw/2 - 1
		c.FillRect(bx, ky0, bw, bh, col)
		c.DrawRect(bx, ky0, bw, bh, fb.ColBorder)
	}
}

func collectActiveMIDINotes(evs []usbparse.MIDIEvent) map[uint8]bool {
	out := make(map[uint8]bool)
	for _, ev := range evs {
		if ev.Kind == "NoteOn" && ev.Data2 > 0 {
			out[ev.Data1] = true
		}
	}
	return out
}

func (a *App) drawMIDICCAndLog(c *fb.Canvas, x, y, w, h int) {
	// Left: CC bars; Right: recent decoded events
	drawPanel(c, x, y, 132, h, fb.ColBorder)
	c.DrawText(x+4, y+3, "CC CONTROLLERS", fb.ColAmber, 1)
	ccs := collectLatestMIDIControlChanges(a.snap.MIDI.Events)
	if len(ccs) == 0 {
		c.DrawText(x+6, y+20, "No CC messages yet", fb.ColMuted, 1)
	} else {
		ry := y + 14
		for i := range min(len(ccs), 3) {
			cc := ccs[i]
			c.DrawText(x+4, ry, fmt.Sprintf("CC%02d", cc[0]), fb.ColFg, 1)
			c.DrawBarGauge(x+32, ry, 68, 7, float32(cc[1])/127.0, fb.ColEmerald, fb.ColBg, fb.ColBorder)
			c.DrawText(x+104, ry, fmt.Sprintf("%3d", cc[1]), fb.ColCyan, 1)
			ry += 10
		}
	}

	rx, rw := x+135, w-135
	drawPanel(c, rx, y, rw, h, fb.ColBorder)
	c.DrawText(rx+4, y+3, "RECENT MIDI EVENTS", fb.ColCyan, 1)
	evs := a.snap.MIDI.Events
	if len(evs) == 0 {
		c.DrawText(rx+6, y+20, "Waiting for MIDI data...", fb.ColMuted, 1)
		return
	}
	start := max(0, len(evs)-3)
	ry := y + 14
	for i := start; i < len(evs); i++ {
		line := evs[i].Summary
		if line == "" {
			line = fmt.Sprintf("CH%02d %s %d/%d", evs[i].Channel, evs[i].Kind, evs[i].Data1, evs[i].Data2)
		}
		c.DrawText(rx+4, ry, truncate(asciiClean(line), 28), fb.ColFg, 1)
		ry += 10
	}
}

func collectLatestMIDIControlChanges(evs []usbparse.MIDIEvent) [][2]uint8 {
	seen := make(map[uint8]uint8)
	var order []uint8
	for _, ev := range evs {
		if ev.Status&0xF0 == usbparse.MIDIStatusCC || ev.Kind == "CC" {
			if _, ok := seen[ev.Data1]; !ok {
				order = append(order, ev.Data1)
			}
			seen[ev.Data1] = ev.Data2
		}
	}
	out := make([][2]uint8, 0, len(order))
	for _, k := range order {
		out = append(out, [2]uint8{k, seen[k]})
	}
	return out
}

func (a *App) drawSerialPortsStrip(c *fb.Canvas, x, y, w, h int) {
	drawPanel(c, x, y, w, h, fb.ColBorder)
	ports := a.snap.MIDI.SerialPorts
	c.DrawText(x+4, y+6, "USB-SER:", fb.ColAmber, 1)
	if len(ports) == 0 {
		c.DrawText(x+56, y+6, "None (ttyUSB*/ttyACM* auto-detected)", fb.ColMuted, 1)
		return
	}
	c.DrawText(x+56, y+6, truncate(strings.Join(ports, ", "), 41), fb.ColEmerald, 1)
}
