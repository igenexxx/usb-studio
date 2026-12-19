package ui

import (
	"fmt"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbengine"
)

func (a *App) handleRadarKey(act input.KeyAction) {
	devs := a.snap.Topology.Devices
	switch act {
	case input.KeyUp:
		if len(devs) > 0 {
			a.views.radar.Cursor = (a.views.radar.Cursor + len(devs) - 1) % len(devs)
		}
	case input.KeyDown:
		if len(devs) > 0 {
			a.views.radar.Cursor = (a.views.radar.Cursor + 1) % len(devs)
		}
	case input.KeyEnter:
		a.OpenActionSheet()
	case input.KeySoft4:
		a.actionScanNow()
	case input.KeySoft5:
		a.actionToggleShield()
	case input.KeySoft6:
		a.actionTrustSelectedRadar()
	case input.KeySoft7:
		a.actionOpenSelectedTree()
	case input.KeyRight, input.KeySoft8:
		a.CycleTab(1)
	case input.KeyLeft:
		a.CycleTab(-1)
	}
}

func (a *App) selectedRadarDevice() (usbengine.AuditedDevice, bool) {
	devs := a.snap.Topology.Devices
	if len(devs) == 0 {
		return usbengine.AuditedDevice{}, false
	}
	idx := a.views.radar.Cursor % len(devs)
	return devs[idx], true
}

func (a *App) actionTrustSelectedRadar() {
	if a.engine == nil {
		return
	}
	dev, ok := a.selectedRadarDevice()
	if !ok {
		a.SetToast("No USB device to trust", fb.ColAmber)
		return
	}
	if err := a.engine.TrustDevice(dev.Node.SysName, dev.Node.Product); err != nil {
		a.SetToast("Trust err: "+err.Error(), fb.ColRed)
		return
	}
	a.reloadWhitelist()
	a.RefreshSnapshot()
	a.SetToast("Trusted "+truncate(dev.Node.Product, 20), fb.ColEmerald)
}

func (a *App) actionOpenSelectedTree() {
	devs := a.snap.Topology.Devices
	if len(devs) > 0 {
		a.views.tree.DeviceIdx = a.views.radar.Cursor % len(devs)
	}
	a.SetTab(TabTree)
}

func (a *App) drawRadar(c *fb.Canvas) {
	devs := a.snap.Topology.Devices
	if len(devs) == 0 {
		a.drawRadarEmpty(c)
	} else {
		a.drawRadarList(c, devs)
		a.drawRadarDetail(c, devs[a.views.radar.Cursor%len(devs)])
	}
	a.drawNavBarStyled(c,
		[5]string{"SCAN", "SHLD", "TRST", "TREE", "NEXT"},
		[5]uint16{fb.ColCyan, fb.ColEmerald, fb.ColAmber, fb.ColMagenta, fb.ColCyan},
	)
}

func (a *App) drawRadarEmpty(c *fb.Canvas) {
	drawPanel(c, 4, 20, 312, 128, fb.ColBorder)
	if a.snap.Topology.HostState.Mode == usbdrv.HostModeADBDevice {
		c.DrawTextCentered(fb.ScreenW/2, 54, "USB-SW IS IN ADB / DEVICE MODE", fb.ColCyan, 1)
		c.DrawTextCentered(fb.ScreenW/2, 70, "Flip hardware USB-SW switch to HOST", fb.ColFg, 1)
		c.DrawTextCentered(fb.ScreenW/2, 86, "Then press 4 SCAN to inspect peripherals", fb.ColMuted, 1)
		return
	}
	c.DrawTextCentered(fb.ScreenW/2, 58, "NO USB PERIPHERALS ATTACHED", fb.ColAmber, 1)
	c.DrawTextCentered(fb.ScreenW/2, 76, "Plug a USB drive, cable or HID device", fb.ColMuted, 1)
	c.DrawTextCentered(fb.ScreenW/2, 92, "Press 4 SCAN to refresh topology", fb.ColCyan, 1)
}

func (a *App) drawRadarList(c *fb.Canvas, devs []usbengine.AuditedDevice) {
	const (
		maxRows = 3
		rowH    = 28
	)
	cur := a.views.radar.Cursor % len(devs)
	if cur < a.views.radar.Scroll {
		a.views.radar.Scroll = cur
	} else if cur >= a.views.radar.Scroll+maxRows {
		a.views.radar.Scroll = cur - maxRows + 1
	}

	y := 19
	for i := a.views.radar.Scroll; i < min(len(devs), a.views.radar.Scroll+maxRows); i++ {
		a.drawRadarRow(c, 4, y, 312, rowH-2, devs[i], i == cur)
		y += rowH
	}
}

func (a *App) drawRadarRow(c *fb.Canvas, x, y, w, h int, dev usbengine.AuditedDevice, sel bool) {
	bg, bdr := fb.ColSurface, fb.ColBorder
	if sel {
		bg, bdr = fb.ColNavActive, fb.ColCyan
	}
	c.FillRect(x, y, w, h, bg)
	c.DrawRect(x, y, w, h, bdr)

	gCol := gradeColor(dev.Audit.Grade)
	c.FillRect(x+3, y+3, 18, 20, gCol)
	c.DrawTextCentered(x+12, y+9, dev.Audit.Grade, fb.ColBg, 1)

	vidpid := fmt.Sprintf("%04x:%04x", dev.Node.VID, dev.Node.PID)
	name := dev.Node.Product
	if name == "" {
		name = dev.VendorName
	}
	c.DrawText(x+25, y+3, vidpid+" "+truncate(asciiClean(name), 22), fb.ColFg, 1)

	spd := formatSpeed(dev.Node.SpeedMbps)
	c.DrawText(x+w-len(spd)*6-4, y+3, spd, fb.ColCyan, 1)

	drawInterfaceChips(c, x+25, y+13, dev)
}

func drawInterfaceChips(c *fb.Canvas, x, y int, dev usbengine.AuditedDevice) {
	chips := collectDeviceChips(dev)
	cx := x
	for _, ch := range chips {
		w := len(ch.label)*6 + 4
		if cx+w > 312 {
			break
		}
		c.FillRect(cx, y, w, 10, fb.ColBg)
		c.DrawRect(cx, y, w, 10, ch.col)
		c.DrawText(cx+2, y+2, ch.label, ch.col, 1)
		cx += w + 3
	}
}

type ifaceChip struct {
	label string
	col   uint16
}

func collectDeviceChips(dev usbengine.AuditedDevice) []ifaceChip {
	d := &dev.Node.Descriptors
	var out []ifaceChip
	if d.HasMassStorage {
		out = append(out, ifaceChip{"MSC", fb.ColCyan})
	}
	if d.HasHIDKeyboard {
		out = append(out, ifaceChip{"HID-KB", fb.ColRed})
	} else if d.HasHIDMouse || d.HasHID {
		out = append(out, ifaceChip{"HID", fb.ColEmerald})
	}
	if d.HasNetworkTap {
		out = append(out, ifaceChip{"RNDIS", fb.ColRed})
	}
	if d.HasSerial {
		out = append(out, ifaceChip{"CDC", fb.ColAmber})
	}
	if d.HasMIDI {
		out = append(out, ifaceChip{"MIDI", fb.ColMagenta})
	}
	if d.HasHub {
		out = append(out, ifaceChip{"HUB", fb.ColMuted})
	}
	if dev.KnownTrusted {
		out = append(out, ifaceChip{"TRUST", fb.ColEmerald})
	}
	if len(out) == 0 {
		out = append(out, ifaceChip{"USB", fb.ColMuted})
	}
	return out
}

func (a *App) drawRadarDetail(c *fb.Canvas, dev usbengine.AuditedDevice) {
	x, y, w, h := 4, 105, 312, 44
	col := gradeColor(dev.Audit.Grade)
	drawPanel(c, x, y, w, h, col)

	ml := dev.ThreatML
	mlLine := fmt.Sprintf("ML: %s %.0f%%  Risk:%d", truncate(ml.Label, 26), ml.Confidence*100, dev.Audit.RiskScore)
	if !ml.Valid {
		mlLine = fmt.Sprintf("Audit Risk:%d/100  %s", dev.Audit.RiskScore, dev.Node.SysName)
	}
	c.DrawText(x+5, y+4, truncate(asciiClean(mlLine), 48), fb.ColMagenta, 1)

	sum := dev.Audit.Summary
	if len(dev.Audit.Findings) > 0 {
		sum = dev.Audit.Findings[0]
	}
	c.DrawText(x+5, y+16, truncate(asciiClean(sum), 49), col, 1)
	pwr := fmt.Sprintf("Bus:%s  bMaxPwr:%dmA  dI:%dmA  Vendor:%s",
		dev.Node.SysName, dev.Node.BMaxPowerMA, dev.Node.MeasuredDeltaMA, truncate(dev.VendorName, 12))
	c.DrawText(x+5, y+29, truncate(asciiClean(pwr), 49), fb.ColMuted, 1)
}
