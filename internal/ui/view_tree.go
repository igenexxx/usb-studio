package ui

import (
	"fmt"
	"strings"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbparse"
)

type treeLine struct {
	text string
	col  uint16
}

func (a *App) handleTreeKey(act input.KeyAction) {
	lines := a.currentTreeLines()
	maxScroll := max(0, len(lines)-10)
	switch act {
	case input.KeyUp:
		if a.views.tree.Scroll > 0 {
			a.views.tree.Scroll--
		}
	case input.KeyDown:
		if a.views.tree.Scroll < maxScroll {
			a.views.tree.Scroll++
		}
	case input.KeySoft4:
		a.cycleTreeDevice()
	case input.KeySoft5:
		a.views.tree.Scroll = 0
	case input.KeySoft6:
		a.actionScanNow()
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

func (a *App) cycleTreeDevice() {
	devs := a.snap.Topology.Devices
	if len(devs) == 0 {
		return
	}
	a.views.tree.DeviceIdx = (a.views.tree.DeviceIdx + 1) % len(devs)
	a.views.tree.Scroll = 0
}

func (a *App) currentTreeNode() (usbdrv.USBDeviceNode, bool) {
	devs := a.snap.Topology.Devices
	if len(devs) == 0 {
		return usbdrv.USBDeviceNode{}, false
	}
	idx := a.views.tree.DeviceIdx % len(devs)
	return devs[idx].Node, true
}

func (a *App) currentTreeLines() []treeLine {
	node, ok := a.currentTreeNode()
	if !ok {
		return nil
	}
	return buildDescriptorTreeLines(node)
}

func buildDescriptorTreeLines(node usbdrv.USBDeviceNode) []treeLine {
	t := &node.Descriptors
	var out []treeLine
	dev := t.Device
	out = append(out, treeLine{
		text: fmt.Sprintf("DEV %04x:%04x USB%x.%x cls=%02X ep0=%d",
			dev.VendorID, dev.ProductID, (dev.BcdUSB>>8)&0xFF, (dev.BcdUSB>>4)&0x0F, dev.DeviceClass, dev.MaxPacketSize0),
		col: fb.ColCyan,
	})
	for _, cfg := range t.Configs {
		out = append(out, treeLine{
			text: fmt.Sprintf(" CFG#%d ifs=%d len=%d maxPwr=%dmA", cfg.ConfigurationValue, cfg.NumInterfaces, cfg.TotalLength, cfg.MaxPowerMA),
			col:  fb.ColEmerald,
		})
	}
	for _, iad := range t.IADs {
		out = append(out, treeLine{
			text: fmt.Sprintf("  IAD if=%d+%d cls=%02X/%02X/%02X", iad.FirstInterface, iad.InterfaceCount, iad.FunctionClass, iad.FunctionSubClass, iad.FunctionProtocol),
			col:  fb.ColMagenta,
		})
	}
	for _, ifc := range t.Interfaces {
		col := fb.ColFg
		if ifc.InterfaceClass == 0x03 || ifc.InterfaceClass == 0x02 {
			col = fb.ColAmber
		}
		out = append(out, treeLine{
			text: fmt.Sprintf("  IF#%d [%s] cls=%02X/%02X/%02X eps=%d",
				ifc.InterfaceNumber, truncate(ifc.ShortTag, 6), ifc.InterfaceClass, ifc.InterfaceSubClass, ifc.InterfaceProtocol, ifc.NumEndpoints),
			col: col,
		})
		out = appendInterfaceChildren(out, t, ifc.InterfaceNumber)
	}
	out = append(out, treeLine{text: formatRawHexSummary(node.RawDescriptors, t.RawLength), col: fb.ColMuted})
	return out
}

func appendInterfaceChildren(out []treeLine, t *usbparse.DescriptorTree, ifNum uint8) []treeLine {
	for _, h := range t.HIDs {
		if h.InterfaceNumber != ifNum {
			continue
		}
		out = append(out, treeLine{
			text: fmt.Sprintf("   HID v%x.%02x rptLen=%dB cntry=%d",
				h.BcdHID>>8, h.BcdHID&0xFF, h.ReportDescLen, h.CountryCode),
			col: fb.ColRed,
		})
	}
	for _, ep := range t.Endpoints {
		if ep.InterfaceNumber != ifNum {
			continue
		}
		dir := "OUT"
		if ep.IsIn() {
			dir = "IN"
		}
		out = append(out, treeLine{
			text: fmt.Sprintf("   EP 0x%02X %s %-4s max=%dB int=%d",
				ep.EndpointAddress, dir, shortTransferType(ep.TransferType()), ep.MaxPacketSize, ep.Interval),
			col: fb.ColCyan,
		})
	}
	return out
}

func shortTransferType(t string) string {
	switch t {
	case "Control":
		return "CTRL"
	case "Isochronous":
		return "ISO"
	case "Bulk":
		return "BULK"
	case "Interrupt":
		return "INTR"
	default:
		return truncate(t, 4)
	}
}

func (a *App) drawTree(c *fb.Canvas) {
	node, ok := a.currentTreeNode()
	if !ok {
		drawPanel(c, 4, 20, 312, 128, fb.ColBorder)
		c.DrawTextCentered(fb.ScreenW/2, 68, "No USB device descriptors loaded", fb.ColAmber, 1)
		c.DrawTextCentered(fb.ScreenW/2, 84, "Attach a USB device and press 6 SCAN", fb.ColMuted, 1)
	} else {
		a.drawTreeHeader(c, node)
		a.drawTreeBody(c, buildDescriptorTreeLines(node))
	}
	a.drawNavBarStyled(c,
		[5]string{"DEV", "TOP", "SCAN", "HELP", "NEXT"},
		[5]uint16{fb.ColCyan, 0, fb.ColEmerald, 0, fb.ColCyan},
	)
}

func (a *App) drawTreeHeader(c *fb.Canvas, node usbdrv.USBDeviceNode) {
	drawPanel(c, 4, 19, 312, 16, fb.ColCyan)
	hdr := fmt.Sprintf("%s %04x:%04x (%dB)", node.SysName, node.VID, node.PID, node.Descriptors.RawLength)
	c.DrawText(8, 24, truncate(hdr, 26), fb.ColCyan, 1)

	hash := node.Descriptors.DescriptorHash
	if len(hash) > 12 {
		hash = hash[:12]
	}
	if hash == "" {
		hash = "no-hash"
	}
	hTxt := "SHA:" + hash
	c.DrawText(312-len(hTxt)*6-4, 24, hTxt, fb.ColMagenta, 1)
}

func (a *App) drawTreeBody(c *fb.Canvas, lines []treeLine) {
	drawPanel(c, 4, 37, 312, 112, fb.ColBorder)
	const maxRows = 10
	start := min(a.views.tree.Scroll, max(0, len(lines)-maxRows))
	y := 40
	for i := start; i < min(len(lines), start+maxRows); i++ {
		c.DrawText(8, y, truncate(asciiClean(lines[i].text), 50), lines[i].col, 1)
		y += 11
	}
}

func formatRawHexSummary(raw []byte, rawLen int) string {
	if len(raw) == 0 {
		return fmt.Sprintf("HEX: %d bytes parsed (sysfs descriptors)", rawLen)
	}
	n := min(len(raw), 12)
	var b strings.Builder
	b.WriteString("HEX:")
	for i := range n {
		fmt.Fprintf(&b, " %02x", raw[i])
	}
	if len(raw) > n {
		b.WriteString("..")
	}
	return b.String()
}
