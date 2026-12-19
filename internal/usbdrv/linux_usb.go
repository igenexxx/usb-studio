package usbdrv

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"usb-studio/internal/usbparse"
)

// ProbeHardware inspects non-root Linux USB, power, HID, hidraw, and MIDI availability.
func (t *LinuxTransport) ProbeHardware() ProbeResult {
	hs := t.HostState()
	_, usbErr := os.Stat(filepath.Join(t.cfg.SysRoot, "bus", "usb", "devices"))
	_, psyErr := os.Stat(filepath.Join(t.cfg.SysRoot, "class", "power_supply", "bq27220-0"))
	_, adcErr := os.Stat(filepath.Join(t.cfg.SysRoot, "bus", "iio", "devices", "iio:device0"))
	_, evErr := os.Stat(filepath.Join(t.cfg.DevRoot, "input"))
	midiDevs, _ := t.ListMIDIDevices()
	return ProbeResult{
		HasUSBSysfs:    usbErr == nil,
		HasRootHub:     hs.RootHubCount > 0,
		HasPowerSupply: psyErr == nil,
		HasIIOADC:      adcErr == nil,
		HasEvdev:       evErr == nil,
		HasMIDI:        len(midiDevs) > 0,
		HostMode:       hs.Mode,
		ReadableHIDRaw: t.probeReadableHIDRaw(),
	}
}

func (t *LinuxTransport) probeReadableHIDRaw() []string {
	matches, _ := filepath.Glob(filepath.Join(t.cfg.DevRoot, "hidraw*"))
	slices.Sort(matches)
	var out []string
	for _, path := range matches {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		_ = f.Close()
		out = append(out, path)
	}
	return out
}

// HostState determines whether CardputerZero's USB-SW is in HOST or ADB/Device mode.
func (t *LinuxTransport) HostState() HostState {
	udcName, udcState, curSpeed := t.readUDCState()
	rootHubs, attached := t.countUSBTopology()
	hs := HostState{
		Mode:          HostModeUnknown,
		UDCName:       udcName,
		UDCState:      udcState,
		CurrentSpeed:  curSpeed,
		RootHubCount:  rootHubs,
		AttachedCount: attached,
	}
	if isUDCActiveDevice(udcState) {
		hs.Mode = HostModeADBDevice
		hs.Hint = "USB-SW is in Device/ADB mode; flip USB-SW to HOST to inspect peripherals"
		return hs
	}
	if rootHubs > 0 {
		hs.Mode = HostModeHost
		if attached > 0 {
			hs.Hint = fmt.Sprintf("USB Host active (%d peripheral(s) attached)", attached)
		} else {
			hs.Hint = "USB Host active; connect a peripheral to inspect"
		}
		return hs
	}
	hs.Hint = "No USB Host root hub or active UDC detected"
	return hs
}

func (t *LinuxTransport) readUDCState() (name, state, speed string) {
	udcRoot := filepath.Join(t.cfg.SysRoot, "class", "udc")
	prefDir := filepath.Join(udcRoot, preferredUDCName)
	if _, err := os.Stat(prefDir); err == nil {
		return preferredUDCName, readTrimmed(filepath.Join(prefDir, "state")), readTrimmed(filepath.Join(prefDir, "current_speed"))
	}
	entries, err := os.ReadDir(udcRoot)
	if err != nil || len(entries) == 0 {
		return "", "", ""
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	name = entries[0].Name()
	dir := filepath.Join(udcRoot, name)
	return name, readTrimmed(filepath.Join(dir, "state")), readTrimmed(filepath.Join(dir, "current_speed"))
}

func isUDCActiveDevice(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "configured", "addressed", "attached", "default", "powered", "suspended":
		return true
	default:
		return false
	}
}

func (t *LinuxTransport) countUSBTopology() (rootHubs, attached int) {
	usbDir := filepath.Join(t.cfg.SysRoot, "bus", "usb", "devices")
	entries, err := os.ReadDir(usbDir)
	if err != nil {
		return 0, 0
	}
	for _, ent := range entries {
		name := ent.Name()
		if strings.Contains(name, ":") {
			continue
		}
		devDir := filepath.Join(usbDir, name)
		if isRootHubEntry(name, devDir) {
			rootHubs++
			continue
		}
		if readHexUint16(filepath.Join(devDir, "idVendor")) != 0 || fileExists(filepath.Join(devDir, "descriptors")) {
			attached++
		}
	}
	return rootHubs, attached
}

func isRootHubEntry(name, devDir string) bool {
	if strings.HasPrefix(name, "usb") {
		return true
	}
	if !strings.Contains(name, "-") {
		cls := readHexUint8(filepath.Join(devDir, "bDeviceClass"))
		return cls == usbparse.ClassHub || cls == 0
	}
	return false
}

// ScanDevices enumerates attached external USB devices from /sys/bus/usb/devices/* (excluding root hubs).
func (t *LinuxTransport) ScanDevices() ([]USBDeviceNode, error) {
	usbDir := filepath.Join(t.cfg.SysRoot, "bus", "usb", "devices")
	entries, err := os.ReadDir(usbDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoHardware, err)
	}
	var out []USBDeviceNode
	for _, ent := range entries {
		name := ent.Name()
		if strings.Contains(name, ":") {
			continue
		}
		devDir := filepath.Join(usbDir, name)
		if isRootHubEntry(name, devDir) {
			continue
		}
		if node, ok := t.parseUSBDeviceDir(name, devDir, usbDir); ok {
			out = append(out, node)
		}
	}
	slices.SortFunc(out, compareUSBDeviceNode)
	return out, nil
}

func compareUSBDeviceNode(a, b USBDeviceNode) int {
	if c := cmp.Compare(a.BusNum, b.BusNum); c != 0 {
		return c
	}
	if c := cmp.Compare(a.DevNum, b.DevNum); c != 0 {
		return c
	}
	return cmp.Compare(a.SysName, b.SysName)
}

func (t *LinuxTransport) parseUSBDeviceDir(name, devDir, usbDir string) (USBDeviceNode, bool) {
	raw, _ := os.ReadFile(filepath.Join(devDir, "descriptors"))
	var tree usbparse.DescriptorTree
	if len(raw) > 0 {
		tree, _ = usbparse.ParseDescriptors(raw)
	}
	id, ok := readUSBDeviceIdentity(devDir, &tree)
	if !ok {
		return USBDeviceNode{}, false
	}
	node := USBDeviceNode{
		USBDeviceIdentity: id,
		USBDeviceTopology: readUSBDeviceTopology(name, devDir),
		Descriptors:       tree,
		RawDescriptors:    raw,
	}
	t.scanInterfaceBindings(&node, devDir, usbDir)
	return node, true
}

func readUSBDeviceIdentity(devDir string, tree *usbparse.DescriptorTree) (USBDeviceIdentity, bool) {
	vid := readHexUint16(filepath.Join(devDir, "idVendor"))
	pid := readHexUint16(filepath.Join(devDir, "idProduct"))
	if vid == 0 && tree.HasDevice {
		vid, pid = tree.Device.VendorID, tree.Device.ProductID
	}
	if vid == 0 && pid == 0 && !tree.HasDevice {
		return USBDeviceIdentity{}, false
	}
	maxPower := parseMaxPowerMA(readTrimmed(filepath.Join(devDir, "bMaxPower")))
	if !tree.HasDevice {
		tree.Device.VendorID, tree.Device.ProductID = vid, pid
		tree.MaxDeclaredMA = max(tree.MaxDeclaredMA, maxPower)
	}
	if maxPower == 0 {
		maxPower = tree.MaxDeclaredMA
	}
	return USBDeviceIdentity{
		VID: vid, PID: pid, BMaxPowerMA: maxPower,
		Manufacturer: readTrimmed(filepath.Join(devDir, "manufacturer")),
		Product:      readTrimmed(filepath.Join(devDir, "product")),
		Serial:       readTrimmed(filepath.Join(devDir, "serial")),
	}, true
}

func readUSBDeviceTopology(name, devDir string) USBDeviceTopology {
	return USBDeviceTopology{
		SysName:       name,
		DevPath:       readTrimmed(filepath.Join(devDir, "devpath")),
		BusNum:        readIntFile(filepath.Join(devDir, "busnum")),
		DevNum:        readIntFile(filepath.Join(devDir, "devnum")),
		SpeedMbps:     parseFloat32(readTrimmed(filepath.Join(devDir, "speed"))),
		NumInterfaces: readIntFile(filepath.Join(devDir, "bNumInterfaces")),
	}
}

func (t *LinuxTransport) scanInterfaceBindings(node *USBDeviceNode, devDir, usbDir string) {
	prefix := node.SysName + ":"
	seen := make(map[string]struct{})
	for _, root := range []string{devDir, usbDir} {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !strings.HasPrefix(ent.Name(), prefix) {
				continue
			}
			if _, dup := seen[ent.Name()]; dup {
				continue
			}
			seen[ent.Name()] = struct{}{}
			addInterfaceBinding(node, ent.Name(), filepath.Join(root, ent.Name()))
		}
	}
	slices.SortFunc(node.Bindings, func(a, b USBInterfaceBinding) int { return cmp.Compare(a.SysName, b.SysName) })
	slices.Sort(node.DriverNames)
	slices.Sort(node.SerialPorts)
	slices.Sort(node.NetInterfaces)
}

func addInterfaceBinding(node *USBDeviceNode, ifaceName, ifaceDir string) {
	b := USBInterfaceBinding{
		SysName:           ifaceName,
		InterfaceClass:    readHexUint8(filepath.Join(ifaceDir, "bInterfaceClass")),
		InterfaceSubClass: readHexUint8(filepath.Join(ifaceDir, "bInterfaceSubClass")),
		InterfaceProtocol: readHexUint8(filepath.Join(ifaceDir, "bInterfaceProtocol")),
	}
	if drvTarget, err := os.Readlink(filepath.Join(ifaceDir, "driver")); err == nil {
		b.Driver = filepath.Base(drvTarget)
		appendUnique(&node.DriverNames, b.Driver)
	}
	for _, tty := range detectInterfaceTTYs(ifaceDir) {
		if b.TTYName == "" {
			b.TTYName = tty
		}
		appendUnique(&node.SerialPorts, tty)
	}
	for _, nif := range detectInterfaceNets(ifaceDir) {
		if b.NetIfName == "" {
			b.NetIfName = nif
		}
		appendUnique(&node.NetInterfaces, nif)
	}
	node.Bindings = append(node.Bindings, b)
}

func detectInterfaceTTYs(ifaceDir string) []string {
	var out []string
	if ents, err := os.ReadDir(filepath.Join(ifaceDir, "tty")); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "tty") {
				out = append(out, e.Name())
			}
		}
	}
	if ents, err := os.ReadDir(ifaceDir); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "ttyUSB") || strings.HasPrefix(e.Name(), "ttyACM") {
				appendUnique(&out, e.Name())
			}
		}
	}
	return out
}

func detectInterfaceNets(ifaceDir string) []string {
	ents, err := os.ReadDir(filepath.Join(ifaceDir, "net"))
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}
