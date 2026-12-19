package usbdrv

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"usb-studio/internal/usbparse"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func writeBytes(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatalf("mkdir symlink parent %s: %v", link, err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

func encodeInputEvent(sec, usec int64, typ, code uint16, val int32) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint64(b[0:8], uint64(sec))
	binary.LittleEndian.PutUint64(b[8:16], uint64(usec))
	binary.LittleEndian.PutUint16(b[16:18], typ)
	binary.LittleEndian.PutUint16(b[18:20], code)
	binary.LittleEndian.PutUint32(b[20:24], uint32(val))
	return b
}

func TestSimSceneEnumAndClamping(t *testing.T) {
	all := AllSimScenes()
	if len(all) != 7 {
		t.Fatalf("AllSimScenes len = %d, want 7", len(all))
	}
	wantSlugs := []string{"adb", "benign", "badusb", "rndis", "charge_only", "fake_flash", "genuine_flash"}
	for i, sc := range all {
		if sc.String() != wantSlugs[i] {
			t.Errorf("scene %d slug = %q, want %q", i, sc.String(), wantSlugs[i])
		}
		parsed, ok := ParseSimScene("  " + wantSlugs[i] + " \n")
		if !ok || parsed != sc {
			t.Errorf("ParseSimScene(%q) = (%v, %v), want (%v, true)", wantSlugs[i], parsed, ok, sc)
		}
	}
	if SimScene(99).String() != "benign" {
		t.Errorf("out-of-range SimScene.String() = %q, want benign", SimScene(99).String())
	}
	if _, ok := ParseSimScene("nonexistent"); ok {
		t.Error("ParseSimScene(nonexistent) unexpectedly succeeded")
	}

	clampCases := []struct{ in, want int }{
		{-10, 16}, {0, 16}, {1, 16}, {16, 16},
		{17, 64}, {64, 64}, {65, 256}, {256, 256}, {1024, 256},
	}
	for _, tc := range clampCases {
		if got := ClampProbeSizeMB(tc.in); got != tc.want {
			t.Errorf("ClampProbeSizeMB(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}

	def := DefaultLinuxConfig()
	if def.SysRoot != "/sys" || def.DevRoot != "/dev" || def.RunRoot != "/run" {
		t.Errorf("unexpected DefaultLinuxConfig: %+v", def)
	}
	lt := NewLinuxTransport(LinuxConfig{})
	if lt.IsSim() || lt.SceneName() != "hardware" {
		t.Errorf("LinuxTransport identity mismatch: sim=%v scene=%q", lt.IsSim(), lt.SceneName())
	}
	lt.SetScene(SceneBadUSBDucky) // no-op
}

// TestLinuxInternalKeyboardIsolation verifies CRITICAL INVARIANT #1:
// CardputerZero's internal keyboard and non-USB evdev nodes MUST NEVER be listed, opened, read, or grabbed.
func TestLinuxInternalKeyboardIsolation(t *testing.T) {
	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	devRoot := filepath.Join(root, "dev")

	// Real USB device target tree under /sys/devices/.../usb1/1-1 and symlinked from /sys/bus/usb/devices/1-1.
	usbPhys := filepath.Join(sysRoot, "devices", "platform", "soc", "3f980000.usb", "usb1", "1-1")
	symlink(t, usbPhys, filepath.Join(sysRoot, "bus", "usb", "devices", "1-1"))

	// event0: canonical cardputer-zero-internal symlink target (adversarially spoofed with USB bustype & USB path!).
	ev0Dev := filepath.Join(devRoot, "input", "event0")
	writeFile(t, ev0Dev, "")
	symlink(t, ev0Dev, filepath.Join(devRoot, "input", "cardputer-zero-internal"))
	ev0Sys := filepath.Join(usbPhys, "1-1:1.0", "input", "input0")
	writeFile(t, filepath.Join(ev0Sys, "id", "bustype"), "0003\n")
	writeFile(t, filepath.Join(ev0Sys, "name"), "Generic USB Keyboard\n")
	writeFile(t, filepath.Join(ev0Sys, "capabilities", "ev"), "120013\n")
	symlink(t, ev0Sys, filepath.Join(sysRoot, "class", "input", "event0", "device"))

	// event1: internal I2C TCA8418 keyboard (bustype 0018).
	writeFile(t, filepath.Join(devRoot, "input", "event1"), "")
	ev1Sys := filepath.Join(sysRoot, "devices", "platform", "i2c-1", "1-0034", "input", "input1")
	writeFile(t, filepath.Join(ev1Sys, "id", "bustype"), "0018\n")
	writeFile(t, filepath.Join(ev1Sys, "name"), "tca8418-keypad\n")
	writeFile(t, filepath.Join(ev1Sys, "capabilities", "ev"), "120013\n")
	symlink(t, ev1Sys, filepath.Join(sysRoot, "class", "input", "event1", "device"))

	// event2: internal gpio-keys (bustype 0019).
	writeFile(t, filepath.Join(devRoot, "input", "event2"), "")
	ev2Sys := filepath.Join(sysRoot, "devices", "platform", "gpio-keys", "input", "input2")
	writeFile(t, filepath.Join(ev2Sys, "id", "bustype"), "0019\n")
	writeFile(t, filepath.Join(ev2Sys, "name"), "gpio-keys\n")
	writeFile(t, filepath.Join(ev2Sys, "capabilities", "ev"), "120013\n")
	symlink(t, ev2Sys, filepath.Join(sysRoot, "class", "input", "event2", "device"))

	// event3: adversarial spoofed bustype=0003 on non-USB matrix-keypad path.
	writeFile(t, filepath.Join(devRoot, "input", "event3"), "")
	ev3Sys := filepath.Join(sysRoot, "devices", "platform", "matrix-keypad", "input", "input3")
	writeFile(t, filepath.Join(ev3Sys, "id", "bustype"), "0003\n")
	writeFile(t, filepath.Join(ev3Sys, "name"), "External Keyboard\n")
	writeFile(t, filepath.Join(ev3Sys, "capabilities", "ev"), "120013\n")
	symlink(t, ev3Sys, filepath.Join(sysRoot, "class", "input", "event3", "device"))

	// event4: adversarial forbidden device name even under USB sysfs.
	writeFile(t, filepath.Join(devRoot, "input", "event4"), "")
	ev4Sys := filepath.Join(usbPhys, "1-1:1.9", "input", "input4")
	writeFile(t, filepath.Join(ev4Sys, "id", "bustype"), "0003\n")
	writeFile(t, filepath.Join(ev4Sys, "name"), "Cardputer Internal Spoof\n")
	writeFile(t, filepath.Join(ev4Sys, "capabilities", "ev"), "120013\n")
	symlink(t, ev4Sys, filepath.Join(sysRoot, "class", "input", "event4", "device"))

	// event5: legitimate external USB keyboard with EV_KEY capability + 24-byte input_event payload.
	ev5Dev := filepath.Join(devRoot, "input", "event5")
	evPayload := append(
		encodeInputEvent(10, 500, usbparse.EvKey, 125, 1),
		encodeInputEvent(10, 11500, usbparse.EvKey, 19, 1)...,
	)
	writeBytes(t, ev5Dev, evPayload)
	ev5Sys := filepath.Join(usbPhys, "1-1:1.1", "input", "input5")
	writeFile(t, filepath.Join(ev5Sys, "id", "bustype"), "0003\n")
	writeFile(t, filepath.Join(ev5Sys, "id", "vendor"), "03eb\n")
	writeFile(t, filepath.Join(ev5Sys, "id", "product"), "2401\n")
	writeFile(t, filepath.Join(ev5Sys, "name"), "Atmel BadUSB Keyboard\n")
	writeFile(t, filepath.Join(ev5Sys, "capabilities", "ev"), "120013\n")
	symlink(t, ev5Sys, filepath.Join(sysRoot, "class", "input", "event5", "device"))

	// event6: legitimate external USB mouse (EV_REL only, no EV_KEY -> must NOT be grabbed by shield).
	writeFile(t, filepath.Join(devRoot, "input", "event6"), "")
	ev6Sys := filepath.Join(usbPhys, "1-1:1.2", "input", "input6")
	writeFile(t, filepath.Join(ev6Sys, "id", "bustype"), "0003\n")
	writeFile(t, filepath.Join(ev6Sys, "id", "vendor"), "046d\n")
	writeFile(t, filepath.Join(ev6Sys, "id", "product"), "c08b\n")
	writeFile(t, filepath.Join(ev6Sys, "name"), "Logitech Mouse\n")
	writeFile(t, filepath.Join(ev6Sys, "capabilities", "ev"), "5\n") // SYN + REL (no KEY bit 1)
	symlink(t, ev6Sys, filepath.Join(sysRoot, "class", "input", "event6", "device"))

	// Non-event entry (mice) must be ignored.
	writeFile(t, filepath.Join(sysRoot, "class", "input", "mice", "dev"), "13:63\n")

	tr := NewLinuxTransport(LinuxConfig{SysRoot: sysRoot, DevRoot: devRoot})
	type ioctlCall struct{ req, arg uintptr }
	var calls []ioctlCall
	tr.ioctl = func(fd, req, arg uintptr) syscall.Errno {
		calls = append(calls, ioctlCall{req: req, arg: arg})
		return 0
	}

	devs, err := tr.ListHIDDevices()
	if err != nil {
		t.Fatalf("ListHIDDevices error: %v", err)
	}
	if len(devs) != 2 || devs[0].EventName != "event5" || devs[1].EventName != "event6" {
		t.Fatalf("ListHIDDevices = %+v, want ONLY [event5, event6]", devs)
	}
	if !devs[0].HasKeyCap || devs[1].HasKeyCap || !devs[1].HasRelCap {
		t.Errorf("unexpected capabilities: kb=%+v mouse=%+v", devs[0], devs[1])
	}

	// Enable HIDShield -> EVIOCGRAB(1) called ONCE (only for event5 keyboard, never mouse or internal).
	if err := tr.SetHIDShield(true); err != nil {
		t.Fatalf("SetHIDShield(true) error: %v", err)
	}
	if !tr.HIDShieldEnabled() {
		t.Error("HIDShieldEnabled() = false, want true")
	}
	if len(calls) != 1 || calls[0].req != eviocGrab || calls[0].arg != 1 {
		t.Fatalf("ioctl calls after enable = %+v, want single EVIOCGRAB(1)", calls)
	}

	// PollHIDEvents must decode the 24-byte input_event frames from event5.
	evs, err := tr.PollHIDEvents()
	if err != nil {
		t.Fatalf("PollHIDEvents error: %v", err)
	}
	if len(evs) != 2 || evs[0].Code != 125 || evs[1].Code != 19 || evs[1].TimestampUs != 10_011_500 {
		t.Fatalf("PollHIDEvents = %+v, want LGUI+R events", evs)
	}

	// Disable shield -> EVIOCGRAB(0) released cleanly.
	if err := tr.SetHIDShield(false); err != nil {
		t.Fatalf("SetHIDShield(false) error: %v", err)
	}
	if len(calls) != 2 || calls[1].req != eviocGrab || calls[1].arg != 0 {
		t.Fatalf("ioctl calls after disable = %+v, want EVIOCGRAB(0)", calls)
	}

	// Re-enable shield, then simulate unplug of event5 -> PollHIDEvents MUST release grab on detach!
	if err := tr.SetHIDShield(true); err != nil {
		t.Fatalf("re-enable shield: %v", err)
	}
	_ = os.RemoveAll(filepath.Join(sysRoot, "class", "input", "event5"))
	if _, err := tr.PollHIDEvents(); err != nil {
		t.Fatalf("PollHIDEvents after detach: %v", err)
	}
	if calls[len(calls)-1].req != eviocGrab || calls[len(calls)-1].arg != 0 {
		t.Fatalf("detach did not release EVIOCGRAB(0): calls=%+v", calls)
	}

	if err := tr.ReleaseAllHIDGrabs(); err != nil {
		t.Fatalf("ReleaseAllHIDGrabs error: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if err := tr.SetHIDShield(true); !errors.Is(err, ErrClosed) {
		t.Errorf("SetHIDShield after Close = %v, want ErrClosed", err)
	}
	if _, err := tr.PollHIDEvents(); !errors.Is(err, ErrClosed) {
		t.Errorf("PollHIDEvents after Close = %v, want ErrClosed", err)
	}
}

func TestLinuxHostStateAndUSBTopologyScan(t *testing.T) {
	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	devRoot := filepath.Join(root, "dev")

	tr := NewLinuxTransport(LinuxConfig{SysRoot: sysRoot, DevRoot: devRoot})
	if hs := tr.HostState(); hs.Mode != HostModeUnknown {
		t.Fatalf("empty sysfs HostState = %+v, want UNKNOWN", hs)
	}
	if _, err := tr.ScanDevices(); !errors.Is(err, ErrNoHardware) {
		t.Fatalf("missing usb sysfs ScanDevices = %v, want ErrNoHardware", err)
	}

	// UDC configured -> ADB_DEVICE mode (including fallback UDC name first).
	writeFile(t, filepath.Join(sysRoot, "class", "udc", "dwc2.usb", "state"), "configured\n")
	writeFile(t, filepath.Join(sysRoot, "class", "udc", "dwc2.usb", "current_speed"), "high-speed\n")
	if hs := tr.HostState(); hs.Mode != HostModeADBDevice || hs.UDCName != "dwc2.usb" {
		t.Fatalf("fallback UDC HostState = %+v, want ADB_DEVICE/dwc2.usb", hs)
	}

	// Preferred UDC 3f980000.usb set to "not attached" + root hub usb1 -> HOST mode.
	writeFile(t, filepath.Join(sysRoot, "class", "udc", "3f980000.usb", "state"), "not attached\n")
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "usb1", "bDeviceClass"), "09\n")
	if hs := tr.HostState(); hs.Mode != HostModeHost || hs.RootHubCount != 1 || hs.AttachedCount != 0 {
		t.Fatalf("idle host HostState = %+v, want HOST/1/0", hs)
	}

	// Add attached device 1-1 with real binary descriptor blob, driver symlinks, tty, and net interface.
	d1 := filepath.Join(sysRoot, "bus", "usb", "devices", "1-1")
	writeBytes(t, filepath.Join(d1, "descriptors"), simRNDISTapDescriptorBlob())
	writeFile(t, filepath.Join(d1, "idVendor"), "0525\n")
	writeFile(t, filepath.Join(d1, "idProduct"), "a4a2\n")
	writeFile(t, filepath.Join(d1, "manufacturer"), "Apple Inc.\n")
	writeFile(t, filepath.Join(d1, "product"), "USB-C Charge Adapter\n")
	writeFile(t, filepath.Join(d1, "serial"), "TAP01\n")
	writeFile(t, filepath.Join(d1, "bMaxPower"), "250mA\n")
	writeFile(t, filepath.Join(d1, "speed"), "480\n")
	writeFile(t, filepath.Join(d1, "busnum"), "1\n")
	writeFile(t, filepath.Join(d1, "devnum"), "3\n")
	writeFile(t, filepath.Join(d1, "devpath"), "1\n")
	writeFile(t, filepath.Join(d1, "bNumInterfaces"), "3\n")

	if0 := filepath.Join(d1, "1-1:1.0")
	writeFile(t, filepath.Join(if0, "bInterfaceClass"), "02\n")
	writeFile(t, filepath.Join(if0, "bInterfaceSubClass"), "02\n")
	writeFile(t, filepath.Join(if0, "bInterfaceProtocol"), "ff\n")
	symlink(t, filepath.Join(sysRoot, "bus", "usb", "drivers", "rndis_host"), filepath.Join(if0, "driver"))
	writeFile(t, filepath.Join(if0, "net", "usb0", "operstate"), "up\n")
	writeFile(t, filepath.Join(if0, "tty", "ttyACM0", "dev"), "166:0\n")

	// Add second device 1-2 without binary descriptors file (sysfs-attribute fallback + ttyUSB0).
	d2 := filepath.Join(sysRoot, "bus", "usb", "devices", "1-2")
	writeFile(t, filepath.Join(d2, "idVendor"), "0403\n")
	writeFile(t, filepath.Join(d2, "idProduct"), "6001\n")
	writeFile(t, filepath.Join(d2, "manufacturer"), "FTDI\n")
	writeFile(t, filepath.Join(d2, "product"), "FT232R\n")
	writeFile(t, filepath.Join(d2, "bMaxPower"), "90mA\n")
	writeFile(t, filepath.Join(d2, "speed"), "12\n")
	writeFile(t, filepath.Join(d2, "busnum"), "1\n")
	writeFile(t, filepath.Join(d2, "devnum"), "2\n")
	if2 := filepath.Join(d2, "1-2:1.0")
	writeFile(t, filepath.Join(if2, "bInterfaceClass"), "ff\n")
	writeFile(t, filepath.Join(if2, "ttyUSB0", "dev"), "188:0\n")
	symlink(t, filepath.Join(sysRoot, "bus", "usb", "drivers", "ftdi_sio"), filepath.Join(if2, "driver"))

	// Probe hidraw (one readable, one permission-denied).
	writeFile(t, filepath.Join(devRoot, "hidraw0"), "")
	unreadable := filepath.Join(devRoot, "hidraw1")
	writeFile(t, unreadable, "")
	_ = os.Chmod(unreadable, 0o000)
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o644) })

	devs, err := tr.ScanDevices()
	if err != nil {
		t.Fatalf("ScanDevices error: %v", err)
	}
	if len(devs) != 2 {
		t.Fatalf("ScanDevices len = %d, want 2 (root hub excluded)", len(devs))
	}
	// Sorted by BusNum, DevNum -> 1-2 (devnum 2) before 1-1 (devnum 3).
	if devs[0].SysName != "1-2" || devs[0].VID != 0x0403 || !slices.Contains(devs[0].SerialPorts, "ttyUSB0") {
		t.Errorf("unexpected dev[0]: %+v", devs[0])
	}
	if devs[1].SysName != "1-1" || !devs[1].Descriptors.HasNetworkTap || !slices.Contains(devs[1].NetInterfaces, "usb0") || !slices.Contains(devs[1].SerialPorts, "ttyACM0") {
		t.Errorf("unexpected dev[1]: %+v", devs[1])
	}
	audit := usbparse.AuditUSBDevice(devs[1].ToUSBDeviceInfo(), false)
	if audit.Grade != "F" || audit.Flags&usbparse.FlagCovertNetworkTap == 0 {
		t.Errorf("RNDIS tap audit = %+v, want Grade F + FlagCovertNetworkTap", audit)
	}

	probe := tr.ProbeHardware()
	if !probe.HasUSBSysfs || !probe.HasRootHub || probe.HostMode != HostModeHost {
		t.Errorf("ProbeHardware = %+v", probe)
	}
	if len(probe.ReadableHIDRaw) != 1 || filepath.Base(probe.ReadableHIDRaw[0]) != "hidraw0" {
		t.Errorf("ReadableHIDRaw = %v, want [hidraw0]", probe.ReadableHIDRaw)
	}
}

func TestLinuxHotplugAndMIDI(t *testing.T) {
	// Unit-test uevent packet parser.
	pkt := []byte("add@/devices/usb1/1-1\x00ACTION=add\x00SUBSYSTEM=usb\x00DEVPATH=/devices/usb1/1-1\x00DEVTYPE=usb_device\x00")
	ev, ok := parseUeventPacket(pkt)
	if !ok || ev.Action != "add" || ev.Subsystem != "usb" || ev.SysName != "1-1" || ev.DevType != "usb_device" {
		t.Fatalf("parseUeventPacket = (%+v, %v)", ev, ok)
	}
	if _, ok := parseUeventPacket([]byte("ACTION=add\x00SUBSYSTEM=sound\x00")); ok {
		t.Error("expected non-usb/input/block subsystem to be filtered")
	}

	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	devRoot := filepath.Join(root, "dev")
	if err := os.MkdirAll(filepath.Join(sysRoot, "bus", "usb", "devices"), 0o755); err != nil {
		t.Fatal(err)
	}

	// MIDI devices & raw byte decoding.
	writeBytes(t, filepath.Join(devRoot, "snd", "midiC1D0"), []byte{0x90, 60, 100, 0xB0, 74, 88, 0xF8})
	writeFile(t, filepath.Join(devRoot, "snd", "midiC0D2"), "")
	writeFile(t, filepath.Join(devRoot, "snd", "midiCXDY"), "") // invalid, ignored

	tr := NewLinuxTransport(LinuxConfig{
		SysRoot: sysRoot, DevRoot: devRoot,
		PollInterval: 20 * time.Millisecond, ForceHotplugPoll: true,
	})
	defer func() { _ = tr.Close() }()

	midiDevs, err := tr.ListMIDIDevices()
	if err != nil || len(midiDevs) != 2 || midiDevs[0].Name != "midiC0D2" || midiDevs[1].Name != "midiC1D0" {
		t.Fatalf("ListMIDIDevices = (%+v, %v)", midiDevs, err)
	}
	midiEvs, err := tr.PollMIDIEvents()
	if err != nil || len(midiEvs) != 3 {
		t.Fatalf("PollMIDIEvents = (%+v, %v), want 3 events", midiEvs, err)
	}
	if midiEvs[0].Kind != "NoteOn" || midiEvs[0].NoteName != "C4" || midiEvs[1].Kind != "CC" || midiEvs[2].Kind != "Clock" {
		t.Errorf("unexpected MIDI events: %+v", midiEvs)
	}
	if midiEvs[0].Summary == midiEvs[1].Summary {
		t.Errorf("MIDI summaries aliased: %q vs %q", midiEvs[0].Summary, midiEvs[1].Summary)
	}

	// Polling hotplug watcher detects dynamic add and remove.
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := tr.WatchHotplug(ctx)
	if err != nil {
		t.Fatalf("WatchHotplug error: %v", err)
	}
	devDir := filepath.Join(sysRoot, "bus", "usb", "devices", "1-9")
	writeFile(t, filepath.Join(devDir, "idVendor"), "0781\n")
	writeFile(t, filepath.Join(devDir, "idProduct"), "5581\n")

	select {
	case got := <-ch:
		if got.Action != "add" || got.SysName != "1-9" {
			t.Fatalf("expected add 1-9, got %+v", got)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for hotplug add event")
	}

	_ = os.RemoveAll(devDir)
	select {
	case got := <-ch:
		if got.Action != "remove" || got.SysName != "1-9" {
			t.Fatalf("expected remove 1-9, got %+v", got)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for hotplug remove event")
	}
	cancel()
}

func TestLinuxPowerAndStorage(t *testing.T) {
	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	devRoot := filepath.Join(root, "dev")
	runRoot := filepath.Join(root, "run")
	mountsFile := filepath.Join(root, "mounts")

	tr := NewLinuxTransport(LinuxConfig{
		SysRoot: sysRoot, DevRoot: devRoot, RunRoot: runRoot, ProcMountsPath: mountsFile,
	})
	if _, err := tr.ReadPower(); !errors.Is(err, ErrNoHardware) {
		t.Fatalf("ReadPower without bq27220 = %v, want ErrNoHardware", err)
	}

	// Populate bq27220-0 + iio:device0 baseline.
	psyDir := filepath.Join(sysRoot, "class", "power_supply", "bq27220-0")
	writeFile(t, filepath.Join(psyDir, "voltage_now"), "4000000\n")
	writeFile(t, filepath.Join(psyDir, "current_now"), "-200000\n")
	writeFile(t, filepath.Join(psyDir, "capacity"), "82\n")
	writeFile(t, filepath.Join(psyDir, "temp"), "315\n")
	writeFile(t, filepath.Join(psyDir, "status"), "Discharging\n")
	iioDir := filepath.Join(sysRoot, "bus", "iio", "devices", "iio:device0")
	writeFile(t, filepath.Join(iioDir, "in_voltage0_raw"), "2500\n")
	writeFile(t, filepath.Join(iioDir, "in_voltage0_scale"), "2.0\n")

	p1, err := tr.ReadPower()
	if err != nil {
		t.Fatalf("ReadPower baseline error: %v", err)
	}
	if p1.BatteryMV != 4000 || p1.CurrentMA != -200 || p1.VBUSMV != 5000 || p1.CapacityPct != 82 || p1.BatTempC != 31.5 {
		t.Fatalf("unexpected baseline power: %+v", p1)
	}

	// Simulate heavy cable load (380 mV sag, +480 mA extra draw).
	writeFile(t, filepath.Join(psyDir, "voltage_now"), "3620000\n")
	writeFile(t, filepath.Join(psyDir, "current_now"), "-680000\n")
	p2, err := tr.ReadPower()
	if err != nil {
		t.Fatalf("ReadPower loaded error: %v", err)
	}
	if p2.VoltageSagMV != 380 || p2.DeltaCurrent != 480 {
		t.Errorf("power deltas = (sag=%v, dI=%v), want (380, 480)", p2.VoltageSagMV, p2.DeltaCurrent)
	}

	// Real CardputerZero m5ioe1 in_voltage0 regression: divided ~2022 mV rail must anchor VBUS to 5000 - sag.
	writeFile(t, filepath.Join(iioDir, "in_voltage0_raw"), "2456\n")
	writeFile(t, filepath.Join(iioDir, "in_voltage0_scale"), "0.823242187\n")
	p3, err := tr.ReadPower()
	if err != nil {
		t.Fatalf("ReadPower divided IIO error: %v", err)
	}
	if p3.VBUSRawADC != 2456 || p3.VBUSMV != 4620 {
		t.Errorf("divided IIO VBUS = (raw=%v, vbus=%v), want (2456, 4620)", p3.VBUSRawADC, p3.VBUSMV)
	}

	// Storage: USB-backed sda + partition sda1 (mounted with risk files) + non-USB sdb (excluded).
	usbScsi := filepath.Join(sysRoot, "devices", "platform", "usb1", "1-1", "host0", "target0:0:0", "0:0:0:0")
	writeFile(t, filepath.Join(usbScsi, "vendor"), "SanDisk \n")
	writeFile(t, filepath.Join(usbScsi, "model"), "Ultra 64G \n")
	symlink(t, usbScsi, filepath.Join(sysRoot, "block", "sda", "device"))
	writeFile(t, filepath.Join(sysRoot, "block", "sda", "size"), "2097152\n")
	writeFile(t, filepath.Join(sysRoot, "block", "sda", "removable"), "1\n")
	writeFile(t, filepath.Join(sysRoot, "block", "sda", "dev"), "8:0\n")
	writeFile(t, filepath.Join(sysRoot, "block", "sda", "sda1", "size"), "2095104\n")
	writeFile(t, filepath.Join(sysRoot, "block", "sda", "sda1", "dev"), "8:1\n")

	// Non-USB sdb must be excluded.
	sataScsi := filepath.Join(sysRoot, "devices", "pci0000:00", "ata1", "host1", "1:0:0:0")
	writeFile(t, filepath.Join(sataScsi, "vendor"), "ATA\n")
	symlink(t, sataScsi, filepath.Join(sysRoot, "block", "sdb", "device"))
	writeFile(t, filepath.Join(sysRoot, "block", "sdb", "size"), "1000\n")

	writeFile(t, filepath.Join(runRoot, "udev", "data", "b8:0"), "E:ID_BUS=usb\nE:ID_PART_TABLE_TYPE=dos\nE:ID_SERIAL_SHORT=SN123\n")
	writeFile(t, filepath.Join(runRoot, "udev", "data", "b8:1"), "E:ID_FS_TYPE=vfat\nE:ID_FS_LABEL_ENC=USB\\x20DISK\nE:ID_FS_UUID=1234-ABCD\n")

	mountDir := filepath.Join(root, "mnt", "USB DISK")
	writeFile(t, filepath.Join(mountDir, "autorun.inf"), "[autorun]\n")
	writeFile(t, filepath.Join(mountDir, "invoice.pdf.exe"), "MZ")
	writeFile(t, filepath.Join(mountDir, "notes.txt"), "safe")
	writeFile(t, mountsFile, "/dev/sda1 "+filepath.Join(root, "mnt", `USB\040DISK`)+" vfat ro 0 0\n")

	disks, err := tr.ListStorage()
	if err != nil {
		t.Fatalf("ListStorage error: %v", err)
	}
	if len(disks) != 1 || disks[0].Name != "sda" || disks[0].Vendor != "SanDisk" || len(disks[0].Partitions) != 1 {
		t.Fatalf("ListStorage = %+v, want only USB sda with sda1", disks)
	}
	if !disks[0].Partitions[0].Mounted || disks[0].Partitions[0].Label != "USB DISK" {
		t.Errorf("unexpected partition info: %+v", disks[0].Partitions[0])
	}

	fsRep, err := tr.InspectStorageFS("sda")
	if err != nil {
		t.Fatalf("InspectStorageFS error: %v", err)
	}
	if fsRep.TableType != "MBR" || fsRep.PrimaryFS != "vfat" || fsRep.RiskCount != 2 {
		t.Errorf("InspectStorageFS = %+v, want MBR/vfat/2 risks", fsRep)
	}
	if _, err := tr.InspectStorageFS("sdz"); !errors.Is(err, ErrNotUSBDevice) {
		t.Errorf("InspectStorageFS(sdz) = %v, want ErrNotUSBDevice", err)
	}

	risks, err := tr.ScanStorageRisk(mountDir)
	if err != nil || len(risks) != 2 {
		t.Fatalf("ScanStorageRisk = (%v, %v), want 2", risks, err)
	}

	// MountPartition validation & explicit mount path.
	for _, bad := range []string{"/etc/passwd", "/dev/../etc/passwd", "/dev/nvme0n1", "/dev/sda;id", "/dev/sd1"} {
		if _, err := tr.MountPartition(bad); !errors.Is(err, ErrInvalidDevicePath) {
			t.Errorf("MountPartition(%q) = %v, want ErrInvalidDevicePath", bad, err)
		}
	}
	if mp, err := tr.MountPartition("/dev/sda1"); err != nil || mp != mountDir {
		t.Errorf("already-mounted MountPartition = (%q, %v), want %q", mp, err, mountDir)
	}
	tr.mountExec = func(devNode string) (string, error) {
		return parseUdisksMountOutput("Mounted " + devNode + " at /media/user/NEWDISK.\n"), nil
	}
	if mp, err := tr.MountPartition("/dev/sda2"); err != nil || mp != "/media/user/NEWDISK" {
		t.Errorf("explicit MountPartition(/dev/sda2) = (%q, %v)", mp, err)
	}
	tr.mountExec = func(string) (string, error) { return "", errors.New("polkit denied") }
	if _, err := tr.MountPartition("/dev/sda2"); !errors.Is(err, ErrMountFailed) {
		t.Errorf("failed MountPartition = %v, want ErrMountFailed", err)
	}

	// Real non-destructive RunFakeFlashProbe on a temp dir (clamped to 16 MB).
	probeDir := t.TempDir()
	var sawWrite, sawVerify bool
	rep, err := tr.RunFakeFlashProbe(context.Background(), probeDir, 4, func(phase string, _, _ int) {
		if phase == "write" {
			sawWrite = true
		}
		if phase == "verify" {
			sawVerify = true
		}
	})
	if err != nil || rep.Verdict != usbparse.VerdictGenuine || rep.TestedMB != 16 || !sawWrite || !sawVerify {
		t.Fatalf("RunFakeFlashProbe = (%+v, %v), sawWrite=%v sawVerify=%v", rep, err, sawWrite, sawVerify)
	}
}

func TestSimTransportAllSevenScenes(t *testing.T) {
	sim := NewSimTransport(SceneADBDeviceMode)
	if !sim.IsSim() {
		t.Fatal("SimTransport.IsSim() = false")
	}

	// 1. ADB Device mode.
	if hs := sim.HostState(); hs.Mode != HostModeADBDevice || sim.SceneName() != "adb" {
		t.Fatalf("adb scene HostState = %+v", hs)
	}
	if devs, _ := sim.ScanDevices(); len(devs) != 0 {
		t.Errorf("adb scene devices = %d, want 0", len(devs))
	}

	// 2. Benign Mouse + MIDI.
	sim.SetScene(SceneBenignMouseMIDI)
	devs, err := sim.ScanDevices()
	if err != nil || len(devs) != 2 {
		t.Fatalf("benign ScanDevices = (%d, %v), want 2", len(devs), err)
	}
	if audit := usbparse.AuditUSBDevice(devs[0].ToUSBDeviceInfo(), false); audit.Grade != "A" {
		t.Errorf("benign mouse audit = %+v, want A", audit)
	}
	var benignTracker usbparse.HIDBurstTracker
	for range 3 {
		evs, _ := sim.PollHIDEvents()
		for _, e := range evs {
			benignTracker.Observe(e)
		}
	}
	if m := benignTracker.Observe(usbparse.HIDEvent{Type: usbparse.EvSyn}); m.IsRoboticBurst {
		t.Errorf("benign HID stream falsely flagged robotic: %+v", m)
	}
	midiDevs, _ := sim.ListMIDIDevices()
	if len(midiDevs) != 1 || midiDevs[0].Name != "midiC1D0" {
		t.Errorf("benign MIDI devices = %+v", midiDevs)
	}
	var allMIDI []usbparse.MIDIEvent
	for range 5 {
		evs, _ := sim.PollMIDIEvents()
		allMIDI = append(allMIDI, evs...)
	}
	if len(allMIDI) < 4 {
		t.Errorf("benign PollMIDIEvents count = %d, want >= 4", len(allMIDI))
	}

	// 3. BadUSB Rubber Ducky.
	sim.SetScene(SceneBadUSBDucky)
	devs, _ = sim.ScanDevices()
	if len(devs) != 1 {
		t.Fatalf("badusb devices = %d, want 1", len(devs))
	}
	duckyAudit := usbparse.AuditUSBDevice(devs[0].ToUSBDeviceInfo(), false)
	if duckyAudit.Grade != "F" || duckyAudit.Flags&usbparse.FlagCompositeStorageHID == 0 || duckyAudit.Flags&usbparse.FlagPowerLie == 0 {
		t.Errorf("badusb audit = %+v, want Grade F + CompositeStorageHID + PowerLie", duckyAudit)
	}
	if err := sim.SetHIDShield(true); err != nil || !sim.HIDShieldEnabled() {
		t.Fatalf("SetHIDShield(true) failed: %v", err)
	}
	hidDevs, _ := sim.ListHIDDevices()
	if len(hidDevs) != 1 || !hidDevs[0].Shielded {
		t.Errorf("badusb HID device not shielded: %+v", hidDevs)
	}
	var duckyTracker usbparse.HIDBurstTracker
	var duckyMetrics usbparse.HIDBurstMetrics
	for range 7 {
		evs, _ := sim.PollHIDEvents()
		for _, e := range evs {
			duckyMetrics = duckyTracker.Observe(e)
		}
	}
	if !duckyMetrics.IsRoboticBurst || duckyMetrics.SuspiciousChord != "GUI+R" {
		t.Errorf("badusb burst metrics = %+v, want IsRoboticBurst + GUI+R", duckyMetrics)
	}
	if err := sim.ReleaseAllHIDGrabs(); err != nil || sim.HIDShieldEnabled() {
		t.Errorf("ReleaseAllHIDGrabs failed: %v", err)
	}

	// 4. Covert RNDIS Tap.
	sim.SetScene(SceneCovertRNDISTap)
	devs, _ = sim.ScanDevices()
	if len(devs) != 1 || !devs[0].Descriptors.HasNetworkTap {
		t.Fatalf("rndis scene devices = %+v", devs)
	}
	if a := usbparse.AuditUSBDevice(devs[0].ToUSBDeviceInfo(), false); a.Grade != "F" || a.Flags&usbparse.FlagCovertNetworkTap == 0 {
		t.Errorf("rndis audit = %+v", a)
	}

	// 5. Charge-Only Cable (380 mV sag, 0 enumerated devices).
	sim.SetScene(SceneChargeOnlyCable)
	if pwr, err := sim.ReadPower(); err != nil || pwr.VoltageSagMV != 380 {
		t.Errorf("charge_only power = (%+v, %v), want 380mV sag", pwr, err)
	}
	if _, err := sim.RunFakeFlashProbe(context.Background(), "/media/sim/none", 16, nil); !errors.Is(err, ErrNotUSBDevice) {
		t.Errorf("probe without storage = %v, want ErrNotUSBDevice", err)
	}

	// 6. Fake AliExpress Flash (wraparound fail at block 4 + suspicious files).
	sim.SetScene(SceneFakeAliExpressFlash)
	if rep, err := sim.InspectStorageFS("sda"); err != nil || rep.RiskCount != 2 {
		t.Errorf("fake_flash InspectStorageFS = (%+v, %v)", rep, err)
	}
	if risks, err := sim.ScanStorageRisk("/media/sim/fake_flash"); err != nil || len(risks) != 2 {
		t.Errorf("fake_flash ScanStorageRisk = (%v, %v)", risks, err)
	}
	if mp, err := sim.MountPartition("/dev/sda1"); err != nil || mp == "" {
		t.Errorf("fake_flash MountPartition = (%q, %v)", mp, err)
	}
	progressCalls := 0
	fakeRep, err := sim.RunFakeFlashProbe(context.Background(), "/media/sim/fake_flash", 64, func(string, int, int) { progressCalls++ })
	if err != nil || fakeRep.Verdict != usbparse.VerdictFakeWraparound || fakeRep.CorruptBlockIdx != 4 || fakeRep.TestedMB != 64 || progressCalls == 0 {
		t.Errorf("fake_flash probe = (%+v, %v), progress=%d", fakeRep, err, progressCalls)
	}

	// 7. Genuine Flash Drive (38.4 MB/s GENUINE + cancelled ctx check).
	sim.SetScene(SceneGenuineFlashDrive)
	genRep, err := sim.RunFakeFlashProbe(context.Background(), "/media/sim/genuine_flash", 16, nil)
	if err != nil || genRep.Verdict != usbparse.VerdictGenuine || genRep.WriteMBs < 30 {
		t.Errorf("genuine_flash probe = (%+v, %v)", genRep, err)
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if cRep, err := sim.RunFakeFlashProbe(cancelCtx, "/media/sim/genuine_flash", 16, nil); err == nil || cRep.Verdict != usbparse.VerdictCancelled {
		t.Errorf("cancelled probe = (%+v, %v), want VerdictCancelled", cRep, err)
	}
}

func TestSimTransportHotplugConcurrencyAndClose(t *testing.T) {
	sim := NewSimTransport(SceneBenignMouseMIDI)
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := sim.WatchHotplug(ctx)
	if err != nil {
		t.Fatalf("WatchHotplug error: %v", err)
	}

	sim.SetScene(SceneBadUSBDucky)
	select {
	case ev := <-ch:
		if ev.Action != "add" || ev.SysName != "1-1" {
			t.Errorf("unexpected sim hotplug event: %+v", ev)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("timed out waiting for sim hotplug event")
	}

	// Hammer concurrently under -race detector.
	var wg sync.WaitGroup
	scenes := AllSimScenes()
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 25 {
				sim.SetScene(scenes[(id+i)%len(scenes)])
				_ = sim.ProbeHardware()
				_ = sim.HostState()
				_, _ = sim.ScanDevices()
				_, _ = sim.ListHIDDevices()
				_ = sim.SetHIDShield(i%2 == 0)
				_, _ = sim.PollHIDEvents()
				_, _ = sim.ListMIDIDevices()
				_, _ = sim.PollMIDIEvents()
				_, _ = sim.ReadPower()
				_, _ = sim.ListStorage()
			}
		}(g)
	}
	wg.Wait()
	cancel()

	if err := sim.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if _, err := sim.ScanDevices(); !errors.Is(err, ErrClosed) {
		t.Errorf("ScanDevices after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.ReadPower(); !errors.Is(err, ErrClosed) {
		t.Errorf("ReadPower after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.WatchHotplug(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("WatchHotplug after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.ListHIDDevices(); !errors.Is(err, ErrClosed) {
		t.Errorf("ListHIDDevices after Close = %v, want ErrClosed", err)
	}
	if err := sim.SetHIDShield(true); !errors.Is(err, ErrClosed) {
		t.Errorf("SetHIDShield after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.PollHIDEvents(); !errors.Is(err, ErrClosed) {
		t.Errorf("PollHIDEvents after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.ListMIDIDevices(); !errors.Is(err, ErrClosed) {
		t.Errorf("ListMIDIDevices after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.PollMIDIEvents(); !errors.Is(err, ErrClosed) {
		t.Errorf("PollMIDIEvents after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.ListStorage(); !errors.Is(err, ErrClosed) {
		t.Errorf("ListStorage after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.InspectStorageFS("sda"); !errors.Is(err, ErrClosed) {
		t.Errorf("InspectStorageFS after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.ScanStorageRisk("/media/sim/none"); !errors.Is(err, ErrClosed) {
		t.Errorf("ScanStorageRisk after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.MountPartition("/dev/sda1"); !errors.Is(err, ErrClosed) {
		t.Errorf("MountPartition after Close = %v, want ErrClosed", err)
	}
	if _, err := sim.RunFakeFlashProbe(context.Background(), "/media/sim/fake_flash", 16, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("RunFakeFlashProbe after Close = %v, want ErrClosed", err)
	}
}

func TestLinuxAndSimEdgeCases(t *testing.T) {
	// Direct socketpair test of runNetlinkLoop uevent parsing + cancellation (no root required).
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	defer func() { _ = syscall.Close(fds[1]) }()
	trNet := NewLinuxTransport(LinuxConfig{SysRoot: t.TempDir()})
	ctxNet, cancelNet := context.WithCancel(context.Background())
	chNet := make(chan HotplugEvent, 4)
	go trNet.runNetlinkLoop(ctxNet, fds[0], chNet)
	_, _ = syscall.Write(fds[1], []byte("ACTION=add\x00SUBSYSTEM=block\x00DEVPATH=/block/sda\x00"))
	select {
	case ev := <-chNet:
		if ev.Action != "add" || ev.Subsystem != "block" || ev.SysName != "sda" {
			t.Errorf("netlink loop event = %+v", ev)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("timed out waiting for socketpair uevent")
	}
	cancelNet()
	<-chNet

	// Also exercise real WatchHotplug default path (netlink or fallback) with immediate cancel.
	ctxDef, cancelDef := context.WithCancel(context.Background())
	cancelDef()
	if chDef, err := trNet.WatchHotplug(ctxDef); err != nil {
		t.Errorf("WatchHotplug default error: %v", err)
	} else {
		for range chDef {
		}
	}

	// Power edge cases (power_avg present, no iio scale), superfloppy storage, empty mounts, and sysfs fallbacks.
	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	devRoot := filepath.Join(root, "dev")
	runRoot := filepath.Join(root, "run")

	psy := filepath.Join(sysRoot, "class", "power_supply", "bq27220-0")
	writeFile(t, filepath.Join(psy, "voltage_now"), "3900000\n")
	writeFile(t, filepath.Join(psy, "current_now"), "-150000\n")
	writeFile(t, filepath.Join(psy, "power_avg"), "-585000\n")
	writeFile(t, filepath.Join(sysRoot, "bus", "iio", "devices", "iio:device0", "in_voltage0_raw"), "4950\n")

	// Ghost USB device + descriptors-only USB device + bus2 device for comparator sorting.
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "1-99", "speed"), "bad\n")
	writeBytes(t, filepath.Join(sysRoot, "bus", "usb", "devices", "1-3", "descriptors"), simMouseDescriptorBlob())
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "1-3", "busnum"), "1\n")
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "1-3", "devnum"), "1\n")
	writeBytes(t, filepath.Join(sysRoot, "bus", "usb", "devices", "2-1", "descriptors"), simMIDIDescriptorBlob())
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "2-1", "busnum"), "2\n")
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "2-1", "devnum"), "1\n")

	// Superfloppy USB block device sdc (no child partition, udev ID_BUS=usb + ID_FS_TYPE=vfat) + non-sd nvme0n1.
	writeFile(t, filepath.Join(sysRoot, "block", "nvme0n1", "size"), "100\n")
	writeFile(t, filepath.Join(sysRoot, "block", "sdc", "size"), "4096\n")
	writeFile(t, filepath.Join(sysRoot, "block", "sdc", "dev"), "8:32\n")
	writeFile(t, filepath.Join(runRoot, "udev", "data", "b8:32"), "E:ID_BUS=usb\nE:ID_FS_TYPE=vfat\nE:ID_VENDOR=Lexar\nE:ID_MODEL=SuperFloppy\n")

	// MIDI detach test + ioctl failure propagation test.
	midiPath := filepath.Join(devRoot, "snd", "midiC2D0")
	writeBytes(t, midiPath, []byte{0x90, 62, 90})

	tr := NewLinuxTransport(LinuxConfig{SysRoot: sysRoot, DevRoot: devRoot, RunRoot: runRoot, ProcMountsPath: filepath.Join(root, "missing_mounts")})
	if pwr, err := tr.ReadPower(); err != nil || pwr.PowerMW != -585 || pwr.VBUSMV != 4950 {
		t.Errorf("ReadPower edge case = (%+v, %v)", pwr, err)
	}
	if devs, err := tr.ScanDevices(); err != nil || len(devs) != 2 || devs[0].VID != 0x046D || devs[1].BusNum != 2 {
		t.Errorf("ScanDevices edge case = (%+v, %v)", devs, err)
	}
	if disks, err := tr.ListStorage(); err != nil || len(disks) != 1 || len(disks[0].Partitions) != 1 || disks[0].Vendor != "Lexar" {
		t.Errorf("ListStorage superfloppy = (%+v, %v)", disks, err)
	}
	if rep, err := tr.InspectStorageFS("sdc"); err != nil || rep.TableType != "UNKNOWN" || rep.PrimaryFS != "vfat" {
		t.Errorf("InspectStorageFS superfloppy = (%+v, %v)", rep, err)
	}
	tr.mountExec = func(string) (string, error) { return "", nil }
	if _, err := tr.MountPartition("/dev/sdc"); !errors.Is(err, ErrMountFailed) {
		t.Errorf("MountPartition empty output = %v, want ErrMountFailed", err)
	}

	if _, err := tr.PollMIDIEvents(); err != nil {
		t.Fatalf("PollMIDIEvents before detach: %v", err)
	}
	_ = os.Remove(midiPath)
	if _, err := tr.PollMIDIEvents(); err != nil {
		t.Fatalf("PollMIDIEvents after detach: %v", err)
	}

	// Verify helper edge cases.
	if k, r, a := parseEvCapabilities("not-hex"); k || r || a {
		t.Errorf("parseEvCapabilities invalid = (%v,%v,%v)", k, r, a)
	}
	if k, r, a := parseEvCapabilities(""); k || r || a {
		t.Errorf("parseEvCapabilities empty = (%v,%v,%v)", k, r, a)
	}
	if parseUdisksMountOutput("unexpected") != "" {
		t.Error("parseUdisksMountOutput should return empty on unrecognized text")
	}
	if _, _, ok := parseMIDICardDev("notmidi"); ok {
		t.Error("parseMIDICardDev should reject non-midi name")
	}
	if _, _, ok := parseMIDICardDev("midiC1"); ok {
		t.Error("parseMIDICardDev should reject missing D")
	}
	if isUnderAnyRoot("/tmp/x", []string{"", "/sys/bus/usb/devices"}) {
		t.Error("isUnderAnyRoot false positive")
	}

	// Verify ioctl error return on EVIOCGRAB grab/ungrab.
	usbPhys := filepath.Join(sysRoot, "bus", "usb", "devices", "1-3")
	evSys := filepath.Join(usbPhys, "1-3:1.0", "input", "input9")
	writeFile(t, filepath.Join(evSys, "id", "bustype"), "0003\n")
	writeFile(t, filepath.Join(evSys, "name"), "USB KB\n")
	writeFile(t, filepath.Join(evSys, "capabilities", "ev"), "120013\n")
	symlink(t, evSys, filepath.Join(sysRoot, "class", "input", "event9", "device"))
	writeFile(t, filepath.Join(devRoot, "input", "event9"), "")
	tr.ioctl = func(fd, req, arg uintptr) syscall.Errno { return syscall.EBUSY }
	if err := tr.SetHIDShield(true); err == nil {
		t.Error("expected EBUSY error from SetHIDShield")
	}
	tr.ioctl = func(fd, req, arg uintptr) syscall.Errno {
		if arg == 0 {
			return syscall.EPERM
		}
		return 0
	}
	if err := tr.SetHIDShield(true); err != nil {
		t.Errorf("expected grab ok: %v", err)
	}
	if err := tr.ReleaseAllHIDGrabs(); err == nil {
		t.Error("expected EPERM from ReleaseAllHIDGrabs")
	}

	_ = tr.Close()
	if _, err := tr.PollMIDIEvents(); !errors.Is(err, ErrClosed) {
		t.Errorf("PollMIDIEvents after Close = %v, want ErrClosed", err)
	}
	if _, err := tr.WatchHotplug(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("WatchHotplug after Close = %v, want ErrClosed", err)
	}

	// SimTransport real-dir ScanStorageRisk + real-dir RunFakeFlashProbe + not-found storage errors.
	sim := NewSimTransport(SceneGenuineFlashDrive)
	defer func() { _ = sim.Close() }()
	realDir := t.TempDir()
	writeFile(t, filepath.Join(realDir, "autorun.inf"), "[autorun]\n")
	if risks, err := sim.ScanStorageRisk(realDir); err != nil || len(risks) != 1 {
		t.Errorf("SimTransport.ScanStorageRisk(realDir) = (%v, %v)", risks, err)
	}
	if rep, err := sim.RunFakeFlashProbe(context.Background(), realDir, 16, nil); err != nil || rep.Verdict != usbparse.VerdictGenuine {
		t.Errorf("SimTransport.RunFakeFlashProbe(realDir) = (%+v, %v)", rep, err)
	}
	if _, err := sim.InspectStorageFS("sdz"); !errors.Is(err, ErrNotUSBDevice) {
		t.Errorf("SimTransport.InspectStorageFS(sdz) = %v, want ErrNotUSBDevice", err)
	}
	if _, err := sim.MountPartition("/dev/sdz9"); !errors.Is(err, ErrNotUSBDevice) {
		t.Errorf("SimTransport.MountPartition(sdz9) = %v, want ErrNotUSBDevice", err)
	}
	if _, err := sim.MountPartition("/etc/hosts"); !errors.Is(err, ErrInvalidDevicePath) {
		t.Errorf("SimTransport.MountPartition(/etc/hosts) = %v, want ErrInvalidDevicePath", err)
	}
}
