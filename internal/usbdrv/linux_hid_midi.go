package usbdrv

import (
	"cmp"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"usb-studio/internal/usbparse"
)

const (
	eviocGrab          = uintptr(0x40044590) // _IOW('E', 0x90, int)
	evdevEventBytes    = 24
	hidReadBatchEvents = 64
	midiReadBufBytes   = 256
)

// ListHIDDevices enumerates ONLY verified external USB evdev nodes under /dev/input/event*.
// CRITICAL INVARIANT #1: CardputerZero's internal keyboard and any non-USB input node are strictly excluded.
func (t *LinuxTransport) ListHIDDevices() ([]ExternalHIDDevice, error) {
	inputSysDir := filepath.Join(t.cfg.SysRoot, "class", "input")
	entries, err := os.ReadDir(inputSysDir)
	if err != nil {
		return nil, nil
	}
	internalResolved := t.resolveInternalKeyboardPath()
	usbRoots := t.resolveUSBDeviceRoots()

	t.hid.mu.Lock()
	grabbedMap := make(map[string]bool, len(t.hid.handles))
	for path, h := range t.hid.handles {
		grabbedMap[path] = h.grabbed
	}
	t.hid.mu.Unlock()

	var out []ExternalHIDDevice
	for _, ent := range entries {
		evName := ent.Name()
		if !strings.HasPrefix(evName, "event") {
			continue
		}
		dev, ok := t.inspectExternalHID(evName, internalResolved, usbRoots)
		if !ok {
			continue
		}
		dev.Shielded = grabbedMap[dev.DevPath]
		out = append(out, dev)
	}
	slices.SortFunc(out, func(a, b ExternalHIDDevice) int { return cmp.Compare(a.EventName, b.EventName) })
	return out, nil
}

// HIDShieldEnabled reports whether EVIOCGRAB HIDShield quarantine is currently active.
func (t *LinuxTransport) HIDShieldEnabled() bool {
	t.hid.mu.Lock()
	defer t.hid.mu.Unlock()
	return t.hid.shieldEnabled
}

// SetHIDShield toggles EVIOCGRAB strictly on verified external USB keyboard/HID evdev nodes.
func (t *LinuxTransport) SetHIDShield(enabled bool) error {
	if t.isClosed() {
		return ErrClosed
	}
	devs, _ := t.ListHIDDevices()
	t.hid.mu.Lock()
	defer t.hid.mu.Unlock()
	t.hid.shieldEnabled = enabled
	if !enabled {
		return t.releaseGrabsLocked()
	}
	return t.syncHIDHandlesLocked(devs)
}

// ReleaseAllHIDGrabs unconditionally releases EVIOCGRAB (0) on every grabbed external USB HID FD.
func (t *LinuxTransport) ReleaseAllHIDGrabs() error {
	t.hid.mu.Lock()
	defer t.hid.mu.Unlock()
	t.hid.shieldEnabled = false
	return t.releaseGrabsLocked()
}

func (t *LinuxTransport) releaseGrabsLocked() error {
	var errs []error
	for _, h := range t.hid.handles {
		if h.grabbed {
			if errno := t.ioctl(uintptr(h.fd), eviocGrab, 0); errno != 0 && errno != syscall.ENODEV {
				errs = append(errs, errno)
			}
			h.grabbed = false
		}
	}
	return errors.Join(errs...)
}

func (t *LinuxTransport) syncHIDHandlesLocked(devs []ExternalHIDDevice) error {
	active := make(map[string]ExternalHIDDevice, len(devs))
	for _, d := range devs {
		active[d.DevPath] = d
	}
	for path, h := range t.hid.handles {
		if _, ok := active[path]; !ok {
			t.closeHIDHandleLocked(path, h)
		}
	}
	var errs []error
	for _, d := range devs {
		h, ok := t.hid.handles[d.DevPath]
		if !ok {
			fd, err := syscall.Open(d.DevPath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
			if err != nil {
				continue
			}
			h = &openHIDHandle{fd: fd, dev: d}
			t.hid.handles[d.DevPath] = h
		}
		if t.hid.shieldEnabled && d.HasKeyCap && !h.grabbed {
			if errno := t.ioctl(uintptr(h.fd), eviocGrab, 1); errno == 0 {
				h.grabbed = true
			} else {
				errs = append(errs, errno)
			}
		}
	}
	return errors.Join(errs...)
}

func (t *LinuxTransport) closeHIDHandleLocked(path string, h *openHIDHandle) {
	if h.grabbed {
		_ = t.ioctl(uintptr(h.fd), eviocGrab, 0)
		h.grabbed = false
	}
	_ = syscall.Close(h.fd)
	delete(t.hid.handles, path)
}

// PollHIDEvents performs a non-blocking read of 24-byte Linux input_event frames from external USB HID devices.
func (t *LinuxTransport) PollHIDEvents() ([]usbparse.HIDEvent, error) {
	if t.isClosed() {
		return nil, ErrClosed
	}
	devs, _ := t.ListHIDDevices()
	t.hid.mu.Lock()
	defer t.hid.mu.Unlock()
	_ = t.syncHIDHandlesLocked(devs)

	var out []usbparse.HIDEvent
	buf := make([]byte, hidReadBatchEvents*evdevEventBytes)
	for path, h := range t.hid.handles {
		n, err := syscall.Read(h.fd, buf)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			t.closeHIDHandleLocked(path, h)
			continue
		}
		out = appendDecodedHIDEvents(out, buf[:n])
	}
	return out, nil
}

func appendDecodedHIDEvents(dst []usbparse.HIDEvent, raw []byte) []usbparse.HIDEvent {
	for off := 0; off+evdevEventBytes <= len(raw); off += evdevEventBytes {
		sec := int64(binary.LittleEndian.Uint64(raw[off : off+8]))
		usec := int64(binary.LittleEndian.Uint64(raw[off+8 : off+16]))
		evType := binary.LittleEndian.Uint16(raw[off+16 : off+18])
		evCode := binary.LittleEndian.Uint16(raw[off+18 : off+20])
		evVal := int32(binary.LittleEndian.Uint32(raw[off+20 : off+24]))
		dst = append(dst, usbparse.HIDEvent{
			TimestampUs: sec*1_000_000 + usec,
			Type:        evType,
			Code:        evCode,
			Value:       evVal,
		})
	}
	return dst
}

// ListMIDIDevices enumerates non-root ALSA raw USB MIDI nodes under /dev/snd/midiC*D*.
func (t *LinuxTransport) ListMIDIDevices() ([]MIDIDevice, error) {
	matches, _ := filepath.Glob(filepath.Join(t.cfg.DevRoot, "snd", "midiC*D*"))
	out := make([]MIDIDevice, 0, len(matches))
	for _, path := range matches {
		name := filepath.Base(path)
		card, dev, ok := parseMIDICardDev(name)
		if !ok {
			continue
		}
		out = append(out, MIDIDevice{Name: name, DevPath: path, Card: card, Device: dev})
	}
	slices.SortFunc(out, func(a, b MIDIDevice) int {
		if c := cmp.Compare(a.Card, b.Card); c != 0 {
			return c
		}
		return cmp.Compare(a.Device, b.Device)
	})
	return out, nil
}

func parseMIDICardDev(name string) (card, dev int, ok bool) {
	rest, found := strings.CutPrefix(name, "midiC")
	if !found {
		return 0, 0, false
	}
	cStr, dStr, found := strings.Cut(rest, "D")
	if !found {
		return 0, 0, false
	}
	c, err1 := strconv.Atoi(cStr)
	d, err2 := strconv.Atoi(dStr)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return c, d, true
}

// PollMIDIEvents reads non-blocking raw MIDI bytes from /dev/snd/midiC*D* and parses them via usbparse.MIDIParser.
func (t *LinuxTransport) PollMIDIEvents() ([]usbparse.MIDIEvent, error) {
	if t.isClosed() {
		return nil, ErrClosed
	}
	devs, _ := t.ListMIDIDevices()
	t.midi.mu.Lock()
	defer t.midi.mu.Unlock()
	t.syncMIDIHandlesLocked(devs)

	var out []usbparse.MIDIEvent
	buf := make([]byte, midiReadBufBytes)
	for path, h := range t.midi.handles {
		n, err := syscall.Read(h.fd, buf)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			_ = syscall.Close(h.fd)
			delete(t.midi.handles, path)
			continue
		}
		h.parser.FeedSlice(buf[:n], func(ev usbparse.MIDIEvent) {
			ev.Summary = strings.Clone(ev.Summary)
			out = append(out, ev)
		})
	}
	return out, nil
}

func (t *LinuxTransport) syncMIDIHandlesLocked(devs []MIDIDevice) {
	active := make(map[string]struct{}, len(devs))
	for _, d := range devs {
		active[d.DevPath] = struct{}{}
		if _, ok := t.midi.handles[d.DevPath]; ok {
			continue
		}
		fd, err := syscall.Open(d.DevPath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		t.midi.handles[d.DevPath] = &openMIDIHandle{fd: fd}
	}
	for path, h := range t.midi.handles {
		if _, ok := active[path]; !ok {
			_ = syscall.Close(h.fd)
			delete(t.midi.handles, path)
		}
	}
}

// Close unconditionally releases all EVIOCGRAB holds and closes all open HID and MIDI descriptors.
func (t *LinuxTransport) Close() error {
	t.closeMu.Lock()
	t.closed = true
	t.closeMu.Unlock()

	t.hid.mu.Lock()
	t.hid.shieldEnabled = false
	for path, h := range t.hid.handles {
		t.closeHIDHandleLocked(path, h)
	}
	t.hid.mu.Unlock()

	t.midi.mu.Lock()
	for path, h := range t.midi.handles {
		_ = syscall.Close(h.fd)
		delete(t.midi.handles, path)
	}
	t.midi.mu.Unlock()
	return nil
}
