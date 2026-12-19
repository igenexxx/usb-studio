package input

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// KeyAction represents a high-level CardputerZero keyboard action.
type KeyAction int

const (
	KeyNone KeyAction = iota
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyEnter
	KeyBack
	KeyQuit
	KeyTab
	KeySoft4
	KeySoft5
	KeySoft6
	KeySoft7
	KeySoft8
	KeyR
	KeyH
	KeySpace
	KeyDel
	Key1
)

const (
	// InternalKeyboardName is the canonical udev symlink for CardputerZero's built-in keyboard.
	InternalKeyboardName = "cardputer-zero-internal"
	// InternalKeyboardPath is the full canonical path to CardputerZero's built-in keyboard.
	InternalKeyboardPath = "/dev/input/" + InternalKeyboardName
	defaultDevInputDir   = "/dev/input"
	defaultSysInputDir   = "/sys/class/input"

	busUSB       = "0003"
	busBluetooth = "0005"

	evKey          uint16 = 0x01
	keyValPress    int32  = 1
	keyValRepeat   int32  = 2
	evdevEventSize        = 24
	evdevChanBuf          = 32
)

// KeyEvent carries both navigation KeyAction and raw text-mode character/navigation fields.
type KeyEvent struct {
	Action  KeyAction
	TextNav KeyAction
	Rune    rune
}

// Reader provides an event channel of keyboard actions and a cleanup method.
type Reader interface {
	Events() <-chan KeyAction
	Close() error
}

// EventReader is an optional interface implemented by readers supporting full QWERTY text input.
type EventReader interface {
	Reader
	KeyEvents() <-chan KeyEvent
}

// ParseEvdevEvent decodes a 24-byte Linux input_event buffer into a KeyAction.
func ParseEvdevEvent(buf []byte) (KeyAction, bool) {
	if len(buf) < evdevEventSize {
		return KeyNone, false
	}
	evType := binary.LittleEndian.Uint16(buf[16:18])
	evCode := binary.LittleEndian.Uint16(buf[18:20])
	evVal := int32(binary.LittleEndian.Uint32(buf[20:24]))
	if evType != evKey || (evVal != keyValPress && evVal != keyValRepeat) {
		return KeyNone, false
	}
	act := MapLinuxKeyCode(evCode)
	return act, act != KeyNone
}

// ParseEvdevKeyEvent decodes a 24-byte Linux input_event buffer into a full KeyEvent,
// updating shiftState on Shift press/release.
func ParseEvdevKeyEvent(buf []byte, shiftState *bool) (KeyEvent, bool) {
	if len(buf) < evdevEventSize {
		return KeyEvent{}, false
	}
	evType := binary.LittleEndian.Uint16(buf[16:18])
	evCode := binary.LittleEndian.Uint16(buf[18:20])
	evVal := int32(binary.LittleEndian.Uint32(buf[20:24]))
	if evType != evKey {
		return KeyEvent{}, false
	}
	if IsShiftKeyCode(evCode) {
		if shiftState != nil {
			*shiftState = evVal != 0
		}
		return KeyEvent{}, false
	}
	if evVal != keyValPress && evVal != keyValRepeat {
		return KeyEvent{}, false
	}
	shift := shiftState != nil && *shiftState
	ev := KeyEvent{
		Action:  MapLinuxKeyCode(evCode),
		TextNav: MapTextNavKeyCode(evCode),
		Rune:    MapLinuxKeyCodeToRune(evCode, shift),
	}
	if ev.Action == KeyNone && ev.TextNav == KeyNone && ev.Rune == 0 {
		return KeyEvent{}, false
	}
	return ev, true
}

// EvdevReader reads ONLY CardputerZero's internal non-USB keyboard events.
type EvdevReader struct {
	ch    chan KeyAction
	evCh  chan KeyEvent
	done  chan struct{}
	files []*os.File
	once  sync.Once
}

// StartEvdevReader opens CardputerZero's internal non-USB keyboard evdev nodes and starts readers.
// Domain invariant: external USB HID keyboards are strictly excluded so BadUSB devices cannot hijack UI.
func StartEvdevReader() *EvdevReader {
	return StartEvdevReaderFrom(defaultDevInputDir, defaultSysInputDir)
}

// StartEvdevReaderFrom opens internal non-USB keyboard nodes discovered under devInputDir/sysInputDir.
func StartEvdevReaderFrom(devInputDir, sysInputDir string) *EvdevReader {
	r := &EvdevReader{
		ch:   make(chan KeyAction, evdevChanBuf),
		evCh: make(chan KeyEvent, evdevChanBuf),
		done: make(chan struct{}),
	}
	for _, p := range FindInternalKeyboardPaths(devInputDir, sysInputDir) {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		r.files = append(r.files, f)
		go readEvdevLoop(f, r.ch, r.evCh, r.done)
	}
	return r
}

// Events returns the read-only KeyAction stream.
func (r *EvdevReader) Events() <-chan KeyAction { return r.ch }

// KeyEvents returns the full KeyEvent stream (navigation + Shift-aware printable runes).
func (r *EvdevReader) KeyEvents() <-chan KeyEvent { return r.evCh }

// Close stops all evdev reader goroutines and closes opened device files.
func (r *EvdevReader) Close() error {
	r.once.Do(func() {
		close(r.done)
		for _, f := range r.files {
			_ = f.Close()
		}
	})
	return nil
}

func readEvdevLoop(dev *os.File, ch chan<- KeyAction, evCh chan<- KeyEvent, done <-chan struct{}) {
	buf := make([]byte, evdevEventSize)
	shift := false
	for {
		select {
		case <-done:
			return
		default:
		}
		n, err := dev.Read(buf)
		if err != nil || n < evdevEventSize {
			return
		}
		if ev, ok := ParseEvdevKeyEvent(buf[:n], &shift); ok {
			select {
			case evCh <- ev:
			default:
			}
			if ev.Action != KeyNone {
				select {
				case ch <- ev.Action:
				default:
				}
			}
		}
	}
}

// FindInternalKeyboardPaths returns evdev paths strictly belonging to CardputerZero's internal
// non-USB keyboard (/dev/input/cardputer-zero-internal, I2C TCA8418, or verified non-USB sysfs nodes).
func FindInternalKeyboardPaths(devInputDir, sysInputDir string) []string {
	canonical := filepath.Join(devInputDir, InternalKeyboardName)
	if resolved, ok := resolveInternalCandidate(canonical, sysInputDir, true); ok {
		return []string{resolved}
	}
	if byPath := scanInternalByPath(devInputDir, sysInputDir); len(byPath) > 0 {
		return byPath
	}
	return scanInternalSysfs(devInputDir, sysInputDir)
}

func scanInternalByPath(devInputDir, sysInputDir string) []string {
	var out []string
	for _, pat := range []string{
		filepath.Join(devInputDir, "by-path", "*i2c*-event"),
		filepath.Join(devInputDir, "by-path", "*platform*-event-kbd"),
	} {
		matches, _ := filepath.Glob(pat)
		slices.Sort(matches)
		for _, m := range matches {
			lower := strings.ToLower(m)
			if strings.Contains(lower, "usb") || strings.Contains(lower, "mouse") {
				continue
			}
			if real, ok := resolveInternalCandidate(m, sysInputDir, true); ok && !slices.Contains(out, real) {
				out = append(out, real)
			}
		}
	}
	return out
}

func scanInternalSysfs(devInputDir, sysInputDir string) []string {
	matches, _ := filepath.Glob(filepath.Join(sysInputDir, "event*"))
	slices.Sort(matches)
	var out []string
	for _, m := range matches {
		evName := filepath.Base(m)
		devPath := filepath.Join(devInputDir, evName)
		if real, ok := resolveInternalCandidate(devPath, sysInputDir, false); ok && !slices.Contains(out, real) {
			out = append(out, real)
		}
	}
	return out
}

func resolveInternalCandidate(path, sysInputDir string, trustedHint bool) (string, bool) {
	if _, err := os.Stat(path); err != nil {
		return "", false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		real = path
	}
	if !IsInternalKeyboardEvent(real, sysInputDir, trustedHint) {
		return "", false
	}
	return real, true
}

// IsInternalKeyboardEvent verifies via sysfs that eventPath is an internal non-USB keyboard
// and strictly rejects BUS_USB (0003), BUS_BLUETOOTH (0005), USB sysfs paths, and pointers.
func IsInternalKeyboardEvent(eventPath, sysInputDir string, trustedHint bool) bool {
	lowerPath := strings.ToLower(eventPath)
	if strings.Contains(lowerPath, "mouse") || strings.Contains(lowerPath, "usb") {
		return false
	}
	sysDev := filepath.Join(sysInputDir, filepath.Base(eventPath), "device")
	if resolvedSys, err := filepath.EvalSymlinks(sysDev); err == nil {
		if strings.Contains(strings.ToLower(resolvedSys), "/usb") {
			return false
		}
	}
	bus := readTrimmedLower(filepath.Join(sysDev, "id", "bustype"))
	name := readTrimmedLower(filepath.Join(sysDev, "name"))
	if bus == busUSB || bus == busBluetooth || strings.Contains(name, "usb") || strings.Contains(name, "mouse") {
		return false
	}
	if trustedHint && bus == "" {
		return true
	}
	return isAllowedInternalBus(bus) && (trustedHint || looksLikeInternalKeyboardName(name))
}

func readTrimmedLower(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(raw)))
}

func isAllowedInternalBus(bus string) bool {
	switch bus {
	case "0018", "0019", "0011", "001a", "001c":
		return true
	default:
		return false
	}
}

func looksLikeInternalKeyboardName(name string) bool {
	for _, token := range []string{"tca8418", "cardputer", "kbd", "keyboard", "keypad", "matrix", "gpio-keys"} {
		if strings.Contains(name, token) {
			return true
		}
	}
	return false
}
