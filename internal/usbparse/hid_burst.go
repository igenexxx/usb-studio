package usbparse

import (
	"math"
	"math/bits"
	"unsafe"
)

// Linux evdev event types, axes, and modifier chord flags.
const (
	EvSyn, EvKey, EvRel, EvAbs uint16 = 0x00, 0x01, 0x02, 0x03
	RelX, RelY, RelWheel       uint16 = 0x00, 0x01, 0x08

	ChordCtrl, ChordShift, ChordAlt, ChordGUI uint8 = 1 << 0, 1 << 1, 1 << 2, 1 << 3

	hidRingCap    = 64
	hidPreviewCap = 48
)

// HIDEvent represents a single Linux evdev input_event sample.
type HIDEvent struct {
	TimestampUs int64
	Type, Code  uint16
	Value       int32
}

// HIDBurstMetrics summarizes live keystroke timing, chord alerts, pointer, and gamepad state.
type HIDBurstMetrics struct {
	EventCount, KeyCount                        int
	MinIKIMs, MeanIKIMs, StdIKIMs, CV, BurstWPM float32
	ChordFlags                                  uint8
	SuspiciousChord, LastKeyName, PreviewASCII  string
	IsRoboticBurst                              bool
	RelX, RelY, Wheel                           int32
	GamepadAxes                                 [6]int32
	ButtonsMask                                 uint32
}

type hidSample struct {
	ikiMs        float32
	code         uint16
	chord, flags uint8 // bit 0: printable, bit 1: suspicious chord
	hasIKI       bool
}

type hidRingState struct {
	buf         [hidRingCap]hidSample
	head, count int
	lastKeyTsUs int64
	hasLastKey  bool
}

type hidInputState struct {
	eventCount, keyCount         int
	modMask, chordFlags          uint8
	suspiciousChord, lastKeyName string
	relX, relY, wheel            int32
	gamepadAxes                  [6]int32
	buttonsMask                  uint32
}

// HIDBurstTracker analyzes Linux evdev HID streams with a fixed 64-slot ring buffer
// and zero heap allocations on Observe and RecentWindow.
type HIDBurstTracker struct {
	ring       hidRingState
	input      hidInputState
	previewBuf [hidPreviewCap]byte
	previewLen int
}

// Reset clears all ring buffer timing history, modifier state, and preview text.
func (t *HIDBurstTracker) Reset() { *t = HIDBurstTracker{} }

// Observe ingests one HIDEvent and returns updated timing and threat metrics (0 allocs/op).
// Note: PreviewASCII aliases the tracker's internal buffer until the next Observe/Reset call.
func (t *HIDBurstTracker) Observe(ev HIDEvent) HIDBurstMetrics {
	t.input.eventCount++
	switch ev.Type {
	case EvKey:
		t.observeKey(ev)
	case EvRel:
		t.observeRel(ev)
	case EvAbs:
		if ev.Code < 6 {
			t.input.gamepadAxes[ev.Code] = ev.Value
		}
	}
	return t.buildMetrics()
}

func (t *HIDBurstTracker) observeKey(ev HIDEvent) {
	if t.updateButtonMask(ev.Code, ev.Value) {
		if ev.Value == 1 {
			t.input.lastKeyName, _ = KeyCodeName(ev.Code)
		}
		return
	}
	t.updateModifiers(ev.Code, ev.Value)
	if ev.Value != 1 {
		return
	}
	name, ascii := KeyCodeName(ev.Code)
	t.input.keyCount++
	t.input.lastKeyName = name

	chordName := detectSuspiciousChord(t.input.chordFlags, ev.Code)
	if chordName != "" {
		t.input.suspiciousChord = chordName
	}
	t.appendPreview(ev.Code, ascii)
	t.pushSample(ev, ascii != 0, chordName != "")
}

func (t *HIDBurstTracker) observeRel(ev HIDEvent) {
	switch ev.Code {
	case RelX:
		t.input.relX += ev.Value
	case RelY:
		t.input.relY += ev.Value
	case RelWheel:
		t.input.wheel += ev.Value
	}
}

func (t *HIDBurstTracker) updateButtonMask(code uint16, value int32) bool {
	var bit uint
	switch {
	case code >= 0x110 && code <= 0x11F:
		bit = uint(code - 0x110)
	case code >= 0x130 && code <= 0x13F:
		bit = uint(code-0x130) + 16
	default:
		return false
	}
	if value != 0 {
		t.input.buttonsMask |= 1 << bit
	} else {
		t.input.buttonsMask &^= 1 << bit
	}
	return true
}

var modBitByKey = [128]uint8{
	29: 1 << 0, 97: 1 << 1, // LCTRL, RCTRL
	42: 1 << 2, 54: 1 << 3, // LSHIFT, RSHIFT
	56: 1 << 4, 100: 1 << 5, // LALT, RALT
	125: 1 << 6, 126: 1 << 7, // LGUI, RGUI
}

func (t *HIDBurstTracker) updateModifiers(code uint16, value int32) {
	if int(code) >= len(modBitByKey) {
		return
	}
	bit := modBitByKey[code]
	if bit == 0 {
		return
	}
	if value != 0 {
		t.input.modMask |= bit
	} else {
		t.input.modMask &^= bit
	}
	var cf uint8
	for shift := range uint8(4) {
		if t.input.modMask&(0x03<<(shift*2)) != 0 {
			cf |= 1 << shift
		}
	}
	t.input.chordFlags = cf
}

func detectSuspiciousChord(chord uint8, code uint16) string {
	switch {
	case chord&ChordGUI != 0 && code == 19:
		return "GUI+R"
	case chord&(ChordCtrl|ChordAlt) == (ChordCtrl|ChordAlt) && code == 20:
		return "CTRL+ALT+T"
	case chord&ChordAlt != 0 && code == 60:
		return "ALT+F2"
	case chord&ChordGUI != 0 && code == 57:
		return "GUI+SPACE"
	}
	return ""
}

func (t *HIDBurstTracker) pushSample(ev HIDEvent, printable, suspicious bool) {
	var s hidSample
	s.code = ev.Code
	s.chord = t.input.chordFlags
	if printable {
		s.flags |= 1
	}
	if suspicious {
		s.flags |= 2
	}
	if t.ring.hasLastKey && ev.TimestampUs >= t.ring.lastKeyTsUs {
		s.ikiMs = float32(ev.TimestampUs-t.ring.lastKeyTsUs) / 1000.0
		s.hasIKI = true
	}
	t.ring.lastKeyTsUs = ev.TimestampUs
	t.ring.hasLastKey = true
	t.ring.buf[t.ring.head] = s
	t.ring.head = (t.ring.head + 1) % hidRingCap
	if t.ring.count < hidRingCap {
		t.ring.count++
	}
}

func (t *HIDBurstTracker) appendPreview(code uint16, ascii byte) {
	if code == 14 { // BKSP
		if t.previewLen > 0 {
			t.previewLen--
		}
		return
	}
	if code == 28 || code == 15 { // ENTER / TAB
		ascii = ' '
	}
	if ascii == 0 {
		return
	}
	if t.input.chordFlags&ChordShift != 0 && ascii >= 'a' && ascii <= 'z' {
		ascii -= 'a' - 'A'
	}
	if t.previewLen == hidPreviewCap {
		copy(t.previewBuf[:hidPreviewCap-1], t.previewBuf[1:])
		t.previewLen--
	}
	t.previewBuf[t.previewLen] = ascii
	t.previewLen++
}

func (t *HIDBurstTracker) buildMetrics() HIDBurstMetrics {
	minIKI, meanIKI, stdIKI, cv, n := t.computeBurstStats()
	var wpm float32
	if meanIKI > 0 {
		wpm = min(float32(60000.0/(float64(meanIKI)*5.0)), 9999.0)
	}
	robotic := n >= 6 && meanIKI > 0 && (meanIKI < 35.0 || (meanIKI < 80.0 && cv < 0.15))

	var preview string
	if t.previewLen > 0 {
		preview = unsafe.String(&t.previewBuf[0], t.previewLen)
	}
	return HIDBurstMetrics{
		EventCount: t.input.eventCount, KeyCount: t.input.keyCount,
		MinIKIMs: minIKI, MeanIKIMs: meanIKI, StdIKIMs: stdIKI, CV: cv, BurstWPM: wpm,
		ChordFlags: t.input.chordFlags, SuspiciousChord: t.input.suspiciousChord,
		IsRoboticBurst: robotic, RelX: t.input.relX, RelY: t.input.relY, Wheel: t.input.wheel,
		GamepadAxes: t.input.gamepadAxes, ButtonsMask: t.input.buttonsMask,
		LastKeyName: t.input.lastKeyName, PreviewASCII: preview,
	}
}

func (t *HIDBurstTracker) computeBurstStats() (minIKI, meanIKI, stdIKI, cv float32, n int) {
	var sum, sumSq float64
	minVal := math.MaxFloat64
	limit := min(t.ring.count, 32)
	for i := range limit {
		idx := (t.ring.head - 1 - i + hidRingCap) % hidRingCap
		s := t.ring.buf[idx]
		if !s.hasIKI {
			continue
		}
		if s.ikiMs > 2000.0 && n > 0 {
			break // Stop at idle gap preceding the active burst.
		}
		v := float64(s.ikiMs)
		if v < minVal {
			minVal = v
		}
		sum += v
		sumSq += v * v
		n++
	}
	if n == 0 {
		return 0, 0, 0, 0, 0
	}
	mean := sum / float64(n)
	variance := max(sumSq/float64(n)-mean*mean, 0)
	std := math.Sqrt(variance)
	var cvVal float64
	if mean > 1e-6 {
		cvVal = std / mean
	}
	return float32(minVal), float32(mean), float32(std), float32(cvVal), n
}

// RecentWindow fills a channel-major [4 x 32] feature tensor for HIDBurstNet-1D (0 allocs/op).
// Channels: 0=normIKI(0..250ms), 1=normKeyCode, 2=modifierDensity, 3=suspicious/printable.
func (t *HIDBurstTracker) RecentWindow(out *[4 * 32]float32) {
	clear(out[:])
	n := min(t.ring.count, 32)
	start := 32 - n
	oldest := (t.ring.head - n + hidRingCap) % hidRingCap
	for i := range n {
		s := t.ring.buf[(oldest+i)%hidRingCap]
		col := start + i
		out[col] = min(s.ikiMs/250.0, 1.0)
		out[32+col] = min(float32(s.code)/128.0, 1.0)
		out[64+col] = float32(bits.OnesCount8(s.chord)) * 0.25
		if s.flags&2 != 0 || (s.hasIKI && s.ikiMs < 25.0) {
			out[96+col] = 1.0
		} else if s.flags&1 != 0 {
			out[96+col] = 0.5
		}
	}
}

type keyDef struct {
	name  string
	ascii byte
}

var evKeyTable = [128]keyDef{
	1: {"ESC", 0}, 2: {"1", '1'}, 3: {"2", '2'}, 4: {"3", '3'}, 5: {"4", '4'}, 6: {"5", '5'},
	7: {"6", '6'}, 8: {"7", '7'}, 9: {"8", '8'}, 10: {"9", '9'}, 11: {"0", '0'}, 12: {"-", '-'},
	13: {"=", '='}, 14: {"BKSP", 0}, 15: {"TAB", 0}, 16: {"Q", 'q'}, 17: {"W", 'w'}, 18: {"E", 'e'},
	19: {"R", 'r'}, 20: {"T", 't'}, 21: {"Y", 'y'}, 22: {"U", 'u'}, 23: {"I", 'i'}, 24: {"O", 'o'},
	25: {"P", 'p'}, 26: {"[", '['}, 27: {"]", ']'}, 28: {"ENTER", 0}, 29: {"LCTRL", 0}, 30: {"A", 'a'},
	31: {"S", 's'}, 32: {"D", 'd'}, 33: {"F", 'f'}, 34: {"G", 'g'}, 35: {"H", 'h'}, 36: {"J", 'j'},
	37: {"K", 'k'}, 38: {"L", 'l'}, 39: {";", ';'}, 40: {"'", '\''}, 41: {"`", '`'}, 42: {"LSHIFT", 0},
	43: {"\\", '\\'}, 44: {"Z", 'z'}, 45: {"X", 'x'}, 46: {"C", 'c'}, 47: {"V", 'v'}, 48: {"B", 'b'},
	49: {"N", 'n'}, 50: {"M", 'm'}, 51: {",", ','}, 52: {".", '.'}, 53: {"/", '/'}, 54: {"RSHIFT", 0},
	56: {"LALT", 0}, 57: {"SPACE", ' '}, 58: {"CAPS", 0}, 59: {"F1", 0}, 60: {"F2", 0}, 61: {"F3", 0},
	62: {"F4", 0}, 63: {"F5", 0}, 64: {"F6", 0}, 65: {"F7", 0}, 66: {"F8", 0}, 67: {"F9", 0},
	68: {"F10", 0}, 87: {"F11", 0}, 88: {"F12", 0}, 97: {"RCTRL", 0}, 100: {"RALT", 0}, 102: {"HOME", 0},
	103: {"UP", 0}, 104: {"PGUP", 0}, 105: {"LEFT", 0}, 106: {"RIGHT", 0}, 107: {"END", 0}, 108: {"DOWN", 0},
	109: {"PGDN", 0}, 110: {"INS", 0}, 111: {"DEL", 0}, 125: {"LGUI", 0}, 126: {"RGUI", 0},
}

var evBtnTable = map[uint16]string{
	0x110: "BTN_LEFT", 0x111: "BTN_RIGHT", 0x112: "BTN_MIDDLE",
	0x130: "BTN_SOUTH", 0x131: "BTN_EAST", 0x133: "BTN_NORTH",
	0x134: "BTN_WEST", 0x136: "BTN_TL", 0x137: "BTN_TR",
}

// KeyCodeName resolves a Linux EV_KEY code to a short display name and printable ASCII byte.
func KeyCodeName(code uint16) (string, byte) {
	if int(code) < len(evKeyTable) {
		if k := evKeyTable[code]; k.name != "" {
			return k.name, k.ascii
		}
	}
	if name, ok := evBtnTable[code]; ok {
		return name, 0
	}
	return "KEY_UNK", 0
}
