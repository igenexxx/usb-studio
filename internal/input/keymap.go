package input

const (
	codeLeftShift  uint16 = 42
	codeRightShift uint16 = 54

	codeEsc        uint16 = 1
	code1          uint16 = 2
	code2          uint16 = 3
	code3          uint16 = 4
	code4          uint16 = 5
	code5          uint16 = 6
	code6          uint16 = 7
	code7          uint16 = 8
	code8          uint16 = 9
	code9          uint16 = 10
	code0          uint16 = 11
	codeMinus      uint16 = 12
	codeEqual      uint16 = 13
	codeBackspace  uint16 = 14
	codeTab        uint16 = 15
	codeQ          uint16 = 16
	codeW          uint16 = 17
	codeE          uint16 = 18
	codeR          uint16 = 19
	codeT          uint16 = 20
	codeY          uint16 = 21
	codeU          uint16 = 22
	codeI          uint16 = 23
	codeO          uint16 = 24
	codeP          uint16 = 25
	codeLeftBrace  uint16 = 26
	codeRightBrace uint16 = 27
	codeEnter      uint16 = 28
	codeA          uint16 = 30
	codeS          uint16 = 31
	codeD          uint16 = 32
	codeF          uint16 = 33
	codeG          uint16 = 34
	codeH          uint16 = 35
	codeJ          uint16 = 36
	codeK          uint16 = 37
	codeL          uint16 = 38
	codeSemicolon  uint16 = 39
	codeApostrophe uint16 = 40
	codeGrave      uint16 = 41
	codeBackslash  uint16 = 43
	codeZ          uint16 = 44
	codeX          uint16 = 45
	codeC          uint16 = 46
	codeV          uint16 = 47
	codeB          uint16 = 48
	codeN          uint16 = 49
	codeM          uint16 = 50
	codeComma      uint16 = 51
	codeDot        uint16 = 52
	codeSlash      uint16 = 53
	codeSpace      uint16 = 57
	codeUp         uint16 = 103
	codeLeft       uint16 = 105
	codeRight      uint16 = 106
	codeDown       uint16 = 108
	codeDelete     uint16 = 111
)

// MapLinuxKeyCode converts a Linux evdev keycode into a CardputerZero KeyAction.
func MapLinuxKeyCode(code uint16) KeyAction {
	if act, ok := linuxKeyActions[code]; ok {
		return act
	}
	return KeyNone
}

var linuxKeyActions = map[uint16]KeyAction{
	codeEsc: KeyBack, codeQ: KeyQuit, codeTab: KeyTab, code9: KeyTab, code0: KeyTab,
	codeEnter: KeyEnter, codeSpace: KeySpace,
	codeUp: KeyUp, codeF: KeyUp, codeDown: KeyDown, codeX: KeyDown,
	codeLeft: KeyLeft, codeZ: KeyLeft, codeRight: KeyRight, codeC: KeyRight,
	code4: KeySoft4, code5: KeySoft5, code6: KeySoft6, code7: KeySoft7, code8: KeySoft8,
	codeR: KeyR, codeH: KeyH, codeDelete: KeyDel, codeBackspace: KeyDel,
	code1: Key1, codeD: Key1,
}

// IsShiftKeyCode reports whether a Linux evdev keycode is Left or Right Shift.
func IsShiftKeyCode(code uint16) bool {
	return code == codeLeftShift || code == codeRightShift
}

// MapTextNavKeyCode maps ONLY physical navigation/control keys for text-input mode
// so letter/digit keys (F/Z/X/C/Q/H/R/D/4..8) remain literal typed characters.
func MapTextNavKeyCode(code uint16) KeyAction {
	switch code {
	case codeEsc:
		return KeyBack
	case codeEnter:
		return KeyEnter
	case codeTab:
		return KeyTab
	case codeBackspace, codeDelete:
		return KeyDel
	case codeLeft:
		return KeyLeft
	case codeRight:
		return KeyRight
	case codeUp:
		return KeyUp
	case codeDown:
		return KeyDown
	default:
		return KeyNone
	}
}

// MapLinuxKeyCodeToRune converts a Linux evdev keycode + shift state into a printable ASCII rune.
func MapLinuxKeyCodeToRune(code uint16, shift bool) rune {
	if r, ok := letterRunes[code]; ok {
		if shift {
			return r - ('a' - 'A')
		}
		return r
	}
	if pair, ok := symbolRunes[code]; ok {
		if shift {
			return pair[1]
		}
		return pair[0]
	}
	return 0
}

var letterRunes = map[uint16]rune{
	codeA: 'a', codeB: 'b', codeC: 'c', codeD: 'd', codeE: 'e',
	codeF: 'f', codeG: 'g', codeH: 'h', codeI: 'i', codeJ: 'j',
	codeK: 'k', codeL: 'l', codeM: 'm', codeN: 'n', codeO: 'o',
	codeP: 'p', codeQ: 'q', codeR: 'r', codeS: 's', codeT: 't',
	codeU: 'u', codeV: 'v', codeW: 'w', codeX: 'x', codeY: 'y',
	codeZ: 'z',
}

var symbolRunes = map[uint16][2]rune{
	code1:          {'1', '!'},
	code2:          {'2', '@'},
	code3:          {'3', '#'},
	code4:          {'4', '$'},
	code5:          {'5', '%'},
	code6:          {'6', '^'},
	code7:          {'7', '&'},
	code8:          {'8', '*'},
	code9:          {'9', '('},
	code0:          {'0', ')'},
	codeMinus:      {'-', '_'},
	codeEqual:      {'=', '+'},
	codeLeftBrace:  {'[', '{'},
	codeRightBrace: {']', '}'},
	codeSemicolon:  {';', ':'},
	codeApostrophe: {'\'', '"'},
	codeGrave:      {'`', '~'},
	codeBackslash:  {'\\', '|'},
	codeComma:      {',', '<'},
	codeDot:        {'.', '>'},
	codeSlash:      {'/', '?'},
	codeSpace:      {' ', ' '},
}
