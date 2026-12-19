package usbparse

import (
	"time"
	"unsafe"
)

// MIDI 1.0 status constants.
const (
	MIDIStatusNoteOff    uint8 = 0x80
	MIDIStatusNoteOn     uint8 = 0x90
	MIDIStatusPolyAT     uint8 = 0xA0
	MIDIStatusCC         uint8 = 0xB0
	MIDIStatusProgChange uint8 = 0xC0
	MIDIStatusAftertouch uint8 = 0xD0
	MIDIStatusPitchBend  uint8 = 0xE0
	MIDIStatusSysExStart uint8 = 0xF0
	MIDIStatusSysExEnd   uint8 = 0xF7
	MIDIStatusClock      uint8 = 0xF8
	MIDIStatusStart      uint8 = 0xFA
	MIDIStatusContinue   uint8 = 0xFB
	MIDIStatusStop       uint8 = 0xFC
	MIDIStatusActiveSens uint8 = 0xFE
	MIDIStatusReset      uint8 = 0xFF

	midiClockRingCap = 24
)

// MIDIEvent represents a decoded MIDI 1.0 channel voice or system message.
type MIDIEvent struct {
	Status   uint8
	Channel  uint8 // 1..16 for channel messages, 0 for system messages
	Data1    uint8
	Data2    uint8
	Kind     string
	NoteName string
	Summary  string
}

type midiClockState struct {
	deltasUs  [midiClockRingCap]int64
	head      int
	count     int
	lastTsUs  int64
	hasLastTs bool
}

// MIDIParser decodes a raw MIDI 1.0 byte stream (supporting running status, SysEx,
// interleaved real-time messages, and 0xF8 clock BPM tracking) with 0 allocs/op.
type MIDIParser struct {
	runningStatus uint8
	inSysEx       bool
	sysExLen      int
	dataBuf       [2]uint8
	dataIdx       int
	expected      int
	clock         midiClockState
	summaryBuf    [40]byte
}

var midiNoteNames [128]string

func init() {
	pitchClasses := [12]string{"C", "C#", "D", "D#", "E", "F", "F#", "G", "G#", "A", "A#", "B"}
	octaves := [11]string{"-1", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}
	for note := range 128 {
		midiNoteNames[note] = pitchClasses[note%12] + octaves[note/12]
	}
}

// MIDINoteName returns the canonical note name for a MIDI note number 0..127 (e.g. 60 -> "C4").
func MIDINoteName(note uint8) string {
	return midiNoteNames[note&0x7F]
}

// Reset clears running status, partial buffers, SysEx state, and clock BPM history.
func (p *MIDIParser) Reset() {
	*p = MIDIParser{}
}

// Feed consumes one MIDI byte using the current monotonic wall clock for 0xF8 tempo tracking.
// Strictly 0 B/op, 0 allocs/op. Summary aliases internal parser storage until the next Feed call.
func (p *MIDIParser) Feed(b byte) (MIDIEvent, bool) {
	if b == MIDIStatusClock {
		return p.FeedAt(b, time.Now().UnixMicro())
	}
	return p.FeedAt(b, 0)
}

// FeedAt consumes one MIDI byte with an explicit microsecond timestamp for deterministic testing.
// Strictly 0 B/op, 0 allocs/op.
func (p *MIDIParser) FeedAt(b byte, tsUs int64) (MIDIEvent, bool) {
	if b >= 0xF8 {
		return p.handleRealtime(b, tsUs)
	}
	if b >= 0x80 {
		return p.handleStatus(b)
	}
	return p.handleData(b)
}

// FeedSlice feeds every byte of data through Feed, calling onEvent for each completed event.
func (p *MIDIParser) FeedSlice(data []byte, onEvent func(MIDIEvent)) int {
	count := 0
	for _, b := range data {
		if ev, ok := p.Feed(b); ok {
			count++
			if onEvent != nil {
				onEvent(ev)
			}
		}
	}
	return count
}

// BPM returns the tempo estimated from MIDI 0xF8 clock ticks (24 PPQN), or 0 if unavailable.
func (p *MIDIParser) BPM() float32 {
	if p.clock.count == 0 {
		return 0
	}
	var sum int64
	for i := range p.clock.count {
		sum += p.clock.deltasUs[i]
	}
	if sum <= 0 {
		return 0
	}
	avgUs := float64(sum) / float64(p.clock.count)
	return float32(60_000_000.0 / (avgUs * 24.0))
}

func (p *MIDIParser) handleRealtime(b byte, tsUs int64) (MIDIEvent, bool) {
	switch b {
	case MIDIStatusClock:
		p.recordClockTick(tsUs)
		return MIDIEvent{Status: b, Kind: "Clock", Summary: "Clock"}, true
	case MIDIStatusStart:
		return MIDIEvent{Status: b, Kind: "Start", Summary: "Start"}, true
	case MIDIStatusContinue:
		return MIDIEvent{Status: b, Kind: "Continue", Summary: "Continue"}, true
	case MIDIStatusStop:
		return MIDIEvent{Status: b, Kind: "Stop", Summary: "Stop"}, true
	case MIDIStatusActiveSens:
		return MIDIEvent{Status: b, Kind: "ActiveSense", Summary: "ActiveSense"}, true
	case MIDIStatusReset:
		p.runningStatus, p.inSysEx, p.dataIdx, p.expected = 0, false, 0, 0
		return MIDIEvent{Status: b, Kind: "Reset", Summary: "Reset"}, true
	default:
		return MIDIEvent{}, false
	}
}

func (p *MIDIParser) recordClockTick(tsUs int64) {
	if tsUs <= 0 {
		return
	}
	if p.clock.hasLastTs && tsUs > p.clock.lastTsUs {
		delta := tsUs - p.clock.lastTsUs
		if delta >= 1_000 && delta <= 500_000 { // 5..2500 BPM sanity window
			p.clock.deltasUs[p.clock.head] = delta
			p.clock.head = (p.clock.head + 1) % midiClockRingCap
			if p.clock.count < midiClockRingCap {
				p.clock.count++
			}
		}
	}
	p.clock.lastTsUs = tsUs
	p.clock.hasLastTs = true
}

func (p *MIDIParser) handleStatus(b byte) (MIDIEvent, bool) {
	if b == MIDIStatusSysExStart {
		p.inSysEx, p.sysExLen, p.runningStatus, p.dataIdx, p.expected = true, 0, 0, 0, 0
		return MIDIEvent{}, false
	}
	if b == MIDIStatusSysExEnd {
		if !p.inSysEx {
			return MIDIEvent{}, false
		}
		n := min(p.sysExLen, 255)
		p.inSysEx, p.sysExLen = false, 0
		return MIDIEvent{Status: MIDIStatusSysExStart, Data1: uint8(n), Kind: "SysEx", Summary: "SysEx"}, true
	}
	p.inSysEx, p.dataIdx = false, 0
	if b >= 0xF1 {
		p.runningStatus = 0
		p.expected = systemCommonLen(b)
		return MIDIEvent{}, false
	}
	p.runningStatus = b
	p.expected = channelVoiceLen(b)
	return MIDIEvent{}, false
}

func (p *MIDIParser) handleData(b byte) (MIDIEvent, bool) {
	if p.inSysEx {
		p.sysExLen++
		return MIDIEvent{}, false
	}
	if p.expected == 0 {
		if p.runningStatus == 0 {
			return MIDIEvent{}, false
		}
		p.expected = channelVoiceLen(p.runningStatus)
	}
	p.dataBuf[p.dataIdx] = b
	p.dataIdx++
	if p.dataIdx < p.expected {
		return MIDIEvent{}, false
	}
	d1 := p.dataBuf[0]
	var d2 uint8
	if p.expected == 2 {
		d2 = p.dataBuf[1]
	}
	p.dataIdx = 0
	if p.runningStatus == 0 {
		p.expected = 0
		return MIDIEvent{}, false
	}
	return p.buildChannelEvent(p.runningStatus, d1, d2), true
}

func (p *MIDIParser) buildChannelEvent(status, d1, d2 uint8) MIDIEvent {
	hi := status & 0xF0
	ch := (status & 0x0F) + 1
	ev := MIDIEvent{Status: status, Channel: ch, Data1: d1, Data2: d2}

	switch hi {
	case MIDIStatusNoteOff:
		ev.Kind, ev.NoteName = "NoteOff", midiNoteNames[d1]
	case MIDIStatusNoteOn:
		ev.NoteName = midiNoteNames[d1]
		if d2 == 0 {
			ev.Kind = "NoteOff"
		} else {
			ev.Kind = "NoteOn"
		}
	case MIDIStatusPolyAT:
		ev.Kind, ev.NoteName = "PolyAT", midiNoteNames[d1]
	case MIDIStatusCC:
		ev.Kind = "CC"
	case MIDIStatusProgChange:
		ev.Kind = "ProgChange"
	case MIDIStatusAftertouch:
		ev.Kind = "Aftertouch"
	case MIDIStatusPitchBend:
		ev.Kind = "PitchBend"
	}
	ev.Summary = p.formatSummary(ev)
	return ev
}

func (p *MIDIParser) formatSummary(ev MIDIEvent) string {
	b := p.summaryBuf[:0]
	b = append(b, 'C', 'H', '0'+ev.Channel/10, '0'+ev.Channel%10, ' ')
	b = append(b, ev.Kind...)
	switch ev.Kind {
	case "NoteOn", "NoteOff", "PolyAT":
		b = append(b, ' ')
		b = append(b, ev.NoteName...)
		b = append(b, ' ', 'v')
		b = appendSmallUint(b, int(ev.Data2))
	case "CC":
		b = append(b, '#')
		b = appendSmallUint(b, int(ev.Data1))
		b = append(b, '=')
		b = appendSmallUint(b, int(ev.Data2))
	case "PitchBend":
		val := (int(ev.Data2)<<7 | int(ev.Data1)) - 8192
		b = append(b, ' ')
		if val < 0 {
			b = append(b, '-')
			val = -val
		} else {
			b = append(b, '+')
		}
		b = appendSmallUint(b, val)
	default:
		b = append(b, ' ')
		b = appendSmallUint(b, int(ev.Data1))
	}
	return unsafe.String(&p.summaryBuf[0], len(b))
}

func appendSmallUint(dst []byte, v int) []byte {
	if v == 0 {
		return append(dst, '0')
	}
	var tmp [10]byte
	i := len(tmp)
	for v > 0 {
		i--
		tmp[i] = byte('0' + v%10)
		v /= 10
	}
	return append(dst, tmp[i:]...)
}

func channelVoiceLen(status uint8) int {
	switch status & 0xF0 {
	case MIDIStatusProgChange, MIDIStatusAftertouch:
		return 1
	case MIDIStatusNoteOff, MIDIStatusNoteOn, MIDIStatusPolyAT, MIDIStatusCC, MIDIStatusPitchBend:
		return 2
	default:
		return 0
	}
}

func systemCommonLen(status uint8) int {
	switch status {
	case 0xF1, 0xF3:
		return 1
	case 0xF2:
		return 2
	default:
		return 0
	}
}
