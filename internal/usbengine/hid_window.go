package usbengine

import (
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
)

type hidKeyTiming struct {
	ikiNorm  float32
	holdNorm float32
	modSpike float32
	rateEnt  float32
	code     uint16
	downUs   int64
}

// hidTimingWindow tracks the 4-channel (IKI, hold duration, modifier/chord, printable entropy)
// feature window expected by Domain 31 HIDBurstNet-1D with zero allocations.
type hidTimingWindow struct {
	buf      [usbml.HIDBurstSeqLen]hidKeyTiming
	head     int
	count    int
	lastDown int64
	hasDown  bool
}

func (w *hidTimingWindow) reset() { *w = hidTimingWindow{} }

func (w *hidTimingWindow) observe(ev usbparse.HIDEvent, chord uint8, suspChord bool) {
	if ev.Type != usbparse.EvKey {
		return
	}
	if ev.Value == 0 {
		w.updateReleaseHold(ev.Code, ev.TimestampUs)
		return
	}
	if ev.Value != 1 {
		return
	}
	ikiMs := float32(150.0)
	if w.hasDown && ev.TimestampUs >= w.lastDown {
		ikiMs = float32(ev.TimestampUs-w.lastDown) / 1000.0
	}
	w.lastDown = ev.TimestampUs
	w.hasDown = true
	w.buf[w.head] = buildTimingSample(ev, ikiMs, chord, suspChord)
	w.head = (w.head + 1) % usbml.HIDBurstSeqLen
	if w.count < usbml.HIDBurstSeqLen {
		w.count++
	}
}

func buildTimingSample(ev usbparse.HIDEvent, ikiMs float32, chord uint8, suspChord bool) hidKeyTiming {
	holdEst := min(ikiMs*0.40, 80.0)
	mod := float32(0)
	if suspChord || ev.Code == 125 || ev.Code == 126 {
		mod = 0.92
	} else if chord != 0 {
		mod = 0.28
	}
	_, ascii := usbparse.KeyCodeName(ev.Code)
	ent := float32(0.70)
	if ascii != 0 {
		ent = 0.85
	}
	return hidKeyTiming{
		ikiNorm:  min(ikiMs/250.0, 1.0),
		holdNorm: min(holdEst/120.0, 1.0),
		modSpike: mod,
		rateEnt:  ent,
		code:     ev.Code,
		downUs:   ev.TimestampUs,
	}
}

func (w *hidTimingWindow) updateReleaseHold(code uint16, tsUs int64) {
	for i := range w.count {
		idx := (w.head - 1 - i + usbml.HIDBurstSeqLen) % usbml.HIDBurstSeqLen
		if w.buf[idx].code == code && tsUs >= w.buf[idx].downUs {
			holdMs := float32(tsUs-w.buf[idx].downUs) / 1000.0
			w.buf[idx].holdNorm = min(holdMs/120.0, 1.0)
			return
		}
	}
}

func (w *hidTimingWindow) fillFeatures(out *[usbml.HIDBurstChannels * usbml.HIDBurstSeqLen]float32) bool {
	if w.count < 2 {
		return false
	}
	oldest := (w.head - w.count + usbml.HIDBurstSeqLen) % usbml.HIDBurstSeqLen
	for col := range usbml.HIDBurstSeqLen {
		s := w.buf[(oldest+(col%w.count))%usbml.HIDBurstSeqLen]
		out[col] = s.ikiNorm
		out[usbml.HIDBurstSeqLen+col] = s.holdNorm
		out[2*usbml.HIDBurstSeqLen+col] = s.modSpike
		out[3*usbml.HIDBurstSeqLen+col] = s.rateEnt
	}
	return true
}
