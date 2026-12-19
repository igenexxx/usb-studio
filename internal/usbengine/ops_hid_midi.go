package usbengine

import (
	"fmt"
	"strings"
	"time"

	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
)

const (
	maxRecentKeyChars  = 32
	maxMIDIClockDeltas = 16
)

// SetHIDShield enables or disables reversible EVIOCGRAB quarantine on external USB HID keyboards.
func (e *Engine) SetHIDShield(enabled bool) error {
	e.hwMu.Lock()
	err := e.deps.tr.SetHIDShield(enabled)
	devs, _ := e.deps.tr.ListHIDDevices()
	actual := e.deps.tr.HIDShieldEnabled()
	e.hwMu.Unlock()
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.state.hid.snap.ShieldEnabled = actual
	e.state.hid.snap.Devices = devs
	e.state.settings.HIDShieldEnabled = actual
	e.state.updatedAt = time.Now().UTC()
	e.mu.Unlock()
	return nil
}

// ClearHIDBuffer resets keystroke burst metrics, event history, and blocked key counters.
func (e *Engine) ClearHIDBuffer() {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.state.hid.tracker.Reset()
	e.state.hid.timing.reset()
	e.state.hid.snap.Events = nil
	e.state.hid.snap.Burst = usbparse.HIDBurstMetrics{}
	e.state.hid.snap.BurstML = usbml.HIDBurstResult{}
	e.state.hid.snap.RecentKeys = ""
	e.state.hid.snap.BlockedKeyCount = 0
	e.state.hid.alertedInject = false
	e.state.updatedAt = time.Now().UTC()
}

// AnalyzeHIDBurst evaluates the current external USB HID burst window with HIDBurstNet-1D.
// If no HID events have been buffered yet, it polls the transport once to collect live data.
func (e *Engine) AnalyzeHIDBurst() (usbparse.HIDBurstMetrics, usbml.HIDBurstResult) {
	e.mu.Lock()
	empty := e.state.hid.snap.Burst.EventCount == 0
	e.mu.Unlock()
	if empty {
		e.pollHIDOnce(time.Now().UTC())
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.runHIDBurstMLLocked()
	return e.state.hid.snap.Burst, e.state.hid.snap.BurstML
}

// ClearMIDIBuffer resets captured USB MIDI events, tempo history, and last-played note.
func (e *Engine) ClearMIDIBuffer() {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.state.midi.snap.Events = nil
	e.state.midi.snap.BPM = 0
	e.state.midi.snap.LastNote = ""
	e.state.midi.clockDeltas = nil
	e.state.midi.lastClockAt = time.Time{}
	e.state.updatedAt = time.Now().UTC()
}

// ControlBlackBox controls PreTriggerRing arming, auto-save, manual dump, or buffer clear.
// Supported actions: "arm", "disarm", "auto_on", "auto_off", "dump", "clear".
func (e *Engine) ControlBlackBox(action string) (BlackBoxSnapshot, error) {
	norm := strings.ToLower(strings.TrimSpace(action))
	switch norm {
	case "arm", "disarm", "auto_on", "auto_off", "clear":
		return e.applyBlackBoxAction(norm), nil
	case "dump":
		if _, err := e.dumpBlackBox("MANUAL", "Manual Black-Box snapshot dump", time.Now().UTC()); err != nil {
			return e.blackBoxSnapshot(), err
		}
		return e.blackBoxSnapshot(), nil
	default:
		return e.blackBoxSnapshot(), fmt.Errorf("%w: %q", ErrInvalidBlackBoxAction, action)
	}
}

func (e *Engine) applyBlackBoxAction(norm string) BlackBoxSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()

	switch norm {
	case "arm":
		e.state.bb.snap.Armed = true
	case "disarm":
		e.state.bb.snap.Armed = false
	case "auto_on":
		e.state.bb.snap.AutoSave = true
		e.state.settings.BlackBoxAuto = true
	case "auto_off":
		e.state.bb.snap.AutoSave = false
		e.state.settings.BlackBoxAuto = false
	case "clear":
		e.state.power.ring.Clear()
		clear(e.state.bb.lastDumpByType)
	}
	e.state.bb.snap.BufferedSamples = e.state.power.ring.Len()
	e.state.updatedAt = time.Now().UTC()
	return e.state.bb.snap
}

func (e *Engine) blackBoxSnapshot() BlackBoxSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	snap := e.state.bb.snap
	snap.BufferedSamples = e.state.power.ring.Len()
	return snap
}

func (e *Engine) pollHIDOnce(now time.Time) {
	e.hwMu.Lock()
	events, err := e.deps.tr.PollHIDEvents()
	e.hwMu.Unlock()
	if err != nil || len(events) == 0 {
		return
	}

	var alert *USBEvent
	e.mu.Lock()
	alert = e.ingestHIDEventsLocked(events, now)
	e.mu.Unlock()

	if alert != nil {
		e.publishAndMaybeDump(*alert, now)
	}
}

func (e *Engine) ingestHIDEventsLocked(events []usbparse.HIDEvent, now time.Time) *USBEvent {
	h := &e.state.hid
	var metrics usbparse.HIDBurstMetrics
	for _, ev := range events {
		prevChord := h.snap.Burst.SuspiciousChord
		metrics = h.tracker.Observe(ev)
		h.timing.observe(ev, metrics.ChordFlags, metrics.SuspiciousChord != "" && metrics.SuspiciousChord != prevChord)
		if h.snap.ShieldEnabled && ev.Type == usbparse.EvKey && ev.Value == 1 {
			h.snap.BlockedKeyCount++
		}
		h.snap.Events = appendBoundedHID(h.snap.Events, ev, maxHIDEventHistory)
	}
	metrics.PreviewASCII = strings.Clone(metrics.PreviewASCII)
	h.snap.Burst = metrics
	e.runHIDBurstMLLocked()
	h.snap.RecentKeys = sanitizeRecentKeys(metrics, e.allHIDDevicesTrustedLocked())

	e.state.power.ring.Push(PreTriggerFrame{
		Timestamp: now, Power: e.state.power.snap.Sample,
		DeltaMA: e.state.power.snap.DeltaMA, DeltaMV: e.state.power.snap.DeltaMV,
		CableVerdict: e.state.power.snap.CableVerdict, HIDEvents: events,
	})
	e.state.bb.snap.BufferedSamples = e.state.power.ring.Len()
	e.state.updatedAt = now
	return e.maybeBuildHIDAlertLocked(metrics)
}

func (e *Engine) runHIDBurstMLLocked() {
	if e.deps.suite == nil || e.deps.suite.HIDBurstNet == nil {
		return
	}
	if !e.state.hid.timing.fillFeatures(&e.ws.hidFeat) {
		return
	}
	e.state.hid.snap.BurstML = usbml.InferHIDBurst(e.deps.suite.HIDBurstNet, &e.ws.hidWS, &e.ws.hidFeat)
}

func (e *Engine) maybeBuildHIDAlertLocked(m usbparse.HIDBurstMetrics) *USBEvent {
	ml := e.state.hid.snap.BurstML
	mlInject := ml.Valid && (ml.InjectionProb >= 0.60 || ml.ClassIdx == usbml.HIDBurstInjectionClassIdx)
	if (!m.IsRoboticBurst && !mlInject) || e.state.hid.alertedInject {
		return nil
	}
	e.state.hid.alertedInject = true
	vidpid := ""
	if len(e.state.hid.snap.Devices) > 0 {
		d := e.state.hid.snap.Devices[0]
		vidpid = formatVIDPID(d.VID, d.PID)
	}
	return &USBEvent{
		Type: EventHIDInjection, VIDPID: vidpid, ThreatGrade: "F",
		Summary: fmt.Sprintf("HID injection burst (%.0f WPM, %.1f ms IKI, %s)", m.BurstWPM, m.MeanIKIMs, burstLabelOrDefault(ml)),
		Details: map[string]any{
			"wpm": m.BurstWPM, "mean_iki_ms": m.MeanIKIMs, "suspicious_chord": m.SuspiciousChord,
			"shield_enabled": e.state.hid.snap.ShieldEnabled, "ml_label": ml.Label, "injection_prob": ml.InjectionProb,
		},
	}
}

func (e *Engine) allHIDDevicesTrustedLocked() bool {
	hasKB := false
	for _, dev := range e.state.topo.snap.Devices {
		if !dev.Node.Descriptors.HasHIDKeyboard {
			continue
		}
		hasKB = true
		if !dev.KnownTrusted {
			return false
		}
	}
	return hasKB
}

func sanitizeRecentKeys(m usbparse.HIDBurstMetrics, trustedKB bool) string {
	if trustedKB && !m.IsRoboticBurst && m.SuspiciousChord == "" {
		if m.KeyCount > 0 {
			return "[REDACTED: trusted keyboard]"
		}
		return ""
	}
	s := strings.TrimSpace(m.PreviewASCII)
	if len(s) > maxRecentKeyChars {
		s = s[len(s)-maxRecentKeyChars:]
	}
	return s
}

func (e *Engine) pollMIDIOnce(now time.Time) {
	e.hwMu.Lock()
	events, err := e.deps.tr.PollMIDIEvents()
	e.hwMu.Unlock()
	if err != nil || len(events) == 0 {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	m := &e.state.midi
	for _, ev := range events {
		m.snap.Events = appendBoundedMIDI(m.snap.Events, ev, maxMIDIEventHistory)
		if ev.NoteName != "" && (ev.Kind == "NoteOn" || m.snap.LastNote == "") {
			m.snap.LastNote = ev.NoteName
		}
		if ev.Status == usbparse.MIDIStatusClock || ev.Kind == "Clock" {
			m.recordClockTick(now)
		}
	}
	e.state.updatedAt = now
}

func (m *midiState) recordClockTick(now time.Time) {
	if !m.lastClockAt.IsZero() && now.After(m.lastClockAt) {
		deltaUs := float64(now.Sub(m.lastClockAt).Microseconds())
		if deltaUs >= 2_000 && deltaUs <= 500_000 {
			m.clockDeltas = appendBoundedF64(m.clockDeltas, deltaUs, maxMIDIClockDeltas)
			var sum float64
			for _, d := range m.clockDeltas {
				sum += d
			}
			if avgUs := sum / float64(len(m.clockDeltas)); avgUs > 0 {
				m.snap.BPM = 60_000_000.0 / (avgUs * 24.0)
			}
		}
	}
	m.lastClockAt = now
}

func appendBoundedHID(dst []usbparse.HIDEvent, ev usbparse.HIDEvent, capLen int) []usbparse.HIDEvent {
	dst = append(dst, ev)
	if len(dst) > capLen {
		dst = dst[len(dst)-capLen:]
	}
	return dst
}

func appendBoundedMIDI(dst []usbparse.MIDIEvent, ev usbparse.MIDIEvent, capLen int) []usbparse.MIDIEvent {
	dst = append(dst, ev)
	if len(dst) > capLen {
		dst = dst[len(dst)-capLen:]
	}
	return dst
}
