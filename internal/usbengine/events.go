package usbengine

import (
	"maps"
	"slices"
	"sync"
	"time"

	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbparse"
)

// EventType identifies a canonical monotonic USB security or hardware event.
type EventType string

const (
	EventUSBAttached       EventType = "USB_ATTACHED"
	EventUSBDetached       EventType = "USB_DETACHED"
	EventBadUSBAlert       EventType = "BADUSB_ALERT"
	EventHIDInjection      EventType = "HID_INJECTION"
	EventPowerSag          EventType = "POWER_SAG"
	EventCableVerdict      EventType = "CABLE_VERDICT"
	EventFakeFlashDetected EventType = "FAKE_FLASH_DETECTED"
	EventBlackBoxSaved     EventType = "BLACKBOX_SAVED"

	eventRingCap      = 256
	defaultEventLimit = 64
	preTriggerRingCap = 64
)

// USBEvent represents one cursor-indexed USB security, power, or storage event.
type USBEvent struct {
	Seq          uint64         `json:"seq"`
	Type         EventType      `json:"type"`
	Timestamp    time.Time      `json:"timestamp"`
	VIDPID       string         `json:"vid_pid,omitempty"`
	ThreatGrade  string         `json:"threat_grade,omitempty"`
	CableVerdict CableVerdict   `json:"cable_verdict,omitempty"`
	FlashVerdict string         `json:"flash_verdict,omitempty"`
	Summary      string         `json:"summary"`
	Details      map[string]any `json:"details,omitempty"`
}

// USBEventBus is a thread-safe bounded circular buffer of monotonic cursor-indexed events.
type USBEventBus struct {
	mu      sync.RWMutex
	ring    [eventRingCap]USBEvent
	head    int
	count   int
	nextSeq uint64
}

// NewUSBEventBus constructs an empty USBEventBus whose first emitted event has Seq 1.
func NewUSBEventBus() *USBEventBus {
	return &USBEventBus{nextSeq: 1}
}

// Publish assigns a monotonic Seq and UTC Timestamp (if zero), appends ev, and returns it.
func (b *USBEventBus) Publish(ev USBEvent) USBEvent {
	b.mu.Lock()
	defer b.mu.Unlock()

	ev.Seq = b.nextSeq
	b.nextSeq++
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Details != nil {
		ev.Details = maps.Clone(ev.Details)
	}
	b.ring[b.head] = ev
	b.head = (b.head + 1) % eventRingCap
	if b.count < eventRingCap {
		b.count++
	}
	return ev
}

// Poll returns up to limit events with Seq > afterSeq in chronological order along with nextSeq.
func (b *USBEventBus) Poll(afterSeq uint64, limit int) ([]USBEvent, uint64) {
	if limit <= 0 {
		limit = defaultEventLimit
	}
	if limit > eventRingCap {
		limit = eventRingCap
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.count == 0 {
		return nil, afterSeq
	}
	start := (b.head - b.count + eventRingCap) % eventRingCap
	out := make([]USBEvent, 0, min(limit, b.count))
	next := afterSeq
	for i := range b.count {
		ev := b.ring[(start+i)%eventRingCap]
		if ev.Seq <= afterSeq {
			continue
		}
		if ev.Details != nil {
			ev.Details = maps.Clone(ev.Details)
		}
		out = append(out, ev)
		next = ev.Seq
		if len(out) >= limit {
			break
		}
	}
	return out, next
}

// LatestSeq returns the sequence number of the most recently published event (0 if empty).
func (b *USBEventBus) LatestSeq() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.nextSeq <= 1 {
		return 0
	}
	return b.nextSeq - 1
}

// IsBlackBoxTriggerEvent reports whether t should trigger an automatic Black-Box snapshot dump.
func IsBlackBoxTriggerEvent(t EventType) bool {
	switch t {
	case EventBadUSBAlert, EventHIDInjection, EventPowerSag, EventFakeFlashDetected:
		return true
	default:
		return false
	}
}

// PreTriggerFrame stores one recent power and HID telemetry frame in PreTriggerRing.
type PreTriggerFrame struct {
	Timestamp    time.Time           `json:"timestamp"`
	Power        usbdrv.PowerSample  `json:"power"`
	DeltaMA      float64             `json:"delta_ma"`
	DeltaMV      float64             `json:"delta_mv"`
	CableVerdict CableVerdict        `json:"cable_verdict,omitempty"`
	HIDEvents    []usbparse.HIDEvent `json:"hid_events,omitempty"`
}

// PreTriggerRing is a fixed-capacity thread-safe circular buffer of recent telemetry frames.
type PreTriggerRing struct {
	mu    sync.RWMutex
	buf   [preTriggerRingCap]PreTriggerFrame
	head  int
	count int
}

// NewPreTriggerRing creates an empty PreTriggerRing.
func NewPreTriggerRing() *PreTriggerRing {
	return &PreTriggerRing{}
}

// Push appends frame to the circular buffer, overwriting the oldest frame when full.
func (r *PreTriggerRing) Push(frame PreTriggerFrame) {
	if frame.Timestamp.IsZero() {
		frame.Timestamp = time.Now().UTC()
	}
	frame.HIDEvents = slices.Clone(frame.HIDEvents)

	r.mu.Lock()
	r.buf[r.head] = frame
	r.head = (r.head + 1) % preTriggerRingCap
	if r.count < preTriggerRingCap {
		r.count++
	}
	r.mu.Unlock()
}

// Snapshot returns a chronological defensive copy of all buffered frames.
func (r *PreTriggerRing) Snapshot() []PreTriggerFrame {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.count == 0 {
		return nil
	}
	out := make([]PreTriggerFrame, 0, r.count)
	start := (r.head - r.count + preTriggerRingCap) % preTriggerRingCap
	for i := range r.count {
		f := r.buf[(start+i)%preTriggerRingCap]
		f.HIDEvents = slices.Clone(f.HIDEvents)
		out = append(out, f)
	}
	return out
}

// Len returns the number of frames currently stored in the ring.
func (r *PreTriggerRing) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.count
}

// Clear resets the ring buffer to empty.
func (r *PreTriggerRing) Clear() {
	r.mu.Lock()
	clear(r.buf[:])
	r.head = 0
	r.count = 0
	r.mu.Unlock()
}
