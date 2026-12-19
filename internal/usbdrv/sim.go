package usbdrv

import (
	"context"
	"strings"
	"sync"
	"time"

	"usb-studio/internal/usbparse"
)

const (
	simHIDPollBatch  = 8
	simMIDIPollBatch = 6
)

var (
	_ Transport = (*LinuxTransport)(nil)
	_ Transport = (*SimTransport)(nil)
)

// SimTransport is a deterministic, zero-hardware Transport covering all 7 usb-studio scenarios.
type SimTransport struct {
	mu            sync.Mutex
	scene         SimScene
	spec          simSceneSpec
	shieldEnabled bool
	closed        bool
	hidCursor     int
	midiCursor    int
	midiParser    usbparse.MIDIParser
	hotplugSubs   map[chan HotplugEvent]struct{}
}

// NewSimTransport constructs a deterministic SimTransport initialized to scene.
func NewSimTransport(scene SimScene) *SimTransport {
	t := &SimTransport{
		hotplugSubs: make(map[chan HotplugEvent]struct{}),
	}
	t.SetScene(scene)
	return t
}

// IsSim reports true for simulated transport.
func (t *SimTransport) IsSim() bool { return true }

// SceneName returns the active simulation scene slug.
func (t *SimTransport) SceneName() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.scene.String()
}

// SetScene switches the active simulation scene live and notifies active hotplug watchers.
func (t *SimTransport) SetScene(scene SimScene) {
	t.mu.Lock()
	t.scene = scene
	t.spec = buildSimSceneSpec(scene)
	t.hidCursor = 0
	t.midiCursor = 0
	t.midiParser.Reset()
	t.applyShieldFlagLocked()
	subs := make([]chan HotplugEvent, 0, len(t.hotplugSubs))
	for ch := range t.hotplugSubs {
		subs = append(subs, ch)
	}
	evs := buildSceneHotplugEvents(t.spec.devices)
	t.mu.Unlock()

	for _, ch := range subs {
		for _, ev := range evs {
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

func buildSceneHotplugEvents(devs []USBDeviceNode) []HotplugEvent {
	now := time.Now().UTC()
	if len(devs) == 0 {
		return []HotplugEvent{{Timestamp: now, Action: "change", Subsystem: "usb", DevPath: "/sys/bus/usb/devices", SysName: "usb1"}}
	}
	out := make([]HotplugEvent, 0, len(devs))
	for _, d := range devs {
		out = append(out, HotplugEvent{
			Timestamp: now, Action: "add", Subsystem: "usb",
			DevPath: "/sys/bus/usb/devices/" + d.SysName, SysName: d.SysName, DevType: "usb_device",
		})
	}
	return out
}

func (t *SimTransport) applyShieldFlagLocked() {
	for i := range t.spec.hidDevs {
		t.spec.hidDevs[i].Shielded = t.shieldEnabled && t.spec.hidDevs[i].HasKeyCap
	}
}

// ProbeHardware reports simulated hardware availability for the current scene.
func (t *SimTransport) ProbeHardware() ProbeResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	return ProbeResult{
		HasUSBSysfs:    true,
		HasRootHub:     t.spec.host.RootHubCount > 0,
		HasPowerSupply: true,
		HasIIOADC:      true,
		HasEvdev:       len(t.spec.hidDevs) > 0,
		HasMIDI:        len(t.spec.midiDevs) > 0,
		HostMode:       t.spec.host.Mode,
	}
}

// HostState returns the simulated USB-SW Host vs ADB/Device state.
func (t *SimTransport) HostState() HostState {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.spec.host
}

// ScanDevices returns cloned USBDeviceNode records for the active simulation scene.
func (t *SimTransport) ScanDevices() ([]USBDeviceNode, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	out := make([]USBDeviceNode, len(t.spec.devices))
	copy(out, t.spec.devices)
	return out, nil
}

// WatchHotplug emits simulated hotplug events whenever SetScene switches the active scene.
func (t *SimTransport) WatchHotplug(ctx context.Context) (<-chan HotplugEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ch := make(chan HotplugEvent, 32)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, ErrClosed
	}
	t.hotplugSubs[ch] = struct{}{}
	t.mu.Unlock()

	go func() {
		<-ctx.Done()
		t.mu.Lock()
		delete(t.hotplugSubs, ch)
		t.mu.Unlock()
		close(ch)
	}()
	return ch, nil
}

// ListHIDDevices returns simulated external USB HID devices for the active scene.
func (t *SimTransport) ListHIDDevices() ([]ExternalHIDDevice, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	out := make([]ExternalHIDDevice, len(t.spec.hidDevs))
	copy(out, t.spec.hidDevs)
	return out, nil
}

// SetHIDShield toggles simulated EVIOCGRAB quarantine on external USB HID keyboards.
func (t *SimTransport) SetHIDShield(enabled bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrClosed
	}
	t.shieldEnabled = enabled
	t.applyShieldFlagLocked()
	return nil
}

// HIDShieldEnabled reports whether simulated HIDShield quarantine is active.
func (t *SimTransport) HIDShieldEnabled() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.shieldEnabled
}

// ReleaseAllHIDGrabs disables simulated HIDShield quarantine.
func (t *SimTransport) ReleaseAllHIDGrabs() error {
	return t.SetHIDShield(false)
}

// PollHIDEvents returns the next deterministic batch of simulated external USB HID events.
func (t *SimTransport) PollHIDEvents() ([]usbparse.HIDEvent, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	stream := t.spec.hidStream
	if len(stream) == 0 {
		return nil, nil
	}
	if t.hidCursor >= len(stream) {
		t.hidCursor = 0
	}
	end := min(t.hidCursor+simHIDPollBatch, len(stream))
	out := make([]usbparse.HIDEvent, end-t.hidCursor)
	copy(out, stream[t.hidCursor:end])
	t.hidCursor = end
	return out, nil
}

// ListMIDIDevices returns simulated USB MIDI devices for the active scene.
func (t *SimTransport) ListMIDIDevices() ([]MIDIDevice, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	out := make([]MIDIDevice, len(t.spec.midiDevs))
	copy(out, t.spec.midiDevs)
	return out, nil
}

// PollMIDIEvents parses the next batch of simulated raw MIDI bytes via usbparse.MIDIParser.
func (t *SimTransport) PollMIDIEvents() ([]usbparse.MIDIEvent, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	stream := t.spec.midiStream
	if len(stream) == 0 {
		return nil, nil
	}
	if t.midiCursor >= len(stream) {
		t.midiCursor = 0
	}
	end := min(t.midiCursor+simMIDIPollBatch, len(stream))
	var out []usbparse.MIDIEvent
	t.midiParser.FeedSlice(stream[t.midiCursor:end], func(ev usbparse.MIDIEvent) {
		ev.Summary = strings.Clone(ev.Summary)
		out = append(out, ev)
	})
	t.midiCursor = end
	return out, nil
}

// ReadPower returns the simulated BQ27220/VBUS power snapshot for the active scene.
func (t *SimTransport) ReadPower() (PowerSample, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return PowerSample{}, ErrClosed
	}
	return stampPowerSample(t.spec.power), nil
}

// Close releases simulated HIDShield grabs and marks the transport closed.
func (t *SimTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	t.shieldEnabled = false
	t.applyShieldFlagLocked()
	t.mu.Unlock()
	return nil
}
