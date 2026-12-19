package usbengine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"usb-studio/internal/usbstore"
)

func (e *Engine) launchWorkers(ctx context.Context) {
	e.runtime.wg.Add(3)
	go e.runTopologyWorker(ctx)
	go e.runPowerWorker(ctx)
	go e.runHIDMIDIWorker(ctx)
}

func (e *Engine) runTopologyWorker(ctx context.Context) {
	defer e.runtime.wg.Done()

	e.hwMu.Lock()
	hotplugCh, err := e.deps.tr.WatchHotplug(ctx)
	e.hwMu.Unlock()
	if err != nil {
		hotplugCh = nil
	}

	ticker := time.NewTicker(defaultTopoInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-hotplugCh:
			if !ok {
				hotplugCh = nil
				continue
			}
			_, _ = e.ScanNow(ctx)
			_, _ = e.RefreshStorage(ctx)
		case <-ticker.C:
			_, _ = e.ScanNow(ctx)
		}
	}
}

func (e *Engine) runPowerWorker(ctx context.Context) {
	defer e.runtime.wg.Done()

	interval := e.deps.pollInterval
	if interval <= 0 {
		interval = defaultPowerInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			e.samplePowerOnce(now.UTC())
		}
	}
}

func (e *Engine) runHIDMIDIWorker(ctx context.Context) {
	defer e.runtime.wg.Done()

	ticker := time.NewTicker(defaultHIDMIDIInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if !e.shouldPollHIDMIDI() {
				continue
			}
			e.pollHIDOnce(now.UTC())
			e.pollMIDIOnce(now.UTC())
		}
	}
}

func (e *Engine) shouldPollHIDMIDI() bool {
	if e.deps.simMode {
		return true
	}
	e.mu.Lock()
	hasActive := len(e.state.hid.snap.Devices) > 0 || len(e.state.midi.snap.Devices) > 0
	e.mu.Unlock()
	return hasActive
}

func (e *Engine) publishAndMaybeDump(ev USBEvent, now time.Time) USBEvent {
	published := e.deps.events.Publish(ev)
	if !IsBlackBoxTriggerEvent(published.Type) {
		return published
	}
	if !e.shouldAutoDumpBlackBox(published.Type, now) {
		return published
	}
	_, _ = e.dumpBlackBox(string(published.Type), published.Summary, now)
	return published
}

func (e *Engine) shouldAutoDumpBlackBox(t EventType, now time.Time) bool {
	if e.deps.captures == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.state.bb.snap.Armed || !e.state.bb.snap.AutoSave {
		return false
	}
	if last, ok := e.state.bb.lastDumpByType[t]; ok && now.Sub(last) < blackBoxCooldown {
		return false
	}
	e.state.bb.lastDumpByType[t] = now
	return true
}

func (e *Engine) dumpBlackBox(trigger, summary string, now time.Time) (string, error) {
	if e.deps.captures == nil {
		return "", ErrNoStore
	}
	frames := e.state.power.ring.Snapshot()
	payload, err := json.Marshal(map[string]any{
		"trigger": trigger,
		"summary": summary,
		"frames":  frames,
	})
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s%s_%03d%s", usbstore.BlackBoxPrefix, now.UTC().Format("20060102_150405"), now.Nanosecond()/1e6, usbstore.CaptureExt)
	rec, err := e.deps.captures.SaveCapture(usbstore.CaptureRecord{
		Name:      name,
		Kind:      usbstore.KindBlackBox,
		CreatedAt: now.UTC().Format(time.RFC3339),
		Scene:     e.deps.tr.SceneName(),
		Summary:   fmt.Sprintf("Black-Box (%s): %s", trigger, summary),
		Payload:   payload,
	})
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	e.state.bb.snap.DumpCount++
	e.state.bb.snap.LastDumpFile = rec.Name
	e.mu.Unlock()

	e.deps.events.Publish(USBEvent{
		Type:    EventBlackBoxSaved,
		Summary: fmt.Sprintf("Saved Black-Box %s (%s)", rec.Name, trigger),
		Details: map[string]any{"file": rec.Name, "trigger": trigger, "frames": len(frames)},
	})
	return rec.Name, nil
}

func appendBoundedF64(dst []float64, v float64, capLen int) []float64 {
	dst = append(dst, v)
	if len(dst) > capLen {
		dst = dst[len(dst)-capLen:]
	}
	return dst
}

func normalizeBusID(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
