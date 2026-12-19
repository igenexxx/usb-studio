package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
)

func (s *Server) registerHIDMIDITools() {
	s.handlers["usb_hid_devices"] = s.toolHIDDevices
	s.handlers["usb_hid_shield_set"] = s.toolHIDShieldSet
	s.handlers["usb_hid_sniffer_read"] = s.toolHIDSnifferRead
	s.handlers["usb_hid_burst_analyze"] = s.toolHIDBurstAnalyze
	s.handlers["usb_midi_read"] = s.toolMIDIRead
}

func (s *Server) toolHIDDevices(ctx context.Context, _ json.RawMessage) (any, error) {
	snap := s.ensureScanned(ctx)
	devs := nonNilSlice(snap.HID.Devices)
	return map[string]any{
		"shield_enabled": snap.HID.ShieldEnabled,
		"count":          len(devs),
		"devices":        devs,
	}, nil
}

func (s *Server) toolHIDShieldSet(_ context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Enabled *bool `json:"enabled"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.Enabled == nil {
		return nil, errors.New("enabled is required (boolean)")
	}
	if err := s.engine.SetHIDShield(*args.Enabled); err != nil {
		return nil, err
	}
	snap := s.engine.Snapshot()
	return map[string]any{
		"shield_enabled": snap.HID.ShieldEnabled,
		"devices":        nonNilSlice(snap.HID.Devices),
	}, nil
}

func (s *Server) toolHIDSnifferRead(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Clear bool `json:"clear"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	s.ensureScanned(ctx)
	snap := s.engine.Snapshot()
	if snap.HID.Burst.EventCount == 0 {
		s.engine.AnalyzeHIDBurst()
		snap = s.engine.Snapshot()
	}
	out := map[string]any{
		"shield_enabled":    snap.HID.ShieldEnabled,
		"blocked_key_count": snap.HID.BlockedKeyCount,
		"recent_keys":       snap.HID.RecentKeys,
		"event_count":       len(snap.HID.Events),
		"events":            nonNilSlice(snap.HID.Events),
		"burst":             snap.HID.Burst,
		"burst_ml":          snap.HID.BurstML,
		"cleared":           args.Clear,
	}
	if args.Clear {
		s.engine.ClearHIDBuffer()
	}
	return out, nil
}

func (s *Server) toolHIDBurstAnalyze(ctx context.Context, _ json.RawMessage) (any, error) {
	s.ensureScanned(ctx)
	burst, ml := s.engine.AnalyzeHIDBurst()
	snap := s.engine.Snapshot()
	return map[string]any{
		"shield_enabled":    snap.HID.ShieldEnabled,
		"blocked_key_count": snap.HID.BlockedKeyCount,
		"recent_keys":       snap.HID.RecentKeys,
		"burst":             burst,
		"burst_ml":          ml,
	}, nil
}

func (s *Server) toolMIDIRead(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Clear bool `json:"clear"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	snap := s.ensureScanned(ctx)
	out := map[string]any{
		"device_count": len(snap.MIDI.Devices),
		"devices":      nonNilSlice(snap.MIDI.Devices),
		"event_count":  len(snap.MIDI.Events),
		"events":       nonNilSlice(snap.MIDI.Events),
		"bpm":          snap.MIDI.BPM,
		"last_note":    snap.MIDI.LastNote,
		"serial_ports": nonNilSlice(snap.MIDI.SerialPorts),
		"cleared":      args.Clear,
	}
	if args.Clear {
		s.engine.ClearMIDIBuffer()
	}
	return out, nil
}
