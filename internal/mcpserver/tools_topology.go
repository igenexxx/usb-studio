package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"usb-studio/internal/usbengine"
)

func (s *Server) registerTopologyTools() {
	s.handlers["usb_status"] = s.toolStatus
	s.handlers["usb_advisor_diagnose"] = s.toolAdvisorDiagnose
	s.handlers["usb_neural_suite"] = s.toolNeuralSuite
	s.handlers["usb_events_poll"] = s.toolEventsPoll
	s.handlers["usb_host_state"] = s.toolHostState
	s.handlers["usb_scan_devices"] = s.toolScanDevices
	s.handlers["usb_descriptor_tree"] = s.toolDescriptorTree
	s.handlers["usb_badusb_audit"] = s.toolBadUSBAudit
	s.handlers["usb_whitelist_manage"] = s.toolWhitelistManage
}

func (s *Server) toolStatus(ctx context.Context, _ json.RawMessage) (any, error) {
	snap := s.ensureScanned(ctx)
	return map[string]any{
		"server":             serverName,
		"version":            serverVersion,
		"sim_mode":           snap.SimMode,
		"sim_scene":          snap.SimScene,
		"probe":              snap.Probe,
		"home":               snap.Home,
		"host_state":         snap.Topology.HostState,
		"device_count":       len(snap.Topology.Devices),
		"hid_shield_enabled": snap.HID.ShieldEnabled,
		"cable_verdict":      snap.Power.CableVerdict,
		"neural":             snap.Neural,
		"advisor":            snap.Advisor,
		"blackbox":           snap.BlackBox,
		"known_count":        snap.KnownCount,
		"saved_count":        snap.SavedCount,
		"settings":           snap.Settings,
		"latest_event_seq":   s.engine.Events().LatestSeq(),
	}, nil
}

func (s *Server) toolAdvisorDiagnose(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Focus string `json:"focus"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	focus := normalizeAction(args.Focus, "all")
	if !isValidAdvisorFocus(focus) {
		return nil, fmt.Errorf("unsupported focus %q: expected all | home | topology | hid | power | storage", args.Focus)
	}
	snap := s.ensureScanned(ctx)
	findings := filterAdvisorFindings(snap.Advisor.Findings, focus)
	return map[string]any{
		"focus":         focus,
		"headline":      snap.Advisor.Headline,
		"finding_count": len(findings),
		"findings":      findings,
		"home":          snap.Home,
	}, nil
}

func isValidAdvisorFocus(focus string) bool {
	switch focus {
	case "all", "home", "topology", "hid", "power", "storage":
		return true
	default:
		return false
	}
}

func filterAdvisorFindings(in []usbengine.AdvisorFinding, focus string) []usbengine.AdvisorFinding {
	if focus == "all" {
		return nonNilSlice(in)
	}
	out := make([]usbengine.AdvisorFinding, 0, len(in))
	for _, f := range in {
		if strings.EqualFold(f.TargetTab, focus) {
			out = append(out, f)
		}
	}
	return out
}

func (s *Server) toolNeuralSuite(_ context.Context, _ json.RawMessage) (any, error) {
	snap := s.engine.Snapshot()
	models := nonNilSlice(snap.Neural.Models)
	totalBytes := 0
	domains := make([]uint16, 0, len(models))
	for _, m := range models {
		totalBytes += m.ByteSize
		domains = append(domains, m.Domain)
	}
	return map[string]any{
		"all_loaded":      snap.Neural.AllLoaded,
		"model_count":     len(models),
		"total_byte_size": totalBytes,
		"override_dir":    s.overrideDir,
		"domains":         domains,
		"threat_net":      snap.Neural.ThreatNet,
		"hid_burst_net":   snap.Neural.HIDBurstNet,
		"power_ae":        snap.Neural.PowerAE,
		"models":          models,
	}, nil
}

func (s *Server) toolEventsPoll(_ context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		AfterSeq uint64 `json:"after_seq"`
		Limit    int    `json:"limit"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.Limit < 0 {
		return nil, errors.New("limit must be >= 0")
	}
	events, nextSeq := s.engine.PollEvents(args.AfterSeq, args.Limit)
	events = nonNilSlice(events)
	return map[string]any{
		"after_seq":  args.AfterSeq,
		"next_seq":   nextSeq,
		"latest_seq": s.engine.Events().LatestSeq(),
		"count":      len(events),
		"events":     events,
	}, nil
}

func (s *Server) toolHostState(ctx context.Context, _ json.RawMessage) (any, error) {
	snap := s.ensureScanned(ctx)
	return map[string]any{
		"sim_mode":   snap.SimMode,
		"sim_scene":  snap.SimScene,
		"host_state": snap.Topology.HostState,
		"probe":      snap.Probe,
	}, nil
}

func (s *Server) toolScanDevices(ctx context.Context, _ json.RawMessage) (any, error) {
	devs, err := s.engine.ScanNow(ctx)
	if err != nil {
		return nil, err
	}
	snap := s.engine.Snapshot()
	return map[string]any{
		"host_state": snap.Topology.HostState,
		"count":      len(devs),
		"devices":    nonNilSlice(devs),
		"home":       snap.Home,
	}, nil
}

func (s *Server) toolDescriptorTree(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		BusID string `json:"bus_id"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	snap := s.ensureScanned(ctx)
	busID := strings.TrimSpace(args.BusID)
	if busID == "" && len(snap.Topology.Devices) > 0 {
		busID = snap.Topology.Devices[0].Node.SysName
	}
	if busID == "" {
		return nil, usbengine.ErrDeviceNotFound
	}
	node, ok := s.engine.DescriptorTreeByBusID(busID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", usbengine.ErrDeviceNotFound, busID)
	}
	return map[string]any{
		"bus_id":      node.SysName,
		"vid_pid":     fmt.Sprintf("%04x:%04x", node.VID, node.PID),
		"node":        node,
		"descriptors": node.Descriptors,
	}, nil
}

func (s *Server) toolBadUSBAudit(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		BusID string `json:"bus_id"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	snap := s.ensureScanned(ctx)
	busID := strings.TrimSpace(args.BusID)
	if busID == "" {
		return map[string]any{
			"count":       len(snap.Topology.Devices),
			"worst_grade": snap.Home.WorstGrade,
			"devices":     nonNilSlice(snap.Topology.Devices),
			"home":        snap.Home,
		}, nil
	}
	dev, ok := s.engine.AuditDeviceByBusID(busID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", usbengine.ErrDeviceNotFound, busID)
	}
	return map[string]any{
		"bus_id":  dev.Node.SysName,
		"vid_pid": fmt.Sprintf("%04x:%04x", dev.Node.VID, dev.Node.PID),
		"device":  dev,
	}, nil
}

func (s *Server) toolWhitelistManage(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Action  string `json:"action"`
		BusID   string `json:"bus_id"`
		Label   string `json:"label"`
		ID      string `json:"id"`
		Confirm bool   `json:"confirm"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	switch normalizeAction(args.Action, "list") {
	case "list":
		devs := nonNilSlice(s.engine.ListTrustedDevices())
		return map[string]any{"action": "list", "count": len(devs), "devices": devs}, nil
	case "trust":
		return s.whitelistTrust(ctx, args.BusID, args.Label)
	case "remove":
		return s.whitelistRemove(args.ID)
	case "clear":
		return s.whitelistClear(args.Confirm)
	default:
		return nil, fmt.Errorf("unsupported action %q: expected list | trust | remove | clear", args.Action)
	}
}

func (s *Server) whitelistTrust(ctx context.Context, busID, label string) (any, error) {
	busID = strings.TrimSpace(busID)
	if busID == "" {
		return nil, errors.New("bus_id is required when action=trust")
	}
	s.ensureScanned(ctx)
	if err := s.engine.TrustDevice(busID, label); err != nil {
		return nil, err
	}
	devs := nonNilSlice(s.engine.ListTrustedDevices())
	return map[string]any{"action": "trust", "bus_id": busID, "trusted": true, "count": len(devs)}, nil
}

func (s *Server) whitelistRemove(id string) (any, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("id is required when action=remove")
	}
	if err := s.engine.RemoveTrustedDevice(id); err != nil {
		return nil, err
	}
	devs := nonNilSlice(s.engine.ListTrustedDevices())
	return map[string]any{"action": "remove", "id": id, "removed": true, "count": len(devs)}, nil
}

func (s *Server) whitelistClear(confirm bool) (any, error) {
	if !confirm {
		return nil, fmt.Errorf("%w: confirm=true is required to clear trusted USB whitelist", usbengine.ErrConfirmRequired)
	}
	if err := s.engine.ClearTrustedDevices(true); err != nil {
		return nil, err
	}
	return map[string]any{"action": "clear", "cleared": true, "count": 0}, nil
}
