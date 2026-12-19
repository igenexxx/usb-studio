package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"usb-studio/internal/config"
	"usb-studio/internal/usbengine"
)

func (s *Server) registerPowerStorageTools() {
	s.handlers["usb_power_status"] = s.toolPowerStatus
	s.handlers["usb_power_tare"] = s.toolPowerTare
	s.handlers["usb_cable_test"] = s.toolCableTest
	s.handlers["usb_blackbox_control"] = s.toolBlackBoxControl
	s.handlers["usb_storage_list"] = s.toolStorageList
	s.handlers["usb_storage_inspect_fs"] = s.toolStorageInspectFS
	s.handlers["usb_storage_risk_scan"] = s.toolStorageRiskScan
	s.handlers["usb_storage_fake_test"] = s.toolStorageFakeTest
	s.handlers["usb_export_report"] = s.toolExportReport
	s.handlers["usb_captures_manage"] = s.toolCapturesManage
}

func (s *Server) toolPowerStatus(ctx context.Context, _ json.RawMessage) (any, error) {
	snap := s.engine.Snapshot()
	p := snap.Power
	if len(p.HistoryMV) == 0 {
		p = s.engine.RunCableTest(ctx)
	}
	return map[string]any{
		"sample":           p.Sample,
		"tare_baseline_ma": p.TareBaselineMA,
		"tare_baseline_mv": p.TareBaselineMV,
		"delta_ma":         p.DeltaMA,
		"delta_mv":         p.DeltaMV,
		"peak_inrush_ma":   p.PeakInrushMA,
		"declared_max_ma":  p.DeclaredMaxMA,
		"cable_verdict":    p.CableVerdict,
		"cable_summary":    p.CableSummary,
		"power_ml":         p.PowerML,
		"history_count":    len(p.HistoryMV),
	}, nil
}

func (s *Server) toolPowerTare(_ context.Context, _ json.RawMessage) (any, error) {
	s.engine.TarePower()
	p := s.engine.Snapshot().Power
	return map[string]any{
		"tared":            true,
		"tare_baseline_ma": p.TareBaselineMA,
		"tare_baseline_mv": p.TareBaselineMV,
		"sample":           p.Sample,
	}, nil
}

func (s *Server) toolCableTest(ctx context.Context, _ json.RawMessage) (any, error) {
	p := s.engine.RunCableTest(ctx)
	return map[string]any{
		"cable_verdict":   p.CableVerdict,
		"cable_summary":   p.CableSummary,
		"delta_ma":        p.DeltaMA,
		"delta_mv":        p.DeltaMV,
		"declared_max_ma": p.DeclaredMaxMA,
		"sample":          p.Sample,
		"power_ml":        p.PowerML,
	}, nil
}

func (s *Server) toolBlackBoxControl(_ context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Action string `json:"action"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	action := normalizeAction(args.Action, "status")
	switch action {
	case "status":
		return map[string]any{"action": "status", "blackbox": s.engine.Snapshot().BlackBox}, nil
	case "arm", "disarm", "dump", "clear":
		bb, err := s.engine.ControlBlackBox(action)
		if err != nil {
			return nil, err
		}
		return map[string]any{"action": action, "blackbox": bb}, nil
	default:
		return nil, fmt.Errorf("%w: %q (expected status | arm | disarm | dump | clear)", usbengine.ErrInvalidBlackBoxAction, args.Action)
	}
}

func (s *Server) toolStorageList(ctx context.Context, _ json.RawMessage) (any, error) {
	devs, err := s.engine.RefreshStorage(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"count":   len(devs),
		"devices": nonNilSlice(devs),
	}, nil
}

func (s *Server) toolStorageInspectFS(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Device string `json:"device"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	rep, err := s.engine.InspectStorageFS(ctx, args.Device)
	if err != nil {
		return nil, err
	}
	return map[string]any{"report": rep}, nil
}

func (s *Server) toolStorageRiskScan(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Target string `json:"target"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	rep, err := s.engine.ScanStorageRisk(ctx, args.Target)
	if err != nil {
		return nil, err
	}
	return map[string]any{"report": rep}, nil
}

func (s *Server) toolStorageFakeTest(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Target         string `json:"target"`
		SizeMB         int    `json:"size_mb"`
		ConfirmStorage bool   `json:"confirm_storage"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if !args.ConfirmStorage {
		return nil, fmt.Errorf("%w: confirm_storage=true is required to run flash honesty probe", usbengine.ErrConfirmRequired)
	}
	sizeMB := args.SizeMB
	if sizeMB <= 0 {
		sizeMB = s.engine.Snapshot().Settings.DefaultProbeSizeMB
	}
	clamped := config.ClampProbeSizeMB(sizeMB)
	rep, err := s.engine.RunFakeFlashTest(ctx, args.Target, clamped, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"clamped_size_mb": clamped,
		"report":          rep,
	}, nil
}

func (s *Server) toolExportReport(_ context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Format string `json:"format"`
		Name   string `json:"name"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	format := normalizeAction(args.Format, "json")
	path, err := s.engine.ExportReport(format, args.Name)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"format": format,
		"path":   path,
	}, nil
}

func (s *Server) toolCapturesManage(_ context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Action  string `json:"action"`
		Name    string `json:"name"`
		Confirm bool   `json:"confirm"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	switch normalizeAction(args.Action, "list") {
	case "list":
		files, err := s.engine.ListCaptures()
		if err != nil {
			return nil, err
		}
		files = nonNilSlice(files)
		return map[string]any{"action": "list", "count": len(files), "files": files}, nil
	case "load":
		return s.capturesLoad(args.Name)
	case "delete":
		return s.capturesDelete(args.Name, args.Confirm)
	default:
		return nil, fmt.Errorf("unsupported action %q: expected list | load | delete", args.Action)
	}
}

func (s *Server) capturesLoad(name string) (any, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("name is required when action=load")
	}
	rec, err := s.engine.LoadCapture(name)
	if err != nil {
		return nil, err
	}
	return map[string]any{"action": "load", "capture": rec}, nil
}

func (s *Server) capturesDelete(name string, confirm bool) (any, error) {
	if !confirm {
		return nil, fmt.Errorf("%w: confirm=true is required to delete capture files", usbengine.ErrConfirmRequired)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("name is required when action=delete")
	}
	if err := s.engine.DeleteCapture(name, true); err != nil {
		return nil, err
	}
	return map[string]any{"action": "delete", "name": name, "deleted": true}, nil
}
