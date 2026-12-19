package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"usb-studio/internal/config"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbengine"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbstore"
)

func newTestServer(t *testing.T, scene usbdrv.SimScene) (*Server, *usbengine.Engine) {
	t.Helper()
	tmp := t.TempDir()
	suite, err := usbml.LoadSuite(filepath.Join(tmp, "models"))
	if err != nil {
		t.Fatalf("LoadSuite: %v", err)
	}
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := config.DefaultSettings()
	cfg.MCPEnabled = true
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	tr := usbdrv.NewSimTransport(scene)
	eng, err := usbengine.New(usbengine.EngineConfig{
		Transport:    tr,
		Suite:        suite,
		Settings:     cfg,
		ConfigPath:   cfgPath,
		KnownStore:   usbstore.NewKnownUSBStore(filepath.Join(tmp, "known_usb.json")),
		CaptureStore: usbstore.NewStore(filepath.Join(tmp, "data")),
		SimMode:      true,
	})
	if err != nil {
		t.Fatalf("usbengine.New: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	return NewServer(eng, filepath.Join(tmp, "models")), eng
}

type rawRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func sendStdio(t *testing.T, srv *Server, lines ...string) []rawRPCResponse {
	t.Helper()
	in := strings.NewReader(strings.Join(lines, "\n") + "\n")
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), in, &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	var resps []rawRPCResponse
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r rawRPCResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		resps = append(resps, r)
	}
	return resps
}

func callToolJSON(t *testing.T, srv *Server, name string, args any) (map[string]any, bool, string) {
	t.Helper()
	params := map[string]any{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	reqBlob, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  params,
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	resps := sendStdio(t, srv, string(reqBlob))
	if len(resps) != 1 {
		t.Fatalf("tool %s: got %d responses, want 1", name, len(resps))
	}
	if resps[0].Error != nil {
		t.Fatalf("tool %s: unexpected RPC error: %+v", name, resps[0].Error)
	}
	var toolRes struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(resps[0].Result, &toolRes); err != nil {
		t.Fatalf("tool %s: unmarshal result: %v", name, err)
	}
	if len(toolRes.Content) == 0 {
		t.Fatalf("tool %s: empty content", name)
	}
	text := toolRes.Content[0].Text
	if toolRes.IsError {
		return nil, true, text
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("tool %s: unmarshal tool text JSON %q: %v", name, text, err)
	}
	return payload, false, text
}

func TestCheckOptIn(t *testing.T) {
	if err := CheckOptIn(false); !errors.Is(err, ErrMCPDisabled) {
		t.Fatalf("CheckOptIn(false) = %v, want ErrMCPDisabled", err)
	}
	if msg := CheckOptIn(false).Error(); !strings.Contains(msg, "Settings") {
		t.Fatalf("CheckOptIn(false) message %q missing Settings guidance", msg)
	}
	if err := CheckOptIn(true); err != nil {
		t.Fatalf("CheckOptIn(true) = %v, want nil", err)
	}
}

func TestHandshakeAndToolSchemaParity(t *testing.T) {
	srv, _ := newTestServer(t, usbdrv.SceneBadUSBDucky)
	resps := sendStdio(t, srv,
		"",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	)
	if len(resps) != 3 {
		t.Fatalf("got %d responses, want 3 (notification must produce none)", len(resps))
	}

	var initRes struct {
		ProtocolVersion string            `json:"protocolVersion"`
		ServerInfo      map[string]string `json:"serverInfo"`
	}
	if err := json.Unmarshal(resps[0].Result, &initRes); err != nil {
		t.Fatalf("unmarshal initialize: %v", err)
	}
	if initRes.ProtocolVersion != protocolVersion || initRes.ServerInfo["name"] != "usb-studio" {
		t.Fatalf("unexpected initialize result: %+v", initRes)
	}

	var listRes struct {
		Tools []ToolSchema `json:"tools"`
	}
	if err := json.Unmarshal(resps[2].Result, &listRes); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(listRes.Tools) != 24 {
		t.Fatalf("tools/list returned %d tools, want exactly 24", len(listRes.Tools))
	}

	seen := make(map[string]bool, 24)
	for _, ts := range listRes.Tools {
		if ts.Name == "" || ts.Description == "" {
			t.Fatalf("tool schema missing name or description: %+v", ts)
		}
		if seen[ts.Name] {
			t.Fatalf("duplicate tool schema: %s", ts.Name)
		}
		seen[ts.Name] = true
		if ts.InputSchema["type"] != "object" {
			t.Fatalf("tool %s inputSchema.type = %v, want object", ts.Name, ts.InputSchema["type"])
		}
		if _, ok := srv.handlers[ts.Name]; !ok {
			t.Fatalf("schema tool %s has no registered handler", ts.Name)
		}
	}
	if len(srv.handlers) != 24 {
		t.Fatalf("registered handlers = %d, want 24", len(srv.handlers))
	}
}

func TestAll24ToolsEndToEnd(t *testing.T) {
	srv, eng := newTestServer(t, usbdrv.SceneBadUSBDucky)

	// Group 1 & 2: Status, Advisor, ML, Events, Topology, Descriptors, BadUSB, Whitelist
	called := make(map[string]bool, 24)
	callOK := func(name string, args any) map[string]any {
		t.Helper()
		payload, isErr, text := callToolJSON(t, srv, name, args)
		if isErr {
			t.Fatalf("tool %s unexpectedly failed: %s", name, text)
		}
		called[name] = true
		return payload
	}

	status := callOK("usb_status", nil)
	if status["server"] != "usb-studio" {
		t.Fatalf("usb_status server = %v", status["server"])
	}
	adv := callOK("usb_advisor_diagnose", map[string]any{"focus": "topology"})
	if adv["focus"] != "topology" {
		t.Fatalf("advisor focus = %v", adv["focus"])
	}
	neural := callOK("usb_neural_suite", nil)
	if neural["model_count"].(float64) != 3 || neural["all_loaded"] != true {
		t.Fatalf("unexpected neural suite: %+v", neural)
	}
	callOK("usb_events_poll", map[string]any{"after_seq": 0, "limit": 20})
	callOK("usb_host_state", nil)
	scan := callOK("usb_scan_devices", nil)
	if scan["count"].(float64) < 1 {
		t.Fatalf("expected BadUSB device in scan: %+v", scan)
	}
	tree := callOK("usb_descriptor_tree", map[string]any{"bus_id": "1-1"})
	if tree["bus_id"] != "1-1" {
		t.Fatalf("descriptor tree bus_id = %v", tree["bus_id"])
	}
	callOK("usb_descriptor_tree", nil) // omitted defaults to first device
	callOK("usb_badusb_audit", map[string]any{"bus_id": "1-1"})
	callOK("usb_badusb_audit", nil)

	callOK("usb_whitelist_manage", map[string]any{"action": "list"})
	callOK("usb_whitelist_manage", map[string]any{"action": "trust", "bus_id": "1-1", "label": "Bench Key"})
	wl := callOK("usb_whitelist_manage", map[string]any{"action": "list"})
	if wl["count"].(float64) != 1 {
		t.Fatalf("whitelist count = %v, want 1", wl["count"])
	}
	devs := wl["devices"].([]any)
	key := devs[0].(map[string]any)["key"].(string)
	callOK("usb_whitelist_manage", map[string]any{"action": "remove", "id": key})
	callOK("usb_whitelist_manage", map[string]any{"action": "trust", "bus_id": "1-1"})
	callOK("usb_whitelist_manage", map[string]any{"action": "clear", "confirm": true})

	// Group 3: HID Shield, Sniffer, Burst Analyze & MIDI
	callOK("usb_hid_devices", nil)
	sh := callOK("usb_hid_shield_set", map[string]any{"enabled": false})
	if sh["shield_enabled"] != false {
		t.Fatalf("expected shield_enabled=false")
	}
	sh = callOK("usb_hid_shield_set", map[string]any{"enabled": true})
	if sh["shield_enabled"] != true {
		t.Fatalf("expected shield_enabled=true")
	}
	callOK("usb_hid_burst_analyze", nil)
	callOK("usb_hid_sniffer_read", map[string]any{"clear": true})

	if err := eng.SetSimScene(usbdrv.SceneBenignMouseMIDI); err != nil {
		t.Fatalf("SetSimScene benign: %v", err)
	}
	callOK("usb_midi_read", map[string]any{"clear": true})

	// Group 4: Power, Tare, Cable Test, Black-Box
	callOK("usb_power_status", nil)
	callOK("usb_power_tare", nil)
	callOK("usb_cable_test", nil)
	callOK("usb_blackbox_control", map[string]any{"action": "status"})
	callOK("usb_blackbox_control", map[string]any{"action": "disarm"})
	callOK("usb_blackbox_control", map[string]any{"action": "arm"})
	callOK("usb_blackbox_control", map[string]any{"action": "dump"})
	callOK("usb_blackbox_control", map[string]any{"action": "clear"})

	// Group 5: Storage X-Ray, Fake-Flash & Captures
	if err := eng.SetSimScene(usbdrv.SceneFakeAliExpressFlash); err != nil {
		t.Fatalf("SetSimScene fake_flash: %v", err)
	}
	st := callOK("usb_storage_list", nil)
	if st["count"].(float64) < 1 {
		t.Fatalf("expected simulated storage device")
	}
	callOK("usb_storage_inspect_fs", map[string]any{"device": "sda"})
	callOK("usb_storage_risk_scan", nil)
	ft := callOK("usb_storage_fake_test", map[string]any{"size_mb": 999, "confirm_storage": true})
	if ft["clamped_size_mb"].(float64) != 256 {
		t.Fatalf("expected clamped_size_mb=256, got %v", ft["clamped_size_mb"])
	}
	ftSmall := callOK("usb_storage_fake_test", map[string]any{"size_mb": 0, "confirm_storage": true})
	if ftSmall["clamped_size_mb"].(float64) != 16 {
		t.Fatalf("expected default clamped_size_mb=16, got %v", ftSmall["clamped_size_mb"])
	}

	callOK("usb_export_report", map[string]any{"format": "csv", "name": "audit_csv"})
	exp := callOK("usb_export_report", map[string]any{"format": "json", "name": "audit_snap"})
	if !strings.HasSuffix(exp["path"].(string), "audit_snap.usbjson") {
		t.Fatalf("unexpected export path: %v", exp["path"])
	}
	callOK("usb_captures_manage", map[string]any{"action": "list"})
	callOK("usb_captures_manage", map[string]any{"action": "load", "name": "audit_snap.usbjson"})
	callOK("usb_captures_manage", map[string]any{"action": "delete", "name": "audit_snap.usbjson", "confirm": true})

	if len(called) != 24 {
		t.Fatalf("exercised %d unique tools, want all 24", len(called))
	}
}

func TestSafetyGuardsAndAdversarialErrors(t *testing.T) {
	srv, _ := newTestServer(t, usbdrv.SceneFakeAliExpressFlash)

	// Guard tests: MUST reject destructive / write operations without explicit confirmation.
	cases := []struct {
		name      string
		tool      string
		args      any
		wantInErr string
	}{
		{"fake_test_without_confirm", "usb_storage_fake_test", map[string]any{"size_mb": 16}, "confirm_storage"},
		{"whitelist_clear_without_confirm", "usb_whitelist_manage", map[string]any{"action": "clear"}, "confirm=true"},
		{"captures_delete_without_confirm", "usb_captures_manage", map[string]any{"action": "delete", "name": "a.usbjson"}, "confirm=true"},
		{"captures_load_path_traversal", "usb_captures_manage", map[string]any{"action": "load", "name": "../etc/passwd"}, "invalid"},
		{"captures_delete_path_traversal", "usb_captures_manage", map[string]any{"action": "delete", "name": "../../x", "confirm": true}, "invalid"},
		{"export_path_traversal", "usb_export_report", map[string]any{"format": "json", "name": "../escape"}, "invalid"},
		{"export_bad_format", "usb_export_report", map[string]any{"format": "xml"}, "invalid export format"},
		{"hid_shield_missing_enabled", "usb_hid_shield_set", map[string]any{}, "enabled is required"},
		{"advisor_bad_focus", "usb_advisor_diagnose", map[string]any{"focus": "bogus"}, "unsupported focus"},
		{"events_negative_limit", "usb_events_poll", map[string]any{"limit": -5}, "limit"},
		{"descriptor_unknown_bus_id", "usb_descriptor_tree", map[string]any{"bus_id": "9-9"}, "not found"},
		{"audit_unknown_bus_id", "usb_badusb_audit", map[string]any{"bus_id": "9-9"}, "not found"},
		{"whitelist_trust_empty_bus_id", "usb_whitelist_manage", map[string]any{"action": "trust"}, "bus_id is required"},
		{"whitelist_remove_empty_id", "usb_whitelist_manage", map[string]any{"action": "remove"}, "id is required"},
		{"whitelist_bad_action", "usb_whitelist_manage", map[string]any{"action": "nuke"}, "unsupported action"},
		{"blackbox_bad_action", "usb_blackbox_control", map[string]any{"action": "explode"}, "invalid black-box action"},
		{"captures_load_empty_name", "usb_captures_manage", map[string]any{"action": "load"}, "name is required"},
		{"captures_delete_empty_name", "usb_captures_manage", map[string]any{"action": "delete", "confirm": true}, "name is required"},
		{"captures_bad_action", "usb_captures_manage", map[string]any{"action": "wipe"}, "unsupported action"},
		{"invalid_args_type", "usb_events_poll", "not-an-object", "invalid arguments"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, isErr, text := callToolJSON(t, srv, tc.tool, tc.args)
			if !isErr {
				t.Fatalf("tool %s unexpectedly succeeded: %s", tc.tool, text)
			}
			if !strings.Contains(strings.ToLower(text), strings.ToLower(tc.wantInErr)) {
				t.Fatalf("tool %s error %q does not contain %q", tc.tool, text, tc.wantInErr)
			}
		})
	}
}

func TestRPCProtocolErrorsAndNilEngine(t *testing.T) {
	srv, _ := newTestServer(t, usbdrv.SceneADBDeviceMode)

	resps := sendStdio(t, srv,
		`{not valid json`,
		`{"jsonrpc":"2.0","id":1,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":"bad"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"usb_nonexistent"}}`,
	)
	wantCodes := []int{-32700, -32601, -32602, -32601}
	if len(resps) != len(wantCodes) {
		t.Fatalf("got %d responses, want %d", len(resps), len(wantCodes))
	}
	for i, code := range wantCodes {
		if resps[i].Error == nil || resps[i].Error.Code != code {
			t.Fatalf("resp[%d] error = %+v, want code %d", i, resps[i].Error, code)
		}
	}

	// ADB scene has zero devices: usb_descriptor_tree with omitted bus_id returns ErrDeviceNotFound.
	_, isErr, text := callToolJSON(t, srv, "usb_descriptor_tree", nil)
	if !isErr || !strings.Contains(text, "not found") {
		t.Fatalf("expected device not found in ADB scene, got isErr=%v text=%q", isErr, text)
	}

	// Nil engine returns tool error rather than panicking.
	nilSrv := NewServer(nil, "")
	_, isErr, text = callToolJSON(t, nilSrv, "usb_status", nil)
	if !isErr || !strings.Contains(text, "unavailable") {
		t.Fatalf("nil engine: got isErr=%v text=%q", isErr, text)
	}

	// Cancelled context exits ServeStdio cleanly without error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	if err := srv.ServeStdio(ctx, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &out); err != nil {
		t.Fatalf("cancelled ServeStdio: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("cancelled ServeStdio wrote unexpected output: %q", out.String())
	}
}

func TestServeStdioConcurrentRaceSafety(t *testing.T) {
	srv, _ := newTestServer(t, usbdrv.SceneBadUSBDucky)

	var wg sync.WaitGroup
	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"usb_status"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"usb_scan_devices"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"usb_hid_burst_analyze"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"usb_power_status"}}`,
	}
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			in := strings.NewReader(strings.Join(reqs, "\n") + "\n")
			var out bytes.Buffer
			if err := srv.ServeStdio(context.Background(), in, &out); err != nil {
				t.Errorf("worker %d ServeStdio: %v", idx, err)
			}
			if got := len(strings.Split(strings.TrimSpace(out.String()), "\n")); got != len(reqs) {
				t.Errorf("worker %d got %d lines, want %d", idx, got, len(reqs))
			}
		}(i)
	}
	wg.Wait()
}
