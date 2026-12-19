package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"usb-studio/internal/config"
	"usb-studio/internal/mcpserver"
	"usb-studio/internal/usbengine"
)

func TestRunProbeSimMode(t *testing.T) {
	tmp := t.TempDir()
	var stdout bytes.Buffer
	err := Run(context.Background(), Options{
		SimMode:          true,
		SimScene:         "badusb",
		ProbeMode:        true,
		ConfigPath:       filepath.Join(tmp, "config.json"),
		DataDir:          filepath.Join(tmp, "data"),
		ModelOverrideDir: filepath.Join(tmp, "models"),
		Stdout:           &stdout,
	})
	if err != nil {
		t.Fatalf("Run --probe --sim: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("decode probe JSON: %v\nraw: %s", err, stdout.String())
	}
	requiredKeys := []string{
		"sim_mode", "host_mode", "udc_state", "bq27220_ok", "m5ioe1_ok",
		"hidraw_ok", "midi_ok", "device_count", "hid_shield_enabled",
		"mcp_enabled", "models_loaded", "models", "home_verdict",
	}
	for _, k := range requiredKeys {
		if _, ok := got[k]; !ok {
			t.Errorf("probe JSON missing required key %q", k)
		}
	}
	if got["sim_mode"] != true || got["host_mode"] != "HOST" {
		t.Fatalf("unexpected probe mode fields: sim_mode=%v host_mode=%v", got["sim_mode"], got["host_mode"])
	}
	if got["hid_shield_enabled"] != true || got["mcp_enabled"] != false {
		t.Fatalf("unexpected default safety flags: shield=%v mcp=%v", got["hid_shield_enabled"], got["mcp_enabled"])
	}
	if got["models_loaded"] != true || len(got["models"].([]any)) != 3 {
		t.Fatalf("expected 3 loaded .czml models, got loaded=%v models=%v", got["models_loaded"], got["models"])
	}
}

func TestRunMCPDefaultDeny(t *testing.T) {
	tmp := t.TempDir()
	var stdout bytes.Buffer
	err := Run(context.Background(), Options{
		SimMode:          true,
		MCPMode:          true,
		ConfigPath:       filepath.Join(tmp, "config.json"),
		DataDir:          filepath.Join(tmp, "data"),
		ModelOverrideDir: filepath.Join(tmp, "models"),
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
	})
	if !errors.Is(err, mcpserver.ErrMCPDisabled) {
		t.Fatalf("Run --mcp with default config = %v, want mcpserver.ErrMCPDisabled", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("default-deny --mcp wrote unexpected stdout: %q", stdout.String())
	}
}

func TestRunMCPEnabledRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := config.DefaultSettings()
	cfg.MCPEnabled = true
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"usb_status"}}`,
	}, "\n") + "\n"

	var stdout bytes.Buffer
	err := Run(context.Background(), Options{
		SimMode:          true,
		SimScene:         "benign",
		MCPMode:          true,
		ConfigPath:       cfgPath,
		DataDir:          filepath.Join(tmp, "data"),
		ModelOverrideDir: filepath.Join(tmp, "models"),
		Stdin:            strings.NewReader(reqs),
		Stdout:           &stdout,
	})
	if err != nil {
		t.Fatalf("Run --mcp enabled: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d JSON-RPC lines, want 3:\n%s", len(lines), stdout.String())
	}

	var listResp struct {
		Result struct {
			Tools []mcpserver.ToolSchema `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(listResp.Result.Tools) != 24 {
		t.Fatalf("tools/list count = %d, want 24", len(listResp.Result.Tools))
	}

	var statusResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &statusResp); err != nil {
		t.Fatalf("decode usb_status: %v", err)
	}
	if statusResp.Result.IsError || len(statusResp.Result.Content) == 0 {
		t.Fatalf("usb_status failed: %+v", statusResp.Result)
	}
	if !strings.Contains(statusResp.Result.Content[0].Text, `"server": "usb-studio"`) {
		t.Fatalf("unexpected usb_status body: %s", statusResp.Result.Content[0].Text)
	}
}

func TestRunInvalidSceneRejected(t *testing.T) {
	tmp := t.TempDir()
	var stdout bytes.Buffer
	err := Run(context.Background(), Options{
		SimMode:          true,
		SimScene:         "not_a_real_scene",
		ProbeMode:        true,
		ConfigPath:       filepath.Join(tmp, "config.json"),
		DataDir:          filepath.Join(tmp, "data"),
		ModelOverrideDir: filepath.Join(tmp, "models"),
		Stdout:           &stdout,
	})
	if !errors.Is(err, usbengine.ErrInvalidScene) {
		t.Fatalf("Run with invalid scene = %v, want ErrInvalidScene", err)
	}
}
