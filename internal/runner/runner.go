package runner

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"usb-studio/internal/config"
	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/mcpserver"
	"usb-studio/internal/ui"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbengine"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbstore"
)

// Options configures usb-studio CLI execution modes and optional DI overrides for tests.
type Options struct {
	SimMode          bool
	SimScene         string
	ProbeMode        bool
	MCPMode          bool
	ConfigPath       string
	FBPath           string
	DataDir          string
	ModelOverrideDir string
	Stdin            io.Reader
	Stdout           io.Writer
	Stderr           io.Writer
}

// Run is the Composition Root wiring config, 3-model .czml suite (Domains 30-32),
// hardware/sim transport, KnownUSBStore, CaptureStore, Engine, MCP server, probe JSON, and UI.
func Run(ctx context.Context, opts Options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cfgPath, cfg, err := loadRuntimeConfig(opts)
	if err != nil {
		return err
	}
	if opts.MCPMode {
		if err := mcpserver.CheckOptIn(cfg.MCPEnabled); err != nil {
			return err
		}
	}

	overrideDir := resolveOverrideDir(opts)
	suite, err := usbml.LoadSuite(overrideDir)
	if err != nil {
		return fmt.Errorf("usb-studio: load neural suite: %w", err)
	}
	tr, err := buildTransport(opts)
	if err != nil {
		return err
	}
	eng, err := buildEngine(tr, suite, cfg, cfgPath, opts.DataDir, opts.SimMode)
	if err != nil {
		_ = tr.Close()
		return err
	}
	defer func() { _ = eng.Close() }()
	return dispatchMode(ctx, opts, eng, cfg, overrideDir)
}

func dispatchMode(
	ctx context.Context,
	opts Options,
	eng *usbengine.Engine,
	cfg config.Settings,
	overrideDir string,
) error {
	stdin, stdout := resolveIO(opts)
	if opts.ProbeMode {
		return runProbe(ctx, stdout, eng, cfg)
	}
	if err := eng.Start(ctx); err != nil {
		return fmt.Errorf("usb-studio: start engine: %w", err)
	}
	if opts.MCPMode {
		srv := mcpserver.NewServer(eng, overrideDir)
		return srv.ServeStdio(ctx, stdin, stdout)
	}
	return runInteractiveUI(ctx, opts, eng)
}

func resolveIO(opts Options) (io.Reader, io.Writer) {
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	return stdin, stdout
}

func loadRuntimeConfig(opts Options) (string, config.Settings, error) {
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		var err error
		cfgPath, err = config.DefaultPath()
		if err != nil {
			return "", config.Settings{}, fmt.Errorf("usb-studio: resolve config path: %w", err)
		}
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", config.Settings{}, fmt.Errorf("usb-studio: load config: %w", err)
	}
	return cfgPath, cfg, nil
}

func resolveOverrideDir(opts Options) string {
	if strings.TrimSpace(opts.ModelOverrideDir) != "" {
		return opts.ModelOverrideDir
	}
	dir, _ := config.ModelsOverrideDir()
	return dir
}

func buildTransport(opts Options) (usbdrv.Transport, error) {
	if opts.SimMode {
		scene := usbdrv.SceneBenignMouseMIDI
		if slug := strings.TrimSpace(opts.SimScene); slug != "" {
			parsed, ok := usbdrv.ParseSimScene(slug)
			if !ok {
				return nil, fmt.Errorf("%w: %q (valid: adb|benign|badusb|rndis|charge_only|fake_flash|genuine_flash)", usbengine.ErrInvalidScene, opts.SimScene)
			}
			scene = parsed
		}
		return usbdrv.NewSimTransport(scene), nil
	}
	return usbdrv.NewLinuxTransport(usbdrv.DefaultLinuxConfig()), nil
}

func buildEngine(
	tr usbdrv.Transport,
	suite *usbml.Suite,
	cfg config.Settings,
	cfgPath, dataDirOverride string,
	simMode bool,
) (*usbengine.Engine, error) {
	dataDir := dataDirOverride
	if dataDir == "" {
		var err error
		dataDir, err = config.DefaultDataDir()
		if err != nil {
			return nil, fmt.Errorf("usb-studio: resolve data dir: %w", err)
		}
	}
	knownPath := filepath.Join(filepath.Dir(cfgPath), "known_usb.json")
	known := usbstore.NewKnownUSBStore(knownPath)
	captures := usbstore.NewStore(dataDir)
	return usbengine.New(usbengine.EngineConfig{
		Transport:    tr,
		Suite:        suite,
		Settings:     cfg,
		ConfigPath:   cfgPath,
		KnownStore:   known,
		CaptureStore: captures,
		SimMode:      simMode,
	})
}

func runProbe(ctx context.Context, w io.Writer, eng *usbengine.Engine, cfg config.Settings) error {
	_ = eng.ProbeHardware()
	_, _ = eng.ScanNow(ctx)
	_ = eng.RunCableTest(ctx)
	_, _ = eng.RefreshStorage(ctx)

	snap := eng.Snapshot()
	models := snap.Neural.Models
	if models == nil {
		models = []usbml.ModelInfo{}
	}
	out := map[string]any{
		"sim_mode":           snap.SimMode,
		"sim_scene":          snap.SimScene,
		"host_mode":          snap.Topology.HostState.Mode,
		"udc_state":          snap.Topology.HostState.UDCState,
		"bq27220_ok":         snap.Probe.HasPowerSupply,
		"m5ioe1_ok":          snap.Probe.HasIIOADC,
		"hidraw_ok":          snap.Probe.HasEvdev || len(snap.Probe.ReadableHIDRaw) > 0,
		"midi_ok":            snap.Probe.HasMIDI,
		"device_count":       len(snap.Topology.Devices),
		"hid_shield_enabled": snap.HID.ShieldEnabled,
		"mcp_enabled":        cfg.MCPEnabled,
		"models_loaded":      snap.Neural.AllLoaded,
		"models":             models,
		"home_verdict":       snap.Home,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func runInteractiveUI(ctx context.Context, opts Options, eng *usbengine.Engine) error {
	fbPath := cmp.Or(opts.FBPath, "/dev/fb0")
	if opts.SimMode {
		if _, err := os.Stat(fbPath); err != nil {
			fbPath = ""
		}
	}
	canvas, err := fb.NewCanvas(fbPath)
	if err != nil {
		return fmt.Errorf("usb-studio: open framebuffer %s: %w", fbPath, err)
	}
	defer func() { _ = canvas.Close() }()

	keys := input.StartEvdevReader()
	defer func() { _ = keys.Close() }()

	app := ui.NewApp(eng, canvas, keys)
	return app.Run(ctx)
}
