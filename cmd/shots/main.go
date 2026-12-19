package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"usb-studio/internal/config"
	"usb-studio/internal/fb"
	"usb-studio/internal/ui"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbengine"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbstore"
)

type shotSpec struct {
	name  string
	setup func()
}

func main() {
	outDir := flag.String("out", "assets/screenshots", "Output directory for 320x170 screenshots")
	iconPath := flag.String("icon", "assets/images/usb-studio-icon.png", "Output path for 256x256 icon PNG")
	flag.Parse()
	if err := run(*outDir, *iconPath); err != nil {
		fmt.Fprintf(os.Stderr, "shots: %v\n", err)
		os.Exit(1)
	}
}

func run(outDir, iconPath string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	if iconPath != "" {
		if err := os.MkdirAll(filepath.Dir(iconPath), 0o755); err != nil {
			return err
		}
		if err := writeIcon(iconPath); err != nil {
			return err
		}
		fmt.Printf("wrote %s\n", iconPath)
	}
	return renderAllShots(outDir)
}

func renderAllShots(outDir string) error {
	eng, app, canvas, cleanup, err := setupShotRuntime()
	if err != nil {
		return err
	}
	defer cleanup()

	shots := buildShotSpecs(eng, app)
	for _, sh := range shots {
		app.CloseHelp()
		app.CloseActionSheet()
		sh.setup()
		app.RefreshSnapshot()
		app.ClearToast()
		app.Render()
		p := filepath.Join(outDir, sh.name+".png")
		if err := canvas.SavePNG(p, 1); err != nil {
			return err
		}
		fmt.Printf("wrote %s\n", p)
	}
	return nil
}

func setupShotRuntime() (*usbengine.Engine, *ui.App, *fb.Canvas, func(), error) {
	tmp, err := os.MkdirTemp("", "usb-studio-shots-*")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	eng, err := createShotEngine(tmp)
	if err != nil {
		_ = os.RemoveAll(tmp)
		return nil, nil, nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := eng.Start(ctx); err != nil {
		cancel()
		_ = os.RemoveAll(tmp)
		return nil, nil, nil, nil, err
	}
	canvas, err := fb.NewCanvas("")
	if err != nil {
		cancel()
		_ = eng.Close()
		_ = os.RemoveAll(tmp)
		return nil, nil, nil, nil, err
	}
	app := ui.NewApp(eng, canvas, nil)
	cleanup := func() {
		cancel()
		_ = eng.Close()
		_ = canvas.Close()
		_ = os.RemoveAll(tmp)
	}
	return eng, app, canvas, cleanup, nil
}

func createShotEngine(tmp string) (*usbengine.Engine, error) {
	suite, err := usbml.LoadSuite("")
	if err != nil {
		return nil, err
	}
	store := usbstore.NewStore(filepath.Join(tmp, "data"))
	if err := store.EnsureDirs(); err != nil {
		return nil, err
	}
	return usbengine.New(usbengine.EngineConfig{
		Transport:    usbdrv.NewSimTransport(usbdrv.SceneBadUSBDucky),
		Suite:        suite,
		Settings:     config.DefaultSettings(),
		ConfigPath:   filepath.Join(tmp, "config.json"),
		KnownStore:   usbstore.NewKnownUSBStore(filepath.Join(tmp, "known_usb.json")),
		CaptureStore: store,
		SimMode:      true,
		PollInterval: 15 * time.Millisecond,
	})
}

func buildShotSpecs(eng *usbengine.Engine, app *ui.App) []shotSpec {
	h := shotHelpers{eng: eng, app: app, ctx: context.Background()}
	var all []shotSpec
	all = append(all, buildHomeAndRadarShots(h)...)
	all = append(all, buildPowerStorageSettingsShots(h)...)
	all = append(all, buildExpertShots(h)...)
	all = append(all, buildHelpShots(h)...)
	return all
}

type shotHelpers struct {
	eng *usbengine.Engine
	app *ui.App
	ctx context.Context
}

func (h shotHelpers) setExpert(exp bool) {
	_ = h.eng.UpdateSettings(func(s *config.Settings) { s.ExpertMode = exp })
}

func (h shotHelpers) switchScene(sc usbdrv.SimScene, powerSamples int) {
	_ = h.eng.SetSimScene(sc)
	for range powerSamples {
		_ = h.eng.RunCableTest(h.ctx)
	}
}

func (h shotHelpers) waitHID(minEvents int) {
	deadline := time.Now().Add(450 * time.Millisecond)
	for time.Now().Before(deadline) {
		if len(h.eng.Snapshot().HID.Events) >= minEvents {
			_, _ = h.eng.AnalyzeHIDBurst()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, _ = h.eng.AnalyzeHIDBurst()
}

func (h shotHelpers) waitMIDI(minEvents int) {
	deadline := time.Now().Add(450 * time.Millisecond)
	for time.Now().Before(deadline) {
		snap := h.eng.Snapshot()
		if len(snap.MIDI.Events) >= minEvents && snap.MIDI.BPM > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func buildHomeAndRadarShots(h shotHelpers) []shotSpec {
	return []shotSpec{
		{"home_badusb", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneBadUSBDucky, 20)
			h.waitHID(18)
			h.app.SetTab(ui.TabHome)
		}},
		{"home_adb", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneADBDeviceMode, 14)
			h.app.SetTab(ui.TabHome)
		}},
		{"home_benign", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneBenignMouseMIDI, 18)
			h.waitHID(6)
			h.app.SetTab(ui.TabHome)
		}},
		{"missions", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneBadUSBDucky, 10)
			h.app.SetMission(0)
			h.app.SetTab(ui.TabMissions)
		}},
		{"usb_radar", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneCovertRNDISTap, 10)
			h.app.SetTab(ui.TabRadar)
		}},
		{"hid_sniffer", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneBadUSBDucky, 10)
			h.waitHID(24)
			h.app.SetHIDFilter(0)
			h.app.SetTab(ui.TabHID)
		}},
	}
}

func buildPowerStorageSettingsShots(h shotHelpers) []shotSpec {
	return []shotSpec{
		{"power_cable", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneBadUSBDucky, 24)
			h.app.SetTab(ui.TabPower)
		}},
		{"power_charge_only", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneChargeOnlyCable, 24)
			h.app.SetTab(ui.TabPower)
		}},
		{"flash_xray_fake", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneFakeAliExpressFlash, 8)
			_, _ = h.eng.InspectStorageFS(h.ctx, "")
			_, _ = h.eng.ScanStorageRisk(h.ctx, "")
			_, _ = h.eng.RunFakeFlashTest(h.ctx, "", 16, true)
			h.app.SetTab(ui.TabStorage)
		}},
		{"flash_xray_genuine", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneGenuineFlashDrive, 8)
			_, _ = h.eng.InspectStorageFS(h.ctx, "")
			_, _ = h.eng.ScanStorageRisk(h.ctx, "")
			_, _ = h.eng.RunFakeFlashTest(h.ctx, "", 16, true)
			h.app.SetTab(ui.TabStorage)
		}},
		{"settings", func() {
			h.setExpert(true)
			h.switchScene(usbdrv.SceneBenignMouseMIDI, 6)
			h.app.SetTab(ui.TabSettings)
		}},
	}
}

func buildExpertShots(h shotHelpers) []shotSpec {
	return []shotSpec{
		{"desc_tree", func() {
			h.setExpert(true)
			h.switchScene(usbdrv.SceneBadUSBDucky, 6)
			h.app.SetTab(ui.TabTree)
		}},
		{"midi_serial", func() {
			h.setExpert(true)
			h.switchScene(usbdrv.SceneBenignMouseMIDI, 8)
			h.waitMIDI(8)
			h.app.SetTab(ui.TabMIDI)
		}},
		{"whitelist", func() {
			h.setExpert(true)
			h.switchScene(usbdrv.SceneBenignMouseMIDI, 6)
			_ = h.eng.TrustDevice("1-1", "Logitech G502 HERO")
			_ = h.eng.TrustDevice("1-2", "AKAI MPK mini 3")
			h.app.SetTab(ui.TabWhitelist)
		}},
		{"saved_reports", func() {
			h.setExpert(true)
			h.switchScene(usbdrv.SceneBadUSBDucky, 12)
			_, _ = h.eng.ExportReport("json", "badusb_audit_01")
			_, _ = h.eng.ControlBlackBox("dump")
			h.app.SetTab(ui.TabSaved)
		}},
		{"ai_advisor", func() {
			h.setExpert(true)
			h.switchScene(usbdrv.SceneBadUSBDucky, 12)
			h.waitHID(20)
			h.app.SetTab(ui.TabAI)
		}},
	}
}

func buildHelpShots(h shotHelpers) []shotSpec {
	return []shotSpec{
		{"help_modal", func() {
			h.setExpert(false)
			h.switchScene(usbdrv.SceneBadUSBDucky, 6)
			h.app.SetTab(ui.TabHID)
			h.app.OpenHelp()
		}},
	}
}
