package ui

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"usb-studio/internal/config"
	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbengine"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
	"usb-studio/internal/usbstore"
)

type stubKeyReader struct {
	ch     chan input.KeyAction
	closed bool
}

func newStubKeyReader() *stubKeyReader {
	return &stubKeyReader{ch: make(chan input.KeyAction, 16)}
}

func (r *stubKeyReader) Events() <-chan input.KeyAction { return r.ch }
func (r *stubKeyReader) Close() error {
	if !r.closed {
		r.closed = true
		close(r.ch)
	}
	return nil
}

type testHarness struct {
	eng    *usbengine.Engine
	canvas *fb.Canvas
	keys   *stubKeyReader
	app    *App
}

func newTestHarness(t *testing.T, scene usbdrv.SimScene) *testHarness {
	t.Helper()
	tmp := t.TempDir()
	suite, err := usbml.LoadSuite("")
	if err != nil {
		t.Fatalf("LoadSuite: %v", err)
	}
	store := usbstore.NewStore(filepath.Join(tmp, "data"))
	if err := store.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	known := usbstore.NewKnownUSBStore(filepath.Join(tmp, "known_usb.json"))
	cfgPath := filepath.Join(tmp, "config.json")
	tr := usbdrv.NewSimTransport(scene)

	eng, err := usbengine.New(usbengine.EngineConfig{
		Transport:    tr,
		Suite:        suite,
		Settings:     config.DefaultSettings(),
		ConfigPath:   cfgPath,
		KnownStore:   known,
		CaptureStore: store,
		SimMode:      true,
		PollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("usbengine.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := eng.Start(ctx); err != nil {
		cancel()
		t.Fatalf("eng.Start: %v", err)
	}
	canvas, err := fb.NewCanvas("")
	if err != nil {
		cancel()
		_ = eng.Close()
		t.Fatalf("NewCanvas: %v", err)
	}
	keys := newStubKeyReader()
	app := NewApp(eng, canvas, keys)

	t.Cleanup(func() {
		cancel()
		_ = keys.Close()
		_ = eng.Close()
		_ = canvas.Close()
	})
	return &testHarness{eng: eng, canvas: canvas, keys: keys, app: app}
}

func waitForCondition(t *testing.T, timeout time.Duration, pred func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pred() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestTabsAndSimpleExpertNavigation(t *testing.T) {
	h := newTestHarness(t, usbdrv.SceneBadUSBDucky)

	if got := len(VisibleTabs(false)); got != 7 {
		t.Fatalf("Simple VisibleTabs len = %d, want 7", got)
	}
	if got := len(VisibleTabs(true)); got != 12 {
		t.Fatalf("Expert VisibleTabs len = %d, want 12", got)
	}

	// Out-of-bounds Tab.Title and SetTab fallback to TabHome
	if got := Tab(99).Title(); got != "USB STUDIO" {
		t.Fatalf("invalid Tab.Title = %q, want USB STUDIO", got)
	}
	h.app.SetTab(Tab(-1))
	if h.app.Tab() != TabHome {
		t.Fatalf("SetTab(-1) landed on %v, want TabHome", h.app.Tab())
	}

	// TabFromName table
	cases := []struct {
		name string
		want Tab
		ok   bool
	}{
		{"home", TabHome, true},
		{"missions", TabMissions, true},
		{"radar", TabRadar, true},
		{"topology", TabRadar, true},
		{"hid", TabHID, true},
		{"power", TabPower, true},
		{"storage", TabStorage, true},
		{"settings", TabSettings, true},
		{"tree", TabTree, true},
		{"midi", TabMIDI, true},
		{"whitelist", TabWhitelist, true},
		{"saved", TabSaved, true},
		{"ai", TabAI, true},
		{"unknown", TabHome, false},
	}
	for _, tc := range cases {
		got, ok := TabFromName(tc.name)
		if ok != tc.ok || got != tc.want {
			t.Errorf("TabFromName(%q) = (%v,%v), want (%v,%v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}

	// Simple mode cycling wraps after 7 tabs
	h.app.SetTab(TabHome)
	for range 7 {
		h.app.HandleKey(input.KeyTab)
	}
	if h.app.Tab() != TabHome {
		t.Fatalf("after 7 KeyTab presses in Simple mode, tab = %v, want TabHome", h.app.Tab())
	}

	// Enable Expert mode -> cycles across all 12 tabs
	_ = h.eng.UpdateSettings(func(s *config.Settings) { s.ExpertMode = true })
	h.app.RefreshSnapshot()
	for i := range 12 {
		h.app.Render()
		if h.app.Tab() != VisibleTabs(true)[i] {
			t.Fatalf("step %d: tab = %v, want %v", i, h.app.Tab(), VisibleTabs(true)[i])
		}
		h.app.CycleTab(1)
	}
	if h.app.Tab() != TabHome {
		t.Fatalf("after 12 CycleTab(+1), tab = %v, want TabHome", h.app.Tab())
	}
	h.app.CycleTab(-1)
	if h.app.Tab() != TabAI {
		t.Fatalf("CycleTab(-1) from TabHome = %v, want TabAI", h.app.Tab())
	}
}

func TestHomeAndGlobalOverlaysAndExit(t *testing.T) {
	h := newTestHarness(t, usbdrv.SceneBadUSBDucky)
	waitForCondition(t, 400*time.Millisecond, func() bool {
		return len(h.eng.Snapshot().HID.Events) >= 8
	})
	h.app.RefreshSnapshot()

	// Render Home across key scenes (BadUSB, ADB, Benign, ChargeOnly)
	for _, sc := range []usbdrv.SimScene{
		usbdrv.SceneBadUSBDucky,
		usbdrv.SceneADBDeviceMode,
		usbdrv.SceneBenignMouseMIDI,
		usbdrv.SceneChargeOnlyCable,
	} {
		_ = h.eng.SetSimScene(sc)
		_ = h.eng.RunCableTest(context.Background())
		_ = h.eng.RunCableTest(context.Background())
		h.app.RefreshSnapshot()
		h.app.Render()
	}

	// Home softkeys: 4 SCAN, 5 SHLD, 6 TARE, 7 HELP, 8 NEXT, R sim cycle
	h.app.SetTab(TabHome)
	h.app.HandleKey(input.KeySoft4)
	h.app.HandleKey(input.KeySoft5) // Shield OFF
	if h.app.Snapshot().HID.ShieldEnabled {
		t.Fatalf("expected HID shield OFF after KeySoft5")
	}
	h.app.Render()
	h.app.HandleKey(input.KeySoft5) // Shield ON
	h.app.HandleKey(input.KeySoft6) // Tare
	h.app.HandleKey(input.KeyR)     // Cycle sim scene
	h.app.HandleKey(input.KeySoft7) // Open Help
	if !h.app.HelpOpen() {
		t.Fatalf("expected HelpOpen after KeySoft7 on Home")
	}
	h.app.Render()
	h.app.HandleKey(input.KeyRight) // Page 2
	h.app.Render()
	h.app.HandleKey(input.KeyLeft) // Page 1
	h.app.HandleKey(input.KeyBack) // Close Help
	if h.app.HelpOpen() {
		t.Fatalf("expected Help closed after KeyBack")
	}

	// Smart Action Sheet on Home
	h.app.HandleKey(input.KeyEnter)
	if !h.app.ActionSheetOpen() {
		t.Fatalf("expected ActionSheetOpen after KeyEnter on Home")
	}
	h.app.Render()
	h.app.HandleKey(input.KeyDown)
	h.app.HandleKey(input.KeyUp)
	h.app.HandleKey(input.KeyEnter) // Runs Scan USB Bus Now
	if h.app.ActionSheetOpen() {
		t.Fatalf("expected ActionSheet closed after KeyEnter")
	}

	// Exit confirmation on Home: Esc -> cancel with Right -> Esc -> confirm with Enter
	h.app.HandleKey(input.KeyBack)
	h.app.Render()
	if h.app.HandleKey(input.KeyRight) {
		t.Fatalf("expected KeyRight to cancel exit confirm")
	}
	h.app.HandleKey(input.KeyBack)
	if !h.app.HandleKey(input.KeyEnter) {
		t.Fatalf("expected KeyEnter to confirm exit")
	}
}

func TestAllSixMissionsAndJumping(t *testing.T) {
	h := newTestHarness(t, usbdrv.SceneBadUSBDucky)
	h.app.SetTab(TabMissions)

	for i := range 6 {
		h.app.SetMission(i)
		h.app.Render()
	}
	h.app.SetMission(99) // boundary clamp to 0
	h.app.HandleKey(input.KeyDown)
	h.app.HandleKey(input.KeyUp)
	h.app.HandleKey(input.KeySoft5) // SCAN
	h.app.HandleKey(input.KeySoft6) // SHLD
	h.app.HandleKey(input.KeySoft7) // HELP
	h.app.CloseHelp()

	// Launch Mission #5 (Pad & MIDI -> TabMIDI, auto-enables ExpertMode)
	h.app.SetMission(4)
	h.app.HandleKey(input.KeySoft4)
	if h.app.Tab() != TabMIDI {
		t.Fatalf("Mission #5 jumped to %v, want TabMIDI", h.app.Tab())
	}
	if !h.app.Snapshot().Settings.ExpertMode {
		t.Fatalf("Mission #5 should auto-enable ExpertMode for Expert target tab")
	}
}

func TestRadarHIDPowerStorageAndTwoStepProbe(t *testing.T) {
	h := newTestHarness(t, usbdrv.SceneCovertRNDISTap)
	h.app.SetTab(TabRadar)
	h.app.Render()
	h.app.HandleKey(input.KeyDown)
	h.app.HandleKey(input.KeyUp)
	h.app.HandleKey(input.KeyEnter) // Radar Action Sheet
	h.app.Render()
	h.app.CloseActionSheet()
	h.app.HandleKey(input.KeySoft6) // Trust device
	h.app.HandleKey(input.KeySoft7) // Open Descriptor Tree
	if h.app.Tab() != TabTree {
		t.Fatalf("Radar KeySoft7 went to %v, want TabTree", h.app.Tab())
	}
	h.app.Render()
	h.app.HandleKey(input.KeyDown)
	h.app.HandleKey(input.KeyUp)
	h.app.HandleKey(input.KeySoft4) // Cycle device
	h.app.HandleKey(input.KeySoft5) // Top
	h.app.HandleKey(input.KeySoft6) // Scan

	// Empty radar & tree state in ADB mode
	_ = h.eng.SetSimScene(usbdrv.SceneADBDeviceMode)
	h.app.RefreshSnapshot()
	h.app.SetTab(TabRadar)
	h.app.Render()
	h.app.SetTab(TabTree)
	h.app.Render()

	// HID Sniffer with BadUSB Ducky stream
	_ = h.eng.SetSimScene(usbdrv.SceneBadUSBDucky)
	waitForCondition(t, 450*time.Millisecond, func() bool {
		return len(h.eng.Snapshot().HID.Events) >= 16
	})
	h.app.RefreshSnapshot()
	h.app.SetTab(TabHID)
	for mode := range 3 {
		h.app.SetHIDFilter(mode)
		h.app.Render()
	}
	h.app.HandleKey(input.KeySoft6) // Cycle mode
	h.app.HandleKey(input.KeySoft7) // Save report
	h.app.HandleKey(input.KeyEnter) // HID Action Sheet
	h.app.Render()
	h.app.CloseActionSheet()
	h.app.HandleKey(input.KeySoft5) // Clear HID buffer
	h.app.Render()

	// Power & Cable X-Ray
	_ = h.eng.SetSimScene(usbdrv.SceneChargeOnlyCable)
	h.app.SetTab(TabPower)
	h.app.HandleKey(input.KeySoft5) // TEST
	h.app.HandleKey(input.KeySoft5) // TEST 2nd sample for sparkline
	h.app.HandleKey(input.KeySoft6) // Black-Box DUMP
	h.app.Render()
	h.app.HandleKey(input.KeySoft4) // TARE
	h.app.HandleKey(input.KeyEnter) // Power Action Sheet
	h.app.Render()
	h.app.CloseActionSheet()

	// Storage / Flash X-Ray: empty first, then fake flash 2-step confirmation
	h.app.SetTab(TabStorage)
	h.app.Render() // empty state

	_ = h.eng.SetSimScene(usbdrv.SceneFakeAliExpressFlash)
	h.app.RefreshSnapshot()
	h.app.SetTab(TabStorage)
	h.app.HandleKey(input.KeySoft4) // RO FS + Risk scan
	h.app.HandleKey(input.KeySoft6) // Cycle probe size (16 -> 64)
	if h.app.Snapshot().Storage.ProbeSizeMB != 64 {
		t.Fatalf("ProbeSizeMB = %d, want 64", h.app.Snapshot().Storage.ProbeSizeMB)
	}
	h.app.HandleKey(input.KeySoft5) // Step 1: ARM probe
	if !h.app.views.storage.ConfirmProbe {
		t.Fatalf("expected ConfirmProbe armed after first KeySoft5")
	}
	h.app.Render()
	// Esc cancels armed probe without leaving tab
	h.app.HandleKey(input.KeyBack)
	if h.app.views.storage.ConfirmProbe || h.app.Tab() != TabStorage {
		t.Fatalf("Esc should disarm ConfirmProbe and remain on TabStorage")
	}
	// Now run full 2-step confirmed probe
	h.app.HandleKey(input.KeySoft5) // ARM
	h.app.HandleKey(input.KeySoft5) // EXECUTE
	if h.app.Snapshot().Storage.ProbeReport == nil {
		t.Fatalf("expected ProbeReport after 2-step confirmed flash probe")
	}
	if h.app.Snapshot().Storage.ProbeReport.Verdict != usbparse.VerdictFakeWraparound {
		t.Fatalf("Verdict = %q, want FAKE_WRAPAROUND", h.app.Snapshot().Storage.ProbeReport.Verdict)
	}
	h.app.Render()
	h.app.HandleKey(input.KeySoft7) // Mount (already mounted in sim -> toast)
	h.app.HandleKey(input.KeyEnter) // Storage Action Sheet
	h.app.Render()
	h.app.CloseActionSheet()
}

func TestSettingsMIDIWhitelistSavedAIAndHelpAll12Tabs(t *testing.T) {
	h := newTestHarness(t, usbdrv.SceneBenignMouseMIDI)
	waitForCondition(t, 450*time.Millisecond, func() bool {
		return len(h.eng.Snapshot().MIDI.Events) >= 4
	})

	// Settings: toggle every single row including MCP opt-in and Sim Scene, then Reset
	h.app.SetTab(TabSettings)
	for range h.app.settingsRowCount() {
		h.app.Render()
		h.app.HandleKey(input.KeySoft4) // toggle/step
		h.app.HandleKey(input.KeyDown)
	}
	// Toggle MCP back OFF and ON explicitly
	h.app.views.set.Cursor = 4
	h.app.HandleKey(input.KeyEnter) // true -> false
	if h.app.Snapshot().Settings.MCPEnabled {
		t.Fatalf("expected MCPEnabled false after second toggle")
	}
	h.app.HandleKey(input.KeyEnter) // false -> true
	if !h.app.Snapshot().Settings.MCPEnabled {
		t.Fatalf("expected MCPEnabled true after third toggle")
	}
	h.app.HandleKey(input.KeySoft7) // Reset defaults (MCP OFF)
	if h.app.Snapshot().Settings.MCPEnabled {
		t.Fatalf("expected MCPEnabled false after reset defaults")
	}
	h.app.Render()

	// MIDI & Serial tab
	_ = h.eng.SetSimScene(usbdrv.SceneBenignMouseMIDI)
	waitForCondition(t, 450*time.Millisecond, func() bool {
		return len(h.eng.Snapshot().MIDI.Events) >= 4
	})
	h.app.RefreshSnapshot()
	h.app.SetTab(TabMIDI)
	h.app.Render()
	h.app.HandleKey(input.KeySoft4) // SCAN
	h.app.HandleKey(input.KeySoft6) // EXP
	h.app.HandleKey(input.KeySoft5) // CLR
	h.app.Render()

	// Whitelist tab: trust, scroll, remove, 2-step clear
	h.app.SetTab(TabWhitelist)
	h.app.Render()                  // empty state
	h.app.HandleKey(input.KeySoft4) // TRST attached device
	h.app.Render()
	h.app.HandleKey(input.KeyDown)
	h.app.HandleKey(input.KeyUp)
	h.app.HandleKey(input.KeySoft6) // ARM clear
	h.app.Render()
	h.app.HandleKey(input.KeyBack) // Disarm clear
	h.app.HandleKey(input.KeySoft6)
	h.app.HandleKey(input.KeySoft6) // Confirm clear
	if h.app.Snapshot().KnownCount != 0 {
		t.Fatalf("expected 0 trusted devices after 2-step clear")
	}
	h.app.HandleKey(input.KeySoft4) // Re-trust
	h.app.HandleKey(input.KeySoft5) // Remove single entry

	// Saved Reports tab: export, view, back, 2-step delete
	h.app.SetTab(TabSaved)
	h.app.HandleKey(input.KeySoft4) // EXP
	h.app.Render()
	h.app.HandleKey(input.KeySoft5) // VIEW detail
	h.app.Render()
	h.app.HandleKey(input.KeyBack) // Back to list
	h.app.HandleKey(input.KeySoft6) // ARM delete
	h.app.Render()
	h.app.HandleKey(input.KeyBack) // Disarm delete
	h.app.HandleKey(input.KeySoft6)
	h.app.HandleKey(input.KeySoft6) // Confirm delete

	// AI Advisor tab: navigate & jump to target tab
	_ = h.eng.SetSimScene(usbdrv.SceneBadUSBDucky)
	h.app.RefreshSnapshot()
	h.app.SetTab(TabAI)
	h.app.Render()
	h.app.HandleKey(input.KeyDown)
	h.app.HandleKey(input.KeyUp)
	h.app.HandleKey(input.KeySoft5) // SCAN
	h.app.HandleKey(input.KeySoft6) // EXP
	h.app.HandleKey(input.KeyEnter) // JUMP to target tab (TabRadar)
	if h.app.Tab() != TabRadar {
		t.Fatalf("AI Advisor jump went to %v, want TabRadar", h.app.Tab())
	}

	// Context-Aware Help modal across ALL 12 tabs!
	for _, tab := range VisibleTabs(true) {
		h.app.SetTab(tab)
		h.app.HandleKey(input.KeyH)
		if !h.app.HelpOpen() {
			t.Fatalf("Help failed to open on tab %v", tab)
		}
		help := h.app.ActiveScreenHelp()
		if help.ScreenTitle == "" || len(help.Keys) == 0 {
			t.Fatalf("empty ScreenHelp on tab %v", tab)
		}
		for p := range help.PageCount() {
			h.app.nav.HelpPage = p
			h.app.Render()
		}
		h.app.HandleKey(input.KeyH)
	}
}

func TestRunLoopAndNilSafety(t *testing.T) {
	h := newTestHarness(t, usbdrv.SceneBenignMouseMIDI)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	go func() {
		time.Sleep(30 * time.Millisecond)
		h.keys.ch <- input.KeyTab
		time.Sleep(30 * time.Millisecond)
		h.keys.ch <- input.KeyQuit
	}()

	if err := h.app.Run(ctx); err != nil {
		t.Fatalf("App.Run returned error: %v", err)
	}
	if h.app.Tab() != TabMissions {
		t.Fatalf("after KeyTab in Run loop, tab = %v, want TabMissions", h.app.Tab())
	}

	// Nil engine/canvas/keys defensive smoke test
	nilApp := NewApp(nil, nil, nil)
	nilApp.RefreshSnapshot()
	nilApp.Render()
	nilApp.SetToast("hello", fb.ColCyan)
	nilApp.ClearToast()
	nilApp.actionScanNow()
	nilApp.actionToggleShield()
	nilApp.actionTarePower()
	nilApp.actionExportJSON()
	nilApp.actionExportCSV()
	nilApp.actionClearHID()
	nilApp.actionClearMIDI()
	nilApp.actionRunCableTest()
	nilApp.actionDumpBlackBox()
	nilApp.actionScanStorage()
	nilApp.actionArmOrRunFlashProbe()
	nilApp.actionCycleProbeSize()
	nilApp.actionMountStorage()
	nilApp.mutateSetting(1)
	nilApp.resetDefaultSettings()

	// Helper edge cases
	if truncate("abcdef", 0) != "" || truncate("abcdef", 1) != "a" || truncate("abc", 3) != "abc" {
		t.Fatalf("truncate edge cases failed")
	}
	if formatSpeed(5000) != "5G" || formatSpeed(480) != "480M" || formatSpeed(12) != "12M" || formatSpeed(1.5) != "1.5M" || formatSpeed(0) != "--" {
		t.Fatalf("formatSpeed edge cases failed")
	}
	if formatBytes(2_000_000_000_000) != "2.0TB" || formatBytes(500) != "500B" {
		t.Fatalf("formatBytes edge cases failed")
	}
}

func TestHelpersAndPerTabNavigationCoverage(t *testing.T) {
	h := newTestHarness(t, usbdrv.SceneGenuineFlashDrive)

	// Render Home with unprobed USB flash drive, then probed GENUINE flash drive
	h.app.SetTab(TabHome)
	h.app.Render()
	_, _ = h.eng.RunFakeFlashTest(context.Background(), "", 16, true)
	h.app.RefreshSnapshot()
	h.app.Render()
	h.app.SetTab(TabStorage)
	h.app.Render()

	// Exercise CSV export and toast tick decay
	h.app.actionExportCSV()
	h.app.onFrameTick()

	// Exercise Left/Right/Soft7/Soft8 across all 12 tabs
	_ = h.eng.UpdateSettings(func(s *config.Settings) { s.ExpertMode = true })
	h.app.RefreshSnapshot()
	for _, tab := range VisibleTabs(true) {
		h.app.SetTab(tab)
		h.app.HandleKey(input.KeySoft7)
		h.app.CloseHelp()
		h.app.HandleKey(input.KeyLeft)
		h.app.SetTab(tab)
		h.app.HandleKey(input.KeyRight)
	}

	// Exercise Saved navigation Up/Down + empty states + toggle list/view
	h.app.SetTab(TabSaved)
	h.app.HandleKey(input.KeySoft4)
	h.app.HandleKey(input.KeySoft4)
	h.app.HandleKey(input.KeyDown)
	h.app.HandleKey(input.KeyUp)
	h.app.HandleKey(input.KeySoft5) // open view
	h.app.HandleKey(input.KeySoft5) // close view back to list

	// Exercise ActionSheet Back close
	h.app.SetTab(TabHome)
	h.app.OpenActionSheet()
	h.app.HandleKey(input.KeyBack)
	if h.app.ActionSheetOpen() {
		t.Fatalf("expected ActionSheet closed on KeyBack")
	}

	// Exercise Run exiting cleanly on closed key channel
	h2 := newTestHarness(t, usbdrv.SceneADBDeviceMode)
	_ = h2.keys.Close()
	if err := h2.app.Run(context.Background()); err != nil {
		t.Fatalf("Run on closed keys channel: %v", err)
	}

	// Table-driven semantic color & formatting checks
	for _, g := range []string{"A", "B", "C", "D", "F", "?"} {
		_ = gradeColor(g)
	}
	for _, sev := range []string{usbengine.SevCritical, usbengine.SevWarn, usbengine.SevInfo} {
		_ = severityColor(sev)
		_ = severityShort(sev)
	}
	for _, cv := range []usbengine.CableVerdict{
		usbengine.CableVerdictDataPower,
		usbengine.CableVerdictChargeOnly,
		usbengine.CableVerdictSagFault,
		usbengine.CableVerdictADBCharging,
		usbengine.CableVerdictIdleNoLoad,
	} {
		_ = cableColor(cv)
		_ = cableShortLabel(cv)
	}
	for _, v := range []string{
		usbparse.VerdictGenuine,
		usbparse.VerdictFakeWraparound,
		usbparse.VerdictFakeBlackhole,
		usbparse.VerdictNANDIOError,
		usbparse.VerdictCancelled,
	} {
		_, _ = flashVerdictBadge(&usbparse.FlashHonestyReport{Verdict: v})
	}
	for _, tt := range []string{"Control", "Isochronous", "Bulk", "Interrupt", "Other"} {
		_ = shortTransferType(tt)
	}
	for _, ev := range []usbparse.HIDEvent{
		{Type: usbparse.EvKey, Code: 9999, Value: 1},
		{Type: usbparse.EvRel, Code: usbparse.RelX, Value: 5},
		{Type: usbparse.EvAbs, Code: 0, Value: 128},
		{Type: usbparse.EvSyn, Code: 0, Value: 0},
	} {
		_, _ = formatHIDEventLine(ev)
	}
	if _, _ = minMaxF32(nil, 0, 10); asciiClean("a\u2014b\x01") != "a-b " {
		t.Fatalf("asciiClean unexpected output")
	}
	if formatBytes(2_500_000) != "2MB" {
		t.Fatalf("formatBytes(2.5MB) = %q", formatBytes(2_500_000))
	}
}
