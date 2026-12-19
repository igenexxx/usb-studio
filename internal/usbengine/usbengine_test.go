package usbengine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"usb-studio/internal/config"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
	"usb-studio/internal/usbstore"
)

func loadTestSuite(t *testing.T) *usbml.Suite {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	suite, err := usbml.LoadSuite("")
	if err != nil {
		t.Fatalf("LoadSuite: %v", err)
	}
	return suite
}

func newTestEngine(t *testing.T, scene usbdrv.SimScene, withStores bool) (*Engine, *usbdrv.SimTransport) {
	t.Helper()
	suite := loadTestSuite(t)
	tr := usbdrv.NewSimTransport(scene)
	cfg := EngineConfig{
		Transport:    tr,
		Suite:        suite,
		SimMode:      true,
		PollInterval: 25 * time.Millisecond,
	}
	if withStores {
		dir := t.TempDir()
		cfg.ConfigPath = filepath.Join(dir, "config.json")
		cfg.KnownStore = usbstore.NewKnownUSBStore(filepath.Join(dir, "known_usb.json"))
		cfg.CaptureStore = usbstore.NewStore(filepath.Join(dir, "data"))
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return eng, tr
}

func TestNewValidationAndSafeDefaults(t *testing.T) {
	if _, err := New(EngineConfig{}); !errors.Is(err, ErrNoTransport) {
		t.Fatalf("New(nil transport) err=%v, want ErrNoTransport", err)
	}

	eng, tr := newTestEngine(t, usbdrv.SceneBenignMouseMIDI, true)
	defer eng.Stop()

	if !tr.HIDShieldEnabled() {
		t.Fatal("HIDShield MUST be enabled by default (Domain Invariant #3)")
	}
	snap := eng.Snapshot()
	if !snap.Settings.HIDShieldEnabled {
		t.Fatal("Settings.HIDShieldEnabled want true")
	}
	if snap.Settings.MCPEnabled {
		t.Fatal("Settings.MCPEnabled want false (Domain Invariant #7)")
	}
	if snap.Settings.AutoMountInspect {
		t.Fatal("Settings.AutoMountInspect want false (Domain Invariant #4)")
	}
	if snap.Settings.DefaultProbeSizeMB != 16 {
		t.Fatalf("DefaultProbeSizeMB=%d, want 16", snap.Settings.DefaultProbeSizeMB)
	}
	if !snap.Neural.AllLoaded || len(snap.Neural.Models) != 3 {
		t.Fatalf("Neural suite not loaded: %+v", snap.Neural)
	}
	probe := eng.ProbeHardware()
	if !probe.HasUSBSysfs || probe.HostMode != usbdrv.HostModeHost {
		t.Fatalf("unexpected probe: %+v", probe)
	}
	if eng.Transport() != tr || eng.Events() == nil {
		t.Fatal("Transport/Events accessors returned unexpected values")
	}

	// Nil neural suite must still produce a safe Snapshot without panicking.
	engNilML, err := New(EngineConfig{Transport: usbdrv.NewSimTransport(usbdrv.SceneADBDeviceMode)})
	if err != nil {
		t.Fatalf("New(nil suite): %v", err)
	}
	defer engNilML.Stop()
	if engNilML.Snapshot().Neural.AllLoaded {
		t.Fatal("expected AllLoaded=false when suite is nil")
	}
}

func TestAllSevenSimScenesAndEvents(t *testing.T) {
	eng, _ := newTestEngine(t, usbdrv.SceneADBDeviceMode, true)
	defer eng.Stop()

	// 1. ADB Device Mode
	if _, err := eng.ScanNow(context.Background()); err != nil {
		t.Fatalf("ScanNow(adb): %v", err)
	}
	eng.RunCableTest(context.Background())
	snap := eng.Snapshot()
	if snap.Home.StatusLevel != StatusADBMode {
		t.Fatalf("adb StatusLevel=%q, want %q", snap.Home.StatusLevel, StatusADBMode)
	}
	if snap.Power.CableVerdict != CableVerdictADBCharging {
		t.Fatalf("adb CableVerdict=%q, want %q", snap.Power.CableVerdict, CableVerdictADBCharging)
	}
	if snap.Power.PowerML.IsAnomaly {
		t.Fatalf("adb physics guard failed: PowerML.IsAnomaly=true (%+v)", snap.Power.PowerML)
	}
	if !hasAdvisorCode(snap.Advisor, "ADB_DEVICE_MODE") {
		t.Fatalf("adb advisor missing ADB_DEVICE_MODE: %+v", snap.Advisor)
	}

	// 2. Benign Mouse + MIDI
	if err := eng.SetSimScene(usbdrv.SceneBenignMouseMIDI); err != nil {
		t.Fatalf("SetSimScene(benign): %v", err)
	}
	for range 4 {
		eng.pollHIDOnce(time.Now().UTC())
		eng.pollMIDIOnce(time.Now().UTC())
		time.Sleep(10 * time.Millisecond)
	}
	snap = eng.Snapshot()
	if snap.Home.StatusLevel != StatusSafe || snap.Home.WorstGrade != "A" {
		t.Fatalf("benign home=%+v", snap.Home)
	}
	if snap.Power.CableVerdict != CableVerdictDataPower {
		t.Fatalf("benign CableVerdict=%q, want DATA_POWER", snap.Power.CableVerdict)
	}
	if snap.Power.PowerML.IsAnomaly {
		t.Fatalf("benign PowerML false alarm: %+v", snap.Power.PowerML)
	}
	if snap.HID.Burst.IsRoboticBurst {
		t.Fatalf("benign HID falsely marked robotic: %+v", snap.HID.Burst)
	}
	if len(snap.MIDI.Events) == 0 || snap.MIDI.LastNote == "" {
		t.Fatalf("benign MIDI not decoded: %+v", snap.MIDI)
	}
	eng.ClearMIDIBuffer()
	if len(eng.Snapshot().MIDI.Events) != 0 {
		t.Fatal("ClearMIDIBuffer did not clear events")
	}

	// 3. BadUSB Rubber Ducky
	cursor := eng.Events().LatestSeq()
	if err := eng.SetSimScene(usbdrv.SceneBadUSBDucky); err != nil {
		t.Fatalf("SetSimScene(badusb): %v", err)
	}
	for range 7 {
		eng.pollHIDOnce(time.Now().UTC())
	}
	metrics, mlBurst := eng.AnalyzeHIDBurst()
	snap = eng.Snapshot()
	if snap.Home.StatusLevel != StatusCritical || snap.Home.WorstGrade != "F" {
		t.Fatalf("badusb home=%+v", snap.Home)
	}
	if !metrics.IsRoboticBurst || metrics.SuspiciousChord != "GUI+R" {
		t.Fatalf("badusb burst metrics unexpected: %+v", metrics)
	}
	if !mlBurst.Valid {
		t.Fatalf("badusb HIDBurstNet result invalid: %+v", mlBurst)
	}
	if snap.HID.BlockedKeyCount == 0 {
		t.Fatal("badusb expected BlockedKeyCount > 0 with HIDShield ON")
	}
	if !hasAdvisorCode(snap.Advisor, "BADUSB_THREAT") || !hasAdvisorCode(snap.Advisor, "HID_DUCKY_BURST") {
		t.Fatalf("badusb advisor missing expected codes: %+v", snap.Advisor)
	}
	evs, nextCursor := eng.PollEvents(cursor, 64)
	if !hasEventType(evs, EventBadUSBAlert) || !hasEventType(evs, EventHIDInjection) || !hasEventType(evs, EventBlackBoxSaved) {
		t.Fatalf("badusb missing events (want BADUSB_ALERT, HID_INJECTION, BLACKBOX_SAVED): %+v", evs)
	}
	if dev, ok := eng.AuditDeviceByBusID("1-1"); !ok || dev.Audit.Grade != "F" {
		t.Fatalf("AuditDeviceByBusID(1-1) got ok=%v grade=%q", ok, dev.Audit.Grade)
	}
	if node, ok := eng.DescriptorTreeByBusID("03eb:2401"); !ok || !node.Descriptors.HasHIDKeyboard {
		t.Fatalf("DescriptorTreeByBusID(03eb:2401) failed: ok=%v", ok)
	}
	if _, ok := eng.DescriptorTreeByBusID("nonexistent"); ok {
		t.Fatal("expected nonexistent busID lookup to return false")
	}

	// 4. Covert RNDIS Tap
	cursor = nextCursor
	if err := eng.SetSimScene(usbdrv.SceneCovertRNDISTap); err != nil {
		t.Fatalf("SetSimScene(rndis): %v", err)
	}
	snap = eng.Snapshot()
	if snap.Home.StatusLevel != StatusCritical || snap.Home.WorstGrade != "F" {
		t.Fatalf("rndis home=%+v", snap.Home)
	}
	if !hasAdvisorCode(snap.Advisor, "COVERT_RNDIS_TAP") {
		t.Fatalf("rndis advisor missing COVERT_RNDIS_TAP: %+v", snap.Advisor)
	}
	evs, nextCursor = eng.PollEvents(cursor, 64)
	if !hasEventType(evs, EventBadUSBAlert) {
		t.Fatalf("rndis expected BADUSB_ALERT event: %+v", evs)
	}

	// 5. Charge-Only Cable + TarePower
	cursor = nextCursor
	if err := eng.SetSimScene(usbdrv.SceneChargeOnlyCable); err != nil {
		t.Fatalf("SetSimScene(charge_only): %v", err)
	}
	pwr := eng.RunCableTest(context.Background())
	if pwr.CableVerdict != CableVerdictChargeOnly {
		t.Fatalf("charge_only CableVerdict=%q, want CHARGE_ONLY", pwr.CableVerdict)
	}
	evs, nextCursor = eng.PollEvents(cursor, 64)
	if !hasEventType(evs, EventCableVerdict) || !hasEventType(evs, EventPowerSag) {
		t.Fatalf("charge_only expected CABLE_VERDICT and POWER_SAG: %+v", evs)
	}
	eng.TarePower()
	tared := eng.Snapshot().Power
	if tared.DeltaMA != 0 || tared.DeltaMV != 0 || tared.PeakInrushMA != 0 {
		t.Fatalf("TarePower did not zero deltas: %+v", tared)
	}

	// 6. Fake AliExpress Flash
	cursor = nextCursor
	if err := eng.SetSimScene(usbdrv.SceneFakeAliExpressFlash); err != nil {
		t.Fatalf("SetSimScene(fake_flash): %v", err)
	}
	fsRep, err := eng.InspectStorageFS(context.Background(), "")
	if err != nil || fsRep.PrimaryFS != "FAT32" {
		t.Fatalf("InspectStorageFS(fake_flash) got rep=%+v err=%v", fsRep, err)
	}
	riskRep, err := eng.ScanStorageRisk(context.Background(), "")
	if err != nil || riskRep.RiskCount < 2 {
		t.Fatalf("ScanStorageRisk(fake_flash) got rep=%+v err=%v", riskRep, err)
	}
	if _, err := eng.RunFakeFlashTest(context.Background(), "", 16, false); !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("RunFakeFlashTest(confirm=false) err=%v, want ErrConfirmRequired", err)
	}
	probeRep, err := eng.RunFakeFlashTest(context.Background(), "sda", 16, true)
	if err != nil || probeRep.Verdict != usbparse.VerdictFakeWraparound {
		t.Fatalf("RunFakeFlashTest(fake_flash) got rep=%+v err=%v", probeRep, err)
	}
	snap = eng.Snapshot()
	if snap.Home.FlashVerdict != usbparse.VerdictFakeWraparound || !hasAdvisorCode(snap.Advisor, "FAKE_FLASH_CAPACITY") {
		t.Fatalf("fake_flash snapshot/advisor mismatch: home=%+v adv=%+v", snap.Home, snap.Advisor)
	}
	evs, _ = eng.PollEvents(cursor, 64)
	if !hasEventType(evs, EventFakeFlashDetected) {
		t.Fatalf("fake_flash expected FAKE_FLASH_DETECTED event: %+v", evs)
	}

	// 7. Genuine Flash Drive
	if err := eng.SetSimScene(usbdrv.SceneGenuineFlashDrive); err != nil {
		t.Fatalf("SetSimScene(genuine_flash): %v", err)
	}
	mp, err := eng.MountStoragePartition(context.Background(), "/dev/sda1")
	if err != nil || mp == "" {
		t.Fatalf("MountStoragePartition err=%v mp=%q", err, mp)
	}
	genRep, err := eng.RunFakeFlashTest(context.Background(), "/dev/sda1", 64, true)
	if err != nil || genRep.Verdict != usbparse.VerdictGenuine || genRep.TestedMB != 64 {
		t.Fatalf("RunFakeFlashTest(genuine_flash) got rep=%+v err=%v", genRep, err)
	}
	if eng.Snapshot().Home.StatusLevel != StatusSafe {
		t.Fatalf("genuine_flash expected SAFE, got %+v", eng.Snapshot().Home)
	}
}

func TestHIDShieldSettingsAndRedaction(t *testing.T) {
	eng, tr := newTestEngine(t, usbdrv.SceneBadUSBDucky, true)
	defer eng.Stop()

	if err := eng.SetHIDShield(false); err != nil {
		t.Fatalf("SetHIDShield(false): %v", err)
	}
	if tr.HIDShieldEnabled() || eng.Snapshot().HID.ShieldEnabled {
		t.Fatal("expected HIDShield disabled")
	}
	if err := eng.UpdateSettings(func(s *config.Settings) {
		s.HIDShieldEnabled = true
		s.BlackBoxAuto = false
		s.ExpertMode = true
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if !tr.HIDShieldEnabled() || eng.Snapshot().BlackBox.AutoSave {
		t.Fatalf("UpdateSettings did not sync shield/blackbox: %+v", eng.Snapshot().BlackBox)
	}
	if err := eng.SetProbeSizeMB(32); !errors.Is(err, ErrInvalidProbeSize) {
		t.Fatalf("SetProbeSizeMB(32) err=%v, want ErrInvalidProbeSize", err)
	}
	if err := eng.SetProbeSizeMB(256); err != nil {
		t.Fatalf("SetProbeSizeMB(256): %v", err)
	}
	if eng.Snapshot().Storage.ProbeSizeMB != 256 {
		t.Fatalf("ProbeSizeMB=%d, want 256", eng.Snapshot().Storage.ProbeSizeMB)
	}
	if err := eng.SetSimScene(usbdrv.SimScene(99)); !errors.Is(err, ErrInvalidScene) {
		t.Fatalf("SetSimScene(99) err=%v, want ErrInvalidScene", err)
	}

	// Verify trusted keyboard redaction (Domain Invariant #3).
	redacted := sanitizeRecentKeys(usbparse.HIDBurstMetrics{KeyCount: 5, PreviewASCII: "secret"}, true)
	if !strings.Contains(redacted, "REDACTED") {
		t.Fatalf("trusted keyboard preview not redacted: %q", redacted)
	}
	raw := sanitizeRecentKeys(usbparse.HIDBurstMetrics{KeyCount: 5, PreviewASCII: strings.Repeat("a", 50), IsRoboticBurst: true}, false)
	if len(raw) != maxRecentKeyChars {
		t.Fatalf("untrusted preview len=%d, want %d", len(raw), maxRecentKeyChars)
	}
	eng.ClearHIDBuffer()
}

func TestWhitelistCapturesAndBlackBoxControls(t *testing.T) {
	eng, _ := newTestEngine(t, usbdrv.SceneBadUSBDucky, true)
	defer eng.Stop()
	_, _ = eng.ScanNow(context.Background())

	if err := eng.TrustDevice("missing-bus", "lbl"); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("TrustDevice(missing) err=%v, want ErrDeviceNotFound", err)
	}
	if err := eng.TrustDevice("1-1", "Lab Rubber Ducky"); err != nil {
		t.Fatalf("TrustDevice: %v", err)
	}
	trusted := eng.ListTrustedDevices()
	if len(trusted) != 1 || trusted[0].Name != "Lab Rubber Ducky" {
		t.Fatalf("ListTrustedDevices=%+v", trusted)
	}
	if dev, ok := eng.AuditDeviceByBusID("1-1"); !ok || !dev.KnownTrusted {
		t.Fatalf("expected device 1-1 trusted after TrustDevice: %+v", dev)
	}
	if err := eng.RemoveTrustedDevice(trusted[0].Key); err != nil {
		t.Fatalf("RemoveTrustedDevice: %v", err)
	}
	if len(eng.ListTrustedDevices()) != 0 {
		t.Fatal("expected empty trusted list after RemoveTrustedDevice")
	}
	if err := eng.TrustDevice("1-1", "Temp"); err != nil {
		t.Fatalf("TrustDevice re-add: %v", err)
	}
	if err := eng.ClearTrustedDevices(false); !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("ClearTrustedDevices(false) err=%v, want ErrConfirmRequired", err)
	}
	if err := eng.ClearTrustedDevices(true); err != nil {
		t.Fatalf("ClearTrustedDevices(true): %v", err)
	}

	// Exports, captures, and BlackBox control.
	if _, err := eng.ExportReport("xml", "bad"); !errors.Is(err, ErrInvalidExportFormat) {
		t.Fatalf("ExportReport(xml) err=%v, want ErrInvalidExportFormat", err)
	}
	jsonPath, err := eng.ExportReport("json", "audit_ducky")
	if err != nil {
		t.Fatalf("ExportReport(json): %v", err)
	}
	if _, err := os.Stat(jsonPath); err != nil {
		t.Fatalf("exported json missing at %s: %v", jsonPath, err)
	}
	csvPath, err := eng.ExportReport("csv", "audit_ducky")
	if err != nil {
		t.Fatalf("ExportReport(csv): %v", err)
	}
	if _, err := os.Stat(csvPath); err != nil {
		t.Fatalf("exported csv missing at %s: %v", csvPath, err)
	}
	caps, err := eng.ListCaptures()
	if err != nil || len(caps) == 0 {
		t.Fatalf("ListCaptures got %+v err=%v", caps, err)
	}
	rec, err := eng.LoadCapture("audit_ducky")
	if err != nil || rec.Kind != usbstore.KindAudit {
		t.Fatalf("LoadCapture got %+v err=%v", rec, err)
	}
	if err := eng.DeleteCapture(rec.Name, false); !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("DeleteCapture(false) err=%v, want ErrConfirmRequired", err)
	}
	if err := eng.DeleteCapture(rec.Name, true); err != nil {
		t.Fatalf("DeleteCapture(true): %v", err)
	}

	bb, err := eng.ControlBlackBox("disarm")
	if err != nil || bb.Armed {
		t.Fatalf("ControlBlackBox(disarm) got %+v err=%v", bb, err)
	}
	bb, err = eng.ControlBlackBox("arm")
	if err != nil || !bb.Armed {
		t.Fatalf("ControlBlackBox(arm) got %+v err=%v", bb, err)
	}
	bb, err = eng.ControlBlackBox("auto_off")
	if err != nil || bb.AutoSave {
		t.Fatalf("ControlBlackBox(auto_off) got %+v err=%v", bb, err)
	}
	bb, err = eng.ControlBlackBox("auto_on")
	if err != nil || !bb.AutoSave {
		t.Fatalf("ControlBlackBox(auto_on) got %+v err=%v", bb, err)
	}
	bb, err = eng.ControlBlackBox("dump")
	if err != nil || bb.LastDumpFile == "" {
		t.Fatalf("ControlBlackBox(dump) got %+v err=%v", bb, err)
	}
	bb, err = eng.ControlBlackBox("clear")
	if err != nil || bb.BufferedSamples != 0 {
		t.Fatalf("ControlBlackBox(clear) got %+v err=%v", bb, err)
	}
	if _, err := eng.ControlBlackBox("bogus"); !errors.Is(err, ErrInvalidBlackBoxAction) {
		t.Fatalf("ControlBlackBox(bogus) err=%v, want ErrInvalidBlackBoxAction", err)
	}

	// Nil store error paths.
	engNoStore, _ := newTestEngine(t, usbdrv.SceneADBDeviceMode, false)
	defer engNoStore.Stop()
	if err := engNoStore.TrustDevice("1-1", ""); !errors.Is(err, ErrNoStore) {
		t.Fatalf("nil known store err=%v", err)
	}
	if err := engNoStore.RemoveTrustedDevice("k"); !errors.Is(err, ErrNoStore) {
		t.Fatalf("nil known store remove err=%v", err)
	}
	if err := engNoStore.ClearTrustedDevices(true); !errors.Is(err, ErrNoStore) {
		t.Fatalf("nil known store clear err=%v", err)
	}
	if _, err := engNoStore.ExportReport("json", "x"); !errors.Is(err, ErrNoStore) {
		t.Fatalf("nil capture store export err=%v", err)
	}
	if _, err := engNoStore.ListCaptures(); !errors.Is(err, ErrNoStore) {
		t.Fatalf("nil capture store list err=%v", err)
	}
	if _, err := engNoStore.LoadCapture("x"); !errors.Is(err, ErrNoStore) {
		t.Fatalf("nil capture store load err=%v", err)
	}
	if err := engNoStore.DeleteCapture("x", true); !errors.Is(err, ErrNoStore) {
		t.Fatalf("nil capture store delete err=%v", err)
	}
	if _, err := engNoStore.ControlBlackBox("dump"); !errors.Is(err, ErrNoStore) {
		t.Fatalf("nil capture store dump err=%v", err)
	}
}

func TestEventBusAndPreTriggerRingWraparound(t *testing.T) {
	bus := NewUSBEventBus()
	if bus.LatestSeq() != 0 {
		t.Fatalf("empty LatestSeq=%d, want 0", bus.LatestSeq())
	}
	if evs, next := bus.Poll(0, 10); len(evs) != 0 || next != 0 {
		t.Fatalf("empty Poll got %v %d", evs, next)
	}
	for i := range 300 {
		bus.Publish(USBEvent{Type: EventUSBAttached, Summary: "dev", Details: map[string]any{"i": i}})
	}
	if bus.LatestSeq() != 300 {
		t.Fatalf("LatestSeq=%d, want 300", bus.LatestSeq())
	}
	evs, next := bus.Poll(290, 5)
	if len(evs) != 5 || evs[0].Seq != 291 || next != 295 {
		t.Fatalf("Poll(290, 5) got len=%d first=%d next=%d", len(evs), evs[0].Seq, next)
	}
	evs2, next2 := bus.Poll(next, 500)
	if len(evs2) != 5 || next2 != 300 {
		t.Fatalf("Poll(295, 500) got len=%d next=%d", len(evs2), next2)
	}

	ring := NewPreTriggerRing()
	for i := range 80 {
		ring.Push(PreTriggerFrame{DeltaMA: float64(i)})
	}
	if ring.Len() != preTriggerRingCap {
		t.Fatalf("ring.Len()=%d, want %d", ring.Len(), preTriggerRingCap)
	}
	frames := ring.Snapshot()
	if len(frames) != preTriggerRingCap || frames[0].DeltaMA != 16 || frames[len(frames)-1].DeltaMA != 79 {
		t.Fatalf("ring wraparound order mismatch: first=%.0f last=%.0f", frames[0].DeltaMA, frames[len(frames)-1].DeltaMA)
	}
	ring.Clear()
	if ring.Len() != 0 || len(ring.Snapshot()) != 0 {
		t.Fatal("ring.Clear did not reset ring")
	}
}

func TestPowerPhysicsGuardAndSagFault(t *testing.T) {
	// Idle bus with |ΔI| < 25 mA and no sag/fake-flash MUST clamp AE false positives.
	fakeAE := usbml.PowerFlashAnomaly{Valid: true, AnomalyZ: 4.5, IsAnomaly: true, FaultReason: "False_Idle_Spike"}
	clamped := applyPowerPhysicsGuard(
		usbdrv.HostModeHost, 0, usbdrv.PowerSample{VBUSMV: 5010}, 10, 5,
		CableVerdictIdleNoLoad, nil, fakeAE,
	)
	if clamped.IsAnomaly || clamped.FaultReason != "" {
		t.Fatalf("idle physics guard failed to clamp AE: %+v", clamped)
	}

	// Real sag fault with attached device MUST NOT be clamped.
	verdict, _ := classifyCableVerdict(usbdrv.HostModeHost, 1, usbdrv.PowerSample{VBUSMV: 4480}, 820, 420)
	if verdict != CableVerdictSagFault {
		t.Fatalf("verdict=%q, want SAG_FAULT", verdict)
	}
	kept := applyPowerPhysicsGuard(
		usbdrv.HostModeHost, 1, usbdrv.PowerSample{VBUSMV: 4480}, 820, 420,
		verdict, nil, fakeAE,
	)
	if !kept.IsAnomaly {
		t.Fatal("real sag fault was incorrectly clamped by physics guard")
	}

	// Fake flash report MUST NOT be clamped even on nominal VBUS.
	keptFlash := applyPowerPhysicsGuard(
		usbdrv.HostModeHost, 1, usbdrv.PowerSample{VBUSMV: 4980}, 120, 30,
		CableVerdictDataPower, &usbparse.FlashHonestyReport{Verdict: usbparse.VerdictFakeWraparound}, fakeAE,
	)
	if !keptFlash.IsAnomaly {
		t.Fatal("fake flash fault was incorrectly clamped by physics guard")
	}
}

func TestConcurrentLifecycleRaceAndCleanTeardown(t *testing.T) {
	baseG := runtime.NumGoroutine()
	eng, tr := newTestEngine(t, usbdrv.SceneBadUSBDucky, true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Idempotent second Start must succeed without spawning duplicate workers.
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("second Start: %v", err)
	}

	scenes := usbdrv.AllSimScenes()
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var cursor uint64
			for i := range 12 {
				_ = eng.Snapshot()
				_, cursor = eng.PollEvents(cursor, 16)
				if id == 0 && i%3 == 0 {
					_ = eng.SetSimScene(scenes[i%len(scenes)])
				}
				if id == 1 && i%4 == 0 {
					_ = eng.SetHIDShield(i%8 == 0)
				}
				if id == 2 && i%3 == 0 {
					_ = eng.RunCableTest(ctx)
				}
				if id == 3 && i%3 == 0 {
					_, _ = eng.ScanNow(ctx)
				}
				time.Sleep(5 * time.Millisecond)
			}
		}(worker)
	}
	wg.Wait()

	// Stop must cleanly terminate all workers, release HID grabs, and close transport.
	eng.Stop()
	eng.Stop() // idempotent second Stop

	if tr.HIDShieldEnabled() {
		t.Fatal("Stop() failed to release HIDShield grabs")
	}
	if err := eng.Start(ctx); !errors.Is(err, usbdrv.ErrClosed) {
		t.Fatalf("Start after Stop err=%v, want ErrClosed", err)
	}
	// Snapshot after Stop must still be safe.
	_ = eng.Snapshot()

	deadline := time.Now().Add(500 * time.Millisecond)
	for runtime.NumGoroutine() > baseG+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseG+2 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseG, after)
	}
}

func TestDetachEventAndCSVEmptyExport(t *testing.T) {
	eng, _ := newTestEngine(t, usbdrv.SceneBenignMouseMIDI, true)
	defer eng.Stop()

	_, _ = eng.ScanNow(context.Background())
	cursor := eng.Events().LatestSeq()
	// Switching directly via transport without resetting prevNodes simulates live unplug!
	eng.Transport().SetScene(usbdrv.SceneChargeOnlyCable)
	_, _ = eng.ScanNow(context.Background())

	evs, _ := eng.PollEvents(cursor, 32)
	if !hasEventType(evs, EventUSBDetached) {
		t.Fatalf("expected USB_DETACHED event on unplug, got: %+v", evs)
	}
	if _, err := eng.ExportReport("csv", "empty_devices"); err != nil {
		t.Fatalf("ExportReport(csv, 0 devices): %v", err)
	}
}

func TestHIDBurstNetBadUSBVsBenign(t *testing.T) {
	eng, _ := newTestEngine(t, usbdrv.SceneBenignMouseMIDI, false)
	defer eng.Stop()

	// Poll full benign stream (mouse + 4 slow human keystrokes).
	for range 3 {
		eng.pollHIDOnce(time.Now().UTC())
	}
	benignMetrics, benignML := eng.AnalyzeHIDBurst()
	if benignMetrics.IsRoboticBurst {
		t.Fatalf("benign stream flagged robotic: %+v", benignMetrics)
	}
	if benignML.Valid && benignML.ClassIdx == usbml.HIDBurstInjectionClassIdx {
		t.Fatalf("benign stream misclassified as injection: %+v", benignML)
	}

	// Switch to BadUSB Ducky stream (11 ms robotic GUI+R + powershell payload).
	if err := eng.SetSimScene(usbdrv.SceneBadUSBDucky); err != nil {
		t.Fatalf("SetSimScene(badusb): %v", err)
	}
	for range 7 {
		eng.pollHIDOnce(time.Now().UTC())
	}
	badMetrics, badML := eng.AnalyzeHIDBurst()
	if !badMetrics.IsRoboticBurst || badMetrics.MeanIKIMs > 25 {
		t.Fatalf("badusb stream not detected as robotic: %+v", badMetrics)
	}
	if !badML.Valid || badML.ClassIdx != usbml.HIDBurstInjectionClassIdx {
		t.Fatalf("badusb HIDBurstNet expected BadUSB_Ducky_Injection (idx=%d), got %+v", usbml.HIDBurstInjectionClassIdx, badML)
	}
	if !benignML.Valid || benignML.ClassIdx == usbml.HIDBurstInjectionClassIdx {
		t.Fatalf("benign HIDBurstNet expected non-injection human class, got %+v", benignML)
	}
}

func TestAdvisorEdgeCasesAndCancelledContexts(t *testing.T) {
	// Idle USB Host ready (0 devices, HostModeHost).
	idleSnap := EngineSnapshot{
		Topology: TopologySnapshot{HostState: usbdrv.HostState{Mode: usbdrv.HostModeHost}},
		Power:    PowerCableSnapshot{CableVerdict: CableVerdictIdleNoLoad},
	}
	adv := BuildAdvisorReport(idleSnap)
	home := BuildHomeVerdict(idleSnap)
	if home.StatusLevel != StatusSafe || home.Headline != "USB HOST READY" || home.WorstGrade != "-" {
		t.Fatalf("idle home=%+v adv=%+v", home, adv)
	}

	// Power sag fault + Grade B/C device + storage risk files + HIDShield OFF.
	warnSnap := EngineSnapshot{
		Topology: TopologySnapshot{
			HostState: usbdrv.HostState{Mode: usbdrv.HostModeHost},
			Devices: []AuditedDevice{
				{Node: usbdrv.USBDeviceNode{USBDeviceIdentity: usbdrv.USBDeviceIdentity{VID: 0x1234, PID: 0x5678}}, Audit: usbparse.BadUSBAudit{Grade: "C", Summary: "Programmable"}},
				{Node: usbdrv.USBDeviceNode{USBDeviceTopology: usbdrv.USBDeviceTopology{SysName: "1-2"}}, Audit: usbparse.BadUSBAudit{Grade: "B", Summary: "Minor"}},
			},
		},
		Power:   PowerCableSnapshot{CableVerdict: CableVerdictSagFault, Sample: usbdrv.PowerSample{VBUSMV: 4400}, DeltaMV: 450, DeltaMA: 850},
		Storage: StorageSnapshot{RiskReport: &RiskScanReport{RiskCount: 1, SuspiciousFiles: []string{"autorun.inf"}}},
	}
	advWarn := BuildAdvisorReport(warnSnap)
	if !hasAdvisorCode(advWarn, "POWER_SAG_FAULT") || !hasAdvisorCode(advWarn, "ELEVATED_USB_DEVICE") || !hasAdvisorCode(advWarn, "STORAGE_RISK_FILES") {
		t.Fatalf("warnSnap advisor missing expected findings: %+v", advWarn)
	}
	if BuildHomeVerdict(warnSnap).StatusLevel != StatusCritical {
		t.Fatalf("expected StatusCritical on POWER_SAG_FAULT")
	}

	// Charge-only warning without sag anomaly produces StatusWarn.
	chgSnap := EngineSnapshot{
		Topology: TopologySnapshot{HostState: usbdrv.HostState{Mode: usbdrv.HostModeHost}},
		Power:    PowerCableSnapshot{CableVerdict: CableVerdictChargeOnly, DeltaMA: 180, DeltaMV: 60},
	}
	if BuildHomeVerdict(chgSnap).StatusLevel != StatusWarn {
		t.Fatalf("expected StatusWarn for charge-only cable")
	}

	// Cancelled context & storage error paths.
	eng, _ := newTestEngine(t, usbdrv.SceneChargeOnlyCable, false)
	defer eng.Stop()
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := eng.ScanNow(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanNow(canceled) err=%v", err)
	}
	if _, err := eng.RefreshStorage(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RefreshStorage(canceled) err=%v", err)
	}
	if _, err := eng.InspectStorageFS(cctx, "sda"); !errors.Is(err, context.Canceled) {
		t.Fatalf("InspectStorageFS(canceled) err=%v", err)
	}
	if _, err := eng.ScanStorageRisk(cctx, "/media/x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanStorageRisk(canceled) err=%v", err)
	}
	if _, err := eng.MountStoragePartition(cctx, "/dev/sda1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("MountStoragePartition(canceled) err=%v", err)
	}
	if _, err := eng.RunFakeFlashTest(cctx, "/media/x", 0, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunFakeFlashTest(canceled) err=%v", err)
	}
	if _, err := eng.InspectStorageFS(context.Background(), ""); !errors.Is(err, usbdrv.ErrNotUSBDevice) {
		t.Fatalf("InspectStorageFS(no storage) err=%v", err)
	}
	if _, err := eng.ScanStorageRisk(context.Background(), "/dev/sdz9"); !errors.Is(err, ErrStorageNotMounted) {
		t.Fatalf("ScanStorageRisk(unmounted dev) err=%v", err)
	}
	if _, err := eng.RunFakeFlashTest(context.Background(), "/dev/sdz9", 0, true); !errors.Is(err, ErrStorageNotMounted) {
		t.Fatalf("RunFakeFlashTest(unmounted dev) err=%v", err)
	}

	// Post-tare delta calculation + bounded power history cap (> 64 samples).
	eng.TarePower()
	for range maxPowerHistory + 5 {
		eng.samplePowerOnce(time.Now().UTC())
	}
	if len(eng.Snapshot().Power.HistoryMV) != maxPowerHistory {
		t.Fatalf("HistoryMV len=%d, want %d", len(eng.Snapshot().Power.HistoryMV), maxPowerHistory)
	}
}

func hasEventType(evs []USBEvent, want EventType) bool {
	for _, ev := range evs {
		if ev.Type == want {
			return true
		}
	}
	return false
}

func hasAdvisorCode(rep AdvisorReport, code string) bool {
	for _, f := range rep.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}
