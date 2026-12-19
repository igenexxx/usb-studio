package usbengine

import (
	"context"
	"sync"
	"time"

	"usb-studio/internal/config"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
	"usb-studio/internal/usbstore"
)

const (
	defaultPowerInterval   = 500 * time.Millisecond
	defaultHIDMIDIInterval = 35 * time.Millisecond
	defaultTopoInterval    = 2 * time.Second
	maxPowerHistory        = 64
	maxHIDEventHistory     = 64
	maxMIDIEventHistory    = 64
	blackBoxCooldown       = 5 * time.Second
)

// EngineConfig supplies all constructor-injected dependencies for Engine.
type EngineConfig struct {
	Transport    usbdrv.Transport
	Suite        *usbml.Suite
	Settings     config.Settings
	ConfigPath   string
	KnownStore   *usbstore.KnownUSBStore
	CaptureStore *usbstore.Store
	SimMode      bool
	PollInterval time.Duration
}

type engineDeps struct {
	tr           usbdrv.Transport
	suite        *usbml.Suite
	cfgPath      string
	known        *usbstore.KnownUSBStore
	captures     *usbstore.Store
	events       *USBEventBus
	simMode      bool
	pollInterval time.Duration
}

type engineWorkspaces struct {
	threatWS   usbml.ThreatWorkspace
	hidWS      usbml.HIDBurstWorkspace
	powerWS    usbml.PowerFlashWorkspace
	threatFeat [usbml.ThreatFeatDim]float32
	hidFeat    [usbml.HIDBurstChannels * usbml.HIDBurstSeqLen]float32
	powerFeat  [usbml.PowerFlashFeatDim]float32
}

type topologyState struct {
	snap          TopologySnapshot
	prevNodes     map[string]usbdrv.USBDeviceNode
	alertedBadUSB map[string]bool
	probe         usbdrv.ProbeResult
}

type hidState struct {
	snap          HIDSnapshot
	tracker       usbparse.HIDBurstTracker
	timing        hidTimingWindow
	alertedInject bool
}

type midiState struct {
	snap        MIDISnapshot
	lastClockAt time.Time
	clockDeltas []float64
}

type powerState struct {
	snap        PowerCableSnapshot
	tared       bool
	lastVerdict CableVerdict
	sagAlerted  bool
	ring        *PreTriggerRing
}

type storageState struct {
	snap StorageSnapshot
}

type blackBoxState struct {
	snap           BlackBoxSnapshot
	lastDumpByType map[EventType]time.Time
}

type engineState struct {
	topo      topologyState
	hid       hidState
	midi      midiState
	power     powerState
	storage   storageState
	bb        blackBoxState
	settings  config.Settings
	updatedAt time.Time
}

type engineRuntime struct {
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	running bool
	closed  bool
}

// Engine is the thread-safe concurrent orchestrator for usb-studio.
type Engine struct {
	hwMu    sync.Mutex
	mu      sync.Mutex
	deps    engineDeps
	ws      engineWorkspaces
	state   engineState
	runtime engineRuntime
}

// New constructs an Engine with dependency injection and enforces safe defaults (HIDShield ON).
func New(cfg EngineConfig) (*Engine, error) {
	if cfg.Transport == nil {
		return nil, ErrNoTransport
	}
	settings := normalizeInitialSettings(cfg.Settings)
	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPowerInterval
	}
	simMode := cfg.SimMode || cfg.Transport.IsSim()

	_ = cfg.Transport.SetHIDShield(settings.HIDShieldEnabled)
	probe := cfg.Transport.ProbeHardware()
	host := cfg.Transport.HostState()

	return &Engine{
		deps: engineDeps{
			tr:           cfg.Transport,
			suite:        cfg.Suite,
			cfgPath:      cfg.ConfigPath,
			known:        cfg.KnownStore,
			captures:     cfg.CaptureStore,
			events:       NewUSBEventBus(),
			simMode:      simMode,
			pollInterval: pollInterval,
		},
		state: initEngineState(settings, probe, host),
	}, nil
}

func normalizeInitialSettings(s config.Settings) config.Settings {
	if s.DefaultProbeSizeMB == 0 {
		return config.DefaultSettings()
	}
	return s.Sanitize()
}

func initEngineState(settings config.Settings, probe usbdrv.ProbeResult, host usbdrv.HostState) engineState {
	return engineState{
		topo: topologyState{
			snap:          TopologySnapshot{HostState: host},
			prevNodes:     make(map[string]usbdrv.USBDeviceNode),
			alertedBadUSB: make(map[string]bool),
			probe:         probe,
		},
		hid:     hidState{snap: HIDSnapshot{ShieldEnabled: settings.HIDShieldEnabled}},
		power:   powerState{snap: PowerCableSnapshot{CableVerdict: initialCableVerdict(host.Mode)}, ring: NewPreTriggerRing()},
		storage: storageState{snap: StorageSnapshot{ProbeSizeMB: settings.DefaultProbeSizeMB}},
		bb: blackBoxState{
			snap:           BlackBoxSnapshot{Armed: true, AutoSave: settings.BlackBoxAuto},
			lastDumpByType: make(map[EventType]time.Time),
		},
		settings:  settings,
		updatedAt: time.Now().UTC(),
	}
}

// Start launches the background topology, power, and HID/MIDI workers (idempotent).
func (e *Engine) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	if e.runtime.closed {
		e.mu.Unlock()
		return usbdrv.ErrClosed
	}
	if e.runtime.running {
		e.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	e.runtime.cancel = cancel
	e.runtime.running = true
	e.mu.Unlock()

	_, _ = e.ScanNow(runCtx)
	e.samplePowerOnce(time.Now().UTC())
	_, _ = e.RefreshStorage(runCtx)

	e.launchWorkers(runCtx)
	return nil
}

// Stop cancels all background workers, waits for clean exit, releases HID grabs, and closes transport.
func (e *Engine) Stop() {
	_ = e.Close()
}

// Close cancels workers, waits for completion, releases all HIDShield grabs, and closes transport.
func (e *Engine) Close() error {
	e.mu.Lock()
	cancel := e.runtime.cancel
	alreadyClosed := e.runtime.closed
	e.runtime.running = false
	e.runtime.closed = true
	e.runtime.cancel = nil
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	e.runtime.wg.Wait()
	if alreadyClosed {
		return nil
	}

	e.hwMu.Lock()
	grabErr := e.deps.tr.ReleaseAllHIDGrabs()
	closeErr := e.deps.tr.Close()
	e.hwMu.Unlock()

	e.mu.Lock()
	e.state.hid.snap.ShieldEnabled = false
	e.state.updatedAt = time.Now().UTC()
	e.mu.Unlock()

	if closeErr != nil {
		return closeErr
	}
	return grabErr
}

// ProbeHardware queries the underlying transport for live non-root Linux USB availability.
func (e *Engine) ProbeHardware() usbdrv.ProbeResult {
	e.hwMu.Lock()
	res := e.deps.tr.ProbeHardware()
	e.hwMu.Unlock()

	e.mu.Lock()
	e.state.topo.probe = res
	e.mu.Unlock()
	return res
}

// SetSimScene switches the active simulation scene, resets transient state, and rescans immediately.
func (e *Engine) SetSimScene(scene usbdrv.SimScene) error {
	if scene < usbdrv.SceneADBDeviceMode || int(scene) >= len(usbdrv.AllSimScenes()) {
		return ErrInvalidScene
	}
	e.mu.Lock()
	shield := e.state.settings.HIDShieldEnabled
	e.mu.Unlock()

	e.hwMu.Lock()
	e.deps.tr.SetScene(scene)
	_ = e.deps.tr.SetHIDShield(shield)
	probe := e.deps.tr.ProbeHardware()
	host := e.deps.tr.HostState()
	e.hwMu.Unlock()

	e.resetSceneState(probe, host, shield)
	_, _ = e.ScanNow(context.Background())
	e.samplePowerOnce(time.Now().UTC())
	_, _ = e.RefreshStorage(context.Background())
	return nil
}

func (e *Engine) resetSceneState(probe usbdrv.ProbeResult, host usbdrv.HostState, shield bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.state.topo.probe = probe
	e.state.topo.snap.HostState = host
	e.state.topo.snap.SelectedIdx = 0
	clear(e.state.topo.prevNodes)
	clear(e.state.topo.alertedBadUSB)

	e.state.hid.tracker.Reset()
	e.state.hid.timing.reset()
	e.state.hid.snap = HIDSnapshot{ShieldEnabled: shield}
	e.state.hid.alertedInject = false
	e.state.midi = midiState{}

	e.state.power.tared = false
	e.state.power.lastVerdict = ""
	e.state.power.sagAlerted = false
	e.state.power.ring.Clear()
	e.state.power.snap = PowerCableSnapshot{CableVerdict: initialCableVerdict(host.Mode)}

	e.state.storage.snap = StorageSnapshot{ProbeSizeMB: e.state.settings.DefaultProbeSizeMB}
	clear(e.state.bb.lastDumpByType)
	e.state.bb.snap.BufferedSamples = 0
	e.state.updatedAt = time.Now().UTC()
}

// UpdateSettings applies fn to a copy of Settings, sanitizes, persists if configured, and syncs engine state.
func (e *Engine) UpdateSettings(fn func(*config.Settings)) error {
	e.mu.Lock()
	prev := e.state.settings
	next := prev
	e.mu.Unlock()

	if fn != nil {
		fn(&next)
	}
	next = next.Sanitize()

	if e.deps.cfgPath != "" {
		if err := config.Save(e.deps.cfgPath, next); err != nil {
			return err
		}
	}
	if next.HIDShieldEnabled != prev.HIDShieldEnabled {
		if err := e.SetHIDShield(next.HIDShieldEnabled); err != nil {
			return err
		}
	}

	e.mu.Lock()
	e.state.settings = next
	e.state.bb.snap.AutoSave = next.BlackBoxAuto
	e.state.storage.snap.ProbeSizeMB = next.DefaultProbeSizeMB
	e.state.updatedAt = time.Now().UTC()
	e.mu.Unlock()
	return nil
}

// PollEvents returns up to limit USBEvent records after afterSeq along with the next cursor.
func (e *Engine) PollEvents(afterSeq uint64, limit int) ([]USBEvent, uint64) {
	return e.deps.events.Poll(afterSeq, limit)
}

// Events returns the underlying USBEventBus.
func (e *Engine) Events() *USBEventBus { return e.deps.events }

// Transport returns the injected hardware or simulation Transport.
func (e *Engine) Transport() usbdrv.Transport { return e.deps.tr }
