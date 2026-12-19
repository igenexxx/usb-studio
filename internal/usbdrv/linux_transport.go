package usbdrv

import (
	"sync"
	"syscall"
	"time"

	"usb-studio/internal/usbparse"
)

const (
	defaultSysRoot        = "/sys"
	defaultDevRoot        = "/dev"
	defaultRunRoot        = "/run"
	defaultProcMountsPath = "/proc/self/mounts"
	defaultPollInterval   = 500 * time.Millisecond
	preferredUDCName      = "3f980000.usb"
)

type ioctlFn func(fd, req, arg uintptr) syscall.Errno
type mountExecFn func(devNode string) (string, error)

// LinuxConfig injects filesystem roots so LinuxTransport can be tested hermetically without root.
type LinuxConfig struct {
	SysRoot          string
	DevRoot          string
	RunRoot          string
	ProcMountsPath   string
	PollInterval     time.Duration
	ForceHotplugPoll bool
}

// DefaultLinuxConfig returns canonical non-root Linux sysfs/devfs/udev paths.
func DefaultLinuxConfig() LinuxConfig {
	return LinuxConfig{
		SysRoot:        defaultSysRoot,
		DevRoot:        defaultDevRoot,
		RunRoot:        defaultRunRoot,
		ProcMountsPath: defaultProcMountsPath,
		PollInterval:   defaultPollInterval,
	}
}

type openHIDHandle struct {
	fd      int
	dev     ExternalHIDDevice
	grabbed bool
}

type linuxHIDState struct {
	mu            sync.Mutex
	shieldEnabled bool
	handles       map[string]*openHIDHandle
}

type openMIDIHandle struct {
	fd     int
	parser usbparse.MIDIParser
}

type linuxMIDIState struct {
	mu      sync.Mutex
	handles map[string]*openMIDIHandle
}

type linuxPowerState struct {
	mu           sync.Mutex
	hasBaseline  bool
	baseBatMV    float32
	baseCurrentM float32
}

// LinuxTransport implements Transport using exclusively non-root Linux interfaces.
type LinuxTransport struct {
	cfg       LinuxConfig
	ioctl     ioctlFn
	mountExec mountExecFn
	hid       linuxHIDState
	midi      linuxMIDIState
	power     linuxPowerState
	closeMu   sync.RWMutex
	closed    bool
}

// NewLinuxTransport constructs a non-root Linux USB transport with normalized config defaults.
func NewLinuxTransport(cfg LinuxConfig) *LinuxTransport {
	if cfg.SysRoot == "" {
		cfg.SysRoot = defaultSysRoot
	}
	if cfg.DevRoot == "" {
		cfg.DevRoot = defaultDevRoot
	}
	if cfg.RunRoot == "" {
		cfg.RunRoot = defaultRunRoot
	}
	if cfg.ProcMountsPath == "" {
		cfg.ProcMountsPath = defaultProcMountsPath
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	return &LinuxTransport{
		cfg:       cfg,
		ioctl:     realIoctlVal,
		mountExec: execUdisksMount,
		hid:       linuxHIDState{handles: make(map[string]*openHIDHandle)},
		midi:      linuxMIDIState{handles: make(map[string]*openMIDIHandle)},
	}
}

func realIoctlVal(fd, req, arg uintptr) syscall.Errno {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg)
	return errno
}

// IsSim reports false for real Linux hardware transport.
func (t *LinuxTransport) IsSim() bool { return false }

// SceneName returns "hardware" for real Linux hardware transport.
func (t *LinuxTransport) SceneName() string { return "hardware" }

// SetScene is a no-op for real Linux hardware transport.
func (t *LinuxTransport) SetScene(SimScene) {}

func (t *LinuxTransport) isClosed() bool {
	t.closeMu.RLock()
	defer t.closeMu.RUnlock()
	return t.closed
}
