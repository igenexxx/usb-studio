package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// AppDirName is the canonical configuration and data directory name for usb-studio.
	AppDirName = "usb-studio"
	// DefaultProbeSizeMB is the safe default flash honesty probe size in MiB.
	DefaultProbeSizeMB = 16
	// MediumProbeSizeMB is the medium flash honesty probe tier in MiB.
	MediumProbeSizeMB = 64
	// MaxProbeSizeMB is the maximum permitted flash honesty probe size in MiB.
	MaxProbeSizeMB = 256
)

// AllowedProbeSizesMB is the SSOT ordered list of permitted flash honesty probe sizes.
var AllowedProbeSizesMB = []int{DefaultProbeSizeMB, MediumProbeSizeMB, MaxProbeSizeMB}

// Settings holds persisted user-configurable usb-studio options stored at
// $HOME/.config/usb-studio/config.json (0600 atomic write).
// Domain invariants:
//   - HIDShieldEnabled MUST default to true (BadUSB defense active by default).
//   - AutoMountInspect MUST default to false (non-destructive storage isolation).
//   - DefaultProbeSizeMB MUST default to 16 and clamp strictly to 16 | 64 | 256.
//   - MCPEnabled MUST default to false (Default-Deny Opt-In Invariant).
type Settings struct {
	ExpertMode         bool `json:"expert_mode"`
	HIDShieldEnabled   bool `json:"hid_shield_enabled"`
	AutoMountInspect   bool `json:"auto_mount_inspect"`
	DefaultProbeSizeMB int  `json:"default_probe_size_mb"`
	BlackBoxAuto       bool `json:"blackbox_auto"`
	MCPEnabled         bool `json:"mcp_enabled"`
}

// DefaultSettings returns the canonical safe-by-default usb-studio settings.
func DefaultSettings() Settings {
	return Settings{
		ExpertMode:         false,
		HIDShieldEnabled:   true,
		AutoMountInspect:   false,
		DefaultProbeSizeMB: DefaultProbeSizeMB,
		BlackBoxAuto:       true,
		MCPEnabled:         false,
	}
}

// Sanitize clamps out-of-range fields to valid hardware-safe domain values.
func (s Settings) Sanitize() Settings {
	s.DefaultProbeSizeMB = ClampProbeSizeMB(s.DefaultProbeSizeMB)
	return s
}

// IsValidProbeSizeMB reports whether mb is one of the allowed probe tiers (16, 64, or 256).
func IsValidProbeSizeMB(mb int) bool {
	for _, allowed := range AllowedProbeSizesMB {
		if mb == allowed {
			return true
		}
	}
	return false
}

// ClampProbeSizeMB snaps any integer probe size to the nearest allowed tier in {16, 64, 256}.
func ClampProbeSizeMB(mb int) int {
	if mb <= 40 {
		return DefaultProbeSizeMB
	}
	if mb <= 160 {
		return MediumProbeSizeMB
	}
	return MaxProbeSizeMB
}

// DefaultPath returns $HOME/.config/usb-studio/config.json.
func DefaultPath() (string, error) {
	return resolveConfigSubpath("config.json")
}

// KnownUSBPath returns $HOME/.config/usb-studio/known_usb.json.
func KnownUSBPath() (string, error) {
	return resolveConfigSubpath("known_usb.json")
}

// ModelsOverrideDir returns $HOME/.config/usb-studio/models for hot-swap .czml overrides.
func ModelsOverrideDir() (string, error) {
	return resolveConfigSubpath("models")
}

// DefaultDataDir returns $HOME/usb-studio for sandboxed captures and CSV exports.
func DefaultDataDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, AppDirName), nil
}

// CapturesDir returns $HOME/usb-studio/captures.
func CapturesDir() (string, error) {
	base, err := DefaultDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "captures"), nil
}

// ExportsDir returns $HOME/usb-studio/exports.
func ExportsDir() (string, error) {
	base, err := DefaultDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "exports"), nil
}

func resolveConfigSubpath(elem string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", AppDirName, elem), nil
}

// Load reads settings from path; missing files return DefaultSettings with nil error.
func Load(path string) (Settings, error) {
	def := DefaultSettings()
	if path == "" {
		return def, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return def, nil
		}
		return def, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := def
	if err := json.Unmarshal(data, &cfg); err != nil {
		return def, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg.Sanitize(), nil
}

// Save atomically persists settings with strict 0600 permissions.
func Save(path string, cfg Settings) error {
	if path == "" {
		return errors.New("config path is empty")
	}
	cfg = cfg.Sanitize()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir %s: %w", dir, err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	raw = append(raw, '\n')
	return atomicWriteFile(path, raw)
}

func atomicWriteFile(dst string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(dst), ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmp := f.Name()
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp config: %w", errors.Join(writeErr, closeErr))
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename temp config: %w", err)
	}
	return nil
}
