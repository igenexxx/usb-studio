package config

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDefaultSettingsSafetyInvariants(t *testing.T) {
	def := DefaultSettings()
	if def.MCPEnabled {
		t.Fatal("MCPEnabled MUST default to false (Default-Deny Opt-In Invariant)")
	}
	if !def.HIDShieldEnabled {
		t.Fatal("HIDShieldEnabled MUST default to true (HIDShield Default-On Invariant)")
	}
	if def.AutoMountInspect {
		t.Fatal("AutoMountInspect MUST default to false (Non-Destructive Storage Invariant)")
	}
	if def.DefaultProbeSizeMB != 16 {
		t.Fatalf("DefaultProbeSizeMB = %d, want 16", def.DefaultProbeSizeMB)
	}
	if !def.BlackBoxAuto {
		t.Fatal("BlackBoxAuto MUST default to true")
	}
	if def.ExpertMode {
		t.Fatal("ExpertMode MUST default to false (Simple Mode first)")
	}
}

func TestSettingsSanitizeAndProbeSizeClamping(t *testing.T) {
	cases := []struct {
		name string
		in   Settings
		want int
	}{
		{name: "zero_value_clamps_to_16", in: Settings{}, want: 16},
		{name: "negative_clamps_to_16", in: Settings{DefaultProbeSizeMB: -512}, want: 16},
		{name: "below_16_clamps_to_16", in: Settings{DefaultProbeSizeMB: 8}, want: 16},
		{name: "exact_16_preserved", in: Settings{DefaultProbeSizeMB: 16}, want: 16},
		{name: "lower_mid_snaps_to_16", in: Settings{DefaultProbeSizeMB: 32}, want: 16},
		{name: "upper_mid_snaps_to_64", in: Settings{DefaultProbeSizeMB: 48}, want: 64},
		{name: "exact_64_preserved", in: Settings{DefaultProbeSizeMB: 64}, want: 64},
		{name: "mid_high_snaps_to_64", in: Settings{DefaultProbeSizeMB: 128}, want: 64},
		{name: "near_max_snaps_to_256", in: Settings{DefaultProbeSizeMB: 200}, want: 256},
		{name: "exact_256_preserved", in: Settings{DefaultProbeSizeMB: 256}, want: 256},
		{name: "overflow_clamps_to_256", in: Settings{DefaultProbeSizeMB: 999999}, want: 256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.in.Sanitize()
			if got.DefaultProbeSizeMB != tc.want {
				t.Errorf("Sanitize().DefaultProbeSizeMB = %d, want %d", got.DefaultProbeSizeMB, tc.want)
			}
			if !IsValidProbeSizeMB(got.DefaultProbeSizeMB) {
				t.Errorf("sanitized size %d is not in AllowedProbeSizesMB", got.DefaultProbeSizeMB)
			}
		})
	}
	if IsValidProbeSizeMB(32) || IsValidProbeSizeMB(0) || IsValidProbeSizeMB(512) {
		t.Error("IsValidProbeSizeMB accepted unsupported probe size")
	}
}

func TestLoadSaveRoundTripPermissionsAndErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "config.json")

	// Missing file returns defaults with nil error.
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load(missing) error = %v", err)
	}
	if got != DefaultSettings() {
		t.Errorf("Load(missing) = %+v, want defaults", got)
	}
	if def, err := Load(""); err != nil || def != DefaultSettings() {
		t.Errorf("Load('') = (%+v, %v), want defaults", def, err)
	}
	if err := Save("", got); err == nil {
		t.Error("Save('') expected error")
	}

	// Partial JSON preserves safe defaults (HIDShieldEnabled=true, MCPEnabled=false).
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"expert_mode": true, "default_probe_size_mb": 999}`), 0o600); err != nil {
		t.Fatal(err)
	}
	partial, err := Load(path)
	if err != nil {
		t.Fatalf("Load(partial) error = %v", err)
	}
	if !partial.ExpertMode || !partial.HIDShieldEnabled || partial.MCPEnabled || partial.DefaultProbeSizeMB != 256 {
		t.Errorf("Load(partial) = %+v, expected safe defaults + clamped probe", partial)
	}

	// Full Save & reload roundtrip with strict 0600 permissions.
	want := Settings{
		ExpertMode:         true,
		HIDShieldEnabled:   false,
		AutoMountInspect:   true,
		DefaultProbeSizeMB: 64,
		BlackBoxAuto:       false,
		MCPEnabled:         true,
	}
	if err := Save(path, want); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("config file perm = %04o, want 0600", perm)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if reloaded != want {
		t.Errorf("reloaded = %+v, want %+v", reloaded, want)
	}

	// Corrupt JSON returns parse error + safe defaults.
	if err := os.WriteFile(path, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt, err := Load(path)
	if err == nil {
		t.Error("Load(corrupt) expected parse error")
	}
	if corrupt != DefaultSettings() {
		t.Errorf("Load(corrupt) should fall back to defaults, got %+v", corrupt)
	}

	// Unreadable directory passed as config path returns read error.
	if _, err := Load(dir); err == nil {
		t.Error("Load(directory) expected read error")
	}

	// Save into path whose parent is a file fails MkdirAll.
	blocker := filepath.Join(dir, "file_blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Save(filepath.Join(blocker, "config.json"), DefaultSettings()); err == nil {
		t.Error("Save under non-directory parent expected error")
	}

	// Save targeting an existing directory fails Rename cleanly.
	dirTarget := filepath.Join(dir, "existing_dir")
	if err := os.MkdirAll(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(dirTarget, DefaultSettings()); err == nil {
		t.Error("Save over existing directory expected error")
	}

	// Save into read-only directory fails CreateTemp cleanly.
	roDir := filepath.Join(dir, "readonly")
	if err := os.MkdirAll(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
	if os.Geteuid() != 0 {
		if err := Save(filepath.Join(roDir, "config.json"), DefaultSettings()); err == nil {
			t.Error("Save into read-only dir expected error")
		}
	}
}

func TestCanonicalPathHelpers(t *testing.T) {
	checks := []struct {
		name   string
		fn     func() (string, error)
		suffix string
	}{
		{name: "DefaultPath", fn: DefaultPath, suffix: filepath.Join(".config", AppDirName, "config.json")},
		{name: "KnownUSBPath", fn: KnownUSBPath, suffix: filepath.Join(".config", AppDirName, "known_usb.json")},
		{name: "ModelsOverrideDir", fn: ModelsOverrideDir, suffix: filepath.Join(".config", AppDirName, "models")},
		{name: "DefaultDataDir", fn: DefaultDataDir, suffix: AppDirName},
		{name: "CapturesDir", fn: CapturesDir, suffix: filepath.Join(AppDirName, "captures")},
		{name: "ExportsDir", fn: ExportsDir, suffix: filepath.Join(AppDirName, "exports")},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			p, err := tc.fn()
			if err != nil || !strings.HasSuffix(p, tc.suffix) {
				t.Errorf("%s() = (%q, %v), want suffix %q", tc.name, p, err, tc.suffix)
			}
		})
	}

	// Missing HOME triggers error path across all helpers.
	t.Run("unset_home_errors", func(t *testing.T) {
		t.Setenv("HOME", "")
		for _, tc := range checks {
			if _, err := tc.fn(); err == nil {
				t.Errorf("%s() with empty HOME expected error", tc.name)
			}
		}
	})
}

func TestConcurrentSaveLoadRace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 10 {
				cfg := DefaultSettings()
				cfg.ExpertMode = (id+i)%2 == 0
				cfg.DefaultProbeSizeMB = AllowedProbeSizesMB[(id+i)%len(AllowedProbeSizesMB)]
				_ = Save(path, cfg)
				_, _ = Load(path)
			}
		}(g)
	}
	wg.Wait()
}
