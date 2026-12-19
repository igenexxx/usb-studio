package usbml

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

//go:embed assets/*.czml
var embeddedModels embed.FS

const (
	// Canonical .czml v1 domain IDs for all 3 usb-studio v0.1.0 neural models.
	DomainUSBThreatNet uint16 = 30
	DomainHIDBurstNet  uint16 = 31
	DomainUSBPowerAE   uint16 = 32
)

var (
	domainNames = map[uint16]string{
		DomainUSBThreatNet: "USBThreatNet-1D",
		DomainHIDBurstNet:  "HIDBurstNet-1D",
		DomainUSBPowerAE:   "USBPowerFlashAE",
	}
	domainValidators = map[uint16]func(*CZMLModel) error{
		DomainUSBThreatNet: ValidateUSBThreatNet,
		DomainHIDBurstNet:  ValidateHIDBurstNet,
		DomainUSBPowerAE:   ValidateUSBPowerAE,
	}
)

// Suite holds all 3 usb-studio INT8 .czml neural models (Domains 30–32).
type Suite struct {
	ThreatNet   *CZMLModel
	HIDBurstNet *CZMLModel
	PowerAE     *CZMLModel
}

// DefaultOverrideDir returns the user hot-swap model directory (~/.config/usb-studio/models).
func DefaultOverrideDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "usb-studio", "models")
}

// LoadSuite loads all 3 usb-studio models, preferring SHA-256 verified overrides in overrideDir
// (or ~/.config/usb-studio/models when overrideDir is empty) and falling back to embedded assets.
func LoadSuite(overrideDir string) (*Suite, error) {
	if overrideDir == "" {
		overrideDir = DefaultOverrideDir()
	}
	return LoadSuiteFromFS(embeddedModels, overrideDir)
}

// LoadSuiteFromFS loads models from overrideDir first, falling back to assets/<name> in fsys.
func LoadSuiteFromFS(fsys fs.FS, overrideDir string) (*Suite, error) {
	s := &Suite{}
	specs := [3]struct {
		file string
		dom  uint16
		dst  **CZMLModel
	}{
		{"usbthreatnet_v1.czml", DomainUSBThreatNet, &s.ThreatNet},
		{"hidburstnet_v1.czml", DomainHIDBurstNet, &s.HIDBurstNet},
		{"usbpowerae_v1.czml", DomainUSBPowerAE, &s.PowerAE},
	}
	for _, spec := range specs {
		m, err := loadModelFile(fsys, overrideDir, spec.dom, spec.file)
		if err != nil {
			return nil, err
		}
		*spec.dst = m
	}
	return s, nil
}

// Infos returns ModelInfo summaries for every loaded model in the suite.
func (s *Suite) Infos() []ModelInfo {
	if s == nil {
		return nil
	}
	out := make([]ModelInfo, 0, 3)
	for _, m := range []*CZMLModel{s.ThreatNet, s.HIDBurstNet, s.PowerAE} {
		if m != nil {
			out = append(out, m.Info())
		}
	}
	return out
}

// Info returns metadata summary for UI, --probe, and MCP status endpoints.
func (m *CZMLModel) Info() ModelInfo {
	if m == nil {
		return ModelInfo{}
	}
	name, ok := domainNames[m.Domain]
	if !ok {
		name = fmt.Sprintf("CZML-%d", m.Domain)
	}
	return ModelInfo{
		Name:     name,
		Domain:   m.Domain,
		Version:  m.Version,
		SHA256:   m.SHA256Hex,
		Source:   m.Source,
		Classes:  slices.Clone(m.Labels),
		ByteSize: m.ByteSize,
	}
}

func loadModelFile(fsys fs.FS, overrideDir string, domain uint16, name string) (*CZMLModel, error) {
	if overrideDir != "" {
		p := filepath.Join(overrideDir, name)
		if m, ok, err := tryReadModel("override:"+p, p, domain, os.ReadFile); err != nil || ok {
			return m, err
		}
	}
	if fsys == nil {
		return nil, nil
	}
	m, _, err := tryReadModel("embedded", "assets/"+name, domain, func(p string) ([]byte, error) {
		return fs.ReadFile(fsys, p)
	})
	return m, err
}

func tryReadModel(
	src, path string,
	domain uint16,
	read func(string) ([]byte, error),
) (*CZMLModel, bool, error) {
	raw, err := read(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", src, err)
	}
	m, err := LoadCZMLBytes(raw, domain)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", src, err)
	}
	m.Source = src
	return m, true, nil
}

type layerSpec struct {
	op         uint8
	ic, oc     uint16
	k, s, d, p uint8
	checkConv  bool
}

func validateLayerSpecs(m *CZMLModel, name string, wantLabels int, want []layerSpec) error {
	if m == nil || len(m.Layers) != len(want) || len(m.Labels) != wantLabels {
		return fmt.Errorf("%w: expected %d %s layers and %d labels", ErrInvalidCZML, len(want), name, wantLabels)
	}
	for i, w := range want {
		ly := m.Layers[i]
		if ly.OpType != w.op || ly.InChannels != w.ic || ly.OutChannels != w.oc {
			return fmt.Errorf("%w: unexpected %s layer %d dims", ErrInvalidCZML, name, i)
		}
		if w.checkConv && (ly.KernelSize != w.k || ly.Stride != w.s || ly.Dilation != w.d || ly.Pad != w.p) {
			return fmt.Errorf("%w: unexpected %s layer %d conv params", ErrInvalidCZML, name, i)
		}
	}
	return nil
}
