package usbstore

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// EmbeddingDim is the fixed 16D SupCon device embedding dimension emitted by USBThreatNet-1D.
const EmbeddingDim = 16

// TrustedUSBDevice records one user-trusted USB peripheral in KnownUSBStore.
type TrustedUSBDevice struct {
	Key            string                `json:"key"`
	VID            string                `json:"vid"`
	PID            string                `json:"pid"`
	Serial         string                `json:"serial,omitempty"`
	Name           string                `json:"name,omitempty"`
	Vendor         string                `json:"vendor,omitempty"`
	DescriptorHash string                `json:"descriptor_hash,omitempty"`
	Embedding      [EmbeddingDim]float32 `json:"embedding,omitempty"`
	AddedAt        string                `json:"added_at,omitempty"`
}

type knownUSBPayload struct {
	Devices   []TrustedUSBDevice `json:"devices"`
	UpdatedAt string             `json:"updated_at,omitempty"`
}

// KnownUSBStore atomically persists trusted USB devices with 0600 permissions.
type KnownUSBStore struct {
	mu        sync.RWMutex
	path      string
	devices   []TrustedUSBDevice
	updatedAt string
}

// NewKnownUSBStore initializes a KnownUSBStore backed by path (empty = in-memory).
func NewKnownUSBStore(path string) *KnownUSBStore {
	s := &KnownUSBStore{path: path}
	_ = s.Load()
	return s
}

// DeviceKey builds a canonical normalized lookup key from USB identity fields.
func DeviceKey(vid, pid, serial, descHash string) string {
	v := strings.ToLower(strings.TrimSpace(vid))
	p := strings.ToLower(strings.TrimSpace(pid))
	if v == "" || p == "" {
		return ""
	}
	if ser := strings.TrimSpace(serial); ser != "" {
		return v + ":" + p + ":" + ser
	}
	if h := strings.ToLower(strings.TrimSpace(descHash)); h != "" {
		return v + ":" + p + ":" + h
	}
	return v + ":" + p
}

// Load reads trusted USB devices from disk. Missing or empty files yield a clean empty store.
func (s *KnownUSBStore) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.devices = nil
			s.updatedAt = ""
			return nil
		}
		return fmt.Errorf("usbstore: read known_usb %s: %w", s.path, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		s.devices = nil
		s.updatedAt = ""
		return nil
	}
	var payload knownUSBPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		s.devices = nil
		s.updatedAt = ""
		return fmt.Errorf("usbstore: decode known_usb %s: %w", s.path, err)
	}
	s.devices = payload.Devices
	s.updatedAt = payload.UpdatedAt
	return nil
}

// Save atomically persists the current trusted USB device list to disk with 0600 permissions.
func (s *KnownUSBStore) Save() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.saveLocked()
}

// Trust validates and upserts dev into the trusted baseline, then saves atomically (0600).
func (s *KnownUSBStore) Trust(dev TrustedUSBDevice) (TrustedUSBDevice, error) {
	norm, err := normalizeTrustedDevice(dev)
	if err != nil {
		return TrustedUSBDevice{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	if norm.AddedAt == "" {
		norm.AddedAt = now
	}
	idx := slices.IndexFunc(s.devices, func(d TrustedUSBDevice) bool {
		return strings.EqualFold(d.Key, norm.Key)
	})
	if idx >= 0 {
		s.devices[idx] = norm
	} else {
		s.devices = append(s.devices, norm)
	}
	slices.SortFunc(s.devices, func(a, b TrustedUSBDevice) int {
		return cmp.Compare(strings.ToLower(a.Key), strings.ToLower(b.Key))
	})
	s.updatedAt = now
	if err := s.saveLocked(); err != nil {
		return TrustedUSBDevice{}, err
	}
	return norm, nil
}

// Remove deletes one trusted device by Key and persists atomically.
func (s *KnownUSBStore) Remove(key string) error {
	cleanKey := strings.TrimSpace(key)
	if cleanKey == "" {
		return fmt.Errorf("%w: empty key", ErrInvalidDevice)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := slices.IndexFunc(s.devices, func(d TrustedUSBDevice) bool {
		return strings.EqualFold(d.Key, cleanKey)
	})
	if idx < 0 {
		return os.ErrNotExist
	}
	s.devices = slices.Delete(s.devices, idx, idx+1)
	s.updatedAt = time.Now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

// Clear resets the trusted USB baseline in memory and removes the backing file if present.
func (s *KnownUSBStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices = nil
	s.updatedAt = ""
	if s.path == "" {
		return nil
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("usbstore: remove known_usb %s: %w", s.path, err)
	}
	return nil
}

// IsTrusted reports whether key matches a trusted USB device in the baseline.
func (s *KnownUSBStore) IsTrusted(key string) bool {
	_, ok := s.Get(key)
	return ok
}

// Get looks up a trusted USB device by canonical Key (case-insensitive).
func (s *KnownUSBStore) Get(key string) (TrustedUSBDevice, bool) {
	cleanKey := strings.TrimSpace(key)
	if cleanKey == "" {
		return TrustedUSBDevice{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.devices {
		if strings.EqualFold(d.Key, cleanKey) {
			return d, true
		}
	}
	return TrustedUSBDevice{}, false
}

// List returns a defensive copy of all trusted USB devices sorted by Key.
func (s *KnownUSBStore) List() []TrustedUSBDevice {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.devices)
}

// Count returns the number of trusted USB devices in the baseline.
func (s *KnownUSBStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.devices)
}

func (s *KnownUSBStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	payload := knownUSBPayload{
		Devices:   s.devices,
		UpdatedAt: s.updatedAt,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("usbstore: encode known_usb: %w", err)
	}
	return atomicWriteFile(s.path, append(raw, '\n'))
}

func normalizeTrustedDevice(dev TrustedUSBDevice) (TrustedUSBDevice, error) {
	dev.VID = strings.ToLower(strings.TrimSpace(dev.VID))
	dev.PID = strings.ToLower(strings.TrimSpace(dev.PID))
	dev.Serial = strings.TrimSpace(dev.Serial)
	dev.Name = strings.TrimSpace(dev.Name)
	dev.Vendor = strings.TrimSpace(dev.Vendor)
	dev.DescriptorHash = strings.ToLower(strings.TrimSpace(dev.DescriptorHash))
	dev.Key = strings.TrimSpace(dev.Key)
	if dev.Key == "" {
		dev.Key = DeviceKey(dev.VID, dev.PID, dev.Serial, dev.DescriptorHash)
	}
	if dev.Key == "" {
		return TrustedUSBDevice{}, fmt.Errorf("%w: key or vid/pid required", ErrInvalidDevice)
	}
	for _, v := range dev.Embedding {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return TrustedUSBDevice{}, fmt.Errorf("%w: non-finite embedding", ErrInvalidDevice)
		}
	}
	return dev, nil
}
