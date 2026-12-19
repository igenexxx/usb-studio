package usbstore

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// MaxBlackBoxFiles caps automatic bb_*.usbjson anomaly captures on microSD storage.
	MaxBlackBoxFiles = 20
	BlackBoxPrefix   = "bb_"
	CaptureExt       = ".usbjson"
	CSVExt           = ".csv"

	KindAudit    = "audit"
	KindBlackBox = "blackbox"
	KindHID      = "hid"
	KindStorage  = "storage"
)

// Category identifies one of the 2 sandboxed subdirectories under ~/usb-studio/.
type Category string

const (
	CategoryCaptures Category = "captures"
	CategoryExports  Category = "exports"
)

// FileEntry describes one file stored inside a sandboxed category directory.
type FileEntry struct {
	Name      string    `json:"name"`
	Category  Category  `json:"category"`
	Path      string    `json:"path"`
	SizeBytes int64     `json:"size_bytes"`
	ModTime   time.Time `json:"mod_time"`
}

// CaptureRecord persists one usb-studio forensic snapshot as .usbjson.
type CaptureRecord struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	CreatedAt   string          `json:"created_at"`
	Scene       string          `json:"scene,omitempty"`
	Summary     string          `json:"summary,omitempty"`
	ThreatGrade string          `json:"threat_grade,omitempty"`
	Payload     json.RawMessage `json:"payload,omitempty"`
}

// IsValidKind reports whether kind is one of audit, blackbox, hid, or storage.
func IsValidKind(kind string) bool {
	switch kind {
	case KindAudit, KindBlackBox, KindHID, KindStorage:
		return true
	default:
		return false
	}
}

// Store manages path-sandboxed atomic persistence under ~/usb-studio/{captures,exports}/.
type Store struct {
	mu      sync.Mutex
	baseDir string
}

// NewStore creates a sandboxed Store rooted at baseDir.
func NewStore(baseDir string) *Store {
	return &Store{baseDir: baseDir}
}

// BaseDir returns the root directory of the store.
func (s *Store) BaseDir() string { return s.baseDir }

// CapturesDir returns <baseDir>/captures.
func (s *Store) CapturesDir() string { return filepath.Join(s.baseDir, string(CategoryCaptures)) }

// ExportsDir returns <baseDir>/exports.
func (s *Store) ExportsDir() string { return filepath.Join(s.baseDir, string(CategoryExports)) }

// EnsureDirs creates captures/ and exports/ with strict 0700 permissions.
func (s *Store) EnsureDirs() error {
	for _, dir := range []string{s.CapturesDir(), s.ExportsDir()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("usbstore: mkdir %s: %w", dir, err)
		}
	}
	return nil
}

// SaveCapture atomically persists rec as <sanitized>.usbjson inside captures/ (0600)
// and auto-prunes bb_*.usbjson files to at most MaxBlackBoxFiles (20).
func (s *Store) SaveCapture(rec CaptureRecord) (CaptureRecord, error) {
	clean, err := SanitizeFilename(rec.Name)
	if err != nil {
		return CaptureRecord{}, err
	}
	if rec.Kind == "" {
		rec.Kind = KindAudit
	}
	if !IsValidKind(rec.Kind) {
		return CaptureRecord{}, fmt.Errorf("%w: %q", ErrInvalidKind, rec.Kind)
	}
	if len(rec.Payload) > 0 && !json.Valid(rec.Payload) {
		return CaptureRecord{}, fmt.Errorf("usbstore: invalid json payload for %s", clean)
	}
	if !strings.HasSuffix(clean, CaptureExt) {
		clean += CaptureExt
	}
	rec.Name = clean
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return CaptureRecord{}, fmt.Errorf("usbstore: encode capture: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	dst := filepath.Join(s.CapturesDir(), clean)
	if err := atomicWriteFile(dst, append(raw, '\n')); err != nil {
		return CaptureRecord{}, err
	}
	if strings.HasPrefix(clean, BlackBoxPrefix) {
		_, _ = s.pruneBlackBoxLocked(MaxBlackBoxFiles)
	}
	return rec, nil
}

// LoadCapture reads one sandboxed .usbjson capture from captures/.
func (s *Store) LoadCapture(name string) (CaptureRecord, error) {
	clean, err := SanitizeFilename(name)
	if err != nil {
		return CaptureRecord{}, err
	}
	if !strings.HasSuffix(clean, CaptureExt) {
		clean += CaptureExt
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(filepath.Join(s.CapturesDir(), clean))
	if err != nil {
		return CaptureRecord{}, fmt.Errorf("usbstore: read capture %s: %w", clean, err)
	}
	var rec CaptureRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return CaptureRecord{}, fmt.Errorf("usbstore: decode capture %s: %w", clean, err)
	}
	rec.Name = clean
	return rec, nil
}

// ListFiles returns files inside cat sorted newest-first (tie-broken by name).
func (s *Store) ListFiles(cat Category) ([]FileEntry, error) {
	dir, err := s.categoryDir(cat)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("usbstore: list %s: %w", cat, err)
	}
	out := collectFileEntries(dir, cat, entries)
	slices.SortFunc(out, func(a, b FileEntry) int {
		if c := b.ModTime.Compare(a.ModTime); c != 0 {
			return c
		}
		return cmp.Compare(b.Name, a.Name)
	})
	return out, nil
}

// ExportCSV writes header and rows as RFC 4180 CSV atomically inside exports/ (0600).
func (s *Store) ExportCSV(name string, header []string, rows [][]string) (string, error) {
	clean, err := SanitizeFilename(name)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(clean, CSVExt) {
		clean += CSVExt
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if len(header) > 0 {
		if err := w.Write(header); err != nil {
			return "", fmt.Errorf("usbstore: write csv header: %w", err)
		}
	}
	for _, row := range rows {
		if err := w.Write(row); err != nil {
			return "", fmt.Errorf("usbstore: write csv row: %w", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return "", fmt.Errorf("usbstore: flush csv: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	dst := filepath.Join(s.ExportsDir(), clean)
	if err := atomicWriteFile(dst, buf.Bytes()); err != nil {
		return "", err
	}
	return dst, nil
}

// DeleteFile removes one sandboxed file from cat, strictly rejecting path traversal.
func (s *Store) DeleteFile(cat Category, name string) error {
	dir, err := s.categoryDir(cat)
	if err != nil {
		return err
	}
	clean, err := SanitizeFilename(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.Remove(filepath.Join(dir, clean))
}

// PruneBlackBox removes oldest bb_*.usbjson files exceeding maxKeep and returns the deleted count.
func (s *Store) PruneBlackBox(maxKeep int) (int, error) {
	if maxKeep <= 0 {
		maxKeep = MaxBlackBoxFiles
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneBlackBoxLocked(maxKeep)
}

func (s *Store) pruneBlackBoxLocked(maxKeep int) (int, error) {
	dir := s.CapturesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	type bbFile struct {
		name    string
		modTime time.Time
	}
	var bb []bbFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), BlackBoxPrefix) || !strings.HasSuffix(e.Name(), CaptureExt) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		bb = append(bb, bbFile{name: e.Name(), modTime: info.ModTime()})
	}
	if len(bb) <= maxKeep {
		return 0, nil
	}
	slices.SortFunc(bb, func(a, b bbFile) int {
		if c := b.modTime.Compare(a.modTime); c != 0 {
			return c
		}
		return cmp.Compare(b.name, a.name)
	})
	deleted := 0
	for _, old := range bb[maxKeep:] {
		if err := os.Remove(filepath.Join(dir, old.name)); err == nil {
			deleted++
		}
	}
	return deleted, nil
}

func collectFileEntries(dir string, cat Category, entries []os.DirEntry) []FileEntry {
	out := make([]FileEntry, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, FileEntry{
			Name:      e.Name(),
			Category:  cat,
			Path:      filepath.Join(dir, e.Name()),
			SizeBytes: info.Size(),
			ModTime:   info.ModTime().UTC(),
		})
	}
	return out
}

func (s *Store) categoryDir(cat Category) (string, error) {
	switch cat {
	case CategoryCaptures:
		return s.CapturesDir(), nil
	case CategoryExports:
		return s.ExportsDir(), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidCategory, cat)
	}
}
