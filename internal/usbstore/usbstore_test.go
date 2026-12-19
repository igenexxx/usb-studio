package usbstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSanitizeFilenameAdversarial(t *testing.T) {
	bad := []string{"", "   ", ".", "..", "../etc/passwd", "a/b", `a\b`, "foo\x00bar", "..foo", "a..b"}
	for _, in := range bad {
		t.Run("reject_"+in, func(t *testing.T) {
			if got, err := SanitizeFilename(in); !errors.Is(err, ErrInvalidName) {
				t.Errorf("SanitizeFilename(%q) = (%q, %v), want ErrInvalidName", in, got, err)
			}
		})
	}
	long := strings.Repeat("a", 80)
	got, err := SanitizeFilename(long)
	if err != nil || len(got) != 64 {
		t.Fatalf("SanitizeFilename(80 chars) = (%d, %v), want len 64", len(got), err)
	}
	got, err = SanitizeFilename("badusb audit 01!.usbjson")
	if err != nil || got != "badusb_audit_01_.usbjson" {
		t.Fatalf("SanitizeFilename special = (%q, %v)", got, err)
	}
}

func TestKnownUSBStoreLifecycleAndEdgeCases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_usb.json")
	store := NewKnownUSBStore(path)
	if store.Count() != 0 {
		t.Fatalf("initial Count() = %d, want 0", store.Count())
	}

	// Reject empty identity and non-finite embeddings.
	if _, err := store.Trust(TrustedUSBDevice{}); !errors.Is(err, ErrInvalidDevice) {
		t.Errorf("Trust(empty) err = %v, want ErrInvalidDevice", err)
	}
	var nanEmb [EmbeddingDim]float32
	nanEmb[0] = float32(math.NaN())
	if _, err := store.Trust(TrustedUSBDevice{VID: "1d6b", PID: "0002", Embedding: nanEmb}); !errors.Is(err, ErrInvalidDevice) {
		t.Errorf("Trust(NaN) err = %v, want ErrInvalidDevice", err)
	}
	var infEmb [EmbeddingDim]float32
	infEmb[1] = float32(math.Inf(1))
	if _, err := store.Trust(TrustedUSBDevice{VID: "1d6b", PID: "0002", Embedding: infEmb}); !errors.Is(err, ErrInvalidDevice) {
		t.Errorf("Trust(Inf) err = %v, want ErrInvalidDevice", err)
	}

	// DeviceKey derivation variants.
	if got := DeviceKey("", "0001", "", ""); got != "" {
		t.Errorf("DeviceKey missing VID = %q, want empty", got)
	}
	if got := DeviceKey("046D", "C52B", "", "deadbeef"); got != "046d:c52b:deadbeef" {
		t.Errorf("DeviceKey with hash = %q", got)
	}
	if got := DeviceKey("046D", "C52B", "", ""); got != "046d:c52b" {
		t.Errorf("DeviceKey vid:pid = %q", got)
	}

	// Trust devices, verify sorting, 0600 permissions, and upsert.
	emb := [EmbeddingDim]float32{0.5, 0.5, 0.5, 0.5}
	d1, err := store.Trust(TrustedUSBDevice{
		VID:            "046D",
		PID:            "C52B",
		Serial:         "SN-100",
		Name:           "Logitech Unifying Receiver",
		Vendor:         "Logitech",
		DescriptorHash: "ABC123",
		Embedding:      emb,
	})
	if err != nil || d1.Key != "046d:c52b:SN-100" || d1.AddedAt == "" {
		t.Fatalf("Trust(d1) = (%+v, %v)", d1, err)
	}
	d2, err := store.Trust(TrustedUSBDevice{
		Key:    "03f0:0024:HP-01",
		VID:    "03f0",
		PID:    "0024",
		Serial: "HP-01",
		Name:   "HP Office Keyboard",
	})
	if err != nil || d2.Key != "03f0:0024:HP-01" {
		t.Fatalf("Trust(d2) = (%+v, %v)", d2, err)
	}
	// Upsert same key (case-insensitive).
	if _, err := store.Trust(TrustedUSBDevice{Key: "03F0:0024:HP-01", VID: "03f0", PID: "0024", Name: "HP Updated"}); err != nil {
		t.Fatalf("Trust upsert err: %v", err)
	}
	if store.Count() != 2 {
		t.Fatalf("Count after upsert = %d, want 2", store.Count())
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("known_usb.json perm = %04o (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// Reload from disk and verify Lookup, List, Save, Remove, Clear.
	reloaded := NewKnownUSBStore(path)
	if reloaded.Count() != 2 || !reloaded.IsTrusted("046d:c52b:sn-100") || reloaded.IsTrusted("") {
		t.Fatalf("reloaded trust check failed: count=%d", reloaded.Count())
	}
	list := reloaded.List()
	if len(list) != 2 || list[0].Key != "03F0:0024:HP-01" || list[1].Key != "046d:c52b:SN-100" {
		t.Fatalf("sorted List = %+v", list)
	}
	if err := reloaded.Save(); err != nil {
		t.Fatalf("Save() err: %v", err)
	}
	if err := reloaded.Remove(""); !errors.Is(err, ErrInvalidDevice) {
		t.Errorf("Remove('') err = %v, want ErrInvalidDevice", err)
	}
	if err := reloaded.Remove("missing:key"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Remove(missing) err = %v, want os.ErrNotExist", err)
	}
	if err := reloaded.Remove("046d:c52b:SN-100"); err != nil || reloaded.Count() != 1 {
		t.Fatalf("Remove(d1) err=%v count=%d", err, reloaded.Count())
	}
	if err := reloaded.Clear(); err != nil || reloaded.Count() != 0 {
		t.Fatalf("Clear() err=%v count=%d", err, reloaded.Count())
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Clear() should remove backing file, stat err=%v", err)
	}

	// Empty and corrupt file loading + in-memory store.
	_ = os.WriteFile(path, []byte("   \n"), 0o600)
	if err := NewKnownUSBStore(path).Load(); err != nil {
		t.Errorf("Load(whitespace) err = %v", err)
	}
	_ = os.WriteFile(path, []byte("{corrupt"), 0o600)
	if err := NewKnownUSBStore(path).Load(); err == nil {
		t.Error("Load(corrupt) expected error")
	}
	mem := NewKnownUSBStore("")
	if _, err := mem.Trust(TrustedUSBDevice{VID: "1234", PID: "5678"}); err != nil || mem.Count() != 1 {
		t.Fatalf("in-memory Trust failed: %v", err)
	}
	if err := mem.Clear(); err != nil || mem.Count() != 0 {
		t.Fatalf("in-memory Clear failed: %v", err)
	}
}

func TestStoreCapturesCSVListDeleteAndPrune(t *testing.T) {
	base := t.TempDir()
	st := NewStore(base)
	if st.BaseDir() != base {
		t.Fatalf("BaseDir = %q, want %q", st.BaseDir(), base)
	}
	if err := st.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}

	// Path traversal and invalid category/kind rejection.
	if _, err := st.SaveCapture(CaptureRecord{Name: "../escape", Kind: KindAudit}); !errors.Is(err, ErrInvalidName) {
		t.Errorf("SaveCapture traversal err = %v, want ErrInvalidName", err)
	}
	if _, err := st.SaveCapture(CaptureRecord{Name: "bad_kind", Kind: "unknown"}); !errors.Is(err, ErrInvalidKind) {
		t.Errorf("SaveCapture bad kind err = %v, want ErrInvalidKind", err)
	}
	if _, err := st.SaveCapture(CaptureRecord{Name: "bad_json", Kind: KindHID, Payload: json.RawMessage("{invalid")}); err == nil {
		t.Error("SaveCapture invalid JSON payload expected error")
	}
	if _, err := st.LoadCapture("../escape"); !errors.Is(err, ErrInvalidName) {
		t.Errorf("LoadCapture traversal err = %v, want ErrInvalidName", err)
	}
	if _, err := st.ExportCSV("../escape", nil, nil); !errors.Is(err, ErrInvalidName) {
		t.Errorf("ExportCSV traversal err = %v, want ErrInvalidName", err)
	}
	if err := st.DeleteFile(CategoryExports, `..\escape`); !errors.Is(err, ErrInvalidName) {
		t.Errorf("DeleteFile traversal err = %v, want ErrInvalidName", err)
	}
	if err := st.DeleteFile(Category("bogus"), "ok.csv"); !errors.Is(err, ErrInvalidCategory) {
		t.Errorf("DeleteFile bad category err = %v, want ErrInvalidCategory", err)
	}
	if _, err := st.ListFiles(Category("bogus")); !errors.Is(err, ErrInvalidCategory) {
		t.Errorf("ListFiles bad category err = %v, want ErrInvalidCategory", err)
	}

	// Save & Load CaptureRecord across all valid kinds with 0600 permissions.
	for _, kind := range []string{"", KindAudit, KindBlackBox, KindHID, KindStorage} {
		saved, err := st.SaveCapture(CaptureRecord{
			Name:        "cap_" + kind,
			Kind:        kind,
			Scene:       "badusb_ducky",
			Summary:     "Composite HID + Mass Storage detected",
			ThreatGrade: "F",
			Payload:     json.RawMessage(`{"wpm":920,"blocked":true}`),
		})
		if err != nil || !strings.HasSuffix(saved.Name, CaptureExt) {
			t.Fatalf("SaveCapture(kind=%q) = (%+v, %v)", kind, saved, err)
		}
		if kind == "" && saved.Kind != KindAudit {
			t.Errorf("empty Kind should default to %q, got %q", KindAudit, saved.Kind)
		}
		info, err := os.Stat(filepath.Join(st.CapturesDir(), saved.Name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("capture perm = %04o (err=%v), want 0600", info.Mode().Perm(), err)
		}
	}
	loaded, err := st.LoadCapture("cap_hid")
	if err != nil || loaded.ThreatGrade != "F" || loaded.Kind != KindHID {
		t.Fatalf("LoadCapture = (%+v, %v)", loaded, err)
	}

	// ExportCSV, ListFiles, and DeleteFile on exports/.
	csvPath, err := st.ExportCSV("hid_report", []string{"ts", "device", "verdict"}, [][]string{
		{"2026-12-01T22:00:00Z", "Rubber Ducky, v2", "BadUSB_Fast_Inject"},
	})
	if err != nil || !strings.HasSuffix(csvPath, CSVExt) {
		t.Fatalf("ExportCSV = (%q, %v)", csvPath, err)
	}
	if info, err := os.Stat(csvPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("csv perm = %04o (err=%v), want 0600", info.Mode().Perm(), err)
	}
	csvRaw, err := os.ReadFile(csvPath)
	if err != nil || !strings.Contains(string(csvRaw), `"Rubber Ducky, v2"`) {
		t.Fatalf("CSV content mismatch: %q (err=%v)", string(csvRaw), err)
	}
	exports, err := st.ListFiles(CategoryExports)
	if err != nil || len(exports) != 1 || exports[0].Name != "hid_report.csv" {
		t.Fatalf("ListFiles(exports) = (%+v, %v)", exports, err)
	}
	if err := st.DeleteFile(CategoryExports, "hid_report.csv"); err != nil {
		t.Fatalf("DeleteFile: %v", err)
	}

	// Auto-prune bb_*.usbjson to <= MaxBlackBoxFiles while preserving manual captures.
	baseTime := time.Now().Add(-time.Hour)
	for i := range 25 {
		name := fmt.Sprintf("bb_%03d", i)
		rec, err := st.SaveCapture(CaptureRecord{Name: name, Kind: KindBlackBox})
		if err != nil {
			t.Fatalf("save %s: %v", name, err)
		}
		ts := baseTime.Add(time.Duration(i) * time.Second)
		_ = os.Chtimes(filepath.Join(st.CapturesDir(), rec.Name), ts, ts)
	}
	if _, err := st.PruneBlackBox(MaxBlackBoxFiles); err != nil {
		t.Fatalf("PruneBlackBox: %v", err)
	}
	caps, err := st.ListFiles(CategoryCaptures)
	if err != nil {
		t.Fatal(err)
	}
	bbCount := 0
	foundManual := false
	for _, c := range caps {
		if strings.HasPrefix(c.Name, BlackBoxPrefix) {
			bbCount++
		}
		if c.Name == "cap_hid.usbjson" {
			foundManual = true
		}
	}
	if bbCount != MaxBlackBoxFiles {
		t.Errorf("bb_*.usbjson count = %d, want %d", bbCount, MaxBlackBoxFiles)
	}
	if !foundManual {
		t.Error("auto-prune must NEVER delete non-blackbox captures")
	}
}

func TestStoreMissingAndCorruptEdgeBranches(t *testing.T) {
	missingStore := NewStore(filepath.Join(t.TempDir(), "does_not_exist"))
	if list, err := missingStore.ListFiles(CategoryCaptures); err != nil || len(list) != 0 {
		t.Errorf("ListFiles(missing dir) = (%v, %v)", list, err)
	}
	if deleted, err := missingStore.PruneBlackBox(0); err != nil || deleted != 0 {
		t.Errorf("PruneBlackBox(missing dir) = (%d, %v)", deleted, err)
	}
	if _, err := missingStore.LoadCapture("missing"); err == nil {
		t.Error("LoadCapture(missing) expected error")
	}
	_ = os.MkdirAll(missingStore.CapturesDir(), 0o700)
	_ = os.WriteFile(filepath.Join(missingStore.CapturesDir(), "corrupt.usbjson"), []byte("{bad"), 0o600)
	_ = os.WriteFile(filepath.Join(missingStore.CapturesDir(), "ignore.tmp"), []byte("tmp"), 0o600)
	if _, err := missingStore.LoadCapture("corrupt.usbjson"); err == nil {
		t.Error("LoadCapture(corrupt) expected error")
	}
	list, err := missingStore.ListFiles(CategoryCaptures)
	if err != nil || len(list) != 1 || list[0].Name != "corrupt.usbjson" {
		t.Errorf("ListFiles should skip .tmp files, got %+v (err=%v)", list, err)
	}
}

func TestStoresConcurrentRace(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir)
	known := NewKnownUSBStore(filepath.Join(dir, "known_usb.json"))

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 10 {
				_, _ = st.SaveCapture(CaptureRecord{Name: fmt.Sprintf("c_%d_%d", id, i), Kind: KindAudit})
				_, _ = st.ListFiles(CategoryCaptures)
				_, _ = st.ExportCSV(fmt.Sprintf("e_%d_%d", id, i), []string{"k", "v"}, [][]string{{"a", "b"}})
				_, _ = known.Trust(TrustedUSBDevice{VID: "046d", PID: fmt.Sprintf("%04x", id), Serial: fmt.Sprintf("S%d", i)})
				_ = known.IsTrusted(fmt.Sprintf("046d:%04x:S%d", id, i))
				_ = known.Count()
			}
		}(g)
	}
	wg.Wait()
}

func FuzzSanitizeFilename(f *testing.F) {
	f.Add("audit_01.usbjson")
	f.Add("../etc/passwd")
	f.Add(`a\b\c`)
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		out, err := SanitizeFilename(in)
		if err == nil {
			if out == "" || out == "." || out == ".." || strings.Contains(out, "..") || strings.ContainsAny(out, `/\`) {
				t.Fatalf("unsafe sanitized filename %q from %q", out, in)
			}
		}
	})
}
