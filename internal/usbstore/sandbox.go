package usbstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrInvalidName is returned when a filename fails strict path-sandbox validation.
	ErrInvalidName = errors.New("usbstore: invalid filename")
	// ErrInvalidCategory is returned when an unknown store subdirectory category is requested.
	ErrInvalidCategory = errors.New("usbstore: invalid store category")
	// ErrInvalidKind is returned when a CaptureRecord has an unsupported Kind.
	ErrInvalidKind = errors.New("usbstore: invalid capture kind")
	// ErrInvalidDevice is returned when a TrustedUSBDevice lacks valid identity or has non-finite values.
	ErrInvalidDevice = errors.New("usbstore: invalid trusted usb device")
)

// SanitizeFilename strictly rejects path traversal ("..", "/", "\", NUL) and enforces a safe basename.
func SanitizeFilename(name string) (string, error) {
	n := strings.TrimSpace(name)
	if n == "" || strings.Contains(n, "..") || strings.ContainsAny(n, `/\`) || strings.ContainsRune(n, '\x00') {
		return "", fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	var sb strings.Builder
	for _, r := range n {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	out := sb.String()
	if out == "" || out == "." || out == ".." {
		return "", fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out, nil
}

func atomicWriteFile(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("usbstore: mkdir %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".usbstore-*.tmp")
	if err != nil {
		return fmt.Errorf("usbstore: create temp %s: %w", dir, err)
	}
	tmp := f.Name()
	if err := writeTemp0600(f, data); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("usbstore: rename %s: %w", dst, err)
	}
	return nil
}

func writeTemp0600(f *os.File, data []byte) error {
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("usbstore: chmod temp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("usbstore: write temp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("usbstore: close temp: %w", err)
	}
	return nil
}
