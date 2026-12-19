package usbdrv

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CRITICAL INVARIANT #1 (Internal-Keyboard Isolation):
// LinuxTransport MUST NEVER open, read, list, or EVIOCGRAB CardputerZero's internal
// TCA8418 / gpio-keys / matrix-keypad keyboard or any non-USB evdev node.

const (
	internalKeyboardName = "cardputer-zero-internal"
	busTypeUSB           = "0003"
)

var forbiddenInputTokens = [...]string{
	"cardputer-zero-internal",
	"cardputer",
	"tca8418",
	"gpio-keys",
	"matrix-keypad",
}

func (t *LinuxTransport) resolveInternalKeyboardPath() string {
	p := filepath.Join(t.cfg.DevRoot, "input", internalKeyboardName)
	if _, err := os.Lstat(p); err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return filepath.Clean(resolved)
}

func (t *LinuxTransport) resolveUSBDeviceRoots() []string {
	usbDir := filepath.Join(t.cfg.SysRoot, "bus", "usb", "devices")
	var roots []string
	if clean, err := filepath.EvalSymlinks(usbDir); err == nil {
		roots = append(roots, filepath.Clean(clean))
	} else {
		roots = append(roots, filepath.Clean(usbDir))
	}
	entries, err := os.ReadDir(usbDir)
	if err != nil {
		return roots
	}
	for _, ent := range entries {
		p := filepath.Join(usbDir, ent.Name())
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			appendUnique(&roots, filepath.Clean(resolved))
		}
	}
	return roots
}

func (t *LinuxTransport) inspectExternalHID(evName, internalResolved string, usbRoots []string) (ExternalHIDDevice, bool) {
	devPath := filepath.Clean(filepath.Join(t.cfg.DevRoot, "input", evName))
	if containsForbiddenInputToken(evName) || containsForbiddenInputToken(devPath) {
		return ExternalHIDDevice{}, false
	}
	if matchesInternalPath(devPath, internalResolved) {
		return ExternalHIDDevice{}, false
	}
	sysDev := filepath.Join(t.cfg.SysRoot, "class", "input", evName, "device")
	bus := strings.ToLower(readTrimmed(filepath.Join(sysDev, "id", "bustype")))
	if bus != busTypeUSB {
		return ExternalHIDDevice{}, false
	}
	name := readTrimmed(filepath.Join(sysDev, "name"))
	if containsForbiddenInputToken(name) {
		return ExternalHIDDevice{}, false
	}
	resolvedSys, err := filepath.EvalSymlinks(sysDev)
	if err != nil {
		return ExternalHIDDevice{}, false
	}
	resolvedSys = filepath.Clean(resolvedSys)
	if containsForbiddenInputToken(resolvedSys) || !isUnderAnyRoot(resolvedSys, usbRoots) {
		return ExternalHIDDevice{}, false
	}
	keyCap, relCap, absCap := parseEvCapabilities(readTrimmed(filepath.Join(sysDev, "capabilities", "ev")))
	return ExternalHIDDevice{
		EventName: evName, DevPath: devPath, SysPath: resolvedSys, Name: name, BusType: bus,
		VID: readHexUint16(filepath.Join(sysDev, "id", "vendor")),
		PID: readHexUint16(filepath.Join(sysDev, "id", "product")),
		HasKeyCap: keyCap, HasRelCap: relCap, HasAbsCap: absCap,
	}, true
}

func matchesInternalPath(devPath, internalResolved string) bool {
	if internalResolved == "" {
		return false
	}
	if filepath.Clean(devPath) == internalResolved {
		return true
	}
	if resolved, err := filepath.EvalSymlinks(devPath); err == nil {
		return filepath.Clean(resolved) == internalResolved
	}
	return false
}

func containsForbiddenInputToken(s string) bool {
	lower := strings.ToLower(s)
	for _, tok := range forbiddenInputTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isUnderAnyRoot(path string, roots []string) bool {
	for _, root := range roots {
		if root == "" {
			continue
		}
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func parseEvCapabilities(raw string) (hasKey, hasRel, hasAbs bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return false, false, false
	}
	lowWord, err := strconv.ParseUint(fields[len(fields)-1], 16, 64)
	if err != nil {
		return false, false, false
	}
	return lowWord&(1<<1) != 0, lowWord&(1<<2) != 0, lowWord&(1<<3) != 0
}
