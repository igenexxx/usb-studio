package usbparse

// BadUSB audit risk bitmask flags (8 flags, bit positions 0..7).
const (
	FlagCompositeStorageHID   uint32 = 1 << 0
	FlagCovertNetworkTap      uint32 = 1 << 1
	FlagProgrammableBadUSBVID uint32 = 1 << 2
	FlagVendorStringMismatch  uint32 = 1 << 3
	FlagPowerLie              uint32 = 1 << 4
	FlagMultiHIDBoot          uint32 = 1 << 5
	FlagUnknownVendorHID      uint32 = 1 << 6
	FlagHighSpeedHIDAnomaly   uint32 = 1 << 7
)

// USBDeviceInfo aggregates sysfs topology, parsed descriptors, strings, and power delta.
type USBDeviceInfo struct {
	Descriptors     DescriptorTree
	Manufacturer    string
	Product         string
	Serial          string
	SpeedMbps       float32
	BusNum          int
	DevNum          int
	DevPath         string
	SysName         string
	DriverNames     []string
	MeasuredDeltaMA int
}

// BadUSBAudit is the deterministic zero-allocation security posture verdict for a USB device.
type BadUSBAudit struct {
	Grade            string // "A".."F"
	RiskScore        int    // 0..100
	Flags            uint32
	Findings         []string
	Summary          string
	ShouldShield     bool
	MatchedSignature string
	Trusted          bool
}

var flagFindingText = [8]string{
	"Composite Mass Storage + HID input device (classic BadUSB pattern)",
	"Covert USB Ethernet/RNDIS network interface exposed",
	"Known offensive or programmable HID microcontroller VID/PID",
	"Manufacturer string conflicts with registered USB-IF Vendor ID",
	"Measured VBUS current draw exceeds declared bMaxPower limit",
	"Multiple HID boot interfaces or excessive HID descriptors",
	"Unregistered/unknown Vendor ID presenting HID keyboard or mouse",
	"High-Speed (480+ Mbps) HID keyboard anomaly without USB hub",
}

// Precomputed zero-allocation findings slices for all 256 flag combinations.
var auditFindingsTable [256][]string

// Major brand tokens used to detect spoofed manufacturer strings on foreign VIDs.
var knownBrandTokens = [...]string{
	"apple", "logitech", "microsoft", "sandisk", "samsung", "kingston",
	"lexar", "dell", "lenovo", "sony", "yubico", "corsair", "razer",
	"cherry", "keychron", "realtek", "asix", "ftdi", "intel", "wacom",
}

func init() {
	var pool [1024]string
	cursor := 0
	for mask := 1; mask < 256; mask++ {
		start := cursor
		for bit := range 8 {
			if mask&(1<<bit) != 0 {
				pool[cursor] = flagFindingText[bit]
				cursor++
			}
		}
		auditFindingsTable[mask] = pool[start:cursor:cursor]
	}
}

// AuditUSBDevice evaluates a USB device for BadUSB, covert network taps, spoofing,
// and power anomalies with 0 B/op, 0 allocs/op.
func AuditUSBDevice(dev USBDeviceInfo, trusted bool) BadUSBAudit {
	d := &dev.Descriptors
	vid, pid := d.Device.VendorID, d.Device.ProductID
	sig, sigOK := LookupSignature(vid, pid)

	flags, score := evaluateAuditFlags(&dev, sig, sigOK)
	score = min(score, 100)
	shouldShield := !trusted && requiresShield(d, flags, score)
	if trusted {
		score = min(score/3, 25)
	}
	grade := riskGrade(score)

	return BadUSBAudit{
		Grade:            grade,
		RiskScore:        score,
		Flags:            flags,
		Findings:         auditFindingsTable[flags&0xFF],
		Summary:          auditSummary(grade, flags, trusted),
		ShouldShield:     shouldShield,
		MatchedSignature: sig.Name,
		Trusted:          trusted,
	}
}

func evaluateAuditFlags(dev *USBDeviceInfo, sig DeviceSignature, sigOK bool) (uint32, int) {
	d := &dev.Descriptors
	vid := d.Device.VendorID
	var flags uint32
	score := 0

	if d.HasMassStorage && (d.HasHIDKeyboard || d.HasHIDMouse) {
		flags |= FlagCompositeStorageHID
		score += 45
	}
	if d.HasNetworkTap && !(sigOK && sig.Category == "network" && !d.HasHID && !d.HasMassStorage) {
		flags |= FlagCovertNetworkTap
		score += 35
	}
	if sigOK && (sig.Category == "offensive" || sig.Category == "programmable") {
		flags |= FlagProgrammableBadUSBVID
		score += programmableScore(sig, d.HasHIDKeyboard)
	}
	if hasVendorStringMismatch(vid, dev.Manufacturer, sig, sigOK) {
		flags |= FlagVendorStringMismatch
		score += 25
	}
	if hasPowerLie(d.MaxDeclaredMA, dev.MeasuredDeltaMA) {
		flags |= FlagPowerLie
		score += 20
	}
	if d.HIDBootCount >= 2 || (d.HasHIDKeyboard && len(d.HIDs) >= 3) {
		flags |= FlagMultiHIDBoot
		score += 15
	}
	if (d.HasHIDKeyboard || d.HasHIDMouse) && vid != 0 && LookupVendor(vid) == "" {
		flags |= FlagUnknownVendorHID
		score += 20
	}
	if d.HasHIDKeyboard && dev.SpeedMbps >= 480 && !d.HasHub {
		flags |= FlagHighSpeedHIDAnomaly
		score += 15
	}
	return flags, score
}

func programmableScore(sig DeviceSignature, hasKB bool) int {
	if sig.RiskHint == "high" {
		if hasKB {
			return 45
		}
		return 40
	}
	if hasKB {
		return 35
	}
	return 25
}

func requiresShield(d *DescriptorTree, flags uint32, score int) bool {
	if score >= 40 {
		return true
	}
	if flags&(FlagCompositeStorageHID|FlagCovertNetworkTap) != 0 {
		return true
	}
	const hidDanger = FlagProgrammableBadUSBVID | FlagVendorStringMismatch | FlagUnknownVendorHID
	return d.HasHIDKeyboard && (flags&hidDanger != 0)
}

func hasPowerLie(declaredMA, measuredMA int) bool {
	if measuredMA <= 0 {
		return false
	}
	if declaredMA <= 0 {
		return measuredMA > 150
	}
	limit := max(declaredMA+150, declaredMA*2)
	return measuredMA > limit
}

func hasVendorStringMismatch(vid uint16, mfg string, sig DeviceSignature, sigOK bool) bool {
	if vid == 0 || mfg == "" {
		return false
	}
	vendor := LookupVendor(vid)
	if vendor == "" {
		return false
	}
	if sigOK && (containsFoldASCII(sig.Name, mfg) || containsFoldASCII(mfg, firstWord(sig.Name))) {
		return false
	}
	if containsFoldASCII(mfg, firstWord(vendor)) || containsFoldASCII(vendor, firstWord(mfg)) {
		return false
	}
	for _, brand := range knownBrandTokens {
		if containsFoldASCII(mfg, brand) && !containsFoldASCII(vendor, brand) {
			return true
		}
	}
	return sigOK && (sig.Category == "offensive" || sig.Category == "programmable")
}

func firstWord(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	end := start
	for end < len(s) && s[end] != ' ' && s[end] != ',' && s[end] != '/' && s[end] != '.' {
		end++
	}
	return s[start:end]
}

// containsFoldASCII performs zero-allocation ASCII case-insensitive substring matching.
func containsFoldASCII(haystack, needle string) bool {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return false
	}
	limit := len(haystack) - len(needle)
	for i := 0; i <= limit; i++ {
		matched := true
		for j := range len(needle) {
			if asciiLower(haystack[i+j]) != asciiLower(needle[j]) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func riskGrade(score int) string {
	switch {
	case score < 15:
		return "A"
	case score < 30:
		return "B"
	case score < 50:
		return "C"
	case score < 70:
		return "D"
	default:
		return "F"
	}
}

func auditSummary(grade string, flags uint32, trusted bool) string {
	if trusted {
		if flags == 0 {
			return "Trusted device: clean USB descriptors"
		}
		return "Trusted allowlisted device (risk flags noted)"
	}
	switch {
	case flags&FlagCompositeStorageHID != 0:
		return "CRITICAL: Composite Storage + HID BadUSB signature detected"
	case flags&FlagCovertNetworkTap != 0:
		return "HIGH RISK: Covert USB network tap interface exposed"
	case grade == "F" || grade == "D":
		return "HIGH RISK: Multiple BadUSB or spoofing indicators detected"
	case grade == "C":
		return "ELEVATED: Programmable or anomalous USB device; verify before trusting"
	case grade == "B":
		return "MODERATE: Minor USB anomaly observed; inspect details"
	default:
		return "CLEAN: Standard USB descriptor profile with no BadUSB indicators"
	}
}
