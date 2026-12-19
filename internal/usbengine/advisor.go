package usbengine

import (
	"fmt"
	"strings"

	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
)

// BuildAdvisorReport evaluates the current EngineSnapshot into ranked plain-English findings.
func BuildAdvisorReport(snap EngineSnapshot) AdvisorReport {
	var findings []AdvisorFinding
	findings = appendADBModeFinding(findings, snap)
	findings = appendDeviceThreatFindings(findings, snap)
	findings = appendHIDBurstFinding(findings, snap)
	findings = appendFakeFlashFinding(findings, snap)
	findings = appendPowerCableFindings(findings, snap)
	findings = appendStorageRiskFinding(findings, snap)

	if len(findings) == 0 {
		findings = append(findings, buildAllClearFinding(snap))
	}
	return AdvisorReport{
		Headline: advisorHeadline(findings),
		Findings: findings,
	}
}

// BuildHomeVerdict computes the top-level Home screen security posture and status badge.
func BuildHomeVerdict(snap EngineSnapshot) HomeVerdict {
	adv := snap.Advisor
	if len(adv.Findings) == 0 && adv.Headline == "" {
		adv = BuildAdvisorReport(snap)
	}
	worst := worstDeviceGrade(snap.Topology.Devices)
	flashVerdict := ""
	if snap.Storage.ProbeReport != nil {
		flashVerdict = snap.Storage.ProbeReport.Verdict
	}
	level := resolveHomeStatusLevel(snap, adv)
	return HomeVerdict{
		Headline:     homeHeadline(level, snap),
		StatusLevel:  level,
		Summary:      adv.Headline,
		WorstGrade:   worst,
		DeviceCount:  len(snap.Topology.Devices),
		ShieldActive: snap.HID.ShieldEnabled,
		CableVerdict: snap.Power.CableVerdict,
		FlashVerdict: flashVerdict,
	}
}

func appendADBModeFinding(dst []AdvisorFinding, snap EngineSnapshot) []AdvisorFinding {
	if snap.Topology.HostState.Mode != usbdrv.HostModeADBDevice {
		return dst
	}
	return append(dst, AdvisorFinding{
		Severity:  SevInfo,
		Code:      "ADB_DEVICE_MODE",
		Title:     "USB-SW in Device/ADB Mode",
		Detail:    "CardputerZero USB-SW is in Device/ADB mode; flip the hardware switch to HOST to audit peripherals.",
		Action:    "Flip USB-SW to HOST",
		TargetTab: "home",
	})
}

func appendDeviceThreatFindings(dst []AdvisorFinding, snap EngineSnapshot) []AdvisorFinding {
	shieldHint := "HIDShield ACTIVE — external keystrokes quarantined."
	if !snap.HID.ShieldEnabled {
		shieldHint = "HIDShield is OFF — enable HIDShield immediately!"
	}
	for _, dev := range snap.Topology.Devices {
		if dev.KnownTrusted {
			continue
		}
		dst = appendOneDeviceFinding(dst, dev, shieldHint)
	}
	return dst
}

func appendOneDeviceFinding(dst []AdvisorFinding, dev AuditedDevice, shieldHint string) []AdvisorFinding {
	name := deviceDisplayName(dev.Node)
	vidpid := formatVIDPID(dev.Node.VID, dev.Node.PID)
	hasTap := dev.Audit.Flags&usbparse.FlagCovertNetworkTap != 0
	isHighThreat := dev.Audit.Grade == "F" || dev.Audit.Grade == "D" ||
		(dev.ThreatML.Valid && dev.ThreatML.ThreatRisk >= 0.70)

	if hasTap {
		return append(dst, AdvisorFinding{
			Severity:  SevCritical,
			Code:      "COVERT_RNDIS_TAP",
			Title:     fmt.Sprintf("Covert Network Tap: %s", vidpid),
			Detail:    fmt.Sprintf("%s (%s, Grade %s) exposes an untrusted USB Ethernet/RNDIS interface. %s", name, vidpid, dev.Audit.Grade, shieldHint),
			Action:    "Disconnect tap & inspect descriptors",
			TargetTab: "topology",
		})
	}
	if isHighThreat {
		return append(dst, AdvisorFinding{
			Severity:  SevCritical,
			Code:      "BADUSB_THREAT",
			Title:     fmt.Sprintf("BadUSB Alert: %s (Grade %s)", vidpid, dev.Audit.Grade),
			Detail:    fmt.Sprintf("%s flagged: %s. %s", name, dev.Audit.Summary, shieldHint),
			Action:    "Keep HIDShield ON & unplug",
			TargetTab: "topology",
		})
	}
	if dev.Audit.Grade == "C" || dev.Audit.Grade == "B" {
		return append(dst, AdvisorFinding{
			Severity:  SevWarn,
			Code:      "ELEVATED_USB_DEVICE",
			Title:     fmt.Sprintf("Review USB Device %s (Grade %s)", vidpid, dev.Audit.Grade),
			Detail:    fmt.Sprintf("%s (%s): %s", name, vidpid, dev.Audit.Summary),
			Action:    "Inspect descriptors or trust if known",
			TargetTab: "topology",
		})
	}
	return dst
}

func appendHIDBurstFinding(dst []AdvisorFinding, snap EngineSnapshot) []AdvisorFinding {
	b := snap.HID.Burst
	ml := snap.HID.BurstML
	mlInject := ml.Valid && (ml.InjectionProb >= 0.60 || ml.ClassIdx == usbml.HIDBurstInjectionClassIdx)
	if !b.IsRoboticBurst && !mlInject && b.SuspiciousChord == "" {
		return dst
	}
	status := "blocked by HIDShield"
	if !snap.HID.ShieldEnabled {
		status = "UNSHIELDED — enable HIDShield now"
	}
	chordInfo := ""
	if b.SuspiciousChord != "" {
		chordInfo = fmt.Sprintf(" chord %s,", b.SuspiciousChord)
	}
	return append(dst, AdvisorFinding{
		Severity:  SevCritical,
		Code:      "HID_DUCKY_BURST",
		Title:     "Robotic HID Keystroke Injection Detected",
		Detail:    fmt.Sprintf("External USB HID burst (%.0f WPM, %.1f ms IKI,%s %s) %s.", b.BurstWPM, b.MeanIKIMs, chordInfo, burstLabelOrDefault(ml), status),
		Action:    "Quarantine HID & unplug device",
		TargetTab: "hid",
	})
}

func appendFakeFlashFinding(dst []AdvisorFinding, snap EngineSnapshot) []AdvisorFinding {
	rep := snap.Storage.ProbeReport
	if rep == nil {
		return dst
	}
	switch rep.Verdict {
	case usbparse.VerdictFakeWraparound, usbparse.VerdictFakeBlackhole, usbparse.VerdictNANDIOError:
		return append(dst, AdvisorFinding{
			Severity:  SevCritical,
			Code:      "FAKE_FLASH_CAPACITY",
			Title:     fmt.Sprintf("Counterfeit Flash Detected (%s)", rep.Verdict),
			Detail:    fmt.Sprintf("Only %d/%d MB verified intact. %s", rep.VerifiedMB, rep.TestedMB, rep.Summary),
			Action:    "Do not store important data on this drive",
			TargetTab: "storage",
		})
	default:
		return dst
	}
}

func appendPowerCableFindings(dst []AdvisorFinding, snap EngineSnapshot) []AdvisorFinding {
	p := snap.Power
	if p.CableVerdict == CableVerdictSagFault || (p.PowerML.Valid && p.PowerML.IsAnomaly) {
		reason := p.PowerML.FaultReason
		if reason == "" {
			reason = "VBUS voltage sag or overcurrent"
		}
		return append(dst, AdvisorFinding{
			Severity:  SevCritical,
			Code:      "POWER_SAG_FAULT",
			Title:     "USB Power Sag / Cable Fault",
			Detail:    fmt.Sprintf("VBUS %.2fV (sag %.0f mV, ΔI %.0f mA) — %s.", p.Sample.VBUSMV/1000.0, p.DeltaMV, p.DeltaMA, reason),
			Action:    "Unplug faulty cable or high-draw load",
			TargetTab: "power",
		})
	}
	if p.CableVerdict == CableVerdictChargeOnly {
		return append(dst, AdvisorFinding{
			Severity:  SevWarn,
			Code:      "CHARGE_ONLY_CABLE",
			Title:     "Charge-Only or Damaged Data Cable",
			Detail:    fmt.Sprintf("VBUS load %.0f mA (sag %.0f mV) with zero USB data enumeration — D+/D- lines absent or damaged.", p.DeltaMA, p.DeltaMV),
			Action:    "Swap to a verified data+power USB cable",
			TargetTab: "power",
		})
	}
	return dst
}

func appendStorageRiskFinding(dst []AdvisorFinding, snap EngineSnapshot) []AdvisorFinding {
	r := snap.Storage.RiskReport
	if r == nil || r.RiskCount == 0 {
		return dst
	}
	preview := strings.Join(r.SuspiciousFiles[:min(len(r.SuspiciousFiles), 3)], ", ")
	return append(dst, AdvisorFinding{
		Severity:  SevWarn,
		Code:      "STORAGE_RISK_FILES",
		Title:     fmt.Sprintf("%d Suspicious File(s) on USB Storage", r.RiskCount),
		Detail:    fmt.Sprintf("Read-only scan flagged: %s.", preview),
		Action:    "Avoid executing files from this drive",
		TargetTab: "storage",
	})
}

func buildAllClearFinding(snap EngineSnapshot) AdvisorFinding {
	shield := "OFF"
	if snap.HID.ShieldEnabled {
		shield = "ON"
	}
	if len(snap.Topology.Devices) == 0 {
		return AdvisorFinding{
			Severity:  SevInfo,
			Code:      "ALL_CLEAR",
			Title:     "USB Host Idle — Ready",
			Detail:    fmt.Sprintf("No peripherals attached; HIDShield is %s and bus power is nominal.", shield),
			Action:    "Connect a USB peripheral or cable to inspect",
			TargetTab: "home",
		}
	}
	return AdvisorFinding{
		Severity:  SevInfo,
		Code:      "ALL_CLEAR",
		Title:     "All Clear — USB Bus Nominal",
		Detail:    fmt.Sprintf("%d peripheral(s) verified clean; HIDShield is %s and VBUS power is stable.", len(snap.Topology.Devices), shield),
		Action:    "Inspect tabs or export a forensic report",
		TargetTab: "topology",
	}
}

func advisorHeadline(findings []AdvisorFinding) string {
	if len(findings) == 0 {
		return "USB bus nominal"
	}
	best := findings[0]
	for _, f := range findings[1:] {
		if severityRank(f.Severity) > severityRank(best.Severity) {
			best = f
		}
	}
	return best.Title
}

func resolveHomeStatusLevel(snap EngineSnapshot, adv AdvisorReport) string {
	if snap.Topology.HostState.Mode == usbdrv.HostModeADBDevice {
		return StatusADBMode
	}
	level := StatusSafe
	for _, f := range adv.Findings {
		if f.Severity == SevCritical {
			return StatusCritical
		}
		if f.Severity == SevWarn {
			level = StatusWarn
		}
	}
	return level
}

func homeHeadline(level string, snap EngineSnapshot) string {
	switch level {
	case StatusADBMode:
		return "ADB / DEVICE MODE"
	case StatusCritical:
		return "USB SECURITY ALERT"
	case StatusWarn:
		return "INSPECT USB WARNING"
	default:
		if len(snap.Topology.Devices) == 0 {
			return "USB HOST READY"
		}
		return "USB BUS SAFE"
	}
}

func worstDeviceGrade(devs []AuditedDevice) string {
	if len(devs) == 0 {
		return "-"
	}
	worst := "A"
	for _, d := range devs {
		if gradeRank(d.Audit.Grade) > gradeRank(worst) {
			worst = d.Audit.Grade
		}
	}
	return worst
}

func gradeRank(g string) int {
	switch g {
	case "F":
		return 5
	case "D":
		return 4
	case "C":
		return 3
	case "B":
		return 2
	case "A":
		return 1
	default:
		return 0
	}
}

func severityRank(sev string) int {
	switch sev {
	case SevCritical:
		return 3
	case SevWarn:
		return 2
	default:
		return 1
	}
}

func burstLabelOrDefault(ml usbml.HIDBurstResult) string {
	if ml.Valid && ml.Label != "" {
		return ml.Label
	}
	return "Robotic_Burst"
}

func formatVIDPID(vid, pid uint16) string {
	return fmt.Sprintf("%04x:%04x", vid, pid)
}

func deviceDisplayName(n usbdrv.USBDeviceNode) string {
	if n.Product != "" {
		return n.Product
	}
	if n.Manufacturer != "" {
		return n.Manufacturer
	}
	if n.SysName != "" {
		return n.SysName
	}
	return formatVIDPID(n.VID, n.PID)
}
