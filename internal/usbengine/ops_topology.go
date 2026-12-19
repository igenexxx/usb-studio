package usbengine

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
	"usb-studio/internal/usbstore"
)

// ScanNow scans USB topology, external HID/MIDI devices, runs BadUSB rules + USBThreatNet-1D,
// and emits attach/detach/BadUSB alerts on USBEventBus.
func (e *Engine) ScanNow(ctx context.Context) ([]AuditedDevice, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.hwMu.Lock()
	host := e.deps.tr.HostState()
	nodes, err := e.deps.tr.ScanDevices()
	hidDevs, _ := e.deps.tr.ListHIDDevices()
	midiDevs, _ := e.deps.tr.ListMIDIDevices()
	shieldOn := e.deps.tr.HIDShieldEnabled()
	e.hwMu.Unlock()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var audited []AuditedDevice
	var events []USBEvent

	e.mu.Lock()
	audited, events = e.reconcileTopologyLocked(host, nodes, hidDevs, midiDevs, shieldOn, now)
	e.mu.Unlock()

	for _, ev := range events {
		e.publishAndMaybeDump(ev, now)
	}
	return audited, nil
}

func (e *Engine) reconcileTopologyLocked(
	host usbdrv.HostState,
	nodes []usbdrv.USBDeviceNode,
	hidDevs []usbdrv.ExternalHIDDevice,
	midiDevs []usbdrv.MIDIDevice,
	shieldOn bool,
	now time.Time,
) ([]AuditedDevice, []USBEvent) {
	audited := make([]AuditedDevice, 0, len(nodes))
	curMap := make(map[string]usbdrv.USBDeviceNode, len(nodes))
	var serialPorts []string
	var events []USBEvent

	for _, node := range nodes {
		curMap[node.SysName] = node
		serialPorts = append(serialPorts, node.SerialPorts...)
		dev := e.auditOneNodeLocked(node)
		audited = append(audited, dev)
		events = e.appendAttachAndThreatEventsLocked(events, dev)
	}
	for sysName, prev := range e.state.topo.prevNodes {
		if _, exists := curMap[sysName]; !exists {
			delete(e.state.topo.alertedBadUSB, sysName)
			events = append(events, USBEvent{
				Type:    EventUSBDetached,
				VIDPID:  formatVIDPID(prev.VID, prev.PID),
				Summary: fmt.Sprintf("Detached %s (%s)", deviceDisplayName(prev), sysName),
				Details: map[string]any{"bus_id": sysName},
			})
		}
	}

	e.state.topo.prevNodes = curMap
	e.state.topo.snap.HostState = host
	e.state.topo.snap.Devices = audited
	e.state.topo.snap.LastScanAt = now
	if e.state.topo.snap.SelectedIdx >= len(audited) {
		e.state.topo.snap.SelectedIdx = 0
	}
	e.state.hid.snap.Devices = hidDevs
	e.state.hid.snap.ShieldEnabled = shieldOn
	e.state.midi.snap.Devices = midiDevs
	e.state.midi.snap.SerialPorts = serialPorts
	e.state.updatedAt = now
	return slices.Clone(audited), events
}

func (e *Engine) auditOneNodeLocked(node usbdrv.USBDeviceNode) AuditedDevice {
	trustKey := buildNodeTrustKey(node)
	knownDev, trusted := e.lookupTrusted(trustKey)
	audit := usbparse.AuditUSBDevice(node.ToUSBDeviceInfo(), trusted)
	threatML := e.inferThreatLocked(node, audit)

	return AuditedDevice{
		Node:         node,
		Audit:        audit,
		ThreatML:     threatML,
		KnownTrusted: trusted,
		KnownLabel:   knownDev.Name,
		TrustKey:     trustKey,
		VendorName:   usbparse.LookupVendor(node.VID),
	}
}

func (e *Engine) appendAttachAndThreatEventsLocked(events []USBEvent, dev AuditedDevice) []USBEvent {
	sysName := dev.Node.SysName
	vidpid := formatVIDPID(dev.Node.VID, dev.Node.PID)
	if _, existed := e.state.topo.prevNodes[sysName]; !existed {
		events = append(events, USBEvent{
			Type:        EventUSBAttached,
			VIDPID:      vidpid,
			ThreatGrade: dev.Audit.Grade,
			Summary:     fmt.Sprintf("Attached %s (%s, Grade %s)", deviceDisplayName(dev.Node), vidpid, dev.Audit.Grade),
			Details:     map[string]any{"bus_id": sysName, "trusted": dev.KnownTrusted},
		})
	}
	isAlert := !dev.KnownTrusted && (dev.Audit.Grade == "F" || dev.Audit.Grade == "D" || dev.Audit.ShouldShield)
	if isAlert && !e.state.topo.alertedBadUSB[sysName] {
		e.state.topo.alertedBadUSB[sysName] = true
		events = append(events, USBEvent{
			Type:        EventBadUSBAlert,
			VIDPID:      vidpid,
			ThreatGrade: dev.Audit.Grade,
			Summary:     fmt.Sprintf("BadUSB alert %s (%s): %s", deviceDisplayName(dev.Node), vidpid, dev.Audit.Summary),
			Details:     map[string]any{"bus_id": sysName, "score": dev.Audit.RiskScore, "flags": dev.Audit.Flags},
		})
	}
	return events
}

func (e *Engine) inferThreatLocked(node usbdrv.USBDeviceNode, audit usbparse.BadUSBAudit) usbml.ThreatResult {
	if e.deps.suite == nil || e.deps.suite.ThreatNet == nil {
		return usbml.ThreatResult{}
	}
	in := buildThreatFeatureInput(node, audit)
	usbml.ExtractThreatFeatures(&in, &e.ws.threatFeat)
	return usbml.InferUSBThreat(e.deps.suite.ThreatNet, &e.ws.threatWS, &e.ws.threatFeat)
}

func buildThreatFeatureInput(node usbdrv.USBDeviceNode, audit usbparse.BadUSBAudit) usbml.ThreatFeatureInput {
	d := &node.Descriptors
	rndisActivity := float32(0)
	if d.HasNetworkTap && len(node.NetInterfaces) > 0 {
		rndisActivity = 0.85
	}
	return usbml.ThreatFeatureInput{
		ThreatIdentityInput: usbml.ThreatIdentityInput{
			VIDKnown:           usbparse.LookupVendor(node.VID) != "",
			HasSerial:          strings.TrimSpace(node.Serial) != "",
			USBVersion:         bcdUSBVersion(d.Device.BcdUSB),
			SpeedMbps:          node.SpeedMbps,
			StringEntropy:      stringShannonEntropy(node.Manufacturer + node.Product + node.Serial),
			SpoofedVIDMismatch: audit.Flags&usbparse.FlagVendorStringMismatch != 0,
		},
		ThreatInterfaceInput: usbml.ThreatInterfaceInput{
			InterfaceCount:     max(node.NumInterfaces, len(d.Interfaces)),
			EndpointCount:      len(d.Endpoints),
			HasHIDKeyboard:     d.HasHIDKeyboard,
			HasHIDMouseOrOther: d.HasHIDMouse || (d.HasHID && !d.HasHIDKeyboard),
			HasMassStorage:     d.HasMassStorage,
			HasCDCOrRNDIS:      d.HasNetworkTap,
		},
		ThreatClassExtraInput: usbml.ThreatClassExtraInput{
			HasAudioOrMIDI:   d.HasAudio || d.HasMIDI,
			HasHubOrVendor:   d.HasHub,
			HasCDCSerialOnly: d.HasSerial && !d.HasNetworkTap && !d.HasHID,
			MaxPowerMA:       float32(max(node.BMaxPowerMA, d.MaxDeclaredMA)),
			IsComposite:      len(d.InterfaceClasses) >= 2 || len(d.Interfaces) >= 2,
		},
		ThreatBehaviorInput: usbml.ThreatBehaviorInput{
			UnexpectedHIDWithStorageOrNet: audit.Flags&(usbparse.FlagCompositeStorageHID|usbparse.FlagCovertNetworkTap) != 0,
			RNDISDHCPActivity:             rndisActivity,
			DescriptorAnomalyScore:        float32(audit.RiskScore) / 100.0,
		},
	}
}

// AuditDeviceByBusID looks up an audited USB device by SysName (e.g. "1-1") or VID:PID.
func (e *Engine) AuditDeviceByBusID(busID string) (AuditedDevice, bool) {
	needle := normalizeBusID(busID)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, dev := range e.state.topo.snap.Devices {
		if matchesBusID(dev.Node, needle) {
			return dev, true
		}
	}
	return AuditedDevice{}, false
}

// DescriptorTreeByBusID returns the raw USBDeviceNode and parsed DescriptorTree for busID.
func (e *Engine) DescriptorTreeByBusID(busID string) (usbdrv.USBDeviceNode, bool) {
	dev, ok := e.AuditDeviceByBusID(busID)
	if !ok {
		return usbdrv.USBDeviceNode{}, false
	}
	return dev.Node, true
}

// RunCableTest forces an immediate topology scan and VBUS/cable characterization sample.
func (e *Engine) RunCableTest(ctx context.Context) PowerCableSnapshot {
	_, _ = e.ScanNow(ctx)
	e.samplePowerOnce(time.Now().UTC())
	e.mu.Lock()
	defer e.mu.Unlock()
	return clonePowerSnapshot(e.state.power.snap)
}

// TarePower zeros the current and VBUS voltage baselines to the latest live reading.
func (e *Engine) TarePower() {
	e.hwMu.Lock()
	sample, err := e.deps.tr.ReadPower()
	e.hwMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil {
		e.state.power.snap.Sample = sample
	}
	cur := e.state.power.snap.Sample
	e.state.power.snap.TareBaselineMA = float64(cur.CurrentMA)
	e.state.power.snap.TareBaselineMV = float64(cur.VBUSMV)
	e.state.power.snap.DeltaMA = 0
	e.state.power.snap.DeltaMV = 0
	e.state.power.snap.PeakInrushMA = 0
	e.state.power.tared = true
	e.state.updatedAt = time.Now().UTC()
}

func (e *Engine) lookupTrusted(key string) (usbstore.TrustedUSBDevice, bool) {
	if e.deps.known == nil || key == "" {
		return usbstore.TrustedUSBDevice{}, false
	}
	return e.deps.known.Get(key)
}

func buildNodeTrustKey(n usbdrv.USBDeviceNode) string {
	return usbstore.DeviceKey(
		fmt.Sprintf("%04x", n.VID),
		fmt.Sprintf("%04x", n.PID),
		n.Serial,
		n.Descriptors.DescriptorHash,
	)
}

func matchesBusID(n usbdrv.USBDeviceNode, needle string) bool {
	if needle == "" {
		return false
	}
	if strings.EqualFold(n.SysName, needle) {
		return true
	}
	return strings.EqualFold(formatVIDPID(n.VID, n.PID), needle)
}

func bcdUSBVersion(bcd uint16) float32 {
	if bcd == 0 {
		return 2.0
	}
	major := float32((bcd >> 8) & 0xFF)
	minor := float32((bcd>>4)&0x0F) / 10.0
	return major + minor
}

func stringShannonEntropy(s string) float32 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := range len(s) {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return float32(ent)
}
