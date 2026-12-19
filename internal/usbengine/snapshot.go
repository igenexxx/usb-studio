package usbengine

import (
	"slices"
	"strings"

	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbstore"
)

// Snapshot returns a thread-safe immutable deep copy of all engine state, AdvisorReport, and HomeVerdict.
func (e *Engine) Snapshot() EngineSnapshot {
	knownCnt, savedCnt := e.storeCounts()

	e.mu.Lock()
	snap := EngineSnapshot{
		SimMode:    e.deps.simMode,
		SimScene:   e.deps.tr.SceneName(),
		Probe:      cloneProbeResult(e.state.topo.probe),
		Topology:   cloneTopologySnapshot(e.state.topo.snap),
		HID:        cloneHIDSnapshot(e.state.hid.snap),
		MIDI:       cloneMIDISnapshot(e.state.midi.snap),
		Power:      clonePowerSnapshot(e.state.power.snap),
		Storage:    cloneStorageSnapshot(e.state.storage.snap),
		BlackBox:   e.state.bb.snap,
		Neural:     buildNeuralSuiteStatus(e.deps.suite),
		KnownCount: knownCnt,
		SavedCount: savedCnt,
		Settings:   e.state.settings,
		UpdatedAt:  e.state.updatedAt,
	}
	snap.BlackBox.BufferedSamples = e.state.power.ring.Len()
	e.mu.Unlock()

	snap.Advisor = BuildAdvisorReport(snap)
	snap.Home = BuildHomeVerdict(snap)
	return snap
}

func (e *Engine) storeCounts() (knownCnt, savedCnt int) {
	if e.deps.known != nil {
		knownCnt = e.deps.known.Count()
	}
	if e.deps.captures != nil {
		if files, err := e.deps.captures.ListFiles(usbstore.CategoryCaptures); err == nil {
			savedCnt = len(files)
		}
	}
	return knownCnt, savedCnt
}

func buildNeuralSuiteStatus(suite *usbml.Suite) NeuralSuiteStatus {
	st := NeuralSuiteStatus{
		ThreatNet:   modelStatus(nil, "USBThreatNet-1D", usbml.DomainUSBThreatNet),
		HIDBurstNet: modelStatus(nil, "HIDBurstNet-1D", usbml.DomainHIDBurstNet),
		PowerAE:     modelStatus(nil, "USBPowerFlashAE", usbml.DomainUSBPowerAE),
	}
	if suite == nil {
		return st
	}
	st.ThreatNet = modelStatus(suite.ThreatNet, "USBThreatNet-1D", usbml.DomainUSBThreatNet)
	st.HIDBurstNet = modelStatus(suite.HIDBurstNet, "HIDBurstNet-1D", usbml.DomainHIDBurstNet)
	st.PowerAE = modelStatus(suite.PowerAE, "USBPowerFlashAE", usbml.DomainUSBPowerAE)
	st.AllLoaded = st.ThreatNet.Loaded && st.HIDBurstNet.Loaded && st.PowerAE.Loaded
	st.Models = suite.Infos()
	return st
}

func modelStatus(m *usbml.CZMLModel, fallbackName string, domain uint16) NeuralModelStatus {
	if m == nil {
		return NeuralModelStatus{Name: fallbackName, Domain: domain}
	}
	info := m.Info()
	return NeuralModelStatus{
		Name:       info.Name,
		Domain:     info.Domain,
		Loaded:     true,
		Version:    info.Version,
		Source:     info.Source,
		IsOverride: strings.HasPrefix(info.Source, "override:"),
		SHA256:     info.SHA256,
		Classes:    slices.Clone(info.Classes),
		ByteSize:   info.ByteSize,
	}
}

func cloneProbeResult(p usbdrv.ProbeResult) usbdrv.ProbeResult {
	p.ReadableHIDRaw = slices.Clone(p.ReadableHIDRaw)
	return p
}

func cloneTopologySnapshot(t TopologySnapshot) TopologySnapshot {
	t.Devices = slices.Clone(t.Devices)
	for i := range t.Devices {
		t.Devices[i].Audit.Findings = slices.Clone(t.Devices[i].Audit.Findings)
		t.Devices[i].Node.DriverNames = slices.Clone(t.Devices[i].Node.DriverNames)
		t.Devices[i].Node.SerialPorts = slices.Clone(t.Devices[i].Node.SerialPorts)
		t.Devices[i].Node.NetInterfaces = slices.Clone(t.Devices[i].Node.NetInterfaces)
		t.Devices[i].Node.Bindings = slices.Clone(t.Devices[i].Node.Bindings)
	}
	return t
}

func cloneHIDSnapshot(h HIDSnapshot) HIDSnapshot {
	h.Devices = slices.Clone(h.Devices)
	h.Events = slices.Clone(h.Events)
	return h
}

func cloneMIDISnapshot(m MIDISnapshot) MIDISnapshot {
	m.Devices = slices.Clone(m.Devices)
	m.Events = slices.Clone(m.Events)
	m.SerialPorts = slices.Clone(m.SerialPorts)
	return m
}

func clonePowerSnapshot(p PowerCableSnapshot) PowerCableSnapshot {
	p.HistoryMV = slices.Clone(p.HistoryMV)
	p.HistoryMA = slices.Clone(p.HistoryMA)
	return p
}

func cloneStorageSnapshot(s StorageSnapshot) StorageSnapshot {
	s.Devices = slices.Clone(s.Devices)
	for i := range s.Devices {
		s.Devices[i].Partitions = slices.Clone(s.Devices[i].Partitions)
	}
	if s.SelectedFS != nil {
		cp := *s.SelectedFS
		cp.Partitions = slices.Clone(cp.Partitions)
		cp.SuspiciousFiles = slices.Clone(cp.SuspiciousFiles)
		s.SelectedFS = &cp
	}
	if s.RiskReport != nil {
		cp := *s.RiskReport
		cp.SuspiciousFiles = slices.Clone(cp.SuspiciousFiles)
		s.RiskReport = &cp
	}
	if s.ProbeReport != nil {
		cp := *s.ProbeReport
		s.ProbeReport = &cp
	}
	return s
}
