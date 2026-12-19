package usbengine

import (
	"fmt"
	"math"
	"time"

	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbml"
	"usb-studio/internal/usbparse"
)

func (e *Engine) samplePowerOnce(now time.Time) {
	e.hwMu.Lock()
	sample, err := e.deps.tr.ReadPower()
	e.hwMu.Unlock()
	if err != nil {
		return
	}
	if sample.Timestamp.IsZero() {
		sample.Timestamp = now
	}
	var events []USBEvent
	e.mu.Lock()
	events = e.ingestPowerSampleLocked(sample, now)
	e.mu.Unlock()

	for _, ev := range events {
		e.publishAndMaybeDump(ev, now)
	}
}

func (e *Engine) ingestPowerSampleLocked(sample usbdrv.PowerSample, now time.Time) []USBEvent {
	p := &e.state.power
	deltaMA, deltaMV := e.computePowerDeltasLocked(sample)
	if math.Abs(deltaMA) > p.snap.PeakInrushMA {
		p.snap.PeakInrushMA = math.Abs(deltaMA)
	}
	declaredMA := sumDeclaredPowerMA(e.state.topo.snap.Devices)
	hostMode := e.state.topo.snap.HostState.Mode
	devCount := len(e.state.topo.snap.Devices)

	verdict, summary := classifyCableVerdict(hostMode, devCount, sample, deltaMA, deltaMV)
	ae := e.inferPowerAELocked(hostMode, devCount, sample, deltaMA, deltaMV, verdict)

	p.snap.Sample = sample
	p.snap.DeltaMA = deltaMA
	p.snap.DeltaMV = deltaMV
	p.snap.DeclaredMaxMA = declaredMA
	p.snap.CableVerdict = verdict
	p.snap.CableSummary = summary
	p.snap.PowerML = ae
	p.snap.HistoryMV = appendBoundedF64(p.snap.HistoryMV, float64(sample.VBUSMV), maxPowerHistory)
	p.snap.HistoryMA = appendBoundedF64(p.snap.HistoryMA, deltaMA, maxPowerHistory)

	p.ring.Push(PreTriggerFrame{
		Timestamp: now, Power: sample, DeltaMA: deltaMA, DeltaMV: deltaMV, CableVerdict: verdict,
	})
	e.state.bb.snap.BufferedSamples = p.ring.Len()
	e.state.updatedAt = now
	return e.collectPowerEventsLocked(verdict, summary, sample, deltaMA, deltaMV, ae)
}

func (e *Engine) computePowerDeltasLocked(sample usbdrv.PowerSample) (deltaMA, deltaMV float64) {
	p := &e.state.power
	if p.tared {
		deltaMA = math.Abs(float64(sample.CurrentMA) - p.snap.TareBaselineMA)
		deltaMV = max(0.0, p.snap.TareBaselineMV-float64(sample.VBUSMV))
		return deltaMA, deltaMV
	}
	if sample.DeltaCurrent != 0 || sample.VoltageSagMV != 0 {
		return float64(sample.DeltaCurrent), float64(sample.VoltageSagMV)
	}
	if p.snap.TareBaselineMV == 0 && sample.VBUSMV > 0 {
		p.snap.TareBaselineMA = float64(sample.CurrentMA)
		p.snap.TareBaselineMV = float64(sample.VBUSMV)
	}
	return 0, 0
}

func (e *Engine) inferPowerAELocked(
	hostMode usbdrv.USBHostMode,
	devCount int,
	sample usbdrv.PowerSample,
	deltaMA, deltaMV float64,
	verdict CableVerdict,
) usbml.PowerFlashAnomaly {
	in := buildPowerFlashInput(
		devCount, sample, deltaMA, deltaMV,
		e.state.power.snap.PeakInrushMA,
		e.state.storage.snap.ProbeReport,
		e.state.storage.snap.Devices,
	)
	usbml.ExtractPowerFlashFeatures(&in, &e.ws.powerFeat)

	var res usbml.PowerFlashAnomaly
	if e.deps.suite != nil && e.deps.suite.PowerAE != nil {
		res = usbml.InferPowerFlashAE(e.deps.suite.PowerAE, &e.ws.powerWS, &e.ws.powerFeat)
	}
	return applyPowerPhysicsGuard(hostMode, devCount, sample, deltaMA, deltaMV, verdict, e.state.storage.snap.ProbeReport, res)
}

// applyPowerPhysicsGuard clamps false-positive USBPowerFlashAE anomaly alerts when the USB bus
// is idle (ADB_DEVICE mode or zero devices with |ΔI| < 25 mA and no sag/fake-flash fault)
// or operating cleanly within nominal single-device power bounds.
func applyPowerPhysicsGuard(
	hostMode usbdrv.USBHostMode,
	devCount int,
	sample usbdrv.PowerSample,
	deltaMA, deltaMV float64,
	verdict CableVerdict,
	probeRep *usbparse.FlashHonestyReport,
	res usbml.PowerFlashAnomaly,
) usbml.PowerFlashAnomaly {
	hasSagFault := verdict == CableVerdictSagFault || deltaMV >= 200 || (sample.VBUSMV > 0 && sample.VBUSMV < 4700) || math.Abs(deltaMA) > 650
	hasFakeFlash := isFakeFlashReport(probeRep)
	isIdleBus := hostMode == usbdrv.HostModeADBDevice || (devCount == 0 && math.Abs(deltaMA) < 25 && !hasSagFault && !hasFakeFlash)
	isNominalHost := verdict == CableVerdictDataPower && !hasSagFault && !hasFakeFlash && deltaMV < 100 && math.Abs(deltaMA) < 400

	if (isIdleBus || isNominalHost) && res.IsAnomaly {
		res.IsAnomaly = false
		res.AnomalyZ = 0
		res.FaultReason = ""
	}
	return res
}

func buildPowerFlashInput(
	devCount int,
	sample usbdrv.PowerSample,
	deltaMA, deltaMV, peakMA float64,
	probeRep *usbparse.FlashHonestyReport,
	storage []usbdrv.StorageDeviceInfo,
) usbml.PowerFlashInput {
	resMOhm := float32(120)
	if deltaMA >= 20 && deltaMV > 0 {
		resMOhm = float32((deltaMV / deltaMA) * 1000.0)
	}
	in := usbml.PowerFlashInput{
		PowerRailTelemetry: usbml.PowerRailTelemetry{
			VBusMV:          sample.VBUSMV,
			VBusSagMV:       float32(deltaMV),
			CurrentMA:       float32(math.Abs(deltaMA)),
			PeakCurrentMA:   float32(max(peakMA, math.Abs(deltaMA))),
			OvercurrentTrip: math.Abs(deltaMA) > 900 || (sample.VBUSMV > 0 && sample.VBUSMV < 4450),
		},
		CableIntegrityTelemetry: usbml.CableIntegrityTelemetry{
			CableResistanceMOhm: resMOhm,
			DataLinesPresent:    devCount > 0,
			CCPinValid:          sample.VBUSMV >= 4500,
		},
		FlashIntegrityTelemetry: usbml.FlashIntegrityTelemetry{
			VerifiedCapacityRatio: 1.0,
			SeqWriteMBs:           35.0,
		},
		EnumerationTelemetry: usbml.EnumerationTelemetry{EnumDurationMS: 120},
	}
	if devCount > 0 {
		in.DPVoltageV, in.DMVoltageV = 3.1, 0.2
	}
	applyFlashTelemetryToAE(&in, probeRep, storage)
	return in
}

func applyFlashTelemetryToAE(in *usbml.PowerFlashInput, rep *usbparse.FlashHonestyReport, storage []usbdrv.StorageDeviceInfo) {
	if len(storage) > 0 {
		in.ReportedCapacityGB = float32(storage[0].SizeBytes) / 1e9
	}
	if rep == nil || rep.TestedMB <= 0 {
		return
	}
	ratio := float32(rep.VerifiedMB) / float32(rep.TestedMB)
	in.VerifiedCapacityRatio = ratio
	in.WriteReadMismatchRate = max(0, 1.0-ratio)
	in.AddressWrapDetected = rep.Verdict == usbparse.VerdictFakeWraparound
	in.SeqWriteMBs = float32(rep.WriteMBs)
	if isFakeFlashReport(rep) {
		in.WriteSpeedDropRatio = 0.8
	}
}

func classifyCableVerdict(
	mode usbdrv.USBHostMode,
	devCount int,
	sample usbdrv.PowerSample,
	deltaMA, deltaMV float64,
) (CableVerdict, string) {
	if mode == usbdrv.HostModeADBDevice {
		return CableVerdictADBCharging, "ADB/Device mode — charging from upstream host"
	}
	severeSag := deltaMV >= 450 || (sample.VBUSMV > 0 && sample.VBUSMV < 4450) || math.Abs(deltaMA) > 900
	loadSag := devCount > 0 && (deltaMV >= 250 || (sample.VBUSMV > 0 && sample.VBUSMV < 4650) || math.Abs(deltaMA) > 700)
	if severeSag || loadSag {
		return CableVerdictSagFault, fmt.Sprintf("VBUS sag fault (%.2fV, sag %.0f mV, ΔI %.0f mA)", sample.VBUSMV/1000.0, deltaMV, deltaMA)
	}
	if devCount == 0 {
		if math.Abs(deltaMA) >= 25 {
			return CableVerdictChargeOnly, fmt.Sprintf("Charge-only cable (%.0f mA draw, %.0f mV sag, no USB data)", deltaMA, deltaMV)
		}
		return CableVerdictIdleNoLoad, "USB Host idle — no load detected"
	}
	return CableVerdictDataPower, fmt.Sprintf("Data + Power active (%d device(s), %.0f mA, %.0f mV sag)", devCount, deltaMA, deltaMV)
}

func (e *Engine) collectPowerEventsLocked(
	verdict CableVerdict,
	summary string,
	sample usbdrv.PowerSample,
	deltaMA, deltaMV float64,
	ae usbml.PowerFlashAnomaly,
) []USBEvent {
	p := &e.state.power
	var events []USBEvent
	if verdict != p.lastVerdict {
		p.lastVerdict = verdict
		if verdict == CableVerdictChargeOnly || verdict == CableVerdictSagFault || verdict == CableVerdictDataPower {
			events = append(events, USBEvent{
				Type:         EventCableVerdict,
				CableVerdict: verdict,
				Summary:      summary,
				Details:      map[string]any{"vbus_mv": sample.VBUSMV, "delta_ma": deltaMA, "delta_mv": deltaMV},
			})
		}
	}
	sagFault := verdict == CableVerdictSagFault || deltaMV >= 250 || (ae.Valid && ae.IsAnomaly)
	if sagFault && !p.sagAlerted {
		p.sagAlerted = true
		events = append(events, USBEvent{
			Type:         EventPowerSag,
			CableVerdict: verdict,
			Summary:      fmt.Sprintf("VBUS sag %.0f mV (%.2fV, ΔI %.0f mA)", deltaMV, sample.VBUSMV/1000.0, deltaMA),
			Details:      map[string]any{"vbus_mv": sample.VBUSMV, "delta_ma": deltaMA, "delta_mv": deltaMV, "fault": ae.FaultReason},
		})
	} else if !sagFault {
		p.sagAlerted = false
	}
	return events
}

func initialCableVerdict(mode usbdrv.USBHostMode) CableVerdict {
	if mode == usbdrv.HostModeADBDevice {
		return CableVerdictADBCharging
	}
	return CableVerdictIdleNoLoad
}

func sumDeclaredPowerMA(devs []AuditedDevice) int {
	total := 0
	for _, d := range devs {
		total += max(d.Node.BMaxPowerMA, d.Node.Descriptors.MaxDeclaredMA)
	}
	return total
}

func isFakeFlashReport(rep *usbparse.FlashHonestyReport) bool {
	if rep == nil {
		return false
	}
	return rep.Verdict == usbparse.VerdictFakeWraparound ||
		rep.Verdict == usbparse.VerdictFakeBlackhole ||
		rep.Verdict == usbparse.VerdictNANDIOError
}
