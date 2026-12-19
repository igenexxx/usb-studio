package usbml

import "fmt"

const (
	// PowerFlashFeatDim is the canonical 24D USB power/cable/flash/enum feature length (Domain 32).
	PowerFlashFeatDim = 24
	// PowerFlashAnomalyZThreshold is the calibrated reconstruction-error Z-score threshold.
	PowerFlashAnomalyZThreshold float32 = 3.2
	// PowerFlashFaultGroups is the number of fault attribution groups in USBPowerFlashAE.
	PowerFlashFaultGroups = 4
)

// SSOT mapping of each of the 24 features to its fault attribution group (0..3):
//   - Group 0: [0..5]   (Power_Sag_Overcurrent)
//   - Group 1: [6..11]  (Charge_Only_Or_Bad_Cable)
//   - Group 2: [12..17] (Fake_Capacity_Flash_Fraud)
//   - Group 3: [18..23] (USB_Enumeration_Fault)
var (
	powerFlashFeatureGroup = [PowerFlashFeatDim]uint8{
		0, 0, 0, 0, 0, 0,
		1, 1, 1, 1, 1, 1,
		2, 2, 2, 2, 2, 2,
		3, 3, 3, 3, 3, 3,
	}
	powerFlashGroupCounts = [PowerFlashFaultGroups]float64{6, 6, 6, 6}
)

// PowerRailTelemetry holds VBUS voltage, sag, ripple, current, and overcurrent trip state (features 0..5).
type PowerRailTelemetry struct {
	VBusMV, VBusSagMV, VBusRippleMV float32
	CurrentMA, PeakCurrentMA        float32
	OvercurrentTrip                 bool
}

// CableIntegrityTelemetry holds cable resistance, D+/D- lines, CC pin, and link downgrade flags (features 6..11).
type CableIntegrityTelemetry struct {
	CableResistanceMOhm float32
	DataLinesPresent    bool
	DPVoltageV          float32
	DMVoltageV          float32
	CCPinValid          bool
	LinkDowngradeFlag   bool
}

// FlashIntegrityTelemetry holds storage capacity verification and write-cliff telemetry (features 12..17).
type FlashIntegrityTelemetry struct {
	ReportedCapacityGB    float32
	VerifiedCapacityRatio float32
	WriteReadMismatchRate float32
	AddressWrapDetected   bool
	SeqWriteMBs           float32
	WriteSpeedDropRatio   float32
}

// EnumerationTelemetry holds USB enumeration latency, retries, descriptor/CRC/stall errors, and flaps (features 18..23).
type EnumerationTelemetry struct {
	EnumDurationMS        float32
	ResetRetryCount       int
	DescriptorReadErrRate float32
	StallPacketRate       float32
	CRCErrorRate          float32
	DisconnectFlapCount   int
}

// PowerFlashInput aggregates all 24 USB power, cable, flash, and enumeration features via sub-structs.
type PowerFlashInput struct {
	PowerRailTelemetry
	CableIntegrityTelemetry
	FlashIntegrityTelemetry
	EnumerationTelemetry
}

// PowerFlashWorkspace holds pre-allocated scratch buffers for 0-alloc USBPowerFlashAE inference.
type PowerFlashWorkspace struct {
	qBuf  [36]int8
	b36a  [36]float32
	b18a  [18]float32
	b8    [8]float32
	b18b  [18]float32
	b36b  [36]float32
	recon [PowerFlashFeatDim]float32
}

// PowerFlashAnomaly holds zero-allocation autoencoder anomaly scoring and 4-group fault attribution.
type PowerFlashAnomaly struct {
	MSE         float32                    `json:"mse"`
	AnomalyZ    float32                    `json:"anomaly_z"`
	IsAnomaly   bool                       `json:"is_anomaly"`
	FaultIdx    int                        `json:"fault_idx"`
	FaultReason string                     `json:"fault_reason,omitempty"`
	Recon       [PowerFlashFeatDim]float32 `json:"-"`
	Valid       bool                       `json:"valid"`
}

// ExtractPowerFlashFeatures normalizes USB power/cable/flash/enum telemetry into [24]float32 (0 allocs).
func ExtractPowerFlashFeatures(in *PowerFlashInput, out *[PowerFlashFeatDim]float32) {
	if out == nil {
		return
	}
	clear(out[:])
	if in == nil {
		return
	}
	out[0] = clamp01(in.VBusMV / 6000.0)
	out[1] = clamp01(in.VBusSagMV / 1200.0)
	out[2] = clamp01(in.VBusRippleMV / 400.0)
	out[3] = clamp01(in.CurrentMA / 2500.0)
	out[4] = clamp01(in.PeakCurrentMA / 3000.0)
	out[5] = boolF32(in.OvercurrentTrip)

	out[6] = clamp01(in.CableResistanceMOhm / 1500.0)
	out[7] = boolF32(in.DataLinesPresent)
	out[8] = clamp01(in.DPVoltageV / 3.6)
	out[9] = clamp01(in.DMVoltageV / 3.6)
	out[10] = boolF32(in.CCPinValid)
	out[11] = boolF32(in.LinkDowngradeFlag)

	out[12] = log1pNorm(in.ReportedCapacityGB, 2048.0)
	out[13] = clamp01(in.VerifiedCapacityRatio)
	out[14] = clamp01(in.WriteReadMismatchRate)
	out[15] = boolF32(in.AddressWrapDetected)
	out[16] = clamp01(in.SeqWriteMBs / 200.0)
	out[17] = clamp01(in.WriteSpeedDropRatio)

	out[18] = clamp01(in.EnumDurationMS / 5000.0)
	out[19] = clamp01(float32(in.ResetRetryCount) / 10.0)
	out[20] = clamp01(in.DescriptorReadErrRate)
	out[21] = clamp01(in.StallPacketRate)
	out[22] = clamp01(in.CRCErrorRate)
	out[23] = clamp01(float32(in.DisconnectFlapCount) / 10.0)
}

// ValidateUSBPowerAE verifies the canonical 6-layer symmetric autoencoder (24->36->18->8->18->36->24).
func ValidateUSBPowerAE(m *CZMLModel) error {
	if m == nil || len(m.Layers) != 6 || len(m.Labels) != PowerFlashFaultGroups {
		return fmt.Errorf("%w: expected 6 USBPowerFlashAE layers and %d labels", ErrInvalidCZML, PowerFlashFaultGroups)
	}
	dims := [6][2]uint16{
		{PowerFlashFeatDim, 36}, {36, 18}, {18, 8},
		{8, 18}, {18, 36}, {36, PowerFlashFeatDim},
	}
	for i, d := range dims {
		ly := m.Layers[i]
		if ly.OpType != opLinear || ly.InChannels != d[0] || ly.OutChannels != d[1] {
			return fmt.Errorf("%w: unexpected USBPowerFlashAE layer %d dims", ErrInvalidCZML, i)
		}
	}
	return nil
}

// InferPowerFlashAE executes zero-allocation INT8 USBPowerFlashAE inference and fault attribution (Domain 32).
func InferPowerFlashAE(m *CZMLModel, ws *PowerFlashWorkspace, feat *[PowerFlashFeatDim]float32) PowerFlashAnomaly {
	var res PowerFlashAnomaly
	if m == nil || ws == nil || feat == nil || len(m.Layers) != 6 || len(m.Labels) != PowerFlashFaultGroups {
		return res
	}
	ls := m.Layers
	runLinear(ws.b36a[:], feat[:], ws.qBuf[:], &ls[0])
	runLinear(ws.b18a[:], ws.b36a[:], ws.qBuf[:], &ls[1])
	runLinear(ws.b8[:], ws.b18a[:], ws.qBuf[:], &ls[2])
	runLinear(ws.b18b[:], ws.b8[:], ws.qBuf[:], &ls[3])
	runLinear(ws.b36b[:], ws.b18b[:], ws.qBuf[:], &ls[4])
	runLinear(ws.recon[:], ws.b36b[:], ws.qBuf[:], &ls[5])

	var totalSq float64
	var groupSq [PowerFlashFaultGroups]float64
	for i := range PowerFlashFeatDim {
		d := float64(feat[i] - ws.recon[i])
		sq := d * d
		totalSq += sq
		groupSq[powerFlashFeatureGroup[i]] += sq
	}

	mse64 := totalSq / float64(PowerFlashFeatDim)
	mu := float64(m.TempFine)
	sigma := max(float64(m.TempCoarse), 1e-4)
	z64 := (mse64 - mu) / sigma

	faultIdx := bestPowerFlashFaultGroup(&groupSq)
	res.MSE = float32(mse64)
	res.AnomalyZ = float32(z64)
	res.IsAnomaly = res.AnomalyZ >= PowerFlashAnomalyZThreshold
	res.FaultIdx = faultIdx
	res.FaultReason = m.Labels[faultIdx]
	res.Recon = ws.recon
	res.Valid = true
	return res
}

func bestPowerFlashFaultGroup(groupSq *[PowerFlashFaultGroups]float64) int {
	bestIdx := 0
	bestMean := -1.0
	for g := range PowerFlashFaultGroups {
		meanSq := groupSq[g] / powerFlashGroupCounts[g]
		if meanSq > bestMean {
			bestMean = meanSq
			bestIdx = g
		}
	}
	return bestIdx
}
