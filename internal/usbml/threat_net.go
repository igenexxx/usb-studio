package usbml

import "math"

const (
	// ThreatFeatDim is the canonical 24D USB descriptor/behavior feature vector length (Domain 30).
	ThreatFeatDim = 24
	// ThreatEmbedDim is the L2-normalized 16D SupCon device fingerprint embedding dimension.
	ThreatEmbedDim = 16
	// ThreatNumClasses is the canonical USBThreatNet-1D taxonomy size.
	ThreatNumClasses = 8

	threatFirstMaliciousIdx = 5
)

// ThreatIdentityInput holds USB vendor, version, link speed, and string metadata (features 0..5).
type ThreatIdentityInput struct {
	VIDKnown           bool
	HasSerial          bool
	USBVersion         float32
	SpeedMbps          float32
	StringEntropy      float32
	SpoofedVIDMismatch bool
}

// ThreatInterfaceInput holds USB interface/endpoint counts and primary class flags (features 6..11).
type ThreatInterfaceInput struct {
	InterfaceCount     int
	EndpointCount      int
	HasHIDKeyboard     bool
	HasHIDMouseOrOther bool
	HasMassStorage     bool
	HasCDCOrRNDIS      bool
}

// ThreatClassExtraInput holds auxiliary USB class, power, composite, and re-enumeration info (features 12..17).
type ThreatClassExtraInput struct {
	HasAudioOrMIDI   bool
	HasHubOrVendor   bool
	HasCDCSerialOnly bool
	MaxPowerMA       float32
	IsComposite      bool
	ReEnumCount      int
}

// ThreatBehaviorInput holds runtime HID/RNDIS behavioral posture and descriptor checks (features 18..23).
type ThreatBehaviorInput struct {
	TimeToFirstReportMS           float32
	KeystrokesPerSec              float32
	ModifierChordRatio            float32
	UnexpectedHIDWithStorageOrNet bool
	RNDISDHCPActivity             float32
	DescriptorAnomalyScore        float32
}

// ThreatFeatureInput aggregates all 24 USB threat features via cohesive domain sub-structs.
type ThreatFeatureInput struct {
	ThreatIdentityInput
	ThreatInterfaceInput
	ThreatClassExtraInput
	ThreatBehaviorInput
}

// ThreatWorkspace holds pre-allocated scratch buffers for 0-alloc USBThreatNet-1D inference.
type ThreatWorkspace struct {
	qBuf   [48]int8
	h0     [48]float32
	h1     [32]float32
	emb    [ThreatEmbedDim]float32
	logits [ThreatNumClasses]float32
	probs  [ThreatNumClasses]float32
}

// ThreatResult holds zero-allocation USBThreatNet-1D classification, threat risk, and 16D embedding.
type ThreatResult struct {
	ClassIdx   int                       `json:"class_idx"`
	Label      string                    `json:"label"`
	Confidence float32                   `json:"confidence"`
	ThreatRisk float32                   `json:"threat_risk"`
	Embedding  [ThreatEmbedDim]float32   `json:"-"`
	Logits     [ThreatNumClasses]float32 `json:"-"`
	Valid      bool                      `json:"valid"`
}

var threatLayerSpecs = [...]layerSpec{
	{opLinear, ThreatFeatDim, 48, 1, 1, 1, 0, false},
	{opLinear, 48, 32, 1, 1, 1, 0, false},
	{opLinear, 32, ThreatEmbedDim, 1, 1, 1, 0, false},
	{opLinear, ThreatEmbedDim, ThreatNumClasses, 1, 1, 1, 0, false},
}

// ValidateUSBThreatNet verifies the canonical 4-layer Domain 30 USBThreatNet-1D topology.
func ValidateUSBThreatNet(m *CZMLModel) error {
	return validateLayerSpecs(m, "USBThreatNet", ThreatNumClasses, threatLayerSpecs[:])
}

// ExtractThreatFeatures normalizes raw USB device & behavior telemetry into [24]float32 (0 allocs).
func ExtractThreatFeatures(in *ThreatFeatureInput, out *[ThreatFeatDim]float32) {
	if out == nil {
		return
	}
	clear(out[:])
	if in == nil {
		return
	}
	out[0] = boolF32(in.VIDKnown)
	out[1] = boolF32(in.HasSerial)
	out[2] = clamp01(in.USBVersion / 3.2)
	out[3] = log1pNorm(in.SpeedMbps, 10000.0)
	out[4] = clamp01(in.StringEntropy / 6.0)
	out[5] = boolF32(in.SpoofedVIDMismatch)

	out[6] = clamp01(float32(in.InterfaceCount) / 8.0)
	out[7] = clamp01(float32(in.EndpointCount) / 16.0)
	out[8] = boolF32(in.HasHIDKeyboard)
	out[9] = boolF32(in.HasHIDMouseOrOther)
	out[10] = boolF32(in.HasMassStorage)
	out[11] = boolF32(in.HasCDCOrRNDIS)

	out[12] = boolF32(in.HasAudioOrMIDI)
	out[13] = boolF32(in.HasHubOrVendor)
	out[14] = boolF32(in.HasCDCSerialOnly)
	out[15] = clamp01(in.MaxPowerMA / 500.0)
	out[16] = boolF32(in.IsComposite)
	out[17] = clamp01(float32(in.ReEnumCount) / 5.0)

	out[18] = clamp01(in.TimeToFirstReportMS / 5000.0)
	out[19] = clamp01(in.KeystrokesPerSec / 120.0)
	out[20] = clamp01(in.ModifierChordRatio)
	out[21] = boolF32(in.UnexpectedHIDWithStorageOrNet)
	out[22] = clamp01(in.RNDISDHCPActivity)
	out[23] = clamp01(in.DescriptorAnomalyScore)
}

// InferUSBThreat executes zero-allocation INT8 USBThreatNet-1D inference (Domain 30).
func InferUSBThreat(m *CZMLModel, ws *ThreatWorkspace, feat *[ThreatFeatDim]float32) ThreatResult {
	var res ThreatResult
	if m == nil || ws == nil || feat == nil || len(m.Layers) != len(threatLayerSpecs) || len(m.Labels) != ThreatNumClasses {
		return res
	}
	ls := m.Layers
	runLinear(ws.h0[:], feat[:], ws.qBuf[:], &ls[0])
	runLinear(ws.h1[:], ws.h0[:], ws.qBuf[:], &ls[1])
	runLinear(ws.emb[:], ws.h1[:], ws.qBuf[:], &ls[2])
	normalizeEmbed16(&ws.emb)
	runLinear(ws.logits[:], ws.emb[:], ws.qBuf[:], &ls[3])

	clsIdx, conf := softmaxProbsTemp(ws.logits[:], ws.probs[:], m.TempFine)
	var risk float32
	for i := threatFirstMaliciousIdx; i < ThreatNumClasses; i++ {
		risk += ws.probs[i]
	}

	res.ClassIdx = clsIdx
	res.Label = m.Labels[clsIdx]
	res.Confidence = conf
	res.ThreatRisk = clamp01(risk)
	res.Embedding = ws.emb
	res.Logits = ws.logits
	res.Valid = true
	return res
}

// CosineSimilarity16 computes cosine similarity in [-1, 1] between two 16D embeddings (0 allocs).
func CosineSimilarity16(a, b [ThreatEmbedDim]float32) float32 {
	var dot, normA, normB float64
	for i := range ThreatEmbedDim {
		fa, fb := float64(a[i]), float64(b[i])
		dot += fa * fb
		normA += fa * fa
		normB += fb * fb
	}
	denom := math.Sqrt(normA * normB)
	if denom <= 1e-12 {
		return 0
	}
	return clampRange(float32(dot/denom), -1.0, 1.0)
}
