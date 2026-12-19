package usbml

const (
	// HIDBurstChannels is the 4-channel CHW input count (IKI, hold, modifier/chord, entropy/rate).
	HIDBurstChannels = 4
	// HIDBurstSeqLen is the 32-event temporal window length per channel.
	HIDBurstSeqLen = 32
	// HIDBurstNumClasses is the canonical HIDBurstNet-1D taxonomy size (Domain 31).
	HIDBurstNumClasses = 6
	// HIDBurstInjectionClassIdx is the class index for BadUSB_Ducky_Injection.
	HIDBurstInjectionClassIdx = 3

	hidBurstL0OutLen = HIDBurstSeqLen / 2 // 16 after Conv1D(k=5, s=2, d=1, p=2)
	hidBurstL1OutLen = HIDBurstSeqLen / 4 // 8 after DWConv1D(k=3, s=2, d=1, p=1)
)

// HIDBurstWorkspace holds pre-allocated scratch buffers for 0-alloc HIDBurstNet-1D inference.
type HIDBurstWorkspace struct {
	qBuf   [16 * hidBurstL0OutLen]int8
	h0     [16 * hidBurstL0OutLen]float32
	h1     [16 * hidBurstL1OutLen]float32
	h2     [24 * hidBurstL1OutLen]float32
	h3     [24 * hidBurstL1OutLen]float32
	h4     [32 * hidBurstL1OutLen]float32
	pooled [64]float32
	neck   [24]float32
	logits [HIDBurstNumClasses]float32
	probs  [HIDBurstNumClasses]float32
}

// HIDBurstResult holds zero-allocation HIDBurstNet-1D keystroke burst classification output.
type HIDBurstResult struct {
	ClassIdx      int                         `json:"class_idx"`
	Label         string                      `json:"label"`
	Confidence    float32                     `json:"confidence"`
	InjectionProb float32                     `json:"injection_prob"`
	Logits        [HIDBurstNumClasses]float32 `json:"-"`
	Valid         bool                        `json:"valid"`
}

var hidBurstLayerSpecs = [...]layerSpec{
	{opConv1D, HIDBurstChannels, 16, 5, 2, 1, 2, true},
	{opDepthwiseConv1D, 16, 16, 3, 2, 1, 1, true},
	{opPointwiseConv1D, 16, 24, 1, 1, 1, 0, false},
	{opDepthwiseConv1D, 24, 24, 3, 1, 2, 2, true},
	{opPointwiseConv1D, 24, 32, 1, 1, 1, 0, false},
	{opLinear, 64, 24, 1, 1, 1, 0, false},
	{opLinear, 24, HIDBurstNumClasses, 1, 1, 1, 0, false},
}

// ValidateHIDBurstNet verifies the canonical 7-layer Domain 31 HIDBurstNet-1D topology.
func ValidateHIDBurstNet(m *CZMLModel) error {
	return validateLayerSpecs(m, "HIDBurstNet", HIDBurstNumClasses, hidBurstLayerSpecs[:])
}

// InferHIDBurst executes zero-allocation INT8 HIDBurstNet-1D inference on [4 x 32] CHW tensor (Domain 31).
func InferHIDBurst(m *CZMLModel, ws *HIDBurstWorkspace, x *[HIDBurstChannels * HIDBurstSeqLen]float32) HIDBurstResult {
	var res HIDBurstResult
	if m == nil || ws == nil || x == nil || len(m.Layers) != len(hidBurstLayerSpecs) || len(m.Labels) != HIDBurstNumClasses {
		return res
	}
	ls := m.Layers
	runConv1D(ws.h0[:], x[:], ws.qBuf[:], HIDBurstSeqLen, &ls[0])
	runDepthwiseConv1D(ws.h1[:], ws.h0[:], ws.qBuf[:], hidBurstL0OutLen, &ls[1])
	runPointwiseConv1D(ws.h2[:], ws.h1[:], ws.qBuf[:], hidBurstL1OutLen, &ls[2])
	runDepthwiseConv1D(ws.h3[:], ws.h2[:], ws.qBuf[:], hidBurstL1OutLen, &ls[3])
	runPointwiseConv1D(ws.h4[:], ws.h3[:], ws.qBuf[:], hidBurstL1OutLen, &ls[4])
	poolAvgMax1D(ws.pooled[:], ws.h4[:], 32, hidBurstL1OutLen)
	runLinear(ws.neck[:], ws.pooled[:], ws.qBuf[:], &ls[5])
	runLinear(ws.logits[:], ws.neck[:], ws.qBuf[:], &ls[6])

	clsIdx, conf := softmaxProbsTemp(ws.logits[:], ws.probs[:], m.TempFine)
	res.ClassIdx = clsIdx
	res.Label = m.Labels[clsIdx]
	res.Confidence = conf
	res.InjectionProb = ws.probs[HIDBurstInjectionClassIdx]
	res.Logits = ws.logits
	res.Valid = true
	return res
}
