package usbml

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- Synthetic .czml v1 builders for adversarial & unit tests ---

type synthLayerSpec struct {
	op, act        uint8
	ic, oc         uint16
	k, s, d, pad   uint8
	scales, biases []float32
	weights        []int8
}

func makeLayerSpec(op, act uint8, ic, oc uint16, k, s, d, pad uint8, seed int) synthLayerSpec {
	var wCnt int
	switch op {
	case opConv1D:
		wCnt = int(oc) * int(ic) * int(k)
	case opDepthwiseConv1D:
		wCnt = int(oc) * int(k)
	default:
		wCnt = int(oc) * int(ic)
	}
	scales := make([]float32, oc)
	biases := make([]float32, oc)
	weights := make([]int8, wCnt)
	for i := range oc {
		scales[i] = 0.004 + float32((int(i)+seed)%7)*0.0005
		biases[i] = float32(((int(i)+seed)%5)-2) * 0.05
	}
	for i := range wCnt {
		weights[i] = int8(((i*31 + seed*17) % 19) - 9)
	}
	return synthLayerSpec{
		op: op, act: act, ic: ic, oc: oc, k: k, s: s, d: d, pad: pad,
		scales: scales, biases: biases, weights: weights,
	}
}

func buildSynthCZML(
	domain, mver, flags uint16,
	tempFine, tempCoarse float32,
	labels []string,
	layers []synthLayerSpec,
) []byte {
	var body []byte
	for _, lbl := range labels {
		body = append(body, byte(len(lbl)))
		body = append(body, lbl...)
	}
	var hdr [czmlLayerHdr]byte
	var f4 [4]byte
	for _, ly := range layers {
		hdr[0], hdr[1] = ly.op, ly.act
		binary.LittleEndian.PutUint16(hdr[2:4], ly.ic)
		binary.LittleEndian.PutUint16(hdr[4:6], ly.oc)
		hdr[6], hdr[7], hdr[8], hdr[9] = ly.k, ly.s, ly.d, ly.pad
		binary.LittleEndian.PutUint32(hdr[10:14], math.Float32bits(1.0))
		binary.LittleEndian.PutUint32(hdr[14:18], math.Float32bits(0.0))
		body = append(body, hdr[:]...)
		for _, sc := range ly.scales {
			binary.LittleEndian.PutUint32(f4[:], math.Float32bits(sc))
			body = append(body, f4[:]...)
		}
		for _, bi := range ly.biases {
			binary.LittleEndian.PutUint32(f4[:], math.Float32bits(bi))
			body = append(body, f4[:]...)
		}
		for _, w := range ly.weights {
			body = append(body, byte(w))
		}
	}
	sum := sha256.Sum256(body)
	var fileHdr [czmlHeaderSize]byte
	copy(fileHdr[0:4], czmlMagic)
	binary.LittleEndian.PutUint16(fileHdr[4:6], czmlVersion)
	binary.LittleEndian.PutUint16(fileHdr[6:8], domain)
	binary.LittleEndian.PutUint16(fileHdr[8:10], mver)
	binary.LittleEndian.PutUint16(fileHdr[10:12], flags)
	binary.LittleEndian.PutUint32(fileHdr[12:16], uint32(len(body)))
	copy(fileHdr[16:48], sum[:])
	binary.LittleEndian.PutUint32(fileHdr[48:52], math.Float32bits(tempFine))
	binary.LittleEndian.PutUint32(fileHdr[52:56], math.Float32bits(tempCoarse))
	binary.LittleEndian.PutUint32(fileHdr[56:60], 0)
	binary.LittleEndian.PutUint16(fileHdr[60:62], uint16(len(labels)))
	binary.LittleEndian.PutUint16(fileHdr[62:64], uint16(len(layers)))
	return append(fileHdr[:], body...)
}

func buildSynthThreatBytes() []byte {
	labels := []string{
		"Benign_HID_Input", "Benign_Mass_Storage", "Benign_USB_UART_Dev", "Benign_Audio_MIDI",
		"Benign_USB_Hub_Adapter", "BadUSB_Keyboard_Injector", "Covert_Network_Tap_RNDIS", "Suspicious_Composite_Spoof",
	}
	layers := []synthLayerSpec{
		makeLayerSpec(opLinear, actReLU6, ThreatFeatDim, 48, 1, 1, 1, 0, 1),
		makeLayerSpec(opLinear, actReLU6, 48, 32, 1, 1, 1, 0, 2),
		makeLayerSpec(opLinear, actNone, 32, ThreatEmbedDim, 1, 1, 1, 0, 3),
		makeLayerSpec(opLinear, actNone, ThreatEmbedDim, ThreatNumClasses, 1, 1, 1, 0, 4),
	}
	return buildSynthCZML(DomainUSBThreatNet, 100, 4, 0.9, 1.0, labels, layers)
}

func buildSynthHIDBurstBytes() []byte {
	labels := []string{
		"Human_Typing", "Human_Mouse_Gamepad", "Barcode_RFID_Wedge",
		"BadUSB_Ducky_Injection", "Macro_Pad_AutoClick", "HID_Jitter_Glitch",
	}
	layers := []synthLayerSpec{
		makeLayerSpec(opConv1D, actReLU6, HIDBurstChannels, 16, 5, 2, 1, 2, 10),
		makeLayerSpec(opDepthwiseConv1D, actReLU6, 16, 16, 3, 2, 1, 1, 11),
		makeLayerSpec(opPointwiseConv1D, actReLU6, 16, 24, 1, 1, 1, 0, 12),
		makeLayerSpec(opDepthwiseConv1D, actReLU6, 24, 24, 3, 1, 2, 2, 13),
		makeLayerSpec(opPointwiseConv1D, actReLU6, 24, 32, 1, 1, 1, 0, 14),
		makeLayerSpec(opLinear, actReLU6, 64, 24, 1, 1, 1, 0, 15),
		makeLayerSpec(opLinear, actNone, 24, HIDBurstNumClasses, 1, 1, 1, 0, 16),
	}
	return buildSynthCZML(DomainHIDBurstNet, 100, 0, 0.9, 1.0, labels, layers)
}

func buildSynthPowerAEBytes(mu, sigma float32) []byte {
	labels := []string{
		"Power_Sag_Overcurrent", "Charge_Only_Or_Bad_Cable",
		"Fake_Capacity_Flash_Fraud", "USB_Enumeration_Fault",
	}
	layers := []synthLayerSpec{
		makeLayerSpec(opLinear, actReLU6, PowerFlashFeatDim, 36, 1, 1, 1, 0, 20),
		makeLayerSpec(opLinear, actReLU6, 36, 18, 1, 1, 1, 0, 21),
		makeLayerSpec(opLinear, actReLU6, 18, 8, 1, 1, 1, 0, 22),
		makeLayerSpec(opLinear, actReLU6, 8, 18, 1, 1, 1, 0, 23),
		makeLayerSpec(opLinear, actReLU6, 18, 36, 1, 1, 1, 0, 24),
		makeLayerSpec(opLinear, actNone, 36, PowerFlashFeatDim, 1, 1, 1, 0, 25),
	}
	return buildSynthCZML(DomainUSBPowerAE, 100, 0, mu, sigma, labels, layers)
}

// --- Parity Tests against Python INT8 Reference Fixtures ---

func TestParityUSBThreatNet(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	suite, err := LoadSuite("")
	if err != nil || suite.ThreatNet == nil {
		t.Fatalf("LoadSuite failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "threat_parity.json"))
	if err != nil {
		t.Fatalf("read threat_parity.json: %v", err)
	}
	var fx struct {
		Domain  uint16 `json:"domain"`
		Version uint16 `json:"version"`
		SHA256  string `json:"sha256"`
		Cases   []struct {
			Input      []float32 `json:"input"`
			ClassIdx   int       `json:"expected_class"`
			Label      string    `json:"expected_label"`
			Conf       float32   `json:"expected_conf"`
			ThreatRisk float32   `json:"expected_threat_risk"`
			Logits     []float32 `json:"expected_logits"`
			Embedding  []float32 `json:"expected_embedding"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.SHA256 != suite.ThreatNet.SHA256Hex {
		t.Fatalf("ThreatNet sha256 mismatch: model=%s fixture=%s", suite.ThreatNet.SHA256Hex, fx.SHA256)
	}
	if len(fx.Cases) == 0 {
		t.Fatal("threat_parity.json has zero cases")
	}
	var ws ThreatWorkspace
	for i, tc := range fx.Cases {
		var x [ThreatFeatDim]float32
		copy(x[:], tc.Input)
		got := InferUSBThreat(suite.ThreatNet, &ws, &x)
		if !got.Valid {
			t.Fatalf("case %d returned Valid=false", i)
		}
		assertFloatSliceClose(t, "threat logits", i, got.Logits[:], tc.Logits, 1e-4)
		assertFloatSliceClose(t, "threat embedding", i, got.Embedding[:], tc.Embedding, 1e-4)
		if got.ClassIdx != tc.ClassIdx || got.Label != tc.Label {
			t.Fatalf("case %d got (%d,%q) want (%d,%q)", i, got.ClassIdx, got.Label, tc.ClassIdx, tc.Label)
		}
		assertNear(t, "threat conf", got.Confidence, tc.Conf, 1e-4)
		assertNear(t, "threat risk", got.ThreatRisk, tc.ThreatRisk, 1e-4)
	}
}

func TestParityHIDBurstNet(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	suite, err := LoadSuite("")
	if err != nil || suite.HIDBurstNet == nil {
		t.Fatalf("LoadSuite failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "hidburst_parity.json"))
	if err != nil {
		t.Fatalf("read hidburst_parity.json: %v", err)
	}
	var fx struct {
		SHA256 string `json:"sha256"`
		Cases  []struct {
			Input         []float32 `json:"input"`
			ClassIdx      int       `json:"expected_class"`
			Label         string    `json:"expected_label"`
			Conf          float32   `json:"expected_conf"`
			InjectionProb float32   `json:"expected_injection_prob"`
			Logits        []float32 `json:"expected_logits"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.SHA256 != suite.HIDBurstNet.SHA256Hex {
		t.Fatalf("HIDBurstNet sha256 mismatch: model=%s fixture=%s", suite.HIDBurstNet.SHA256Hex, fx.SHA256)
	}
	if len(fx.Cases) == 0 {
		t.Fatal("hidburst_parity.json has zero cases")
	}
	var ws HIDBurstWorkspace
	for i, tc := range fx.Cases {
		var x [HIDBurstChannels * HIDBurstSeqLen]float32
		copy(x[:], tc.Input)
		got := InferHIDBurst(suite.HIDBurstNet, &ws, &x)
		if !got.Valid {
			t.Fatalf("case %d returned Valid=false", i)
		}
		assertFloatSliceClose(t, "hidburst logits", i, got.Logits[:], tc.Logits, 1e-4)
		if got.ClassIdx != tc.ClassIdx || got.Label != tc.Label {
			t.Fatalf("case %d got (%d,%q) want (%d,%q)", i, got.ClassIdx, got.Label, tc.ClassIdx, tc.Label)
		}
		assertNear(t, "hidburst conf", got.Confidence, tc.Conf, 1e-4)
		assertNear(t, "hidburst injection_prob", got.InjectionProb, tc.InjectionProb, 1e-4)
	}
}

func TestParityUSBPowerFlashAE(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	suite, err := LoadSuite("")
	if err != nil || suite.PowerAE == nil {
		t.Fatalf("LoadSuite failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "powerae_parity.json"))
	if err != nil {
		t.Fatalf("read powerae_parity.json: %v", err)
	}
	var fx struct {
		SHA256 string `json:"sha256"`
		Cases  []struct {
			Input       []float32 `json:"input"`
			Recon       []float32 `json:"recon"`
			MSE         float32   `json:"expected_mse"`
			AnomalyZ    float32   `json:"expected_z"`
			IsAnomaly   bool      `json:"expected_is_anomaly"`
			FaultIdx    int       `json:"expected_fault_idx"`
			FaultReason string    `json:"expected_fault_reason"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.SHA256 != suite.PowerAE.SHA256Hex {
		t.Fatalf("PowerAE sha256 mismatch: model=%s fixture=%s", suite.PowerAE.SHA256Hex, fx.SHA256)
	}
	if len(fx.Cases) == 0 {
		t.Fatal("powerae_parity.json has zero cases")
	}
	var ws PowerFlashWorkspace
	for i, tc := range fx.Cases {
		var x [PowerFlashFeatDim]float32
		copy(x[:], tc.Input)
		got := InferPowerFlashAE(suite.PowerAE, &ws, &x)
		if !got.Valid {
			t.Fatalf("case %d returned Valid=false", i)
		}
		assertFloatSliceClose(t, "powerae recon", i, got.Recon[:], tc.Recon, 1e-4)
		assertNear(t, "powerae mse", got.MSE, tc.MSE, 1e-4)
		assertNear(t, "powerae z", got.AnomalyZ, tc.AnomalyZ, 1e-4)
		if got.IsAnomaly != tc.IsAnomaly || got.FaultIdx != tc.FaultIdx || got.FaultReason != tc.FaultReason {
			t.Fatalf("case %d got (%v,%d,%q) want (%v,%d,%q)",
				i, got.IsAnomaly, got.FaultIdx, got.FaultReason, tc.IsAnomaly, tc.FaultIdx, tc.FaultReason)
		}
	}
}

// --- Adversarial .czml Loader & Topology Tests ---

func TestLoadCZMLAdversarialErrors(t *testing.T) {
	valid := buildSynthPowerAEBytes(0.01, 0.005)

	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 'X'

	badVer := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint16(badVer[4:6], 99)

	badReserved := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badReserved[56:60], 1)

	badBodyLen := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badBodyLen[12:16], 10)

	badSHA := append([]byte(nil), valid...)
	badSHA[len(badSHA)-1] ^= 0xFF

	trailingBody := append(append([]byte(nil), valid[czmlHeaderSize:]...), 0xAA)
	trailingSum := sha256.Sum256(trailingBody)
	withTrailing := append([]byte(nil), valid[:czmlHeaderSize]...)
	binary.LittleEndian.PutUint32(withTrailing[12:16], uint32(len(trailingBody)))
	copy(withTrailing[16:48], trailingSum[:])
	withTrailing = append(withTrailing, trailingBody...)

	truncLblBody := []byte{10, 'A', 'B'}
	truncLblSum := sha256.Sum256(truncLblBody)
	var truncLblHdr [czmlHeaderSize]byte
	copy(truncLblHdr[0:4], czmlMagic)
	binary.LittleEndian.PutUint16(truncLblHdr[4:6], czmlVersion)
	binary.LittleEndian.PutUint16(truncLblHdr[6:8], 99)
	binary.LittleEndian.PutUint32(truncLblHdr[12:16], uint32(len(truncLblBody)))
	copy(truncLblHdr[16:48], truncLblSum[:])
	binary.LittleEndian.PutUint16(truncLblHdr[60:62], 1)
	truncLbl := append(truncLblHdr[:], truncLblBody...)

	truncLyBody := []byte{1, 'A', 4, 0, 2}
	truncLySum := sha256.Sum256(truncLyBody)
	var truncLyHdr [czmlHeaderSize]byte
	copy(truncLyHdr[0:4], czmlMagic)
	binary.LittleEndian.PutUint16(truncLyHdr[4:6], czmlVersion)
	binary.LittleEndian.PutUint16(truncLyHdr[6:8], 99)
	binary.LittleEndian.PutUint32(truncLyHdr[12:16], uint32(len(truncLyBody)))
	copy(truncLyHdr[16:48], truncLySum[:])
	binary.LittleEndian.PutUint16(truncLyHdr[60:62], 1)
	binary.LittleEndian.PutUint16(truncLyHdr[62:64], 1)
	truncLy := append(truncLyHdr[:], truncLyBody...)

	truncWBody := make([]byte, czmlLayerHdr+4)
	truncWBody[0] = opLinear
	binary.LittleEndian.PutUint16(truncWBody[2:4], 4)
	binary.LittleEndian.PutUint16(truncWBody[4:6], 4)
	truncWSum := sha256.Sum256(truncWBody)
	var truncWHdr [czmlHeaderSize]byte
	copy(truncWHdr[0:4], czmlMagic)
	binary.LittleEndian.PutUint16(truncWHdr[4:6], czmlVersion)
	binary.LittleEndian.PutUint16(truncWHdr[6:8], 99)
	binary.LittleEndian.PutUint32(truncWHdr[12:16], uint32(len(truncWBody)))
	copy(truncWHdr[16:48], truncWSum[:])
	binary.LittleEndian.PutUint16(truncWHdr[62:64], 1)
	truncW := append(truncWHdr[:], truncWBody...)

	cases := []struct {
		name    string
		blob    []byte
		domain  uint16
		wantErr error
	}{
		{"empty input", nil, 0, ErrInvalidCZML},
		{"truncated header", make([]byte, 16), 0, ErrInvalidCZML},
		{"oversized >2MiB", make([]byte, czmlMaxBytes+1), 0, ErrModelTooHuge},
		{"bad magic", badMagic, 0, ErrInvalidCZML},
		{"unsupported version", badVer, 0, ErrInvalidCZML},
		{"non-zero reserved", badReserved, 0, ErrInvalidCZML},
		{"body length mismatch", badBodyLen, DomainUSBPowerAE, ErrInvalidCZML},
		{"domain mismatch", valid, DomainUSBThreatNet, ErrDomain},
		{"bad sha256", badSHA, DomainUSBPowerAE, ErrChecksum},
		{"trailing bytes", withTrailing, DomainUSBPowerAE, ErrInvalidCZML},
		{"truncated label", truncLbl, 0, ErrInvalidCZML},
		{"truncated layer header", truncLy, 0, ErrInvalidCZML},
		{"truncated layer weights", truncW, 0, ErrInvalidCZML},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadCZMLBytes(tc.blob, tc.domain); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v want %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidateTopologiesAndInvalidOps(t *testing.T) {
	if !errors.Is(ValidateUSBThreatNet(nil), ErrInvalidCZML) ||
		!errors.Is(ValidateHIDBurstNet(nil), ErrInvalidCZML) ||
		!errors.Is(ValidateUSBPowerAE(nil), ErrInvalidCZML) {
		t.Fatal("nil model validators must return ErrInvalidCZML")
	}
	badCases := []struct {
		name   string
		domain uint16
		labels []string
		layers []synthLayerSpec
	}{
		{
			name: "ThreatNet wrong layer count", domain: DomainUSBThreatNet,
			labels: make([]string, ThreatNumClasses),
			layers: []synthLayerSpec{makeLayerSpec(opLinear, actNone, 4, 4, 1, 1, 1, 0, 1)},
		},
		{
			name: "ThreatNet wrong embed dim", domain: DomainUSBThreatNet,
			labels: make([]string, ThreatNumClasses),
			layers: []synthLayerSpec{
				makeLayerSpec(opLinear, actReLU6, ThreatFeatDim, 48, 1, 1, 1, 0, 1),
				makeLayerSpec(opLinear, actReLU6, 48, 32, 1, 1, 1, 0, 2),
				makeLayerSpec(opLinear, actNone, 32, 8, 1, 1, 1, 0, 3),
				makeLayerSpec(opLinear, actNone, 8, ThreatNumClasses, 1, 1, 1, 0, 4),
			},
		},
		{
			name: "HIDBurst wrong conv kernel", domain: DomainHIDBurstNet,
			labels: make([]string, HIDBurstNumClasses),
			layers: []synthLayerSpec{
				makeLayerSpec(opConv1D, actReLU6, HIDBurstChannels, 16, 3, 2, 1, 2, 1), // k=3 != 5
				makeLayerSpec(opDepthwiseConv1D, actReLU6, 16, 16, 3, 2, 1, 1, 2),
				makeLayerSpec(opPointwiseConv1D, actReLU6, 16, 24, 1, 1, 1, 0, 3),
				makeLayerSpec(opDepthwiseConv1D, actReLU6, 24, 24, 3, 1, 2, 2, 4),
				makeLayerSpec(opPointwiseConv1D, actReLU6, 24, 32, 1, 1, 1, 0, 5),
				makeLayerSpec(opLinear, actReLU6, 64, 24, 1, 1, 1, 0, 6),
				makeLayerSpec(opLinear, actNone, 24, HIDBurstNumClasses, 1, 1, 1, 0, 7),
			},
		},
		{
			name: "PowerAE wrong bottleneck", domain: DomainUSBPowerAE,
			labels: []string{"A", "B", "C", "D"},
			layers: []synthLayerSpec{
				makeLayerSpec(opLinear, actReLU6, PowerFlashFeatDim, 36, 1, 1, 1, 0, 1),
				makeLayerSpec(opLinear, actReLU6, 36, 18, 1, 1, 1, 0, 2),
				makeLayerSpec(opLinear, actReLU6, 18, 12, 1, 1, 1, 0, 3),
				makeLayerSpec(opLinear, actReLU6, 12, 18, 1, 1, 1, 0, 4),
				makeLayerSpec(opLinear, actReLU6, 18, 36, 1, 1, 1, 0, 5),
				makeLayerSpec(opLinear, actNone, 36, PowerFlashFeatDim, 1, 1, 1, 0, 6),
			},
		},
		{
			name: "unsupported op", domain: 99,
			layers: []synthLayerSpec{{op: 99, ic: 2, oc: 2, k: 1, scales: []float32{1, 1}, biases: []float32{0, 0}, weights: make([]int8, 4)}},
		},
		{
			name: "conv1d k=0", domain: 99,
			layers: []synthLayerSpec{{op: opConv1D, ic: 2, oc: 2, k: 0, scales: []float32{1, 1}, biases: []float32{0, 0}}},
		},
		{
			name: "dwconv ic!=oc", domain: 99,
			layers: []synthLayerSpec{{op: opDepthwiseConv1D, ic: 2, oc: 3, k: 3, scales: []float32{1, 1, 1}, biases: []float32{0, 0, 0}, weights: make([]int8, 9)}},
		},
		{
			name: "invalid activation", domain: 99,
			layers: []synthLayerSpec{{op: opLinear, act: 9, ic: 2, oc: 2, k: 1, scales: []float32{1, 1}, biases: []float32{0, 0}, weights: make([]int8, 4)}},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			blob := buildSynthCZML(tc.domain, 100, 0, 1.0, 1.0, tc.labels, tc.layers)
			if _, err := LoadCZMLBytes(blob, tc.domain); !errors.Is(err, ErrInvalidCZML) {
				t.Fatalf("got err=%v want ErrInvalidCZML", err)
			}
		})
	}
}

func TestLoadSuiteOverrideAndMetadata(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if !strings.HasSuffix(DefaultOverrideDir(), filepath.Join(".config", "usb-studio", "models")) {
		t.Fatalf("unexpected DefaultOverrideDir=%q", DefaultOverrideDir())
	}

	sEmb, err := LoadSuite("")
	if err != nil {
		t.Fatalf("LoadSuite embedded failed: %v", err)
	}
	infos := sEmb.Infos()
	if len(infos) != 3 || infos[0].Source != "embedded" || infos[1].Source != "embedded" || infos[2].Source != "embedded" {
		t.Fatalf("unexpected embedded infos: %+v", infos)
	}
	if sEmpty, err := LoadSuiteFromFS(nil, ""); err != nil || len(sEmpty.Infos()) != 0 {
		t.Fatalf("LoadSuiteFromFS(nil) got %+v err=%v", sEmpty, err)
	}

	// Hot-swap override via ~/.config/usb-studio/models/
	ovDir := DefaultOverrideDir()
	if err := os.MkdirAll(ovDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"usbthreatnet_v1.czml": buildSynthThreatBytes(),
		"hidburstnet_v1.czml":  buildSynthHIDBurstBytes(),
		"usbpowerae_v1.czml":   buildSynthPowerAEBytes(0.0, 0.004),
	}
	for name, blob := range files {
		if err := os.WriteFile(filepath.Join(ovDir, name), blob, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sOv, err := LoadSuite("")
	if err != nil {
		t.Fatalf("LoadSuite hot-swap override failed: %v", err)
	}
	ovInfos := sOv.Infos()
	wantNames := []string{"USBThreatNet-1D", "HIDBurstNet-1D", "USBPowerFlashAE"}
	for i, wn := range wantNames {
		if ovInfos[i].Name != wn || !strings.HasPrefix(ovInfos[i].Source, "override:") {
			t.Fatalf("ovInfos[%d]=%+v want name=%q override", i, ovInfos[i], wn)
		}
	}

	// Corrupt override must fail with ErrChecksum.
	corrupt := append([]byte(nil), files["hidburstnet_v1.czml"]...)
	corrupt[len(corrupt)-1] ^= 0xAA
	if err := os.WriteFile(filepath.Join(ovDir, "hidburstnet_v1.czml"), corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSuite(ovDir); !errors.Is(err, ErrChecksum) {
		t.Fatalf("expected ErrChecksum for corrupt override, got %v", err)
	}

	// Unknown domain & temp sanitization.
	unk := buildSynthCZML(99, 1, 0, -2.0, float32(math.NaN()), []string{"A"}, []synthLayerSpec{
		makeLayerSpec(opLinear, actNone, 4, 2, 1, 1, 1, 0, 1),
	})
	mUnk, err := LoadCZMLBytes(unk, 0)
	if err != nil {
		t.Fatal(err)
	}
	if mUnk.Info().Name != "CZML-99" || mUnk.TempFine != 1.0 || mUnk.TempCoarse != 1.0 {
		t.Fatalf("unexpected unknown domain metadata: %+v", mUnk)
	}
	aeNeg := buildSynthPowerAEBytes(-0.5, float32(math.Inf(1)))
	mAE, err := LoadCZMLBytes(aeNeg, DomainUSBPowerAE)
	if err != nil || mAE.TempFine != 0 || mAE.TempCoarse != 0 {
		t.Fatalf("expected PowerAE invalid temps clamped to 0, got %+v err=%v", mAE, err)
	}

	var nilModel *CZMLModel
	var nilSuite *Suite
	if nilModel.Info().Name != "" || nilSuite.Infos() != nil {
		t.Fatal("expected zero info for nil model/suite")
	}
}

// --- Feature Extraction, Kernels, Fault Attribution & Zero-Alloc Tests ---

func TestExtractFeaturesAndEdgeCases(t *testing.T) {
	tIn := ThreatFeatureInput{
		ThreatIdentityInput: ThreatIdentityInput{
			VIDKnown: true, HasSerial: true, USBVersion: 3.2, SpeedMbps: 10000.0, StringEntropy: 3.0, SpoofedVIDMismatch: false,
		},
		ThreatInterfaceInput: ThreatInterfaceInput{
			InterfaceCount: 4, EndpointCount: 8, HasHIDKeyboard: true, HasMassStorage: true,
		},
		ThreatClassExtraInput: ThreatClassExtraInput{
			HasAudioOrMIDI: true, MaxPowerMA: 250.0, IsComposite: true, ReEnumCount: 2,
		},
		ThreatBehaviorInput: ThreatBehaviorInput{
			TimeToFirstReportMS: 2500.0, KeystrokesPerSec: 60.0, ModifierChordRatio: 0.5,
			UnexpectedHIDWithStorageOrNet: true, RNDISDHCPActivity: 0.25, DescriptorAnomalyScore: 0.75,
		},
	}
	var tf [ThreatFeatDim]float32
	ExtractThreatFeatures(&tIn, &tf)
	wantT := [ThreatFeatDim]float32{
		1, 1, 1, 1, 0.5, 0,
		0.5, 0.5, 1, 0, 1, 0,
		1, 0, 0, 0.5, 1, 0.4,
		0.5, 0.5, 0.5, 1, 0.25, 0.75,
	}
	assertFloatSliceClose(t, "threat_feat", 0, tf[:], wantT[:], 1e-6)
	ExtractThreatFeatures(nil, &tf)
	assertNear(t, "nil threat clears", tf[0], 0, 1e-6)
	ExtractThreatFeatures(&tIn, nil)

	pIn := PowerFlashInput{
		PowerRailTelemetry: PowerRailTelemetry{
			VBusMV: 3000, VBusSagMV: 600, VBusRippleMV: 200, CurrentMA: 1250, PeakCurrentMA: 1500, OvercurrentTrip: true,
		},
		CableIntegrityTelemetry: CableIntegrityTelemetry{
			CableResistanceMOhm: 750, DataLinesPresent: true, DPVoltageV: 1.8, DMVoltageV: 0.9, CCPinValid: true, LinkDowngradeFlag: false,
		},
		FlashIntegrityTelemetry: FlashIntegrityTelemetry{
			ReportedCapacityGB: 2048, VerifiedCapacityRatio: 0.5, WriteReadMismatchRate: 0.25, AddressWrapDetected: true, SeqWriteMBs: 100, WriteSpeedDropRatio: 0.8,
		},
		EnumerationTelemetry: EnumerationTelemetry{
			EnumDurationMS: 2500, ResetRetryCount: 5, DescriptorReadErrRate: 0.4, StallPacketRate: 0.3, CRCErrorRate: 0.2, DisconnectFlapCount: 2,
		},
	}
	var pf [PowerFlashFeatDim]float32
	ExtractPowerFlashFeatures(&pIn, &pf)
	wantP := [PowerFlashFeatDim]float32{
		0.5, 0.5, 0.5, 0.5, 0.5, 1,
		0.5, 1, 0.5, 0.25, 1, 0,
		1, 0.5, 0.25, 1, 0.5, 0.8,
		0.5, 0.5, 0.4, 0.3, 0.2, 0.2,
	}
	assertFloatSliceClose(t, "power_flash_feat", 0, pf[:], wantP[:], 1e-6)
	ExtractPowerFlashFeatures(nil, &pf)
	assertNear(t, "nil power clears", pf[0], 0, 1e-6)
	ExtractPowerFlashFeatures(&pIn, nil)
	assertNear(t, "log1pNorm negative", log1pNorm(-5, 100), 0, 1e-6)
}

func TestKernelsCosineNilSafetyAndFaultGroups(t *testing.T) {
	if conv1DOutLen(32, 5, 2, 1, 2) != 16 || conv1DOutLen(2, 5, 1, 1, 0) != 0 {
		t.Fatal("conv1DOutLen mismatch")
	}
	src := []float32{1, 2, 3, 4, -1, 0, 1, 2}
	var qBuf [16]int8
	pw := Layer{
		OpType: opPointwiseConv1D, Activation: actTanh, InChannels: 2, OutChannels: 1,
		KernelSize: 1, Stride: 1, Dilation: 1, WeightScales: []float32{1}, Biases: []float32{0}, Weights: []int8{1, -1},
	}
	pwOut := make([]float32, 4)
	runPointwiseConv1D(pwOut, src, qBuf[:], 4, &pw)
	wantTanh := float32(math.Tanh(2.0))
	assertFloatSliceClose(t, "pw_tanh", 0, pwOut, []float32{wantTanh, wantTanh, wantTanh, wantTanh}, 0.02)

	if sc := quantizeDynAct(make([]float32, 8), qBuf[:], 8); sc != 0 {
		t.Fatalf("zero quant scale=%v want 0", sc)
	}
	convTooWide := Layer{OpType: opConv1D, InChannels: 2, OutChannels: 1, KernelSize: 5, Stride: 1, Dilation: 1, WeightScales: []float32{1}, Biases: []float32{0}, Weights: make([]int8, 10)}
	runConv1D(pwOut, src, qBuf[:], 2, &convTooWide)
	dwTooWide := Layer{OpType: opDepthwiseConv1D, InChannels: 2, OutChannels: 2, KernelSize: 5, Stride: 1, Dilation: 1, WeightScales: []float32{1, 1}, Biases: []float32{0, 0}, Weights: make([]int8, 10)}
	runDepthwiseConv1D(pwOut, src, qBuf[:], 2, &dwTooWide)

	var poolOut [4]float32
	poolAvgMax1D(poolOut[:], src, 2, 0)
	assertFloatSliceClose(t, "pool_empty", 0, poolOut[:], []float32{0, 0, 0, 0}, 1e-6)

	var probs [4]float32
	if idx, c := softmaxProbsTemp(nil, probs[:], 1.0); idx != 0 || c != 0 {
		t.Fatalf("empty softmax=%d,%v", idx, c)
	}
	bigL, bigP := make([]float32, 36), make([]float32, 36)
	bigL[35] = 5.0
	if idx, c := softmaxProbsTemp(bigL, bigP, -1.0); idx != 35 || c <= 0.5 {
		t.Fatalf("36-class softmax=%d,%v", idx, c)
	}

	if InferUSBThreat(nil, nil, nil).Valid || InferHIDBurst(nil, nil, nil).Valid || InferPowerFlashAE(nil, nil, nil).Valid {
		t.Fatal("nil inputs must return Valid=false")
	}

	var e1 [ThreatEmbedDim]float32
	e1[0] = 1.0
	assertNear(t, "self cosine", CosineSimilarity16(e1, e1), 1.0, 1e-6)
	assertNear(t, "zero cosine", CosineSimilarity16([ThreatEmbedDim]float32{}, e1), 0.0, 1e-6)

	// Verify all 4 fault attribution groups (0..5, 6..11, 12..17, 18..23).
	zeroLayers := []synthLayerSpec{
		{op: opLinear, act: actReLU6, ic: PowerFlashFeatDim, oc: 36, k: 1, s: 1, d: 1, scales: make([]float32, 36), biases: make([]float32, 36), weights: make([]int8, 36*PowerFlashFeatDim)},
		{op: opLinear, act: actReLU6, ic: 36, oc: 18, k: 1, s: 1, d: 1, scales: make([]float32, 18), biases: make([]float32, 18), weights: make([]int8, 18*36)},
		{op: opLinear, act: actReLU6, ic: 18, oc: 8, k: 1, s: 1, d: 1, scales: make([]float32, 8), biases: make([]float32, 8), weights: make([]int8, 8*18)},
		{op: opLinear, act: actReLU6, ic: 8, oc: 18, k: 1, s: 1, d: 1, scales: make([]float32, 18), biases: make([]float32, 18), weights: make([]int8, 18*8)},
		{op: opLinear, act: actReLU6, ic: 18, oc: 36, k: 1, s: 1, d: 1, scales: make([]float32, 36), biases: make([]float32, 36), weights: make([]int8, 36*18)},
		{op: opLinear, act: actNone, ic: 36, oc: PowerFlashFeatDim, k: 1, s: 1, d: 1, scales: make([]float32, PowerFlashFeatDim), biases: make([]float32, PowerFlashFeatDim), weights: make([]int8, PowerFlashFeatDim*36)},
	}
	zeroAE, err := LoadCZMLBytes(buildSynthCZML(DomainUSBPowerAE, 100, 0, 0.001, 0.0005, []string{"G0", "G1", "G2", "G3"}, zeroLayers), DomainUSBPowerAE)
	if err != nil {
		t.Fatal(err)
	}
	var pws PowerFlashWorkspace
	for idx := range PowerFlashFeatDim {
		var spike [PowerFlashFeatDim]float32
		spike[idx] = 1.0
		r := InferPowerFlashAE(zeroAE, &pws, &spike)
		if !r.Valid || r.FaultIdx != idx/6 {
			t.Fatalf("spike[%d] got group=%d want %d", idx, r.FaultIdx, idx/6)
		}
	}
}

func TestUSBMLHotPathsZeroAlloc(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	suite, err := LoadSuite("")
	if err != nil {
		t.Fatal(err)
	}
	var (
		tIn ThreatFeatureInput
		tX  [ThreatFeatDim]float32
		tWS ThreatWorkspace
		hX  [HIDBurstChannels * HIDBurstSeqLen]float32
		hWS HIDBurstWorkspace
		pIn PowerFlashInput
		pX  [PowerFlashFeatDim]float32
		pWS PowerFlashWorkspace
	)
	for i := range hX {
		hX[i] = float32(i%7) * 0.1
	}
	tIn.VIDKnown, tIn.HasHIDKeyboard, tIn.USBVersion, tIn.SpeedMbps = true, true, 2.0, 12.0
	pIn.VBusMV, pIn.CurrentMA, pIn.DataLinesPresent, pIn.CCPinValid = 5000, 150, true, true
	ExtractThreatFeatures(&tIn, &tX)
	ExtractPowerFlashFeatures(&pIn, &pX)
	embRef := InferUSBThreat(suite.ThreatNet, &tWS, &tX).Embedding

	checks := []struct {
		name string
		fn   func()
	}{
		{"ExtractThreatFeatures", func() { ExtractThreatFeatures(&tIn, &tX) }},
		{"InferUSBThreat", func() { _ = InferUSBThreat(suite.ThreatNet, &tWS, &tX) }},
		{"CosineSimilarity16", func() { _ = CosineSimilarity16(embRef, embRef) }},
		{"InferHIDBurst", func() { _ = InferHIDBurst(suite.HIDBurstNet, &hWS, &hX) }},
		{"ExtractPowerFlashFeatures", func() { ExtractPowerFlashFeatures(&pIn, &pX) }},
		{"InferPowerFlashAE", func() { _ = InferPowerFlashAE(suite.PowerAE, &pWS, &pX) }},
	}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			if allocs := testing.AllocsPerRun(50, c.fn); allocs != 0 {
				t.Fatalf("%s allocated %.1f allocs/run, want 0", c.name, allocs)
			}
		})
	}
}

func BenchmarkUSBMLZeroAlloc(b *testing.B) {
	b.Setenv("HOME", b.TempDir())
	suite, err := LoadSuite("")
	if err != nil {
		b.Fatal(err)
	}
	var (
		tIn ThreatFeatureInput
		tX  [ThreatFeatDim]float32
		tWS ThreatWorkspace
		hX  [HIDBurstChannels * HIDBurstSeqLen]float32
		hWS HIDBurstWorkspace
		pIn PowerFlashInput
		pX  [PowerFlashFeatDim]float32
		pWS PowerFlashWorkspace
	)
	for i := range hX {
		hX[i] = float32(i%9) * 0.1
	}
	tIn.VIDKnown, tIn.HasHIDKeyboard, tIn.USBVersion, tIn.SpeedMbps = true, true, 2.0, 12.0
	pIn.VBusMV, pIn.CurrentMA, pIn.DataLinesPresent, pIn.CCPinValid = 5000, 150, true, true
	ExtractThreatFeatures(&tIn, &tX)
	ExtractPowerFlashFeatures(&pIn, &pX)
	embRef := InferUSBThreat(suite.ThreatNet, &tWS, &tX).Embedding

	b.Run("ThreatNet", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ExtractThreatFeatures(&tIn, &tX)
			r := InferUSBThreat(suite.ThreatNet, &tWS, &tX)
			_ = CosineSimilarity16(r.Embedding, embRef)
		}
	})
	b.Run("HIDBurstNet", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = InferHIDBurst(suite.HIDBurstNet, &hWS, &hX)
		}
	})
	b.Run("PowerFlashAE", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ExtractPowerFlashFeatures(&pIn, &pX)
			_ = InferPowerFlashAE(suite.PowerAE, &pWS, &pX)
		}
	})
}

func FuzzLoadCZMLBytes(f *testing.F) {
	f.Add(buildSynthThreatBytes())
	f.Add(buildSynthHIDBurstBytes())
	f.Add(buildSynthPowerAEBytes(0.01, 0.005))
	f.Add([]byte("CZML"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = LoadCZMLBytes(data, 0)
	})
}

func assertFloatSliceClose(t *testing.T, label string, sampleIdx int, got, want []float32, tol float64) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s sample %d len=%d want %d", label, sampleIdx, len(got), len(want))
	}
	for i, w := range want {
		if diff := math.Abs(float64(got[i] - w)); diff > tol {
			t.Fatalf("%s sample %d idx %d diff=%.6f got=%.6f want=%.6f", label, sampleIdx, i, diff, got[i], w)
		}
	}
}

func assertNear(t *testing.T, label string, got, want float32, tol float64) {
	t.Helper()
	if diff := math.Abs(float64(got - want)); diff > tol {
		t.Fatalf("%s diff=%.6f got=%.6f want=%.6f", label, diff, got, want)
	}
}
