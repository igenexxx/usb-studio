package usbdrv

import (
	"os"
	"slices"
	"strconv"
	"strings"
)

func readTrimmed(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func readHexUint16(path string) uint16 {
	v, err := strconv.ParseUint(strings.TrimPrefix(readTrimmed(path), "0x"), 16, 16)
	if err != nil {
		return 0
	}
	return uint16(v)
}

func readHexUint8(path string) uint8 {
	v, err := strconv.ParseUint(strings.TrimPrefix(readTrimmed(path), "0x"), 16, 8)
	if err != nil {
		return 0
	}
	return uint8(v)
}

func readIntFile(path string) int {
	v, err := strconv.Atoi(readTrimmed(path))
	if err != nil {
		return 0
	}
	return v
}

func readUint64File(path string) uint64 {
	v, err := strconv.ParseUint(readTrimmed(path), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func readFloat32File(path string) float32 {
	v, _ := readOptionalFloat32(path)
	return v
}

func readOptionalFloat32(path string) (float32, bool) {
	s := readTrimmed(path)
	if s == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 32)
	if err != nil {
		return 0, false
	}
	return float32(f), true
}

func parseFloat32(s string) float32 {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 32)
	if err != nil {
		return 0
	}
	return float32(f)
}

func parseMaxPowerMA(s string) int {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(s, "mA"), "MA"))
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return v
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func appendUnique(dst *[]string, v string) {
	if v == "" || slices.Contains(*dst, v) {
		return
	}
	*dst = append(*dst, v)
}
