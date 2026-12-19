package usbparse

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Flash honesty probe verdicts.
const (
	VerdictGenuine        = "GENUINE"
	VerdictFakeWraparound = "FAKE_WRAPAROUND"
	VerdictFakeBlackhole  = "FAKE_BLACKHOLE"
	VerdictNANDIOError    = "NAND_IO_ERROR"
	VerdictCancelled      = "CANCELLED"

	probeDirName      = ".usb_studio_probe"
	probeHeaderBytes  = 32
	probeMagic        = "USBPRB01"
	posixFadvDontNeed = 4
	defaultProbeMB    = 16
	maxProbeMB        = 1024
	defaultProbeChunk = 1 << 20
	minProbeChunk     = 4096
	maxProbeChunk     = 4 << 20
)

// ErrInvalidProbeMount is returned when FlashProbeOptions.MountDir is missing or not a directory.
var ErrInvalidProbeMount = errors.New("usbparse: invalid flash probe mount directory")

// FlashProbeOptions configures RunFlashHonestyProbe.
type FlashProbeOptions struct {
	MountDir   string
	TotalMB    int // Defaults to 16 MB; capped at 1024 MB.
	ChunkSize  int // Defaults to 1 MiB (1048576 bytes).
	ProgressFn func(phase string, doneMB, totalMB int)
}

// FlashHonestyReport summarizes storage authenticity, throughput, and failure location.
type FlashHonestyReport struct {
	Verdict         string
	TestedMB        int
	VerifiedMB      int
	CorruptBlockIdx int
	WriteMBs        float64
	ReadMBs         float64
	LatencySpikeMs  float64
	Summary         string
}

// RunFlashHonestyProbe writes uniquely seeded PRNG+CRC32 files inside
// <MountDir>/.usb_studio_probe/, evicts OS page cache via fadvise, verifies every
// block in reverse order, and unconditionally cleans up the probe directory on exit.
func RunFlashHonestyProbe(ctx context.Context, opts FlashProbeOptions) (FlashHonestyReport, error) {
	rep := FlashHonestyReport{Verdict: VerdictNANDIOError, CorruptBlockIdx: -1}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateProbeDir(opts.MountDir); err != nil {
		rep.Summary = "Invalid mount directory for flash honesty probe"
		return rep, err
	}
	totalMB, chunkSize, numBlocks := normalizeProbeOptions(opts)
	probeDir := filepath.Join(opts.MountDir, probeDirName)
	if err := os.MkdirAll(probeDir, 0o700); err != nil {
		rep.Summary = "Failed to create probe workspace on target media"
		return rep, err
	}
	defer func() { _ = os.RemoveAll(probeDir) }()

	runSeed := newProbeSeed()
	buf := make([]byte, chunkSize)
	expected := make([]byte, chunkSize)

	if err := runProbeWritePhase(ctx, probeDir, runSeed, numBlocks, totalMB, buf, &rep, opts.ProgressFn); err != nil {
		return rep, err
	}
	if opts.ProgressFn != nil {
		opts.ProgressFn("verify", 0, totalMB)
	}
	if err := runProbeVerifyPhase(ctx, probeDir, runSeed, numBlocks, totalMB, buf, expected, &rep, opts.ProgressFn); err != nil {
		return rep, err
	}
	if rep.CorruptBlockIdx >= 0 {
		return rep, nil
	}
	rep.Verdict = VerdictGenuine
	rep.Summary = fmt.Sprintf("GENUINE: Verified %d/%d MB (W %.1f MB/s, R %.1f MB/s)",
		rep.VerifiedMB, rep.TestedMB, rep.WriteMBs, rep.ReadMBs)
	return rep, nil
}

func validateProbeDir(dir string) error {
	if dir == "" {
		return ErrInvalidProbeMount
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("%w: %s", ErrInvalidProbeMount, dir)
	}
	return nil
}

func normalizeProbeOptions(opts FlashProbeOptions) (totalMB, chunkSize, numBlocks int) {
	totalMB = opts.TotalMB
	if totalMB <= 0 {
		totalMB = defaultProbeMB
	}
	totalMB = min(totalMB, maxProbeMB)

	chunkSize = opts.ChunkSize
	if chunkSize <= 0 {
		chunkSize = defaultProbeChunk
	}
	chunkSize = max(minProbeChunk, min(chunkSize, maxProbeChunk))

	totalBytes := int64(totalMB) * (1 << 20)
	numBlocks = max(int(totalBytes/int64(chunkSize)), 1)
	return totalMB, chunkSize, numBlocks
}

func runProbeWritePhase(
	ctx context.Context, probeDir string, runSeed uint64,
	numBlocks, totalMB int, buf []byte, rep *FlashHonestyReport,
	progress func(string, int, int),
) error {
	startAll := time.Now()
	var writtenBytes int64
	for i := range numBlocks {
		if err := ctx.Err(); err != nil {
			rep.Verdict, rep.Summary = VerdictCancelled, "Flash honesty probe cancelled during write phase"
			return err
		}
		fillProbeBlock(buf, runSeed, uint32(i))
		t0 := time.Now()
		if err := writeProbeFile(probeFilePath(probeDir, i), buf); err != nil {
			rep.Verdict, rep.CorruptBlockIdx = VerdictNANDIOError, i
			rep.Summary = fmt.Sprintf("NAND I/O error writing probe block %d", i)
			return err
		}
		trackLatency(rep, time.Since(t0))
		writtenBytes += int64(len(buf))
		rep.TestedMB = int(writtenBytes / (1 << 20))
		if rep.TestedMB == 0 && writtenBytes > 0 {
			rep.TestedMB = 1
		}
		if progress != nil {
			progress("write", (i+1)*totalMB/numBlocks, totalMB)
		}
	}
	elapsed := max(time.Since(startAll).Seconds(), 1e-6)
	rep.WriteMBs = (float64(writtenBytes) / (1 << 20)) / elapsed
	return nil
}

func runProbeVerifyPhase(
	ctx context.Context, probeDir string, runSeed uint64,
	numBlocks, totalMB int, buf, expected []byte, rep *FlashHonestyReport,
	progress func(string, int, int),
) error {
	startAll := time.Now()
	var verifiedBytes int64
	verifiedBlocks := 0
	for i := numBlocks - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			rep.Verdict, rep.Summary = VerdictCancelled, "Flash honesty probe cancelled during verify phase"
			return err
		}
		t0 := time.Now()
		if err := readProbeFile(probeFilePath(probeDir, i), buf); err != nil {
			rep.Verdict, rep.CorruptBlockIdx = VerdictNANDIOError, i
			rep.Summary = fmt.Sprintf("NAND I/O error reading probe block %d", i)
			return err
		}
		trackLatency(rep, time.Since(t0))
		if verdict, summary, bad := verifyProbeBlock(buf, expected, runSeed, uint32(i)); bad {
			elapsed := max(time.Since(startAll).Seconds(), 1e-6)
			rep.ReadMBs = (float64(verifiedBytes+int64(len(buf))) / (1 << 20)) / elapsed
			rep.Verdict, rep.CorruptBlockIdx, rep.Summary = verdict, i, summary
			return nil
		}
		verifiedBlocks++
		verifiedBytes += int64(len(buf))
		rep.VerifiedMB = int(verifiedBytes / (1 << 20))
		if rep.VerifiedMB == 0 && verifiedBytes > 0 {
			rep.VerifiedMB = 1
		}
		if progress != nil {
			progress("verify", verifiedBlocks*totalMB/numBlocks, totalMB)
		}
	}
	elapsed := max(time.Since(startAll).Seconds(), 1e-6)
	rep.ReadMBs = (float64(verifiedBytes) / (1 << 20)) / elapsed
	return nil
}

func verifyProbeBlock(actual, expected []byte, runSeed uint64, blockIdx uint32) (string, string, bool) {
	if isBlackholeBuffer(actual) {
		return VerdictFakeBlackhole, fmt.Sprintf("FAKE BLACKHOLE: Block %d read back as uniform 0x00/0xFF", blockIdx), true
	}
	if aliasedIdx, ok := detectWraparoundAlias(actual, runSeed, blockIdx); ok {
		return VerdictFakeWraparound, fmt.Sprintf("FAKE WRAPAROUND: Block %d aliased by later block %d", blockIdx, aliasedIdx), true
	}
	fillProbeBlock(expected, runSeed, blockIdx)
	if !bytes.Equal(actual, expected) {
		return VerdictNANDIOError, fmt.Sprintf("NAND BITFLIP: Block %d checksum/payload mismatch", blockIdx), true
	}
	return "", "", false
}

func detectWraparoundAlias(buf []byte, runSeed uint64, expectedIdx uint32) (uint32, bool) {
	if len(buf) < probeHeaderBytes || string(buf[0:8]) != probeMagic {
		return 0, false
	}
	hdrCRC := binary.LittleEndian.Uint32(buf[28:32])
	if crc32.ChecksumIEEE(buf[0:28]) != hdrCRC {
		return 0, false
	}
	if binary.LittleEndian.Uint64(buf[8:16]) != runSeed {
		return 0, false
	}
	storedIdx := binary.LittleEndian.Uint32(buf[16:20])
	return storedIdx, storedIdx != expectedIdx
}

func isBlackholeBuffer(buf []byte) bool {
	if len(buf) == 0 {
		return false
	}
	zeros, ffs := 0, 0
	for _, b := range buf {
		if b == 0x00 {
			zeros++
		} else if b == 0xFF {
			ffs++
		}
	}
	threshold := (len(buf) * 95) / 100
	return zeros >= threshold || ffs >= threshold
}

func fillProbeBlock(buf []byte, runSeed uint64, blockIdx uint32) {
	state := runSeed ^ (uint64(blockIdx)+1)*0x9E3779B97F4A7C15
	if state == 0 {
		state = 0xD1B54A32D192ED03
	}
	pos := probeHeaderBytes
	for pos+8 <= len(buf) {
		state = splitMix64Next(&state)
		binary.LittleEndian.PutUint64(buf[pos:pos+8], state)
		pos += 8
	}
	for pos < len(buf) {
		state = splitMix64Next(&state)
		buf[pos] = byte(state)
		pos++
	}
	copy(buf[0:8], probeMagic)
	binary.LittleEndian.PutUint64(buf[8:16], runSeed)
	binary.LittleEndian.PutUint32(buf[16:20], blockIdx)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(len(buf)))
	binary.LittleEndian.PutUint32(buf[24:28], crc32.ChecksumIEEE(buf[probeHeaderBytes:]))
	binary.LittleEndian.PutUint32(buf[28:32], crc32.ChecksumIEEE(buf[0:28]))
}

func splitMix64Next(state *uint64) uint64 {
	*state += 0x9E3779B97F4A7C15
	z := *state
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

func writeProbeFile(path string, buf []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(buf); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	fadviseDontNeed(f)
	return f.Close()
}

func readProbeFile(path string, buf []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	fadviseDontNeed(f)
	_, err = io.ReadFull(f, buf)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func fadviseDontNeed(f *os.File) {
	_, _, _ = syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), 0, 0, posixFadvDontNeed, 0, 0)
}

func probeFilePath(dir string, idx int) string {
	return filepath.Join(dir, fmt.Sprintf("blk_%04d.bin", idx))
}

func trackLatency(rep *FlashHonestyReport, d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	if ms > rep.LatencySpikeMs {
		rep.LatencySpikeMs = ms
	}
}

func newProbeSeed() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		if v := binary.LittleEndian.Uint64(b[:]); v != 0 {
			return v
		}
	}
	return uint64(time.Now().UnixNano()) | 1
}
