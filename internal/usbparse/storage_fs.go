package usbparse

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// PartitionEntry describes a single MBR or GPT disk partition.
type PartitionEntry struct {
	Index                              int
	Bootable                           bool
	TypeCode                           uint8
	TypeName, TypeGUID, PartGUID, Name string
	StartLBA, Sectors, SizeBytes       uint64
}

// StorageFSReport summarizes partition layout, filesystem detection, and risk files.
type StorageFSReport struct {
	TableType, DiskGUID, PrimaryFS, Label, UUID string
	Partitions                                  []PartitionEntry
	TotalBytes                                  uint64
	SuspiciousFiles                             []string
	RiskCount                                   int
}

// UdevBlockInfo holds parsed key-value fields from Linux /run/udev/data/b* files.
type UdevBlockInfo struct {
	DevName, FSType, Label, UUID, PartTableType string
	Vendor, Model, Serial, Bus                  string
}

// ErrInvalidMountDir is returned when ScanMountedRiskFiles receives an invalid directory.
var ErrInvalidMountDir = errors.New("usbparse: invalid mount directory")

// ParseMBR parses the 4 primary partition entries from a 512-byte LBA0 sector.
func ParseMBR(lba0 []byte) ([]PartitionEntry, bool) {
	if len(lba0) < 512 || lba0[510] != 0x55 || lba0[511] != 0xAA {
		return nil, false
	}
	var out []PartitionEntry
	for i := range 4 {
		e := lba0[446+i*16 : 446+(i+1)*16]
		bootFlag, typeCode := e[0], e[4]
		startLBA := uint64(binary.LittleEndian.Uint32(e[8:12]))
		sectors := uint64(binary.LittleEndian.Uint32(e[12:16]))
		if bootFlag != 0x00 && bootFlag != 0x80 {
			return nil, false
		}
		if typeCode == 0 && sectors == 0 {
			continue
		}
		out = append(out, PartitionEntry{
			Index: i + 1, Bootable: bootFlag == 0x80, TypeCode: typeCode,
			TypeName: mbrTypeName(typeCode), StartLBA: startLBA,
			Sectors: sectors, SizeBytes: sectors * 512,
		})
	}
	if len(out) == 0 && isRawVolumeBootRecord(lba0) {
		return nil, false
	}
	return out, true
}

func isRawVolumeBootRecord(b []byte) bool {
	return string(b[3:11]) == "EXFAT   " || string(b[3:11]) == "NTFS    " ||
		string(b[82:90]) == "FAT32   " || string(b[54:59]) == "FAT16"
}

var mbrTypeNames = map[uint8]string{
	0x01: "FAT12", 0x04: "FAT16", 0x06: "FAT16", 0x0E: "FAT16",
	0x07: "NTFS/exFAT", 0x0B: "FAT32 LBA", 0x0C: "FAT32 LBA",
	0x82: "Linux Swap", 0x83: "Linux", 0xEE: "GPT Protective", 0xEF: "EFI System",
}

func mbrTypeName(code uint8) string {
	if name, ok := mbrTypeNames[code]; ok {
		return name
	}
	return fmt.Sprintf("MBR 0x%02X", code)
}

// ParseGPT parses a UEFI GPT header (LBA1) and partition entry array.
func ParseGPT(lba1, entries []byte) (StorageFSReport, bool) {
	if len(lba1) < 92 || string(lba1[0:8]) != "EFI PART" {
		return StorageFSReport{TableType: "UNKNOWN", PrimaryFS: "UNKNOWN"}, false
	}
	hdrSize := binary.LittleEndian.Uint32(lba1[12:16])
	numEntries := binary.LittleEndian.Uint32(lba1[80:84])
	entrySize := binary.LittleEndian.Uint32(lba1[84:88])
	if hdrSize < 92 || hdrSize > 512 || entrySize < 128 || entrySize > 4096 {
		return StorageFSReport{TableType: "UNKNOWN", PrimaryFS: "UNKNOWN"}, false
	}
	lastUsable := binary.LittleEndian.Uint64(lba1[48:56])
	rep := StorageFSReport{
		TableType:  "GPT",
		PrimaryFS:  "UNKNOWN",
		DiskGUID:   formatUEFIGUID(lba1[56:72]),
		TotalBytes: (lastUsable + 1) * 512,
	}
	maxByBuf := uint32(len(entries)) / entrySize
	limit := min(numEntries, maxByBuf, 128)
	for i := range limit {
		raw := entries[i*entrySize : (i+1)*entrySize]
		if isAllZero(raw[0:16]) {
			continue
		}
		startLBA := binary.LittleEndian.Uint64(raw[32:40])
		endLBA := binary.LittleEndian.Uint64(raw[40:48])
		var sectors uint64
		if endLBA >= startLBA {
			sectors = endLBA - startLBA + 1
		}
		tGUID := formatUEFIGUID(raw[0:16])
		rep.Partitions = append(rep.Partitions, PartitionEntry{
			Index: int(i) + 1, TypeGUID: tGUID, TypeName: gptTypeName(tGUID),
			PartGUID: formatUEFIGUID(raw[16:32]), Name: decodeUTF16LE(raw[56:128]),
			StartLBA: startLBA, Sectors: sectors, SizeBytes: sectors * 512,
		})
	}
	return rep, true
}

func formatUEFIGUID(b []byte) string {
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

var gptTypeNames = map[string]string{
	"c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System",
	"ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft Basic Data",
	"0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux Filesystem",
	"0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux Swap",
	"7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
}

func gptTypeName(guid string) string {
	if name, ok := gptTypeNames[guid]; ok {
		return name
	}
	return "GPT Partition"
}

func decodeUTF16LE(raw []byte) string {
	var units [36]uint16
	n := 0
	for i := 0; i+1 < len(raw) && n < len(units); i += 2 {
		v := binary.LittleEndian.Uint16(raw[i : i+2])
		if v == 0 {
			break
		}
		units[n] = v
		n++
	}
	return strings.TrimSpace(string(utf16.Decode(units[:n])))
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// DetectFSSuperblock identifies FAT32, exFAT, NTFS, or ext4 filesystems and volume labels
// from raw VBR (boot sector) and/or ext4 superblock bytes.
func DetectFSSuperblock(boot, ext4Super []byte) (fsType, label string) {
	if fs, lbl, ok := detectExt4(ext4Super); ok {
		return fs, lbl
	}
	if len(boot) >= 1160 {
		if fs, lbl, ok := detectExt4(boot[1024:]); ok {
			return fs, lbl
		}
	}
	if len(boot) < 512 {
		return "UNKNOWN", ""
	}
	switch {
	case string(boot[3:11]) == "EXFAT   ":
		return "exFAT", ""
	case string(boot[3:11]) == "NTFS    ":
		return "NTFS", ""
	case string(boot[82:90]) == "FAT32   ":
		return "FAT32", cleanFATLabel(boot[71:82])
	case string(boot[54:59]) == "FAT16":
		return "FAT16", cleanFATLabel(boot[43:54])
	case string(boot[54:59]) == "FAT12":
		return "FAT12", cleanFATLabel(boot[43:54])
	default:
		return "UNKNOWN", ""
	}
}

func detectExt4(sb []byte) (string, string, bool) {
	if len(sb) >= 1160 && binary.LittleEndian.Uint16(sb[1024+56:1024+58]) == 0xEF53 {
		return "ext4", trimNullString(sb[1024+120 : 1024+136]), true
	}
	if len(sb) >= 136 && binary.LittleEndian.Uint16(sb[56:58]) == 0xEF53 {
		return "ext4", trimNullString(sb[120:136]), true
	}
	return "", "", false
}

func cleanFATLabel(b []byte) string {
	s := strings.TrimSpace(trimNullString(b))
	if strings.EqualFold(s, "NO NAME") {
		return ""
	}
	return s
}

func trimNullString(b []byte) string {
	if idx := slices.Index(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return strings.TrimSpace(string(b))
}

// ParseUdevBlockData parses Linux /run/udev/data/b* text properties into UdevBlockInfo.
func ParseUdevBlockData(raw string) UdevBlockInfo {
	var info UdevBlockInfo
	var labelEnc string
	fields := map[string]*string{
		"DEVNAME": &info.DevName, "ID_FS_TYPE": &info.FSType, "ID_FS_LABEL": &info.Label,
		"ID_FS_LABEL_ENC": &labelEnc, "ID_FS_UUID": &info.UUID, "ID_PART_TABLE_TYPE": &info.PartTableType,
		"ID_VENDOR": &info.Vendor, "ID_MODEL": &info.Model, "ID_SERIAL_SHORT": &info.Serial, "ID_BUS": &info.Bus,
	}
	for line := range strings.SplitSeq(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "E:"), "=")
		if !ok {
			continue
		}
		if dst, exists := fields[k]; exists {
			*dst = v
		} else if k == "ID_SERIAL" && info.Serial == "" {
			info.Serial = v
		}
	}
	if info.Label == "" && labelEnc != "" {
		info.Label = decodeUdevEscapes(labelEnc)
	}
	return info
}

func decodeUdevEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if i+3 < len(s) && s[i] == '\\' && s[i+1] == 'x' {
			if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

type riskScanDir struct {
	abs, rel string
	depth    int
}

// ScanMountedRiskFiles performs a strictly read-only bounded traversal of mountDir,
// flagging autorun.inf, dangerous Windows/script extensions, and double extensions.
func ScanMountedRiskFiles(mountDir string, maxEntries int) ([]string, error) {
	st, err := os.Stat(mountDir)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrInvalidMountDir, mountDir)
	}
	if maxEntries <= 0 {
		maxEntries = 2000
	}
	queue := []riskScanDir{{abs: mountDir}}
	var found []string
	seen := 0
	for len(queue) > 0 && seen < maxEntries {
		cur := queue[0]
		queue = queue[1:]
		queue, found, seen = scanRiskDir(cur, queue, found, seen, maxEntries)
	}
	slices.Sort(found)
	return found, nil
}

func scanRiskDir(cur riskScanDir, queue []riskScanDir, found []string, seen, maxEntries int) ([]riskScanDir, []string, int) {
	entries, err := os.ReadDir(cur.abs)
	if err != nil {
		return queue, found, seen
	}
	for _, ent := range entries {
		if seen >= maxEntries {
			break
		}
		seen++
		if ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		rel := ent.Name()
		if cur.rel != "" {
			rel = cur.rel + "/" + rel
		}
		if ent.IsDir() {
			if cur.depth < 4 {
				queue = append(queue, riskScanDir{abs: filepath.Join(cur.abs, ent.Name()), rel: rel, depth: cur.depth + 1})
			}
		} else if isRiskyFilename(ent.Name()) {
			found = append(found, rel)
		}
	}
	return queue, found, seen
}

func isRiskyFilename(name string) bool {
	lower := strings.ToLower(name)
	if lower == "autorun.inf" {
		return true
	}
	ext := filepath.Ext(lower)
	switch ext {
	case ".lnk", ".exe", ".bat", ".ps1", ".scr", ".vbs":
		return true
	case ".cmd", ".com", ".hta", ".pif", ".js":
		stem := strings.TrimSuffix(lower, ext)
		return isDecoyExtension(filepath.Ext(stem))
	}
	return false
}

func isDecoyExtension(ext string) bool {
	switch ext {
	case ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".zip":
		return true
	}
	return false
}
