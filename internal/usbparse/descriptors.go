package usbparse

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"unsafe"
)

// Standard USB descriptor type codes and base class codes.
const (
	DescTypeDevice, DescTypeConfig, DescTypeInterface uint8 = 0x01, 0x02, 0x04
	DescTypeEndpoint, DescTypeIAD, DescTypeHID        uint8 = 0x05, 0x0B, 0x21

	ClassAudio, ClassCDC, ClassHID, ClassImage uint8 = 0x01, 0x02, 0x03, 0x06
	ClassPrinter, ClassStorage, ClassHub       uint8 = 0x07, 0x08, 0x09
	ClassCDCData, ClassSmartCard, ClassVideo   uint8 = 0x0A, 0x0B, 0x0E
	ClassWireless, ClassMisc, ClassAppSpec     uint8 = 0xE0, 0xEF, 0xFE
	ClassVendorSpec                            uint8 = 0xFF
)

// ErrEmptyDescriptors is returned when parsing an empty descriptor buffer.
var ErrEmptyDescriptors = errors.New("usbparse: empty descriptor buffer")

// DeviceDescriptor represents a parsed USB 18-byte Device Descriptor (0x01).
type DeviceDescriptor struct {
	Length, DescriptorType, DeviceClass, DeviceSubClass, DeviceProtocol uint8
	MaxPacketSize0, ManufacturerIdx, ProductIdx, SerialIdx              uint8
	NumConfigurations                                                   uint8
	BcdUSB, VendorID, ProductID, BcdDevice                              uint16
}

// ConfigDescriptor represents a parsed USB 9-byte Configuration Descriptor (0x02).
type ConfigDescriptor struct {
	Length, DescriptorType, NumInterfaces, ConfigurationValue uint8
	ConfigurationIdx, Attributes, MaxPowerRaw                 uint8
	TotalLength                                               uint16
	MaxPowerMA                                                int
}

// InterfaceAssocDescriptor represents a USB Interface Association Descriptor (0x0B).
type InterfaceAssocDescriptor struct {
	Length, DescriptorType, FirstInterface, InterfaceCount uint8
	FunctionClass, FunctionSubClass, FunctionProtocol      uint8
	FunctionIdx                                            uint8
}

// InterfaceDescriptor represents a parsed USB 9-byte Interface Descriptor (0x04).
type InterfaceDescriptor struct {
	Length, DescriptorType, InterfaceNumber, AlternateSetting uint8
	NumEndpoints, InterfaceClass, InterfaceSubClass           uint8
	InterfaceProtocol, InterfaceIdx                           uint8
	ShortTag, ClassName                                       string
}

// HIDClassDescriptor represents a USB HID class descriptor (0x21).
type HIDClassDescriptor struct {
	Length, DescriptorType, CountryCode, NumDescriptors, ReportDescType, InterfaceNumber uint8
	BcdHID, ReportDescLen                                                                uint16
}

// EndpointDescriptor represents a parsed USB 7-byte Endpoint Descriptor (0x05).
type EndpointDescriptor struct {
	Length, DescriptorType, EndpointAddress, Attributes, Interval, InterfaceNumber uint8
	MaxPacketSize                                                                  uint16
}

// IsIn reports whether the endpoint transfers data from device to host (IN).
func (e EndpointDescriptor) IsIn() bool { return e.EndpointAddress&0x80 != 0 }

// Number returns the 4-bit endpoint number (0..15).
func (e EndpointDescriptor) Number() uint8 { return e.EndpointAddress & 0x0F }

// TransferType returns the endpoint transfer type name.
func (e EndpointDescriptor) TransferType() string {
	names := [4]string{"Control", "Isochronous", "Bulk", "Interrupt"}
	return names[e.Attributes&0x03]
}

// DescriptorCaps holds aggregated capability flags extracted from a DescriptorTree.
type DescriptorCaps struct {
	MaxDeclaredMA, HIDBootCount                                        int
	HasHID, HasHIDKeyboard, HasHIDMouse, HasMassStorage, HasNetworkTap bool
	HasMIDI, HasSerial, HasAudio, HasHub                               bool
}

// DescriptorTree holds the complete parsed USB descriptor hierarchy and flags.
type DescriptorTree struct {
	Device                  DeviceDescriptor
	HasDevice, Truncated    bool
	Configs                 []ConfigDescriptor
	IADs                    []InterfaceAssocDescriptor
	Interfaces              []InterfaceDescriptor
	HIDs                    []HIDClassDescriptor
	Endpoints               []EndpointDescriptor
	InterfaceClasses        []uint8
	DescriptorHash          string
	DescriptorHashBytes     [32]byte
	DescriptorHashHex       [64]byte
	RawLength, UnknownCount int
	DescriptorCaps
}

// ParseDescriptors parses a raw Linux sysfs USB descriptors blob into a new DescriptorTree.
func ParseDescriptors(raw []byte) (DescriptorTree, error) {
	var tree DescriptorTree
	if err := ParseDescriptorsInto(raw, &tree); err != nil {
		return tree, err
	}
	tree.DescriptorHash = string(tree.DescriptorHashHex[:])
	return tree, nil
}

// ParseDescriptorsInto parses raw USB descriptors into a caller-owned DescriptorTree
// with zero heap allocations once dst slices have sufficient capacity.
func ParseDescriptorsInto(raw []byte, dst *DescriptorTree) error {
	if len(raw) == 0 {
		return ErrEmptyDescriptors
	}
	resetDescriptorTree(dst)
	dst.RawLength = len(raw)
	dst.DescriptorHashBytes = sha256.Sum256(raw)
	encodeHexLower(&dst.DescriptorHashHex, dst.DescriptorHashBytes)
	dst.DescriptorHash = unsafe.String(&dst.DescriptorHashHex[0], 64)

	var curIface uint8
	for off := 0; off < len(raw); {
		if off+2 > len(raw) {
			dst.Truncated = true
			break
		}
		bLen := int(raw[off])
		if bLen < 2 || off+bLen > len(raw) {
			dst.Truncated = true
			break
		}
		parseOneDescriptor(raw[off:off+bLen], dst, &curIface)
		off += bLen
	}
	return nil
}

func resetDescriptorTree(dst *DescriptorTree) {
	dst.Device, dst.HasDevice = DeviceDescriptor{}, false
	dst.Configs, dst.IADs = dst.Configs[:0], dst.IADs[:0]
	dst.Interfaces, dst.HIDs = dst.Interfaces[:0], dst.HIDs[:0]
	dst.Endpoints, dst.InterfaceClasses = dst.Endpoints[:0], dst.InterfaceClasses[:0]
	dst.RawLength, dst.UnknownCount, dst.Truncated = 0, 0, false
	dst.DescriptorCaps = DescriptorCaps{}
}

var minDescLength = [256]uint8{
	DescTypeDevice: 18, DescTypeConfig: 9, DescTypeInterface: 9,
	DescTypeEndpoint: 7, DescTypeIAD: 8, DescTypeHID: 9,
}

func parseOneDescriptor(blk []byte, dst *DescriptorTree, curIface *uint8) {
	bType := blk[1]
	minLen := int(minDescLength[bType])
	if minLen == 0 {
		dst.UnknownCount++
		return
	}
	if len(blk) < minLen {
		dst.Truncated = true
		return
	}
	switch bType {
	case DescTypeDevice:
		parseDeviceDesc(blk, dst)
	case DescTypeConfig:
		parseConfigDesc(blk, dst)
	case DescTypeIAD:
		parseIADDesc(blk, dst)
	case DescTypeInterface:
		parseInterfaceDesc(blk, dst, curIface)
	case DescTypeHID:
		parseHIDDesc(blk, dst, *curIface)
	case DescTypeEndpoint:
		parseEndpointDesc(blk, dst, *curIface)
	}
}

func parseDeviceDesc(blk []byte, dst *DescriptorTree) {
	dst.HasDevice = true
	dst.Device = DeviceDescriptor{
		Length: blk[0], DescriptorType: blk[1], BcdUSB: binary.LittleEndian.Uint16(blk[2:4]),
		DeviceClass: blk[4], DeviceSubClass: blk[5], DeviceProtocol: blk[6], MaxPacketSize0: blk[7],
		VendorID: binary.LittleEndian.Uint16(blk[8:10]), ProductID: binary.LittleEndian.Uint16(blk[10:12]),
		BcdDevice:       binary.LittleEndian.Uint16(blk[12:14]),
		ManufacturerIdx: blk[14], ProductIdx: blk[15], SerialIdx: blk[16], NumConfigurations: blk[17],
	}
}

func parseConfigDesc(blk []byte, dst *DescriptorTree) {
	unitMA := 2
	if dst.HasDevice && dst.Device.BcdUSB >= 0x0300 {
		unitMA = 8
	}
	powerMA := int(blk[8]) * unitMA
	dst.MaxDeclaredMA = max(dst.MaxDeclaredMA, powerMA)
	dst.Configs = append(dst.Configs, ConfigDescriptor{
		Length: blk[0], DescriptorType: blk[1], TotalLength: binary.LittleEndian.Uint16(blk[2:4]),
		NumInterfaces: blk[4], ConfigurationValue: blk[5], ConfigurationIdx: blk[6],
		Attributes: blk[7], MaxPowerRaw: blk[8], MaxPowerMA: powerMA,
	})
}

func parseIADDesc(blk []byte, dst *DescriptorTree) {
	iad := InterfaceAssocDescriptor{
		Length: blk[0], DescriptorType: blk[1], FirstInterface: blk[2], InterfaceCount: blk[3],
		FunctionClass: blk[4], FunctionSubClass: blk[5], FunctionProtocol: blk[6], FunctionIdx: blk[7],
	}
	dst.IADs = append(dst.IADs, iad)
	if isNetworkClass(iad.FunctionClass, iad.FunctionSubClass, iad.FunctionProtocol) {
		dst.HasNetworkTap = true
	}
}

func parseInterfaceDesc(blk []byte, dst *DescriptorTree, curIface *uint8) {
	cls, sub, proto := blk[5], blk[6], blk[7]
	*curIface = blk[2]
	tag, name := describeUSBClass(cls, sub, proto)
	dst.Interfaces = append(dst.Interfaces, InterfaceDescriptor{
		Length: blk[0], DescriptorType: blk[1], InterfaceNumber: blk[2], AlternateSetting: blk[3],
		NumEndpoints: blk[4], InterfaceClass: cls, InterfaceSubClass: sub, InterfaceProtocol: proto,
		InterfaceIdx: blk[8], ShortTag: tag, ClassName: name,
	})
	appendUniqueClass(&dst.InterfaceClasses, cls)
	classifyInterfaceFlags(dst, cls, sub, proto)
}

func classifyInterfaceFlags(dst *DescriptorTree, cls, sub, proto uint8) {
	if isNetworkClass(cls, sub, proto) {
		dst.HasNetworkTap = true
	}
	switch cls {
	case ClassHID:
		dst.HasHID = true
		if sub == 0x01 && (proto == 0x01 || proto == 0x02) {
			dst.HIDBootCount++
		}
		dst.HasHIDKeyboard = dst.HasHIDKeyboard || proto == 0x01
		dst.HasHIDMouse = dst.HasHIDMouse || proto == 0x02
	case ClassStorage:
		dst.HasMassStorage = true
	case ClassCDC:
		dst.HasSerial = dst.HasSerial || !isNetworkClass(cls, sub, proto)
	case ClassAudio:
		dst.HasMIDI = dst.HasMIDI || sub == 0x03
		dst.HasAudio = dst.HasAudio || sub != 0x03
	case ClassHub:
		dst.HasHub = true
	}
}

func parseHIDDesc(blk []byte, dst *DescriptorTree, curIface uint8) {
	dst.HIDs = append(dst.HIDs, HIDClassDescriptor{
		Length: blk[0], DescriptorType: blk[1], BcdHID: binary.LittleEndian.Uint16(blk[2:4]),
		CountryCode: blk[4], NumDescriptors: blk[5], ReportDescType: blk[6],
		ReportDescLen: binary.LittleEndian.Uint16(blk[7:9]), InterfaceNumber: curIface,
	})
}

func parseEndpointDesc(blk []byte, dst *DescriptorTree, curIface uint8) {
	dst.Endpoints = append(dst.Endpoints, EndpointDescriptor{
		Length: blk[0], DescriptorType: blk[1], EndpointAddress: blk[2], Attributes: blk[3],
		MaxPacketSize: binary.LittleEndian.Uint16(blk[4:6]), Interval: blk[6], InterfaceNumber: curIface,
	})
}

func isNetworkClass(cls, sub, proto uint8) bool {
	return (cls == ClassCDC && (sub == 0x06 || sub == 0x0D || (sub == 0x02 && proto == 0xFF))) ||
		(cls == ClassWireless && sub == 0x01 && proto == 0x03) ||
		(cls == ClassMisc && sub == 0x04 && proto == 0x01)
}

func appendUniqueClass(dst *[]uint8, cls uint8) {
	for _, existing := range *dst {
		if existing == cls {
			return
		}
	}
	*dst = append(*dst, cls)
}

func encodeHexLower(dst *[64]byte, src [32]byte) {
	const digits = "0123456789abcdef"
	for i, b := range src {
		dst[i*2], dst[i*2+1] = digits[b>>4], digits[b&0x0F]
	}
}

type classEntry struct{ tag, name string }

var staticClassTable = [256]classEntry{
	ClassAudio: {"AUD", "USB Audio"}, ClassCDC: {"CDC", "CDC Communications"},
	ClassHID: {"HID", "HID Generic"}, ClassImage: {"IMG", "Still Imaging (MTP/PTP)"},
	ClassPrinter: {"PRN", "Printer"}, ClassStorage: {"MSC", "Mass Storage"},
	ClassHub: {"HUB", "USB Hub"}, ClassCDCData: {"CDC", "CDC Data"},
	ClassSmartCard: {"CCID", "Smart Card (CCID)"}, ClassVideo: {"VID", "Video (UVC)"},
	ClassWireless: {"WLS", "Wireless Controller"}, ClassMisc: {"MISC", "Miscellaneous"},
	ClassAppSpec: {"APP", "Application Specific"}, ClassVendorSpec: {"VND", "Vendor Specific"},
}

func describeUSBClass(class, sub, proto uint8) (string, string) {
	switch {
	case class == ClassCDC && sub == 0x06:
		return "ECM", "CDC ECM Ethernet"
	case class == ClassCDC && sub == 0x0D:
		return "NCM", "CDC NCM Ethernet"
	case isNetworkClass(class, sub, proto):
		return "RNDIS", "RNDIS Network"
	case class == ClassHID && proto == 0x01:
		return "HID-KB", "HID Keyboard"
	case class == ClassHID && proto == 0x02:
		return "HID-MS", "HID Mouse"
	case class == ClassCDC && sub == 0x02:
		return "CDC", "CDC ACM Serial"
	case class == ClassAudio && sub == 0x03:
		return "MIDI", "USB MIDI Streaming"
	case class == ClassAppSpec && sub == 0x01:
		return "DFU", "Device Firmware Upgrade (DFU)"
	}
	if e := staticClassTable[class]; e.tag != "" {
		return e.tag, e.name
	}
	return "UNK", "Unknown Class"
}

// USBClassName returns a human-readable English USB class/subclass/protocol name.
func USBClassName(class, sub, proto uint8) string {
	_, name := describeUSBClass(class, sub, proto)
	return name
}

// InterfaceShortTag returns a compact uppercase UI/audit badge for a USB interface.
func InterfaceShortTag(class, sub, proto uint8) string {
	tag, _ := describeUSBClass(class, sub, proto)
	return tag
}
