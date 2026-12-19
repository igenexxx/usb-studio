package usbdrv

import "encoding/binary"

// Binary USB descriptor builders used by SimTransport so every simulated device
// passes through the real usbparse.ParseDescriptors binary parser.

func buildDeviceDescriptor(bcdUSB uint16, devClass, sub, proto, maxPkt uint8, vid, pid, bcdDev uint16) []byte {
	b := make([]byte, 18)
	b[0], b[1] = 18, 0x01
	binary.LittleEndian.PutUint16(b[2:4], bcdUSB)
	b[4], b[5], b[6], b[7] = devClass, sub, proto, maxPkt
	binary.LittleEndian.PutUint16(b[8:10], vid)
	binary.LittleEndian.PutUint16(b[10:12], pid)
	binary.LittleEndian.PutUint16(b[12:14], bcdDev)
	b[14], b[15], b[16], b[17] = 1, 2, 3, 1
	return b
}

func buildConfigDescriptor(numIfaces uint8, totalLen uint16, maxPowerRaw uint8) []byte {
	b := make([]byte, 9)
	b[0], b[1] = 9, 0x02
	binary.LittleEndian.PutUint16(b[2:4], totalLen)
	b[4], b[5], b[6], b[7], b[8] = numIfaces, 1, 0, 0xA0, maxPowerRaw
	return b
}

func buildIADDescriptor(firstIface, count, fnClass, fnSub, fnProto uint8) []byte {
	return []byte{8, 0x0B, firstIface, count, fnClass, fnSub, fnProto, 0}
}

func buildInterfaceDescriptor(num, numEP, cls, sub, proto uint8) []byte {
	return []byte{9, 0x04, num, 0, numEP, cls, sub, proto, 0}
}

func buildHIDDescriptor(reportLen uint16) []byte {
	b := make([]byte, 9)
	b[0], b[1] = 9, 0x21
	binary.LittleEndian.PutUint16(b[2:4], 0x0111)
	b[4], b[5], b[6] = 0, 1, 0x22
	binary.LittleEndian.PutUint16(b[7:9], reportLen)
	return b
}

func buildEndpointDescriptor(addr, attr uint8, maxPkt uint16, interval uint8) []byte {
	b := make([]byte, 7)
	b[0], b[1], b[2], b[3] = 7, 0x05, addr, attr
	binary.LittleEndian.PutUint16(b[4:6], maxPkt)
	b[6] = interval
	return b
}

func assembleUSBBlob(dev []byte, numIfaces, maxPowerRaw uint8, body ...[]byte) []byte {
	bodyLen := 9
	for _, part := range body {
		bodyLen += len(part)
	}
	cfg := buildConfigDescriptor(numIfaces, uint16(bodyLen), maxPowerRaw)
	out := make([]byte, 0, len(dev)+bodyLen)
	out = append(out, dev...)
	out = append(out, cfg...)
	for _, part := range body {
		out = append(out, part...)
	}
	return out
}

func simMouseDescriptorBlob() []byte {
	dev := buildDeviceDescriptor(0x0200, 0x00, 0x00, 0x00, 64, 0x046D, 0xC08B, 0x0300)
	return assembleUSBBlob(dev, 1, 50, // 50 * 2mA = 100 mA
		buildInterfaceDescriptor(0, 1, 0x03, 0x01, 0x02), // HID Boot Mouse
		buildHIDDescriptor(74),
		buildEndpointDescriptor(0x81, 0x03, 8, 1),
	)
}

func simMIDIDescriptorBlob() []byte {
	dev := buildDeviceDescriptor(0x0200, 0x00, 0x00, 0x00, 64, 0x09E8, 0x0049, 0x0100)
	return assembleUSBBlob(dev, 2, 50, // 100 mA
		buildInterfaceDescriptor(0, 0, 0x01, 0x01, 0x00), // Audio Control
		buildInterfaceDescriptor(1, 2, 0x01, 0x03, 0x00), // USB MIDI Streaming
		buildEndpointDescriptor(0x01, 0x02, 64, 0),
		buildEndpointDescriptor(0x81, 0x02, 64, 0),
	)
}

func simBadUSBDuckyDescriptorBlob() []byte {
	dev := buildDeviceDescriptor(0x0200, 0x00, 0x00, 0x00, 64, 0x03EB, 0x2401, 0x0100)
	return assembleUSBBlob(dev, 2, 50, // declares 100 mA while drawing 340 mA
		buildInterfaceDescriptor(0, 2, 0x08, 0x06, 0x50), // Mass Storage BBB
		buildEndpointDescriptor(0x81, 0x02, 512, 0),
		buildEndpointDescriptor(0x02, 0x02, 512, 0),
		buildInterfaceDescriptor(1, 1, 0x03, 0x01, 0x01), // HID Boot Keyboard
		buildHIDDescriptor(63),
		buildEndpointDescriptor(0x83, 0x03, 8, 1),
	)
}

func simRNDISTapDescriptorBlob() []byte {
	dev := buildDeviceDescriptor(0x0200, 0xEF, 0x02, 0x01, 64, 0x0525, 0xA4A2, 0x0419)
	return assembleUSBBlob(dev, 3, 125, // 250 mA
		buildIADDescriptor(0, 2, 0x02, 0x02, 0xFF),       // RNDIS IAD
		buildInterfaceDescriptor(0, 1, 0x02, 0x02, 0xFF), // RNDIS Control
		buildEndpointDescriptor(0x81, 0x03, 16, 9),
		buildInterfaceDescriptor(1, 2, 0x0A, 0x00, 0x00), // CDC Data
		buildEndpointDescriptor(0x82, 0x02, 512, 0),
		buildEndpointDescriptor(0x02, 0x02, 512, 0),
		buildInterfaceDescriptor(2, 1, 0x03, 0x01, 0x01), // Covert HID Boot Keyboard
		buildHIDDescriptor(63),
		buildEndpointDescriptor(0x83, 0x03, 8, 1),
	)
}

func simFakeFlashDescriptorBlob() []byte {
	dev := buildDeviceDescriptor(0x0200, 0x00, 0x00, 0x00, 64, 0xABCD, 0x1234, 0x0100)
	return assembleUSBBlob(dev, 1, 100, // 200 mA
		buildInterfaceDescriptor(0, 2, 0x08, 0x06, 0x50), // Mass Storage
		buildEndpointDescriptor(0x81, 0x02, 512, 0),
		buildEndpointDescriptor(0x02, 0x02, 512, 0),
	)
}

func simGenuineFlashDescriptorBlob() []byte {
	dev := buildDeviceDescriptor(0x0300, 0x00, 0x00, 0x00, 9, 0x0781, 0x5581, 0x0100)
	return assembleUSBBlob(dev, 1, 28, // USB 3.0: 28 * 8mA = 224 mA
		buildInterfaceDescriptor(0, 2, 0x08, 0x06, 0x50), // Mass Storage
		buildEndpointDescriptor(0x81, 0x02, 1024, 0),
		buildEndpointDescriptor(0x02, 0x02, 1024, 0),
	)
}
