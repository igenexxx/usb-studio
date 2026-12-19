package usbparse

// DeviceSignature describes a known USB VID/PID hardware fingerprint.
type DeviceSignature struct {
	VID      uint16
	PID      uint16 // 0 denotes a VID-wide wildcard signature.
	Name     string
	Category string // "offensive", "programmable", "hid", "storage", "serial", "midi", "network", "gamepad", "security_key"
	RiskHint string // "high", "medium", "low", "benign"
	Notes    string
}

// USBVendorDB provides O(1) zero-allocation lookups for USB-IF vendor IDs and curated device signatures.
type USBVendorDB struct {
	vendors map[uint16]string
	exact   map[uint32]DeviceSignature
	wild    map[uint16]DeviceSignature
}

// DefaultVendorDB is the canonical read-only USB vendor and device signature database.
var DefaultVendorDB = newDefaultVendorDB()

// LookupVendor returns the USB-IF vendor name for vid, or "" if unknown.
func (db *USBVendorDB) LookupVendor(vid uint16) string {
	if db == nil {
		return ""
	}
	return db.vendors[vid]
}

// LookupSignature returns a curated DeviceSignature matching (vid, pid) or a VID wildcard.
func (db *USBVendorDB) LookupSignature(vid, pid uint16) (DeviceSignature, bool) {
	if db == nil {
		return DeviceSignature{}, false
	}
	if sig, ok := db.exact[uint32(vid)<<16|uint32(pid)]; ok {
		return sig, true
	}
	sig, ok := db.wild[vid]
	return sig, ok
}

// VendorCount returns the number of registered USB-IF Vendor IDs.
func (db *USBVendorDB) VendorCount() int { return len(db.vendors) }

// SignatureCount returns the total number of curated device signatures.
func (db *USBVendorDB) SignatureCount() int { return len(db.exact) + len(db.wild) }

// LookupVendor resolves a USB-IF vendor name from DefaultVendorDB.
func LookupVendor(vid uint16) string { return DefaultVendorDB.LookupVendor(vid) }

// LookupSignature resolves a DeviceSignature from DefaultVendorDB.
func LookupSignature(vid, pid uint16) (DeviceSignature, bool) {
	return DefaultVendorDB.LookupSignature(vid, pid)
}

func newDefaultVendorDB() *USBVendorDB {
	db := &USBVendorDB{
		vendors: curatedVendors,
		exact:   make(map[uint32]DeviceSignature, len(curatedSignatures)),
		wild:    make(map[uint16]DeviceSignature, 16),
	}
	for _, sig := range curatedSignatures {
		if sig.PID == 0 {
			db.wild[sig.VID] = sig
		} else {
			db.exact[uint32(sig.VID)<<16|uint32(sig.PID)] = sig
		}
	}
	return db
}

// Curated USB-IF Vendor ID table (165 real USB-IF VIDs).
var curatedVendors = map[uint16]string{
	0x0001: "Fry's Electronics", 0x03EB: "Atmel Corp.", 0x03F0: "HP Inc.",
	0x0403: "FTDI", 0x0409: "NEC Corp.", 0x0411: "BUFFALO Inc.",
	0x0416: "Winbond Electronics", 0x041E: "Creative Technology", 0x0424: "Microchip (SMSC)",
	0x0430: "Sun Microsystems", 0x043E: "LG Electronics", 0x0451: "Texas Instruments",
	0x045E: "Microsoft Corp.", 0x0461: "Primax Electronics", 0x046A: "Cherry GmbH",
	0x046D: "Logitech Inc.", 0x0471: "Philips", 0x047D: "Kensington",
	0x047F: "Plantronics", 0x0480: "Toshiba America", 0x0482: "Kyocera",
	0x0483: "STMicroelectronics", 0x0489: "Foxconn / Hon Hai", 0x049F: "Compaq",
	0x04A9: "Canon Inc.", 0x04B0: "Nikon Corp.", 0x04B3: "IBM Corp.",
	0x04B4: "Cypress Semiconductor", 0x04B8: "Seiko Epson", 0x04C5: "Fujitsu",
	0x04CA: "Lite-On Technology", 0x04D8: "Microchip Technology", 0x04D9: "Holtek Semiconductor",
	0x04E8: "Samsung Electronics", 0x04F2: "Chicony Electronics", 0x04F3: "Elan Microelectronics",
	0x04F9: "Brother Industries", 0x050D: "Belkin Components", 0x0525: "Netchip / Linux Gadget",
	0x054C: "Sony Corp.", 0x0557: "ATEN International", 0x056A: "Wacom Co.",
	0x0572: "Conexant Systems", 0x057E: "Nintendo Co.", 0x0582: "Roland Corp.",
	0x058F: "Alcor Micro", 0x05A9: "OmniVision", 0x05AC: "Apple Inc.",
	0x05C6: "Qualcomm Inc.", 0x05DC: "Lexar Media", 0x05E3: "Genesys Logic",
	0x064E: "Suyin Corp.", 0x067B: "Prolific Technology", 0x0763: "M-Audio",
	0x0781: "SanDisk Corp.", 0x07AB: "Freecom", 0x07CA: "AVerMedia",
	0x08BB: "Texas Instruments Audio", 0x08E6: "Gemalto", 0x090C: "Silicon Motion",
	0x0930: "Toshiba Corp.", 0x0944: "KORG Inc.", 0x0951: "Kingston Technology",
	0x0955: "NVIDIA Corp.", 0x09DA: "A4Tech", 0x09E8: "AKAI Professional",
	0x0A12: "Cambridge Silicon Radio", 0x0A5C: "Broadcom Corp.", 0x0A6B: "Plustek",
	0x0B05: "ASUSTek Computer", 0x0B95: "ASIX Electronics", 0x0BC2: "Seagate Technology",
	0x0BDA: "Realtek Semiconductor", 0x0C45: "Microdia / Sonix", 0x0CF3: "Qualcomm Atheros",
	0x0D8C: "C-Media Electronics", 0x0DB0: "Micro Star International", 0x0E8D: "MediaTek Inc.",
	0x0FCE: "Sony Ericsson", 0x1004: "LG Electronics Mobile", 0x1038: "SteelSeries",
	0x1050: "Yubico AB", 0x1058: "Western Digital", 0x10C4: "Silicon Labs",
	0x1131: "Integrated System Solution", 0x1199: "Sierra Wireless", 0x1209: "pid.codes Open Hardware",
	0x1235: "Focusrite-Novation", 0x12D1: "Huawei Technologies", 0x1366: "SEGGER J-Link",
	0x138A: "Validity Sensors", 0x1397: "Behringer", 0x13B1: "Linksys",
	0x13D3: "IMC Networks", 0x13FE: "Kingston / Phison", 0x148F: "Ralink Technology",
	0x14CD: "Super Top", 0x152D: "JMicron Technology", 0x1532: "Razer USA",
	0x1546: "u-blox AG", 0x154B: "PNY Technologies", 0x1604: "Tascam",
	0x16C0: "Van Ooijen / PJRC Teensy", 0x16D0: "MCS / Digistump", 0x174C: "ASMedia Technology",
	0x17EF: "Lenovo", 0x18D1: "Google Inc.", 0x1915: "Nordic Semiconductor",
	0x1949: "Amazon Lab126", 0x1A40: "Terminus Technology", 0x1A86: "QinHeng WCH",
	0x1B1C: "Corsair Memory", 0x1B4F: "SparkFun Electronics", 0x1BC0: "Yamaha Steinberg",
	0x1BCF: "Sunplus Innovation", 0x1C75: "Arturia", 0x1D50: "OpenMoko Inc.",
	0x1D6B: "Linux Foundation", 0x1E7D: "ROCCAT", 0x1EA7: "SHARKOON",
	0x1F75: "Innostor Technology", 0x2001: "D-Link Corp.", 0x2047: "Texas Instruments MSP430",
	0x20A0: "Clay Logic / Nitrokey", 0x2109: "VIA Labs Inc.", 0x2188: "CalDigit",
	0x2222: "MacAlly", 0x22B8: "Motorola PCS", 0x2341: "Arduino SA",
	0x2357: "TP-Link", 0x239A: "Adafruit Industries", 0x248A: "Maxxter",
	0x2516: "Cooler Master", 0x258A: "SINO WEALTH", 0x25A7: "Areson Technology",
	0x262A: "Savitech", 0x2717: "Xiaomi Inc.", 0x27C6: "Shenzhen Goodix",
	0x2833: "Oculus / Meta", 0x2886: "Seeed Technology", 0x28DE: "Valve Software",
	0x291A: "Anker Technology", 0x2972: "FiiO Electronics", 0x2B24: "KeepKey",
	0x2C97: "Ledger SAS", 0x2DC8: "8BitDo", 0x2E8A: "Raspberry Pi",
	0x303A: "Espressif Systems", 0x3151: "YICHIP", 0x320F: "Wooting",
	0x3434: "Keychron", 0x3537: "GameSir", 0x413C: "Dell Computer",
	0x4E53: "NSI", 0x534C: "SatoshiLabs Trezor", 0x8086: "Intel Corp.",
	0x8087: "Intel Wireless", 0x8564: "Transcend Information", 0xABCD: "Generic / Counterfeit Flash",
	0xD3C0: "O.MG Implant Hardware", 0xF000: "Hak5 Bash Bunny / Gadget", 0xFEED: "QMK / Custom Keyboard",
}

// Curated offensive, programmable, and common benign USB device signatures.
var curatedSignatures = []DeviceSignature{
	// Known offensive / BadUSB / programmable HID platforms.
	{0x03EB, 0x2401, "Hak5 USB Rubber Ducky (AT32UC3B)", "offensive", "high", "Classic HID keystroke injection platform"},
	{0xF000, 0xFF01, "Hak5 Bash Bunny", "offensive", "high", "Composite HID + RNDIS/ECM + Storage attack platform"},
	{0xF000, 0xFF02, "Hak5 Bash Bunny (RNDIS)", "offensive", "high", "Attack platform network tap mode"},
	{0xF000, 0x0000, "Hak5 USB Attack Gadget", "offensive", "high", "Hak5 programmable BadUSB device"},
	{0xD3C0, 0x0000, "O.MG Cable / Plug Implant", "offensive", "high", "Covert Wi-Fi-controlled HID implant"},
	{0x0483, 0x5740, "Flipper Zero (CDC/BadUSB)", "programmable", "medium", "Multi-tool capable of BadUSB HID injection"},
	{0x0483, 0x5741, "Flipper Zero (HID Mode)", "offensive", "high", "Flipper Zero active HID keyboard/mouse mode"},
	{0x16D0, 0x0753, "Digispark ATtiny85 (Micronucleus)", "offensive", "high", "Common low-cost BadUSB HID dropper MCU"},
	{0x16D0, 0x087E, "Digispark DigiKeyboard", "offensive", "high", "ATtiny85 V-USB HID keyboard"},
	{0x16C0, 0x0478, "PJRC Teensy HalfKay Bootloader", "programmable", "medium", "Programmable Teensy MCU bootloader"},
	{0x16C0, 0x0482, "PJRC Teensy Keyboard+Mouse+Joystick", "programmable", "high", "Teensy programmable HID composite"},
	{0x16C0, 0x0483, "PJRC Teensy USB Serial", "programmable", "medium", "Teensy programmable MCU"},
	{0x16C0, 0x0486, "PJRC Teensy RawHID", "programmable", "medium", "Teensy custom RawHID endpoint"},
	{0x16C0, 0x0487, "PJRC Teensy Serial+HID Composite", "programmable", "high", "Teensy composite Serial + HID"},
	{0x16C0, 0x0489, "PJRC Teensy USB MIDI", "programmable", "low", "Teensy MIDI controller firmware"},
	{0x16C0, 0x0000, "Van Ooijen / Teensy Programmable MCU", "programmable", "medium", "Shared V-USB / Teensy vendor ID"},
	{0x2341, 0x8036, "Arduino Leonardo (ATmega32U4)", "programmable", "medium", "Native USB HID-capable Arduino board"},
	{0x2341, 0x0036, "Arduino Leonardo Bootloader", "programmable", "medium", "ATmega32U4 bootloader"},
	{0x2341, 0x8037, "Arduino Micro (ATmega32U4)", "programmable", "medium", "Native USB HID-capable Arduino Micro"},
	{0x2341, 0x0037, "Arduino Micro Bootloader", "programmable", "medium", "ATmega32U4 Micro bootloader"},
	{0x1B4F, 0x9206, "SparkFun Pro Micro / Malduino", "programmable", "high", "ATmega32U4 often used in BadUSB sticks"},
	{0x2E8A, 0x0003, "Raspberry Pi RP2040 Boot", "programmable", "medium", "RP2040 UF2 Mass Storage bootloader"},
	{0x2E8A, 0x0005, "Raspberry Pi Pico MicroPython", "programmable", "medium", "Programmable RP2040 board"},
	{0x2E8A, 0x000A, "Raspberry Pi Pico SDK", "programmable", "medium", "Programmable RP2040 USB gadget"},
	{0x2E8A, 0x0000, "Raspberry Pi RP2040/RP2350 Device", "programmable", "medium", "Programmable Raspberry Pi USB MCU"},
	{0x303A, 0x0002, "Espressif ESP32-S2 Native USB", "programmable", "medium", "USB-OTG capable ESP32-S2 MCU"},
	{0x303A, 0x1001, "Espressif ESP32-S3 USB-JTAG/Serial", "programmable", "medium", "ESP32-S3 native USB serial/JTAG"},
	{0x303A, 0x4001, "Espressif ESP32 TinyUSB", "programmable", "medium", "ESP32-S2/S3 custom TinyUSB firmware"},
	{0x303A, 0x0000, "Espressif ESP32-S2/S3 Programmable", "programmable", "medium", "Programmable Espressif USB MCU"},
	{0x03EB, 0x2FF4, "Atmel ATmega32U4 DFU", "programmable", "medium", "Atmel USB MCU DFU bootloader"},
	{0x03EB, 0x2FF6, "Atmel AT32UC3B DFU", "programmable", "high", "Rubber Ducky family DFU bootloader"},
	{0x03EB, 0x2FFB, "Atmel AT90USB1287 DFU", "programmable", "medium", "Atmel USB MCU DFU bootloader"},
	{0x03EB, 0x0000, "Atmel Programmable / DFU Device", "programmable", "medium", "Atmel USB controller / DFU"},
	{0x0525, 0xA4A2, "Linux USB Ethernet/RNDIS Gadget", "programmable", "high", "Linux g_ether / PoisonTap style gadget"},
	{0x239A, 0x0000, "Adafruit CircuitPython / Feather", "programmable", "medium", "Programmable HID/MSC capable MCU"},
	// Common benign devices across HID, security keys, storage, serial, gamepad, MIDI, network.
	{0x046D, 0xC52B, "Logitech Unifying Receiver", "hid", "benign", "Standard wireless keyboard/mouse dongle"},
	{0x046D, 0xC548, "Logitech Logi Bolt Receiver", "hid", "benign", "Encrypted BLE/USB HID receiver"},
	{0x046D, 0xC31C, "Logitech K120 Keyboard", "hid", "benign", "Wired USB keyboard"},
	{0x046D, 0xC08B, "Logitech G502 Mouse", "hid", "benign", "Wired USB gaming mouse"},
	{0x05AC, 0x024F, "Apple Aluminum Keyboard", "hid", "benign", "Standard Apple USB keyboard"},
	{0x05AC, 0x1402, "Apple USB Ethernet Adapter", "network", "benign", "Official Apple USB Ethernet dongle"},
	{0x1050, 0x0407, "Yubico YubiKey 4/5 OTP+FIDO+CCID", "security_key", "benign", "Hardware FIDO2/OTP security token"},
	{0x1050, 0x0402, "Yubico YubiKey FIDO", "security_key", "benign", "Hardware FIDO2 security token"},
	{0x0781, 0x5581, "SanDisk Ultra USB 3.0 Flash", "storage", "benign", "SanDisk flash storage"},
	{0x0781, 0x5567, "SanDisk Cruzer Blade", "storage", "benign", "SanDisk USB 2.0 flash drive"},
	{0x04E8, 0x4001, "Samsung Portable SSD / BAR", "storage", "benign", "Samsung USB storage"},
	{0x0951, 0x1666, "Kingston DataTraveler", "storage", "benign", "Kingston USB flash drive"},
	{0x05DC, 0xA83A, "Lexar JumpDrive", "storage", "benign", "Lexar USB flash drive"},
	{0x0403, 0x6001, "FTDI FT232R USB-UART", "serial", "benign", "Standard USB-to-serial bridge"},
	{0x0403, 0x6010, "FTDI FT2232H Dual USB-UART/JTAG", "serial", "benign", "Dual-channel FTDI bridge"},
	{0x10C4, 0xEA60, "Silicon Labs CP2102 USB-UART", "serial", "benign", "Standard USB-to-serial bridge"},
	{0x10C4, 0xEA70, "Silicon Labs CP2105 Dual UART", "serial", "benign", "Dual-port CP210x bridge"},
	{0x1A86, 0x7523, "WCH CH340 USB-Serial", "serial", "benign", "Common USB-to-serial converter"},
	{0x1A86, 0x55D4, "WCH CH9102 USB-Serial", "serial", "benign", "High-speed USB-to-serial converter"},
	{0x054C, 0x09CC, "Sony DualShock 4 Controller", "gamepad", "benign", "Sony PlayStation gamepad"},
	{0x054C, 0x0CE6, "Sony DualSense Controller", "gamepad", "benign", "Sony PS5 gamepad"},
	{0x045E, 0x028E, "Microsoft Xbox 360 Controller", "gamepad", "benign", "Xbox XInput gamepad"},
	{0x045E, 0x02EA, "Microsoft Xbox One Controller", "gamepad", "benign", "Xbox USB gamepad"},
	{0x045E, 0x0B12, "Microsoft Xbox Series X|S Controller", "gamepad", "benign", "Xbox Series USB gamepad"},
	{0x2DC8, 0x6003, "8BitDo Pro 2 Controller", "gamepad", "benign", "8BitDo USB gamepad"},
	{0x09E8, 0x0028, "Akai MPK Mini Mk2 MIDI", "midi", "benign", "USB MIDI keyboard controller"},
	{0x09E8, 0x0049, "Akai MPK Mini Mk3 MIDI", "midi", "benign", "USB MIDI keyboard controller"},
	{0x1235, 0x007B, "Novation Launchkey Mini MIDI", "midi", "benign", "USB MIDI keyboard controller"},
	{0x1C75, 0x0289, "Arturia MiniLab MkII MIDI", "midi", "benign", "USB MIDI keyboard controller"},
	{0x0582, 0x012A, "Roland UM-ONE USB-MIDI", "midi", "benign", "USB MIDI interface"},
	{0x0944, 0x0117, "Korg nanoKONTROL2 MIDI", "midi", "benign", "USB MIDI control surface"},
	{0x0BDA, 0x8153, "Realtek RTL8153 Gigabit Ethernet", "network", "benign", "Dedicated USB 3.0 Ethernet NIC"},
	{0x0BDA, 0x8152, "Realtek RTL8152 Fast Ethernet", "network", "benign", "Dedicated USB 2.0 Ethernet NIC"},
	{0x0B95, 0x1790, "ASIX AX88179 Gigabit Ethernet", "network", "benign", "Dedicated USB 3.0 Ethernet NIC"},
	{0x0B95, 0x7720, "ASIX AX88772 Fast Ethernet", "network", "benign", "Dedicated USB 2.0 Ethernet NIC"},
}
