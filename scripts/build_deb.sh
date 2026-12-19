#!/usr/bin/env bash
set -euo pipefail

PKG="usb-studio"
VER="0.1.0"
REV="1"
ARCH="arm64"

echo "[1/5] Running tests..."
go test -race ./...

echo "[2/5] Ensuring screenshots and 256x256 icon exist..."
go run ./cmd/shots -out assets/screenshots -icon assets/images/usb-studio-icon.png

echo "[3/5] Cross-compiling ${ARCH} static binary (CGO_ENABLED=0)..."
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "dist/${PKG}" ./cmd/usb-studio

echo "[4/5] Staging Debian package (zero /etc/, zero postinst, non-root)..."
STAGE="$(mktemp -d)"
chmod 0755 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "${STAGE}/DEBIAN"
mkdir -p "${STAGE}/usr/share/APPLaunch/bin"
mkdir -p "${STAGE}/usr/share/APPLaunch/applications"
mkdir -p "${STAGE}/usr/share/APPLaunch/share/images"

install -m 0755 "dist/${PKG}" "${STAGE}/usr/share/APPLaunch/bin/${PKG}"
install -m 0644 "assets/images/usb-studio-icon.png" "${STAGE}/usr/share/APPLaunch/share/images/usb-studio-icon.png"

cat << 'EOF' > "${STAGE}/usr/share/APPLaunch/applications/usb-studio.desktop"
[Desktop Entry]
Type=Application
Name=USB Studio
Comment=USB-C OTG BadUSB X-Ray, HID/MIDI Sniffer, Cable/Flash Lab & 3-Model ML
Exec=/usr/share/APPLaunch/bin/usb-studio
Icon=/usr/share/APPLaunch/share/images/usb-studio-icon.png
Terminal=false
Sysplause=true
Categories=Utility;Development;
EOF
chmod 0644 "${STAGE}/usr/share/APPLaunch/applications/usb-studio.desktop"

cat << EOF > "${STAGE}/DEBIAN/control"
Package: ${PKG}
Version: ${VER}-${REV}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Zhenya <61760187+igenexxx@users.noreply.github.com>
Description: CardputerZero USB-C OTG BadUSB X-Ray, HID/MIDI Sniffer, Cable & Fake-Flash Lab (Pure Go)
 Non-root Linux USB-C OTG Security, HID/MIDI Sniffer, Cable Power & Storage Honesty Lab (v0.1.0)
 featuring real-time binary USB Descriptor Tree dissection and BadUSB/Rubber Ducky/RNDIS
 threat auditing (USBThreatGrade A-F), live external USB HID/Gamepad/RFID/MIDI sniffer with
 EVIOCGRAB HID Shield (strictly isolating CardputerZero internal keyboard), BQ27220 Data+Power
 vs Charge-Only cable and voltage-sag testing, read-only MBR/GPT/FAT32/exFAT/ext4 X-Ray with
 non-destructive free-space CRC32 fake-capacity flash verification (POSIX_FADV_DONTNEED),
 6 Guided Missions, 3 embedded INT8 .czml ML models (Domains 30-32: USBThreatNet-1D,
 HIDBurstNet-1D, USBPowerFlashAE, 13.6 KiB, 0 allocs), USBEventBus, and opt-in 24-tool MCP.
EOF

echo "[5/5] Building dist/${PKG}_${VER}-${REV}_${ARCH}.deb..."
dpkg-deb --root-owner-group --build "${STAGE}" "dist/${PKG}_${VER}-${REV}_${ARCH}.deb"
ls -lh "dist/${PKG}_${VER}-${REV}_${ARCH}.deb"
