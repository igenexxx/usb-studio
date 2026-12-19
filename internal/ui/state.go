package ui

import (
	"strings"

	"usb-studio/internal/usbstore"
)

// Tab identifies one of the 12 usb-studio screens (7 Simple + 5 Expert).
type Tab int

const (
	TabHome Tab = iota
	TabMissions
	TabRadar
	TabHID
	TabPower
	TabStorage
	TabSettings
	TabTree
	TabMIDI
	TabWhitelist
	TabSaved
	TabAI
	tabCount
)

var (
	simpleTabs = []Tab{
		TabHome, TabMissions, TabRadar, TabHID, TabPower, TabStorage, TabSettings,
	}
	expertTabs = []Tab{
		TabHome, TabMissions, TabRadar, TabHID, TabPower, TabStorage, TabSettings,
		TabTree, TabMIDI, TabWhitelist, TabSaved, TabAI,
	}
	tabTitles = [tabCount]string{
		TabHome:      "USB STUDIO",
		TabMissions:  "MISSIONS",
		TabRadar:     "USB RADAR",
		TabHID:       "HID SNIFFER",
		TabPower:     "POWER & CBL",
		TabStorage:   "FLASH X-RAY",
		TabSettings:  "SETTINGS",
		TabTree:      "DESC TREE",
		TabMIDI:      "MIDI & SER",
		TabWhitelist: "KNOWN USB",
		TabSaved:     "SAVED",
		TabAI:        "AI ADVISOR",
	}
)

// VisibleTabs returns the ordered tab list for Simple (7 tabs) or Expert (12 tabs) mode.
func VisibleTabs(expert bool) []Tab {
	if expert {
		return expertTabs
	}
	return simpleTabs
}

// Title returns the concise English LCD header title for t.
func (t Tab) Title() string {
	if t >= 0 && t < tabCount {
		return tabTitles[t]
	}
	return "USB STUDIO"
}

// TabFromName resolves an advisor/tool target tab slug into a Tab value.
func TabFromName(name string) (Tab, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "home":
		return TabHome, true
	case "missions":
		return TabMissions, true
	case "radar", "topology":
		return TabRadar, true
	case "hid":
		return TabHID, true
	case "power":
		return TabPower, true
	case "storage", "flash":
		return TabStorage, true
	case "settings":
		return TabSettings, true
	case "tree", "descriptors":
		return TabTree, true
	case "midi", "serial":
		return TabMIDI, true
	case "whitelist", "known":
		return TabWhitelist, true
	case "saved", "reports":
		return TabSaved, true
	case "ai", "advisor":
		return TabAI, true
	default:
		return TabHome, false
	}
}

type navState struct {
	Tab          Tab
	SimMode      bool
	HelpOpen     bool
	HelpPage     int
	ActionOpen   bool
	ActionCursor int
	ExitConfirm  bool
	ToastText    string
	ToastCol     uint16
	ToastTicks   int
}

type missionUIState struct {
	Cursor int
}

type radarUIState struct {
	Cursor int
	Scroll int
}

const (
	hidFilterAll = 0
	hidFilterKey = 1
	hidFilterPad = 2
)

type hidUIState struct {
	FilterMode int
	Scroll     int
}

type storageUIState struct {
	ConfirmProbe bool
}

type treeUIState struct {
	DeviceIdx int
	Scroll    int
}

type whitelistUIState struct {
	Cursor       int
	ConfirmClear bool
	Entries      []usbstore.TrustedUSBDevice
}

type savedUIState struct {
	Cursor     int
	Viewing    bool
	ConfirmDel bool
	Files      []usbstore.FileEntry
	ViewRec    *usbstore.CaptureRecord
}

type aiUIState struct {
	Cursor int
}

type settingsUIState struct {
	Cursor int
}

type actionItem struct {
	Label string
	Hint  string
	Col   uint16
	Run   func()
}

type viewStates struct {
	mission   missionUIState
	radar     radarUIState
	hid       hidUIState
	storage   storageUIState
	tree      treeUIState
	whitelist whitelistUIState
	saved     savedUIState
	ai        aiUIState
	set       settingsUIState
}
