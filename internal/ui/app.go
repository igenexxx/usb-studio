package ui

import (
	"context"
	"fmt"
	"time"

	"usb-studio/internal/fb"
	"usb-studio/internal/input"
	"usb-studio/internal/usbdrv"
	"usb-studio/internal/usbengine"
)

const (
	frameInterval = 50 * time.Millisecond
	toastTicks    = 40
)

// App coordinates the 320x170 CardputerZero USB Studio UI state machine and render loop.
type App struct {
	engine *usbengine.Engine
	canvas *fb.Canvas
	keys   input.Reader

	nav   navState
	views viewStates
	snap  usbengine.EngineSnapshot
	quit  bool
}

// NewApp creates the 320x170 USB Studio UI coordinator.
func NewApp(eng *usbengine.Engine, canvas *fb.Canvas, keys input.Reader) *App {
	a := &App{
		engine: eng,
		canvas: canvas,
		keys:   keys,
		nav:    navState{Tab: TabHome},
	}
	a.RefreshSnapshot()
	a.reloadWhitelist()
	a.reloadSaved()
	return a
}

// RefreshSnapshot pulls the latest thread-safe EngineSnapshot from usbengine.
func (a *App) RefreshSnapshot() {
	if a.engine == nil {
		return
	}
	a.snap = a.engine.Snapshot()
	a.nav.SimMode = a.snap.SimMode
}

// Snapshot returns the most recently cached EngineSnapshot.
func (a *App) Snapshot() usbengine.EngineSnapshot { return a.snap }

// Tab returns the currently active screen tab.
func (a *App) Tab() Tab { return a.nav.Tab }

// OpenHelp opens the context-aware Help modal on page 1 for the active tab.
func (a *App) OpenHelp() {
	a.nav.ActionOpen = false
	a.nav.ExitConfirm = false
	a.nav.HelpOpen = true
	a.nav.HelpPage = 0
}

// CloseHelp closes the Help modal.
func (a *App) CloseHelp() { a.nav.HelpOpen = false }

// HelpOpen reports whether the context-aware Help modal is currently visible.
func (a *App) HelpOpen() bool { return a.nav.HelpOpen }

// OpenActionSheet opens the context-aware Smart Action Sheet overlay.
func (a *App) OpenActionSheet() {
	a.nav.HelpOpen = false
	a.nav.ExitConfirm = false
	a.nav.ActionOpen = true
	a.nav.ActionCursor = 0
}

// CloseActionSheet closes the Smart Action Sheet overlay.
func (a *App) CloseActionSheet() { a.nav.ActionOpen = false }

// ActionSheetOpen reports whether the Smart Action Sheet overlay is visible.
func (a *App) ActionSheetOpen() bool { return a.nav.ActionOpen }

// SetToast displays a temporary semantic status pill at the top of the viewport.
func (a *App) SetToast(msg string, col uint16) {
	a.nav.ToastText = msg
	a.nav.ToastCol = col
	a.nav.ToastTicks = toastTicks
}

// ClearToast hides any active status toast immediately.
func (a *App) ClearToast() {
	a.nav.ToastText = ""
	a.nav.ToastTicks = 0
}

// Run runs the 20 FPS interactive render & key loop until ctx is canceled or user quits.
func (a *App) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ticker := time.NewTicker(frameInterval)
	defer ticker.Stop()

	var keyCh <-chan input.KeyAction
	if a.keys != nil {
		keyCh = a.keys.Events()
	}

	a.RefreshSnapshot()
	a.renderAndFlush()

	for !a.quit {
		select {
		case <-ctx.Done():
			return nil
		case act, ok := <-keyCh:
			if !ok {
				return nil
			}
			if a.HandleKey(act) {
				return nil
			}
			a.RefreshSnapshot()
			a.renderAndFlush()
		case <-ticker.C:
			a.onFrameTick()
			a.renderAndFlush()
		}
	}
	return nil
}

func (a *App) onFrameTick() {
	if a.nav.ToastTicks > 0 {
		a.nav.ToastTicks--
	}
	a.RefreshSnapshot()
}

func (a *App) renderAndFlush() {
	a.Render()
	if a.canvas != nil {
		_ = a.canvas.Flush()
	}
}

// SetTab switches the active screen tab and resets transient confirmation overlays.
func (a *App) SetTab(tab Tab) {
	if tab < 0 || tab >= tabCount {
		tab = TabHome
	}
	a.nav.ExitConfirm = false
	a.nav.ActionOpen = false
	a.nav.ActionCursor = 0
	a.views.storage.ConfirmProbe = false
	a.views.whitelist.ConfirmClear = false
	a.views.saved.ConfirmDel = false
	a.nav.Tab = tab
	a.onTabEntered(tab)
}

func (a *App) onTabEntered(tab Tab) {
	if a.engine == nil {
		return
	}
	switch tab {
	case TabStorage:
		if len(a.snap.Storage.Devices) == 0 {
			_, _ = a.engine.RefreshStorage(context.Background())
		}
	case TabWhitelist:
		a.reloadWhitelist()
	case TabSaved:
		a.reloadSaved()
	case TabTree:
		a.views.tree.Scroll = 0
	}
	a.RefreshSnapshot()
}

// CycleTab advances (+1) or retreats (-1) through the visible tabs for Simple/Expert mode.
func (a *App) CycleTab(dir int) {
	tabs := VisibleTabs(a.snap.Settings.ExpertMode)
	cur := 0
	for i, t := range tabs {
		if t == a.nav.Tab {
			cur = i
			break
		}
	}
	next := (cur + dir + len(tabs)) % len(tabs)
	a.SetTab(tabs[next])
}

// CycleSimScene steps through the 7 deterministic simulation scenes when SimMode is active.
func (a *App) CycleSimScene() {
	a.stepSimScene(1)
}

func (a *App) stepSimScene(dir int) {
	if a.engine == nil || !a.nav.SimMode {
		return
	}
	scenes := usbdrv.AllSimScenes()
	cur, _ := usbdrv.ParseSimScene(a.snap.SimScene)
	next := scenes[(int(cur)+dir+len(scenes))%len(scenes)]
	_ = a.engine.SetSimScene(next)
	a.RefreshSnapshot()
	a.SetToast(fmt.Sprintf("SIM Scene: %s", next.String()), fb.ColAmber)
}

// HandleKey routes one KeyAction and returns true when the user exits the app.
func (a *App) HandleKey(act input.KeyAction) bool {
	if act == input.KeyQuit {
		a.quit = true
		return true
	}
	if a.nav.HelpOpen {
		a.handleHelpKey(act)
		return false
	}
	if act == input.KeyH {
		a.OpenHelp()
		return false
	}
	if a.nav.ActionOpen {
		a.handleActionSheetKey(act)
		return a.quit
	}
	if a.nav.ExitConfirm {
		return a.handleExitConfirmKey(act)
	}
	if a.handleGlobalKey(act) {
		return false
	}
	a.dispatchTabKey(act)
	return a.quit
}

func (a *App) handleExitConfirmKey(act input.KeyAction) bool {
	if act == input.KeyEnter || act == input.KeyBack {
		a.quit = true
		return true
	}
	a.nav.ExitConfirm = false
	return false
}

func (a *App) handleGlobalKey(act input.KeyAction) bool {
	switch act {
	case input.KeyR:
		if a.nav.SimMode {
			a.CycleSimScene()
			return true
		}
	case input.KeyTab:
		a.CycleTab(1)
		return true
	case input.KeyBack:
		a.handleBackKey()
		return true
	}
	return false
}

func (a *App) handleBackKey() {
	switch a.nav.Tab {
	case TabStorage:
		if a.views.storage.ConfirmProbe {
			a.views.storage.ConfirmProbe = false
			return
		}
	case TabWhitelist:
		if a.views.whitelist.ConfirmClear {
			a.views.whitelist.ConfirmClear = false
			return
		}
	case TabSaved:
		if a.views.saved.ConfirmDel {
			a.views.saved.ConfirmDel = false
			return
		}
		if a.views.saved.Viewing {
			a.views.saved.Viewing = false
			return
		}
	case TabHome:
		a.nav.ExitConfirm = true
		return
	}
	a.SetTab(TabHome)
}

func (a *App) dispatchTabKey(act input.KeyAction) {
	handlers := [tabCount]func(input.KeyAction){
		TabHome: a.handleHomeKey, TabMissions: a.handleMissionsKey, TabRadar: a.handleRadarKey,
		TabHID: a.handleHIDKey, TabPower: a.handlePowerKey, TabStorage: a.handleStorageKey,
		TabSettings: a.handleSettingsKey, TabTree: a.handleTreeKey, TabMIDI: a.handleMIDIKey,
		TabWhitelist: a.handleWhitelistKey, TabSaved: a.handleSavedKey, TabAI: a.handleAIKey,
	}
	if a.nav.Tab >= 0 && a.nav.Tab < tabCount && handlers[a.nav.Tab] != nil {
		handlers[a.nav.Tab](act)
	}
}

// Render paints the active 320x170 screen and overlays onto the injected Canvas.
func (a *App) Render() {
	c := a.canvas
	if c == nil {
		return
	}
	c.Clear(fb.ColBg)
	a.drawHeader(c)
	a.drawActiveTab(c)
	if a.nav.ActionOpen {
		a.drawActionSheet(c)
	}
	if a.nav.ExitConfirm {
		drawConfirmBanner(c, "Exit USB Studio? [Enter/Esc=YES]")
	}
	a.drawToast(c)
	if a.nav.HelpOpen {
		a.drawHelpModal(c)
	}
}

func (a *App) drawActiveTab(c *fb.Canvas) {
	drawers := [tabCount]func(*fb.Canvas){
		TabHome: a.drawHome, TabMissions: a.drawMissions, TabRadar: a.drawRadar,
		TabHID: a.drawHID, TabPower: a.drawPower, TabStorage: a.drawStorage,
		TabSettings: a.drawSettings, TabTree: a.drawTree, TabMIDI: a.drawMIDI,
		TabWhitelist: a.drawWhitelist, TabSaved: a.drawSaved, TabAI: a.drawAI,
	}
	if a.nav.Tab >= 0 && a.nav.Tab < tabCount && drawers[a.nav.Tab] != nil {
		drawers[a.nav.Tab](c)
	}
}
