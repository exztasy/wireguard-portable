//go:build windows

package desktop

import (
	"context"
	"fmt"
	"image/color"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"

	"github.com/exztasy/wireguard-portable/internal/platform"
	"github.com/exztasy/wireguard-portable/internal/store"
	"github.com/exztasy/wireguard-portable/internal/tunnel"
)

const (
	windowClassName = "WireGuardPortableMainWindow"
	windowTitle     = "WireGuard Portable"
	singleInstMutex = "Local\\WireGuardPortable_SingleInstance_v1"

	wmApp        = 0x8000
	wmTrayIcon   = wmApp + 1
	wmShowWakeup = wmApp + 2
	wmSyncTray   = wmApp + 3
	wmForceQuit  = wmApp + 4

	wmCreate        = 0x0001
	wmDestroy       = 0x0002
	wmMove          = 0x0003
	wmSize          = 0x0005
	wmActivate      = 0x0006
	wmClose         = 0x0010
	wmQueryEndSess  = 0x0011
	wmEndSession    = 0x0016
	wmGetMinMaxInfo = 0x0024
	wmCommand       = 0x0111
	wmMoving        = 0x0216
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmNull          = 0x0000

	wsOverlappedWindow = 0x00CF0000
	wsVisible          = 0x10000000
	swHide             = 0
	swShow             = 5
	swRestore          = 9

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002
	nifMsg    = 0x00000001
	nifIcon   = 0x00000002
	nifTip    = 0x00000004

	mfString    = 0x00000000
	mfGrayed    = 0x00000001
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800
	tpmLeft     = 0x0000
	tpmBottom   = 0x0020
	tpmRightBtn = 0x0002

	cfUnicodeText = 13
	gmemMoveable  = 0x0002

	cmdOpenWindow    = 1001
	cmdDisconnect    = 1002
	cmdCopyMoonlight = 1003
	cmdQuit          = 1004
	cmdProfileBase   = 2000
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")

	procRegisterClassExW         = user32.NewProc("RegisterClassExW")
	procCreateWindowExW          = user32.NewProc("CreateWindowExW")
	procDefWindowProcW           = user32.NewProc("DefWindowProcW")
	procDestroyWindow            = user32.NewProc("DestroyWindow")
	procShowWindow               = user32.NewProc("ShowWindow")
	procSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	procFindWindowW              = user32.NewProc("FindWindowW")
	procGetMessageW              = user32.NewProc("GetMessageW")
	procTranslateMessage         = user32.NewProc("TranslateMessage")
	procDispatchMessageW         = user32.NewProc("DispatchMessageW")
	procPostQuitMessage          = user32.NewProc("PostQuitMessage")
	procPostMessageW             = user32.NewProc("PostMessageW")
	procGetSystemMetrics         = user32.NewProc("GetSystemMetrics")
	procGetCursorPos             = user32.NewProc("GetCursorPos")
	procCreatePopupMenu          = user32.NewProc("CreatePopupMenu")
	procAppendMenuW              = user32.NewProc("AppendMenuW")
	procTrackPopupMenu           = user32.NewProc("TrackPopupMenu")
	procDestroyMenu              = user32.NewProc("DestroyMenu")
	procSetMenuDefaultItem       = user32.NewProc("SetMenuDefaultItem")
	procCreateIconFromResourceEx = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon              = user32.NewProc("DestroyIcon")
	procSetDpiAwarenessContext   = user32.NewProc("SetProcessDpiAwarenessContext")
	procOpenClipboard            = user32.NewProc("OpenClipboard")
	procEmptyClipboard           = user32.NewProc("EmptyClipboard")
	procSetClipboardData         = user32.NewProc("SetClipboardData")
	procCloseClipboard           = user32.NewProc("CloseClipboard")
	procShellNotifyIconW         = shell32.NewProc("Shell_NotifyIconW")
	procGlobalAlloc              = kernel32.NewProc("GlobalAlloc")
	procGlobalLock               = kernel32.NewProc("GlobalLock")
	procGlobalUnlock             = kernel32.NewProc("GlobalUnlock")
	procDwmSetWindowAttribute    = dwmapi.NewProc("DwmSetWindowAttribute")
	procCreateSolidBrush         = gdi32.NewProc("CreateSolidBrush")
)

type point struct {
	X, Y int32
}

type msgStruct struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type minMaxInfo struct {
	PtReserved     point
	PtMaxSize      point
	PtMaxPosition  point
	PtMinTrackSize point
	PtMaxTrackSize point
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

// Config configures the native desktop GUI window and system tray.
type Config struct {
	URL            string
	DataDir        string
	StartMinimized bool
	Debug          bool
	Store          *store.Store
	Manager        *tunnel.Manager
}

// App manages the native Win32 window, Edge WebView2 instance, and system tray.
type App struct {
	cfg     Config
	hwnd    uintptr
	webview *edge.Chromium
	mutex   windows.Handle

	iconIdle       uintptr
	iconConnecting uintptr
	iconConnected  uintptr

	mu           sync.Mutex
	trayProfiles []store.Profile
	quitting     bool
}

var (
	activeAppMu sync.RWMutex
	activeApp   *App
)

// InstanceLock holds the OS single-instance mutex handle.
type InstanceLock struct {
	handle windows.Handle
}

// ActivateExistingInstance checks if another instance is running; if so, wakes its window and returns true.
func ActivateExistingInstance() (InstanceLock, bool) {
	namePtr, _ := windows.UTF16PtrFromString(singleInstMutex)
	h, err := windows.CreateMutex(nil, false, namePtr)
	if err == windows.ERROR_ALREADY_EXISTS {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		clsPtr, _ := windows.UTF16PtrFromString(windowClassName)
		existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(clsPtr)), 0)
		if existing != 0 {
			_, _, _ = procPostMessageW.Call(existing, wmShowWakeup, 0, 0)
		}
		return InstanceLock{}, true
	}
	return InstanceLock{handle: h}, false
}

// Run starts the native Windows desktop GUI and Win32 message loop until the user quits.
func Run(cfg Config, lock InstanceLock) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
	if procSetDpiAwarenessContext.Find() == nil {
		neg4 := ^uintptr(3)
		_, _, _ = procSetDpiAwarenessContext.Call(neg4)
	}

	app := &App{
		cfg:   cfg,
		mutex: lock.handle,
	}
	activeAppMu.Lock()
	activeApp = app
	activeAppMu.Unlock()
	defer func() {
		activeAppMu.Lock()
		activeApp = nil
		activeAppMu.Unlock()
		if app.mutex != 0 {
			_ = windows.CloseHandle(app.mutex)
		}
	}()

	// Create crisp dynamic status icons in memory
	app.iconIdle = makeStatusIcon(
		color.RGBA{R: 100, G: 116, B: 139, A: 255}, // Slate
		color.RGBA{R: 148, G: 163, B: 184, A: 255},
	)
	app.iconConnecting = makeStatusIcon(
		color.RGBA{R: 245, G: 158, B: 11, A: 255}, // Amber
		color.RGBA{R: 251, G: 191, B: 36, A: 255},
	)
	app.iconConnected = makeStatusIcon(
		color.RGBA{R: 16, G: 185, B: 129, A: 255}, // Emerald
		color.RGBA{R: 52, G: 211, B: 153, A: 255},
	)
	defer func() {
		for _, ic := range []uintptr{app.iconIdle, app.iconConnecting, app.iconConnected} {
			if ic != 0 {
				_, _, _ = procDestroyIcon.Call(ic)
			}
		}
	}()

	var hInstance windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &hInstance)

	clsPtr, _ := windows.UTF16PtrFromString(windowClassName)
	titlePtr, _ := windows.UTF16PtrFromString(windowTitle)
	// Dark graphite background brush (#0B0F14 -> BGR 0x00140F0B) prevents white flash on launch
	darkBrush, _, _ := procCreateSolidBrush.Call(0x00140F0B)

	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   syscall.NewCallback(wndProc),
		HInstance:     hInstance,
		HIcon:         app.iconIdle,
		HIconSm:       app.iconIdle,
		HbrBackground: darkBrush,
		LpszClassName: clsPtr,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	const winW, winH = 1080, 720
	screenW, _, _ := procGetSystemMetrics.Call(0) // SM_CXSCREEN
	screenH, _, _ := procGetSystemMetrics.Call(1) // SM_CYSCREEN
	posX := (int(screenW) - winW) / 2
	posY := (int(screenH) - winH) / 2
	if posX < 0 {
		posX = 80
	}
	if posY < 0 {
		posY = 60
	}

	style := uintptr(wsOverlappedWindow)
	if !cfg.StartMinimized {
		style |= wsVisible
	}

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		style,
		uintptr(posX),
		uintptr(posY),
		winW,
		winH,
		0,
		0,
		uintptr(hInstance),
		0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %w", err)
	}
	app.hwnd = hwnd

	// Enable immersive dark titlebar on Windows 10/11
	enableDarkTitleBar(hwnd)

	// Install System Tray icon immediately
	app.addTrayIcon()
	defer app.removeTrayIcon()

	// Subscribe to tunnel status updates so tray icon & tooltip update live
	unsub := cfg.Manager.SubscribeStatus(func(_ tunnel.StatusSnapshot) {
		if app.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(app.hwnd, wmSyncTray, 0, 0)
		}
	})
	defer unsub()

	// Embed Microsoft Edge WebView2 (pure Go, zero CGO).
	// Use separate user-data directories for standard vs elevated processes so Medium-integrity
	// and High-integrity Edge WebView2 child processes never collide on file locks or ACLs.
	wvSubdir := "webview2"
	if platform.IsElevated() {
		wvSubdir = "webview2-admin"
	}
	chromium := edge.NewChromium()
	chromium.DataPath = filepath.Join(cfg.DataDir, wvSubdir)
	chromium.SetPermission(edge.CoreWebView2PermissionKindClipboardRead, edge.CoreWebView2PermissionStateAllow)
	if chromium.Embed(hwnd) {
		app.webview = chromium
		if settings, err := chromium.GetSettings(); err == nil {
			_ = settings.PutAreDefaultContextMenusEnabled(cfg.Debug)
			_ = settings.PutAreDevToolsEnabled(cfg.Debug)
		}
		chromium.Resize()
		chromium.Navigate(cfg.URL)
	} else {
		// Graceful fallback if Edge WebView2 Runtime is missing on an older Windows 10 install
		cfg.Manager.Logs().Add("warn", "Edge WebView2 Runtime not detected; opening UI in default browser while System Tray runs.")
		_, _, _ = procShowWindow.Call(hwnd, swHide)
		_ = platform.OpenBrowser(cfg.URL)
	}

	// Main Win32 message loop
	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	return nil
}

// ReleaseInstanceLock releases the single-instance mutex early (e.g., right before UAC relaunch)
// so the newly elevated child instance never collides with ERROR_ALREADY_EXISTS.
func ReleaseInstanceLock() {
	activeAppMu.RLock()
	app := activeApp
	activeAppMu.RUnlock()
	if app == nil {
		return
	}
	app.mu.Lock()
	if app.mutex != 0 {
		_ = windows.CloseHandle(app.mutex)
		app.mutex = 0
	}
	app.mu.Unlock()
}

// RequestQuit triggers a clean shutdown of the desktop message loop from any goroutine.
func RequestQuit() {
	activeAppMu.RLock()
	app := activeApp
	activeAppMu.RUnlock()
	if app != nil && app.hwnd != 0 {
		_, _, _ = procPostMessageW.Call(app.hwnd, wmForceQuit, 0, 0)
	}
}

func wndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	activeAppMu.RLock()
	app := activeApp
	activeAppMu.RUnlock()

	if app == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
		return r
	}

	switch msg {
	case wmSize:
		if app.webview != nil {
			app.webview.Resize()
		}
		return 0

	case wmMove, wmMoving:
		if app.webview != nil {
			_ = app.webview.NotifyParentWindowPositionChanged()
		}
		return 0

	case wmActivate:
		if wParam != 0 && app.webview != nil {
			app.webview.Focus()
		}
		return 0

	case wmGetMinMaxInfo:
		mmi := (*minMaxInfo)(unsafe.Pointer(lParam))
		mmi.PtMinTrackSize = point{X: 860, Y: 580}
		return 0

	case wmClose:
		app.mu.Lock()
		quitting := app.quitting
		app.mu.Unlock()
		if !quitting && app.cfg.Store.LoadSettings().MinimizeToTray {
			_, _, _ = procShowWindow.Call(hwnd, swHide)
			return 0
		}
		app.shutdownAndDestroy()
		return 0

	case wmForceQuit:
		app.shutdownAndDestroy()
		return 0

	case wmQueryEndSess:
		return 1

	case wmEndSession:
		if wParam != 0 {
			_ = app.cfg.Manager.Disconnect()
			app.removeTrayIcon()
		}
		return 0

	case wmShowWakeup:
		app.showWindow()
		return 0

	case wmSyncTray:
		app.updateTrayIcon()
		return 0

	case wmTrayIcon:
		switch lParam {
		case wmLButtonUp, wmLButtonDblClk:
			app.showWindow()
		case wmRButtonUp:
			app.showTrayMenu()
		}
		return 0

	case wmCommand:
		cmdID := uint32(wParam & 0xFFFF)
		app.handleTrayCommand(cmdID)
		return 0

	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}

func (a *App) showWindow() {
	if a.webview == nil {
		_ = platform.OpenBrowser(a.cfg.URL)
		return
	}
	_, _, _ = procShowWindow.Call(a.hwnd, swRestore)
	_, _, _ = procShowWindow.Call(a.hwnd, swShow)
	_, _, _ = procSetForegroundWindow.Call(a.hwnd)
	a.webview.Resize()
	a.webview.Focus()
}

func (a *App) shutdownAndDestroy() {
	a.mu.Lock()
	if a.quitting {
		a.mu.Unlock()
		return
	}
	a.quitting = true
	a.mu.Unlock()

	_ = a.cfg.Manager.Disconnect()
	a.removeTrayIcon()
	_, _, _ = procDestroyWindow.Call(a.hwnd)
}

func (a *App) addTrayIcon() {
	nid := a.buildNID()
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func (a *App) updateTrayIcon() {
	nid := a.buildNID()
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (a *App) removeTrayIcon() {
	nid := notifyIconDataW{
		CbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:   a.hwnd,
		UID:    1,
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (a *App) buildNID() notifyIconDataW {
	st := a.cfg.Manager.Status()
	icon := a.iconIdle
	tip := "WireGuard Portable — Disconnected"

	switch st.State {
	case tunnel.StateConnected:
		icon = a.iconConnected
		tip = fmt.Sprintf("WireGuard Portable — Connected (%s)", st.ProfileName)
		if st.MoonlightAddress != "" {
			tip += fmt.Sprintf(" | Moonlight: %s", st.MoonlightAddress)
		}
	case tunnel.StateConnecting, tunnel.StateDisconnecting:
		icon = a.iconConnecting
		tip = fmt.Sprintf("WireGuard Portable — %s...", st.State)
	}

	nid := notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:             a.hwnd,
		UID:              1,
		UFlags:           nifMsg | nifIcon | nifTip,
		UCallbackMessage: wmTrayIcon,
		HIcon:            icon,
	}
	utf16Tip, _ := windows.UTF16FromString(tip)
	copy(nid.SzTip[:len(nid.SzTip)-1], utf16Tip)
	return nid
}

func (a *App) showTrayMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	st := a.cfg.Manager.Status()
	statusLabel := "Disconnected"
	if st.State == tunnel.StateConnected {
		statusLabel = fmt.Sprintf("Connected: %s (%s)", st.ProfileName, st.Mode)
	} else if st.State == tunnel.StateConnecting {
		statusLabel = fmt.Sprintf("Connecting: %s...", st.ProfileName)
	}

	appendMenuItem(hMenu, mfString|mfGrayed, 0, statusLabel)
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdOpenWindow, "Open WireGuard Portable")
	_, _, _ = procSetMenuDefaultItem.Call(hMenu, cmdOpenWindow, 0)

	if st.State == tunnel.StateConnected {
		appendMenuItem(hMenu, mfString, cmdDisconnect, "Disconnect")
		if st.MoonlightAddress != "" {
			appendMenuItem(hMenu, mfString, cmdCopyMoonlight, fmt.Sprintf("Copy Moonlight Host (%s)", st.MoonlightAddress))
		}
	}

	profiles, _ := a.cfg.Store.ListProfiles()
	a.mu.Lock()
	a.trayProfiles = profiles
	a.mu.Unlock()

	if len(profiles) > 0 {
		appendMenuItem(hMenu, mfSeparator, 0, "")
		for i, p := range profiles {
			if i >= 20 {
				break
			}
			flags := uintptr(mfString)
			if st.State == tunnel.StateConnected && st.ProfileID == p.ID {
				flags |= mfChecked
			}
			appendMenuItem(hMenu, flags, uintptr(cmdProfileBase+i), fmt.Sprintf("Connect: %s", p.Name))
		}
	}

	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdQuit, "Quit")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(a.hwnd)
	_, _, _ = procTrackPopupMenu.Call(
		hMenu,
		tpmLeft|tpmBottom|tpmRightBtn,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		a.hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(a.hwnd, wmNull, 0, 0)
}

func (a *App) handleTrayCommand(cmdID uint32) {
	switch {
	case cmdID == cmdOpenWindow:
		a.showWindow()
	case cmdID == cmdDisconnect:
		go func() { _ = a.cfg.Manager.Disconnect() }()
	case cmdID == cmdCopyMoonlight:
		if addr := a.cfg.Manager.Status().MoonlightAddress; addr != "" {
			setClipboardText(addr)
		}
	case cmdID == cmdQuit:
		a.shutdownAndDestroy()
	case cmdID >= cmdProfileBase:
		idx := int(cmdID - cmdProfileBase)
		a.mu.Lock()
		var target store.Profile
		valid := idx >= 0 && idx < len(a.trayProfiles)
		if valid {
			target = a.trayProfiles[idx]
		}
		a.mu.Unlock()
		if valid {
			go func(p store.Profile) {
				_, _ = a.cfg.Manager.Connect(context.Background(), p.ID, p.Mode)
			}(target)
		}
	}
}

func appendMenuItem(hMenu, flags, id uintptr, label string) {
	var ptr uintptr
	if label != "" {
		u16, _ := windows.UTF16PtrFromString(label)
		ptr = uintptr(unsafe.Pointer(u16))
	}
	_, _, _ = procAppendMenuW.Call(hMenu, flags, id, ptr)
}

func enableDarkTitleBar(hwnd uintptr) {
	if procDwmSetWindowAttribute.Find() != nil {
		return
	}
	var useDark uint32 = 1
	// Attribute 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 2004+ / Win11)
	r, _, _ := procDwmSetWindowAttribute.Call(hwnd, 20, uintptr(unsafe.Pointer(&useDark)), unsafe.Sizeof(useDark))
	if r != 0 {
		// Fallback attribute 19 for older Win10 1903/1909 builds
		_, _, _ = procDwmSetWindowAttribute.Call(hwnd, 19, uintptr(unsafe.Pointer(&useDark)), unsafe.Sizeof(useDark))
	}
}

func setClipboardText(text string) {
	u16, err := windows.UTF16FromString(text)
	if err != nil {
		return
	}
	byteLen := uintptr(len(u16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(u16))
	copy(dst, u16)
	_, _, _ = procGlobalUnlock.Call(hMem)

	if ok, _, _ := procOpenClipboard.Call(0); ok != 0 {
		_, _, _ = procEmptyClipboard.Call()
		_, _, _ = procSetClipboardData.Call(cfUnicodeText, hMem)
		_, _, _ = procCloseClipboard.Call()
	}
}
