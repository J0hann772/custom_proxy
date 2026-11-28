//go:build windows

package main

import (
	"encoding/binary"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32                  = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW       = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW        = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW         = modUser32.NewProc("DefWindowProcW")
	procGetMessageW            = modUser32.NewProc("GetMessageW")
	procTranslateMessage       = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW       = modUser32.NewProc("DispatchMessageW")
	procPostMessageW           = modUser32.NewProc("PostMessageW")
	procPostQuitMessage        = modUser32.NewProc("PostQuitMessage")
	procDestroyWindow          = modUser32.NewProc("DestroyWindow")
	procCreatePopupMenu        = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW            = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu         = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu            = modUser32.NewProc("DestroyMenu")
	procGetCursorPos           = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow    = modUser32.NewProc("SetForegroundWindow")
	procCreateIconFromResEx    = modUser32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon            = modUser32.NewProc("DestroyIcon")
	procLoadIconW              = modUser32.NewProc("LoadIconW")
	procShellNotifyIconW       = modShell32.NewProc("Shell_NotifyIconW")
	modKernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procGetModuleHandleW       = modKernel32.NewProc("GetModuleHandleW")
)

const (
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmApp         = 0x8000
	wmTrayEvent   = wmApp + 1
	wmLButtonUp   = 0x0202
	wmLButtonDbl  = 0x0203
	wmRButtonUp   = 0x0205
	wmContextMenu = 0x007B

	nimAdd    = 0x00000000
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmReturnCmd   = 0x0100
	tpmRightButton = 0x0002

	idiApplication = 32512
	lrDefaultColor = 0x00000000

	menuCmdShow = 1001
	menuCmdQuit = 1002
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type point struct {
	x int32
	y int32
}

type msg struct {
	hwnd    windows.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             windows.Handle
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            windows.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutOrVer    uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     windows.Handle
}

type TrayManager struct {
	mu      sync.Mutex
	hwnd    windows.Handle
	hIcon   windows.Handle
	ownIcon bool
	onShow  func()
	onQuit  func()
	closed  bool
}

func StartTray(iconBytes []byte, tooltip string, onShow, onQuit func()) *TrayManager {
	tm := &TrayManager{
		onShow: onShow,
		onQuit: onQuit,
	}
	go tm.run(iconBytes, tooltip)
	return tm
}

func (tm *TrayManager) Close() {
	tm.mu.Lock()
	if tm.closed {
		tm.mu.Unlock()
		return
	}
	tm.closed = true
	hwnd := tm.hwnd
	tm.mu.Unlock()

	if hwnd != 0 {
		nid := notifyIconDataW{
			cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
			hWnd:   hwnd,
			uID:    1,
		}
		procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		procPostMessageW.Call(uintptr(hwnd), wmDestroy, 0, 0)
	}
}

func (tm *TrayManager) run(iconBytes []byte, tooltip string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInstRaw, _, _ := procGetModuleHandleW.Call(0)
	hInst := windows.Handle(hInstRaw)

	className, _ := windows.UTF16PtrFromString("CustomProxyTrayWindow")
	wndProc := syscall.NewCallback(func(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
		switch message {
		case wmTrayEvent:
			switch uint32(lParam) {
			case wmLButtonDbl, wmLButtonUp:
				if tm.onShow != nil {
					go tm.onShow()
				}
			case wmRButtonUp, wmContextMenu:
				tm.showMenu(windows.Handle(hwnd))
			}
			return 0
		case wmCommand:
			switch uint32(wParam & 0xffff) {
			case menuCmdShow:
				if tm.onShow != nil {
					go tm.onShow()
				}
			case menuCmdQuit:
				if tm.onQuit != nil {
					go tm.onQuit()
				}
			}
			return 0
		case wmDestroy:
			procPostQuitMessage.Call(0)
			return 0
		}
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
		return r
	})

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		lpszClassName: className,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	winName, _ := windows.UTF16PtrFromString("CustomProxyTray")
	hwndRaw, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winName)),
		0, 0, 0, 0, 0,
		0, 0, uintptr(hInst), 0,
	)
	if hwndRaw == 0 {
		return
	}
	hwnd := windows.Handle(hwndRaw)

	hIcon, own := loadTrayIcon(iconBytes)

	tm.mu.Lock()
	tm.hwnd = hwnd
	tm.hIcon = hIcon
	tm.ownIcon = own
	tm.mu.Unlock()

	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayEvent,
		hIcon:            hIcon,
	}
	tipUTF16, _ := windows.UTF16FromString(tooltip)
	copy(nid.szTip[:], tipUTF16)
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	if own && hIcon != 0 {
		procDestroyIcon.Call(uintptr(hIcon))
	}
}

func (tm *TrayManager) showMenu(hwnd windows.Handle) {
	hMenuRaw, _, _ := procCreatePopupMenu.Call()
	if hMenuRaw == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenuRaw)

	openLabel, _ := windows.UTF16PtrFromString("Открыть CustomProxy")
	quitLabel, _ := windows.UTF16PtrFromString("Выход")

	procAppendMenuW.Call(hMenuRaw, mfString, menuCmdShow, uintptr(unsafe.Pointer(openLabel)))
	procAppendMenuW.Call(hMenuRaw, mfSeparator, 0, 0)
	procAppendMenuW.Call(hMenuRaw, mfString, menuCmdQuit, uintptr(unsafe.Pointer(quitLabel)))

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(uintptr(hwnd))

	cmd, _, _ := procTrackPopupMenu.Call(
		hMenuRaw,
		tpmReturnCmd|tpmRightButton,
		uintptr(pt.x),
		uintptr(pt.y),
		0,
		uintptr(hwnd),
		0,
	)
	switch uint32(cmd) {
	case menuCmdShow:
		if tm.onShow != nil {
			go tm.onShow()
		}
	case menuCmdQuit:
		if tm.onQuit != nil {
			go tm.onQuit()
		}
	}
}

func loadTrayIcon(icoBytes []byte) (windows.Handle, bool) {
	if h := createIconFromICO(icoBytes); h != 0 {
		return h, true
	}
	hRaw, _, _ := procLoadIconW.Call(0, idiApplication)
	return windows.Handle(hRaw), false
}

// createIconFromICO picks the best 16-32px entry from an .ico file and calls CreateIconFromResourceEx.
func createIconFromICO(ico []byte) windows.Handle {
	if len(ico) < 6 {
		return 0
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if count <= 0 || len(ico) < 6+count*16 {
		return 0
	}
	bestIdx := 0
	bestScore := -1
	for i := 0; i < count; i++ {
		off := 6 + i*16
		w := int(ico[off])
		if w == 0 {
			w = 256
		}
		score := 1000 - absInt(w-32)
		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}
	off := 6 + bestIdx*16
	dataSize := binary.LittleEndian.Uint32(ico[off+8 : off+12])
	dataOffset := binary.LittleEndian.Uint32(ico[off+12 : off+16])
	if int(dataOffset)+int(dataSize) > len(ico) || dataSize == 0 {
		return 0
	}
	slice := ico[dataOffset : dataOffset+dataSize]
	hRaw, _, _ := procCreateIconFromResEx.Call(
		uintptr(unsafe.Pointer(&slice[0])),
		uintptr(dataSize),
		1,          // fIcon = TRUE
		0x00030000, // version
		32, 32,
		lrDefaultColor,
	)
	return windows.Handle(hRaw)
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
