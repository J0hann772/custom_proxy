//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const pipeName = `\\.\pipe\custom-proxy`

var (
	modShell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = modShell32.NewProc("ShellExecuteExW")
	procEnumWindows     = modUser32.NewProc("EnumWindows")
	procGetWindowThread = modUser32.NewProc("GetWindowThreadProcessId")
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIconOrMon   uintptr
	hProcess     windows.Handle
}

type App struct {
	ctx            context.Context
	seq            atomic.Uint64
	startMinimized bool
	allowQuit      atomic.Bool
	tray           *TrayManager
}

func NewApp(startMinimized bool) *App {
	return &App{startMinimized: startMinimized}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.tray = StartTray(
		trayIconBytes,
		"CustomProxy",
		a.showWindow,
		a.quitFromTray,
	)
	if a.startMinimized {
		runtime.WindowHide(ctx)
	}
}

func (a *App) beforeClose(ctx context.Context) bool {
	if a.allowQuit.Load() {
		return false
	}
	runtime.WindowHide(ctx)
	return true
}

func (a *App) shutdown(_ context.Context) {
	if a.tray != nil {
		a.tray.Close()
	}
}

func (a *App) showWindow() {
	if a.ctx == nil {
		return
	}
	runtime.WindowUnminimise(a.ctx)
	runtime.WindowShow(a.ctx)
}

func (a *App) quitFromTray() {
	a.allowQuit.Store(true)
	// Stop active routing and exit the background service cleanly if it is running.
	_, _ = a.callService("shutdown_service", nil)
	if a.tray != nil {
		a.tray.Close()
	}
	if a.ctx != nil {
		runtime.Quit(a.ctx)
	}
}

type ipcRequest struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type ipcResponse struct {
	ID     string          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

func (a *App) callService(method string, params any) (json.RawMessage, error) {
	timeout := 3 * time.Second
	conn, err := winio.DialPipe(pipeName, &timeout)
	if err != nil {
		return nil, fmt.Errorf("SERVICE_OFFLINE: %w", err)
	}
	defer conn.Close()

	var rawParams json.RawMessage
	if params != nil {
		rawParams, err = json.Marshal(params)
		if err != nil {
			return nil, err
		}
	}

	req := ipcRequest{
		ID:     fmt.Sprintf("%d", a.seq.Add(1)),
		Method: method,
		Params: rawParams,
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	if !scanner.Scan() {
		if scanner.Err() != nil {
			return nil, scanner.Err()
		}
		return nil, errors.New("пустой ответ от службы")
	}

	var resp ipcResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	return resp.Result, nil
}

func (a *App) ServiceCall(method string, paramsJSON string) (string, error) {
	var raw any
	if paramsJSON != "" {
		var m any
		if err := json.Unmarshal([]byte(paramsJSON), &m); err != nil {
			return "", err
		}
		raw = m
	}
	res, err := a.callService(method, raw)
	if err != nil {
		return "", err
	}
	return string(res), nil
}

// EnsureServiceRunning elevates the current single binary once via UAC to install and start CustomProxySvc.
func (a *App) EnsureServiceRunning() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString("--install-and-start")

	const seeMaskNoCloseProcess = 0x00000040
	sei := shellExecuteInfo{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfo{})),
		fMask:        seeMaskNoCloseProcess,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: params,
		nShow:        0, // SW_HIDE
	}
	r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r1 == 0 {
		return fmt.Errorf("отменено или ошибка запуска UAC: %w", callErr)
	}
	if sei.hProcess != 0 {
		defer windows.CloseHandle(sei.hProcess)
		_, _ = windows.WaitForSingleObject(sei.hProcess, 25000)
		var exitCode uint32
		if err := windows.GetExitCodeProcess(sei.hProcess, &exitCode); err == nil && exitCode != 0 {
			return fmt.Errorf("ошибка запуска службы (код %d)", exitCode)
		}
	}
	return nil
}

func (a *App) PickExecutableFile() (string, error) {
	if a.ctx == nil {
		return "", errors.New("app context not ready")
	}
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Выберите исполняемый файл (.exe)",
		Filters: []runtime.FileFilter{
			{DisplayName: "Программы (*.exe)", Pattern: "*.exe"},
			{DisplayName: "Все файлы (*.*)", Pattern: "*.*"},
		},
	})
}

func (a *App) PickDirectory() (string, error) {
	if a.ctx == nil {
		return "", errors.New("app context not ready")
	}
	return runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Выберите папку приложения",
	})
}

func (a *App) OpenURL(rawURL string) {
	if a.ctx == nil {
		return
	}
	if strings.HasPrefix(rawURL, "https://") {
		runtime.BrowserOpenURL(a.ctx, rawURL)
	}
}

const runRegKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
const runRegValue = "CustomProxy"

// GetWindowsAutostart reports whether CustomProxy is registered in HKCU Run.
func (a *App) GetWindowsAutostart() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(runRegValue)
	return err == nil && val != ""
}

// SetWindowsAutostart adds or removes CustomProxy from HKCU Run (starts minimized on login).
func (a *App) SetWindowsAutostart(enabled bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runRegKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enabled {
		err := k.DeleteValue(runRegValue)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue(runRegValue, fmt.Sprintf(`"%s" --minimized`, exe))
}

// RestartApp gracefully closes and terminates the target app's running processes, then relaunches it
// in the current user's desktop session so all new sockets route cleanly through the proxy.
func (a *App) RestartApp(exePath string, killPIDs []uint32) error {
	cleanExe := filepath.Clean(strings.TrimSpace(exePath))
	if cleanExe == "" {
		return errors.New("не указан путь к приложению")
	}
	if _, err := os.Stat(cleanExe); err != nil {
		return fmt.Errorf("файл не найден: %w", err)
	}

	selfPID := uint32(os.Getpid())
	targetPIDs := make(map[uint32]struct{}, len(killPIDs))
	for _, pid := range killPIDs {
		if pid != 0 && pid != 4 && pid != selfPID {
			targetPIDs[pid] = struct{}{}
		}
	}

	// Ask top-level windows owned by target PIDs to close gracefully first.
	const wmCloseMsg = 0x0010
	if len(targetPIDs) > 0 {
		cb := syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
			var wpid uint32
			procGetWindowThread.Call(hwnd, uintptr(unsafe.Pointer(&wpid)))
			if _, ok := targetPIDs[wpid]; ok {
				procPostMessageW.Call(hwnd, wmCloseMsg, 0, 0)
			}
			return 1
		})
		procEnumWindows.Call(cb, 0)
	}

	// Wait up to 1.5s for graceful exit, then force-terminate any remaining PIDs.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		anyAlive := false
		for pid := range targetPIDs {
			if isPIDAlive(pid) {
				anyAlive = true
				break
			}
		}
		if !anyAlive {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	for pid := range targetPIDs {
		if !isPIDAlive(pid) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
		if err != nil {
			continue
		}
		_ = windows.TerminateProcess(h, 0)
		_, _ = windows.WaitForSingleObject(h, 2500)
		_ = windows.CloseHandle(h)
	}

	// Allow Electron/Chromium single-instance locks to release cleanly.
	time.Sleep(350 * time.Millisecond)

	verb, _ := windows.UTF16PtrFromString("open")
	file, _ := windows.UTF16PtrFromString(cleanExe)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(cleanExe))

	sei := shellExecuteInfo{
		cbSize:      uint32(unsafe.Sizeof(shellExecuteInfo{})),
		lpVerb:      verb,
		lpFile:      file,
		lpDirectory: dir,
		nShow:       1, // SW_SHOWNORMAL
	}
	r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r1 == 0 {
		return fmt.Errorf("не удалось запустить %s: %w", filepath.Base(cleanExe), callErr)
	}
	return nil
}

func isPIDAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	return code == stillActive
}
