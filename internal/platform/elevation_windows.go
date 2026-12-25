//go:build windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32             = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW   = shell32.NewProc("ShellExecuteW")
	kernel32            = windows.NewLazySystemDLL("kernel32.dll")
	procSetDllDirectory = kernel32.NewProc("SetDllDirectoryW")
	user32              = windows.NewLazySystemDLL("user32.dll")
	procMessageBoxW     = user32.NewProc("MessageBoxW")
)

// IsElevated reports whether the current process is running with Windows Administrator privileges.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// WaitForProcessExit blocks until the given PID exits or timeout elapses.
func WaitForProcessExit(pid int, timeout time.Duration) {
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		// Process already exited or inaccessible
		return
	}
	defer windows.CloseHandle(h)

	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 5000
	}
	_, _ = windows.WaitForSingleObject(h, ms)
}

// RelaunchElevated launches a new elevated (UAC) instance of this executable.
// It strips stale relaunch flags and passes --wait-for-pid so the new instance waits cleanly
// for this process to release single-instance locks and WebView2 resources.
func RelaunchElevated(extraArgs ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	dir := filepath.Dir(exe)

	args := stripRelaunchFlags(os.Args[1:])
	args = append(args, "--wait-for-pid", strconv.Itoa(os.Getpid()))
	args = append(args, extraArgs...)
	argLine := joinWindowsArgs(args)

	verbPtr, _ := windows.UTF16PtrFromString("runas")
	exePtr, _ := windows.UTF16PtrFromString(exe)
	argPtr, _ := windows.UTF16PtrFromString(argLine)
	dirPtr, _ := windows.UTF16PtrFromString(dir)

	r, _, err := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(argPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		windows.SW_SHOWNORMAL,
	)
	if r <= 32 {
		if err != nil && err != syscall.Errno(0) {
			return fmt.Errorf("UAC elevation cancelled or failed: %w", err)
		}
		return fmt.Errorf("UAC elevation failed (code %d)", r)
	}
	return nil
}

// stripRelaunchFlags removes flags that should not accumulate across repeated UAC relaunches.
func stripRelaunchFlags(args []string) []string {
	out := make([]string, 0, len(args))
	skipNext := false
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		switch {
		case a == "--wait-for-pid" || a == "-wait-for-pid" ||
			a == "--connect" || a == "-connect" ||
			a == "--mode" || a == "-mode":
			skipNext = true
			continue
		case strings.HasPrefix(a, "--wait-for-pid="),
			strings.HasPrefix(a, "-wait-for-pid="),
			strings.HasPrefix(a, "--connect="),
			strings.HasPrefix(a, "-connect="),
			strings.HasPrefix(a, "--mode="),
			strings.HasPrefix(a, "-mode="):
			continue
		}
		out = append(out, a)
	}
	return out
}

// OpenBrowser opens a URL in the user's default Windows browser.
func OpenBrowser(url string) error {
	verbPtr, _ := windows.UTF16PtrFromString("open")
	urlPtr, _ := windows.UTF16PtrFromString(url)
	r, _, err := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(urlPtr)),
		0,
		0,
		windows.SW_SHOWNORMAL,
	)
	if r <= 32 {
		return fmt.Errorf("open browser: %v (code %d)", err, r)
	}
	return nil
}

// OpenFolder opens a directory in Windows Explorer.
func OpenFolder(path string) error {
	verbPtr, _ := windows.UTF16PtrFromString("explore")
	pathPtr, _ := windows.UTF16PtrFromString(path)
	r, _, err := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		0,
		windows.SW_SHOWNORMAL,
	)
	if r <= 32 {
		return fmt.Errorf("open folder: %v (code %d)", err, r)
	}
	return nil
}

// SetDLLSearchDir configures Windows DLL search path.
func SetDLLSearchDir(dir string) error {
	ptr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	r, _, callErr := procSetDllDirectory.Call(uintptr(unsafe.Pointer(ptr)))
	if r == 0 {
		return callErr
	}
	return nil
}

// PreloadDLL loads a DLL by absolute path into the current process so subsequent
// LoadLibraryEx("wintun.dll", ..., LOAD_LIBRARY_SEARCH_APPLICATION_DIR) finds it even
// if the DLL resides in a portable subdirectory.
func PreloadDLL(fullPath string) error {
	_, err := windows.LoadLibrary(fullPath)
	return err
}

// ShowErrorDialog displays a native Windows error dialog (useful in -H=windowsgui builds).
func ShowErrorDialog(title, message string) {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(message)
	const mbOK, mbIconError = 0x00000000, 0x00000010
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), mbOK|mbIconError)
}

func joinWindowsArgs(args []string) string {
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, syscall.EscapeArg(a))
	}
	return strings.Join(quoted, " ")
}
