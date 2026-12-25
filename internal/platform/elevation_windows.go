//go:build windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32             = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW   = shell32.NewProc("ShellExecuteW")
	kernel32            = windows.NewLazySystemDLL("kernel32.dll")
	procSetDllDirectory = kernel32.NewProc("SetDllDirectoryW")
)

// IsElevated reports whether the current process is running with Windows Administrator privileges.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// RelaunchElevated launches a new elevated (UAC) instance of this executable.
func RelaunchElevated(extraArgs ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	dir := filepath.Dir(exe)

	args := append([]string{}, os.Args[1:]...)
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

// SetDLLSearchDir configures Windows DLL search path so wintun.dll in a portable subdir can be loaded.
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

func joinWindowsArgs(args []string) string {
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, syscall.EscapeArg(a))
	}
	return strings.Join(quoted, " ")
}
