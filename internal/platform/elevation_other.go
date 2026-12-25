//go:build !windows

package platform

import (
	"errors"
	"os"
)

// IsElevated reports whether the current process has root privileges on non-Windows platforms.
func IsElevated() bool {
	return os.Geteuid() == 0
}

// RelaunchElevated is only implemented on Windows.
func RelaunchElevated(extraArgs ...string) error {
	return errors.New("UAC elevation is only supported on Windows")
}

// OpenBrowser is a no-op stub on non-Windows preview builds.
func OpenBrowser(url string) error {
	return nil
}

// OpenFolder is a no-op stub on non-Windows preview builds.
func OpenFolder(path string) error {
	return nil
}

// SetDLLSearchDir is a no-op on non-Windows platforms.
func SetDLLSearchDir(dir string) error {
	return nil
}
