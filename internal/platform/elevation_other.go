//go:build !windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// IsElevated reports whether the current process has root privileges on non-Windows platforms.
func IsElevated() bool {
	return os.Geteuid() == 0
}

// WaitForProcessExit is a no-op stub on non-Windows platforms.
func WaitForProcessExit(_ int, _ time.Duration) {}

// RelaunchElevated is only implemented on Windows.
func RelaunchElevated(_ ...string) error {
	return errors.New("UAC elevation is only supported on Windows")
}

// OpenBrowser is a no-op stub on non-Windows preview builds.
func OpenBrowser(_ string) error {
	return nil
}

// OpenFolder is a no-op stub on non-Windows preview builds.
func OpenFolder(_ string) error {
	return nil
}

// SetDLLSearchDir is a no-op on non-Windows platforms.
func SetDLLSearchDir(_ string) error {
	return nil
}

// PreloadDLL is a no-op on non-Windows platforms.
func PreloadDLL(_ string) error {
	return nil
}

// ShowErrorDialog logs to stderr on non-Windows platforms.
func ShowErrorDialog(title, message string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", title, message)
}
