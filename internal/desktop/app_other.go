//go:build !windows

package desktop

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/exztasy/wireguard-portable/internal/store"
	"github.com/exztasy/wireguard-portable/internal/tunnel"
)

// Config configures the desktop runner.
type Config struct {
	URL            string
	DataDir        string
	StartMinimized bool
	Debug          bool
	Store          *store.Store
	Manager        *tunnel.Manager
}

var quitCh = make(chan struct{}, 1)

// InstanceLock is a no-op single-instance lock placeholder on non-Windows builds.
type InstanceLock struct{}

// ActivateExistingInstance is a no-op on non-Windows preview builds.
func ActivateExistingInstance() (InstanceLock, bool) {
	return InstanceLock{}, false
}

// Run serves the UI in headless/preview mode on non-Windows OSes until interrupted.
func Run(cfg Config, _ InstanceLock) error {
	fmt.Printf("WireGuard Portable preview server running at:\n  %s\n", cfg.URL)
	fmt.Printf("Data directory: %s\nPress Ctrl+C to exit.\n", cfg.DataDir)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case <-sigCh:
	case <-quitCh:
	}
	_ = cfg.Manager.Disconnect()
	return nil
}

// ReleaseInstanceLock is a no-op on non-Windows preview builds.
func ReleaseInstanceLock() {}

// RequestQuit signals the preview loop to exit cleanly.
func RequestQuit() {
	select {
	case quitCh <- struct{}{}:
	default:
	}
}
