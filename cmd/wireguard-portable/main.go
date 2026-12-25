package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/exztasy/wireguard-portable/internal/api"
	"github.com/exztasy/wireguard-portable/internal/desktop"
	"github.com/exztasy/wireguard-portable/internal/platform"
	"github.com/exztasy/wireguard-portable/internal/store"
	"github.com/exztasy/wireguard-portable/internal/tunnel"
)

func fatalStartup(dataDir, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	// Persist startup error beside the executable or data directory since -H=windowsgui hides stderr.
	if dataDir != "" {
		_ = os.WriteFile(filepath.Join(dataDir, "startup-error.log"), []byte(time.Now().Format(time.RFC3339)+" "+msg+"\n"), 0o600)
	}
	platform.ShowErrorDialog("WireGuard Portable — Startup Error", msg)
	os.Exit(1)
}

func main() {
	portableDir := flag.String("portable-dir", "", "Override portable data directory (defaults to ./data next to executable)")
	listenAddr := flag.String("listen", "127.0.0.1:0", "Local HTTP UI/API listen address")
	connectID := flag.String("connect", "", "Profile ID to connect automatically on launch")
	connectMode := flag.String("mode", "", "Override tunnel mode for --connect (wintun or relay)")
	startMinimized := flag.Bool("minimized", false, "Start minimized in the Windows system tray")
	headless := flag.Bool("headless", false, "Run without desktop window (serves local web UI only)")
	allowMultiple := flag.Bool("allow-multiple", false, "Allow multiple concurrent instances")
	waitForPID := flag.Int("wait-for-pid", 0, "Wait for a previous instance PID to exit before acquiring the single-instance lock")
	debug := flag.Bool("debug", false, "Enable WebView2 developer tools")
	flag.Parse()

	// When relaunched via UAC, wait for the non-elevated predecessor to finish shutting down
	// so the single-instance mutex and WebView2 resources are completely free.
	if *waitForPID > 0 {
		platform.WaitForProcessExit(*waitForPID, 6*time.Second)
	}

	var instLock desktop.InstanceLock
	if !*headless && !*allowMultiple {
		lock, alreadyRunning := desktop.ActivateExistingInstance()
		if alreadyRunning {
			return
		}
		instLock = lock
	}

	st, err := store.Open(*portableDir)
	if err != nil {
		fatalStartup("", "Failed to initialize portable storage: %v", err)
	}

	mgr := tunnel.NewManager(st)
	defer mgr.Disconnect()

	srv, err := api.New(st, mgr, api.Options{
		ListenAddr: *listenAddr,
		OnBeforeElevate: func() {
			desktop.ReleaseInstanceLock()
		},
		OnQuit: func() {
			desktop.RequestQuit()
		},
	})
	if err != nil {
		fatalStartup(st.BaseDir(), "Failed to start local API server: %v", err)
	}
	defer srv.Close()

	// Auto-connect requested profile (from CLI flag, UAC relaunch, or saved setting)
	targetProfile := *connectID
	if targetProfile == "" {
		targetProfile = st.LoadSettings().AutoConnectProfileID
	}
	if targetProfile != "" {
		go func() {
			time.Sleep(400 * time.Millisecond)
			_, _ = mgr.Connect(context.Background(), targetProfile, store.TunnelMode(*connectMode))
		}()
	}

	if *headless {
		fmt.Printf("WireGuard Portable (headless) listening at:\n  %s\n", srv.URL())
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		_ = mgr.Disconnect()
		return
	}

	err = desktop.Run(desktop.Config{
		URL:            srv.URL(),
		DataDir:        st.BaseDir(),
		StartMinimized: *startMinimized,
		Debug:          *debug,
		Store:          st,
		Manager:        mgr,
	}, instLock)
	if err != nil {
		fatalStartup(st.BaseDir(), "Desktop runtime error: %v", err)
	}
}
