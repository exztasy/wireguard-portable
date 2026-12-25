package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/exztasy/wireguard-portable/internal/api"
	"github.com/exztasy/wireguard-portable/internal/desktop"
	"github.com/exztasy/wireguard-portable/internal/store"
	"github.com/exztasy/wireguard-portable/internal/tunnel"
)

func main() {
	portableDir := flag.String("portable-dir", "", "Override portable data directory (defaults to ./data next to executable)")
	listenAddr := flag.String("listen", "127.0.0.1:0", "Local HTTP UI/API listen address")
	connectID := flag.String("connect", "", "Profile ID to connect automatically on launch")
	connectMode := flag.String("mode", "", "Override tunnel mode for --connect (wintun or relay)")
	startMinimized := flag.Bool("minimized", false, "Start minimized in the Windows system tray")
	headless := flag.Bool("headless", false, "Run without desktop window (serves local web UI only)")
	allowMultiple := flag.Bool("allow-multiple", false, "Allow multiple concurrent instances")
	debug := flag.Bool("debug", false, "Enable WebView2 developer tools")
	flag.Parse()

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
		log.Fatalf("Failed to initialize portable storage: %v", err)
	}

	mgr := tunnel.NewManager(st)
	defer mgr.Disconnect()

	srv, err := api.New(st, mgr, api.Options{
		ListenAddr: *listenAddr,
		OnQuit: func() {
			desktop.RequestQuit()
		},
	})
	if err != nil {
		log.Fatalf("Failed to start local API server: %v", err)
	}
	defer srv.Close()

	// Auto-connect requested profile (from CLI flag, UAC relaunch, or saved setting)
	targetProfile := *connectID
	if targetProfile == "" {
		targetProfile = st.LoadSettings().AutoConnectProfileID
	}
	if targetProfile != "" {
		go func() {
			time.Sleep(300 * time.Millisecond)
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
		log.Fatalf("Desktop runtime error: %v", err)
	}
}
