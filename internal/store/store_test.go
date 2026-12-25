package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/exztasy/wireguard-portable/internal/config"
)

func sampleConf(t *testing.T) string {
	t.Helper()
	cKP, err := config.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sKP, err := config.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return "[Interface]\nPrivateKey = " + cKP.PrivateKey + "\nAddress = 10.77.0.2/24\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = " + sKP.PublicKey + "\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 10.77.0.0/24, 192.168.1.99/32\nPersistentKeepalive = 25\n"
}

func TestStoreCRUDAndDropInDiscovery(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !st.IsPortable() {
		t.Fatalf("expected IsPortable=true")
	}

	conf := sampleConf(t)
	saved, err := st.SaveProfile(Profile{
		Name:             "Home Gaming PC",
		Mode:             ModeRelay,
		MoonlightEnabled: true,
		RawConfig:        conf,
	})
	if err != nil {
		t.Fatalf("SaveProfile failed: %v", err)
	}
	if saved.ID == "" {
		t.Fatalf("expected non-empty ID")
	}
	if saved.MoonlightHost != "192.168.1.99" {
		t.Fatalf("expected auto-suggested MoonlightHost 192.168.1.99, got %q", saved.MoonlightHost)
	}

	// Manually drop a plain .conf file into profiles/ (USB drop-in workflow)
	dropInPath := filepath.Join(st.ProfilesDir(), "usb-dropin.conf")
	if err := os.WriteFile(dropInPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}

	list, err := st.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles failed: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 profiles (saved + drop-in), got %d", len(list))
	}

	// Settings persistence
	settings := st.LoadSettings()
	if !settings.MinimizeToTray {
		t.Fatalf("expected default MinimizeToTray=true")
	}
	settings.AutoConnectProfileID = saved.ID
	if err := st.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	reloaded := st.LoadSettings()
	if reloaded.AutoConnectProfileID != saved.ID {
		t.Fatalf("settings round-trip mismatch: %+v", reloaded)
	}

	if err := st.DeleteProfile(saved.ID); err != nil {
		t.Fatal(err)
	}
	list, _ = st.ListProfiles()
	if len(list) != 1 {
		t.Fatalf("expected 1 profile after delete, got %d", len(list))
	}
}
