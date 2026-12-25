package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/exztasy/wireguard-portable/internal/config"
	"github.com/exztasy/wireguard-portable/internal/store"
	"github.com/exztasy/wireguard-portable/internal/tunnel"
)

func TestAPIAuthAndProfileLifecycle(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := tunnel.NewManager(st)
	defer mgr.Disconnect()

	srv, err := New(st, mgr, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Unauthenticated request must fail with 401
	resp, err := http.Get(srv.BaseURL() + "/api/bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Authenticated bootstrap must succeed
	req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/bootstrap", nil)
	req.Header.Set("X-WG-Token", srv.Token())
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with token, got %d", resp.StatusCode)
	}

	// Generate keys via API
	kreq, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/keys/generate", nil)
	kreq.Header.Set("X-WG-Token", srv.Token())
	kresp, err := http.DefaultClient.Do(kreq)
	if err != nil {
		t.Fatal(err)
	}
	defer kresp.Body.Close()
	var keys map[string]string
	if err := json.NewDecoder(kresp.Body).Decode(&keys); err != nil {
		t.Fatal(err)
	}
	if keys["privateKey"] == "" || keys["publicKey"] == "" {
		t.Fatalf("missing generated keys: %+v", keys)
	}

	// Import a .conf via API
	peerKP, _ := config.GenerateKeyPair()
	rawConf := "[Interface]\nPrivateKey = " + keys["privateKey"] + "\nAddress = 10.10.0.2/24\n\n[Peer]\nPublicKey = " + peerKP.PublicKey + "\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 10.10.0.0/24\n"
	payload, _ := json.Marshal(map[string]any{
		"filename":  "gaming-home.conf",
		"rawConfig": rawConf,
		"mode":      "relay",
	})
	ireq, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/profiles/import", bytes.NewReader(payload))
	ireq.Header.Set("X-WG-Token", srv.Token())
	iresp, err := http.DefaultClient.Do(ireq)
	if err != nil {
		t.Fatal(err)
	}
	defer iresp.Body.Close()
	if iresp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on import, got %d", iresp.StatusCode)
	}
	var created store.Profile
	if err := json.NewDecoder(iresp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.Name != "gaming-home" || created.MoonlightHost != "10.10.0.1" {
		t.Fatalf("unexpected imported profile: %+v", created)
	}
}
