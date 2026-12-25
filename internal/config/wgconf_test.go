package config

import (
	"context"
	"strings"
	"testing"
)

func TestGenerateKeyPairAndDerive(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	derived, err := DerivePublicKey(kp.PrivateKey)
	if err != nil {
		t.Fatalf("DerivePublicKey failed: %v", err)
	}
	if derived != kp.PublicKey {
		t.Fatalf("derived public key mismatch: got %s, want %s", derived, kp.PublicKey)
	}
	hexKey, err := Base64KeyToHex(kp.PrivateKey)
	if err != nil {
		t.Fatalf("Base64KeyToHex failed: %v", err)
	}
	if len(hexKey) != 64 {
		t.Fatalf("expected 64-char hex key, got %d", len(hexKey))
	}
}

func TestParseFormatAndUAPI(t *testing.T) {
	clientKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}

	raw := `
# Home Gaming PC Tunnel
[Interface]
PrivateKey = ` + clientKP.PrivateKey + `
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1, 8.8.8.8
MTU = 1380

[Peer]
PublicKey = ` + serverKP.PublicKey + `
PresharedKey = ` + psk + `
Endpoint = 198.51.100.10:51820
AllowedIPs = 10.66.66.0/24, 192.168.1.50/32
PersistentKeepalive = 25
`

	cfg, err := ParseWGConfig(raw)
	if err != nil {
		t.Fatalf("ParseWGConfig failed: %v", err)
	}

	if cfg.Interface.PublicKey != clientKP.PublicKey {
		t.Fatalf("expected derived public key %s, got %s", clientKP.PublicKey, cfg.Interface.PublicKey)
	}
	if cfg.EffectiveMTU() != 1380 {
		t.Fatalf("expected MTU 1380, got %d", cfg.EffectiveMTU())
	}
	if cfg.HasFullTunnelV4() {
		t.Fatalf("expected split tunnel, got HasFullTunnelV4=true")
	}
	if got := cfg.SuggestMoonlightHost(); got != "192.168.1.50" {
		t.Fatalf("expected suggested moonlight host 192.168.1.50, got %q", got)
	}

	// Round-trip format and re-parse
	formatted := FormatWGConfig(cfg)
	reparsed, err := ParseWGConfig(formatted)
	if err != nil {
		t.Fatalf("re-parse failed: %v", err)
	}
	if len(reparsed.Peers) != 1 || reparsed.Peers[0].PersistentKeepalive != 25 {
		t.Fatalf("round-trip mismatch: %+v", reparsed)
	}

	uapi, err := cfg.ToUAPI(context.Background())
	if err != nil {
		t.Fatalf("ToUAPI failed: %v", err)
	}
	if !strings.Contains(uapi.Config, "endpoint=198.51.100.10:51820\n") {
		t.Fatalf("UAPI missing endpoint: %s", uapi.Config)
	}
	if !strings.Contains(uapi.Config, "persistent_keepalive_interval=25\n") {
		t.Fatalf("UAPI missing keepalive: %s", uapi.Config)
	}
	if len(uapi.ResolvedEndpointIPs) != 1 || uapi.ResolvedEndpointIPs[0].String() != "198.51.100.10" {
		t.Fatalf("unexpected resolved endpoint IPs: %v", uapi.ResolvedEndpointIPs)
	}
}

func TestFullTunnelDetection(t *testing.T) {
	kp1, _ := GenerateKeyPair()
	kp2, _ := GenerateKeyPair()
	raw := `[Interface]
PrivateKey = ` + kp1.PrivateKey + `
Address = 10.0.0.2/24

[Peer]
PublicKey = ` + kp2.PublicKey + `
Endpoint = 203.0.113.1:51820
AllowedIPs = 0.0.0.0/0, ::/0
`
	cfg, err := ParseWGConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HasFullTunnelV4() || !cfg.HasFullTunnelV6() {
		t.Fatalf("expected both v4 and v6 full tunnel")
	}
	if got := cfg.SuggestMoonlightHost(); got != "10.0.0.1" {
		t.Fatalf("expected suggested moonlight host 10.0.0.1, got %q", got)
	}
}
