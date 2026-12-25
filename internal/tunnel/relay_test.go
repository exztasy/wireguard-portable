package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/exztasy/wireguard-portable/internal/config"
	"github.com/exztasy/wireguard-portable/internal/store"
)

func TestEndToEndWireGuardMoonlightRelay(t *testing.T) {
	clientKP, err := config.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverKP, err := config.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// Pick an unused UDP port for the mock remote WireGuard server
	tmpUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverWGPort := tmpUDP.LocalAddr().(*net.UDPAddr).Port
	_ = tmpUDP.Close()

	// Create mock remote Gaming PC WireGuard peer using strict IPv4-only netstack (10.99.0.1)
	serverIP := netip.MustParseAddr("10.99.0.1")
	srvTun, srvNet, err := netstack.CreateNetTUN(
		[]netip.Addr{serverIP},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		1420,
	)
	if err != nil {
		t.Fatalf("create server netstack: %v", err)
	}
	srvDev := device.NewDevice(srvTun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer srvDev.Close()

	srvPrivHex, _ := config.Base64KeyToHex(serverKP.PrivateKey)
	cliPubHex, _ := config.Base64KeyToHex(clientKP.PublicKey)
	srvUAPI := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.99.0.2/32\n",
		srvPrivHex, serverWGPort, cliPubHex)
	if err := srvDev.IpcSet(srvUAPI); err != nil {
		t.Fatalf("server IpcSet: %v", err)
	}
	if err := srvDev.Up(); err != nil {
		t.Fatalf("server Up: %v", err)
	}

	// Use a port offset so Moonlight ports don't collide with anything on the host
	const portOffset = 1000 // HTTP=48989, Video UDP=48998

	// Mock Sunshine HTTP /serverinfo on strict 4-byte IPv4 (10.99.0.1:48989)
	httpLn, err := srvNet.ListenTCPAddrPort(netip.AddrPortFrom(serverIP, uint16(47989+portOffset)))
	if err != nil {
		t.Fatalf("server ListenTCPAddrPort: %v", err)
	}
	defer httpLn.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/serverinfo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<root status_code="200"><hostname>GAMING-RIG-RTX</hostname><appversion>7.1.431.0</appversion></root>`))
	})
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	// Mock Sunshine Video UDP echo server on strict 4-byte IPv4 (10.99.0.1:48998)
	// Using ListenUDPAddrPort strictly requires genuine IPv4 packets (catches IPv4-in-IPv6 bugs!).
	udpSrv, err := srvNet.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, uint16(47998+portOffset)))
	if err != nil {
		t.Fatalf("server ListenUDPAddrPort: %v", err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpSrv.WriteTo(append([]byte("FRAME:"), buf[:n]...), addr)
		}
	}()

	// Create portable Store & Manager and connect using ModeRelay
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clientConf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.99.0.2/24
MTU = 1420

[Peer]
PublicKey = %s
Endpoint = 127.0.0.1:%d
AllowedIPs = 10.99.0.0/24
PersistentKeepalive = 15
`, clientKP.PrivateKey, serverKP.PublicKey, serverWGPort)

	prof, err := st.SaveProfile(store.Profile{
		Name:                "Gaming Rig",
		Mode:                store.ModeRelay,
		MoonlightEnabled:    true,
		MoonlightHost:       "10.99.0.1",
		MoonlightBindIP:     "127.0.0.1",
		MoonlightPortOffset: portOffset,
		RawConfig:           clientConf,
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}

	mgr := NewManager(st)
	defer mgr.Disconnect()

	snap, err := mgr.Connect(context.Background(), prof.ID, store.ModeRelay)
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	if snap.State != StateConnected {
		t.Fatalf("expected connected, got %s", snap.State)
	}
	if snap.MoonlightAddress != "127.0.0.1" {
		t.Fatalf("expected MoonlightAddress 127.0.0.1, got %q", snap.MoonlightAddress)
	}

	// 1) Test Moonlight HTTP TCP forward through WireGuard
	resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(47989+portOffset) + "/serverinfo")
	if err != nil {
		t.Fatalf("HTTP through Moonlight TCP forward failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "GAMING-RIG-RTX") {
		t.Fatalf("unexpected /serverinfo body: %s", string(body))
	}

	// 2) Test Moonlight Video UDP forward through WireGuard (strict IPv4!)
	udpClient, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 47998 + portOffset})
	if err != nil {
		t.Fatalf("DialUDP failed: %v", err)
	}
	defer udpClient.Close()
	_ = udpClient.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := udpClient.Write([]byte("HELLO-MOONLIGHT")); err != nil {
		t.Fatalf("UDP write failed: %v", err)
	}
	rbuf := make([]byte, 128)
	n, err := udpClient.Read(rbuf)
	if err != nil {
		t.Fatalf("UDP read failed: %v", err)
	}
	if got := string(rbuf[:n]); got != "FRAME:HELLO-MOONLIGHT" {
		t.Fatalf("unexpected UDP echo payload: %q", got)
	}

	// 3) Test built-in Moonlight Host Probe
	probe := mgr.ProbeMoonlight(context.Background(), "10.99.0.1", portOffset)
	if !probe.Reachable || probe.HostName != "GAMING-RIG-RTX" {
		t.Fatalf("Moonlight probe failed: %+v", probe)
	}

	// 4) Disconnect cleanly
	if err := mgr.Disconnect(); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}
	if st := mgr.Status(); st.State != StateDisconnected {
		t.Fatalf("expected disconnected, got %s", st.State)
	}
}
