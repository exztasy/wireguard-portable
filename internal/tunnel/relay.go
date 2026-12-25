package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/exztasy/wireguard-portable/internal/config"
	"github.com/exztasy/wireguard-portable/internal/store"
)

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

// relayEngine runs official wireguard-go completely in userspace via gVisor netstack
// and exposes local TCP/UDP Moonlight port forwards and an optional SOCKS5 proxy.
// Requires ZERO Administrator privileges or kernel drivers.
type relayEngine struct {
	dev             *device.Device
	tunDev          tun.Device
	tnet            *netstack.Net
	assignedIPs     []string
	moonlightAddr   string
	moonlightTarget string
	socks5Addr      string
	activeForwards  []ActiveForward
	logs            *LogBuffer

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu          sync.Mutex
	closers     []io.Closer
	closed      bool
}

func startRelayEngine(ctx context.Context, profile *store.Profile, cfg *config.WGConfig, logs *LogBuffer) (*relayEngine, error) {
	localAddrs, err := cfg.ParsedLocalAddrs()
	if err != nil {
		return nil, fmt.Errorf("parse interface addresses: %w", err)
	}
	dnsAddrs := cfg.ParsedDNS()
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	mtu := cfg.EffectiveMTU()

	uapi, err := cfg.ToUAPI(ctx)
	if err != nil {
		return nil, fmt.Errorf("build UAPI config: %w", err)
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("create userspace netstack TUN: %w", err)
	}

	wgLogger := newDeviceLogger(logs, "wg-relay")
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLogger)

	if err := dev.IpcSet(uapi.Config); err != nil {
		dev.Close()
		return nil, fmt.Errorf("apply WireGuard UAPI config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring up WireGuard device: %w", err)
	}

	rctx, cancel := context.WithCancel(context.Background())
	eng := &relayEngine{
		dev:         dev,
		tunDev:      tunDev,
		tnet:        tnet,
		assignedIPs: append([]string(nil), cfg.Interface.Addresses...),
		logs:        logs,
		ctx:         rctx,
		cancel:      cancel,
	}

	// Start Moonlight / Sunshine TCP & UDP relays if configured
	targetHost := strings.TrimSpace(profile.MoonlightHost)
	bindIP := strings.TrimSpace(profile.MoonlightBindIP)
	if bindIP == "" {
		bindIP = "127.0.0.1"
	}

	if profile.MoonlightEnabled && targetHost != "" {
		ports := MoonlightPorts(profile.MoonlightPortOffset)
		startedAny := false
		for _, spec := range ports {
			localAddr := net.JoinHostPort(bindIP, strconv.Itoa(spec.Port))
			remoteAddr := net.JoinHostPort(targetHost, strconv.Itoa(spec.Port))
			var startErr error
			if spec.Protocol == "tcp" {
				startErr = eng.startTCPForward(spec.Name, localAddr, remoteAddr)
			} else {
				startErr = eng.startUDPForward(spec.Name, localAddr, remoteAddr)
			}
			if startErr != nil {
				eng.Close()
				return nil, fmt.Errorf("start %s (%s %s -> %s): %w", spec.Name, spec.Protocol, localAddr, remoteAddr, startErr)
			}
			startedAny = true
		}
		if startedAny {
			eng.moonlightAddr = bindIP
			eng.moonlightTarget = targetHost
			logs.Add("info", "Moonlight Relay active: add %s in Moonlight -> forwards to %s (%d ports)", bindIP, targetHost, len(ports))
		}
	} else if targetHost != "" {
		eng.moonlightTarget = targetHost
	}

	// Start custom user-defined port forwards
	for _, fwd := range profile.CustomForwards {
		if strings.TrimSpace(fwd.LocalAddr) == "" || strings.TrimSpace(fwd.RemoteAddr) == "" {
			continue
		}
		name := fwd.Name
		if name == "" {
			name = "Custom Forward"
		}
		proto := strings.ToLower(strings.TrimSpace(fwd.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		if proto == "tcp" || proto == "both" {
			if err := eng.startTCPForward(name, fwd.LocalAddr, fwd.RemoteAddr); err != nil {
				eng.Close()
				return nil, fmt.Errorf("start custom TCP forward %s: %w", fwd.LocalAddr, err)
			}
		}
		if proto == "udp" || proto == "both" {
			if err := eng.startUDPForward(name, fwd.LocalAddr, fwd.RemoteAddr); err != nil {
				eng.Close()
				return nil, fmt.Errorf("start custom UDP forward %s: %w", fwd.LocalAddr, err)
			}
		}
	}

	// Optional local SOCKS5 proxy
	if profile.EnableSocks5 {
		socksAddr := strings.TrimSpace(profile.Socks5Addr)
		if socksAddr == "" {
			socksAddr = "127.0.0.1:1080"
		}
		if err := eng.startSOCKS5(socksAddr); err != nil {
			eng.Close()
			return nil, fmt.Errorf("start SOCKS5 proxy on %s: %w", socksAddr, err)
		}
		eng.socks5Addr = socksAddr
		logs.Add("info", "SOCKS5 proxy listening on %s", socksAddr)
	}

	logs.Add("info", "Userspace WireGuard tunnel up (MTU %d, %d local forwarders)", mtu, len(eng.activeForwards))
	return eng, nil
}

func (e *relayEngine) Mode() store.TunnelMode      { return store.ModeRelay }
func (e *relayEngine) InterfaceName() string       { return "netstack (userspace)" }
func (e *relayEngine) AssignedIPs() []string       { return e.assignedIPs }
func (e *relayEngine) MoonlightAddress() string    { return e.moonlightAddr }
func (e *relayEngine) MoonlightTarget() string     { return e.moonlightTarget }
func (e *relayEngine) Socks5Addr() string          { return e.socks5Addr }
func (e *relayEngine) ActiveForwards() []ActiveForward {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]ActiveForward, len(e.activeForwards))
	copy(out, e.activeForwards)
	return out
}

func (e *relayEngine) Stats() (ipcStats, error) {
	raw, err := e.dev.IpcGet()
	if err != nil {
		return ipcStats{}, err
	}
	return parseIPCStats(raw), nil
}

func (e *relayEngine) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return e.tnet.DialContext(ctx, network, address)
}

func (e *relayEngine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	e.cancel()
	closers := append([]io.Closer(nil), e.closers...)
	e.closers = nil
	e.mu.Unlock()

	for _, c := range closers {
		_ = c.Close()
	}
	e.dev.Close()
	e.wg.Wait()
	return nil
}

func (e *relayEngine) addCloser(c io.Closer) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		_ = c.Close()
		return
	}
	e.closers = append(e.closers, c)
}

func (e *relayEngine) startTCPForward(name, localAddr, remoteAddr string) error {
	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return err
	}
	e.addCloser(ln)
	actualLocal := ln.Addr().String()
	e.mu.Lock()
	e.activeForwards = append(e.activeForwards, ActiveForward{
		Name:       name,
		Protocol:   "tcp",
		LocalAddr:  actualLocal,
		RemoteAddr: remoteAddr,
	})
	e.mu.Unlock()

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				if e.ctx.Err() != nil {
					return
				}
				continue
			}
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			e.wg.Add(1)
			go func(c net.Conn) {
				defer e.wg.Done()
				e.proxyTCP(c, remoteAddr)
			}(clientConn)
		}
	}()
	return nil
}

func (e *relayEngine) proxyTCP(clientConn net.Conn, remoteAddr string) {
	defer clientConn.Close()
	dialCtx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()

	remoteConn, err := e.tnet.DialContext(dialCtx, "tcp", remoteAddr)
	if err != nil {
		e.logs.Add("warn", "TCP forward to %s failed: %v", remoteAddr, err)
		return
	}
	defer remoteConn.Close()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remoteConn, clientConn)
		if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, remoteConn)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()

	select {
	case <-done:
	case <-e.ctx.Done():
	}
}

type udpSession struct {
	remoteConn net.Conn
	lastActive atomic.Int64
}

func (e *relayEngine) startUDPForward(name, localAddr, remoteAddr string) error {
	laddr, err := net.ResolveUDPAddr("udp", localAddr)
	if err != nil {
		return err
	}
	raddr, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return err
	}
	pc, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return err
	}
	// Large socket buffers prevent video/audio frame drops during high-bitrate Moonlight streams.
	_ = pc.SetReadBuffer(4 * 1024 * 1024)
	_ = pc.SetWriteBuffer(4 * 1024 * 1024)
	e.addCloser(pc)

	actualLocal := pc.LocalAddr().String()
	e.mu.Lock()
	e.activeForwards = append(e.activeForwards, ActiveForward{
		Name:       name,
		Protocol:   "udp",
		LocalAddr:  actualLocal,
		RemoteAddr: remoteAddr,
	})
	e.mu.Unlock()

	var sessMu sync.RWMutex
	sessions := make(map[string]*udpSession)

	// Reap idle UDP sessions every 30s
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-e.ctx.Done():
				sessMu.Lock()
				for k, s := range sessions {
					_ = s.remoteConn.Close()
					delete(sessions, k)
				}
				sessMu.Unlock()
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-2 * time.Minute).UnixNano()
				sessMu.Lock()
				for k, s := range sessions {
					if s.lastActive.Load() < cutoff {
						_ = s.remoteConn.Close()
						delete(sessions, k)
					}
				}
				sessMu.Unlock()
			}
		}
	}()

	// Local -> WireGuard Tunnel reader loop
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := *bufPtr

		for {
			n, clientAddr, err := pc.ReadFromUDP(buf)
			if err != nil {
				if e.ctx.Err() != nil {
					return
				}
				continue
			}
			key := clientAddr.String()
			now := time.Now().UnixNano()

			sessMu.RLock()
			sess := sessions[key]
			sessMu.RUnlock()

			if sess == nil {
				remoteConn, err := e.tnet.DialUDP(nil, raddr)
				if err != nil {
					e.logs.Add("warn", "UDP forward to %s failed: %v", remoteAddr, err)
					continue
				}
				sess = &udpSession{remoteConn: remoteConn}
				sess.lastActive.Store(now)

				sessMu.Lock()
				if existing, ok := sessions[key]; ok {
					_ = remoteConn.Close()
					sess = existing
				} else {
					sessions[key] = sess
					// WireGuard Tunnel -> Local return path goroutine
					e.wg.Add(1)
					go func(cAddr *net.UDPAddr, cKey string, s *udpSession) {
						defer e.wg.Done()
						rbufPtr := udpBufPool.Get().(*[]byte)
						defer udpBufPool.Put(rbufPtr)
						rbuf := *rbufPtr

						for {
							rn, rerr := s.remoteConn.Read(rbuf)
							if rerr != nil {
								sessMu.Lock()
								if sessions[cKey] == s {
									delete(sessions, cKey)
								}
								sessMu.Unlock()
								_ = s.remoteConn.Close()
								return
							}
							s.lastActive.Store(time.Now().UnixNano())
							_, _ = pc.WriteToUDP(rbuf[:rn], cAddr)
						}
					}(clientAddr, key, sess)
				}
				sessMu.Unlock()
			} else {
				sess.lastActive.Store(now)
			}

			if _, err := sess.remoteConn.Write(buf[:n]); err != nil {
				sessMu.Lock()
				if sessions[key] == sess {
					delete(sessions, key)
				}
				sessMu.Unlock()
				_ = sess.remoteConn.Close()
			}
		}
	}()

	return nil
}

// startSOCKS5 starts a lightweight RFC 1928 SOCKS5 TCP CONNECT proxy routed through the WireGuard netstack.
func (e *relayEngine) startSOCKS5(listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	e.addCloser(ln)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				if e.ctx.Err() != nil {
					return
				}
				continue
			}
			e.wg.Add(1)
			go func(conn net.Conn) {
				defer e.wg.Done()
				e.handleSOCKS5Conn(conn)
			}(c)
		}
	}()
	return nil
}

func (e *relayEngine) handleSOCKS5Conn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	// Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// No authentication required (0x00)
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER, CMD, RSV, ATYP
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // Only CONNECT supported
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain name
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(c, lenBuf); err != nil {
			return
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(c, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	_ = c.SetDeadline(time.Time{})

	dialCtx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
	defer cancel()
	remote, err := e.tnet.DialContext(dialCtx, "tcp", target)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	// Success reply
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, c)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, remote)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-e.ctx.Done():
	}
}

func newDeviceLogger(logs *LogBuffer, prefix string) *device.Logger {
	return &device.Logger{
		Verbosef: func(format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			// Filter noisy per-packet debug chatter; keep handshakes and key events.
			if strings.Contains(msg, "Handshake") || strings.Contains(msg, "Routine") || strings.Contains(msg, "UAPI") {
				logs.Add("debug", "[%s] %s", prefix, msg)
			}
		},
		Errorf: func(format string, args ...any) {
			logs.Add("error", "[%s] %s", prefix, fmt.Sprintf(format, args...))
		},
	}
}

// Helper error check used in tests/diagnostics.
func isNetClosed(err error) bool {
	return errors.Is(err, net.ErrClosed)
}
