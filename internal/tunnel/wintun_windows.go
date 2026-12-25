//go:build windows

package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/exztasy/wireguard-portable/internal/config"
	"github.com/exztasy/wireguard-portable/internal/platform"
	"github.com/exztasy/wireguard-portable/internal/store"
)

type bypassRoute struct {
	luid    winipcfg.LUID
	dest    netip.Prefix
	nextHop netip.Addr
}

// wintunEngine creates an ephemeral Layer-3 Wintun network adapter using official wireguard-go
// and Windows IP Helper API (winipcfg). No MSI installer or permanent Windows Service is created;
// closing the tunnel removes the virtual NIC and cleans up all temporary routes.
type wintunEngine struct {
	dev             *device.Device
	tunDev          tun.Device
	luid            winipcfg.LUID
	ifName          string
	assignedIPs     []string
	moonlightTarget string
	bypassRoutes    []bypassRoute
	logs            *LogBuffer

	mu     sync.Mutex
	closed bool
}

func startWintunEngine(ctx context.Context, profile *store.Profile, cfg *config.WGConfig, dataDir string, logs *LogBuffer) (*wintunEngine, error) {
	if !platform.IsElevated() {
		return nil, ErrElevationRequired
	}

	dllPath, err := EnsureWintunDLL(dataDir)
	if err != nil {
		return nil, err
	}
	logs.Add("info", "Loaded Wintun driver from %s", dllPath)

	uapi, err := cfg.ToUAPI(ctx)
	if err != nil {
		return nil, fmt.Errorf("build UAPI config: %w", err)
	}

	prefixes, err := cfg.ParsedAddresses()
	if err != nil {
		return nil, fmt.Errorf("parse interface addresses: %w", err)
	}
	allowedIPs, err := cfg.ParsedAllowedIPs()
	if err != nil {
		return nil, fmt.Errorf("parse allowed IPs: %w", err)
	}
	mtu := cfg.EffectiveMTU()

	ifName := sanitizeAdapterName(profile.Name)
	tunDev, err := tun.CreateTUN(ifName, mtu)
	if err != nil {
		return nil, fmt.Errorf("create Wintun adapter %q: %w", ifName, err)
	}

	nativeTun, ok := tunDev.(*tun.NativeTun)
	if !ok {
		_ = tunDev.Close()
		return nil, fmt.Errorf("unexpected TUN implementation %T", tunDev)
	}
	luid := winipcfg.LUID(nativeTun.LUID())
	actualName, _ := tunDev.Name()
	if actualName == "" {
		actualName = ifName
	}

	eng := &wintunEngine{
		tunDev:          tunDev,
		luid:            luid,
		ifName:          actualName,
		assignedIPs:     append([]string(nil), cfg.Interface.Addresses...),
		moonlightTarget: strings.TrimSpace(profile.MoonlightHost),
		logs:            logs,
	}

	// Configure IP addresses on the Wintun interface
	if err := luid.SetIPAddresses(prefixes); err != nil {
		_ = eng.Close()
		return nil, fmt.Errorf("assign IP addresses to %s: %w", actualName, err)
	}

	// Set interface MTU & low metric so Wintun routes take precedence cleanly
	eng.configureInterfaceRow(windows.AF_INET, uint32(mtu))
	eng.configureInterfaceRow(windows.AF_INET6, uint32(mtu))

	// If full tunnel is requested (0.0.0.0/0 or ::/0), install /32 (or /128) host bypass routes
	// for each WireGuard peer endpoint via the existing physical gateway to prevent routing loops!
	if cfg.HasFullTunnelV4() || cfg.HasFullTunnelV6() {
		for _, epIP := range uapi.ResolvedEndpointIPs {
			if (epIP.Is4() && cfg.HasFullTunnelV4()) || (epIP.Is6() && cfg.HasFullTunnelV6()) {
				if br, err := installEndpointBypassRoute(epIP, luid); err != nil {
					logs.Add("warn", "Could not pin bypass route for endpoint %s: %v", epIP, err)
				} else if br != nil {
					eng.bypassRoutes = append(eng.bypassRoutes, *br)
					logs.Add("info", "Pinned endpoint bypass route %s via %s", br.dest, br.nextHop)
				}
			}
		}
	}

	// Build route table for the Wintun interface.
	// Using split-half routes (0.0.0.0/1 + 128.0.0.0/1) for default routes avoids clobbering
	// the host's physical default route and tears down cleanly when the adapter closes.
	var routes []*winipcfg.RouteData
	for _, p := range allowedIPs {
		if p.Bits() == 0 {
			if p.Addr().Is4() {
				routes = append(routes,
					&winipcfg.RouteData{Destination: netip.MustParsePrefix("0.0.0.0/1"), NextHop: netip.IPv4Unspecified(), Metric: 0},
					&winipcfg.RouteData{Destination: netip.MustParsePrefix("128.0.0.0/1"), NextHop: netip.IPv4Unspecified(), Metric: 0},
				)
			} else {
				routes = append(routes,
					&winipcfg.RouteData{Destination: netip.MustParsePrefix("::/1"), NextHop: netip.IPv6Unspecified(), Metric: 0},
					&winipcfg.RouteData{Destination: netip.MustParsePrefix("8000::/1"), NextHop: netip.IPv6Unspecified(), Metric: 0},
				)
			}
			continue
		}
		nextHop := netip.IPv4Unspecified()
		if p.Addr().Is6() {
			nextHop = netip.IPv6Unspecified()
		}
		routes = append(routes, &winipcfg.RouteData{
			Destination: p,
			NextHop:     nextHop,
			Metric:      0,
		})
	}
	if len(routes) > 0 {
		if err := luid.SetRoutes(routes); err != nil {
			_ = eng.Close()
			return nil, fmt.Errorf("configure Wintun routes: %w", err)
		}
	}

	// Apply DNS servers if specified
	dnsAddrs := cfg.ParsedDNS()
	var v4DNS, v6DNS []netip.Addr
	for _, d := range dnsAddrs {
		if d.Is4() {
			v4DNS = append(v4DNS, d)
		} else {
			v6DNS = append(v6DNS, d)
		}
	}
	if len(v4DNS) > 0 {
		if err := luid.SetDNS(windows.AF_INET, v4DNS, nil); err != nil {
			logs.Add("warn", "Failed to apply IPv4 DNS: %v", err)
		}
	}
	if len(v6DNS) > 0 {
		if err := luid.SetDNS(windows.AF_INET6, v6DNS, nil); err != nil {
			logs.Add("warn", "Failed to apply IPv6 DNS: %v", err)
		}
	}

	wgLogger := newDeviceLogger(logs, "wintun")
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLogger)
	eng.dev = dev

	if err := dev.IpcSet(uapi.Config); err != nil {
		_ = eng.Close()
		return nil, fmt.Errorf("apply WireGuard UAPI config: %w", err)
	}
	if err := dev.Up(); err != nil {
		_ = eng.Close()
		return nil, fmt.Errorf("bring up Wintun WireGuard device: %w", err)
	}

	logs.Add("info", "Wintun adapter %q active (MTU %d, %d routes). Moonlight can connect directly to your remote gaming PC IP.", actualName, mtu, len(routes))
	return eng, nil
}

func (e *wintunEngine) configureInterfaceRow(family winipcfg.AddressFamily, mtu uint32) {
	ipif, err := e.luid.IPInterface(family)
	if err != nil {
		return
	}
	ipif.NLMTU = mtu
	ipif.UseAutomaticMetric = false
	ipif.Metric = 5
	_ = ipif.Set()
}

func installEndpointBypassRoute(endpointIP netip.Addr, excludeLUID winipcfg.LUID) (*bypassRoute, error) {
	family := winipcfg.AddressFamily(windows.AF_INET)
	if endpointIP.Is6() {
		family = winipcfg.AddressFamily(windows.AF_INET6)
	}
	table, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return nil, err
	}

	// Longest-prefix match, breaking ties by lowest metric, excluding the new Wintun interface.
	var best *winipcfg.MibIPforwardRow2
	bestBits := -1
	for i := range table {
		row := &table[i]
		if row.InterfaceLUID == excludeLUID || row.Loopback {
			continue
		}
		prefix := row.DestinationPrefix.Prefix()
		if !prefix.IsValid() || !prefix.Contains(endpointIP) {
			continue
		}
		bits := prefix.Bits()
		if best == nil || bits > bestBits || (bits == bestBits && row.Metric < best.Metric) {
			best = row
			bestBits = bits
		}
	}
	if best == nil {
		return nil, nil
	}

	nextHop := best.NextHop.Addr()
	// If on-link (unspecified next hop) and already specific, no bypass route needed
	if !nextHop.IsValid() {
		return nil, nil
	}
	hostPrefix := netip.PrefixFrom(endpointIP, endpointIP.BitLen())
	// Skip if an identical host route already exists
	if best.DestinationPrefix.Prefix() == hostPrefix {
		return nil, nil
	}

	if err := best.InterfaceLUID.AddRoute(hostPrefix, nextHop, 0); err != nil {
		return nil, err
	}
	return &bypassRoute{
		luid:    best.InterfaceLUID,
		dest:    hostPrefix,
		nextHop: nextHop,
	}, nil
}

func (e *wintunEngine) Mode() store.TunnelMode      { return store.ModeWintun }
func (e *wintunEngine) InterfaceName() string       { return e.ifName }
func (e *wintunEngine) AssignedIPs() []string       { return e.assignedIPs }
func (e *wintunEngine) MoonlightAddress() string    { return e.moonlightTarget }
func (e *wintunEngine) MoonlightTarget() string     { return e.moonlightTarget }
func (e *wintunEngine) ActiveForwards() []ActiveForward { return nil }
func (e *wintunEngine) Socks5Addr() string          { return "" }

func (e *wintunEngine) Stats() (ipcStats, error) {
	if e.dev == nil {
		return ipcStats{}, nil
	}
	raw, err := e.dev.IpcGet()
	if err != nil {
		return ipcStats{}, err
	}
	return parseIPCStats(raw), nil
}

func (e *wintunEngine) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func (e *wintunEngine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	bypass := append([]bypassRoute(nil), e.bypassRoutes...)
	e.bypassRoutes = nil
	e.mu.Unlock()

	for _, br := range bypass {
		_ = br.luid.DeleteRoute(br.dest, br.nextHop)
	}
	_ = e.luid.FlushDNS(windows.AF_INET)
	_ = e.luid.FlushDNS(windows.AF_INET6)

	if e.dev != nil {
		e.dev.Close()
	} else if e.tunDev != nil {
		_ = e.tunDev.Close()
	}
	return nil
}

func sanitizeAdapterName(name string) string {
	var b strings.Builder
	b.WriteString("WG-")
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('-')
		}
		if b.Len() >= 28 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" || out == "WG" {
		return "WG-Portable"
	}
	return out
}
