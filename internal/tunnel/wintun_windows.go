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

	// If full tunnel is requested (0.0.0.0/0 or ::/0), install /32 (or /128) host bypass routes
	// for each WireGuard peer endpoint via the existing physical gateway BEFORE adding tunnel routes!
	var physIfIndexV4, physIfIndexV6 uint32
	if cfg.HasFullTunnelV4() || cfg.HasFullTunnelV6() {
		for _, epIP := range uapi.ResolvedEndpointIPs {
			if (epIP.Is4() && cfg.HasFullTunnelV4()) || (epIP.Is6() && cfg.HasFullTunnelV6()) {
				br, ifIdx, err := installEndpointBypassRoute(epIP, luid)
				if err != nil {
					logs.Add("warn", "Could not pin bypass route for endpoint %s: %v", epIP, err)
				} else {
					if epIP.Is4() && physIfIndexV4 == 0 {
						physIfIndexV4 = ifIdx
					} else if epIP.Is6() && physIfIndexV6 == 0 {
						physIfIndexV6 = ifIdx
					}
					if br != nil {
						eng.bypassRoutes = append(eng.bypassRoutes, *br)
						logs.Add("info", "Pinned endpoint bypass route %s via %s", br.dest, br.nextHop)
					}
				}
			}
		}
	}

	// Configure IPv4 and IPv6 following official wireguard-windows order:
	// 1. SetRoutesForFamily FIRST (because it flushes routes on the LUID)
	// 2. SetIPAddressesForFamily SECOND (so Windows preserves the adapter's own local/on-link routes)
	// 3. Configure MibIPInterfaceRow (DadTransmits=0, RouterDiscoveryDisabled, MTU, Metric)
	// 4. SetDNS
	dnsAddrs := cfg.ParsedDNS()
	routeCount := 0
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		n, err := eng.configureFamily(family, prefixes, allowedIPs, dnsAddrs, uint32(mtu))
		if err != nil {
			_ = eng.Close()
			return nil, fmt.Errorf("configure Wintun adapter %s: %w", actualName, err)
		}
		routeCount += n
	}

	wgLogger := newDeviceLogger(logs, "wintun")
	bind := conn.NewDefaultBind()
	dev := device.NewDevice(tunDev, bind, wgLogger)
	eng.dev = dev

	if err := dev.IpcSet(uapi.Config); err != nil {
		_ = eng.Close()
		return nil, fmt.Errorf("apply WireGuard UAPI config: %w", err)
	}
	if err := dev.Up(); err != nil {
		_ = eng.Close()
		return nil, fmt.Errorf("bring up Wintun WireGuard device: %w", err)
	}

	// Also bind outer WireGuard UDP socket to the physical interface when full-tunneling
	// so outer encrypted packets can never loop back into the Wintun adapter.
	if bsi, ok := bind.(conn.BindSocketToInterface); ok {
		if physIfIndexV4 > 0 {
			if err := bsi.BindSocketToInterface4(physIfIndexV4, false); err != nil {
				logs.Add("warn", "BindSocketToInterface4(idx=%d): %v", physIfIndexV4, err)
			}
		}
		if physIfIndexV6 > 0 {
			if err := bsi.BindSocketToInterface6(physIfIndexV6, false); err != nil {
				logs.Add("warn", "BindSocketToInterface6(idx=%d): %v", physIfIndexV6, err)
			}
		}
	}

	logs.Add("info", "Wintun adapter %q active (MTU %d, %d routes). Moonlight can connect directly to your remote gaming PC IP.", actualName, mtu, routeCount)
	return eng, nil
}

func (e *wintunEngine) configureFamily(
	family winipcfg.AddressFamily,
	allPrefixes []netip.Prefix,
	allAllowed []netip.Prefix,
	allDNS []netip.Addr,
	mtu uint32,
) (int, error) {
	isV4 := family == windows.AF_INET

	var familyAddrs []netip.Prefix
	for _, p := range allPrefixes {
		if p.Addr().Is4() == isV4 {
			familyAddrs = append(familyAddrs, p)
		}
	}

	// Deduplicate routes for this address family.
	// For default routes (0.0.0.0/0 or ::/0), split into /1 halves so the host's physical
	// default route stays intact and tears down cleanly when the Wintun adapter closes.
	seen := make(map[winipcfg.RouteData]struct{})
	var familyRoutes []*winipcfg.RouteData
	hasDefault := false
	addRoute := func(dest netip.Prefix, nextHop netip.Addr) {
		rd := winipcfg.RouteData{
			Destination: dest.Masked(),
			NextHop:     nextHop,
			Metric:      0,
		}
		if _, dup := seen[rd]; dup {
			return
		}
		seen[rd] = struct{}{}
		r := rd
		familyRoutes = append(familyRoutes, &r)
	}

	for _, p := range allAllowed {
		if p.Addr().Is4() != isV4 {
			continue
		}
		if p.Bits() == 0 {
			hasDefault = true
			if isV4 {
				addRoute(netip.MustParsePrefix("0.0.0.0/1"), netip.IPv4Unspecified())
				addRoute(netip.MustParsePrefix("128.0.0.0/1"), netip.IPv4Unspecified())
			} else {
				addRoute(netip.MustParsePrefix("::/1"), netip.IPv6Unspecified())
				addRoute(netip.MustParsePrefix("8000::/1"), netip.IPv6Unspecified())
			}
			continue
		}
		nextHop := netip.IPv4Unspecified()
		if !isV4 {
			nextHop = netip.IPv6Unspecified()
		}
		addRoute(p, nextHop)
	}

	if len(familyAddrs) == 0 && len(familyRoutes) == 0 {
		return 0, nil
	}

	// 1. Set routes FIRST (SetRoutesForFamily flushes existing routes on this LUID).
	if len(familyRoutes) > 0 {
		if err := e.luid.SetRoutesForFamily(family, familyRoutes); err != nil {
			return 0, fmt.Errorf("set routes: %w", err)
		}
	}

	// 2. Set IP addresses SECOND so Windows creates and retains the adapter's local/on-link routes.
	if len(familyAddrs) > 0 {
		err := e.luid.SetIPAddressesForFamily(family, familyAddrs)
		if err == windows.ERROR_OBJECT_ALREADY_EXISTS {
			cleanupStaleDisconnectedIPs(family, familyAddrs, e.logs)
			err = e.luid.SetIPAddressesForFamily(family, familyAddrs)
		}
		if err != nil {
			return 0, fmt.Errorf("set IP addresses: %w", err)
		}
	}

	// 3. Configure IP interface row (disable DAD & router discovery, set MTU & metric).
	if ipif, err := e.luid.IPInterface(family); err == nil {
		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		ipif.DadTransmits = 0
		ipif.ManagedAddressConfigurationSupported = false
		ipif.OtherStatefulConfigurationSupported = false
		ipif.NLMTU = mtu
		ipif.UseAutomaticMetric = false
		if hasDefault {
			ipif.Metric = 0
		} else {
			ipif.Metric = 5
		}
		if err := ipif.Set(); err != nil {
			e.logs.Add("warn", "Failed to set interface parameters (family %d): %v", family, err)
		}
	}

	// 4. Configure DNS for this family if specified.
	var familyDNS []netip.Addr
	for _, d := range allDNS {
		if d.Is4() == isV4 {
			familyDNS = append(familyDNS, d)
		}
	}
	if len(familyDNS) > 0 {
		if err := e.luid.SetDNS(family, familyDNS, nil); err != nil {
			e.logs.Add("warn", "Failed to apply DNS (family %d): %v", family, err)
		}
	}

	return len(familyRoutes), nil
}

func cleanupStaleDisconnectedIPs(family winipcfg.AddressFamily, addresses []netip.Prefix, logs *LogBuffer) {
	want := make(map[netip.Addr]bool, len(addresses))
	for _, a := range addresses {
		want[a.Addr()] = true
	}
	adapters, err := winipcfg.GetAdaptersAddresses(family, winipcfg.GAAFlagDefault)
	if err != nil {
		return
	}
	for _, adapter := range adapters {
		if adapter.OperStatus == winipcfg.IfOperStatusUp {
			continue
		}
		for ua := adapter.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ip, ok := netip.AddrFromSlice(ua.Address.IP()); ok {
				ip = ip.Unmap()
				if want[ip] {
					prefix := netip.PrefixFrom(ip, int(ua.OnLinkPrefixLength))
					logs.Add("info", "Cleaning up stale IP %s from disconnected interface %q", prefix, adapter.FriendlyName())
					_ = adapter.LUID.DeleteIPAddress(prefix)
				}
			}
		}
	}
}

func installEndpointBypassRoute(endpointIP netip.Addr, excludeLUID winipcfg.LUID) (*bypassRoute, uint32, error) {
	family := winipcfg.AddressFamily(windows.AF_INET)
	if endpointIP.Is6() {
		family = winipcfg.AddressFamily(windows.AF_INET6)
	}
	table, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return nil, 0, err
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
		return nil, 0, nil
	}

	ifIdx := best.InterfaceIndex
	nextHop := best.NextHop.Addr()
	if !nextHop.IsValid() {
		return nil, ifIdx, nil
	}
	hostPrefix := netip.PrefixFrom(endpointIP, endpointIP.BitLen())
	if best.DestinationPrefix.Prefix() == hostPrefix {
		return nil, ifIdx, nil
	}

	if err := best.InterfaceLUID.AddRoute(hostPrefix, nextHop, 0); err != nil {
		return nil, ifIdx, err
	}
	return &bypassRoute{
		luid:    best.InterfaceLUID,
		dest:    hostPrefix,
		nextHop: nextHop,
	}, ifIdx, nil
}

func (e *wintunEngine) Mode() store.TunnelMode          { return store.ModeWintun }
func (e *wintunEngine) InterfaceName() string           { return e.ifName }
func (e *wintunEngine) AssignedIPs() []string           { return e.assignedIPs }
func (e *wintunEngine) MoonlightAddress() string        { return e.moonlightTarget }
func (e *wintunEngine) MoonlightTarget() string         { return e.moonlightTarget }
func (e *wintunEngine) ActiveForwards() []ActiveForward { return nil }
func (e *wintunEngine) Socks5Addr() string              { return "" }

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
