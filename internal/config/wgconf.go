package config

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// DefaultMTU is the standard WireGuard MTU over 1500-byte Ethernet/IPv4.
const DefaultMTU = 1420

// WGConfig represents a parsed standard WireGuard .conf configuration.
type WGConfig struct {
	Interface InterfaceConfig `json:"interface"`
	Peers     []PeerConfig    `json:"peers"`
}

// InterfaceConfig corresponds to the [Interface] section of a WireGuard .conf file.
type InterfaceConfig struct {
	PrivateKey string   `json:"privateKey"`
	PublicKey  string   `json:"publicKey,omitempty"` // derived automatically
	Addresses  []string `json:"addresses"`
	DNS        []string `json:"dns,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
	ListenPort int      `json:"listenPort,omitempty"`
}

// PeerConfig corresponds to a [Peer] section of a WireGuard .conf file.
type PeerConfig struct {
	PublicKey           string   `json:"publicKey"`
	PresharedKey        string   `json:"presharedKey,omitempty"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowedIPs"`
	PersistentKeepalive int      `json:"persistentKeepalive,omitempty"`
}

// KeyPair holds a generated Curve25519 WireGuard keypair in base64 encoding.
type KeyPair struct {
	PrivateKey string `json:"privateKey"`
	PublicKey  string `json:"publicKey"`
}

// UAPIResult holds the generated UAPI configuration string and resolved peer endpoint IPs.
type UAPIResult struct {
	Config              string
	ResolvedEndpointIPs []netip.Addr
}

// GenerateKeyPair creates a new random WireGuard Curve25519 keypair.
func GenerateKeyPair() (KeyPair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return KeyPair{}, fmt.Errorf("generate random key: %w", err)
	}
	// RFC 7748 clamping matching `wg genkey`
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, fmt.Errorf("derive public key: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv[:]),
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

// GeneratePresharedKey creates a random 32-byte base64 preshared key.
func GeneratePresharedKey() (string, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", fmt.Errorf("generate preshared key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(key[:]), nil
}

// DerivePublicKey derives the base64 WireGuard public key from a base64 private key.
func DerivePublicKey(privateKeyB64 string) (string, error) {
	raw, err := decodeKey(privateKeyB64)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("derive public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// Base64KeyToHex converts a 32-byte base64 WireGuard key to 64-char lowercase hex for UAPI.
func Base64KeyToHex(keyB64 string) (string, error) {
	raw, err := decodeKey(keyB64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func decodeKey(keyB64 string) ([]byte, error) {
	trimmed := strings.TrimSpace(keyB64)
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("invalid key length: got %d bytes, want 32", len(raw))
	}
	return raw, nil
}

// ParseWGConfig parses a standard WireGuard INI-style .conf string.
func ParseWGConfig(raw string) (*WGConfig, error) {
	cfg := &WGConfig{}
	section := ""
	var currentPeer *PeerConfig

	scanner := bufio.NewScanner(strings.NewReader(raw))
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		// Strip BOM if present on line 1
		if lineNum == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
			line = strings.TrimSpace(line)
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Strip inline comments preceded by whitespace
		if idx := strings.IndexAny(line, "#;"); idx > 0 {
			if line[idx-1] == ' ' || line[idx-1] == '\t' {
				line = strings.TrimSpace(line[:idx])
			}
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			secName := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch secName {
			case "interface":
				section = "interface"
				currentPeer = nil
			case "peer":
				section = "peer"
				cfg.Peers = append(cfg.Peers, PeerConfig{})
				currentPeer = &cfg.Peers[len(cfg.Peers)-1]
			default:
				return nil, fmt.Errorf("line %d: unknown section [%s]", lineNum, secName)
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", lineNum)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.Interface.PrivateKey = val
			case "address":
				cfg.Interface.Addresses = append(cfg.Interface.Addresses, splitCSV(val)...)
			case "dns":
				cfg.Interface.DNS = append(cfg.Interface.DNS, splitCSV(val)...)
			case "mtu":
				mtu, err := strconv.Atoi(val)
				if err != nil || mtu < 576 || mtu > 65535 {
					return nil, fmt.Errorf("line %d: invalid MTU %q", lineNum, val)
				}
				cfg.Interface.MTU = mtu
			case "listenport":
				port, err := strconv.Atoi(val)
				if err != nil || port < 0 || port > 65535 {
					return nil, fmt.Errorf("line %d: invalid ListenPort %q", lineNum, val)
				}
				cfg.Interface.ListenPort = port
			case "table", "preup", "postup", "predown", "postdown", "saveconfig", "fwmark":
				// Ignored gracefully for portable compatibility with wg-quick configs.
			default:
				// Ignore unknown optional directives for forward compatibility.
			}
		case "peer":
			if currentPeer == nil {
				return nil, fmt.Errorf("line %d: peer directive outside [Peer] section", lineNum)
			}
			switch key {
			case "publickey":
				currentPeer.PublicKey = val
			case "presharedkey":
				currentPeer.PresharedKey = val
			case "endpoint":
				currentPeer.Endpoint = val
			case "allowedips":
				currentPeer.AllowedIPs = append(currentPeer.AllowedIPs, splitCSV(val)...)
			case "persistentkeepalive":
				if strings.EqualFold(val, "off") {
					currentPeer.PersistentKeepalive = 0
				} else {
					ka, err := strconv.Atoi(val)
					if err != nil || ka < 0 || ka > 65535 {
						return nil, fmt.Errorf("line %d: invalid PersistentKeepalive %q", lineNum, val)
					}
					currentPeer.PersistentKeepalive = ka
				}
			}
		default:
			return nil, fmt.Errorf("line %d: directive %q outside any section", lineNum, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	pub, err := DerivePublicKey(cfg.Interface.PrivateKey)
	if err == nil {
		cfg.Interface.PublicKey = pub
	}
	return cfg, nil
}

// Validate checks that the WireGuard configuration has valid keys, addresses, and peers.
func (c *WGConfig) Validate() error {
	if strings.TrimSpace(c.Interface.PrivateKey) == "" {
		return errors.New("[Interface] PrivateKey is required")
	}
	if _, err := decodeKey(c.Interface.PrivateKey); err != nil {
		return fmt.Errorf("[Interface] PrivateKey: %w", err)
	}
	if len(c.Interface.Addresses) == 0 {
		return errors.New("[Interface] Address is required")
	}
	for _, a := range c.Interface.Addresses {
		if _, err := ParsePrefixOrAddr(a); err != nil {
			return fmt.Errorf("[Interface] Address %q: %w", a, err)
		}
	}
	for _, d := range c.Interface.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			// Skip DNS search domains gracefully if non-IP; only validate IP-like entries
			if strings.ContainsAny(d, ":") || isLikelyIPv4(d) {
				return fmt.Errorf("[Interface] DNS %q: %w", d, err)
			}
		}
	}
	if len(c.Peers) == 0 {
		return errors.New("at least one [Peer] section is required")
	}
	for i, p := range c.Peers {
		if strings.TrimSpace(p.PublicKey) == "" {
			return fmt.Errorf("[Peer #%d] PublicKey is required", i+1)
		}
		if _, err := decodeKey(p.PublicKey); err != nil {
			return fmt.Errorf("[Peer #%d] PublicKey: %w", i+1, err)
		}
		if p.PresharedKey != "" {
			if _, err := decodeKey(p.PresharedKey); err != nil {
				return fmt.Errorf("[Peer #%d] PresharedKey: %w", i+1, err)
			}
		}
		if p.Endpoint != "" {
			if _, _, err := net.SplitHostPort(p.Endpoint); err != nil {
				return fmt.Errorf("[Peer #%d] Endpoint %q: must be host:port", i+1, p.Endpoint)
			}
		}
		if len(p.AllowedIPs) == 0 {
			return fmt.Errorf("[Peer #%d] AllowedIPs is required", i+1)
		}
		for _, aip := range p.AllowedIPs {
			if _, err := ParsePrefixOrAddr(aip); err != nil {
				return fmt.Errorf("[Peer #%d] AllowedIPs %q: %w", i+1, aip, err)
			}
		}
	}
	return nil
}

// EffectiveMTU returns the configured MTU or DefaultMTU (1420) if unset.
func (c *WGConfig) EffectiveMTU() int {
	if c.Interface.MTU > 0 {
		return c.Interface.MTU
	}
	return DefaultMTU
}

// ParsedAddresses returns the interface addresses as netip.Prefix slices.
func (c *WGConfig) ParsedAddresses() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(c.Interface.Addresses))
	for _, s := range c.Interface.Addresses {
		p, err := ParsePrefixOrAddr(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ParsedLocalAddrs returns the bare IP addresses from [Interface] Address.
func (c *WGConfig) ParsedLocalAddrs() ([]netip.Addr, error) {
	prefixes, err := c.ParsedAddresses()
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(prefixes))
	for _, p := range prefixes {
		addrs = append(addrs, p.Addr())
	}
	return addrs, nil
}

// ParsedDNS returns the numeric IP addresses from [Interface] DNS.
func (c *WGConfig) ParsedDNS() []netip.Addr {
	out := make([]netip.Addr, 0, len(c.Interface.DNS))
	for _, s := range c.Interface.DNS {
		if addr, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, addr)
		}
	}
	return out
}

// ParsedAllowedIPs returns all AllowedIPs across all peers as normalized prefixes.
func (c *WGConfig) ParsedAllowedIPs() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, peer := range c.Peers {
		for _, aip := range peer.AllowedIPs {
			p, err := ParsePrefixOrAddr(aip)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
		}
	}
	return out, nil
}

// HasFullTunnelV4 reports whether any peer routes 0.0.0.0/0.
func (c *WGConfig) HasFullTunnelV4() bool {
	for _, peer := range c.Peers {
		for _, aip := range peer.AllowedIPs {
			if p, err := ParsePrefixOrAddr(aip); err == nil {
				if p.Addr().Is4() && p.Bits() == 0 {
					return true
				}
			}
		}
	}
	return false
}

// HasFullTunnelV6 reports whether any peer routes ::/0.
func (c *WGConfig) HasFullTunnelV6() bool {
	for _, peer := range c.Peers {
		for _, aip := range peer.AllowedIPs {
			if p, err := ParsePrefixOrAddr(aip); err == nil {
				if p.Addr().Is6() && p.Bits() == 0 {
					return true
				}
			}
		}
	}
	return false
}

// SuggestMoonlightHost guesses a sensible default gaming host IP from the config
// (e.g., an explicit /32 private AllowedIP or the .1 gateway of the VPN subnet).
func (c *WGConfig) SuggestMoonlightHost() string {
	// First prefer an explicit /32 IPv4 AllowedIP in a private range
	for _, peer := range c.Peers {
		for _, aip := range peer.AllowedIPs {
			if p, err := ParsePrefixOrAddr(aip); err == nil {
				if p.Addr().Is4() && p.Bits() == 32 && p.Addr().IsPrivate() {
					return p.Addr().String()
				}
			}
		}
	}
	// Next try deriving .1 from the client's IPv4 WireGuard address (common server IP)
	for _, s := range c.Interface.Addresses {
		if p, err := ParsePrefixOrAddr(s); err == nil && p.Addr().Is4() {
			b := p.Addr().As4()
			if b[3] != 1 {
				b[3] = 1
				return netip.AddrFrom4(b).String()
			}
		}
	}
	return ""
}

// FormatWGConfig serializes a WGConfig back to standard WireGuard .conf INI format.
func FormatWGConfig(c *WGConfig) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(c.Interface.PrivateKey))
	if len(c.Interface.Addresses) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(c.Interface.Addresses, ", "))
	}
	if len(c.Interface.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.Interface.DNS, ", "))
	}
	if c.Interface.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.Interface.MTU)
	}
	if c.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", c.Interface.ListenPort)
	}

	for _, p := range c.Peers {
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(p.PublicKey))
		if strings.TrimSpace(p.PresharedKey) != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", strings.TrimSpace(p.PresharedKey))
		}
		if strings.TrimSpace(p.Endpoint) != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", strings.TrimSpace(p.Endpoint))
		}
		if len(p.AllowedIPs) > 0 {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(p.AllowedIPs, ", "))
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.PersistentKeepalive)
		}
	}
	return b.String()
}

// ToUAPI converts the WireGuard configuration into wireguard-go's UAPI key=value format,
// resolving peer endpoint hostnames to numeric IP:port values.
func (c *WGConfig) ToUAPI(ctx context.Context) (*UAPIResult, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	privHex, err := Base64KeyToHex(c.Interface.PrivateKey)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	if c.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.Interface.ListenPort)
	}

	var resolvedIPs []netip.Addr
	seenIPs := make(map[netip.Addr]struct{})

	for _, peer := range c.Peers {
		pubHex, err := Base64KeyToHex(peer.PublicKey)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "public_key=%s\n", pubHex)

		if strings.TrimSpace(peer.PresharedKey) != "" {
			pskHex, err := Base64KeyToHex(peer.PresharedKey)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
		}

		if strings.TrimSpace(peer.Endpoint) != "" {
			resolvedAddrPort, err := ResolveEndpoint(ctx, peer.Endpoint)
			if err != nil {
				return nil, fmt.Errorf("resolve endpoint %q: %w", peer.Endpoint, err)
			}
			fmt.Fprintf(&b, "endpoint=%s\n", resolvedAddrPort.String())
			addr := resolvedAddrPort.Addr().Unmap()
			if _, ok := seenIPs[addr]; !ok {
				seenIPs[addr] = struct{}{}
				resolvedIPs = append(resolvedIPs, addr)
			}
		}

		for _, aip := range peer.AllowedIPs {
			prefix, err := ParsePrefixOrAddr(aip)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "allowed_ip=%s\n", prefix.Masked().String())
		}

		if peer.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", peer.PersistentKeepalive)
		}
	}

	return &UAPIResult{
		Config:              b.String(),
		ResolvedEndpointIPs: resolvedIPs,
	}, nil
}

// ResolveEndpoint resolves a host:port endpoint into a numeric netip.AddrPort.
// Prefers IPv4 when DNS returns both A and AAAA records for better NAT traversal compatibility.
func ResolveEndpoint(ctx context.Context, endpoint string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, fmt.Errorf("invalid port %q", portStr)
	}

	// Already a literal IP?
	if addr, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
	}

	resolveCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("DNS lookup failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("no IP addresses found for %q", host)
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() {
			return netip.AddrPortFrom(ip, uint16(port)), nil
		}
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}

// ParsePrefixOrAddr parses either a CIDR prefix ("10.0.0.2/24") or a bare IP ("10.0.0.2").
func ParsePrefixOrAddr(s string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(s)
	if strings.Contains(trimmed, "/") {
		return netip.ParsePrefix(trimmed)
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func isLikelyIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if _, err := strconv.Atoi(p); err != nil {
			return false
		}
	}
	return true
}
