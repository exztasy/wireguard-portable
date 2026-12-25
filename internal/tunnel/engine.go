package tunnel

import (
	"context"
	"net"

	"github.com/exztasy/wireguard-portable/internal/store"
)

// Engine is the runtime interface implemented by both Wintun (L3 adapter) and Relay (userspace netstack).
type Engine interface {
	Mode() store.TunnelMode
	InterfaceName() string
	AssignedIPs() []string
	MoonlightAddress() string
	MoonlightTarget() string
	ActiveForwards() []ActiveForward
	Socks5Addr() string
	Stats() (ipcStats, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Close() error
}
