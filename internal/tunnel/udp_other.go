//go:build !windows

package tunnel

import "net"

func configureUDPSocket(_ *net.UDPConn) {}
