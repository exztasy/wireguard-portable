//go:build windows

package tunnel

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// configureUDPSocket disables Windows SIO_UDP_CONNRESET so ICMP Port Unreachable responses
// from closed local client ports do not trigger WSAECONNRESET errors in ReadFromUDP.
func configureUDPSocket(pc *net.UDPConn) {
	if pc == nil {
		return
	}
	raw, err := pc.SyscallConn()
	if err != nil {
		return
	}
	const sioUDPConnReset = 0x9800000C
	_ = raw.Control(func(fd uintptr) {
		var flag uint32 = 0
		var bytesReturned uint32
		_ = windows.WSAIoctl(
			windows.Handle(fd),
			sioUDPConnReset,
			(*byte)(unsafe.Pointer(&flag)),
			uint32(unsafe.Sizeof(flag)),
			nil,
			0,
			&bytesReturned,
			nil,
			0,
		)
	})
}
