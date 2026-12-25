package tunnel

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/exztasy/wireguard-portable/internal/store"
)

// State represents the lifecycle state of the WireGuard tunnel.
type State string

const (
	StateDisconnected  State = "disconnected"
	StateConnecting    State = "connecting"
	StateConnected     State = "connected"
	StateDisconnecting State = "disconnecting"
	StateError         State = "error"
)

// MoonlightPortSpec defines a Moonlight / Sunshine network port.
type MoonlightPortSpec struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"` // "tcp" or "udp"
	Port     int    `json:"port"`
}

// MoonlightPorts returns the complete set of TCP & UDP ports required by Moonlight / Sunshine
// with an optional Sunshine port offset (default 0).
func MoonlightPorts(offset int) []MoonlightPortSpec {
	return []MoonlightPortSpec{
		{Name: "Moonlight HTTPS", Protocol: "tcp", Port: 47984 + offset},
		{Name: "Moonlight HTTP", Protocol: "tcp", Port: 47989 + offset},
		{Name: "Sunshine Web UI", Protocol: "tcp", Port: 47990 + offset},
		{Name: "Moonlight RTSP TCP", Protocol: "tcp", Port: 48010 + offset},
		{Name: "Moonlight Video UDP", Protocol: "udp", Port: 47998 + offset},
		{Name: "Moonlight Control UDP", Protocol: "udp", Port: 47999 + offset},
		{Name: "Moonlight Audio UDP", Protocol: "udp", Port: 48000 + offset},
		{Name: "Moonlight Mic UDP", Protocol: "udp", Port: 48002 + offset},
		{Name: "Moonlight RTSP UDP", Protocol: "udp", Port: 48010 + offset},
	}
}

// ActiveForward describes a live port forward or proxy running in Relay mode.
type ActiveForward struct {
	Name       string `json:"name"`
	Protocol   string `json:"protocol"`
	LocalAddr  string `json:"localAddr"`
	RemoteAddr string `json:"remoteAddr"`
}

// RateSample is one timestamped throughput data point for the live UI chart.
type RateSample struct {
	Timestamp int64   `json:"ts"`
	TxBps     float64 `json:"txBps"`
	RxBps     float64 `json:"rxBps"`
}

// StatusSnapshot is the full real-time status streamed to the GUI and tray.
type StatusSnapshot struct {
	State            State            `json:"state"`
	ProfileID        string           `json:"profileId,omitempty"`
	ProfileName      string           `json:"profileName,omitempty"`
	Mode             store.TunnelMode `json:"mode,omitempty"`
	Error            string           `json:"error,omitempty"`
	NeedsElevation   bool             `json:"needsElevation,omitempty"`
	NeedsWintunDLL   bool             `json:"needsWintunDll,omitempty"`
	InterfaceName    string           `json:"interfaceName,omitempty"`
	AssignedIPs      []string         `json:"assignedIps,omitempty"`
	Endpoint         string           `json:"endpoint,omitempty"`
	TxBytes          uint64           `json:"txBytes"`
	RxBytes          uint64           `json:"rxBytes"`
	TxRateBps        float64          `json:"txRateBps"`
	RxRateBps        float64          `json:"rxRateBps"`
	LastHandshakeSec int64            `json:"lastHandshakeSec"`
	ConnectedAt      *time.Time       `json:"connectedAt,omitempty"`
	UptimeSec        int64            `json:"uptimeSec"`
	MoonlightAddress string           `json:"moonlightAddress,omitempty"`
	MoonlightTarget  string           `json:"moonlightTarget,omitempty"`
	ActiveForwards   []ActiveForward  `json:"activeForwards,omitempty"`
	Socks5Addr       string           `json:"socks5Addr,omitempty"`
	History          []RateSample     `json:"history,omitempty"`
}

// MoonlightProbeResult holds the result of probing a Sunshine/GameStream host over the tunnel.
type MoonlightProbeResult struct {
	TargetHost  string  `json:"targetHost"`
	ConnectAddr string  `json:"connectAddr"`
	Port        int     `json:"port"`
	Reachable   bool    `json:"reachable"`
	LatencyMs   float64 `json:"latencyMs"`
	HostName    string  `json:"hostName,omitempty"`
	AppVersion  string  `json:"appVersion,omitempty"`
	StatusMsg   string  `json:"statusMsg,omitempty"`
	Error       string  `json:"error,omitempty"`
}

// LogEntry represents a single structured log line in the live tunnel log buffer.
type LogEntry struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"` // "info", "warn", "error", "debug"
	Message   string `json:"message"`
}

// LogBuffer is a bounded thread-safe ring buffer of tunnel log lines.
type LogBuffer struct {
	mu      sync.RWMutex
	entries []LogEntry
	max     int
	nextID  int64
	onLog   func(LogEntry)
}

// NewLogBuffer creates a LogBuffer retaining the most recent maxEntries lines.
func NewLogBuffer(maxEntries int, onLog func(LogEntry)) *LogBuffer {
	if maxEntries <= 0 {
		maxEntries = 400
	}
	return &LogBuffer{
		entries: make([]LogEntry, 0, maxEntries),
		max:     maxEntries,
		onLog:   onLog,
	}
}

// Add appends a new log entry and notifies any subscriber.
func (lb *LogBuffer) Add(level, format string, args ...any) {
	msg := strings.TrimSpace(fmt.Sprintf(format, args...))
	if msg == "" {
		return
	}
	lb.mu.Lock()
	lb.nextID++
	entry := LogEntry{
		ID:        lb.nextID,
		Timestamp: time.Now().Format("15:04:05.000"),
		Level:     level,
		Message:   msg,
	}
	if len(lb.entries) >= lb.max {
		copy(lb.entries, lb.entries[1:])
		lb.entries[len(lb.entries)-1] = entry
	} else {
		lb.entries = append(lb.entries, entry)
	}
	cb := lb.onLog
	lb.mu.Unlock()

	if cb != nil {
		cb(entry)
	}
}

// Entries returns a copy of all buffered log entries.
func (lb *LogBuffer) Entries() []LogEntry {
	lb.mu.RLock()
	defer lb.mu.RUnlock()
	out := make([]LogEntry, len(lb.entries))
	copy(out, lb.entries)
	return out
}

// Clear empties the log buffer.
func (lb *LogBuffer) Clear() {
	lb.mu.Lock()
	lb.entries = lb.entries[:0]
	lb.mu.Unlock()
}

type ipcStats struct {
	TxBytes          uint64
	RxBytes          uint64
	LastHandshakeSec int64
	Endpoint         string
}

func parseIPCStats(raw string) ipcStats {
	var st ipcStats
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "tx_bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				st.TxBytes += n
			}
		case "rx_bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				st.RxBytes += n
			}
		case "last_handshake_time_sec":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > st.LastHandshakeSec {
				st.LastHandshakeSec = n
			}
		case "endpoint":
			if st.Endpoint == "" && v != "" {
				st.Endpoint = v
			}
		}
	}
	return st
}
