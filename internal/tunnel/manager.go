package tunnel

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/exztasy/wireguard-portable/internal/config"
	"github.com/exztasy/wireguard-portable/internal/store"
)

// Manager owns the active WireGuard tunnel, live telemetry loop, log buffer, and subscribers.
type Manager struct {
	store *store.Store
	logs  *LogBuffer

	mu           sync.RWMutex
	engine       Engine
	status       StatusSnapshot
	pollCancel   context.CancelFunc
	lastSampleAt time.Time
	lastTxBytes  uint64
	lastRxBytes  uint64

	subMu      sync.RWMutex
	statusSubs map[int]func(StatusSnapshot)
	logSubs    map[int]func(LogEntry)
	nextSubID  int
}

// NewManager constructs a Tunnel Manager backed by the given portable Store.
func NewManager(st *store.Store) *Manager {
	m := &Manager{
		store:      st,
		status:     StatusSnapshot{State: StateDisconnected},
		statusSubs: make(map[int]func(StatusSnapshot)),
		logSubs:    make(map[int]func(LogEntry)),
	}
	m.logs = NewLogBuffer(500, func(entry LogEntry) {
		m.broadcastLog(entry)
	})
	m.logs.Add("info", "WireGuard Portable ready (data dir: %s)", st.BaseDir())
	return m
}

// Logs returns the tunnel log buffer.
func (m *Manager) Logs() *LogBuffer { return m.logs }

// Status returns a deep copy of the current live tunnel status snapshot.
func (m *Manager) Status() StatusSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneSnapshot(m.status)
}

// SubscribeStatus registers a callback invoked whenever tunnel status or telemetry updates.
func (m *Manager) SubscribeStatus(fn func(StatusSnapshot)) func() {
	m.subMu.Lock()
	m.nextSubID++
	id := m.nextSubID
	m.statusSubs[id] = fn
	m.subMu.Unlock()
	return func() {
		m.subMu.Lock()
		delete(m.statusSubs, id)
		m.subMu.Unlock()
	}
}

// SubscribeLogs registers a callback invoked whenever a new log line is emitted.
func (m *Manager) SubscribeLogs(fn func(LogEntry)) func() {
	m.subMu.Lock()
	m.nextSubID++
	id := m.nextSubID
	m.logSubs[id] = fn
	m.subMu.Unlock()
	return func() {
		m.subMu.Lock()
		delete(m.logSubs, id)
		m.subMu.Unlock()
	}
}

// Connect starts the WireGuard tunnel for the specified profile (optionally overriding mode).
func (m *Manager) Connect(ctx context.Context, profileID string, modeOverride store.TunnelMode) (StatusSnapshot, error) {
	profile, err := m.store.GetProfile(profileID)
	if err != nil {
		return m.Status(), fmt.Errorf("load profile %q: %w", profileID, err)
	}
	cfg, err := config.ParseWGConfig(profile.RawConfig)
	if err != nil {
		return m.Status(), fmt.Errorf("parse profile config: %w", err)
	}

	mode := profile.Mode
	if modeOverride == store.ModeWintun || modeOverride == store.ModeRelay {
		mode = modeOverride
	}
	if mode != store.ModeWintun && mode != store.ModeRelay {
		mode = store.ModeWintun
	}

	// Disconnect any currently active tunnel first
	_ = m.Disconnect()

	m.mu.Lock()
	m.status = StatusSnapshot{
		State:       StateConnecting,
		ProfileID:   profile.ID,
		ProfileName: profile.Name,
		Mode:        mode,
	}
	m.mu.Unlock()
	m.broadcastStatus()
	m.logs.Add("info", "Connecting profile %q using %s mode...", profile.Name, mode)

	var eng Engine
	switch mode {
	case store.ModeWintun:
		eng, err = startWintunEngine(ctx, profile, cfg, m.store.BaseDir(), m.logs)
	case store.ModeRelay:
		eng, err = startRelayEngine(ctx, profile, cfg, m.logs)
	default:
		err = fmt.Errorf("unsupported tunnel mode %q", mode)
	}

	if err != nil {
		m.mu.Lock()
		m.status = StatusSnapshot{
			State:          StateError,
			ProfileID:      profile.ID,
			ProfileName:    profile.Name,
			Mode:           mode,
			Error:          err.Error(),
			NeedsElevation: errors.Is(err, ErrElevationRequired),
			NeedsWintunDLL: errors.Is(err, ErrWintunMissing),
		}
		snap := cloneSnapshot(m.status)
		m.mu.Unlock()
		m.logs.Add("error", "Connection failed: %v", err)
		m.broadcastStatus()
		return snap, err
	}

	now := time.Now().UTC()
	pollCtx, pollCancel := context.WithCancel(context.Background())

	m.mu.Lock()
	m.engine = eng
	m.pollCancel = pollCancel
	m.lastSampleAt = now
	m.lastTxBytes = 0
	m.lastRxBytes = 0
	m.status = StatusSnapshot{
		State:            StateConnected,
		ProfileID:        profile.ID,
		ProfileName:      profile.Name,
		Mode:             eng.Mode(),
		InterfaceName:    eng.InterfaceName(),
		AssignedIPs:      eng.AssignedIPs(),
		ConnectedAt:      &now,
		MoonlightAddress: eng.MoonlightAddress(),
		MoonlightTarget:  eng.MoonlightTarget(),
		ActiveForwards:   eng.ActiveForwards(),
		Socks5Addr:       eng.Socks5Addr(),
		History:          make([]RateSample, 0, 60),
	}
	snap := cloneSnapshot(m.status)
	m.mu.Unlock()

	_ = m.store.MarkConnected(profile.ID)
	m.broadcastStatus()

	go m.pollLoop(pollCtx, eng)
	return snap, nil
}

// Disconnect cleanly shuts down the active tunnel and restores system state.
func (m *Manager) Disconnect() error {
	m.mu.Lock()
	eng := m.engine
	cancel := m.pollCancel
	if eng == nil {
		if m.status.State != StateDisconnected {
			m.status = StatusSnapshot{State: StateDisconnected}
			m.mu.Unlock()
			m.broadcastStatus()
			return nil
		}
		m.mu.Unlock()
		return nil
	}
	profileName := m.status.ProfileName
	m.engine = nil
	m.pollCancel = nil
	m.status.State = StateDisconnecting
	m.mu.Unlock()
	m.broadcastStatus()

	if cancel != nil {
		cancel()
	}

	m.logs.Add("info", "Disconnecting profile %q...", profileName)
	err := eng.Close()

	m.mu.Lock()
	m.status = StatusSnapshot{State: StateDisconnected}
	m.mu.Unlock()
	if err != nil {
		m.logs.Add("warn", "Disconnect finished with warning: %v", err)
	} else {
		m.logs.Add("info", "Disconnected cleanly.")
	}
	m.broadcastStatus()
	return err
}

func (m *Manager) pollLoop(ctx context.Context, eng Engine) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			st, err := eng.Stats()
			if err != nil {
				continue
			}
			m.mu.Lock()
			if m.engine != eng {
				m.mu.Unlock()
				return
			}
			dt := now.Sub(m.lastSampleAt).Seconds()
			if dt <= 0 {
				dt = 1
			}
			var txRate, rxRate float64
			if st.TxBytes >= m.lastTxBytes {
				txRate = float64(st.TxBytes-m.lastTxBytes) / dt
			}
			if st.RxBytes >= m.lastRxBytes {
				rxRate = float64(st.RxBytes-m.lastRxBytes) / dt
			}
			m.lastTxBytes = st.TxBytes
			m.lastRxBytes = st.RxBytes
			m.lastSampleAt = now

			m.status.TxBytes = st.TxBytes
			m.status.RxBytes = st.RxBytes
			m.status.TxRateBps = txRate
			m.status.RxRateBps = rxRate
			m.status.LastHandshakeSec = st.LastHandshakeSec
			if st.Endpoint != "" {
				m.status.Endpoint = st.Endpoint
			}
			if m.status.ConnectedAt != nil {
				m.status.UptimeSec = int64(time.Since(*m.status.ConnectedAt).Seconds())
			}

			sample := RateSample{
				Timestamp: now.UnixMilli(),
				TxBps:     txRate,
				RxBps:     rxRate,
			}
			if len(m.status.History) >= 60 {
				copy(m.status.History, m.status.History[1:])
				m.status.History[len(m.status.History)-1] = sample
			} else {
				m.status.History = append(m.status.History, sample)
			}
			m.mu.Unlock()
			m.broadcastStatus()
		}
	}
}

type sunshineServerInfo struct {
	HostName   string `xml:"hostname"`
	AppVersion string `xml:"appversion"`
	GfeVersion string `xml:"GfeVersion"`
}

// ProbeMoonlight tests connectivity and measures RTT latency to a Sunshine / NVIDIA GameStream host
// over the currently active WireGuard tunnel (works in both Wintun and Relay mode!).
func (m *Manager) ProbeMoonlight(ctx context.Context, host string, portOffset int) MoonlightProbeResult {
	m.mu.RLock()
	eng := m.engine
	status := m.status
	m.mu.RUnlock()

	host = strings.TrimSpace(host)
	if host == "" {
		host = status.MoonlightTarget
	}
	httpPort := 47989 + portOffset
	connectAddr := host
	if status.Mode == store.ModeRelay && status.MoonlightAddress != "" {
		connectAddr = status.MoonlightAddress
	}

	res := MoonlightProbeResult{
		TargetHost:  host,
		ConnectAddr: connectAddr,
		Port:        httpPort,
	}

	if host == "" {
		res.Error = "No remote Gaming PC IP configured"
		return res
	}
	if eng == nil {
		res.Error = "Connect a WireGuard tunnel first to probe your gaming PC"
		return res
	}

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	targetAddr := net.JoinHostPort(host, strconv.Itoa(httpPort))
	start := time.Now()
	conn, err := eng.DialContext(probeCtx, "tcp", targetAddr)
	if err != nil {
		res.Error = fmt.Sprintf("Cannot reach %s over tunnel: %v", targetAddr, err)
		m.logs.Add("warn", "Moonlight probe to %s failed: %v", targetAddr, err)
		return res
	}
	latency := float64(time.Since(start).Microseconds()) / 1000.0
	res.LatencyMs = float64(int(latency*10)) / 10.0
	res.Reachable = true
	_ = conn.Close()

	// Try querying Sunshine /serverinfo XML over the tunnel for hostname & version
	transport := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return eng.DialContext(dctx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, fmt.Sprintf("http://%s/serverinfo", targetAddr), nil)
	if err == nil {
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			var info sunshineServerInfo
			if xml.Unmarshal(body, &info) == nil && info.HostName != "" {
				res.HostName = info.HostName
				res.AppVersion = info.AppVersion
				res.StatusMsg = fmt.Sprintf("Sunshine/GameStream host %q ready (%.1f ms)", info.HostName, res.LatencyMs)
			} else {
				res.StatusMsg = fmt.Sprintf("Port %d reachable (%.1f ms)", httpPort, res.LatencyMs)
			}
		} else {
			res.StatusMsg = fmt.Sprintf("TCP %d reachable (%.1f ms)", httpPort, res.LatencyMs)
		}
	}

	m.logs.Add("info", "Moonlight probe OK: %s -> %s", targetAddr, res.StatusMsg)
	return res
}

func (m *Manager) broadcastStatus() {
	snap := m.Status()
	m.subMu.RLock()
	subs := make([]func(StatusSnapshot), 0, len(m.statusSubs))
	for _, fn := range m.statusSubs {
		subs = append(subs, fn)
	}
	m.subMu.RUnlock()
	for _, fn := range subs {
		fn(snap)
	}
}

func (m *Manager) broadcastLog(entry LogEntry) {
	m.subMu.RLock()
	subs := make([]func(LogEntry), 0, len(m.logSubs))
	for _, fn := range m.logSubs {
		subs = append(subs, fn)
	}
	m.subMu.RUnlock()
	for _, fn := range subs {
		fn(entry)
	}
}

func cloneSnapshot(s StatusSnapshot) StatusSnapshot {
	out := s
	if s.AssignedIPs != nil {
		out.AssignedIPs = append([]string(nil), s.AssignedIPs...)
	}
	if s.ActiveForwards != nil {
		out.ActiveForwards = append([]ActiveForward(nil), s.ActiveForwards...)
	}
	if s.History != nil {
		out.History = append([]RateSample(nil), s.History...)
	}
	if s.ConnectedAt != nil {
		t := *s.ConnectedAt
		out.ConnectedAt = &t
	}
	return out
}
