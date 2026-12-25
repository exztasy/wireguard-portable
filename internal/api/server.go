package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/exztasy/wireguard-portable/internal/config"
	"github.com/exztasy/wireguard-portable/internal/platform"
	"github.com/exztasy/wireguard-portable/internal/store"
	"github.com/exztasy/wireguard-portable/internal/tunnel"
	"github.com/exztasy/wireguard-portable/internal/ui"
)

// AppVersion is displayed in the GUI and API bootstrap payload.
const AppVersion = "1.0.0"

// Options configures the local HTTP/SSE API server.
type Options struct {
	ListenAddr      string // e.g. "127.0.0.1:0" for ephemeral port
	OnBeforeElevate func() // invoked before ShellExecute("runas") to release single-instance lock
	OnQuit          func() // invoked when user triggers UAC relaunch or quit from API
	OnProfiles      func() // invoked when profiles change so tray menu can refresh
}

// Server serves the embedded GUI and authenticated localhost JSON + SSE API.
type Server struct {
	store    *store.Store
	manager  *tunnel.Manager
	opts     Options
	token    string
	listener net.Listener
	httpSrv  *http.Server

	mu sync.Mutex
}

// SystemInfo summarizes host capabilities for the portable GUI.
type SystemInfo struct {
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Version      string `json:"version"`
	IsElevated   bool   `json:"isElevated"`
	HasWintunDLL bool   `json:"hasWintunDll"`
	DataDir      string `json:"dataDir"`
	IsPortable   bool   `json:"isPortable"`
}

// New creates and starts listening on a localhost-only HTTP server.
func New(st *store.Store, mgr *tunnel.Manager, opts Options) (*Server, error) {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", opts.ListenAddr, err)
	}

	var tokBytes [24]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		_ = ln.Close()
		return nil, err
	}

	s := &Server{
		store:    st,
		manager:  mgr,
		opts:     opts,
		token:    hex.EncodeToString(tokBytes[:]),
		listener: ln,
	}

	mux := http.NewServeMux()
	s.registerRoutes(mux)

	s.httpSrv = &http.Server{
		Handler:           s.securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		_ = s.httpSrv.Serve(ln)
	}()

	return s, nil
}

// URL returns the authenticated localhost URL to open in WebView2 or a browser.
func (s *Server) URL() string {
	return fmt.Sprintf("http://%s/?token=%s", s.listener.Addr().String(), s.token)
}

// BaseURL returns the base localhost URL without the token query parameter.
func (s *Server) BaseURL() string {
	return fmt.Sprintf("http://%s", s.listener.Addr().String())
}

// Token returns the per-session auth token.
func (s *Server) Token() string {
	return s.token
}

// Close shuts down the HTTP server gracefully.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Block cross-origin browser requests to localhost API
		if origin := r.Header.Get("Origin"); origin != "" {
			allowed := "http://" + r.Host
			if origin != allowed {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provided := r.Header.Get("X-WG-Token")
		if provided == "" {
			provided = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	staticFS := ui.StaticFS()
	fileServer := http.FileServer(http.FS(staticFS))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			data, err := fs.ReadFile(staticFS, "index.html")
			if err != nil {
				http.Error(w, "UI asset missing", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(data)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/bootstrap", s.requireAuth(s.handleBootstrap))
	mux.HandleFunc("/api/events", s.requireAuth(s.handleSSE))
	mux.HandleFunc("/api/profiles", s.requireAuth(s.handleProfiles))
	mux.HandleFunc("/api/profiles/", s.requireAuth(s.handleProfileByID))
	mux.HandleFunc("/api/profiles/import", s.requireAuth(s.handleImportProfile))
	mux.HandleFunc("/api/profiles/parse", s.requireAuth(s.handleParseConfig))
	mux.HandleFunc("/api/keys/generate", s.requireAuth(s.handleGenerateKeys))
	mux.HandleFunc("/api/tunnel/connect", s.requireAuth(s.handleConnect))
	mux.HandleFunc("/api/tunnel/disconnect", s.requireAuth(s.handleDisconnect))
	mux.HandleFunc("/api/moonlight/probe", s.requireAuth(s.handleMoonlightProbe))
	mux.HandleFunc("/api/wintun/download", s.requireAuth(s.handleDownloadWintun))
	mux.HandleFunc("/api/system/elevate", s.requireAuth(s.handleElevate))
	mux.HandleFunc("/api/system/open-data-dir", s.requireAuth(s.handleOpenDataDir))
	mux.HandleFunc("/api/settings", s.requireAuth(s.handleSettings))
	mux.HandleFunc("/api/logs/clear", s.requireAuth(s.handleClearLogs))
}

func (s *Server) systemInfo() SystemInfo {
	return SystemInfo{
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Version:      AppVersion,
		IsElevated:   platform.IsElevated(),
		HasWintunDLL: tunnel.HasWintunDLL(s.store.BaseDir()),
		DataDir:      s.store.BaseDir(),
		IsPortable:   s.store.IsPortable(),
	}
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	profiles, err := s.store.ListProfiles()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"system":         s.systemInfo(),
		"settings":       s.store.LoadSettings(),
		"profiles":       profiles,
		"status":         s.manager.Status(),
		"logs":           s.manager.Logs().Entries(),
		"moonlightPorts": tunnel.MoonlightPorts(0),
	})
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	type sseMsg struct {
		event string
		data  []byte
	}
	ch := make(chan sseMsg, 64)
	send := func(event string, payload any) {
		b, err := json.Marshal(payload)
		if err != nil {
			return
		}
		select {
		case ch <- sseMsg{event: event, data: b}:
		default:
		}
	}

	unsubStatus := s.manager.SubscribeStatus(func(snap tunnel.StatusSnapshot) {
		send("status", snap)
	})
	defer unsubStatus()

	unsubLog := s.manager.SubscribeLogs(func(entry tunnel.LogEntry) {
		send("log", entry)
	})
	defer unsubLog()

	// Send immediate initial status frame
	send("status", s.manager.Status())

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.event, msg.data)
			flusher.Flush()
		case <-keepalive.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		profiles, err := s.store.ListProfiles()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, profiles)

	case http.MethodPost:
		var p store.Profile
		if err := decodeJSON(r, &p); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		saved, err := s.store.SaveProfile(p)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.notifyProfilesChanged()
		writeJSON(w, http.StatusCreated, saved)

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleProfileByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/profiles/")
	if id == "" || strings.Contains(id, "/") {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		p, err := s.store.GetProfile(id)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, p)

	case http.MethodPut:
		var p store.Profile
		if err := decodeJSON(r, &p); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		p.ID = id
		saved, err := s.store.SaveProfile(p)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.notifyProfilesChanged()
		writeJSON(w, http.StatusOK, saved)

	case http.MethodDelete:
		if st := s.manager.Status(); st.ProfileID == id && st.State == tunnel.StateConnected {
			_ = s.manager.Disconnect()
		}
		if err := s.store.DeleteProfile(id); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.notifyProfilesChanged()
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleImportProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Name          string           `json:"name"`
		Filename      string           `json:"filename"`
		RawConfig     string           `json:"rawConfig"`
		Mode          store.TunnelMode `json:"mode"`
		MoonlightHost string           `json:"moonlightHost"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	parsed, err := config.ParseWGConfig(req.RawConfig)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" && req.Filename != "" {
		base := filepath.Base(req.Filename)
		name = strings.TrimSuffix(base, filepath.Ext(base))
	}
	if name == "" {
		name = "Imported Tunnel"
	}

	mode := req.Mode
	if mode != store.ModeWintun && mode != store.ModeRelay {
		if platform.IsElevated() {
			mode = store.ModeWintun
		} else {
			mode = s.store.LoadSettings().DefaultMode
		}
	}

	mlHost := strings.TrimSpace(req.MoonlightHost)
	if mlHost == "" {
		mlHost = parsed.SuggestMoonlightHost()
	}

	saved, err := s.store.SaveProfile(store.Profile{
		Name:             name,
		Mode:             mode,
		MoonlightEnabled: true,
		MoonlightHost:    mlHost,
		MoonlightBindIP:  "127.0.0.1",
		Socks5Addr:       "127.0.0.1:1080",
		RawConfig:        req.RawConfig,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.notifyProfilesChanged()
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleParseConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		RawConfig string `json:"rawConfig"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	parsed, err := config.ParseWGConfig(req.RawConfig)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":                  true,
		"parsed":                 parsed,
		"suggestedMoonlightHost": parsed.SuggestMoonlightHost(),
		"fullTunnelV4":           parsed.HasFullTunnelV4(),
	})
}

func (s *Server) handleGenerateKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	kp, err := config.GenerateKeyPair()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	psk, err := config.GeneratePresharedKey()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"privateKey":   kp.PrivateKey,
		"publicKey":    kp.PublicKey,
		"presharedKey": psk,
	})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ProfileID string           `json:"profileId"`
		Mode      store.TunnelMode `json:"mode"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ProfileID == "" {
		writeJSONError(w, http.StatusBadRequest, "profileId is required")
		return
	}
	snap, err := s.manager.Connect(r.Context(), req.ProfileID, req.Mode)
	if err != nil {
		statusCode := http.StatusBadRequest
		if errors.Is(err, tunnel.ErrElevationRequired) || errors.Is(err, tunnel.ErrWintunMissing) {
			statusCode = http.StatusPreconditionFailed
		}
		writeJSON(w, statusCode, map[string]any{
			"error":  err.Error(),
			"status": snap,
		})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.manager.Disconnect(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.manager.Status())
}

func (s *Server) handleMoonlightProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Host       string `json:"host"`
		PortOffset int    `json:"portOffset"`
	}
	_ = decodeJSON(r, &req)
	res := s.manager.ProbeMoonlight(r.Context(), req.Host, req.PortOffset)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDownloadWintun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	destDir := filepath.Join(s.store.BaseDir(), "bin")
	s.manager.Logs().Add("info", "Downloading official signed Wintun %s from wintun.net...", tunnel.WintunArchiveVersion)
	dllPath, err := tunnel.DownloadOfficialWintun(r.Context(), destDir)
	if err != nil {
		s.manager.Logs().Add("error", "Wintun download failed: %v", err)
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.manager.Logs().Add("info", "Verified SHA-256 and extracted wintun.dll to %s", dllPath)
	writeJSON(w, http.StatusOK, map[string]any{
		"path":   dllPath,
		"system": s.systemInfo(),
	})
}

func (s *Server) handleElevate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		AutoConnectID string `json:"autoConnectId"`
	}
	_ = decodeJSON(r, &req)

	var extraArgs []string
	if req.AutoConnectID != "" {
		extraArgs = append(extraArgs, "--connect", req.AutoConnectID, "--mode", string(store.ModeWintun))
	}
	if err := platform.RelaunchElevated(extraArgs...); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// UAC succeeded and the elevated child is waiting on --wait-for-pid for this process to exit.
	// Cleanly disconnect any active tunnel, release the single-instance lock, and quit immediately.
	_ = s.manager.Disconnect()
	if s.opts.OnBeforeElevate != nil {
		s.opts.OnBeforeElevate()
	}

	writeJSON(w, http.StatusOK, map[string]bool{"relaunching": true})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	if s.opts.OnQuit != nil {
		go func() {
			time.Sleep(50 * time.Millisecond)
			s.opts.OnQuit()
		}()
	}
}

func (s *Server) handleOpenDataDir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := platform.OpenFolder(s.store.BaseDir()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"path": s.store.BaseDir()})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.LoadSettings())
	case http.MethodPut:
		var settings store.Settings
		if err := decodeJSON(r, &settings); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.store.SaveSettings(settings); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, s.store.LoadSettings())
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.manager.Logs().Clear()
	writeJSON(w, http.StatusOK, map[string]bool{"cleared": true})
}

func (s *Server) notifyProfilesChanged() {
	if s.opts.OnProfiles != nil {
		s.opts.OnProfiles()
	}
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
