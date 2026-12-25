package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/exztasy/wireguard-portable/internal/config"
)

// TunnelMode specifies how the WireGuard tunnel is instantiated.
type TunnelMode string

const (
	// ModeWintun creates a native Windows Layer-3 Wintun adapter (requires Admin/UAC).
	ModeWintun TunnelMode = "wintun"
	// ModeRelay runs wireguard-go + gvisor/netstack purely in userspace and forwards
	// Moonlight/Sunshine TCP & UDP ports locally (works WITHOUT Admin privileges).
	ModeRelay TunnelMode = "relay"
)

// PortForward defines a custom TCP or UDP port forwarding rule for Relay mode.
type PortForward struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol"`   // "tcp", "udp", or "both"
	LocalAddr  string `json:"localAddr"`  // e.g. "127.0.0.1:3389"
	RemoteAddr string `json:"remoteAddr"` // e.g. "192.168.1.50:3389"
}

// Profile combines a standard WireGuard .conf with portable app & Moonlight settings.
type Profile struct {
	ID                  string        `json:"id"`
	Name                string        `json:"name"`
	Mode                TunnelMode    `json:"mode"`
	MoonlightEnabled    bool          `json:"moonlightEnabled"`
	MoonlightHost       string        `json:"moonlightHost"`       // Remote gaming PC IP inside VPN/LAN
	MoonlightBindIP     string        `json:"moonlightBindIP"`     // Local loopback bind IP (default 127.0.0.1)
	MoonlightPortOffset int           `json:"moonlightPortOffset"` // Sunshine port offset (default 0)
	EnableSocks5        bool          `json:"enableSocks5"`
	Socks5Addr          string        `json:"socks5Addr"`
	CustomForwards      []PortForward `json:"customForwards,omitempty"`
	RawConfig           string        `json:"rawConfig"`
	Parsed              *config.WGConfig `json:"parsed,omitempty"`
	CreatedAt           time.Time     `json:"createdAt"`
	UpdatedAt           time.Time     `json:"updatedAt"`
	LastConnectedAt     *time.Time    `json:"lastConnectedAt,omitempty"`
}

// profileMeta is persisted alongside <id>.conf as <id>.meta.json.
type profileMeta struct {
	ID                  string        `json:"id"`
	Name                string        `json:"name"`
	Mode                TunnelMode    `json:"mode"`
	MoonlightEnabled    bool          `json:"moonlightEnabled"`
	MoonlightHost       string        `json:"moonlightHost"`
	MoonlightBindIP     string        `json:"moonlightBindIP"`
	MoonlightPortOffset int           `json:"moonlightPortOffset"`
	EnableSocks5        bool          `json:"enableSocks5"`
	Socks5Addr          string        `json:"socks5Addr"`
	CustomForwards      []PortForward `json:"customForwards,omitempty"`
	CreatedAt           time.Time     `json:"createdAt"`
	UpdatedAt           time.Time     `json:"updatedAt"`
	LastConnectedAt     *time.Time    `json:"lastConnectedAt,omitempty"`
}

// Settings stores portable application preferences.
type Settings struct {
	MinimizeToTray       bool       `json:"minimizeToTray"`
	AutoConnectProfileID string     `json:"autoConnectProfileId"`
	DefaultMode          TunnelMode `json:"defaultMode"`
}

// DefaultSettings returns sensible initial portable app settings.
func DefaultSettings() Settings {
	return Settings{
		MinimizeToTray: true,
		DefaultMode:    ModeWintun,
	}
}

// Store manages portable profile files and settings on disk.
type Store struct {
	mu          sync.RWMutex
	baseDir     string
	profilesDir string
	isPortable  bool
}

// Open initializes the portable data directory.
// If explicitDir is empty, it prefers <exeDir>/data and falls back to user config dir if read-only.
func Open(explicitDir string) (*Store, error) {
	var targetDir string
	portable := true

	if explicitDir != "" {
		targetDir = explicitDir
	} else {
		exePath, err := os.Executable()
		if err == nil {
			exeDir := filepath.Dir(exePath)
			candidate := filepath.Join(exeDir, "data")
			if err := ensureWritableDir(candidate); err == nil {
				targetDir = candidate
			}
		}
		if targetDir == "" {
			portable = false
			cfgRoot, err := os.UserConfigDir()
			if err != nil {
				cfgRoot = os.TempDir()
			}
			targetDir = filepath.Join(cfgRoot, "WireGuardPortable")
		}
	}

	profilesDir := filepath.Join(targetDir, "profiles")
	if err := os.MkdirAll(profilesDir, 0o700); err != nil {
		return nil, fmt.Errorf("create portable data dir %q: %w", profilesDir, err)
	}

	return &Store{
		baseDir:     targetDir,
		profilesDir: profilesDir,
		isPortable:  portable,
	}, nil
}

func ensureWritableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	probe := filepath.Join(dir, ".write-probe")
	f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_ = f.Close()
	_ = os.Remove(probe)
	return nil
}

// BaseDir returns the root data directory path.
func (s *Store) BaseDir() string { return s.baseDir }

// ProfilesDir returns the directory where .conf and .meta.json files live.
func (s *Store) ProfilesDir() string { return s.profilesDir }

// IsPortable reports whether data is stored alongside the executable (or explicit portable dir).
func (s *Store) IsPortable() bool { return s.isPortable }

// ListProfiles loads all profiles from the portable profiles directory.
// Plain .conf files dropped manually into profiles/ are automatically discovered.
func (s *Store) ListProfiles() ([]Profile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entries, err := os.ReadDir(s.profilesDir)
	if err != nil {
		return nil, fmt.Errorf("read profiles dir: %w", err)
	}

	var profiles []Profile
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".conf") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		if !isSafeID(id) {
			continue
		}
		p, err := s.loadProfileLocked(id)
		if err != nil {
			continue
		}
		profiles = append(profiles, *p)
	}

	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].Name != profiles[j].Name {
			return strings.ToLower(profiles[i].Name) < strings.ToLower(profiles[j].Name)
		}
		return profiles[i].CreatedAt.Before(profiles[j].CreatedAt)
	})
	return profiles, nil
}

// GetProfile loads a single profile by ID.
func (s *Store) GetProfile(id string) (*Profile, error) {
	if !isSafeID(id) {
		return nil, errors.New("invalid profile ID")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadProfileLocked(id)
}

func (s *Store) loadProfileLocked(id string) (*Profile, error) {
	confPath := filepath.Join(s.profilesDir, id+".conf")
	metaPath := filepath.Join(s.profilesDir, id+".meta.json")

	rawBytes, err := os.ReadFile(confPath)
	if err != nil {
		return nil, err
	}
	rawConf := string(rawBytes)
	parsed, parseErr := config.ParseWGConfig(rawConf)

	var meta profileMeta
	if metaBytes, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(metaBytes, &meta)
	}

	info, _ := os.Stat(confPath)
	modTime := time.Now().UTC()
	if info != nil {
		modTime = info.ModTime().UTC()
	}

	if meta.ID == "" {
		meta.ID = id
	}
	if meta.Name == "" {
		meta.Name = id
	}
	if meta.Mode != ModeWintun && meta.Mode != ModeRelay {
		meta.Mode = ModeWintun
	}
	if meta.MoonlightBindIP == "" {
		meta.MoonlightBindIP = "127.0.0.1"
	}
	if meta.Socks5Addr == "" {
		meta.Socks5Addr = "127.0.0.1:1080"
	}
	if meta.MoonlightHost == "" && parseErr == nil && parsed != nil {
		meta.MoonlightHost = parsed.SuggestMoonlightHost()
	}
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = modTime
	}
	if meta.UpdatedAt.IsZero() {
		meta.UpdatedAt = modTime
	}

	return &Profile{
		ID:                  meta.ID,
		Name:                meta.Name,
		Mode:                meta.Mode,
		MoonlightEnabled:    meta.MoonlightEnabled,
		MoonlightHost:       meta.MoonlightHost,
		MoonlightBindIP:     meta.MoonlightBindIP,
		MoonlightPortOffset: meta.MoonlightPortOffset,
		EnableSocks5:        meta.EnableSocks5,
		Socks5Addr:          meta.Socks5Addr,
		CustomForwards:      meta.CustomForwards,
		RawConfig:           rawConf,
		Parsed:              parsed,
		CreatedAt:           meta.CreatedAt,
		UpdatedAt:           meta.UpdatedAt,
		LastConnectedAt:     meta.LastConnectedAt,
	}, nil
}

// SaveProfile creates or updates a profile after validating its WireGuard configuration.
func (s *Store) SaveProfile(p Profile) (*Profile, error) {
	parsed, err := config.ParseWGConfig(p.RawConfig)
	if err != nil {
		return nil, fmt.Errorf("invalid WireGuard config: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	if p.ID == "" {
		p.ID = generateProfileID(p.Name)
		p.CreatedAt = now
	} else {
		if !isSafeID(p.ID) {
			return nil, errors.New("invalid profile ID")
		}
		if existing, err := s.loadProfileLocked(p.ID); err == nil {
			p.CreatedAt = existing.CreatedAt
			if p.LastConnectedAt == nil {
				p.LastConnectedAt = existing.LastConnectedAt
			}
		} else if p.CreatedAt.IsZero() {
			p.CreatedAt = now
		}
	}

	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		p.Name = "WireGuard Tunnel"
	}
	if p.Mode != ModeWintun && p.Mode != ModeRelay {
		p.Mode = ModeWintun
	}
	if strings.TrimSpace(p.MoonlightBindIP) == "" {
		p.MoonlightBindIP = "127.0.0.1"
	}
	if strings.TrimSpace(p.Socks5Addr) == "" {
		p.Socks5Addr = "127.0.0.1:1080"
	}
	if strings.TrimSpace(p.MoonlightHost) == "" {
		p.MoonlightHost = parsed.SuggestMoonlightHost()
	}
	p.UpdatedAt = now
	p.Parsed = parsed

	confPath := filepath.Join(s.profilesDir, p.ID+".conf")
	metaPath := filepath.Join(s.profilesDir, p.ID+".meta.json")

	if err := atomicWriteFile(confPath, []byte(strings.TrimSpace(p.RawConfig)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write profile conf: %w", err)
	}

	meta := profileMeta{
		ID:                  p.ID,
		Name:                p.Name,
		Mode:                p.Mode,
		MoonlightEnabled:    p.MoonlightEnabled,
		MoonlightHost:       p.MoonlightHost,
		MoonlightBindIP:     p.MoonlightBindIP,
		MoonlightPortOffset: p.MoonlightPortOffset,
		EnableSocks5:        p.EnableSocks5,
		Socks5Addr:          p.Socks5Addr,
		CustomForwards:      p.CustomForwards,
		CreatedAt:           p.CreatedAt,
		UpdatedAt:           p.UpdatedAt,
		LastConnectedAt:     p.LastConnectedAt,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal profile metadata: %w", err)
	}
	if err := atomicWriteFile(metaPath, metaBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write profile metadata: %w", err)
	}

	return &p, nil
}

// MarkConnected records the last connection timestamp on a profile.
func (s *Store) MarkConnected(id string) error {
	p, err := s.GetProfile(id)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	p.LastConnectedAt = &now
	_, err = s.SaveProfile(*p)
	return err
}

// DeleteProfile removes a profile's .conf and .meta.json files.
func (s *Store) DeleteProfile(id string) error {
	if !isSafeID(id) {
		return errors.New("invalid profile ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	confPath := filepath.Join(s.profilesDir, id+".conf")
	metaPath := filepath.Join(s.profilesDir, id+".meta.json")
	if err := os.Remove(confPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = os.Remove(metaPath)
	return nil
}

// LoadSettings reads portable app settings from settings.json.
func (s *Store) LoadSettings() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()

	settings := DefaultSettings()
	data, err := os.ReadFile(filepath.Join(s.baseDir, "settings.json"))
	if err != nil {
		return settings
	}
	_ = json.Unmarshal(data, &settings)
	if settings.DefaultMode != ModeWintun && settings.DefaultMode != ModeRelay {
		settings.DefaultMode = ModeWintun
	}
	return settings
}

// SaveSettings writes portable app settings to settings.json.
func (s *Store) SaveSettings(settings Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if settings.DefaultMode != ModeWintun && settings.DefaultMode != ModeRelay {
		settings.DefaultMode = ModeWintun
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(s.baseDir, "settings.json"), data, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	// On Windows, os.Rename fails if target exists in some cases; remove fallback handles it safely.
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmp, path); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

func generateProfileID(name string) string {
	var slug strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			slug.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			if slug.Len() > 0 && slug.String()[slug.Len()-1] != '-' {
				slug.WriteByte('-')
			}
		}
		if slug.Len() >= 20 {
			break
		}
	}
	prefix := strings.Trim(slug.String(), "-")
	if prefix == "" {
		prefix = "tunnel"
	}
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(suffix[:]))
}

func isSafeID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}
