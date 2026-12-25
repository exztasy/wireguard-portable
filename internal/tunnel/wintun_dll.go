package tunnel

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/exztasy/wireguard-portable/internal/platform"
)

const (
	// Official signed Wintun 0.14.1 archive URL and verified SHA-256 checksum.
	WintunDownloadURL    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	WintunArchiveSHA256  = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	WintunArchiveVersion = "0.14.1"
)

var (
	// ErrElevationRequired indicates Wintun mode requires Windows Administrator privileges.
	ErrElevationRequired = errors.New("administrator privileges required for Wintun full-tunnel mode")
	// ErrWintunMissing indicates wintun.dll could not be located.
	ErrWintunMissing = errors.New("wintun.dll not found")
)

// EnsureWintunDLL checks for wintun.dll next to the executable or in dataDir/bin.
// If the binary was compiled with embedded wintun.dll, it extracts it automatically.
// Returns the directory containing wintun.dll (and configures Windows DLL search path).
func EnsureWintunDLL(dataDir string) (string, error) {
	candidates := []string{}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Dir(exe))
	}
	if dataDir != "" {
		candidates = append(candidates, filepath.Join(dataDir, "bin"))
		candidates = append(candidates, dataDir)
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, cwd)
	}

	for _, dir := range candidates {
		dllPath := filepath.Join(dir, "wintun.dll")
		if info, err := os.Stat(dllPath); err == nil && !info.IsDir() && info.Size() > 0 {
			_ = platform.SetDLLSearchDir(dir)
			return dllPath, nil
		}
	}

	// If embedded wintun.dll was compiled into this binary, extract it to dataDir/bin (or exe dir).
	if len(embeddedWintunDLL) > 0 {
		targetDir := filepath.Join(dataDir, "bin")
		if dataDir == "" {
			if exe, err := os.Executable(); err == nil {
				targetDir = filepath.Dir(exe)
			}
		}
		if err := os.MkdirAll(targetDir, 0o700); err != nil {
			return "", fmt.Errorf("create wintun dir: %w", err)
		}
		dllPath := filepath.Join(targetDir, "wintun.dll")
		if err := os.WriteFile(dllPath, embeddedWintunDLL, 0o755); err != nil {
			return "", fmt.Errorf("extract embedded wintun.dll: %w", err)
		}
		_ = platform.SetDLLSearchDir(targetDir)
		return dllPath, nil
	}

	return "", ErrWintunMissing
}

// HasWintunDLL reports whether wintun.dll is available on disk or embedded in the binary.
func HasWintunDLL(dataDir string) bool {
	if len(embeddedWintunDLL) > 0 {
		return true
	}
	_, err := EnsureWintunDLL(dataDir)
	return err == nil
}

// DownloadOfficialWintun downloads the official signed Wintun 0.14.1 ZIP from wintun.net,
// verifies its SHA-256 hash, and extracts the matching architecture wintun.dll into destDir.
func DownloadOfficialWintun(ctx context.Context, destDir string) (string, error) {
	arch := wintunArchDir(runtime.GOARCH)
	targetEntry := "wintun/bin/" + arch + "/wintun.dll"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, WintunDownloadURL, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download wintun: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download wintun: HTTP %d", resp.StatusCode)
	}

	zipBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return "", fmt.Errorf("read wintun archive: %w", err)
	}

	sum := sha256.Sum256(zipBytes)
	gotHash := hex.EncodeToString(sum[:])
	if gotHash != WintunArchiveSHA256 {
		return "", fmt.Errorf("wintun checksum mismatch: got %s, want %s", gotHash, WintunArchiveSHA256)
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return "", fmt.Errorf("open wintun zip: %w", err)
	}

	var dllData []byte
	for _, f := range zr.File {
		if f.Name == targetEntry {
			rc, err := f.Open()
			if err != nil {
				return "", err
			}
			dllData, err = io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				return "", err
			}
			break
		}
	}
	if len(dllData) == 0 {
		return "", fmt.Errorf("wintun.dll for arch %s not found in archive", arch)
	}

	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", err
	}
	dllPath := filepath.Join(destDir, "wintun.dll")
	if err := os.WriteFile(dllPath, dllData, 0o755); err != nil {
		return "", fmt.Errorf("write wintun.dll: %w", err)
	}
	_ = platform.SetDLLSearchDir(destDir)
	return dllPath, nil
}

func wintunArchDir(goarch string) string {
	switch goarch {
	case "arm64":
		return "arm64"
	case "386":
		return "x86"
	case "arm":
		return "arm"
	default:
		return "amd64"
	}
}
