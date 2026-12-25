//go:build !windows

package tunnel

import (
	"context"
	"errors"

	"github.com/exztasy/wireguard-portable/internal/config"
	"github.com/exztasy/wireguard-portable/internal/store"
)

func startWintunEngine(_ context.Context, _ *store.Profile, _ *config.WGConfig, _ string, _ *LogBuffer) (Engine, error) {
	return nil, errors.New("Wintun virtual adapter mode is only available on Windows; use Moonlight Relay (No-Admin) mode on this OS")
}
