package api

import (
	"net/http"
	"sort"
	"strings"

	"github.com/juanfont/scavengers/internal/joinproto"
)

// CLIConfigHandler serves GET /api/cli/config. It needs no session, the CLI
// reads it before it has logged in. It holds nothing secret.
func (a *App) CLIConfigHandler(w http.ResponseWriter, r *http.Request) {
	cfg := joinproto.CLIConfig{
		Issuer:    a.config.OIDC.Issuer,
		ClientID:  a.config.OIDC.CLIClientID,
		APIServer: strings.TrimRight(a.config.AdvertiseURL, "/") + "/k8s",
		Classes:   []joinproto.ClassSlot{},
		Teams:     a.config.TeamNames(),
	}
	sort.Strings(cfg.Teams)
	for name, slot := range a.config.Slots {
		cfg.Classes = append(cfg.Classes, joinproto.ClassSlot{
			Name: name, CPU: slot.CPU.String(), Memory: slot.Memory.String(),
		})
	}
	sort.Slice(cfg.Classes, func(i, j int) bool { return cfg.Classes[i].Name < cfg.Classes[j].Name })
	writeJSON(w, http.StatusOK, cfg)
}
