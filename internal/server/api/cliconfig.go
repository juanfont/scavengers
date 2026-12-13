package api

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/clientip"
)

const (
	// releaseRateLimit is how many release downloads, binary or .sig, one
	// address or IPv6 /64 may make an hour. releaseRateKeys caps how many
	// addresses the limiter tracks.
	releaseRateLimit = 30
	releaseRateKeys  = 100000
	// releaseConcurrent is how many binaries the server sends at once.
	releaseConcurrent = 4
)

func newReleaseLimiter() *rateLimiter {
	return newRateLimiter(releaseRateLimit, time.Hour, releaseRateKeys)
}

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
	if a.release != nil {
		cfg.Version, cfg.SHA256 = a.release.Version, a.release.SHA256
	}
	for name, slot := range a.config.Slots {
		cfg.Classes = append(cfg.Classes, joinproto.ClassSlot{
			Name: name, CPU: slot.CPU.String(), Memory: slot.Memory.String(),
		})
	}
	sort.Slice(cfg.Classes, func(i, j int) bool { return cfg.Classes[i].Name < cfg.Classes[j].Name })
	writeJSON(w, http.StatusOK, cfg)
}

// SetRelease sets the scav served to the CLI. Nil serves none.
func (a *App) SetRelease(rel *agentapi.Release) { a.release = rel }

// CLIReleaseHandler serves GET /api/cli/release/scav and its .sig. It needs
// no session, the CLI checks the signature. It serves only the carried scav.
func (a *App) CLIReleaseHandler(w http.ResponseWriter, r *http.Request) {
	if a.release == nil {
		http.Error(w, "this server carries no scav", http.StatusNotFound)
		return
	}
	if !a.releaseLimiter.allow(rateKey(clientip.FromRequest(r))) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	body, ctype := a.release.Data, "application/octet-stream"
	if r.URL.Path == joinproto.CLIReleasePath+".sig" {
		body, ctype = a.release.Sig, "text/plain; charset=utf-8"
	} else {
		// Only the binary is big enough to need a slot.
		select {
		case a.releaseSlots <- struct{}{}:
			defer func() { <-a.releaseSlots }()
		default:
			w.Header().Set("Retry-After", "30")
			http.Error(w, "busy, try again shortly", http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}
