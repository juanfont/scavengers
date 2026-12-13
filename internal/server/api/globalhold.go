package api

import "net/http"

// GlobalHoldHandler serves GET /api/hold for any signed-in user: whether
// scav-server hold --all has paused lending on every machine.
func (a *App) GlobalHoldHandler(w http.ResponseWriter, r *http.Request) {
	on, err := a.enrol.GlobalHold(r.Context())
	if err != nil {
		a.logger.Error().Err(err).Msg("Reading the global hold")
		http.Error(w, "could not read the global hold", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Hold bool `json:"hold"`
	}{on})
}
