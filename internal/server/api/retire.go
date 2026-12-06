package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/auth"
	"github.com/juanfont/scavengers/internal/server/clientip"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
)

// leaveRefused is the one answer to every leave that is not let through, so an
// unknown incarnation and a bad signature cannot be told apart.
const leaveRefused = "not signed by a known incarnation"

// LeaveHandler serves POST /api/leave. It needs no session: the request must be
// signed by the key of the incarnation it names. A valid leave retires that
// incarnation and answers 200, even while some cleanup step is still pending; the
// Retirer retries those.
func (a *App) LeaveHandler(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEnrolBody))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req joinproto.LeaveRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id, node, key, err := a.enrol.IncarnationKey(r.Context(), req.IncarnationID, req.NodeName)
	if err != nil && !errors.Is(err, enrol.ErrNotFound) {
		a.logger.Error().Err(err).Msg("Looking up a leaving incarnation")
		http.Error(w, "could not leave", http.StatusInternalServerError)
		return
	}
	if err != nil || joinproto.Verify(key, r.Header, r.Method, r.URL.EscapedPath(), body, time.Now()) != nil {
		http.Error(w, leaveRefused, http.StatusUnauthorized)
		return
	}

	err = a.enrol.Retire(r.Context(), id)
	switch {
	case err == nil:
	case errors.Is(err, enrol.ErrCleanupPending):
		a.logger.Warn().Err(err).Str("node", node).Msg("Incarnation left. Cleanup is retried")
	default:
		a.logger.Error().Err(err).Str("node", node).Msg("Retiring a leaving incarnation")
		http.Error(w, "could not leave", http.StatusInternalServerError)
		return
	}

	// No user acts here; the incarnation's key signed the request.
	entry := types.NewAuditLog(nil, "incarnation.leave", "incarnation", node).
		WithChanges(map[string]interface{}{"incarnation_id": id, "node_name": node, "state": enrol.StateRetired}).
		WithIPAddress(clientip.FromRequest(r)).
		WithUserAgent(r.UserAgent())
	if err := a.db.CreateAuditLog(r.Context(), entry); err != nil {
		a.logger.Error().Err(err).Msg("Writing audit log")
	}
	writeJSON(w, http.StatusOK, map[string]string{"node_name": node, "state": enrol.StateRetired})
}

type retireMachineResponse struct {
	MachineID string `json:"machine_id"`
	// Retired names the incarnations this call retired.
	Retired []string `json:"retired"`
}

// RetireMachineHandler serves POST /api/machines/{id}/retire for an admin in admin
// mode. It retires the machine and every install of it; its join tokens stop
// working. It answers 200 even while some cleanup step is still pending.
func (a *App) RetireMachineHandler(w http.ResponseWriter, r *http.Request) {
	if !a.inAdminMode(r) {
		http.Error(w, "admin mode required", http.StatusForbidden)
		return
	}
	machineID := mux.Vars(r)["id"]
	retired, err := a.enrol.RetireMachine(r.Context(), machineID)
	switch {
	case err == nil:
	case errors.Is(err, enrol.ErrNotFound):
		http.Error(w, "no such machine", http.StatusNotFound)
		return
	case errors.Is(err, enrol.ErrCleanupPending):
		a.logger.Warn().Err(err).Str("machine", machineID).Msg("Machine retired. Cleanup is retried")
	default:
		a.logger.Error().Err(err).Str("machine", machineID).Msg("Retiring machine")
		http.Error(w, "could not retire machine", http.StatusInternalServerError)
		return
	}
	if retired == nil {
		retired = []string{}
	}

	entry := auth.NewAuditLogWithContext(r.Context(), "machine.retire", "machine", machineID).
		WithChanges(map[string]interface{}{"retired": retired}).
		WithIPAddress(clientip.FromRequest(r)).
		WithUserAgent(r.UserAgent())
	if err := a.db.CreateAuditLog(r.Context(), entry); err != nil {
		a.logger.Error().Err(err).Msg("Writing audit log")
	}
	writeJSON(w, http.StatusOK, retireMachineResponse{MachineID: machineID, Retired: retired})
}
