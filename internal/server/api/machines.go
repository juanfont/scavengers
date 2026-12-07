package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/auth"
	"github.com/juanfont/scavengers/internal/server/clientip"
	"github.com/juanfont/scavengers/internal/server/controller"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
)

const (
	maxEnrolBody = 16 << 10

	// enrolRateLimit is how many enrol requests one address, or IPv6 /64, may make
	// a minute. enrolRateKeys caps how many addresses the limiter tracks.
	enrolRateLimit = 10
	enrolRateKeys  = 100000
)

type createMachineRequest struct {
	Class string `json:"class"`
	// Team is optional. A machine with none lends nothing.
	Team string `json:"team"`
}

type createMachineResponse struct {
	Machine enrol.Machine `json:"machine"`
	// Token is shown once. The server keeps only its hash.
	Token string `json:"token"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// badRequestText is the part of an ErrBadRequest worth showing the caller.
func badRequestText(err error) string {
	msg := strings.TrimPrefix(err.Error(), enrol.ErrBadRequest.Error()+": ")
	if msg == "" || msg == err.Error() {
		return "bad request"
	}
	return msg
}

// inAdminMode reports whether the signed in user is an admin with admin mode on,
// and not impersonating someone.
func (a *App) inAdminMode(r *http.Request) bool {
	user := auth.GetUserFromContext(r.Context())
	if user == nil || !user.IsAdmin {
		return false
	}
	if _, _, impersonating := auth.GetImpersonationContext(r.Context()); impersonating {
		return false
	}
	sess, err := a.sessionStore.Get(r, a.config.Session.CookieName)
	if err != nil {
		return false
	}
	state, ok := sess.Values["admin_mode"].(types.AdminModeState)
	return ok && state.Enabled && !state.IsExpired(a.config.AdminModeTimeout)
}

// ListMachinesHandler serves GET /api/machines: the user's own machines, or all of
// them for an admin in admin mode.
func (a *App) ListMachinesHandler(w http.ResponseWriter, r *http.Request) {
	user := auth.GetUserFromContext(r.Context())
	var (
		ms  []enrol.Machine
		err error
	)
	if a.inAdminMode(r) {
		ms, err = a.enrol.Machines(r.Context())
	} else {
		ms, err = a.enrol.MachinesOf(r.Context(), user.Email)
	}
	if err != nil {
		a.logger.Error().Err(err).Msg("Listing machines")
		http.Error(w, "could not list machines", http.StatusInternalServerError)
		return
	}
	var views map[string]controller.View
	if a.views != nil {
		views = a.views()
	}
	out := make([]listedMachine, 0, len(ms))
	for _, m := range ms {
		out = append(out, withState(m, views))
	}
	writeJSON(w, http.StatusOK, out)
}

// listedMachine is a machine with its state from the controller's last pass.
type listedMachine struct {
	enrol.Machine
	// Phase is the agent's last reported phase, empty without a report.
	Phase string   `json:"phase"`
	Holds []string `json:"holds"`
	// LastReport is null when the machine has not reported since the server
	// started.
	LastReport *time.Time `json:"last_report"`
	Lending    bool       `json:"lending"`
	// LendingReason says why the machine does not lend, empty while it does.
	LendingReason string `json:"lending_reason"`
}

// withState adds the controller's view of m. views is nil before the
// controller's first pass. A machine it has no view of has no bound node.
func withState(m enrol.Machine, views map[string]controller.View) listedMachine {
	out := listedMachine{Machine: m, Holds: []string{}}
	v, ok := views[m.ID]
	switch {
	case ok:
		out.Phase, out.Lending, out.LendingReason = v.Phase, v.Lending, v.Reason
		if v.Holds != nil {
			out.Holds = v.Holds
		}
		if !v.LastReport.IsZero() {
			at := v.LastReport
			out.LastReport = &at
		}
	case m.RetiredAt != nil || m.State == enrol.StateRetired:
		out.LendingReason = "retired"
	case m.State == "":
		out.LendingReason = "not joined"
	case m.State == enrol.StatePending:
		out.LendingReason = "not approved"
	case views == nil:
		out.LendingReason = "warming up"
	default:
		out.LendingReason = "no node"
	}
	return out
}

// SetViews sets where the machine list reads each machine's state. Call it
// before the portal serves.
func (a *App) SetViews(fn func() map[string]controller.View) { a.views = fn }

type holdRequest struct {
	Note string `json:"note"`
}

// HoldMachineHandler serves POST /api/machines/{id}/hold for an admin in admin
// mode. The machine lends nothing until released, and its agent takes it back
// on its next report.
func (a *App) HoldMachineHandler(w http.ResponseWriter, r *http.Request) {
	var req holdRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEnrolBody)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.setAdminHold(w, r, req.Note, true)
}

// ReleaseMachineHandler serves POST /api/machines/{id}/release for an admin in
// admin mode.
func (a *App) ReleaseMachineHandler(w http.ResponseWriter, r *http.Request) {
	a.setAdminHold(w, r, "", false)
}

func (a *App) setAdminHold(w http.ResponseWriter, r *http.Request, note string, on bool) {
	if !a.inAdminMode(r) {
		http.Error(w, "admin mode required", http.StatusForbidden)
		return
	}
	machineID := mux.Vars(r)["id"]
	err := a.enrol.SetAdminHold(r.Context(), machineID, note, on)
	if errors.Is(err, enrol.ErrNotFound) {
		http.Error(w, "no such machine", http.StatusNotFound)
		return
	}
	if err != nil {
		a.logger.Error().Err(err).Str("machine", machineID).Msg("Setting admin hold")
		http.Error(w, "could not change the hold", http.StatusInternalServerError)
		return
	}
	action, changes := "machine.release", map[string]interface{}{}
	if on {
		action, changes["note"] = "machine.hold", note
	}
	entry := auth.NewAuditLogWithContext(r.Context(), action, "machine", machineID).
		WithChanges(changes).
		WithIPAddress(clientip.FromRequest(r)).
		WithUserAgent(r.UserAgent())
	if err := a.db.CreateAuditLog(r.Context(), entry); err != nil {
		a.logger.Error().Err(err).Msg("Writing audit log")
	}
	m, err := a.enrol.Machine(r.Context(), machineID)
	if err != nil {
		a.logger.Error().Err(err).Str("machine", machineID).Msg("Looking up machine")
		http.Error(w, "hold changed, but the machine could not be read", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

// noRelease is the refusal of an update when the server carries no signed
// scav.
const noRelease = "this server carries no signed scav to update to"

// UpdateMachineHandler serves POST /api/machines/{id}/update for an admin in
// admin mode. The machine's agent updates to the scav this server carries,
// this build's version, on its next report. With no signed scav carried it
// is refused.
func (a *App) UpdateMachineHandler(w http.ResponseWriter, r *http.Request) {
	if !a.inAdminMode(r) {
		http.Error(w, "admin mode required", http.StatusForbidden)
		return
	}
	if a.release == nil {
		http.Error(w, noRelease, http.StatusConflict)
		return
	}
	machineID := mux.Vars(r)["id"]
	v := a.release.Version
	err := a.enrol.SetDesiredVersion(r.Context(), machineID, v)
	if errors.Is(err, enrol.ErrNotFound) {
		http.Error(w, "no such machine", http.StatusNotFound)
		return
	}
	if err != nil {
		a.logger.Error().Err(err).Str("machine", machineID).Msg("Setting the version a machine runs")
		http.Error(w, "could not ask for the update", http.StatusInternalServerError)
		return
	}
	a.auditUpdate(r, machineID, v)
	m, err := a.enrol.Machine(r.Context(), machineID)
	if err != nil {
		a.logger.Error().Err(err).Str("machine", machineID).Msg("Looking up machine")
		http.Error(w, "update asked for, but the machine could not be read", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

// UpdateAllMachinesHandler serves POST /api/machines/update for an admin in
// admin mode: every machine that is not retired updates as
// UpdateMachineHandler says.
func (a *App) UpdateAllMachinesHandler(w http.ResponseWriter, r *http.Request) {
	if !a.inAdminMode(r) {
		http.Error(w, "admin mode required", http.StatusForbidden)
		return
	}
	if a.release == nil {
		http.Error(w, noRelease, http.StatusConflict)
		return
	}
	v := a.release.Version
	n, err := a.enrol.SetDesiredVersionAll(r.Context(), v)
	if err != nil {
		a.logger.Error().Err(err).Msg("Setting the version every machine runs")
		http.Error(w, "could not ask for the update", http.StatusInternalServerError)
		return
	}
	a.auditUpdate(r, "all", v)
	writeJSON(w, http.StatusOK, map[string]any{"version": v, "machines": n})
}

func (a *App) auditUpdate(r *http.Request, resource, v string) {
	entry := auth.NewAuditLogWithContext(r.Context(), "machine.update", "machine", resource).
		WithChanges(map[string]interface{}{"version": v}).
		WithIPAddress(clientip.FromRequest(r)).
		WithUserAgent(r.UserAgent())
	if err := a.db.CreateAuditLog(r.Context(), entry); err != nil {
		a.logger.Error().Err(err).Msg("Writing audit log")
	}
}

// userInTeam reports whether user may put a machine in team. It says yes to
// everyone until the admission plan brings OIDC groups and each team's group
// from config, so for now any signed in user may pick any configured team.
func userInTeam(user *types.User, team string) bool { return true }

// TeamsHandler serves GET /api/teams: the configured team names, for the form
// that adds a machine.
func (a *App) TeamsHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.config.TeamNames())
}

// CreateMachineHandler serves POST /api/machines. The signed in user owns the new
// machine. The response carries its first join token, shown only this once.
func (a *App) CreateMachineHandler(w http.ResponseWriter, r *http.Request) {
	user := auth.GetUserFromContext(r.Context())
	var req createMachineRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEnrolBody)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Team != "" && !user.IsAdmin && !userInTeam(user, req.Team) {
		http.Error(w, "you are not in that team", http.StatusForbidden)
		return
	}
	m, token, err := a.enrol.CreateMachine(r.Context(), user.Email, req.Class, req.Team)
	if errors.Is(err, enrol.ErrBadRequest) {
		http.Error(w, badRequestText(err), http.StatusBadRequest)
		return
	}
	if err != nil {
		a.logger.Error().Err(err).Msg("Creating machine")
		http.Error(w, "could not create machine", http.StatusInternalServerError)
		return
	}

	entry := auth.NewAuditLogWithContext(r.Context(), "machine.create", "machine", m.ID).
		WithChanges(map[string]interface{}{"class": m.Class, "team": m.Team, "owner_email": m.OwnerEmail}).
		WithIPAddress(clientip.FromRequest(r)).
		WithUserAgent(r.UserAgent())
	if err := a.db.CreateAuditLog(r.Context(), entry); err != nil {
		a.logger.Error().Err(err).Msg("Writing audit log")
	}

	writeJSON(w, http.StatusCreated, createMachineResponse{Machine: m, Token: token})
}

type machineTokenResponse struct {
	// Token is shown once. The server keeps only its hash.
	Token string `json:"token"`
}

// MachineTokenHandler serves POST /api/machines/{id}/token: a new join token for
// a machine that is not retired, for its owner or an admin in admin mode. A
// machine the caller may not see answers 404, as if it did not exist. An install
// that enrols with the new token replaces the machine's current one.
func (a *App) MachineTokenHandler(w http.ResponseWriter, r *http.Request) {
	user := auth.GetUserFromContext(r.Context())
	machineID := mux.Vars(r)["id"]
	notFound := func() { http.Error(w, "no such machine", http.StatusNotFound) }
	m, err := a.enrol.Machine(r.Context(), machineID)
	if errors.Is(err, enrol.ErrNotFound) {
		notFound()
		return
	}
	if err != nil {
		a.logger.Error().Err(err).Str("machine", machineID).Msg("Looking up machine")
		http.Error(w, "could not issue a token", http.StatusInternalServerError)
		return
	}
	if m.RetiredAt != nil || (m.OwnerEmail != enrol.NormalEmail(user.Email) && !a.inAdminMode(r)) {
		notFound()
		return
	}
	token, err := a.enrol.IssueToken(r.Context(), machineID)
	if errors.Is(err, enrol.ErrNotFound) {
		notFound()
		return
	}
	if err != nil {
		a.logger.Error().Err(err).Str("machine", machineID).Msg("Issuing join token")
		http.Error(w, "could not issue a token", http.StatusInternalServerError)
		return
	}

	entry := auth.NewAuditLogWithContext(r.Context(), "machine.token", "machine", m.ID).
		WithChanges(map[string]interface{}{"owner_email": m.OwnerEmail}).
		WithIPAddress(clientip.FromRequest(r)).
		WithUserAgent(r.UserAgent())
	if err := a.db.CreateAuditLog(r.Context(), entry); err != nil {
		a.logger.Error().Err(err).Msg("Writing audit log")
	}
	writeJSON(w, http.StatusOK, machineTokenResponse{Token: token})
}

// EnrolHandler serves POST /api/enrol. It needs no session: the join token is the
// credential, and the request must be signed by the incarnation key it carries.
// Each client address, or IPv6 /64, gets 10 requests a minute.
func (a *App) EnrolHandler(w http.ResponseWriter, r *http.Request) {
	ip := clientip.FromRequest(r)
	if !a.enrolLimiter.allow(rateKey(ip)) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEnrolBody))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req joinproto.EnrolRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Proof of possession, before the token is looked at.
	pub, err := joinproto.ParsePublicKey(req.PublicKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := joinproto.Verify(pub, r.Header, r.Method, r.URL.EscapedPath(), body, time.Now()); err != nil {
		http.Error(w, "request not signed by its public key", http.StatusBadRequest)
		return
	}

	resp, err := a.enrol.Enrol(r.Context(), req)
	switch {
	case err == nil:
	case errors.Is(err, enrol.ErrTokenInvalid):
		http.Error(w, enrol.ErrTokenInvalid.Error(), http.StatusForbidden)
		return
	case errors.Is(err, enrol.ErrBadRequest):
		http.Error(w, badRequestText(err), http.StatusBadRequest)
		return
	case errors.Is(err, enrol.ErrNotReady):
		a.logger.Error().Err(err).Msg("Enrolment refused")
		http.Error(w, "enrolment not ready", http.StatusServiceUnavailable)
		return
	case errors.Is(err, enrol.ErrNoPodRange):
		a.logger.Error().Err(err).Msg("Enrolment refused")
		http.Error(w, "no pod range left", http.StatusServiceUnavailable)
		return
	default:
		a.logger.Error().Err(err).Msg("Enrolment failed")
		http.Error(w, "enrolment failed", http.StatusInternalServerError)
		return
	}

	// No user acts here; the entry names the incarnation and never the token.
	entry := types.NewAuditLog(nil, "incarnation.enrol", "incarnation", resp.NodeName).
		WithChanges(map[string]interface{}{
			"machine_id": resp.MachineID,
			"node_name":  resp.NodeName,
			"hostname":   req.Hostname,
			"pod_cidr":   resp.PodCIDR,
		}).
		WithIPAddress(ip).
		WithUserAgent(r.UserAgent())
	if err := a.db.CreateAuditLog(r.Context(), entry); err != nil {
		a.logger.Error().Err(err).Msg("Writing audit log")
	}

	writeJSON(w, http.StatusOK, resp)
}

// OnApprove sets fn to be called after each approval, so the binder can label the
// node at once rather than on its next poll.
func (a *App) OnApprove(fn func()) { a.onApprove = fn }

// ApproveMachineHandler serves POST /api/machines/{id}/approve for an admin in
// admin mode. It approves the machine's newest pending incarnation.
func (a *App) ApproveMachineHandler(w http.ResponseWriter, r *http.Request) {
	if !a.inAdminMode(r) {
		http.Error(w, "admin mode required", http.StatusForbidden)
		return
	}
	machineID := mux.Vars(r)["id"]
	inc, err := a.enrol.Approve(r.Context(), machineID)
	if errors.Is(err, enrol.ErrNotFound) {
		http.Error(w, "no pending incarnation for this machine", http.StatusNotFound)
		return
	}
	if err != nil {
		a.logger.Error().Err(err).Str("machine", machineID).Msg("Approving machine")
		http.Error(w, "could not approve machine", http.StatusInternalServerError)
		return
	}

	entry := auth.NewAuditLogWithContext(r.Context(), "incarnation.approve", "incarnation", inc.NodeName).
		WithChanges(map[string]interface{}{"machine_id": inc.MachineID, "node_name": inc.NodeName, "state": inc.State}).
		WithIPAddress(clientip.FromRequest(r)).
		WithUserAgent(r.UserAgent())
	if err := a.db.CreateAuditLog(r.Context(), entry); err != nil {
		a.logger.Error().Err(err).Msg("Writing audit log")
	}
	if a.onApprove != nil {
		a.onApprove()
	}
	writeJSON(w, http.StatusOK, inc)
}
