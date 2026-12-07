// Package agentapi serves the API agents reach on the server's tailnet node.
// Every request is signed with the incarnation key, as /api/leave is.
package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/rs/zerolog/log"
)

// maxReportBody caps a report's body.
const maxReportBody = 64 << 10

// releaseWriteTimeout bounds sending the carried scav to one agent.
const releaseWriteTimeout = 10 * time.Minute

// refused is the one answer to every report that is not let through, so an
// unknown incarnation and a bad signature cannot be told apart.
const refused = "not signed by an active incarnation"

// Incarnations finds the incarnation a report names. *enrol.Store is one.
type Incarnations interface {
	IncarnationByNode(ctx context.Context, name string) (enrol.Incarnation, error)
}

// AnswerFunc returns the answer to an incarnation's report. It returns an
// error when it cannot tell the admin hold, and the report then gets 500, so
// the agent keeps its hold as it is.
type AnswerFunc func(ctx context.Context, seen Seen) (joinproto.ReportAnswer, error)

// Handler serves POST joinproto.ReportPath. The report's node name picks the
// incarnation, and the request must be signed with that incarnation's key. The
// incarnation must be active and approved, on a machine that is not retired.
// Anything else, a malformed body included, gets the same 401 and stores
// nothing. A body over 64 KiB gets 413.
//
// An accepted report is stored in status with the time it arrived. When it
// lists reclaimed pods, onReclaim runs before the answer is written, under
// the request's context. A report
// older than the stored one is dropped: it is not stored, onReclaim does not
// run, and it is answered 200 with the answer for the stored report, so the
// agent still learns the current admin hold.
//
// answers may be nil, which answers with nothing known. onReclaim may be nil.
//
// rel is the scav the server carries, served at joinproto.ReleasePath and its
// signature at ReleasePath + ".sig" to the same incarnations, on a signed
// ReleaseRequest. With rel nil both answer 404.
func Handler(store Incarnations, status *Status, answers AnswerFunc, onReclaim func(context.Context, Seen), rel *Release) http.Handler {
	h := &handler{store: store, status: status, answers: answers, onReclaim: onReclaim, rel: rel}
	mux := http.NewServeMux()
	mux.HandleFunc(joinproto.ReportPath, h.report)
	mux.HandleFunc(joinproto.ReleasePath, h.release)
	mux.HandleFunc(joinproto.ReleasePath+".sig", h.release)
	return mux
}

type handler struct {
	store     Incarnations
	status    *Status
	answers   AnswerFunc
	onReclaim func(context.Context, Seen)
	rel       *Release
}

func (h *handler) report(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	refuse := func() { http.Error(w, refused, http.StatusUnauthorized) }

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReportBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "report too large", http.StatusRequestEntityTooLarge)
			return
		}
		refuse()
		return
	}
	var rep joinproto.Report
	if err := json.Unmarshal(body, &rep); err != nil || rep.NodeName == "" {
		refuse()
		return
	}
	now := time.Now()
	inc, ok := h.signedBy(w, r, rep.NodeName, joinproto.ReportPath, body, now)
	if !ok {
		return
	}
	// Verify parsed it already.
	signedAt, _ := time.Parse(time.RFC3339, r.Header.Get(joinproto.HeaderTime))

	if rep.Holds == nil {
		rep.Holds = []string{}
	}
	if rep.Reclaimed == nil {
		rep.Reclaimed = []joinproto.PodRef{}
	}
	prev, had := h.status.Get(inc.ID)
	current, stored := h.status.put(Seen{Report: rep, At: now, Incarnation: inc}, signedAt)
	if stored && had && prev.Report.Version != rep.Version {
		log.Info().Str("node", rep.NodeName).Str("from", prev.Report.Version).Str("to", rep.Version).Msg("Agent runs a new version")
	}
	if stored && len(rep.Reclaimed) > 0 && h.onReclaim != nil {
		h.onReclaim(r.Context(), current)
	}

	var ans joinproto.ReportAnswer
	if h.answers != nil {
		ans, err = h.answers(r.Context(), current)
		if err != nil {
			log.Error().Err(err).Str("node", rep.NodeName).Msg("Answering a report")
			http.Error(w, "could not answer the report", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(ans)
}

// signedBy returns the incarnation of node when the request is signed with
// its key for path and body, and it is active, approved and on a machine that
// is not retired. Otherwise it writes the refusal and returns false.
func (h *handler) signedBy(w http.ResponseWriter, r *http.Request, node, path string, body []byte, now time.Time) (enrol.Incarnation, bool) {
	inc, err := h.store.IncarnationByNode(r.Context(), node)
	if errors.Is(err, enrol.ErrNotFound) {
		http.Error(w, refused, http.StatusUnauthorized)
		return enrol.Incarnation{}, false
	}
	if err != nil {
		log.Error().Err(err).Str("node", node).Msg("Looking up a reporting incarnation")
		http.Error(w, "could not take the request", http.StatusInternalServerError)
		return enrol.Incarnation{}, false
	}
	// The path is the constant, not the request's, so the signature covers the
	// path this handler serves.
	pub, err := joinproto.ParsePublicKey(inc.PublicKey)
	if err != nil || joinproto.Verify(pub, r.Header, http.MethodPost, path, body, now) != nil {
		http.Error(w, refused, http.StatusUnauthorized)
		return enrol.Incarnation{}, false
	}
	if inc.State != enrol.StateActive || inc.ApprovedAt == nil || inc.MachineRetired {
		http.Error(w, refused, http.StatusUnauthorized)
		return enrol.Incarnation{}, false
	}
	return inc, true
}

// release serves the carried scav, or its signature, to an incarnation that
// signed a ReleaseRequest for the path asked.
func (h *handler) release(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := joinproto.ReleasePath
	if r.URL.Path == joinproto.ReleasePath+".sig" {
		path += ".sig"
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReportBody))
	if err != nil {
		http.Error(w, refused, http.StatusUnauthorized)
		return
	}
	var req joinproto.ReleaseRequest
	if err := json.Unmarshal(body, &req); err != nil || req.NodeName == "" {
		http.Error(w, refused, http.StatusUnauthorized)
		return
	}
	if _, ok := h.signedBy(w, r, req.NodeName, path, body, time.Now()); !ok {
		return
	}
	if h.rel == nil {
		http.Error(w, "this server carries no scav", http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if path == joinproto.ReleasePath {
		log.Info().Str("node", req.NodeName).Str("version", h.rel.Version).Msg("Serving scav to an agent")
		// The server's write timeout is for reports. A slow tailnet path
		// gets longer for the binary.
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(releaseWriteTimeout)); err != nil {
			log.Warn().Err(err).Msg("Cannot extend the write deadline for the release")
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(h.rel.Data)))
		w.Write(h.rel.Data)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write(h.rel.Sig)
}
