// Package agentapi serves the API agents reach on the server's tailnet node.
// Every request is signed with the incarnation key, as /api/leave is.
package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/rs/zerolog/log"
)

// maxReportBody caps a report's body.
const maxReportBody = 64 << 10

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
func Handler(store Incarnations, status *Status, answers AnswerFunc, onReclaim func(context.Context, Seen)) http.Handler {
	h := &handler{store: store, status: status, answers: answers, onReclaim: onReclaim}
	mux := http.NewServeMux()
	mux.HandleFunc(joinproto.ReportPath, h.report)
	return mux
}

type handler struct {
	store     Incarnations
	status    *Status
	answers   AnswerFunc
	onReclaim func(context.Context, Seen)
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
	inc, err := h.store.IncarnationByNode(r.Context(), rep.NodeName)
	if errors.Is(err, enrol.ErrNotFound) {
		refuse()
		return
	}
	if err != nil {
		log.Error().Err(err).Str("node", rep.NodeName).Msg("Looking up a reporting incarnation")
		http.Error(w, "could not take the report", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	// The path is the constant, not the request's, so the signature covers the
	// path this handler serves.
	pub, err := joinproto.ParsePublicKey(inc.PublicKey)
	if err != nil || joinproto.Verify(pub, r.Header, http.MethodPost, joinproto.ReportPath, body, now) != nil {
		refuse()
		return
	}
	if inc.State != enrol.StateActive || inc.ApprovedAt == nil || inc.MachineRetired {
		refuse()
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
	current, stored := h.status.put(Seen{Report: rep, At: now, Incarnation: inc}, signedAt)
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
