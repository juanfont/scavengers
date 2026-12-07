package agentapi

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/update"
	"github.com/juanfont/scavengers/internal/update/updatetest"
	"github.com/juanfont/scavengers/internal/version"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type fakeStore map[string]enrol.Incarnation

func (f fakeStore) IncarnationByNode(_ context.Context, name string) (enrol.Incarnation, error) {
	inc, ok := f[name]
	if !ok {
		return enrol.Incarnation{}, enrol.ErrNotFound
	}
	return inc, nil
}

type node struct {
	inc  enrol.Incarnation
	priv *mldsa.PrivateKey
}

func newNode(t *testing.T, name, state string) node {
	t.Helper()
	priv, err := joinproto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	inc := enrol.Incarnation{ID: "id-" + name, MachineID: "m-" + name, NodeName: name, State: state, PublicKey: priv.PublicKey().Bytes()}
	if state != enrol.StatePending {
		at := time.Now().Add(-time.Hour)
		inc.ApprovedAt = &at
	}
	return node{inc: inc, priv: priv}
}

type env struct {
	store     fakeStore
	status    *Status
	handler   http.Handler
	reclaimed []Seen
	answered  []Seen
}

func newEnv(nodes ...node) *env {
	e := &env{store: fakeStore{}, status: NewStatus()}
	for _, n := range nodes {
		e.store[n.inc.NodeName] = n.inc
	}
	answers := func(_ context.Context, s Seen) (joinproto.ReportAnswer, error) {
		e.answered = append(e.answered, s)
		return joinproto.ReportAnswer{AdminHold: true, AdminNote: "note " + s.Incarnation.NodeName, LivePods: []string{"uid-1"}}, nil
	}
	e.handler = Handler(e.store, e.status, answers, func(_ context.Context, s Seen) { e.reclaimed = append(e.reclaimed, s) }, nil)
	return e
}

func body(t *testing.T, r joinproto.Report) []byte {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (e *env) post(b []byte, h http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, joinproto.ReportPath, bytes.NewReader(b))
	for k, v := range h {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *env) send(t *testing.T, n node, r joinproto.Report) *httptest.ResponseRecorder {
	t.Helper()
	b := body(t, r)
	return e.post(b, joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, time.Now()))
}

func report(name string, seq uint64) joinproto.Report {
	return joinproto.Report{NodeName: name, Phase: "lending", GPUs: 2, Version: "v1", Seq: seq}
}

func TestReportAccepted(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)

	before := time.Now()
	rec := e.send(t, n, report("scav-a-1", 1))
	after := time.Now()
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d %q, want 200", rec.Code, rec.Body)
	}
	var ans joinproto.ReportAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	if !ans.AdminHold || ans.AdminNote != "note scav-a-1" || len(ans.LivePods) != 1 || ans.LivePods[0] != "uid-1" {
		t.Fatalf("answer %+v", ans)
	}

	got, ok := e.status.Get(n.inc.ID)
	if !ok {
		t.Fatal("report not stored")
	}
	if got.At.Before(before) || got.At.After(after) {
		t.Errorf("stored at %v, want between %v and %v", got.At, before, after)
	}
	if got.Incarnation.ID != n.inc.ID || got.Report.Seq != 1 || got.Report.GPUs != 2 || got.Report.Phase != "lending" {
		t.Errorf("stored %+v", got)
	}
	// A null holds or reclaimed list reads as empty.
	if got.Report.Holds == nil || got.Report.Reclaimed == nil {
		t.Errorf("holds %v reclaimed %v, want empty lists", got.Report.Holds, got.Report.Reclaimed)
	}
	if all := e.status.All(); len(all) != 1 || all[0].Incarnation.ID != n.inc.ID {
		t.Errorf("All %+v", all)
	}
	if len(e.answered) != 1 || e.answered[0].Incarnation.ID != n.inc.ID {
		t.Errorf("answers called with %+v", e.answered)
	}
	select {
	case <-e.status.Changed():
	default:
		t.Error("Changed not signalled")
	}
}

func TestReportRefused(t *testing.T) {
	active := newNode(t, "scav-a-1", enrol.StateActive)
	other := newNode(t, "scav-b-1", enrol.StateActive)
	pending := newNode(t, "scav-p-1", enrol.StatePending)
	retired := newNode(t, "scav-r-1", enrol.StateRetired)
	machineGone := newNode(t, "scav-m-1", enrol.StateActive)
	machineGone.inc.MachineRetired = true
	unapproved := newNode(t, "scav-u-1", enrol.StateActive)
	unapproved.inc.ApprovedAt = nil
	unknown := newNode(t, "scav-x-1", enrol.StateActive)
	// An install from before ML-DSA-65 stored a 32 byte Ed25519 key.
	oldKey := newNode(t, "scav-o-1", enrol.StateActive)
	oldKey.inc.PublicKey = oldKey.inc.PublicKey[:32]

	e := newEnv(active, other, pending, retired, machineGone, unapproved, oldKey)
	good := body(t, report(active.inc.NodeName, 1))

	cases := map[string]func() *httptest.ResponseRecorder{
		"unsigned": func() *httptest.ResponseRecorder { return e.post(good, nil) },
		"bad signature": func() *httptest.ResponseRecorder {
			h := joinproto.Sign(active.priv, http.MethodPost, joinproto.ReportPath, good, time.Now())
			h.Set(joinproto.HeaderSignature, strings.Repeat("A", 4412))
			return e.post(good, h)
		},
		"body changed": func() *httptest.ResponseRecorder {
			h := joinproto.Sign(active.priv, http.MethodPost, joinproto.ReportPath, good, time.Now())
			return e.post(body(t, report(active.inc.NodeName, 2)), h)
		},
		"other path": func() *httptest.ResponseRecorder {
			return e.post(good, joinproto.Sign(active.priv, http.MethodPost, "/api/leave", good, time.Now()))
		},
		"stale": func() *httptest.ResponseRecorder {
			return e.post(good, joinproto.Sign(active.priv, http.MethodPost, joinproto.ReportPath, good, time.Now().Add(-2*time.Minute)))
		},
		"another incarnation's key": func() *httptest.ResponseRecorder {
			return e.post(good, joinproto.Sign(other.priv, http.MethodPost, joinproto.ReportPath, good, time.Now()))
		},
		"pending":         func() *httptest.ResponseRecorder { return e.send(t, pending, report(pending.inc.NodeName, 1)) },
		"retired":         func() *httptest.ResponseRecorder { return e.send(t, retired, report(retired.inc.NodeName, 1)) },
		"machine retired": func() *httptest.ResponseRecorder { return e.send(t, machineGone, report(machineGone.inc.NodeName, 1)) },
		"not approved":    func() *httptest.ResponseRecorder { return e.send(t, unapproved, report(unapproved.inc.NodeName, 1)) },
		"unknown":         func() *httptest.ResponseRecorder { return e.send(t, unknown, report(unknown.inc.NodeName, 1)) },
		"32 byte key":     func() *httptest.ResponseRecorder { return e.send(t, oldKey, report(oldKey.inc.NodeName, 1)) },
		"no node name":    func() *httptest.ResponseRecorder { return e.send(t, active, report("", 1)) },
		"malformed": func() *httptest.ResponseRecorder {
			b := []byte("{not json")
			return e.post(b, joinproto.Sign(active.priv, http.MethodPost, joinproto.ReportPath, b, time.Now()))
		},
	}
	var first string
	for name, do := range cases {
		rec := do()
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: code %d, want 401", name, rec.Code)
		}
		if first == "" {
			first = rec.Body.String()
		}
		if rec.Body.String() != first {
			t.Errorf("%s: body %q, want %q", name, rec.Body, first)
		}
	}
	if all := e.status.All(); len(all) != 0 {
		t.Errorf("stored %+v after refusals", all)
	}
	if len(e.answered) != 0 || len(e.reclaimed) != 0 {
		t.Errorf("answers %d reclaims %d after refusals", len(e.answered), len(e.reclaimed))
	}
	select {
	case <-e.status.Changed():
		t.Error("Changed signalled after refusals")
	default:
	}
}

func TestReportOlderSeqDropped(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)

	stored := func() uint64 {
		t.Helper()
		s, ok := e.status.Get(n.inc.ID)
		if !ok {
			t.Fatal("nothing stored")
		}
		return s.Report.Seq
	}
	// One signing time for every report, so only the Seq rules decide. A
	// later time would make a lower Seq a restart.
	at := time.Now()
	ok := func(r joinproto.Report) {
		t.Helper()
		b := body(t, r)
		if rec := e.post(b, joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, at)); rec.Code != http.StatusOK {
			t.Fatalf("seq %d: code %d", r.Seq, rec.Code)
		}
	}

	ok(report(n.inc.NodeName, 5))
	ok(report(n.inc.NodeName, 7))
	<-e.status.Changed()

	// Older and equal are dropped, still answered, and do not signal.
	older := report(n.inc.NodeName, 6)
	older.Reclaimed = []joinproto.PodRef{{Namespace: "ns", Name: "p", UID: "u"}}
	ok(older)
	ok(report(n.inc.NodeName, 7))
	if got := stored(); got != 7 {
		t.Fatalf("stored seq %d, want 7", got)
	}
	if len(e.reclaimed) != 0 {
		t.Errorf("onReclaim called for a dropped report")
	}
	if len(e.answered) != 4 {
		t.Errorf("%d answers, want 4", len(e.answered))
	}
	if last := e.answered[len(e.answered)-1]; last.Report.Seq != 7 {
		t.Errorf("dropped report answered for seq %d, want the stored 7", last.Report.Seq)
	}
	select {
	case <-e.status.Changed():
		t.Error("Changed signalled for a dropped report")
	default:
	}

	// Seq back to 1 is a restart.
	ok(report(n.inc.NodeName, 1))
	if got := stored(); got != 1 {
		t.Fatalf("stored seq %d after restart, want 1", got)
	}
	// The same seq 1 again is a replay.
	before, _ := e.status.Get(n.inc.ID)
	ok(report(n.inc.NodeName, 1))
	if after, _ := e.status.Get(n.inc.ID); !after.At.Equal(before.At) {
		t.Error("a replayed seq 1 was stored")
	}
	ok(report(n.inc.NodeName, 2))
	if got := stored(); got != 2 {
		t.Fatalf("stored seq %d, want 2", got)
	}
}

// A seq 1 report signed before the stored one is a replay, not a restart.
func TestReportOldRestartReplayDropped(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	now := time.Now()

	first := body(t, report(n.inc.NodeName, 1))
	firstSig := joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, first, now.Add(-10*time.Second))
	if rec := e.post(first, firstSig); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	second := body(t, report(n.inc.NodeName, 3))
	if rec := e.post(second, joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, second, now)); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if rec := e.post(first, firstSig); rec.Code != http.StatusOK {
		t.Fatalf("replay code %d, want 200", rec.Code)
	}
	if s, _ := e.status.Get(n.inc.ID); s.Report.Seq != 3 {
		t.Fatalf("stored seq %d after a replayed seq 1, want 3", s.Report.Seq)
	}
}

func TestReportBodyLimit(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	r := report(n.inc.NodeName, 1)
	r.Version = strings.Repeat("x", 64<<10)
	rec := e.send(t, n, r)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("code %d, want 413", rec.Code)
	}
	if len(e.status.All()) != 0 {
		t.Error("oversized report stored")
	}
}

func TestReclaimCallback(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	var order []string
	e.handler = Handler(e.store, e.status,
		func(context.Context, Seen) (joinproto.ReportAnswer, error) {
			order = append(order, "answer")
			return joinproto.ReportAnswer{}, nil
		},
		func(_ context.Context, s Seen) {
			order = append(order, "reclaim")
			e.reclaimed = append(e.reclaimed, s)
		}, nil)

	if rec := e.send(t, n, report(n.inc.NodeName, 1)); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if len(e.reclaimed) != 0 {
		t.Fatal("onReclaim called without reclaimed pods")
	}
	order = nil

	r := report(n.inc.NodeName, 2)
	r.Reclaimed = []joinproto.PodRef{{Namespace: "team-a", Name: "job-x", UID: "uid-x"}}
	if rec := e.send(t, n, r); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if len(e.reclaimed) != 1 || e.reclaimed[0].Report.Reclaimed[0].UID != "uid-x" || e.reclaimed[0].Incarnation.ID != n.inc.ID {
		t.Fatalf("onReclaim got %+v", e.reclaimed)
	}
	if len(order) != 2 || order[0] != "reclaim" || order[1] != "answer" {
		t.Fatalf("order %v, want reclaim before answer", order)
	}
}

// Wiring passes a nil onReclaim and a nil AnswerFunc until the controller exists.
func TestNilCallbacks(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	e.handler = Handler(e.store, e.status, nil, nil, nil)
	r := report(n.inc.NodeName, 1)
	r.Reclaimed = []joinproto.PodRef{{Namespace: "team-a", Name: "job-x", UID: "uid-x"}}
	rec := e.send(t, n, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"live_pods":null`) {
		t.Errorf("answer %q, want live_pods null", rec.Body)
	}
}

// An answer that cannot be built gets 500 and no answer body, so the agent
// keeps its admin hold as it is. The report itself is stored.
func TestAnswerError(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	e.handler = Handler(e.store, e.status, func(context.Context, Seen) (joinproto.ReportAnswer, error) {
		return joinproto.ReportAnswer{}, errors.New("database is down")
	}, nil, nil)
	rec := e.send(t, n, report(n.inc.NodeName, 1))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "admin_hold") {
		t.Errorf("body %q carries an answer", rec.Body)
	}
	if len(e.status.All()) != 1 {
		t.Error("report not stored")
	}
}

func TestStoreErrorIsNotStored(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	e.handler = Handler(failingStore{}, e.status, nil, nil, nil)
	if rec := e.send(t, n, report(n.inc.NodeName, 1)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("code %d, want 500", rec.Code)
	}
	if len(e.status.All()) != 0 {
		t.Error("stored after a store error")
	}
}

type failingStore struct{}

func (failingStore) IncarnationByNode(context.Context, string) (enrol.Incarnation, error) {
	return enrol.Incarnation{}, errors.New("database is locked")
}

func TestReportMethodAndPath(t *testing.T) {
	e := newEnv()
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, joinproto.ReportPath, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/other", http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		e.handler.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.code {
			t.Errorf("%s %s: code %d, want %d", c.method, c.path, rec.Code, c.code)
		}
	}
}

func TestChangedCoalesces(t *testing.T) {
	a := newNode(t, "scav-a-1", enrol.StateActive)
	b := newNode(t, "scav-b-1", enrol.StateActive)
	e := newEnv(a, b)
	e.send(t, a, report(a.inc.NodeName, 1))
	e.send(t, b, report(b.inc.NodeName, 1))
	e.send(t, a, report(a.inc.NodeName, 2))
	<-e.status.Changed()
	select {
	case <-e.status.Changed():
		t.Error("three reports gave more than one pending signal")
	default:
	}
	if len(e.status.All()) != 2 {
		t.Errorf("All has %d, want 2", len(e.status.All()))
	}
}

func TestStarted(t *testing.T) {
	before := time.Now()
	s := NewStatus()
	if s.Started().Before(before) || s.Started().After(time.Now()) {
		t.Errorf("started %v", s.Started())
	}
}

// A report from before a restart, signed earlier than the stored seq 1, is
// dropped even though its Seq is higher.
func TestReportFromBeforeRestartDropped(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	now := time.Now()
	sign := func(b []byte, at time.Time) http.Header {
		return joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, at)
	}

	var oldBody []byte
	var oldSig http.Header
	for seq := uint64(1); seq <= 20; seq++ {
		r := report(n.inc.NodeName, seq)
		if seq == 20 {
			r.Reclaimed = []joinproto.PodRef{{Namespace: "ns", Name: "p", UID: "u"}}
		}
		b := body(t, r)
		h := sign(b, now.Add(-3*time.Second))
		if rec := e.post(b, h); rec.Code != http.StatusOK {
			t.Fatalf("seq %d: code %d", seq, rec.Code)
		}
		oldBody, oldSig = b, h
	}
	restart := body(t, report(n.inc.NodeName, 1))
	if rec := e.post(restart, sign(restart, now)); rec.Code != http.StatusOK {
		t.Fatalf("restart code %d", rec.Code)
	}
	if s, _ := e.status.Get(n.inc.ID); s.Report.Seq != 1 {
		t.Fatalf("stored seq %d after restart, want 1", s.Report.Seq)
	}
	<-e.status.Changed()
	reclaims := len(e.reclaimed)

	if rec := e.post(oldBody, oldSig); rec.Code != http.StatusOK {
		t.Fatalf("replay code %d, want 200", rec.Code)
	}
	if s, _ := e.status.Get(n.inc.ID); s.Report.Seq != 1 {
		t.Fatalf("stored seq %d after a report from before the restart, want 1", s.Report.Seq)
	}
	if len(e.reclaimed) != reclaims {
		t.Error("onReclaim called for a report from before the restart")
	}
	select {
	case <-e.status.Changed():
		t.Error("Changed signalled for a report from before the restart")
	default:
	}
}

// A restarted agent whose first post never arrived starts at seq 2 or more,
// below the stored Seq. Signed after the stored report, it is a restart.
func TestReportRestartWithoutSeq1Stored(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	now := time.Now()
	sign := func(b []byte, at time.Time) http.Header {
		return joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, at)
	}
	old := body(t, report(n.inc.NodeName, 50))
	if rec := e.post(old, sign(old, now.Add(-20*time.Second))); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	restart := body(t, report(n.inc.NodeName, 2))
	if rec := e.post(restart, sign(restart, now)); rec.Code != http.StatusOK {
		t.Fatalf("restart code %d", rec.Code)
	}
	if s, _ := e.status.Get(n.inc.ID); s.Report.Seq != 2 {
		t.Fatalf("stored seq %d after a restart that lost seq 1, want 2", s.Report.Seq)
	}
}

// A lower Seq signed in the same second as the stored report is dropped.
func TestReportLowerSeqSameSecondDropped(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	at := time.Now().Truncate(time.Second)
	post := func(seq uint64, signed time.Time) {
		t.Helper()
		b := body(t, report(n.inc.NodeName, seq))
		if rec := e.post(b, joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, signed)); rec.Code != http.StatusOK {
			t.Fatalf("seq %d: code %d", seq, rec.Code)
		}
	}
	post(9, at)
	<-e.status.Changed()
	post(8, at.Add(900*time.Millisecond))
	if s, _ := e.status.Get(n.inc.ID); s.Report.Seq != 9 {
		t.Fatalf("stored seq %d after a lower seq in the same second, want 9", s.Report.Seq)
	}
	select {
	case <-e.status.Changed():
		t.Error("Changed signalled for a dropped report")
	default:
	}
}

// The stored report sent again, same signature and Seq, is dropped.
func TestReportExactReplayDropped(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	r := report(n.inc.NodeName, 4)
	r.Reclaimed = []joinproto.PodRef{{Namespace: "ns", Name: "p", UID: "u"}}
	b := body(t, r)
	h := joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, time.Now())
	if rec := e.post(b, h); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	<-e.status.Changed()
	before, _ := e.status.Get(n.inc.ID)
	reclaims := len(e.reclaimed)
	if rec := e.post(b, h); rec.Code != http.StatusOK {
		t.Fatalf("replay code %d, want 200", rec.Code)
	}
	if after, _ := e.status.Get(n.inc.ID); !after.At.Equal(before.At) {
		t.Error("the replay was stored")
	}
	if len(e.reclaimed) != reclaims {
		t.Error("onReclaim called for the replay")
	}
	select {
	case <-e.status.Changed():
		t.Error("Changed signalled for the replay")
	default:
	}
}

func bootReport(name, boot string, seq uint64) joinproto.Report {
	r := report(name, seq)
	r.BootID = boot
	return r
}

// Within one boot a lower Seq is dropped even when it was signed in a later
// second, as when a periodic post took its Seq before a reclaim post.
func TestReportReorderedWithinBootDropped(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	at := time.Now().Truncate(time.Second)
	post := func(r joinproto.Report, signed time.Time) {
		t.Helper()
		b := body(t, r)
		if rec := e.post(b, joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, signed)); rec.Code != http.StatusOK {
			t.Fatalf("seq %d: code %d", r.Seq, rec.Code)
		}
	}
	post(bootReport(n.inc.NodeName, "boot-1", 9), at)
	<-e.status.Changed()
	post(bootReport(n.inc.NodeName, "boot-1", 8), at.Add(2*time.Second))
	post(bootReport(n.inc.NodeName, "boot-1", 9), at.Add(3*time.Second))
	if s, _ := e.status.Get(n.inc.ID); s.Report.Seq != 9 || !s.At.Equal(e.answered[0].At) {
		t.Fatalf("stored seq %d at %v, want the first seq 9", s.Report.Seq, s.At)
	}
	select {
	case <-e.status.Changed():
		t.Error("Changed signalled for a dropped report")
	default:
	}
}

// A new BootID is a restart, whatever its Seq, as long as it was not signed
// before the stored report.
func TestReportNewBootStored(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	at := time.Now().Truncate(time.Second)
	post := func(r joinproto.Report, signed time.Time) {
		t.Helper()
		b := body(t, r)
		if rec := e.post(b, joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, signed)); rec.Code != http.StatusOK {
			t.Fatalf("seq %d: code %d", r.Seq, rec.Code)
		}
	}
	post(bootReport(n.inc.NodeName, "boot-1", 50), at)
	post(bootReport(n.inc.NodeName, "boot-2", 1), at.Add(time.Second))
	if s, _ := e.status.Get(n.inc.ID); s.Report.BootID != "boot-2" || s.Report.Seq != 1 {
		t.Fatalf("stored %s seq %d, want boot-2 seq 1", s.Report.BootID, s.Report.Seq)
	}
	// Seq 1 was lost and the restart is signed in the same second as the
	// stored report, with a lower Seq.
	post(bootReport(n.inc.NodeName, "boot-2", 20), at.Add(time.Second))
	post(bootReport(n.inc.NodeName, "boot-3", 3), at.Add(time.Second))
	if s, _ := e.status.Get(n.inc.ID); s.Report.BootID != "boot-3" || s.Report.Seq != 3 {
		t.Fatalf("stored %s seq %d, want boot-3 seq 3", s.Report.BootID, s.Report.Seq)
	}
}

// A report of an earlier boot, signed before the stored one, is dropped
// though its BootID differs and its Seq is higher.
func TestReportOldBootReplayDropped(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	now := time.Now()
	old := body(t, bootReport(n.inc.NodeName, "boot-1", 40))
	oldSig := joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, old, now.Add(-10*time.Second))
	if rec := e.post(old, oldSig); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if rec := e.send(t, n, bootReport(n.inc.NodeName, "boot-2", 1)); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if rec := e.post(old, oldSig); rec.Code != http.StatusOK {
		t.Fatalf("replay code %d, want 200", rec.Code)
	}
	if s, _ := e.status.Get(n.inc.ID); s.Report.BootID != "boot-2" || s.Report.Seq != 1 {
		t.Fatalf("stored %s seq %d after a replay of boot-1, want boot-2 seq 1", s.Report.BootID, s.Report.Seq)
	}
}

type ctxKey struct{}

// onReclaim runs under the request's context, so a request that ends stops it.
func TestReclaimGetsRequestContext(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	e := newEnv(n)
	var got any
	e.handler = Handler(e.store, e.status, nil, func(ctx context.Context, _ Seen) { got = ctx.Value(ctxKey{}) }, nil)
	r := report(n.inc.NodeName, 1)
	r.Reclaimed = []joinproto.PodRef{{Namespace: "team-a", Name: "job-x", UID: "uid-x"}}
	b := body(t, r)
	req := httptest.NewRequest(http.MethodPost, joinproto.ReportPath, bytes.NewReader(b))
	req = req.WithContext(context.WithValue(req.Context(), ctxKey{}, "request"))
	for k, v := range joinproto.Sign(n.priv, http.MethodPost, joinproto.ReportPath, b, time.Now()) {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if got != "request" {
		t.Fatalf("onReclaim context value %v, want the request's", got)
	}
}

func (e *env) fetch(t *testing.T, n node, path, signedPath string) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(joinproto.ReleaseRequest{NodeName: n.inc.NodeName})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	for k, v := range joinproto.Sign(n.priv, http.MethodPost, signedPath, b, time.Now()) {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *env) unsigned(path string, n node) *httptest.ResponseRecorder {
	b, _ := json.Marshal(joinproto.ReleaseRequest{NodeName: n.inc.NodeName})
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
	return rec
}

func testRelease(t *testing.T) *Release {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("scav v0.2.0")
	sig, err := k.Sign(nil, data, &mldsa.Options{Context: update.Context})
	if err != nil {
		t.Fatal(err)
	}
	rel, err := NewRelease("v0.2.0", data, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

func TestReleaseServed(t *testing.T) {
	n := newNode(t, "scav-a-1", enrol.StateActive)
	pending := newNode(t, "scav-b-1", enrol.StatePending)
	e := newEnv(n, pending)
	rel := testRelease(t)
	e.handler = Handler(e.store, e.status, nil, nil, rel)
	sigPath := joinproto.ReleasePath + ".sig"

	rec := e.fetch(t, n, joinproto.ReleasePath, joinproto.ReleasePath)
	if rec.Code != http.StatusOK || rec.Body.String() != "scav v0.2.0" {
		t.Fatalf("release: %d %q", rec.Code, rec.Body)
	}
	rec = e.fetch(t, n, sigPath, sigPath)
	if rec.Code != http.StatusOK || rec.Body.String() != string(rel.Sig) {
		t.Fatalf("signature: %d %q", rec.Code, rec.Body)
	}

	// Signed for another path, by a pending incarnation, or not at all.
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"signed for the signature": e.fetch(t, n, joinproto.ReleasePath, sigPath),
		"signed for a report":      e.fetch(t, n, joinproto.ReleasePath, joinproto.ReportPath),
		"pending":                  e.fetch(t, pending, joinproto.ReleasePath, joinproto.ReleasePath),
		"unsigned":                 e.unsigned(joinproto.ReleasePath, n),
	} {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d %q, want 401", name, rec.Code, rec.Body)
		}
	}
	req := httptest.NewRequest(http.MethodGet, joinproto.ReleasePath, nil)
	get := httptest.NewRecorder()
	e.handler.ServeHTTP(get, req)
	if get.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", get.Code)
	}

	// A server that carries nothing.
	e.handler = Handler(e.store, e.status, nil, nil, nil)
	if rec := e.fetch(t, n, joinproto.ReleasePath, joinproto.ReleasePath); rec.Code != http.StatusNotFound {
		t.Fatalf("no release: %d %q, want 404", rec.Code, rec.Body)
	}
}

func TestNewReleaseChecksSignature(t *testing.T) {
	rel := testRelease(t)
	sum := sha256.Sum256(rel.Data)
	if rel.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 %q", rel.SHA256)
	}
	for name, sig := range map[string]string{"empty": "", "short": "AAAA", "not base64": "!!"} {
		if _, err := NewRelease("v0.2.0", []byte("x"), []byte(sig)); err == nil {
			t.Errorf("%s signature accepted", name)
		}
	}
	if _, err := NewRelease("v0.2.0", nil, rel.Sig); err == nil {
		t.Error("empty file accepted")
	}
}

func TestCarriedReleaseFromFile(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "v0.2.0"
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(data []byte) (string, []byte) {
		t.Helper()
		sig, err := k.Sign(nil, data, &mldsa.Options{Context: update.Context})
		must(err)
		sigFile := []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
		p := filepath.Join(t.TempDir(), "scav")
		must(os.WriteFile(p, data, 0o755))
		must(os.WriteFile(p+".sig", sigFile, 0o644))
		return p, sigFile
	}

	data := updatetest.Scav(t, "v0.2.0")
	p, sigFile := write(data)
	got, err := CarriedRelease(p)
	must(err)
	sum := sha256.Sum256(data)
	if got == nil || got.Version != "v0.2.0" || got.SHA256 != hex.EncodeToString(sum[:]) || string(got.Sig) != string(sigFile) {
		t.Fatalf("release %v", got != nil)
	}
	must(os.Remove(p + ".sig"))
	if _, err := CarriedRelease(p); err == nil {
		t.Fatal("a release without its .sig was served")
	}

	// The version is read from the carried bytes. One that is not the
	// server's own, or that has none, is not offered.
	for name, data := range map[string][]byte{
		"older":        updatetest.Scav(t, "v0.1.0"),
		"no version":   updatetest.Scav(t, ""),
		"not a binary": []byte("scav v0.2.0"),
	} {
		logs := captureLog(t)
		p, _ := write(data)
		if got, err := CarriedRelease(p); got != nil || err != nil {
			t.Errorf("%s: CarriedRelease offers %v, %v, want none", name, got != nil, err)
		}
		if !strings.Contains(logs.String(), "not offered") {
			t.Errorf("%s: log lacks why:\n%s", name, logs.String())
		}
	}

	// A build without the release tags carries none.
	if got, err := CarriedRelease(""); got != nil || err != nil {
		t.Fatalf("CarriedRelease() = %v, %v", got, err)
	}
}

// captureLog sends the global logger to a buffer for the test, at every
// level. An imported package raises the global level to error.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old, level := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(&buf)
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = old; zerolog.SetGlobalLevel(level) })
	return &buf
}
