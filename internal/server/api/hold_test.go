package api

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/controller"
)

type listedJSON struct {
	ID            string     `json:"id"`
	AdminHold     bool       `json:"admin_hold"`
	AdminNote     string     `json:"admin_note"`
	Phase         string     `json:"phase"`
	Holds         []string   `json:"holds"`
	LastReport    *time.Time `json:"last_report"`
	Lending       bool       `json:"lending"`
	LendingReason string     `json:"lending_reason"`
}

func (e *testEnv) listMachines(t *testing.T, cookie *http.Cookie) map[string]listedJSON {
	t.Helper()
	rec := e.do(t, http.MethodGet, "/api/machines", nil, cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/machines = %d %q", rec.Code, rec.Body.String())
	}
	var ms []listedJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &ms); err != nil {
		t.Fatal(err)
	}
	out := map[string]listedJSON{}
	for _, m := range ms {
		out[m.ID] = m
	}
	return out
}

// The list carries each machine's state from the controller's last pass, and
// says why a machine the controller has no view of does not lend.
func TestMachinesState(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	_, _, pending := e.enrolled(t, owner)
	_, _, active := e.enrolled(t, owner)
	if _, err := e.app.enrol.Approve(t.Context(), active); err != nil {
		t.Fatal(err)
	}
	lending := e.createMachine(t, owner, "rtx4090-24g").Machine.ID
	held := e.createMachine(t, owner, "rtx4090-24g").Machine.ID
	unjoined := e.createMachine(t, owner, "rtx4090-24g").Machine.ID

	// Before the controller's first pass every machine is warming up.
	ms := e.listMachines(t, owner)
	if got := ms[active]; got.Lending || got.LendingReason != "warming up" || got.Holds == nil {
		t.Fatalf("before the first pass %+v", got)
	}

	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	e.app.SetViews(func() map[string]controller.View {
		return map[string]controller.View{
			lending: {Phase: "lending", Holds: []string{}, LastReport: at, Lending: true},
			held:    {Phase: "owner-held", Holds: []string{"owner"}, LastReport: at, Reason: "owner-held"},
		}
	})
	ms = e.listMachines(t, owner)
	if got := ms[lending]; !got.Lending || got.LendingReason != "" || got.Phase != "lending" || got.LastReport == nil || !got.LastReport.Equal(at) {
		t.Fatalf("lending machine %+v", got)
	}
	if got := ms[held]; got.Lending || got.LendingReason != "owner-held" || len(got.Holds) != 1 || got.Holds[0] != "owner" {
		t.Fatalf("held machine %+v", got)
	}
	if got := ms[unjoined]; got.Lending || got.LendingReason != "not joined" || got.LastReport != nil || got.Holds == nil {
		t.Fatalf("unjoined machine %+v", got)
	}
	if got := ms[pending]; got.LendingReason != "not approved" {
		t.Fatalf("pending machine %+v", got)
	}
	if got := ms[active]; got.LendingReason != "no node" {
		t.Fatalf("active machine with no bound node %+v", got)
	}
}

func TestHoldEndpoints(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	adminOff := e.signIn(t, "admin@example.com", true, false)
	adminOn := e.signIn(t, "admin2@example.com", true, true)
	id := e.createMachine(t, owner, "rtx4090-24g").Machine.ID
	hold := "/api/machines/" + id + "/hold"
	release := "/api/machines/" + id + "/release"
	note := map[string]string{"note": "disk swap"}

	if rec := e.do(t, http.MethodPost, hold, note, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out hold = %d", rec.Code)
	}
	for name, cookie := range map[string]*http.Cookie{"owner": owner, "admin outside admin mode": adminOff} {
		if rec := e.do(t, http.MethodPost, hold, note, cookie, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("%s hold = %d", name, rec.Code)
		}
	}
	if got := e.listMachines(t, owner)[id]; got.AdminHold {
		t.Fatal("refused hold held the machine")
	}
	if rec := e.do(t, http.MethodPost, "/api/machines/nosuchid/hold", note, adminOn, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown machine hold = %d", rec.Code)
	}

	if rec := e.do(t, http.MethodPost, hold, note, adminOn, ""); rec.Code != http.StatusOK {
		t.Fatalf("hold = %d %q", rec.Code, rec.Body.String())
	}
	got := e.listMachines(t, owner)[id]
	if !got.AdminHold || got.AdminNote != "disk swap" {
		t.Fatalf("after hold %+v", got)
	}
	if rec := e.do(t, http.MethodPost, release, nil, adminOn, ""); rec.Code != http.StatusOK {
		t.Fatalf("release = %d %q", rec.Code, rec.Body.String())
	}
	if got := e.listMachines(t, owner)[id]; got.AdminHold {
		t.Fatalf("after release %+v", got)
	}

	var n int
	if err := e.db.DB().Get(&n, "SELECT COUNT(*) FROM audit_log WHERE resource_id = ? AND action IN ('machine.hold', 'machine.release')", id); err != nil || n != 2 {
		t.Fatalf("%d hold audit entries, %v, want 2", n, err)
	}
}

func TestUpdateEndpoints(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	adminOff := e.signIn(t, "admin@example.com", true, false)
	adminOn := e.signIn(t, "admin2@example.com", true, true)
	a := e.createMachine(t, owner, "rtx4090-24g").Machine.ID
	b := e.createMachine(t, owner, "rtx4090-24g").Machine.ID
	one := "/api/machines/" + a + "/update"
	all := "/api/machines/update"
	const v = "v0.2.0"

	for _, path := range []string{one, all} {
		if rec := e.do(t, http.MethodPost, path, nil, nil, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("signed out %s = %d", path, rec.Code)
		}
		for name, cookie := range map[string]*http.Cookie{"owner": owner, "admin outside admin mode": adminOff} {
			if rec := e.do(t, http.MethodPost, path, nil, cookie, ""); rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s = %d", name, path, rec.Code)
			}
		}
	}
	desired := func(id string) string {
		m, err := e.app.enrol.Machine(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return m.DesiredVersion
	}
	if desired(a) != "" {
		t.Fatal("refused update asked for a version")
	}

	// With no signed scav carried there is nothing to update to.
	for _, path := range []string{one, all} {
		rec := e.do(t, http.MethodPost, path, nil, adminOn, "")
		if rec.Code != http.StatusConflict || strings.TrimSpace(rec.Body.String()) != "this server carries no signed scav to update to" {
			t.Fatalf("%s with nothing carried = %d %q", path, rec.Code, rec.Body.String())
		}
	}
	if desired(a) != "" || desired(b) != "" {
		t.Fatal("an update with nothing carried asked for a version")
	}
	rel, err := agentapi.NewRelease(v, []byte("scav "+v), testSig(t))
	if err != nil {
		t.Fatal(err)
	}
	e.app.SetRelease(rel)
	if rec := e.do(t, http.MethodPost, "/api/machines/nosuchid/update", nil, adminOn, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown machine update = %d", rec.Code)
	}

	rec := e.do(t, http.MethodPost, one, nil, adminOn, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("update = %d %q", rec.Code, rec.Body.String())
	}
	if desired(a) != v || desired(b) != "" {
		t.Fatalf("after one update %q %q, want %q and none", desired(a), desired(b), v)
	}
	rec = e.do(t, http.MethodPost, all, nil, adminOn, "")
	var got struct {
		Version  string `json:"version"`
		Machines int64  `json:"machines"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Version != v || got.Machines != 2 {
		t.Fatalf("update all = %d %q", rec.Code, rec.Body.String())
	}
	if desired(b) != v {
		t.Fatalf("after update all %q", desired(b))
	}
}

// testSig is a .sig file of the right size. The server serves it without
// checking it, agents check it.
func testSig(t *testing.T) []byte {
	t.Helper()
	return []byte(base64.StdEncoding.EncodeToString(make([]byte, mldsa.MLDSA87().SignatureSize())) + "\n")
}
