package api

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/enrol"
)

// leave posts body to /api/leave, signed with signer for method and path at at
// when signer is not nil.
func (e *testEnv) leave(t *testing.T, body any, signer *mldsa.PrivateKey, path string, at time.Time) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return e.leaveRaw(t, raw, signer, path, at, "192.0.2.1:1")
}

// leaveRaw posts raw bytes to /api/leave from remote, signed as leave does.
func (e *testEnv) leaveRaw(t *testing.T, raw []byte, signer *mldsa.PrivateKey, path string, at time.Time, remote string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/leave", bytes.NewReader(raw))
	r.RemoteAddr = remote
	if signer != nil {
		for k, v := range joinproto.Sign(signer, http.MethodPost, path, raw, at) {
			r.Header[k] = v
		}
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, r)
	return rec
}

// enrolled registers a machine for a new owner and enrols it through the API.
func (e *testEnv) enrolled(t *testing.T, owner *http.Cookie) (joinproto.EnrolResponse, *mldsa.PrivateKey, string) {
	t.Helper()
	c := e.createMachine(t, owner, "rtx4090-24g")
	req, priv := signedReq(t, c.Token)
	rec := e.enrol(t, req, priv, "192.0.2.1:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("enrol = %d %q", rec.Code, rec.Body.String())
	}
	var resp joinproto.EnrolResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp, priv, c.Machine.ID
}

func (e *testEnv) state(t *testing.T, node string) string {
	t.Helper()
	inc, err := e.app.enrol.IncarnationByNode(t.Context(), node)
	if err != nil {
		t.Fatal(err)
	}
	return inc.State
}

func TestLeaveNeedsSignature(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	resp, priv, _ := e.enrolled(t, owner)
	other, _, _ := e.enrolled(t, owner)
	body := joinproto.LeaveRequest{NodeName: resp.NodeName}
	now := time.Now()

	cases := map[string]*httptest.ResponseRecorder{
		"unsigned":                e.leave(t, body, nil, "/api/leave", now),
		"other key":               e.leave(t, body, newPriv(t), "/api/leave", now),
		"signed for another path": e.leave(t, body, priv, "/api/enrol", now),
		"stale":                   e.leave(t, body, priv, "/api/leave", now.Add(-2*time.Minute)),
		"another node's name":     e.leave(t, joinproto.LeaveRequest{NodeName: other.NodeName}, priv, "/api/leave", now),
		"unknown node":            e.leave(t, joinproto.LeaveRequest{NodeName: "scav-nobody-1"}, priv, "/api/leave", now),
		"nothing named":           e.leave(t, joinproto.LeaveRequest{}, priv, "/api/leave", now),
		"empty body":              e.leaveRaw(t, nil, priv, "/api/leave", now, "192.0.2.2:1"),
		"empty body, unsigned":    e.leaveRaw(t, nil, nil, "/api/leave", now, "192.0.2.2:1"),
		"malformed body":          e.leaveRaw(t, []byte("{"), priv, "/api/leave", now, "192.0.2.2:1"),
		"not an object":           e.leaveRaw(t, []byte(`"x"`), priv, "/api/leave", now, "192.0.2.2:1"),
	}
	want := cases["unsigned"].Body.String()
	for name, rec := range cases {
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != want {
			t.Errorf("%s = %d %q, want 401 %q", name, rec.Code, rec.Body.String(), want)
		}
	}
	for _, n := range []string{resp.NodeName, other.NodeName} {
		if st := e.state(t, n); st != enrol.StatePending {
			t.Fatalf("%s is %s after refused leaves", n, st)
		}
	}

	// Signed by its own key, it leaves. Cleanup is not wired in this test, so the
	// steps are still pending, and that is still a 200.
	rec := e.leave(t, body, priv, "/api/leave", now)
	if rec.Code != http.StatusOK {
		t.Fatalf("signed leave = %d %q", rec.Code, rec.Body.String())
	}
	if st := e.state(t, resp.NodeName); st != enrol.StateRetired {
		t.Fatalf("after leave %s is %s", resp.NodeName, st)
	}
	if st := e.state(t, other.NodeName); st != enrol.StatePending {
		t.Fatalf("leave touched %s: %s", other.NodeName, st)
	}

	var entry struct {
		ResourceID string  `db:"resource_id"`
		IP         *string `db:"ip_address"`
	}
	if err := e.db.DB().Get(&entry,
		"SELECT resource_id, ip_address FROM audit_log WHERE action = 'incarnation.leave'"); err != nil {
		t.Fatal(err)
	}
	if entry.ResourceID != resp.NodeName || entry.IP == nil || *entry.IP != "192.0.2.1" {
		t.Fatalf("audit entry %+v", entry)
	}

	// Leaving twice is fine, and writes no second audit row.
	if rec := e.leave(t, body, priv, "/api/leave", now); rec.Code != http.StatusOK {
		t.Fatalf("second leave = %d %q", rec.Code, rec.Body.String())
	}
	var n int
	if err := e.db.DB().Get(&n, "SELECT COUNT(*) FROM audit_log WHERE action = 'incarnation.leave'"); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d leave audit rows, want 1", n)
	}
}

// /api/leave has the enrol endpoint's limit: 10 a minute per address or IPv6 /64.
func TestLeaveRateLimit(t *testing.T) {
	e := newTestEnv(t)
	priv := newPriv(t)
	raw := []byte(`{"node_name":"scav-nobody-1"}`)
	for i := range 10 {
		if rec := e.leaveRaw(t, raw, priv, "/api/leave", time.Now(), "192.0.2.7:1"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("request %d = %d", i, rec.Code)
		}
	}
	if rec := e.leaveRaw(t, raw, priv, "/api/leave", time.Now(), "192.0.2.7:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request = %d, want 429", rec.Code)
	}
	for i := range 10 {
		remote := fmt.Sprintf("[2001:db8:1:2::%x]:1", i+1)
		if rec := e.leaveRaw(t, raw, priv, "/api/leave", time.Now(), remote); rec.Code != http.StatusUnauthorized {
			t.Fatalf("v6 request %d = %d", i, rec.Code)
		}
	}
	if rec := e.leaveRaw(t, raw, priv, "/api/leave", time.Now(), "[2001:db8:1:2:ffff::1]:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request from the /64 = %d, want 429", rec.Code)
	}
	// Leaving does not spend the address's enrol budget.
	req, signer := signedReq(t, "scav_nope")
	if rec := e.enrol(t, req, signer, "192.0.2.7:1"); rec.Code != http.StatusForbidden {
		t.Fatalf("enrol after the leave budget is spent = %d, want 403", rec.Code)
	}
}

// A leave can name the incarnation by id too. Both names must agree.
func TestLeaveByIncarnationID(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	resp, priv, _ := e.enrolled(t, owner)
	inc, err := e.app.enrol.IncarnationByNode(t.Context(), resp.NodeName)
	if err != nil {
		t.Fatal(err)
	}
	mismatch := joinproto.LeaveRequest{IncarnationID: inc.ID, NodeName: "scav-nobody-1"}
	if rec := e.leave(t, mismatch, priv, "/api/leave", time.Now()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched names = %d", rec.Code)
	}
	if rec := e.leave(t, joinproto.LeaveRequest{IncarnationID: inc.ID}, priv, "/api/leave", time.Now()); rec.Code != http.StatusOK {
		t.Fatalf("leave by id = %d %q", rec.Code, rec.Body.String())
	}
	if st := e.state(t, resp.NodeName); st != enrol.StateRetired {
		t.Fatalf("after leave %s", st)
	}
}

func TestRetireMachineEndpoint(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	adminOff := e.signIn(t, "admin@example.com", true, false)
	adminOn := e.signIn(t, "admin2@example.com", true, true)
	resp, _, machineID := e.enrolled(t, owner)
	path := "/api/machines/" + machineID + "/retire"

	spare, err := e.app.enrol.IssueToken(t.Context(), machineID)
	if err != nil {
		t.Fatal(err)
	}

	if rec := e.do(t, http.MethodPost, path, nil, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out retire = %d", rec.Code)
	}
	for name, cookie := range map[string]*http.Cookie{"owner": owner, "admin outside admin mode": adminOff} {
		if rec := e.do(t, http.MethodPost, path, nil, cookie, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("%s retire = %d", name, rec.Code)
		}
	}
	if st := e.state(t, resp.NodeName); st != enrol.StatePending {
		t.Fatalf("refused retires left %s", st)
	}
	if rec := e.do(t, http.MethodPost, "/api/machines/nosuchid/retire", nil, adminOn, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown machine retire = %d", rec.Code)
	}

	rec := e.do(t, http.MethodPost, path, nil, adminOn, "192.0.2.9:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("retire = %d %q", rec.Code, rec.Body.String())
	}
	if st := e.state(t, resp.NodeName); st != enrol.StateRetired {
		t.Fatalf("after machine retire %s is %s", resp.NodeName, st)
	}

	var entry struct {
		ResourceID string  `db:"resource_id"`
		Actor      *string `db:"actor_user_id"`
		Changes    *string `db:"changes"`
	}
	if err := e.db.DB().Get(&entry,
		"SELECT resource_id, actor_user_id, changes FROM audit_log WHERE action = 'machine.retire'"); err != nil {
		t.Fatal(err)
	}
	if entry.ResourceID != machineID || entry.Actor == nil || entry.Changes == nil ||
		!bytes.Contains([]byte(*entry.Changes), []byte(resp.NodeName)) {
		t.Fatalf("audit entry %+v", entry)
	}

	// The machine's join tokens no longer work.
	req, priv := signedReq(t, spare)
	if rec := e.enrol(t, req, priv, "192.0.2.1:1"); rec.Code != http.StatusForbidden {
		t.Fatalf("enrol with a retired machine's token = %d %q", rec.Code, rec.Body.String())
	}

	// Retiring again is fine.
	if rec := e.do(t, http.MethodPost, path, nil, adminOn, ""); rec.Code != http.StatusOK {
		t.Fatalf("second retire = %d", rec.Code)
	}
}

// An incarnation whose stored key is 32 bytes, from before ML-DSA-65, cannot
// leave with a signature, and stays as it was.
func TestLeaveRefusesStoredEd25519Key(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	resp, priv, _ := e.enrolled(t, owner)
	if _, err := e.db.DB().Exec("UPDATE incarnations SET public_key = substr(public_key, 1, 32) WHERE node_name = ?", resp.NodeName); err != nil {
		t.Fatal(err)
	}
	if rec := e.leave(t, joinproto.LeaveRequest{NodeName: resp.NodeName}, priv, "/api/leave", time.Now()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("leave with a 32 byte stored key = %d %q, want 401", rec.Code, rec.Body.String())
	}
	if st := e.state(t, resp.NodeName); st == enrol.StateRetired {
		t.Fatal("incarnation retired")
	}
}
