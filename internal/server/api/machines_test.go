package api

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/juanfont/scavengers/internal/server/types"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
)

type stubKeys struct{}

func (stubKeys) NodeKeyID(context.Context, bool, []string, time.Duration) (string, uint64, error) {
	return "hskey-auth-x", 7, nil
}

type stubBoot struct{}

func (stubBoot) Create(context.Context, time.Duration, string) (string, string, error) {
	return "abcdef.0123456789abcdef", "abcdef", nil
}

type testEnv struct {
	app    *App
	router *mux.Router
	db     *database.Database
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWith(t, nil)
}

// newTestEnvWith is newTestEnv with change applied to the config first.
func newTestEnvWith(t *testing.T, change func(*types.Config)) *testEnv {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg := &types.Config{
		AdvertiseURL:     "http://localhost:8080",
		AdminModeTimeout: 30 * time.Minute,
		Session: types.SessionConfig{
			AuthenticationKey: "0123456789abcdef0123456789abcdef",
			EncryptionKey:     "fedcba9876543210fedcba9876543210",
			CookieName:        "scav_test",
			CookieExpiry:      time.Hour,
		},
		OIDC:    types.OIDCConfig{Issuer: fakeIssuer(t), ClientID: "id", ClientSecret: "secret"},
		Classes: []string{"rtx4090-24g", "a100-80g"},
		Teams:   []types.Team{{Name: "team-a"}, {Name: "team-b"}},
	}
	if change != nil {
		change(cfg)
	}
	store := enrol.New(db.DB(), enrol.Config{Keys: stubKeys{}, Bootstrap: stubBoot{}, ServerTailnetIP: "100.64.0.1", ControlURL: "https://hs.example.com",
		Classes: cfg.Classes, Teams: cfg.TeamNames(),
		PodMaxPIDs: 4096, Reserve: joinproto.Reserve{CPU: "2", Memory: "4Gi"}})
	router := mux.NewRouter()
	app, err := NewApp(context.Background(), cfg, db, nil, store, router)
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{app: app, router: router, db: db}
}

// signIn makes a user and returns a session cookie for them.
func (e *testEnv) signIn(t *testing.T, email string, admin, adminMode bool) *http.Cookie {
	t.Helper()
	id := uuid.New()
	if _, err := e.db.DB().Exec(
		"INSERT INTO users (id, email, provider_identifier, is_admin) VALUES (?, ?, ?, ?)",
		id.String(), email, "test|"+email, admin); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	sess, err := e.app.sessionStore.New(req, e.app.config.Session.CookieName)
	if err != nil {
		t.Fatal(err)
	}
	sess.Values["logged"] = true
	sess.Values["user_id"] = id.String()
	if adminMode {
		sess.Values["admin_mode"] = types.AdminModeState{Enabled: true, Since: time.Now()}
	}
	if err := sess.Save(req, rec); err != nil {
		t.Fatal(err)
	}
	return rec.Result().Cookies()[0]
}

func (e *testEnv) do(t *testing.T, method, path string, body any, cookie *http.Cookie, remote string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

type created struct {
	Machine enrol.Machine `json:"machine"`
	Token   string        `json:"token"`
}

func (e *testEnv) createMachine(t *testing.T, cookie *http.Cookie, class string) created {
	t.Helper()
	rec := e.do(t, http.MethodPost, "/api/machines", map[string]string{"class": class}, cookie, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/machines = %d %q", rec.Code, rec.Body.String())
	}
	var c created
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func newPriv(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	priv, err := joinproto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// enrol posts req to /api/enrol from remote, signed with signer when it is not nil.
func (e *testEnv) enrol(t *testing.T, req joinproto.EnrolRequest, signer *mldsa.PrivateKey, remote string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/enrol", bytes.NewReader(body))
	r.RemoteAddr = remote
	if signer != nil {
		for k, v := range joinproto.Sign(signer, http.MethodPost, "/api/enrol", body, time.Now()) {
			r.Header[k] = v
		}
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, r)
	return rec
}

// signedReq is an enrol request for token signed by a fresh incarnation key.
func signedReq(t *testing.T, token string) (joinproto.EnrolRequest, *mldsa.PrivateKey) {
	priv := newPriv(t)
	return joinproto.EnrolRequest{Token: token, PublicKey: priv.PublicKey().Bytes(), Hostname: "gpu-box"}, priv
}

func TestEnrolEndpoint(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	c := e.createMachine(t, owner, "rtx4090-24g")
	if c.Machine.OwnerEmail != "owner@example.com" || c.Machine.Class != "rtx4090-24g" || c.Token == "" {
		t.Fatalf("created %+v", c)
	}

	req, priv := signedReq(t, c.Token)
	rec := e.enrol(t, req, priv, "192.0.2.1:1234")
	if rec.Code != http.StatusOK {
		t.Fatalf("enrol = %d %q", rec.Code, rec.Body.String())
	}
	var resp joinproto.EnrolResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.NodeName != "scav-"+c.Machine.ID+"-1" || resp.APIAddress != "198.18.0.1:6443" ||
		resp.ServerTailnetIP != "100.64.0.1" || resp.TailnetKey == "" || resp.K3sToken == "" ||
		resp.ControlURL != "https://hs.example.com" {
		t.Fatalf("enrol response %+v", resp)
	}

	// Used, unknown and expired tokens look the same.
	used := e.enrol(t, req, priv, "192.0.2.1:1234")
	unknownReq, unknownPriv := signedReq(t, "scav_nope")
	unknown := e.enrol(t, unknownReq, unknownPriv, "192.0.2.1:1234")
	for _, r := range []*httptest.ResponseRecorder{used, unknown} {
		if r.Code != http.StatusForbidden || r.Body.String() != used.Body.String() {
			t.Fatalf("refused enrol = %d %q", r.Code, r.Body.String())
		}
	}
	if used.Body.String() != "join token not valid\n" {
		t.Fatalf("refusal body %q", used.Body.String())
	}

	garbage := httptest.NewRequest(http.MethodPost, "/api/enrol", bytes.NewBufferString("{"))
	garbage.RemoteAddr = "192.0.2.1:1234"
	grec := httptest.NewRecorder()
	e.router.ServeHTTP(grec, garbage)
	if grec.Code != http.StatusBadRequest {
		t.Fatalf("garbage body = %d", grec.Code)
	}
}

// The enrol request must be signed by the key it enrols. Anything else is 400,
// and the token survives.
func TestEnrolProofOfPossession(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	c := e.createMachine(t, owner, "rtx4090-24g")
	req, priv := signedReq(t, c.Token)

	cases := map[string]*httptest.ResponseRecorder{
		"unsigned":     e.enrol(t, req, nil, "192.0.2.1:1"),
		"other key":    e.enrol(t, req, newPriv(t), "192.0.2.1:1"),
		"not a key":    e.enrol(t, joinproto.EnrolRequest{Token: c.Token, PublicKey: []byte("short")}, priv, "192.0.2.1:1"),
		"bad hostname": e.enrol(t, joinproto.EnrolRequest{Token: c.Token, PublicKey: req.PublicKey, Hostname: "a b"}, priv, "192.0.2.1:1"),
	}
	for name, rec := range cases {
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %q, want 400", name, rec.Code, rec.Body.String())
		}
	}

	// A 32 byte key, as an install from before ML-DSA-65 sends, is told what to do.
	old := e.enrol(t, joinproto.EnrolRequest{Token: c.Token, PublicKey: make([]byte, 32)}, priv, "192.0.2.1:1")
	if old.Code != http.StatusBadRequest || old.Body.String() != "install key is not ML-DSA-65, run scav leave and join again\n" {
		t.Errorf("32 byte key = %d %q", old.Code, old.Body.String())
	}

	// A body signed for another path does not pass either.
	body, _ := json.Marshal(req)
	r := httptest.NewRequest(http.MethodPost, "/api/enrol", bytes.NewReader(body))
	for k, v := range joinproto.Sign(priv, http.MethodPost, "/api/other", body, time.Now()) {
		r.Header[k] = v
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("signed for another path = %d", rec.Code)
	}

	if rec := e.enrol(t, req, priv, "192.0.2.1:1"); rec.Code != http.StatusOK {
		t.Fatalf("signed enrol after refusals = %d %q", rec.Code, rec.Body.String())
	}

	// The same key cannot enrol twice.
	c2 := e.createMachine(t, owner, "rtx4090-24g")
	req.Token = c2.Token
	if rec := e.enrol(t, req, priv, "192.0.2.1:1"); rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate key = %d %q, want 400", rec.Code, rec.Body.String())
	}
}

func TestEnrolAudit(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	c := e.createMachine(t, owner, "rtx4090-24g")
	req, priv := signedReq(t, c.Token)
	if rec := e.enrol(t, req, priv, "192.0.2.44:1"); rec.Code != http.StatusOK {
		t.Fatalf("enrol = %d %q", rec.Code, rec.Body.String())
	}

	var entry struct {
		ResourceType string  `db:"resource_type"`
		ResourceID   string  `db:"resource_id"`
		Changes      *string `db:"changes"`
		IP           *string `db:"ip_address"`
		Actor        *string `db:"actor_user_id"`
	}
	if err := e.db.DB().Get(&entry,
		"SELECT resource_type, resource_id, changes, ip_address, actor_user_id FROM audit_log WHERE action = 'incarnation.enrol'"); err != nil {
		t.Fatal(err)
	}
	node := "scav-" + c.Machine.ID + "-1"
	if entry.ResourceType != "incarnation" || entry.ResourceID != node {
		t.Fatalf("audit entry %+v", entry)
	}
	if entry.IP == nil || *entry.IP != "192.0.2.44" {
		t.Fatalf("audit ip %v", entry.IP)
	}
	if entry.Changes == nil || !strings.Contains(*entry.Changes, c.Machine.ID) || !strings.Contains(*entry.Changes, node) {
		t.Fatalf("audit changes %v", entry.Changes)
	}

	// No row in the audit log holds the token.
	var n int
	if err := e.db.DB().Get(&n, "SELECT COUNT(*) FROM audit_log WHERE COALESCE(changes, '') LIKE ?",
		"%"+strings.TrimPrefix(c.Token, "scav_")+"%"); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d audit rows hold the token", n)
	}

	// A refused enrolment writes no enrol entry.
	e.enrol(t, req, priv, "192.0.2.44:1")
	if err := e.db.DB().Get(&n, "SELECT COUNT(*) FROM audit_log WHERE action = 'incarnation.enrol'"); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d enrol audit entries, want 1", n)
	}
}

func TestEnrolNotReadyBody(t *testing.T) {
	e := newTestEnv(t)
	e.app.enrol = enrol.New(e.db.DB(), enrol.Config{})
	req, priv := signedReq(t, "scav_whatever")
	rec := e.enrol(t, req, priv, "192.0.2.1:1")
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "enrolment not ready\n" {
		t.Fatalf("not ready = %d %q", rec.Code, rec.Body.String())
	}
}

func TestEnrolRateLimit(t *testing.T) {
	e := newTestEnv(t)
	req, priv := signedReq(t, "scav_nope")
	for i := range 10 {
		if rec := e.enrol(t, req, priv, "192.0.2.7:1"); rec.Code != http.StatusForbidden {
			t.Fatalf("request %d = %d", i, rec.Code)
		}
	}
	if rec := e.enrol(t, req, priv, "192.0.2.7:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request = %d, want 429", rec.Code)
	}
	// Another address has its own budget.
	if rec := e.enrol(t, req, priv, "192.0.2.8:1"); rec.Code != http.StatusForbidden {
		t.Fatalf("other address = %d, want 403", rec.Code)
	}

	// An IPv6 /64 shares one budget, however many addresses it rotates through.
	for i := range 10 {
		remote := fmt.Sprintf("[2001:db8:1:2::%x]:1", i+1)
		if rec := e.enrol(t, req, priv, remote); rec.Code != http.StatusForbidden {
			t.Fatalf("v6 request %d = %d", i, rec.Code)
		}
	}
	if rec := e.enrol(t, req, priv, "[2001:db8:1:2:ffff::1]:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request from the /64 = %d, want 429", rec.Code)
	}
	if rec := e.enrol(t, req, priv, "[2001:db8:1:3::1]:1"); rec.Code != http.StatusForbidden {
		t.Fatalf("other /64 = %d, want 403", rec.Code)
	}
}

func TestRateKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":            "192.0.2.1",
		"::ffff:192.0.2.1":     "192.0.2.1",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1": "2001:db8:1:2::/64",
		"not an address":       "not an address",
	} {
		if got := rateKey(in); got != want {
			t.Errorf("rateKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRateLimiterWindow(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	l := newRateLimiter(10, time.Minute, 100)
	l.now = func() time.Time { return now }
	for range 10 {
		if !l.allow("a") {
			t.Fatal("refused within budget")
		}
	}
	if l.allow("a") {
		t.Fatal("allowed past budget")
	}
	now = now.Add(61 * time.Second)
	if !l.allow("a") {
		t.Fatal("still refused after the window")
	}
}

// When the limiter tracks maxKeys addresses, new ones are refused until the sweep.
func TestRateLimiterCap(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	l := newRateLimiter(10, time.Minute, 3)
	l.now = func() time.Time { return now }
	for _, k := range []string{"a", "b", "c"} {
		if !l.allow(k) {
			t.Fatalf("%s refused below the cap", k)
		}
	}
	if l.allow("d") {
		t.Fatal("new key allowed past the cap")
	}
	if !l.allow("a") {
		t.Fatal("known key refused at the cap")
	}
	if len(l.hits) != 3 {
		t.Fatalf("limiter tracks %d keys, want 3", len(l.hits))
	}
	now = now.Add(61 * time.Second)
	if !l.allow("d") {
		t.Fatal("new key still refused after the sweep")
	}
}

func TestMachinesEndpoint(t *testing.T) {
	e := newTestEnv(t)
	alice := e.signIn(t, "alice@example.com", false, false)
	bob := e.signIn(t, "bob@example.com", false, false)
	adminOff := e.signIn(t, "admin@example.com", true, false)
	adminOn := e.signIn(t, "admin2@example.com", true, true)

	a := e.createMachine(t, alice, "rtx4090-24g")
	e.createMachine(t, bob, "a100-80g")

	list := func(cookie *http.Cookie) []enrol.Machine {
		rec := e.do(t, http.MethodGet, "/api/machines", nil, cookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/machines = %d %q", rec.Code, rec.Body.String())
		}
		var ms []enrol.Machine
		if err := json.Unmarshal(rec.Body.Bytes(), &ms); err != nil {
			t.Fatal(err)
		}
		return ms
	}
	if ms := list(alice); len(ms) != 1 || ms[0].ID != a.Machine.ID {
		t.Fatalf("alice sees %+v", ms)
	}
	if ms := list(adminOff); len(ms) != 0 {
		t.Fatalf("admin outside admin mode sees %d machines", len(ms))
	}
	if ms := list(adminOn); len(ms) != 2 {
		t.Fatalf("admin in admin mode sees %d machines, want 2", len(ms))
	}

	if rec := e.do(t, http.MethodGet, "/api/machines", nil, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out GET = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodPost, "/api/machines", map[string]string{"class": "x"}, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out POST = %d", rec.Code)
	}
	for _, class := range []string{"", "RTX 4090", "h100-80g"} {
		if rec := e.do(t, http.MethodPost, "/api/machines", map[string]string{"class": class}, alice, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("class %q = %d", class, rec.Code)
		}
	}
}

func TestCreateMachineTeam(t *testing.T) {
	e := newTestEnv(t)
	alice := e.signIn(t, "alice@example.com", false, false)
	admin := e.signIn(t, "admin@example.com", true, false)
	post := func(c *http.Cookie, team string) *httptest.ResponseRecorder {
		return e.do(t, http.MethodPost, "/api/machines", map[string]string{"class": "rtx4090-24g", "team": team}, c, "")
	}
	for name, c := range map[string]*http.Cookie{"owner": alice, "admin": admin} {
		rec := post(c, "team-a")
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s picks team-a = %d %q", name, rec.Code, rec.Body.String())
		}
		var got created
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Machine.Team != "team-a" {
			t.Fatalf("%s created %+v, %v", name, got, err)
		}
	}
	if rec := post(alice, ""); rec.Code != http.StatusCreated {
		t.Fatalf("no team = %d", rec.Code)
	}
	if rec := post(alice, "team-z"); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown team = %d", rec.Code)
	}

	rec := e.do(t, http.MethodGet, "/api/teams", nil, alice, "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `["team-a","team-b"]` {
		t.Fatalf("GET /api/teams = %d %q", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, http.MethodGet, "/api/teams", nil, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out GET /api/teams = %d", rec.Code)
	}
}

func TestApproveEndpoint(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	adminOff := e.signIn(t, "admin@example.com", true, false)
	adminOn := e.signIn(t, "admin2@example.com", true, true)
	kicks := 0
	e.app.OnApprove(func() { kicks++ })

	c := e.createMachine(t, owner, "rtx4090-24g")
	path := "/api/machines/" + c.Machine.ID + "/approve"

	// Nothing pending yet.
	if rec := e.do(t, http.MethodPost, path, nil, adminOn, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("approve with nothing pending = %d", rec.Code)
	}
	req, priv := signedReq(t, c.Token)
	if rec := e.enrol(t, req, priv, "192.0.2.1:1"); rec.Code != http.StatusOK {
		t.Fatalf("enrol = %d %q", rec.Code, rec.Body.String())
	}

	if rec := e.do(t, http.MethodPost, path, nil, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out approve = %d", rec.Code)
	}
	for name, cookie := range map[string]*http.Cookie{"owner": owner, "admin outside admin mode": adminOff} {
		if rec := e.do(t, http.MethodPost, path, nil, cookie, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("%s approve = %d", name, rec.Code)
		}
	}
	if kicks != 0 {
		t.Fatalf("refused approvals kicked the binder %d times", kicks)
	}

	rec := e.do(t, http.MethodPost, path, nil, adminOn, "192.0.2.9:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %q", rec.Code, rec.Body.String())
	}
	var inc enrol.Incarnation
	if err := json.Unmarshal(rec.Body.Bytes(), &inc); err != nil {
		t.Fatal(err)
	}
	node := "scav-" + c.Machine.ID + "-1"
	if inc.NodeName != node || inc.State != enrol.StateActive {
		t.Fatalf("approved %+v", inc)
	}
	if strings.Contains(rec.Body.String(), "abcdef") {
		t.Fatalf("response carries the bootstrap token id: %s", rec.Body.String())
	}
	if kicks != 1 {
		t.Fatalf("binder kicked %d times, want 1", kicks)
	}

	var entry struct {
		ResourceID string  `db:"resource_id"`
		Actor      *string `db:"actor_user_id"`
		IP         *string `db:"ip_address"`
	}
	if err := e.db.DB().Get(&entry,
		"SELECT resource_id, actor_user_id, ip_address FROM audit_log WHERE action = 'incarnation.approve'"); err != nil {
		t.Fatal(err)
	}
	if entry.ResourceID != node || entry.Actor == nil || entry.IP == nil || *entry.IP != "192.0.2.9" {
		t.Fatalf("audit entry %+v", entry)
	}

	if rec := e.do(t, http.MethodPost, path, nil, adminOn, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("second approve = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodPost, "/api/machines/nosuchid/approve", nil, adminOn, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown machine approve = %d", rec.Code)
	}
}
