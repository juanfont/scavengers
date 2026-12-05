package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	juangotypes "github.com/juanfont/juango/types"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
)

type stubKeys struct{}

func (stubKeys) NodeKey(context.Context, bool, []string, time.Duration) (string, error) {
	return "hskey-auth-x", nil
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
		OIDC: types.OIDCConfig{Issuer: fakeIssuer(t), ClientID: "id", ClientSecret: "secret"},
	}
	store := enrol.New(db.DB(), enrol.Config{Keys: stubKeys{}, Bootstrap: stubBoot{}, ServerTailnetIP: "100.64.0.1"})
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
		sess.Values["admin_mode"] = juangotypes.AdminModeState{Enabled: true, Since: time.Now()}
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

func newPub(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestEnrolEndpoint(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "owner@example.com", false, false)
	c := e.createMachine(t, owner, "rtx4090-24g")
	if c.Machine.OwnerEmail != "owner@example.com" || c.Machine.Class != "rtx4090-24g" || c.Token == "" {
		t.Fatalf("created %+v", c)
	}

	req := joinproto.EnrolRequest{Token: c.Token, PublicKey: newPub(t), Hostname: "gpu-box"}
	rec := e.do(t, http.MethodPost, "/api/enrol", req, nil, "192.0.2.1:1234")
	if rec.Code != http.StatusOK {
		t.Fatalf("enrol = %d %q", rec.Code, rec.Body.String())
	}
	var resp joinproto.EnrolResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.NodeName != "scav-"+c.Machine.ID+"-1" || resp.APIAddress != "198.18.0.1:6443" ||
		resp.ServerTailnetIP != "100.64.0.1" || resp.TailnetKey == "" || resp.K3sToken == "" {
		t.Fatalf("enrol response %+v", resp)
	}

	// Used, unknown and expired tokens look the same.
	used := e.do(t, http.MethodPost, "/api/enrol", req, nil, "192.0.2.1:1234")
	unknown := e.do(t, http.MethodPost, "/api/enrol",
		joinproto.EnrolRequest{Token: "scav_nope", PublicKey: newPub(t)}, nil, "192.0.2.1:1234")
	for _, r := range []*httptest.ResponseRecorder{used, unknown} {
		if r.Code != http.StatusForbidden || r.Body.String() != used.Body.String() {
			t.Fatalf("refused enrol = %d %q", r.Code, r.Body.String())
		}
	}
	if used.Body.String() != "join token not valid\n" {
		t.Fatalf("refusal body %q", used.Body.String())
	}

	c2 := e.createMachine(t, owner, "rtx4090-24g")
	bad := e.do(t, http.MethodPost, "/api/enrol",
		joinproto.EnrolRequest{Token: c2.Token, PublicKey: []byte("not a key")}, nil, "192.0.2.1:1234")
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad key = %d %q", bad.Code, bad.Body.String())
	}
	garbage := httptest.NewRequest(http.MethodPost, "/api/enrol", bytes.NewBufferString("{"))
	garbage.RemoteAddr = "192.0.2.1:1234"
	grec := httptest.NewRecorder()
	e.router.ServeHTTP(grec, garbage)
	if grec.Code != http.StatusBadRequest {
		t.Fatalf("garbage body = %d", grec.Code)
	}
}

func TestEnrolRateLimit(t *testing.T) {
	e := newTestEnv(t)
	req := joinproto.EnrolRequest{Token: "scav_nope", PublicKey: newPub(t)}
	for i := range 10 {
		if rec := e.do(t, http.MethodPost, "/api/enrol", req, nil, "192.0.2.7:1"); rec.Code != http.StatusForbidden {
			t.Fatalf("request %d = %d", i, rec.Code)
		}
	}
	if rec := e.do(t, http.MethodPost, "/api/enrol", req, nil, "192.0.2.7:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request = %d, want 429", rec.Code)
	}
	// Another address has its own budget.
	if rec := e.do(t, http.MethodPost, "/api/enrol", req, nil, "192.0.2.8:1"); rec.Code != http.StatusForbidden {
		t.Fatalf("other address = %d, want 403", rec.Code)
	}
}

func TestRateLimiterWindow(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	l := newRateLimiter(10, time.Minute)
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
	for _, class := range []string{"", "RTX 4090"} {
		if rec := e.do(t, http.MethodPost, "/api/machines", map[string]string{"class": class}, alice, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("class %q = %d", class, rec.Code)
		}
	}
}
