package k8sproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/gorilla/mux"
	"github.com/juanfont/scavengers/internal/server/clientip"
	"github.com/juanfont/scavengers/internal/server/middleware"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/rs/zerolog"
	authv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

type fakeVerifier struct {
	ids map[string]Identity
}

func (f fakeVerifier) Verify(_ context.Context, raw string) (Identity, error) {
	if id, ok := f.ids[raw]; ok {
		return id, nil
	}
	return Identity{}, errors.New("bad token")
}

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }

type upstream struct {
	*httptest.Server
	mu   sync.Mutex
	hdr  http.Header
	path string
	hits int
}

func (u *upstream) last() (http.Header, string, int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hdr, u.path, u.hits
}

func newUpstream(t *testing.T, h http.Handler) *upstream {
	t.Helper()
	u := &upstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.hdr, u.path = r.Header.Clone(), r.URL.Path
		u.hits++
		u.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(u.Close)
	return u
}

func ok200() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
}

var testTeams = func() []types.Team {
	return []types.Team{{Name: "team-a", Group: "idp-a"}, {Name: "team-b", Group: "idp-b"}}
}

func newHandler(t *testing.T, up *upstream, ids map[string]Identity) http.Handler {
	t.Helper()
	u, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	return New(u, http.DefaultTransport, fakeVerifier{ids}, staticToken("sa-token"), testTeams, zerolog.Nop())
}

func newProxy(t *testing.T, up *upstream, ids map[string]Identity) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(newHandler(t, up, ids))
	t.Cleanup(srv.Close)
	return srv
}

// newRoutedProxy mounts the proxy the way the portal does, behind the router's
// middleware and in front of a catch-all frontend.
func newRoutedProxy(t *testing.T, up *upstream, ids map[string]Identity) *httptest.Server {
	t.Helper()
	ip, err := clientip.NewClientIP(nil)
	if err != nil {
		t.Fatal(err)
	}
	router := mux.NewRouter()
	router.Use(ip.Middleware)
	router.Use(middleware.Metrics())
	router.Use(middleware.Logging(zerolog.Nop()))
	router.Use(middleware.Recovery())
	router.Use(middleware.NoFrames())
	router.PathPrefix(Prefix + "/").Handler(newHandler(t, up, ids))
	router.PathPrefix("/").HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "frontend", http.StatusTeapot)
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	return srv
}

type mounts map[string]func(*testing.T, *upstream, map[string]Identity) *httptest.Server

var allMounts = mounts{"direct": newProxy, "routed": newRoutedProxy}

func get(t *testing.T, url string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

var alice = map[string]Identity{"alice": {Email: "alice@x", Groups: []string{"idp-a"}}}

func TestProxyRejectsUnauthenticated(t *testing.T) {
	up := newUpstream(t, ok200())
	srv := newProxy(t, up, alice)
	for name, hdr := range map[string]map[string]string{
		"none":    nil,
		"garbage": {"Authorization": "Bearer garbage"},
		"basic":   {"Authorization": "Basic YWxpY2U6eA=="},
		"empty":   {"Authorization": "Bearer "},
	} {
		res, body := get(t, srv.URL+"/k8s/api/v1/pods", hdr)
		if res.StatusCode != 401 {
			t.Errorf("%s: status %d", name, res.StatusCode)
		}
		var st map[string]any
		if err := json.Unmarshal([]byte(body), &st); err != nil || st["kind"] != "Status" || st["reason"] != "Unauthorized" || st["code"] != float64(401) {
			t.Errorf("%s: body %q", name, body)
		}
	}
	if _, _, hits := up.last(); hits != 0 {
		t.Fatalf("upstream called %d times", hits)
	}
}

func TestProxyRejectsIdentityWithoutEmail(t *testing.T) {
	up := newUpstream(t, ok200())
	srv := newProxy(t, up, map[string]Identity{"x": {Groups: []string{"idp-a"}}})
	res, _ := get(t, srv.URL+"/k8s/api", map[string]string{"Authorization": "Bearer x"})
	if res.StatusCode != 401 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if _, _, hits := up.last(); hits != 0 {
		t.Fatal("upstream called")
	}
}

func TestProxyImpersonates(t *testing.T) {
	up := newUpstream(t, ok200())
	srv := newProxy(t, up, alice)
	res, _ := get(t, srv.URL+"/k8s/api/v1/namespaces/team-a/pods", map[string]string{"Authorization": "Bearer alice"})
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	hdr, path, _ := up.last()
	if path != "/api/v1/namespaces/team-a/pods" {
		t.Errorf("path %q", path)
	}
	if got := hdr.Get("Authorization"); got != "Bearer sa-token" {
		t.Errorf("authorization %q", got)
	}
	if got := hdr.Get("Impersonate-User"); got != "oidc:alice@x" {
		t.Errorf("user %q", got)
	}
	if got := hdr.Values("Impersonate-Group"); len(got) != 1 || got[0] != "scav:team-a" {
		t.Errorf("groups %v", got)
	}
}

func TestProxyStripsClientIdentity(t *testing.T) {
	up := newUpstream(t, ok200())
	srv := newProxy(t, up, alice)
	req, _ := http.NewRequest("GET", srv.URL+"/k8s/api", nil)
	req.Header.Set("Authorization", "Bearer alice")
	req.Header.Add("Impersonate-Group", "system:masters")
	req.Header.Set("impersonate-user", "root")
	req.Header["impersonate-uid"] = []string{"0"}
	req.Header.Set("Impersonate-Extra-Scopes", "all")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	hdr, _, _ := up.last()
	if got := hdr.Values("Impersonate-Group"); len(got) != 1 || got[0] != "scav:team-a" {
		t.Errorf("groups %v", got)
	}
	if got := hdr.Values("Impersonate-User"); len(got) != 1 || got[0] != "oidc:alice@x" {
		t.Errorf("users %v", got)
	}
	for k := range hdr {
		if strings.HasPrefix(strings.ToLower(k), "impersonate-") && k != "Impersonate-User" && k != "Impersonate-Group" {
			t.Errorf("header %s forwarded", k)
		}
	}
	if got := hdr.Values("Authorization"); len(got) != 1 || got[0] != "Bearer sa-token" {
		t.Errorf("authorization %v", got)
	}
}

func TestProxyTeams(t *testing.T) {
	up := newUpstream(t, ok200())
	srv := newProxy(t, up, map[string]Identity{
		"both":  {Email: "b@x", Groups: []string{"idp-b", "other", "idp-a"}},
		"none":  {Email: "n@x", Groups: []string{"other"}},
		"scavg": {Email: "s@x", Groups: []string{"team-a"}}, // team name is not the IdP group
	})
	res, _ := get(t, srv.URL+"/k8s/api", map[string]string{"Authorization": "Bearer both"})
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	hdr, _, _ := up.last()
	if got := strings.Join(hdr.Values("Impersonate-Group"), ","); got != "scav:team-a,scav:team-b" {
		t.Errorf("groups %q", got)
	}

	_, _, before := up.last()
	for _, tok := range []string{"none", "scavg"} {
		res, body := get(t, srv.URL+"/k8s/api", map[string]string{"Authorization": "Bearer " + tok})
		if res.StatusCode != 403 || !strings.Contains(body, "not in any scav team") || !strings.Contains(body, `"kind":"Status"`) {
			t.Errorf("%s: %d %s", tok, res.StatusCode, body)
		}
	}
	if _, _, after := up.last(); after != before {
		t.Fatal("upstream called for a user in no team")
	}
}

func TestProxyUpstreamDown(t *testing.T) {
	up := newUpstream(t, ok200())
	srv := newProxy(t, up, alice)
	up.Close()
	res, body := get(t, srv.URL+"/k8s/api", map[string]string{"Authorization": "Bearer alice"})
	if res.StatusCode != 502 || !strings.Contains(body, `"kind":"Status"`) {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
}

func TestProxyUpgrade(t *testing.T) {
	for name, mount := range allMounts {
		t.Run(name, func(t *testing.T) { testUpgrade(t, mount) })
	}
}

func testUpgrade(t *testing.T, mount func(*testing.T, *upstream, map[string]Identity) *httptest.Server) {
	up := newUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n")
		rw.Flush()
		line, _ := rw.ReadString('\n')
		fmt.Fprint(rw, "echo "+line)
		rw.Flush()
	}))
	srv := mount(t, up, alice)

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "GET /k8s/api/v1/namespaces/team-a/pods/p/exec HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nAuthorization: Bearer alice\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 101 {
		t.Fatalf("status %d", res.StatusCode)
	}
	fmt.Fprint(conn, "hello\n")
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil || line != "echo hello\n" {
		t.Fatalf("%q %v", line, err)
	}
}

func TestProxyStreamsChunks(t *testing.T) {
	for name, mount := range allMounts {
		t.Run(name, func(t *testing.T) { testStreams(t, mount) })
	}
}

func testStreams(t *testing.T, mount func(*testing.T, *upstream, map[string]Identity) *httptest.Server) {
	release := make(chan struct{})
	up := newUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("one\n"))
		w.(http.Flusher).Flush()
		<-release
		w.Write([]byte("two\n"))
	}))
	srv := mount(t, up, alice)
	req, _ := http.NewRequest("GET", srv.URL+"/k8s/log", nil)
	req.Header.Set("Authorization", "Bearer alice")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	br := bufio.NewReader(res.Body)
	line, err := br.ReadString('\n')
	if err != nil || line != "one\n" {
		t.Fatalf("%q %v", line, err)
	}
	close(release)
	line, err = br.ReadString('\n')
	if err != nil || line != "two\n" {
		t.Fatalf("%q %v", line, err)
	}
}

// testIssuer is an in-process OIDC issuer that signs RS256 tokens.
type testIssuer struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is := &testIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": is.URL, "jwks_uri": is.URL + "/keys",
			"authorization_endpoint": is.URL + "/auth", "token_endpoint": is.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	is.Server = httptest.NewServer(mux)
	t.Cleanup(is.Close)
	return is
}

func (is *testIssuer) mint(t *testing.T, iss, aud string, exp time.Time, extra map[string]any) string {
	t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: is.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
	if err != nil {
		t.Fatal(err)
	}
	std := jwt.Claims{Issuer: iss, Subject: "u1", Audience: jwt.Audience{aud},
		IssuedAt: jwt.NewNumericDate(time.Now().Add(-time.Hour)), Expiry: jwt.NewNumericDate(exp)}
	raw, err := jwt.Signed(sig).Claims(std).Claims(extra).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOIDCVerifier(t *testing.T) {
	is := newTestIssuer(t)
	v, err := NewOIDCVerifier(context.Background(), is.URL, "cli", "teams")
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"email": "alice@x", "email_verified": true, "teams": []string{"idp-a", "idp-b"}, "groups": []string{"wrong"}}
	future := time.Now().Add(time.Hour)

	id, err := v.Verify(context.Background(), is.mint(t, is.URL, "cli", future, claims))
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "alice@x" || strings.Join(id.Groups, ",") != "idp-a,idp-b" {
		t.Fatalf("identity %+v", id)
	}

	cases := map[string]string{
		"portal audience": is.mint(t, is.URL, "portal", future, claims),
		"expired":         is.mint(t, is.URL, "cli", time.Now().Add(-time.Minute), claims),
		"other issuer":    is.mint(t, "https://evil.example", "cli", future, claims),
		"unverified":      is.mint(t, is.URL, "cli", future, map[string]any{"email": "a@x", "email_verified": false, "teams": []string{"idp-a"}}),
		"no verified":     is.mint(t, is.URL, "cli", future, map[string]any{"email": "a@x", "teams": []string{"idp-a"}}),
		"garbage":         "not.a.jwt",
	}
	for name, tok := range cases {
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

func fakeTokens(t *testing.T) (*fake.Clientset, *int) {
	t.Helper()
	cs := fake.NewSimpleClientset()
	calls := new(int)
	cs.PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "token" {
			return false, nil, nil
		}
		*calls++
		req := a.(k8stesting.CreateAction).GetObject().(*authv1.TokenRequest)
		req.Status.Token = fmt.Sprintf("tok-%d", *calls)
		req.Status.ExpirationTimestamp.Time = time.Now().Add(time.Duration(*req.Spec.ExpirationSeconds) * time.Second)
		return true, req, nil
	})
	return cs, calls
}

func TestSATokenSource(t *testing.T) {
	cs, calls := fakeTokens(t)
	ts := NewSATokenSource(cs, "kube-system", "scav-proxy", time.Hour).(*saTokenSource)
	now := time.Now()
	ts.now = func() time.Time { return now }

	a, err := ts.Token(context.Background())
	if err != nil || a != "tok-1" {
		t.Fatalf("%q %v", a, err)
	}
	now = now.Add(29 * time.Minute)
	if b, _ := ts.Token(context.Background()); b != "tok-1" || *calls != 1 {
		t.Fatalf("reuse: %q after %d calls", b, *calls)
	}
	now = now.Add(2 * time.Minute)
	if b, _ := ts.Token(context.Background()); b != "tok-2" || *calls != 2 {
		t.Fatalf("renew: %q after %d calls", b, *calls)
	}
}

func TestSATokenSourceErrorNotCached(t *testing.T) {
	cs := fake.NewSimpleClientset()
	fail := true
	cs.PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if fail {
			return true, nil, errors.New("boom")
		}
		req := a.(k8stesting.CreateAction).GetObject().(*authv1.TokenRequest)
		req.Status.Token = "good"
		return true, req, nil
	})
	ts := NewSATokenSource(cs, "kube-system", "scav-proxy", time.Hour)
	if _, err := ts.Token(context.Background()); err == nil {
		t.Fatal("no error")
	}
	fail = false
	if tok, err := ts.Token(context.Background()); err != nil || tok != "good" {
		t.Fatalf("%q %v", tok, err)
	}
}

func TestProxyRefusesConnectionNamingIdentityHeaders(t *testing.T) {
	up := newUpstream(t, ok200())
	srv := newProxy(t, up, alice)
	for _, conn := range []string{
		"Impersonate-User, Impersonate-Group, Authorization",
		"close, impersonate-group",
		"Authorization",
		"cookie",
		"Impersonate-Extra-Scopes",
	} {
		res, body := get(t, srv.URL+"/k8s/api", map[string]string{"Authorization": "Bearer alice", "Connection": conn})
		if res.StatusCode != 400 || !strings.Contains(body, `"kind":"Status"`) {
			t.Errorf("%q: %d %s", conn, res.StatusCode, body)
		}
	}
	if _, _, hits := up.last(); hits != 0 {
		t.Fatalf("upstream called %d times", hits)
	}
}

func TestProxyKeepsIdentityWithUnrelatedConnectionHeader(t *testing.T) {
	up := newUpstream(t, ok200())
	srv := newProxy(t, up, alice)
	res, _ := get(t, srv.URL+"/k8s/api", map[string]string{"Authorization": "Bearer alice", "Connection": "X-Foo", "X-Foo": "1"})
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	hdr, _, _ := up.last()
	if hdr.Get("Authorization") != "Bearer sa-token" || hdr.Get("Impersonate-User") != "oidc:alice@x" ||
		strings.Join(hdr.Values("Impersonate-Group"), ",") != "scav:team-a" {
		t.Fatalf("headers %v", hdr)
	}
	if hdr.Get("X-Foo") != "" {
		t.Error("hop-by-hop header forwarded")
	}
}

func TestProxyEmptyGroupMapsToNoTeam(t *testing.T) {
	up := newUpstream(t, ok200())
	u, _ := url.Parse(up.URL)
	teams := func() []types.Team { return []types.Team{{Name: "oops", Group: ""}} }
	srv := httptest.NewServer(New(u, http.DefaultTransport,
		fakeVerifier{map[string]Identity{"e": {Email: "e@x", Groups: []string{""}}}}, staticToken("sa"), teams, zerolog.Nop()))
	t.Cleanup(srv.Close)
	res, body := get(t, srv.URL+"/k8s/api", map[string]string{"Authorization": "Bearer e"})
	if res.StatusCode != 403 || !strings.Contains(body, "not in any scav team") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
}

func TestRewriteFailsClosedWithoutIdentity(t *testing.T) {
	kc := filepath.Join(t.TempDir(), "kubeconfig")
	cfg := "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: https://127.0.0.1:6443\ncontexts:\n- name: x\n  context:\n    cluster: c\n    user: u\ncurrent-context: x\nusers:\n- name: u\n  user: {}\n"
	if err := os.WriteFile(kc, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	prodRT, err := UpstreamTransport(kc)
	if err != nil {
		t.Fatal(err)
	}
	for name, rt := range map[string]http.RoundTripper{"default": http.DefaultTransport, "production": prodRT} {
		t.Run(name, func(t *testing.T) { testFailsClosed(t, rt) })
	}
}

func testFailsClosed(t *testing.T, rt http.RoundTripper) {
	up := newUpstream(t, ok200())
	u, _ := url.Parse(up.URL)
	p := New(u, rt, fakeVerifier{alice}, staticToken("sa-token"), testTeams, zerolog.Nop()).(*proxy)
	req := httptest.NewRequest("GET", "/k8s/api", nil)
	req.Header.Set("Authorization", "Bearer client")
	rec := httptest.NewRecorder()
	p.rp.ServeHTTP(rec, req)
	if rec.Code != 502 || !strings.Contains(rec.Body.String(), `"kind":"Status"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if _, _, hits := up.last(); hits != 0 {
		t.Fatal("upstream called")
	}
}

func TestRewriteOverwritesClientIdentity(t *testing.T) {
	up := newUpstream(t, ok200())
	p := newHandler(t, up, alice).(*proxy)
	in := httptest.NewRequest("GET", "/k8s/api", nil)
	in = in.WithContext(context.WithValue(in.Context(), callKey{}, call{email: "alice@x", teams: []string{"team-a"}, saToken: "sa-token"}))
	out := in.Clone(in.Context())
	out.Header.Set("Authorization", "Bearer client")
	out.Header.Set("Cookie", "session=1")
	out.Header.Add("Impersonate-Group", "system:masters")
	out.Header["impersonate-user"] = []string{"root"}
	out.Header["authorization"] = []string{"Bearer raw"}
	out.Header["cookie"] = []string{"raw=1"}
	p.rp.Rewrite(&httputil.ProxyRequest{In: in, Out: out})

	if got := out.Header.Values("Authorization"); len(got) != 1 || got[0] != "Bearer sa-token" {
		t.Errorf("authorization %v", got)
	}
	if got := out.Header.Values("Impersonate-User"); len(got) != 1 || got[0] != "oidc:alice@x" {
		t.Errorf("user %v", got)
	}
	if got := out.Header.Values("Impersonate-Group"); len(got) != 1 || got[0] != "scav:team-a" {
		t.Errorf("groups %v", got)
	}
	if out.Header.Get("Cookie") != "" {
		t.Error("cookie forwarded")
	}
	for k := range out.Header {
		l := strings.ToLower(k)
		if (l == "authorization" && k != "Authorization") || l == "cookie" {
			t.Errorf("header %s left", k)
		}
		if strings.HasPrefix(l, "impersonate-") && k != "Impersonate-User" && k != "Impersonate-Group" {
			t.Errorf("header %s left", k)
		}
	}
}
