package cli

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/juanfont/scavengers/internal/cli/session"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// fakeIdP is an identity provider and the scav server's CLI config, in one.
type fakeIdP struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu          sync.Mutex
	challenge   string // code_challenge seen at /authorize
	verifier    string // code_verifier seen at /token
	refreshes   int
	refreshFail bool
	groups      []string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, groups: []string{"ml", "other"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize",
			"token_endpoint": f.URL + "/token", "jwks_uri": f.URL + "/keys",
			"device_authorization_endpoint":         f.URL + "/device",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		f.challenge = q.Get("code_challenge")
		f.mu.Unlock()
		if q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "scav-cli" ||
			!strings.HasPrefix(q.Get("redirect_uri"), "http://127.0.0.1:") ||
			q.Get("scope") != "openid email profile offline_access" {
			http.Error(w, "bad authorize request", http.StatusBadRequest)
			return
		}
		u := q.Get("redirect_uri") + "?code=the-code&state=" + url.QueryEscape(q.Get("state"))
		http.Redirect(w, r, u, http.StatusFound)
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"device_code": "dev", "user_code": "ABCD-EFGH",
			"verification_uri": f.URL + "/activate", "interval": 1, "expires_in": 60})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			f.verifier = r.PostForm.Get("code_verifier")
			if r.PostForm.Get("code") != "the-code" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			resp["refresh_token"] = "rt1"
		case "urn:ietf:params:oauth:grant-type:device_code":
			if r.PostForm.Get("device_code") != "dev" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			resp["refresh_token"] = "rt1"
		case "refresh_token":
			f.refreshes++
			if f.refreshFail || r.PostForm.Get("refresh_token") != "rt1" {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
				return
			}
			resp["refresh_token"] = "rt2"
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp["id_token"] = f.mint(t, time.Now().Add(time.Hour))
		json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc(joinproto.CLIConfigPath, func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(joinproto.CLIConfig{Issuer: f.URL, ClientID: "scav-cli",
			APIServer: "https://scav.example/k8s/", Teams: []string{"ml", "vision"}})
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeIdP) mint(t *testing.T, exp time.Time) string {
	t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
	if err != nil {
		t.Fatal(err)
	}
	std := jwt.Claims{Issuer: f.URL, Subject: "u1", Audience: jwt.Audience{"scav-cli"},
		IssuedAt: jwt.NewNumericDate(time.Now().Add(-time.Minute)), Expiry: jwt.NewNumericDate(exp)}
	raw, err := jwt.Signed(sig).Claims(std).
		Claims(map[string]any{"email": "alice@example.com", "groups": f.groups}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// env points the session file and the kubeconfig at a temp dir.
func env(t *testing.T) (kubeconfig string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	kubeconfig = filepath.Join(dir, "kube", "config")
	t.Setenv("KUBECONFIG", kubeconfig)
	return kubeconfig
}

func checkKubeconfig(t *testing.T, path string) *clientcmdapi.Config {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("kubeconfig mode %v", info.Mode().Perm())
	}
	kc, err := clientcmd.LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if kc.CurrentContext != "scav" {
		t.Fatalf("current context %q", kc.CurrentContext)
	}
	cl := kc.Clusters["scav"]
	if cl == nil || cl.Server != "https://scav.example/k8s/" {
		t.Fatalf("cluster %+v", cl)
	}
	u := kc.AuthInfos["scav"]
	if u == nil || u.Exec == nil {
		t.Fatalf("user %+v", u)
	}
	e := u.Exec
	if e.APIVersion != "client.authentication.k8s.io/v1" || e.Command != "scav" ||
		len(e.Args) != 1 || e.Args[0] != "token" || e.InteractiveMode != clientcmdapi.NeverExecInteractiveMode {
		t.Fatalf("exec %+v", e)
	}
	if c := kc.Contexts["scav"]; c == nil || c.Cluster != "scav" || c.AuthInfo != "scav" {
		t.Fatalf("context %+v", c)
	}
	return kc
}

func checkSession(t *testing.T) *session.File {
	t.Helper()
	p, _ := session.Path()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("session mode %v", info.Mode().Perm())
	}
	f, err := session.Load()
	if err != nil {
		t.Fatal(err)
	}
	if f.RefreshToken != "rt1" || f.IDToken == "" || f.Issuer == "" || f.ClientID != "scav-cli" ||
		f.Server == "" || time.Until(f.Expiry) < 50*time.Minute {
		t.Fatalf("session %+v", f)
	}
	return f
}

func TestLoginDevice(t *testing.T) {
	idp := newFakeIdP(t)
	kubeconfig := env(t)
	existing := clientcmdapi.NewConfig()
	existing.Clusters["other"] = &clientcmdapi.Cluster{Server: "https://other"}
	existing.AuthInfos["other"] = &clientcmdapi.AuthInfo{Token: "x"}
	existing.Contexts["other"] = &clientcmdapi.Context{Cluster: "other", AuthInfo: "other"}
	existing.CurrentContext = "other"
	if err := os.MkdirAll(filepath.Dir(kubeconfig), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := clientcmd.WriteToFile(*existing, kubeconfig); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := run("login", "--server", idp.URL, "--device")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if out != "logged in as alice@example.com, teams ml\n" {
		t.Fatalf("stdout %q", out)
	}
	if !strings.Contains(errOut, "ABCD-EFGH") || !strings.Contains(errOut, idp.URL+"/activate") {
		t.Fatalf("stderr %q", errOut)
	}
	checkSession(t)
	kc := checkKubeconfig(t, kubeconfig)
	if kc.Clusters["other"] == nil || kc.AuthInfos["other"] == nil || kc.Contexts["other"] == nil {
		t.Fatal("existing entries were lost")
	}
}

func TestLoginNoTeam(t *testing.T) {
	idp := newFakeIdP(t)
	idp.groups = []string{"unrelated"}
	env(t)
	code, out, errOut := run("login", "--server", idp.URL, "--device")
	if code != 0 || out != "logged in as alice@example.com, in no team\n" {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
}

func TestLoginPKCE(t *testing.T) {
	idp := newFakeIdP(t)
	kubeconfig := env(t)
	opened := make(chan string, 1)
	old := openBrowser
	openBrowser = func(u string) { opened <- u }
	t.Cleanup(func() { openBrowser = old })
	go func() {
		u := <-opened
		// The browser follows the identity provider's redirect to the loopback.
		resp, err := http.Get(u)
		if err == nil {
			resp.Body.Close()
		}
	}()

	code, out, errOut := run("login", "--server", idp.URL)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.HasPrefix(out, "logged in as alice@example.com") {
		t.Fatalf("stdout %q", out)
	}
	if !strings.Contains(errOut, idp.URL+"/authorize?") {
		t.Fatalf("the URL was not printed: %q", errOut)
	}
	idp.mu.Lock()
	sum := sha256.Sum256([]byte(idp.verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	got, verifier := idp.challenge, idp.verifier
	idp.mu.Unlock()
	if verifier == "" || got != want {
		t.Fatalf("code_verifier %q does not match challenge %q", verifier, got)
	}
	checkSession(t)
	checkKubeconfig(t, kubeconfig)
}

func TestLoginPKCEWrongState(t *testing.T) {
	idp := newFakeIdP(t)
	env(t)
	old := openBrowser
	t.Cleanup(func() { openBrowser = old })
	// openBrowser runs before login waits, so the browser works in the background.
	openBrowser = func(u string) { go forgeThenLogin(t, u) }
	code, _, errOut := run("login", "--server", idp.URL)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func forgeThenLogin(t *testing.T, u string) {
	pu, _ := url.Parse(u)
	resp, err := http.Get(pu.Query().Get("redirect_uri") + "?code=the-code&state=forged")
	if err == nil {
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("forged state got %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
	// Then the real redirect completes the login.
	if resp, err = http.Get(u); err == nil {
		resp.Body.Close()
	}
}

func writeSession(t *testing.T, idp *fakeIdP, left time.Duration) {
	t.Helper()
	f := &session.File{Server: idp.URL, Issuer: idp.URL, ClientID: "scav-cli",
		IDToken: idp.mint(t, time.Now().Add(left)), RefreshToken: "rt1", Expiry: time.Now().Add(left)}
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
}

func TestTokenFresh(t *testing.T) {
	idp := newFakeIdP(t)
	env(t)
	writeSession(t, idp, time.Hour)
	f, _ := session.Load()

	code, out, errOut := run("token")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var cred struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Status     struct {
			Token               string `json:"token"`
			ExpirationTimestamp string `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &cred); err != nil {
		t.Fatal(err)
	}
	if cred.APIVersion != "client.authentication.k8s.io/v1" || cred.Kind != "ExecCredential" || cred.Status.Token != f.IDToken {
		t.Fatalf("credential %s", out)
	}
	ts, err := time.Parse(time.RFC3339, cred.Status.ExpirationTimestamp)
	if err != nil || !ts.Equal(f.Expiry.Truncate(time.Second)) {
		t.Fatalf("expiry %q, want %v", cred.Status.ExpirationTimestamp, f.Expiry)
	}
	if idp.refreshes != 0 {
		t.Fatal("a fresh token was refreshed")
	}
}

func TestTokenRefresh(t *testing.T) {
	idp := newFakeIdP(t)
	env(t)
	writeSession(t, idp, 30*time.Second)
	old, _ := session.Load()

	code, out, errOut := run("token")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if idp.refreshes != 1 {
		t.Fatalf("%d refreshes", idp.refreshes)
	}
	f, err := session.Load()
	if err != nil {
		t.Fatal(err)
	}
	if f.IDToken == old.IDToken || f.RefreshToken != "rt2" || time.Until(f.Expiry) < 50*time.Minute {
		t.Fatalf("tokens were not saved: %+v", f)
	}
	if !strings.Contains(out, f.IDToken) {
		t.Fatal("the new token was not printed")
	}
	// The next call needs no refresh.
	if code, _, _ := run("token"); code != 0 || idp.refreshes != 1 {
		t.Fatalf("exit %d, %d refreshes", code, idp.refreshes)
	}
}

func TestTokenRefreshFails(t *testing.T) {
	idp := newFakeIdP(t)
	env(t)
	writeSession(t, idp, 30*time.Second)
	idp.refreshFail = true

	code, out, errOut := run("token")
	if code != 1 || out != "" || errOut != "session expired, run scav login\n" {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
}

func TestTokenNoSession(t *testing.T) {
	env(t)
	code, out, errOut := run("token")
	if code != 1 || out != "" || errOut != "session expired, run scav login\n" {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
}

func TestSessionPerms(t *testing.T) {
	idp := newFakeIdP(t)
	env(t)
	writeSession(t, idp, time.Hour)
	p, _ := session.Path()
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Load(); err == nil || err.Error() != "token file "+p+" must be 0600" {
		t.Fatalf("got %v", err)
	}
	code, out, errOut := run("token")
	if code != 1 || out != "" || !strings.Contains(errOut, "must be 0600") {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
}
