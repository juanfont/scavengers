package cli

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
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
	used        map[string]bool // refresh tokens already spent, they rotate
	refreshWait time.Duration
	nonce       string // nonce seen at /authorize
	badNonce    bool
	aud         string // audience of refreshed ID tokens, if not the client
	// proxy stands in for the API proxy's SelfSubjectReview.
	proxyGroups []string
	proxyFail   bool
	proxyToken  string // bearer token seen by the proxy
	// classes are the GPU classes in the CLI config, and jobs answers Job
	// requests at the API proxy.
	classes []joinproto.ClassSlot
	// apiServer overrides the API server in the CLI config.
	apiServer string
	jobs      http.HandlerFunc
	// version, sha, release and releaseSig are the scav the server carries.
	version, sha        string
	release, releaseSig []byte
	// releaseStatus, when set, is the answer to the binary instead.
	releaseStatus int
}

func (f *fakeIdP) apiServerURL() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.apiServer != "" {
		return f.apiServer
	}
	return f.URL + "/k8s/"
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, used: map[string]bool{}, proxyGroups: []string{"scav:ml", "system:authenticated"}}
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
		f.nonce = q.Get("nonce")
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
			resp["id_token"] = f.mint(t, time.Now().Add(time.Hour), f.nonceOut(), "")
		case "urn:ietf:params:oauth:grant-type:device_code":
			if r.PostForm.Get("device_code") != "dev" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			resp["refresh_token"] = "rt1"
		case "refresh_token":
			f.refreshes++
			rt := r.PostForm.Get("refresh_token")
			if f.refreshWait > 0 {
				f.mu.Unlock()
				time.Sleep(f.refreshWait)
				f.mu.Lock()
			}
			if f.refreshFail || rt != "rt1" || f.used[rt] {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
				return
			}
			f.used[rt] = true
			resp["refresh_token"] = "rt2"
			resp["id_token"] = f.mint(t, time.Now().Add(time.Hour), "", f.aud)
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if resp["id_token"] == nil {
			resp["id_token"] = f.mint(t, time.Now().Add(time.Hour), "", "")
		}
		json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/k8s/apis/authentication.k8s.io/v1/selfsubjectreviews", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.proxyToken = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		fail, groups := f.proxyFail, f.proxyGroups
		f.mu.Unlock()
		var body struct{ Kind, APIVersion string }
		json.NewDecoder(r.Body).Decode(&body)
		if r.Method != http.MethodPost || fail || body.Kind != "SelfSubjectReview" || body.APIVersion != "authentication.k8s.io/v1" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"kind": "SelfSubjectReview", "apiVersion": "authentication.k8s.io/v1",
			"status": map[string]any{"userInfo": map[string]any{"username": "oidc:alice@example.com", "groups": groups}}})
	})
	mux.HandleFunc(joinproto.CLIConfigPath, func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(joinproto.CLIConfig{Issuer: f.URL, ClientID: "scav-cli",
			APIServer: f.apiServerURL(), Teams: []string{"ml", "vision"}, Classes: f.classes,
			Version: f.version, SHA256: f.sha})
	})
	mux.HandleFunc(joinproto.CLIReleasePath, func(w http.ResponseWriter, _ *http.Request) {
		if f.releaseStatus != 0 {
			http.Error(w, http.StatusText(f.releaseStatus), f.releaseStatus)
			return
		}
		w.Write(f.release)
	})
	mux.HandleFunc(joinproto.CLIReleasePath+".sig", func(w http.ResponseWriter, _ *http.Request) { w.Write(f.releaseSig) })
	mux.HandleFunc("/k8s/apis/batch/v1/namespaces/", func(w http.ResponseWriter, r *http.Request) {
		if f.jobs == nil {
			http.Error(w, "no", http.StatusNotFound)
			return
		}
		f.jobs(w, r)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeIdP) nonceOut() string {
	if f.badNonce {
		return "forged"
	}
	return f.nonce
}

func (f *fakeIdP) mint(t *testing.T, exp time.Time, nonce, aud string) string {
	t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
	if err != nil {
		t.Fatal(err)
	}
	if aud == "" {
		aud = "scav-cli"
	}
	std := jwt.Claims{Issuer: f.URL, Subject: "u1", Audience: jwt.Audience{aud},
		IssuedAt: jwt.NewNumericDate(time.Now().Add(-time.Minute)), Expiry: jwt.NewNumericDate(exp)}
	raw, err := jwt.Signed(sig).Claims(std).
		Claims(map[string]any{"email": "alice@example.com", "nonce": nonce}).Serialize()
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

func checkKubeconfig(t *testing.T, path, serverWant string) *clientcmdapi.Config {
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
	if cl == nil || cl.Server != serverWant {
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
	kc := checkKubeconfig(t, kubeconfig, idp.URL+"/k8s/")
	if kc.Clusters["other"] == nil || kc.AuthInfos["other"] == nil || kc.Contexts["other"] == nil {
		t.Fatal("existing entries were lost")
	}
	if ents, _ := os.ReadDir(filepath.Dir(kubeconfig)); len(ents) != 1 {
		t.Fatalf("temp files left beside the kubeconfig: %v", ents)
	}
}

func TestLoginNoTeam(t *testing.T) {
	idp := newFakeIdP(t)
	idp.proxyGroups = []string{"system:authenticated"}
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
	checkKubeconfig(t, kubeconfig, idp.URL+"/k8s/")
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
	if err != nil {
		t.Errorf("forged callback: %v", err)
		return
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("forged state got %d", resp.StatusCode)
	}
	resp.Body.Close()
	// Then the real redirect completes the login.
	if resp, err = http.Get(u); err == nil {
		resp.Body.Close()
	}
}

func writeSession(t *testing.T, idp *fakeIdP, left time.Duration) {
	t.Helper()
	f := &session.File{Server: idp.URL, Issuer: idp.URL, ClientID: "scav-cli",
		IDToken: idp.mint(t, time.Now().Add(left), "", ""), RefreshToken: "rt1", Expiry: time.Now().Add(left)}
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
	if idp.refreshCount() != 0 {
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
	if n := idp.refreshCount(); n != 1 {
		t.Fatalf("%d refreshes", n)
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
	if code, _, _ := run("token"); code != 0 || idp.refreshCount() != 1 {
		t.Fatalf("exit %d, %d refreshes", code, idp.refreshCount())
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

func (f *fakeIdP) refreshCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.refreshes
}

func TestTokenConcurrentRefresh(t *testing.T) {
	idp := newFakeIdP(t)
	idp.refreshWait = 100 * time.Millisecond
	env(t)
	writeSession(t, idp, 30*time.Second)

	var wg sync.WaitGroup
	codes := make([]int, 3)
	errs := make([]string, 3)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], _, errs[i] = run("token")
		}()
	}
	wg.Wait()
	for i := range codes {
		if codes[i] != 0 {
			t.Fatalf("run %d exit %d: %s", i, codes[i], errs[i])
		}
	}
	if n := idp.refreshCount(); n != 1 {
		t.Fatalf("%d refreshes, want 1", n)
	}
}

func TestTokenRefreshedTokenIsVerified(t *testing.T) {
	idp := newFakeIdP(t)
	idp.aud = "portal"
	env(t)
	writeSession(t, idp, 30*time.Second)
	old, _ := session.Load()
	code, out, errOut := run("token")
	if code != 1 || out != "" || errOut != "session expired, run scav login\n" {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
	if f, _ := session.Load(); f.IDToken != old.IDToken {
		t.Fatal("a token for another audience was saved")
	}
}

func TestLoginTeamsFromProxy(t *testing.T) {
	idp := newFakeIdP(t)
	idp.proxyGroups = []string{"scav:ml", "scav:vision", "system:authenticated"}
	env(t)
	code, out, errOut := run("login", "--server", idp.URL, "--device")
	if code != 0 || out != "logged in as alice@example.com, teams ml, vision\n" {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
	f, err := session.Load()
	if err != nil {
		t.Fatal(err)
	}
	idp.mu.Lock()
	seen := idp.proxyToken
	idp.mu.Unlock()
	if seen != f.IDToken {
		t.Fatal("the proxy did not get the session's ID token")
	}
	teams, err := f.Teams(context.Background())
	if err != nil || len(teams) != 2 || teams[0] != "ml" || teams[1] != "vision" {
		t.Fatalf("teams %v, %v", teams, err)
	}
}

func TestLoginTeamsUnknown(t *testing.T) {
	idp := newFakeIdP(t)
	idp.proxyFail = true
	kubeconfig := env(t)
	code, out, errOut := run("login", "--server", idp.URL, "--device")
	if code != 0 || !strings.HasPrefix(out, "logged in as alice@example.com, teams unknown: ") {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
	checkSession(t)
	checkKubeconfig(t, kubeconfig, idp.URL+"/k8s/")
}

func TestLoginRefusesHTTP(t *testing.T) {
	env(t)
	code, _, errOut := run("login", "--server", "http://scav.example.com")
	if code != 1 || !strings.Contains(errOut, "--server must be https") {
		t.Fatalf("exit %d, %q", code, errOut)
	}
}

func TestLoginPKCENonce(t *testing.T) {
	idp := newFakeIdP(t)
	idp.badNonce = true
	env(t)
	old := openBrowser
	t.Cleanup(func() { openBrowser = old })
	openBrowser = func(u string) {
		go func() {
			if resp, err := http.Get(u); err == nil {
				resp.Body.Close()
			}
		}()
	}
	code, _, errOut := run("login", "--server", idp.URL)
	if code != 1 || !strings.Contains(errOut, "nonce") {
		t.Fatalf("exit %d, %q", code, errOut)
	}
}

func TestLoginCancelled(t *testing.T) {
	idp := newFakeIdP(t)
	env(t)
	ctx, cancel := context.WithCancel(context.Background())
	old := openBrowser
	t.Cleanup(func() { openBrowser = old })
	openBrowser = func(string) { cancel() }
	_, err := login(ctx, idp.URL, "", false, "", io.Discard)
	if err == nil || err.Error() != "login cancelled" {
		t.Fatalf("got %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	openBrowser = func(string) {}
	_, err = login(ctx, idp.URL, "", false, "", io.Discard)
	if err == nil || err.Error() != "timed out waiting for the browser" {
		t.Fatalf("got %v", err)
	}
}

func TestLoginCA(t *testing.T) {
	idp := newFakeIdP(t)
	kubeconfig := env(t)
	tls := httptest.NewTLSServer(http.NotFoundHandler())
	defer tls.Close()
	pem := string(pemEncode(tls.Certificate().Raw))
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, []byte(pem), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run("login", "--server", idp.URL, "--device", "--ca", caFile)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if f := checkSession(t); f.CA != pem {
		t.Fatalf("session CA %q", f.CA)
	}
	kc := checkKubeconfig(t, kubeconfig, idp.URL+"/k8s/")
	if string(kc.Clusters["scav"].CertificateAuthorityData) != pem {
		t.Fatal("the CA is not in the kubeconfig")
	}
}

func pemEncode(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestLoginRefusesHTTPAPIServer(t *testing.T) {
	idp := newFakeIdP(t)
	idp.apiServer = "http://scav.example.com/k8s/"
	kubeconfig := env(t)
	code, _, errOut := run("login", "--server", idp.URL, "--device")
	if code != 1 || !strings.Contains(errOut, "api_server must be https") {
		t.Fatalf("exit %d, %q", code, errOut)
	}
	if _, err := os.Stat(kubeconfig); err == nil {
		t.Error("kubeconfig written")
	}
}
