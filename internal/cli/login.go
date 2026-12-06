package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/juanfont/scavengers/internal/cli/session"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// loginTimeout is how long login waits for the user at the identity provider.
const loginTimeout = 5 * time.Minute

// kubeName is the cluster, user and context login writes.
const kubeName = "scav"

// openBrowser tries to open a URL. Tests replace it. The URL is always
// printed too, so a failure here is not an error.
var openBrowser = func(url string) {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	if p, err := exec.LookPath(name); err == nil {
		_ = exec.Command(p, url).Start()
	}
}

func loginCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scav login", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server := fs.String("server", "", "the portal's https address")
	device := fs.Bool("device", false, "log in with a code typed on another device")
	caFile := fs.String("ca", "", "PEM file of CAs to trust for the server, on top of the system's")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig to write, default the first of $KUBECONFIG or ~/.kube/config")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *server == "" {
		return badUsage(stderr)
	}
	ca := ""
	if *caFile != "" {
		b, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintf(stderr, "login failed: %v\n", err)
			return 1
		}
		ca = string(b)
	}
	if err := checkHTTPS(*server); err != nil {
		fmt.Fprintf(stderr, "login failed: %v\n", err)
		return 1
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	ctx, cancel2 := context.WithTimeout(ctx, loginTimeout)
	defer cancel2()

	msg, err := login(ctx, strings.TrimRight(*server, "/"), ca, *device, *kubeconfig, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "login failed: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, msg)
	return 0
}

// checkHTTPS refuses a plain http server, except on the loopback so local
// setups and tests work.
func checkHTTPS(server string) error {
	u, err := url.Parse(server)
	if err != nil {
		return err
	}
	switch u.Hostname() {
	case "127.0.0.1", "::1", "localhost":
		if u.Scheme == "http" || u.Scheme == "https" {
			return nil
		}
	}
	if u.Scheme != "https" {
		return errors.New("--server must be https")
	}
	return nil
}

// ctxErr says why a flow stopped waiting.
func ctxErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return errors.New("login cancelled")
	}
	return errors.New("timed out waiting for the browser")
}

func login(ctx context.Context, server, ca string, device bool, kubeconfig string, stderr io.Writer) (string, error) {
	hc, err := session.HTTPClient(ca)
	if err != nil {
		return "", err
	}
	cfg, err := fetchCLIConfig(ctx, hc, server)
	if err != nil {
		return "", err
	}
	octx := oidc.ClientContext(ctx, hc)
	prov, err := oidc.NewProvider(octx, cfg.Issuer)
	if err != nil {
		return "", fmt.Errorf("identity provider: %w", err)
	}
	// The proxy decides access from the ID token, and the teams in the login
	// message come from the proxy too.
	conf := &oauth2.Config{
		ClientID: cfg.ClientID,
		Endpoint: prov.Endpoint(),
		Scopes:   []string{oidc.ScopeOpenID, "email", "profile", oidc.ScopeOfflineAccess},
	}

	var tok *oauth2.Token
	nonce := ""
	if device {
		tok, err = deviceFlow(octx, conf, stderr)
	} else {
		if nonce, err = randomString(24); err != nil {
			return "", err
		}
		tok, err = pkceFlow(octx, conf, nonce, stderr)
	}
	if err != nil {
		return "", err
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return "", errors.New("the identity provider returned no ID token")
	}
	idt, err := prov.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(octx, raw)
	if err != nil {
		return "", fmt.Errorf("ID token: %w", err)
	}
	if !device && idt.Nonce != nonce {
		return "", errors.New("ID token: nonce does not match")
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := idt.Claims(&claims); err != nil {
		return "", fmt.Errorf("ID token: %w", err)
	}
	if claims.Email == "" {
		return "", errors.New("the ID token has no email")
	}

	f := &session.File{
		Server: server, APIServer: cfg.APIServer, CA: ca, Issuer: cfg.Issuer, ClientID: cfg.ClientID,
		IDToken: raw, RefreshToken: tok.RefreshToken, Expiry: idt.Expiry,
	}
	if err := f.Save(); err != nil {
		return "", err
	}
	if err := writeKubeconfig(kubeconfig, cfg.APIServer, ca); err != nil {
		return "", err
	}

	teams, err := f.Teams(ctx)
	switch {
	case err != nil:
		return fmt.Sprintf("logged in as %s, teams unknown: %v", claims.Email, err), nil
	case len(teams) == 0:
		return fmt.Sprintf("logged in as %s, in no team", claims.Email), nil
	}
	return fmt.Sprintf("logged in as %s, teams %s", claims.Email, strings.Join(teams, ", ")), nil
}

func fetchCLIConfig(ctx context.Context, hc *http.Client, server string) (*joinproto.CLIConfig, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+joinproto.CLIConfigPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", joinproto.CLIConfigPath, resp.Status)
	}
	var cfg joinproto.CLIConfig
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", joinproto.CLIConfigPath, err)
	}
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.APIServer == "" {
		return nil, errors.New("the server's CLI config is incomplete")
	}
	return &cfg, nil
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceFlow(ctx context.Context, conf *oauth2.Config, nonce string, stderr io.Writer) (*oauth2.Token, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	conf.RedirectURL = fmt.Sprintf("http://%s/callback", ln.Addr())
	state, err := randomString(24)
	if err != nil {
		return nil, err
	}
	verifier := oauth2.GenerateVerifier()

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var res result
		switch {
		case q.Get("state") != state:
			http.Error(w, "unexpected state", http.StatusBadRequest)
			return
		case q.Get("error") != "":
			res.err = fmt.Errorf("identity provider: %s", q.Get("error"))
		case q.Get("code") == "":
			http.Error(w, "no code", http.StatusBadRequest)
			return
		default:
			res.code = q.Get("code")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if res.err != nil {
			fmt.Fprintln(w, "login failed, return to the terminal")
		} else {
			fmt.Fprintln(w, "logged in, return to the terminal")
		}
		select {
		case done <- res:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()

	url := conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	fmt.Fprintf(stderr, "open this URL to log in\n%s\n", url)
	openBrowser(url)

	select {
	case res := <-done:
		if res.err != nil {
			return nil, res.err
		}
		return conf.Exchange(ctx, res.code, oauth2.VerifierOption(verifier))
	case <-ctx.Done():
		return nil, ctxErr(ctx)
	}
}

func deviceFlow(ctx context.Context, conf *oauth2.Config, stderr io.Writer) (*oauth2.Token, error) {
	if conf.Endpoint.DeviceAuthURL == "" {
		return nil, errors.New("the identity provider does not offer the device flow")
	}
	da, err := conf.DeviceAuth(ctx)
	if err != nil {
		return nil, err
	}
	if da.VerificationURIComplete != "" {
		fmt.Fprintf(stderr, "open %s\nor go to %s and enter the code %s\n", da.VerificationURIComplete, da.VerificationURI, da.UserCode)
	} else {
		fmt.Fprintf(stderr, "go to %s and enter the code %s\n", da.VerificationURI, da.UserCode)
	}
	tok, err := conf.DeviceAccessToken(ctx, da)
	if err != nil && ctx.Err() != nil {
		return nil, ctxErr(ctx)
	}
	return tok, err
}

// writeKubeconfig merges the scav cluster, user and context into the file and
// makes the context current. Everything else in the file is kept.
func writeKubeconfig(path, apiServer, ca string) error {
	if path == "" {
		if first := filepath.SplitList(os.Getenv("KUBECONFIG")); len(first) > 0 && first[0] != "" {
			path = first[0]
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			path = filepath.Join(home, ".kube", "config")
		}
	}
	kc := clientcmdapi.NewConfig()
	if _, err := os.Stat(path); err == nil {
		if kc, err = clientcmd.LoadFromFile(path); err != nil {
			return fmt.Errorf("kubeconfig %s: %w", path, err)
		}
	}
	cluster := clientcmdapi.NewCluster()
	cluster.Server = apiServer
	if ca != "" {
		cluster.CertificateAuthorityData = []byte(ca)
	}
	kc.Clusters[kubeName] = cluster
	user := clientcmdapi.NewAuthInfo()
	user.Exec = &clientcmdapi.ExecConfig{
		APIVersion:      "client.authentication.k8s.io/v1",
		Command:         "scav",
		Args:            []string{"token"},
		InteractiveMode: clientcmdapi.NeverExecInteractiveMode,
	}
	kc.AuthInfos[kubeName] = user
	cx := clientcmdapi.NewContext()
	cx.Cluster, cx.AuthInfo = kubeName, kubeName
	kc.Contexts[kubeName] = cx
	kc.CurrentContext = kubeName

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := clientcmd.Write(*kc)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b)
}

// writeFileAtomic replaces path through a 0600 temp file in the same
// directory, so a crash leaves the old kubeconfig whole.
func writeFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".scav-kubeconfig-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
