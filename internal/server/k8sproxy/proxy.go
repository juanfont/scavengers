// Package k8sproxy lets users reach the k3s API server through the portal.
// It checks the user's ID token, maps their groups to teams and forwards the
// request as the proxy's service account, impersonating the user.
package k8sproxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/rs/zerolog"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Prefix is where the proxy is mounted.
const Prefix = "/k8s"

// Identity is who an ID token says its holder is.
type Identity struct {
	Email  string
	Groups []string
}

// Verifier checks a raw ID token.
type Verifier interface {
	Verify(ctx context.Context, raw string) (Identity, error)
}

type oidcVerifier struct {
	v           *oidc.IDTokenVerifier
	groupsClaim string
}

// NewOIDCVerifier verifies ID tokens of issuer minted for clientID, the
// CLI's client. A token minted for any other client, such as the portal's,
// fails. Groups are read from groupsClaim.
func NewOIDCVerifier(ctx context.Context, issuer, clientID, groupsClaim string) (Verifier, error) {
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("creating OIDC provider for the proxy: %w", err)
	}
	return &oidcVerifier{
		v:           provider.Verifier(&oidc.Config{ClientID: clientID}),
		groupsClaim: groupsClaim,
	}, nil
}

func (o *oidcVerifier) Verify(ctx context.Context, raw string) (Identity, error) {
	tok, err := o.v.Verify(ctx, raw)
	if err != nil {
		return Identity{}, err
	}
	var claims map[string]json.RawMessage
	if err := tok.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("reading claims: %w", err)
	}

	var email string
	_ = json.Unmarshal(claims["email"], &email)
	// An absent email_verified counts as not verified. Some identity providers
	// omit it, and they must be configured to send it.
	var verified bool
	_ = json.Unmarshal(claims["email_verified"], &verified)
	if !verified {
		return Identity{}, errors.New("email is not verified")
	}

	var groups []string
	if raw, ok := claims[o.groupsClaim]; ok {
		if err := json.Unmarshal(raw, &groups); err != nil {
			var one string
			if json.Unmarshal(raw, &one) == nil && one != "" {
				groups = []string{one}
			}
		}
	}
	return Identity{Email: email, Groups: groups}, nil
}

// UpstreamTransport builds the transport to the API server from the admin
// kubeconfig. It trusts the kubeconfig's CA and nothing else from it: the
// proxy never presents the kubeconfig's client certificate or token. It speaks
// HTTP/1.1 only, since exec and port-forward upgrade the connection.
func UpstreamTransport(kubeconfig string) (http.RoundTripper, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("reading k3s kubeconfig: %w", err)
	}
	tlsCfg, err := rest.TLSConfigFor(&rest.Config{TLSClientConfig: rest.TLSClientConfig{
		CAData:     cfg.CAData,
		CAFile:     cfg.CAFile,
		ServerName: cfg.ServerName,
		Insecure:   cfg.Insecure,
	}})
	if err != nil {
		return nil, fmt.Errorf("building TLS config for the API server: %w", err)
	}
	if tlsCfg == nil {
		tlsCfg = &tls.Config{}
	}
	tlsCfg.NextProtos = []string{"http/1.1"}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	tr.ForceAttemptHTTP2 = false
	return tr, nil
}

// New returns the proxy handler, to be mounted at Prefix + "/". teams is read
// on every request.
func New(upstream *url.URL, rt http.RoundTripper, v Verifier, ts TokenSource, teams func() []types.Team, log zerolog.Logger) http.Handler {
	p := &proxy{verifier: v, tokens: ts, teams: teams, log: log}
	p.rp = &httputil.ReverseProxy{
		Transport:     rt,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, Prefix)
			pr.Out.URL.RawPath = strings.TrimPrefix(pr.In.URL.RawPath, Prefix)
			if pr.Out.URL.Path == "" {
				pr.Out.URL.Path = "/"
			}
			pr.Out.Host = upstream.Host

			// Identity is set here, on the outgoing request, because the
			// reverse proxy drops every header the client's Connection header
			// names before Rewrite runs. Nothing set earlier would survive.
			c, ok := pr.In.Context().Value(callKey{}).(call)
			if !ok {
				// Fail closed. A request with no verified identity is never
				// sent. An unusable URL makes the transport fail and the error
				// handler answer 502. This relies on the transport rejecting
				// the invalid scheme.
				p.log.Error().Msg("proxy request has no verified identity")
				pr.Out.Header = http.Header{}
				pr.Out.URL.Scheme, pr.Out.URL.Host = "invalid", ""
				return
			}
			// delete, not Header.Del, so keys that are not canonical go too.
			for h := range pr.Out.Header {
				l := strings.ToLower(h)
				if l == "authorization" || l == "cookie" || strings.HasPrefix(l, "impersonate-") {
					delete(pr.Out.Header, h)
				}
			}
			pr.Out.Header.Set("Authorization", "Bearer "+c.saToken)
			pr.Out.Header.Set("Impersonate-User", "oidc:"+c.email)
			for _, t := range c.teams {
				pr.Out.Header.Add("Impersonate-Group", "scav:"+t)
			}
		},
		ModifyResponse: func(res *http.Response) error {
			c, _ := res.Request.Context().Value(callKey{}).(call)
			p.log.Debug().Str("method", res.Request.Method).Str("path", res.Request.URL.Path).
				Str("user", c.email).Int("status", res.StatusCode).Msg("proxy")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.log.Warn().Err(err).Str("path", r.URL.Path).Msg("API server unreachable")
			writeStatus(w, http.StatusBadGateway, "BadGateway", "the API server is unreachable")
		},
	}
	return p
}

// call is what the handler verified about a request, for Rewrite.
type call struct {
	email   string
	teams   []string
	saToken string
}

type callKey struct{}

type proxy struct {
	verifier Verifier
	tokens   TokenSource
	teams    func() []types.Team
	rp       *httputil.ReverseProxy
	log      zerolog.Logger
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, ok := bearer(r)
	if !ok {
		writeStatus(w, http.StatusUnauthorized, "Unauthorized", "")
		return
	}
	id, err := p.verifier.Verify(r.Context(), raw)
	if err != nil || id.Email == "" {
		p.log.Debug().Str("method", r.Method).Str("path", r.URL.Path).Int("status", http.StatusUnauthorized).Msg("proxy")
		writeStatus(w, http.StatusUnauthorized, "Unauthorized", "")
		return
	}

	var teams []string
	for _, t := range p.teams() {
		if t.Group == "" {
			continue
		}
		for _, g := range id.Groups {
			if g == t.Group {
				teams = append(teams, t.Name)
				break
			}
		}
	}
	if len(teams) == 0 {
		p.log.Debug().Str("method", r.Method).Str("path", r.URL.Path).Str("user", id.Email).Int("status", http.StatusForbidden).Msg("proxy")
		writeStatus(w, http.StatusForbidden, "Forbidden", "not in any scav team")
		return
	}

	sa, err := p.tokens.Token(r.Context())
	if err != nil {
		p.log.Error().Err(err).Msg("proxy service account token")
		writeStatus(w, http.StatusBadGateway, "BadGateway", "the proxy has no token for the API server")
		return
	}

	// A Connection header that names an identity header would make the
	// reverse proxy drop it. Refuse the request rather than guess.
	for _, v := range r.Header.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			n := strings.ToLower(strings.TrimSpace(name))
			if n == "authorization" || n == "cookie" || strings.HasPrefix(n, "impersonate-") {
				writeStatus(w, http.StatusBadRequest, "BadRequest", "Connection must not name an identity header")
				return
			}
		}
	}

	ctx := context.WithValue(r.Context(), callKey{}, call{email: id.Email, teams: teams, saToken: sa})
	p.rp.ServeHTTP(w, r.WithContext(ctx))
}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(h[7:])
	return tok, tok != ""
}

func writeStatus(w http.ResponseWriter, code int, reason, message string) {
	body := map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure"}
	if message != "" {
		body["message"] = message
	}
	body["reason"] = reason
	body["code"] = code
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
