// Command fakeidp is the identity provider of the integration tests. It
// approves every device code at once for the user the test chose with
// /admin/next, signs RS256 ID tokens that live two minutes, rotates refresh
// tokens and serves discovery and JWKS. It also answers every DNS A query
// with 192.0.2.53, so a test can tell a DNS server it reaches from one it
// does not. It is test-only.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const keyID = "scav-it"

type user struct {
	Email  string   `json:"email"`
	Groups []string `json:"groups"`
}

type grant struct {
	user     user
	clientID string
}

type idp struct {
	issuer   string
	lifetime time.Duration
	key      *rsa.PrivateKey
	signer   jose.Signer

	mu        sync.Mutex
	next      *user
	devices   map[string]user
	refresh   map[string]grant
	refreshes int
	logins    int
}

func main() {
	listen := flag.String("listen", ":9999", "HTTP address")
	issuer := flag.String("issuer", "", "issuer URL")
	dnsAddr := flag.String("dns", ":53", "UDP address of the DNS responder, empty for none")
	lifetime := flag.Duration("lifetime", 2*time.Minute, "ID token lifetime")
	flag.Parse()
	if *issuer == "" {
		log.Fatal("fakeidp needs -issuer")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", keyID))
	if err != nil {
		log.Fatal(err)
	}
	p := &idp{issuer: strings.TrimRight(*issuer, "/"), lifetime: *lifetime, key: key, signer: signer,
		devices: map[string]user{}, refresh: map[string]grant{}}

	if *dnsAddr != "" {
		go serveDNS(*dnsAddr)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /keys", p.keys)
	mux.HandleFunc("POST /device", p.device)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "the fake IdP has no browser login", http.StatusBadRequest)
	})
	mux.HandleFunc("GET /admin/next", p.setNext)
	mux.HandleFunc("GET /admin/stats", p.stats)
	log.Printf("fakeidp: issuer %s on %s", p.issuer, *listen)
	srv := &http.Server{Addr: *listen, Handler: logged(mux), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func logged(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s", r.Method, r.URL.Path)
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, code int, name string) {
	writeJSON(w, code, map[string]string{"error": name})
}

func random() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (p *idp) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.issuer,
		"authorization_endpoint":                p.issuer + "/auth",
		"token_endpoint":                        p.issuer + "/token",
		"jwks_uri":                              p.issuer + "/keys",
		"device_authorization_endpoint":         p.issuer + "/device",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"grant_types_supported": []string{"authorization_code", "refresh_token",
			"urn:ietf:params:oauth:grant-type:device_code"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic", "client_secret_post"},
	})
}

func (p *idp) keys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &p.key.PublicKey, KeyID: keyID, Algorithm: string(jose.RS256), Use: "sig",
	}}})
}

// setNext chooses the user the next device code is approved for.
func (p *idp) setNext(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	u := user{Email: q.Get("email")}
	if u.Email == "" {
		http.Error(w, "email is required", http.StatusBadRequest)
		return
	}
	if g := q.Get("groups"); g != "" {
		u.Groups = strings.Split(g, ",")
	}
	p.mu.Lock()
	p.next = &u
	p.mu.Unlock()
	log.Printf("next login is %s in %v", u.Email, u.Groups)
	writeJSON(w, http.StatusOK, u)
}

func (p *idp) stats(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]int{"logins": p.logins, "refreshes": p.refreshes})
}

func (p *idp) device(w http.ResponseWriter, r *http.Request) {
	if r.PostFormValue("client_id") == "" {
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.next == nil {
		oauthError(w, http.StatusBadRequest, "access_denied")
		return
	}
	code := random()
	p.devices[code] = *p.next
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":               code,
		"user_code":                 "SCAV-TEST",
		"verification_uri":          p.issuer + "/activate",
		"verification_uri_complete": p.issuer + "/activate?code=SCAV-TEST",
		"expires_in":                300,
		"interval":                  1,
	})
}

// clientID is the client of a token request, from the form or from basic
// auth, as a public client may send either.
func clientID(r *http.Request) string {
	if id, _, ok := r.BasicAuth(); ok && id != "" {
		return id
	}
	return r.PostFormValue("client_id")
}

func (p *idp) token(w http.ResponseWriter, r *http.Request) {
	client := clientID(r)
	if client == "" {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var u user
	switch r.PostFormValue("grant_type") {
	case "urn:ietf:params:oauth:grant-type:device_code":
		var ok bool
		code := r.PostFormValue("device_code")
		if u, ok = p.devices[code]; !ok {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		delete(p.devices, code)
		p.logins++
	case "refresh_token":
		rt := r.PostFormValue("refresh_token")
		g, ok := p.refresh[rt]
		if !ok || g.clientID != client {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		delete(p.refresh, rt)
		u = g.user
		p.refreshes++
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	idToken, err := p.idToken(u, client)
	if err != nil {
		log.Printf("signing: %v", err)
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	rt := random()
	p.refresh[rt] = grant{user: u, clientID: client}
	log.Printf("tokens for %s, client %s", u.Email, client)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  random(),
		"token_type":    "Bearer",
		"expires_in":    int(p.lifetime / time.Second),
		"refresh_token": rt,
		"id_token":      idToken,
	})
}

func (p *idp) idToken(u user, client string) (string, error) {
	now := time.Now()
	std := jwt.Claims{
		Issuer: p.issuer, Subject: u.Email, Audience: jwt.Audience{client},
		IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
		Expiry: jwt.NewNumericDate(now.Add(p.lifetime)),
	}
	extra := map[string]any{"email": u.Email, "email_verified": true, "groups": u.Groups}
	return jwt.Signed(p.signer).Claims(std).Claims(extra).Serialize()
}

// serveDNS answers every A query with 192.0.2.53 and other queries with no
// answer.
func serveDNS(addr string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Fatalf("dns: %v", err)
	}
	buf := make([]byte, 512)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			log.Fatalf("dns: %v", err)
		}
		if resp := dnsAnswer(buf[:n]); resp != nil {
			log.Printf("dns: query from %s", from)
			_, _ = pc.WriteTo(resp, from)
		}
	}
}

func dnsAnswer(q []byte) []byte {
	if len(q) < 12 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil
	}
	i := 12
	for i < len(q) && q[i] != 0 {
		i += int(q[i]) + 1
	}
	if i+5 > len(q) {
		return nil
	}
	end := i + 5
	qtype := binary.BigEndian.Uint16(q[i+1 : i+3])
	resp := make([]byte, 0, end+16)
	resp = append(resp, q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0)
	resp = append(resp, q[12:end]...)
	if qtype == 1 {
		binary.BigEndian.PutUint16(resp[6:8], 1)
		resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 53)
	}
	return resp
}
