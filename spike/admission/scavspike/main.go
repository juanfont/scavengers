// Command scavspike is throwaway spike code. It serves two things on the
// k3s server host:
//
//   - an authorization webhook that denies every request from a retired
//     node identity and has no opinion on anything else
//   - an impersonating proxy that maps a user's bearer token to a user and
//     a team group, then forwards to the API server as its own service
//     account with Impersonate-* headers
//
// Users and retired nodes come from flat files so the tests can change them
// while it runs.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

var calls atomic.Int64

const proxySA = "system:serviceaccount:kube-system:scav-proxy"

func main() {
	webhookAddr := flag.String("webhook", "127.0.0.1:9443", "authorization webhook listen address")
	retiredFile := flag.String("retired", "/etc/scav/retired", "file with one retired node name per line")
	proxyAddr := flag.String("proxy", ":8443", "proxy listen address")
	usersFile := flag.String("users", "/etc/scav/users", "file with lines: token user group")
	cert := flag.String("cert", "/etc/scav/proxy.crt", "proxy TLS certificate")
	key := flag.String("key", "/etc/scav/proxy.key", "proxy TLS key")
	upstream := flag.String("upstream", "https://127.0.0.1:6443", "API server")
	caFile := flag.String("ca", "/var/lib/rancher/k3s/server/tls/server-ca.crt", "API server CA")
	saTokenFile := flag.String("sa-token", "/etc/scav/sa-token", "service account token")
	flag.Parse()

	go serveWebhook(*webhookAddr, *retiredFile)
	serveProxy(*proxyAddr, *usersFile, *cert, *key, *upstream, *caFile, *saTokenFile)
}

func lines(path string) [][]string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out [][]string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if fs := strings.Fields(s.Text()); len(fs) > 0 {
			out = append(out, fs)
		}
	}
	return out
}

type sar struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		User               string   `json:"user"`
		Groups             []string `json:"groups"`
		ResourceAttributes *struct {
			Verb     string `json:"verb"`
			Group    string `json:"group"`
			Resource string `json:"resource"`
			Name     string `json:"name"`
		} `json:"resourceAttributes,omitempty"`
	} `json:"spec"`
	Status struct {
		Allowed bool   `json:"allowed"`
		Denied  bool   `json:"denied,omitempty"`
		Reason  string `json:"reason,omitempty"`
	} `json:"status"`
}

func serveWebhook(addr, retiredFile string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req sar
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if ra := req.Spec.ResourceAttributes; req.Spec.User == proxySA && ra != nil && ra.Verb == "impersonate" {
			ok := ra.Group == "" && ((ra.Resource == "users" && strings.HasPrefix(ra.Name, "oidc:")) ||
				(ra.Resource == "groups" && strings.HasPrefix(ra.Name, "scav:")))
			if !ok {
				req.Status.Denied = true
				req.Status.Reason = "scav: the proxy may only impersonate oidc: users and scav: groups"
				log.Printf("webhook deny impersonate %s/%s", ra.Resource, ra.Name)
			}
		}
		node, ok := strings.CutPrefix(req.Spec.User, "system:node:")
		if ok {
			for _, l := range lines(retiredFile) {
				if l[0] == node {
					req.Status.Denied = true
					req.Status.Reason = "scav: node " + node + " is retired"
					log.Printf("webhook deny %s", req.Spec.User)
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(req)
	})
	mux.HandleFunc("/calls", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(calls.Load())
	})
	log.Printf("webhook on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func serveProxy(addr, usersFile, cert, key, upstream, caFile, saTokenFile string) {
	u, err := url.Parse(upstream)
	if err != nil {
		log.Fatal(err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool}

	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, "/k8s")
			pr.Out.URL.RawPath = ""
			pr.Out.Host = u.Host
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/k8s/", func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var user, group string
		for _, l := range lines(usersFile) {
			if ok && len(l) == 3 && l[0] == tok {
				user, group = l[1], l[2]
			}
		}
		if user == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		for h := range r.Header {
			if strings.HasPrefix(strings.ToLower(h), "impersonate-") {
				r.Header.Del(h)
			}
		}
		sa, err := os.ReadFile(saTokenFile)
		if err != nil {
			http.Error(w, "proxy has no token", http.StatusBadGateway)
			return
		}
		r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(sa)))
		r.Header.Set("Impersonate-User", "oidc:"+user)
		r.Header.Set("Impersonate-Group", group)
		log.Printf("proxy %s %s %s as oidc:%s/%s upgrade=%q", r.Proto, r.Method, r.URL.Path, user, group, r.Header.Get("Upgrade"))
		rp.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("proxy on %s", addr)
	log.Fatal(srv.ListenAndServeTLS(cert, key))
}
