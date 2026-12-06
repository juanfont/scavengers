package authz

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/rs/zerolog"
	"sigs.k8s.io/yaml"
)

type fakeNodes struct {
	inc   enrol.Incarnation
	err   error
	calls int
}

func (f *fakeNodes) IncarnationByNode(_ context.Context, _ string) (enrol.Incarnation, error) {
	f.calls++
	return f.inc, f.err
}

func sar(user, attrs string) string {
	ra := ""
	if attrs != "" {
		ra = `,"resourceAttributes":` + attrs
	}
	return `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"` + user + `"` + ra + `}}`
}

func imp(resource, name string) string {
	return `{"verb":"impersonate","resource":"` + resource + `","name":"` + name + `"}`
}

func TestHandler(t *testing.T) {
	const n = "system:node:scav-m1-1"
	const node = "scav-abcdefgh-1"
	tests := []struct {
		name       string
		user       string
		attrs      string
		inc        enrol.Incarnation
		err        error
		denied     bool
		reason     string
		wantLookup bool
	}{
		{name: "active", user: "system:node:" + node, inc: enrol.Incarnation{State: enrol.StateActive}, wantLookup: true},
		{name: "pending", user: "system:node:" + node, inc: enrol.Incarnation{State: enrol.StatePending}, wantLookup: true},
		{name: "retired", user: "system:node:" + node, inc: enrol.Incarnation{State: enrol.StateRetired}, denied: true,
			reason: "scav: node " + node + " is retired", wantLookup: true},
		{name: "unknown", user: "system:node:" + node, err: enrol.ErrNotFound, denied: true,
			reason: "scav: node " + node + " is unknown", wantLookup: true},
		{name: "store error", user: "system:node:" + node, err: errors.New("db"), denied: true,
			reason: "scav: node lookup failed", wantLookup: true},
		{name: "server node", user: "system:node:srv1"},
		{name: "server named like a node", user: "system:node:scav-it-srv"},
		{name: "bad alphabet", user: "system:node:scav-abcdef18-1"},
		{name: "not a node", user: n + "x", attrs: ""},
		{name: "impersonate oidc user", user: ProxyUser, attrs: imp("users", "oidc:a@x")},
		{name: "impersonate controller", user: ProxyUser, attrs: imp("users", "system:kube-controller-manager"), denied: true, reason: proxyDenied},
		{name: "impersonate team", user: ProxyUser, attrs: imp("groups", "scav:team-a")},
		{name: "impersonate masters", user: ProxyUser, attrs: imp("groups", "system:masters"), denied: true, reason: proxyDenied},
		{name: "impersonate uids", user: ProxyUser, attrs: imp("uids", "x"), denied: true, reason: proxyDenied},
		{name: "impersonate extras", user: ProxyUser, attrs: imp("userextras/scopes", "x"), denied: true, reason: proxyDenied},
		{name: "impersonate with group", user: ProxyUser, attrs: `{"verb":"impersonate","group":"x","resource":"users","name":"oidc:a"}`, denied: true, reason: proxyDenied},
		{name: "proxy get", user: ProxyUser, attrs: `{"verb":"get","resource":"pods"}`},
		{name: "proxy non-resource", user: ProxyUser},
		{name: "other user impersonating", user: "someone", attrs: imp("groups", "system:masters")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeNodes{inc: tt.inc, err: tt.err}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(sar(tt.user, tt.attrs)))
			Handler(f, zerolog.Nop()).ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d", rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("content type %q", ct)
			}
			var got struct {
				APIVersion, Kind string
				Status           map[string]any
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.APIVersion != "authorization.k8s.io/v1" || got.Kind != "SubjectAccessReview" || got.Status == nil {
				t.Fatalf("response %s", rec.Body)
			}
			if got.Status["allowed"] != false {
				t.Fatalf("allowed: %s", rec.Body)
			}
			if d, _ := got.Status["denied"].(bool); d != tt.denied {
				t.Fatalf("denied %v, want %v: %s", d, tt.denied, rec.Body)
			}
			if r, _ := got.Status["reason"].(string); r != tt.reason {
				t.Fatalf("reason %q, want %q", r, tt.reason)
			}
			if (f.calls > 0) != tt.wantLookup {
				t.Fatalf("%d lookups, want lookup %v", f.calls, tt.wantLookup)
			}
		})
	}
}

func TestHandlerBadBody(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler(&fakeNodes{}, zerolog.Nop()).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader("nope")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
}

func TestK3sFiles(t *testing.T) {
	authzYAML, kubeYAML := K3sFiles("127.0.0.1:7445")
	var cfg struct {
		APIVersion  string `json:"apiVersion"`
		Kind        string `json:"kind"`
		Authorizers []struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Webhook struct {
				Timeout, FailurePolicy, AuthorizedTTL, UnauthorizedTTL string
				SubjectAccessReviewVersion                             string `json:"subjectAccessReviewVersion"`
				MatchConditionSARVersion                               string `json:"matchConditionSubjectAccessReviewVersion"`
				MatchConditions                                        []struct{ Expression string }
				ConnectionInfo                                         struct{ Type, KubeConfigFile string }
			} `json:"webhook"`
		} `json:"authorizers"`
	}
	if err := yaml.Unmarshal(authzYAML, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.APIVersion != "apiserver.config.k8s.io/v1" || cfg.Kind != "AuthorizationConfiguration" {
		t.Fatalf("header %q %q", cfg.APIVersion, cfg.Kind)
	}
	var order []string
	for _, a := range cfg.Authorizers {
		order = append(order, a.Name)
	}
	if strings.Join(order, ",") != "scav-nodes,scav-proxy,node,rbac" {
		t.Fatalf("order %v", order)
	}
	if cfg.Authorizers[2].Type != "Node" || cfg.Authorizers[3].Type != "RBAC" {
		t.Fatalf("types %+v", cfg.Authorizers)
	}
	want := []struct{ policy, expr string }{
		{"NoOpinion", "'system:nodes' in request.groups"},
		{"Deny", "request.user == 'system:serviceaccount:kube-system:scav-proxy'"},
	}
	for i, w := range want {
		a := cfg.Authorizers[i]
		wh := a.Webhook
		if a.Type != "Webhook" || wh.FailurePolicy != w.policy || wh.AuthorizedTTL != "30s" || wh.UnauthorizedTTL != "5s" ||
			wh.Timeout != "3s" || wh.SubjectAccessReviewVersion != "v1" || wh.MatchConditionSARVersion != "v1" ||
			len(wh.MatchConditions) != 1 || wh.MatchConditions[0].Expression != w.expr ||
			wh.ConnectionInfo.Type != "KubeConfigFile" || wh.ConnectionInfo.KubeConfigFile == "" {
			t.Fatalf("authorizer %d: %+v", i, a)
		}
	}
	var kc struct {
		Clusters []struct {
			Cluster struct{ Server string }
		}
	}
	if err := yaml.Unmarshal(kubeYAML, &kc); err != nil {
		t.Fatal(err)
	}
	if len(kc.Clusters) != 1 || kc.Clusters[0].Cluster.Server != "http://127.0.0.1:7445/authorize" {
		t.Fatalf("kubeconfig %+v", kc)
	}
}
