// Package authz is the authorization webhook the k3s API server consults. It
// refuses retired node identities and limits what the proxy's service account
// may impersonate. It has no opinion on anything else.
package authz

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/rs/zerolog"
)

// ProxyUser is the service account scav-server's proxy calls the API server as.
const ProxyUser = "system:serviceaccount:kube-system:scav-proxy"

// NodeLookup finds the incarnation that owns a node name.
type NodeLookup interface {
	IncarnationByNode(ctx context.Context, name string) (enrol.Incarnation, error)
}

// incarnationNode matches the node names of incarnations. Any other node, such
// as the server's own, is never looked up.
var incarnationNode = regexp.MustCompile(`^scav-[a-z2-7]{8}-[0-9]+$`)

const proxyDenied = "scav: the proxy may only impersonate oidc: users and scav: groups"

type review struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		User               string `json:"user"`
		ResourceAttributes *struct {
			Verb     string `json:"verb"`
			Group    string `json:"group"`
			Resource string `json:"resource"`
			Name     string `json:"name"`
		} `json:"resourceAttributes"`
	} `json:"spec"`
}

type status struct {
	Allowed bool   `json:"allowed"`
	Denied  bool   `json:"denied,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

type response struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Status     status `json:"status"`
}

// Handler serves POST /authorize.
func Handler(nodes NodeLookup, log zerolog.Logger) http.Handler {
	h := &handler{nodes: nodes, log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /authorize", h.authorize)
	return mux
}

type handler struct {
	nodes NodeLookup
	log   zerolog.Logger
}

func (h *handler) authorize(w http.ResponseWriter, r *http.Request) {
	var req review
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var st status
	switch {
	case strings.HasPrefix(req.Spec.User, "system:node:"):
		st = h.node(r.Context(), strings.TrimPrefix(req.Spec.User, "system:node:"))
	case req.Spec.User == ProxyUser:
		st = h.proxy(req)
	}
	if st.Denied {
		h.log.Info().Str("user", req.Spec.User).Str("reason", st.Reason).Msg("Request denied")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response{APIVersion: req.APIVersion, Kind: req.Kind, Status: st})
}

func deny(reason string) status { return status{Denied: true, Reason: reason} }

func (h *handler) node(ctx context.Context, name string) status {
	if !incarnationNode.MatchString(name) {
		return status{}
	}
	inc, err := h.nodes.IncarnationByNode(ctx, name)
	switch {
	case errors.Is(err, enrol.ErrNotFound):
		return deny("scav: node " + name + " is unknown")
	case err != nil:
		h.log.Error().Err(err).Str("node", name).Msg("Node lookup failed")
		return deny("scav: node lookup failed")
	case inc.State == enrol.StatePending || inc.State == enrol.StateActive:
		return status{}
	default:
		return deny("scav: node " + name + " is retired")
	}
}

func (h *handler) proxy(req review) status {
	ra := req.Spec.ResourceAttributes
	if ra == nil || !strings.HasPrefix(ra.Verb, "impersonate") {
		return status{}
	}
	// Constrained impersonation verbs name a target resource, not users or
	// groups, so the proxy gets none of them.
	if ra.Verb != "impersonate" {
		return deny(proxyDenied)
	}
	switch {
	case ra.Group == "" && ra.Resource == "users" && strings.HasPrefix(ra.Name, "oidc:"):
		return status{}
	case ra.Group == "" && ra.Resource == "groups" && strings.HasPrefix(ra.Name, "scav:"):
		return status{}
	}
	return deny(proxyDenied)
}
