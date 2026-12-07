// Package api is the wire format and the Unix socket servers and client for
// the hook socket and the owner socket. One JSON object per line.
package api

import "context"

// Ops.
const (
	OpAdmit   = "admit"
	OpStatus  = "status"
	OpPause   = "pause"
	OpResume  = "resume"
	OpReclaim = "reclaim"
	OpExec    = "exec"
	OpRelease = "release"
)

// Request is one line from a client.
type Request struct {
	Op        string `json:"op"`
	ID        string `json:"id,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	// PodUID is the pod's UID on an admit, so a refused start can be
	// marked on the pod. It may be empty.
	PodUID    string `json:"podUID,omitempty"`
	Container string `json:"container,omitempty"`
}

// Reply is one line from the server.
type Reply struct {
	OK       bool              `json:"ok"`
	Error    string            `json:"error,omitempty"`
	Phase    string            `json:"phase,omitempty"`
	Holds    []string          `json:"holds,omitempty"`
	Inflight int               `json:"inflight,omitempty"`
	Phases   map[string]string `json:"phases,omitempty"`
	// Cooldown is the agent's cooldown, on a release, as a Go duration.
	Cooldown string `json:"cooldown,omitempty"`
}

// OwnerHandler is what the owner socket routes to. The api package only
// routes; the daemon implements it.
type OwnerHandler interface {
	Status() Reply
	Pause() Reply
	Resume() Reply
	Reclaim(ctx context.Context) Reply
	// BeginExec starts an owner session. ctx is cancelled when the client
	// connection closes. A non-empty session is always passed to EndExec.
	BeginExec(ctx context.Context) (session string, rep Reply)
	EndExec(session string)
	Release() Reply
}

const maxLine = 64 << 10
