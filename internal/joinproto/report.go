package joinproto

// ReportPath is the path an agent posts its report to. The request is signed
// as in sign.go, with the incarnation key.
const ReportPath = "/v1/report"

// ReleasePath is where an agent fetches the scav the server carries, and
// ReleasePath + ".sig" its signature. The request is a POST of a
// ReleaseRequest, signed as a report is.
const ReleasePath = "/v1/release/scav"

// ReleaseRequest names the node asking for the release, so the server knows
// whose key signed it.
type ReleaseRequest struct {
	NodeName string `json:"node_name"`
}

// AgentUpdate is a scav the server asks the agent to run instead of its own:
// its version and the hex SHA-256 of the file at ReleasePath.
type AgentUpdate struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// AgentAPIPort is the port of the agent API on the server's tailnet node.
const AgentAPIPort = 7443

// PodRef names a pod the agent reclaimed.
type PodRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// Report is what an agent sends the server about its state.
type Report struct {
	NodeName string `json:"node_name"`
	// Phase is the machine phase as the agent derives it.
	Phase string `json:"phase"`
	// Holds lists the holds that are set on the machine.
	Holds []string `json:"holds"`
	GPUs  int      `json:"gpus"`
	// Version is the agent build version.
	Version string `json:"version"`
	// Reclaimed lists the borrowed pods the agent removed from the GPUs.
	Reclaimed []PodRef `json:"reclaimed"`
	// Seq counts up per agent start, so the server can drop an older report
	// that arrives after a newer one.
	Seq uint64 `json:"seq"`
	// BootID is random per agent start. A new one tells the server the
	// agent restarted, so Seq began again.
	BootID string `json:"boot_id"`
}

// ReportAnswer is the server's reply to a report.
type ReportAnswer struct {
	AdminHold bool   `json:"admin_hold"`
	AdminNote string `json:"admin_note"`
	// LivePods are the pod UIDs bound to the node. It is nil when the server
	// could not list them, and empty when no pods are bound. Do not add
	// omitempty: the two cases must stay apart on the wire.
	LivePods []string `json:"live_pods"`
	// Update is set when an admin asked the machine to update and the server
	// carries a newer scav than the report's.
	Update *AgentUpdate `json:"update,omitempty"`
}
