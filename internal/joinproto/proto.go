// Package joinproto holds the wire types shared by scav join and scav-server, and
// the signing of requests an agent makes with its incarnation key.
//
// # Enrolment
//
// scav join posts an EnrolRequest as JSON to POST /api/enrol, signed as below
// with the private half of the new incarnation key it carries in PublicKey. That
// proves the caller holds the key. An unsigned or wrongly signed request, a key
// that is not 1952 bytes of ML-DSA-65 or one already enrolled gets 400. A 32 byte
// key from an older install gets 400 and the body "install key is not ML-DSA-65,
// run scav leave and join again". The server answers with
// an EnrolResponse, or with 403 and the body "join token not valid" when the token
// is unknown, used or expired. The three cases cannot be told apart.
//
// # Signed requests
//
// The enrol request, and every later request from an agent, carries two headers
// made with the private half of the incarnation key:
//
//	X-Scav-Time:      the time of signing, RFC 3339 in UTC, e.g. 2026-12-05T12:00:00Z
//	X-Scav-Signature: base64 (standard, padded) of the ML-DSA-65 signature, with
//	                  context "scav-request-v1", over
//	                  X-Scav-Time + "\n" + method + "\n" + path + "\n" + hex(sha256(body))
//
// The signature is 3309 bytes, about 4.4 KB in base64.
//
// method is the HTTP method in upper case, e.g. POST. path is the URL path
// without the query, e.g. /api/enrol. The server refuses a signature whose time is
// more than 60 seconds from its own clock, in either direction. Within those 60
// seconds a captured request can be replayed to the same method and path. An
// empty body hashes as sha256 of zero bytes.
//
// # Leaving
//
// scav leave posts a LeaveRequest as JSON to POST /api/leave, signed as above
// with the incarnation key it names. The server retires that incarnation and
// answers 200, even while its cleanup is still being retried. Leaving twice is
// fine. An unknown incarnation, a request not signed by its key, and a body that
// is not a LeaveRequest all get 401 and the body "not signed by a known
// incarnation". The cases cannot be told apart. Each address, or IPv6 /64, may
// leave 10 times a minute; past that it gets 429.
package joinproto

// APIAddress is where every agent reaches the k3s API server.
const APIAddress = "198.18.0.1:6443"

// PendingTaint is the key of the NoSchedule taint a joined node registers
// with. It keeps pods off the node until the server removes it on approval.
const PendingTaint = "scav.dev/pending"

// EnrolRequest trades a join token for what a machine needs to join.
type EnrolRequest struct {
	// Token is the single use join token from the portal, scav_ and base32.
	Token string `json:"token"`
	// PublicKey is the 1952 byte ML-DSA-65 public key of this incarnation.
	// It travels as standard base64 in JSON.
	PublicKey []byte `json:"public_key"`
	// Hostname is the machine's own hostname, shown to admins: letters, digits,
	// dots and hyphens, at most 253 characters, or empty.
	Hostname string `json:"hostname"`
}

// EnrolResponse is everything the machine needs to join.
type EnrolResponse struct {
	MachineID string `json:"machine_id"`
	// NodeName is scav-<machine id>-<incarnation seq>.
	NodeName string `json:"node_name"`
	// PodCIDR is the incarnation's /24 within 10.40.0.0/13.
	PodCIDR string `json:"pod_cidr"`
	// TailnetKey is a single use, tagged preauth key that expires in 15 minutes.
	TailnetKey string `json:"tailnet_key"`
	// ServerTailnetIP is the server node's tailnet address.
	ServerTailnetIP string `json:"server_tailnet_ip"`
	// K3sToken is a k3s bootstrap token that expires in 10 minutes.
	K3sToken string `json:"k3s_token"`
	// APIAddress is always 198.18.0.1:6443.
	APIAddress string `json:"api_address"`
	// ControlURL is Headscale's public URL, the control server the agent's
	// tailnet node registers with.
	ControlURL string `json:"control_url"`
	// PodMaxPIDs is the kubelet's pod-max-pids, so a fork bomb in a borrowed
	// pod cannot take the host.
	PodMaxPIDs int `json:"pod_max_pids"`
	// Reserve is what the owner keeps, as kubelet system-reserved. The node's
	// allocatable, and so the quota, leaves it out.
	Reserve Reserve `json:"reserve"`
}

// Reserve is CPU and memory as Kubernetes quantities.
type Reserve struct {
	CPU    string `json:"cpu"`
	Memory string `json:"memory"`
}

// LeaveRequest names the incarnation that leaves, by node name, by id, or both.
// When both are set they must name the same incarnation.
type LeaveRequest struct {
	NodeName      string `json:"node_name,omitempty"`
	IncarnationID string `json:"incarnation_id,omitempty"`
}
