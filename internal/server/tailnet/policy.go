package tailnet

import "github.com/juanfont/scavengers/internal/joinproto"

const (
	// User is the Headscale user that owns both Scav tags and every key the
	// server mints.
	User = "scav"
	// TagServer marks the server's own tailnet node.
	TagServer = "tag:scav-server"
	// TagNode marks an agent's tailnet node.
	TagNode = "tag:scav-node"
	// APIPort is the port nodes reach the k3s API server on.
	APIPort = 6443
	// AgentAPIPort is the port nodes send their reports to.
	AgentAPIPort = joinproto.AgentAPIPort
)

// policy is the whole tailnet policy: nodes reach the server's API port and
// agent API port, and nothing else. It is plain JSON, which Headscale reads as HuJSON.
const policy = `{
  "tagOwners": {
    "tag:scav-server": ["scav@"],
    "tag:scav-node": ["scav@"]
  },
  "acls": [
    {
      "action": "accept",
      "src": ["tag:scav-node"],
      "dst": ["tag:scav-server:6443", "tag:scav-server:7443"]
    }
  ]
}
`

// Policy returns the policy Headscale loads.
func Policy() []byte {
	return []byte(policy)
}
