package tailnet

const (
	// User is the Headscale user that owns both Scav tags and every key the
	// server mints.
	User = "scav"
	// TagServer marks the server's own tailnet node.
	TagServer = "tag:scav-server"
	// TagNode marks an agent's tailnet node.
	TagNode = "tag:scav-node"
	// APIPort is the one port nodes may reach on the server.
	APIPort = 6443
)

// policy is the whole tailnet policy: nodes reach the server's API port
// and nothing else. It is plain JSON, which Headscale reads as HuJSON.
const policy = `{
  "tagOwners": {
    "tag:scav-server": ["scav@"],
    "tag:scav-node": ["scav@"]
  },
  "acls": [
    {
      "action": "accept",
      "src": ["tag:scav-node"],
      "dst": ["tag:scav-server:6443"]
    }
  ]
}
`

// Policy returns the policy Headscale loads.
func Policy() []byte {
	return []byte(policy)
}
