package joinproto

// CLIConfigPath is the path of the unauthenticated endpoint the scav CLI reads
// to learn how to log in and where to run.
const CLIConfigPath = "/api/cli/config"

// CLIReleasePath is where the server serves the scav it carries, and
// CLIReleasePath + ".sig" its signature. A GET needs no session: the bytes
// are signed. It is a 404 when the server carries no signed scav.
const CLIReleasePath = "/api/cli/release/scav"

// ClassSlot is a GPU class and the CPU and memory of one GPU of it.
type ClassSlot struct {
	Name   string `json:"name"`
	CPU    string `json:"cpu"`
	Memory string `json:"memory"`
}

// CLIConfig is what the scav CLI needs to log in and run.
type CLIConfig struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// APIServer is the URL of the Kubernetes API proxy.
	APIServer string      `json:"api_server"`
	Classes   []ClassSlot `json:"classes"`
	// Teams are team names, sorted.
	Teams []string `json:"teams"`
	// Version and SHA256 describe the scav at CLIReleasePath, the version it
	// was built as and the hex SHA-256 of the file. Both are empty when the
	// server carries none.
	Version string `json:"version,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}
