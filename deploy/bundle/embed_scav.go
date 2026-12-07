//go:build release && withagent

package bundle

import (
	_ "embed"

	"github.com/juanfont/scavengers/internal/version"
)

const withAgent = true

//go:embed scav
var scavData []byte

// Scav returns the embedded scav binary. ScavSHA256, and ScavSig, its
// signature as in a .sig file or empty when it was built unsigned, are in
// built_agent.go.
func Scav() (File, bool) {
	return File{Name: "scav", Version: version.String(), SHA256: ScavSHA256, Data: scavData}, true
}
