//go:build release && withagent

package bundle

import (
	_ "embed"

	"github.com/juanfont/scavengers/internal/version"
)

const withAgent = true

//go:embed scav
var scavData []byte

// Scav returns the embedded scav binary. ScavSHA256 is in built_agent.go.
func Scav() (File, bool) {
	return File{Name: "scav", Version: version.String(), SHA256: ScavSHA256, Data: scavData}, true
}
