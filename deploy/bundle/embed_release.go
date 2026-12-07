//go:build release

package bundle

import (
	_ "embed"

	"github.com/juanfont/scavengers/internal/version"
)

// Release reports whether this build carries its files.
const Release = true

//go:embed k3s
var k3sData []byte

//go:embed scav-hook
var hookData []byte

// K3s returns the embedded k3s binary.
func K3s() (File, bool) {
	return File{Name: "k3s", Version: K3sVersion, SHA256: K3sSHA256, Data: k3sData}, true
}

// Hook returns the embedded scav-hook binary. HookSHA256 is in built.go.
func Hook() (File, bool) {
	return File{Name: "scav-hook", Version: version.String(), SHA256: HookSHA256, Data: hookData}, true
}
