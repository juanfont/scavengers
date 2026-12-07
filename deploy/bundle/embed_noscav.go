//go:build !(release && withagent)

package bundle

const withAgent = false

// ScavSig is empty unless the build has the release and withagent tags.
const ScavSig = ""

// Scav returns false unless the build has the release and withagent tags.
// scav cannot embed itself, so only scav-server has them.
func Scav() (File, bool) { return File{}, false }
