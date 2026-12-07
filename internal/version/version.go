// Package version is the one version every binary reports and compares.
package version

import (
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
)

// Version is set at build time with
// -ldflags "-X github.com/juanfont/scavengers/internal/version.Version=v0.1.0".
// Unset, String reports a development version.
var Version string

// String is Version, or dev plus the VCS revision for a build without one.
func String() string {
	if Version != "" {
		return Version
	}
	return devVersion()
}

var devVersion = sync.OnceValue(func() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && s.Value != "" {
			return "dev-" + s.Value
		}
	}
	return "dev"
})

// Compare orders two vMAJOR.MINOR.PATCH versions and returns -1, 0 or 1.
// A string that is not in that form, including every dev version, sorts
// lowest and equals any other such string. An update to a malformed version
// is therefore never chosen.
func Compare(a, b string) int {
	pa, oka := parse(a)
	pb, okb := parse(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := range pa {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Valid reports whether v is a release version, vMAJOR.MINOR.PATCH. A dev
// build and a prerelease tag are not.
func Valid(v string) bool {
	_, ok := parse(v)
	return ok
}

// Newer is the one rule every update decision follows. It reports whether
// offered should replace running: both must be release versions and offered
// must be the newer. A build whose own version is not a release is never
// updated, as nothing says the offer is newer than it.
func Newer(offered, running string) bool {
	return Valid(offered) && Valid(running) && Compare(offered, running) > 0
}

func parse(v string) ([3]int, bool) {
	var out [3]int
	rest, ok := strings.CutPrefix(v, "v")
	if !ok {
		return out, false
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		for _, c := range p {
			if c < '0' || c > '9' {
				return out, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
