package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
)

// Entry names a file a build should carry.
type Entry struct {
	Name string
	Get  func() (File, bool)
}

// Report prints one line per file: name, version and SHA-256. In a release
// build a file that is missing, or does not match its pin, goes to stderr and
// the result is 1. A dev build prints that it carries nothing.
func Report(stdout, stderr io.Writer, release bool, entries ...Entry) int {
	if !release {
		fmt.Fprintln(stdout, "dev build, nothing embedded")
		return 0
	}
	code := 0
	for _, e := range entries {
		f, ok := e.Get()
		if !ok || len(f.Data) == 0 {
			fmt.Fprintf(stderr, "%s is not embedded\n", e.Name)
			code = 1
			continue
		}
		s := sha256.Sum256(f.Data)
		if got := hex.EncodeToString(s[:]); got != f.SHA256 {
			fmt.Fprintf(stderr, "%s has sha256 %s, pin %s\n", f.Name, got, f.SHA256)
			code = 1
			continue
		}
		fmt.Fprintf(stdout, "%s %s %s\n", f.Name, f.Version, f.SHA256)
	}
	return code
}
