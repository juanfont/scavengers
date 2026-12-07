//go:build release

package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestReleaseBuildHashes(t *testing.T) {
	fns := map[string]func() (File, bool){"k3s": K3s, "hook": Hook}
	if withAgent {
		fns["scav"] = Scav
	}
	for name, fn := range fns {
		f, ok := fn()
		if !ok || len(f.Data) == 0 {
			t.Fatalf("%s: release build has no file", name)
		}
		sum := sha256.Sum256(f.Data)
		if got := hex.EncodeToString(sum[:]); got != f.SHA256 {
			t.Errorf("%s: sha256 %s, pin %s", name, got, f.SHA256)
		}
	}
	if !withAgent {
		if _, ok := Scav(); ok {
			t.Error("scav returned a file without withagent")
		}
	}
}
