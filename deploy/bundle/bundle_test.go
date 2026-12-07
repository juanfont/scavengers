//go:build !release

package bundle

import "testing"

func TestDevBuildHasNothing(t *testing.T) {
	for name, fn := range map[string]func() (File, bool){"k3s": K3s, "hook": Hook, "scav": Scav} {
		if f, ok := fn(); ok || len(f.Data) != 0 {
			t.Errorf("%s: dev build returned a file", name)
		}
	}
}
