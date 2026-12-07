package main

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// The hook runs on every container start, so it must stay small. These
// packages pull in most of the size of scav.
func TestHookBinaryIsSmall(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, "github.com/juanfont/scavengers/internal/agent/hook") {
		t.Error("scav-hook does not use the hook package")
	}
	for _, pkg := range deps {
		for _, banned := range []string{"tailscale.com", "k8s.io", "nvml"} {
			if strings.Contains(pkg, banned) {
				t.Errorf("scav-hook imports %s", pkg)
			}
		}
	}
}
