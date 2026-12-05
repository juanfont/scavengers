package exempt

import (
	"maps"
	"slices"
	"testing"
)

func TestDefault(t *testing.T) {
	got := slices.Sorted(maps.Keys(Default()))
	want := []string{"kube-node-lease", "kube-public", "kube-system", "scav-system"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	d := Default()
	d["default"] = true
	if Default()["default"] {
		t.Fatal("Default shares its map")
	}
}
