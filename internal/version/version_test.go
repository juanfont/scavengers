package version

import (
	"strings"
	"testing"
)

func TestStringDefaultsToDev(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	Version = ""
	if s := String(); !strings.HasPrefix(s, "dev") {
		t.Fatalf("String() = %q, want dev prefix", s)
	}
	Version = "v1.2.3"
	if s := String(); s != "v1.2.3" {
		t.Fatalf("String() = %q, want v1.2.3", s)
	}
}

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.1.0", "v0.1.1", -1},
		{"v0.1.1", "v0.1.0", 1},
		{"v0.2.0", "v0.1.9", 1},
		{"v1.0.0", "v0.99.99", 1},
		{"v0.1.10", "v0.1.9", 1},
		{"dev", "v0.0.1", -1},
		{"v0.0.1", "dev-abc123", 1},
		{"dev", "dev-abc", 0},
		{"v0.1.0", "v0.1.0", 0},
		// Malformed strings sort with dev, lowest.
		{"garbage", "v0.0.1", -1},
		{"v0.1", "v0.0.1", -1},
		{"v0.1.x", "v0.0.1", -1},
		{"v0.1.0-rc1", "v0.0.1", -1},
		{"", "v0.0.1", -1},
		{"garbage", "dev", 0},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// TestNewer checks an update is taken only when both versions are releases
// and the offered one is newer. A dev build or a malformed running version,
// a prerelease tag among them, never updates, so it never moves to an older
// release.
func TestNewer(t *testing.T) {
	cases := []struct {
		offered, running string
		want             bool
	}{
		{"v0.2.0", "v0.1.0", true},
		{"v0.1.10", "v0.1.9", true},
		{"v0.1.0", "v0.1.0", false},
		{"v0.1.0", "v0.2.0", false},
		{"v0.1.0", "dev", false},
		{"v0.1.0", "dev-abc123", false},
		{"v0.1.0", "v0.2.0-rc1", false},
		{"v9.9.9", "garbage", false},
		{"v9.9.9", "", false},
		{"v0.2.0-rc1", "v0.1.0", false},
		{"dev", "v0.1.0", false},
		{"", "v0.1.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.offered, c.running); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.offered, c.running, got, c.want)
		}
	}
}

func TestValid(t *testing.T) {
	for v, want := range map[string]bool{"v0.1.0": true, "v10.0.3": true, "dev": false, "dev-abc": false, "v0.1.0-rc1": false, "0.1.0": false, "": false} {
		if got := Valid(v); got != want {
			t.Errorf("Valid(%q) = %v, want %v", v, got, want)
		}
	}
}
