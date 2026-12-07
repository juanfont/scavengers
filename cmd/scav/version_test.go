package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/deploy/bundle"
)

func file(name, version, data string) func() (bundle.File, bool) {
	s := sha256.Sum256([]byte(data))
	return func() (bundle.File, bool) {
		return bundle.File{Name: name, Version: version, SHA256: hex.EncodeToString(s[:]), Data: []byte(data)}, true
	}
}

func none() (bundle.File, bool) { return bundle.File{}, false }

func TestVersionBundle(t *testing.T) {
	k3s, hook := file("k3s", "v1.37.3+k3s1", "k3s"), file("scav-hook", "v0.1.0", "hook")
	sum := func(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
	cases := []struct {
		name      string
		release   bool
		k3s, hook func() (bundle.File, bool)
		code      int
		out, err  string
	}{
		{"dev", false, none, none, 0, "dev build, nothing embedded\n", ""},
		{"release", true, k3s, hook, 0,
			"k3s v1.37.3+k3s1 " + sum("k3s") + "\nscav-hook v0.1.0 " + sum("hook") + "\n", ""},
		{"release without hook", true, k3s, none, 1, "k3s v1.37.3+k3s1 " + sum("k3s") + "\n", "scav-hook is not embedded\n"},
		{"release without k3s", true, none, hook, 1, "scav-hook v0.1.0 " + sum("hook") + "\n", "k3s is not embedded\n"},
		{"release with a bad hash", true, k3s, func() (bundle.File, bool) {
			f, _ := hook()
			f.Data = []byte("other")
			return f, true
		}, 1, "k3s v1.37.3+k3s1 " + sum("k3s") + "\n", "scav-hook has sha256 " + sum("other") + ", pin " + sum("hook") + "\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := bundleReport(&out, &errOut, c.release, c.k3s, c.hook)
			if code != c.code || out.String() != c.out || errOut.String() != c.err {
				t.Fatalf("exit %d, out %q, err %q\nwant exit %d, out %q, err %q", code, out.String(), errOut.String(), c.code, c.out, c.err)
			}
			if strings.ContainsAny(out.String()+errOut.String(), "–—") {
				t.Fatal("dash in output")
			}
		})
	}
}
