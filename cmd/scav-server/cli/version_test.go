package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/juanfont/scavengers/deploy/bundle"
)

func carried(name, data string) func() (bundle.File, bool) {
	s := sha256.Sum256([]byte(data))
	return func() (bundle.File, bool) {
		return bundle.File{Name: name, Version: "v0.1.0", SHA256: hex.EncodeToString(s[:]), Data: []byte(data)}, true
	}
}

func notCarried() (bundle.File, bool) { return bundle.File{}, false }

func TestVersionBundle(t *testing.T) {
	sum := func(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
	k3s, hook, scav := carried("k3s", "k"), carried("scav-hook", "h"), carried("scav", "s")
	for _, c := range []struct {
		name            string
		release         bool
		k3s, hook, scav func() (bundle.File, bool)
		code            int
		out, err        string
	}{
		{"dev", false, notCarried, notCarried, notCarried, 0, "dev build, nothing embedded\n", ""},
		{"release", true, k3s, hook, scav, 0,
			"k3s v0.1.0 " + sum("k") + "\nscav-hook v0.1.0 " + sum("h") + "\nscav v0.1.0 " + sum("s") + "\n", ""},
		{"release without scav", true, k3s, hook, notCarried, 1,
			"k3s v0.1.0 " + sum("k") + "\nscav-hook v0.1.0 " + sum("h") + "\n", "scav is not embedded\n"},
		{"release without k3s", true, notCarried, hook, scav, 1,
			"scav-hook v0.1.0 " + sum("h") + "\nscav v0.1.0 " + sum("s") + "\n", "k3s is not embedded\n"},
		{"release without hook", true, k3s, notCarried, scav, 1,
			"k3s v0.1.0 " + sum("k") + "\nscav v0.1.0 " + sum("s") + "\n", "scav-hook is not embedded\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := bundleReport(&out, &errOut, c.release, c.k3s, c.hook, c.scav)
			if code != c.code || out.String() != c.out || errOut.String() != c.err {
				t.Fatalf("exit %d, out %q, err %q\nwant exit %d, out %q, err %q", code, out.String(), errOut.String(), c.code, c.out, c.err)
			}
		})
	}
}

func TestVersionBundleCommandInDevBuild(t *testing.T) {
	if bundle.Release {
		t.Skip("release build")
	}
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"version", "--bundle"})
	t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetArgs(nil); versionFlags.bundle = false })
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if out.String() != "dev build, nothing embedded\n" {
		t.Fatalf("out = %q", out.String())
	}
}
