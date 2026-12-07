package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/daemon"
)

// install-carried extracts what this build carries and prints each path.
func TestInstallCarried(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	code := installCarriedCmd([]string{dir}, &out, &errOut, file("k3s", "v1.37.3+k3s1", "k3s"), file("scav-hook", "v0.2.0", "hook"))
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	hook := filepath.Join(dir, "v0.2.0", "scav-hook")
	want := "k3s " + filepath.Join(dir, "v1.37.3+k3s1", "k3s") + "\nscav-hook " + hook + "\n"
	if out.String() != want {
		t.Fatalf("printed %q, want %q", out.String(), want)
	}
	if b, err := os.ReadFile(hook); err != nil || string(b) != "hook" {
		t.Fatalf("hook %q, %v", b, err)
	}

	out.Reset()
	if code := installCarriedCmd([]string{dir}, &out, &errOut, none, none); code != 0 || out.Len() != 0 {
		t.Fatalf("a build carrying nothing: exit %d, printed %q", code, out.String())
	}
	if code := installCarriedCmd(nil, &out, &errOut, none, none); code != 2 {
		t.Fatalf("no directory: exit %d", code)
	}
	bad := file("scav-hook", "v0.2.0", "hook")
	broken := func() (f bundle.File, ok bool) { f, ok = bad(); f.Data = []byte("evil"); return }
	errOut.Reset()
	if code := installCarriedCmd([]string{t.TempDir()}, &out, &errOut, none, broken); code != 1 || errOut.Len() == 0 {
		t.Fatalf("a bad carried hook: exit %d, %q", code, errOut.String())
	}
}

func TestReleasePubFlag(t *testing.T) {
	o, err := parseAgentFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, warn, err := o.releaseKey()
	if err != nil || pub == nil || warn != "" {
		t.Fatalf("embedded key: %v, %v, warning %q", pub, err, warn)
	}

	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o, err = parseAgentFlags([]string{"--release-pub", p})
	if err != nil {
		t.Fatal(err)
	}
	pub, warn, err = o.releaseKey()
	if err != nil || !pub.Equal(k.PublicKey()) {
		t.Fatalf("--release-pub key: %v", err)
	}
	if !strings.Contains(warn, "WARNING") || !strings.Contains(warn, p) {
		t.Fatalf("--release-pub warns %q", warn)
	}
	if err := os.WriteFile(p, []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.releaseKey(); err == nil {
		t.Fatal("a bad --release-pub was accepted")
	}
}

func TestUpdatedExitsForRestart(t *testing.T) {
	if got := exitCode(daemon.ErrUpdated); got != 75 {
		t.Fatalf("exit %d after an update, want 75", got)
	}
	if got := exitCode(nil); got != 0 {
		t.Fatalf("exit %d after a stop", got)
	}
	if got := exitCode(errors.New("socket")); got != 1 {
		t.Fatalf("exit %d after a failure", got)
	}
}
