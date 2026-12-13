package cli

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/internal/update"
	"github.com/juanfont/scavengers/internal/update/updatetest"
)

const oldCLI = "old scav"

// updateEnv is a laptop with scav at exe running as run, logged in to a
// server that offers data, signed with key, as version offered.
type updateEnv struct {
	exe string
	idp *fakeIdP
}

func newUpdateEnv(t *testing.T, run, offered string, data []byte, key *mldsa.PrivateKey) *updateEnv {
	t.Helper()
	idp := newFakeIdP(t)
	runSession(t, idp)
	exe := filepath.Join(t.TempDir(), "scav")
	if err := os.WriteFile(exe, []byte(oldCLI), 0o755); err != nil {
		t.Fatal(err)
	}
	sig, err := key.Sign(nil, data, &mldsa.Options{Context: update.Context})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	idp.version, idp.sha, idp.release = offered, hex.EncodeToString(sum[:]), data
	idp.releaseSig = []byte(base64.StdEncoding.EncodeToString(sig) + "\n")

	oldRun, oldExe, oldKey, oldAgent := runningVersion, executable, releaseKey, agentScav
	runningVersion = func() string { return run }
	executable = func() (string, error) { return exe, nil }
	releaseKey = func() (*mldsa.PublicKey, error) { return trusted.PublicKey(), nil }
	agentScav = filepath.Join(t.TempDir(), "no-agent")
	t.Cleanup(func() { runningVersion, executable, releaseKey, agentScav = oldRun, oldExe, oldKey, oldAgent })
	return &updateEnv{exe: exe, idp: idp}
}

var trusted = func() *mldsa.PrivateKey {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		panic(err)
	}
	return k
}()

func (e *updateEnv) unchanged(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(e.exe)
	if err != nil || string(got) != oldCLI {
		t.Fatalf("exe is %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Dir(e.exe) + "/.scav.new"); err == nil {
		t.Fatal("staged file left behind")
	}
}

func runUpdate() (int, string, string) {
	var o, e bytes.Buffer
	code := Main([]string{"update"}, &o, &e)
	return code, o.String(), e.String()
}

func TestUpdateReplacesBinary(t *testing.T) {
	data := updatetest.Scav(t, "v0.2.0")
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", data, trusted)
	code, stdout, stderr := runUpdate()
	if code != 0 || !strings.Contains(stdout, "scav updated from v0.1.0 to v0.2.0") {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
	}
	got, _ := os.ReadFile(e.exe)
	if !bytes.Equal(got, data) {
		t.Fatal("exe is not the new scav")
	}
	if fi, _ := os.Stat(e.exe); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if _, err := os.Stat(e.exe + ".old"); err == nil {
		t.Fatal(".old left behind")
	}
}

func TestUpdateRefusesBadSignature(t *testing.T) {
	other, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", updatetest.Scav(t, "v0.2.0"), other)
	code, _, stderr := runUpdate()
	if code != 1 || !strings.Contains(stderr, update.ErrBadSignature.Error()) {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.unchanged(t)
}

func TestUpdateRefusesWrongHash(t *testing.T) {
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", updatetest.Scav(t, "v0.2.0"), trusted)
	e.idp.sha = strings.Repeat("0", 64)
	code, _, stderr := runUpdate()
	if code != 1 || !strings.Contains(stderr, "sha256") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.unchanged(t)
}

func TestUpdateRefusesOlderSignedRelease(t *testing.T) {
	// Correctly signed, and the server calls it v0.3.0, but it is v0.1.0.
	e := newUpdateEnv(t, "v0.2.0", "v0.3.0", updatetest.Scav(t, "v0.1.0"), trusted)
	code, _, stderr := runUpdate()
	if code != 1 || !strings.Contains(stderr, "offered as v0.3.0 is v0.1.0") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.unchanged(t)
}

func TestUpdateRefusesBinaryWithoutVersion(t *testing.T) {
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", updatetest.Scav(t, ""), trusted)
	code, _, stderr := runUpdate()
	if code != 1 || !strings.Contains(stderr, "built without a version") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.unchanged(t)
}

func TestUpdateUpToDate(t *testing.T) {
	for name, offered := range map[string]string{"same": "v0.2.0", "older": "v0.1.0", "none": ""} {
		t.Run(name, func(t *testing.T) {
			e := newUpdateEnv(t, "v0.2.0", offered, updatetest.Scav(t, "v0.1.0"), trusted)
			code, stdout, stderr := runUpdate()
			if code != 0 || stdout != "scav is up to date (v0.2.0)\n" || stderr != "" {
				t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
			}
			e.unchanged(t)
		})
	}
}

func TestUpdateRefusesAgentScav(t *testing.T) {
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", updatetest.Scav(t, "v0.2.0"), trusted)
	link := filepath.Join(t.TempDir(), "agent-scav")
	if err := os.Symlink(e.exe, link); err != nil {
		t.Fatal(err)
	}
	agentScav = link
	code, _, stderr := runUpdate()
	if code != 1 || stderr != "scav update: this is the agent's scav, the server updates it\n" {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.unchanged(t)
}

func TestUpdateCannotReplace(t *testing.T) {
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", updatetest.Scav(t, "v0.2.0"), trusted)
	dir := filepath.Dir(e.exe)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	if f, err := os.Create(filepath.Join(dir, "probe")); err == nil {
		f.Close()
		t.Skip("directory is writable, running as root")
	}
	code, _, stderr := runUpdate()
	if code != 1 || !strings.Contains(stderr, "cannot replace "+e.exe+": ") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.unchanged(t)
}

func TestRunWarnsWhenBehind(t *testing.T) {
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", updatetest.Scav(t, "v0.2.0"), trusted)
	e.idp.classes = testClasses
	code, _, stderr := runCLI("--team", "ml", "--dry-run", "-o", "yaml", "busybox")
	if code != 0 || strings.Count(stderr, "scav v0.1.0 is older than the server's v0.2.0, run scav update\n") != 1 {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	// Not behind, no warning.
	runningVersion = func() string { return "v0.2.0" }
	if _, _, stderr := runCLI("--team", "ml", "--dry-run", "-o", "yaml", "busybox"); stderr != "" {
		t.Fatalf("stderr %q", stderr)
	}
}

// TestUpdateRefusesFromNonRelease checks a scav whose own version is not a
// release, a dev build or a prerelease, never updates. Nothing says the
// offer is newer, so it could be a downgrade.
func TestUpdateRefusesFromNonRelease(t *testing.T) {
	for _, c := range []struct{ running, offered string }{
		{"dev-abc123", "v0.2.0"},
		{"dev", "v0.2.0"},
		{"v0.2.0-rc1", "v0.1.0"},
	} {
		t.Run(c.running, func(t *testing.T) {
			e := newUpdateEnv(t, c.running, c.offered, updatetest.Scav(t, c.offered), trusted)
			code, stdout, stderr := runUpdate()
			want := "scav update: this scav is " + c.running + ", not a release, so it is not updated\n"
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
			}
			e.unchanged(t)
		})
	}
}

// TestUpdateRefusesOtherPlatform checks a signed scav built for another
// GOARCH is never installed.
func TestUpdateRefusesOtherPlatform(t *testing.T) {
	other := "arm64"
	if runtime.GOARCH == "arm64" {
		other = "amd64"
	}
	data := updatetest.Build(t, updatetest.Options{Version: "v0.2.0", GOOS: runtime.GOOS, GOARCH: other})
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", data, trusted)
	code, _, stderr := runUpdate()
	want := "scav update: the server's scav is for " + runtime.GOOS + "/" + other + ", this is " + runtime.GOOS + "/" + runtime.GOARCH + "\n"
	if code != 1 || stderr != want {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.unchanged(t)
}

// TestUpdateRefusesScavThatDoesNotRun checks a new scav that fails to run
// version where it is staged never replaces the old one.
func TestUpdateRefusesScavThatDoesNotRun(t *testing.T) {
	data := updatetest.Build(t, updatetest.Options{Version: "v0.2.0", Fail: true})
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", data, trusted)
	code, _, stderr := runUpdate()
	if code != 1 || !strings.HasPrefix(stderr, "scav update: the scav offered as v0.2.0 does not run: ") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.unchanged(t)
}

// TestUpdatePutsOldBackWhenInstalledScavFails checks a new scav that ran
// where it was staged but fails once in place is replaced by the old one,
// kept as .old until then.
func TestUpdatePutsOldBackWhenInstalledScavFails(t *testing.T) {
	e := newUpdateEnv(t, "v0.1.0", "v0.2.0", updatetest.Scav(t, "v0.2.0"), trusted)
	old := runVersion
	t.Cleanup(func() { runVersion = old })
	var runs []string
	runVersion = func(ctx context.Context, path string) error {
		runs = append(runs, path)
		if path == e.exe {
			if b, err := os.ReadFile(e.exe + ".old"); err != nil || string(b) != oldCLI {
				t.Errorf("exe.old while the new scav runs: %q, %v", b, err)
			}
			return errors.New("exit status 1")
		}
		return old(ctx, path)
	}
	code, _, stderr := runUpdate()
	if code != 1 || stderr != "scav update: the new scav does not run, the old one is back: exit status 1\n" {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if len(runs) != 2 || runs[1] != e.exe {
		t.Fatalf("ran %v, want the staged scav then %s", runs, e.exe)
	}
	e.unchanged(t)
	if _, err := os.Stat(e.exe + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("exe.old after the rollback: %v", err)
	}
}

// A server out of download slots or out of this address's budget says so.
func TestUpdateBusy(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusServiceUnavailable: "scav update: the server is busy, try again in a minute\n",
		http.StatusTooManyRequests:    "scav update: the server limits downloads from your address, try again in an hour\n",
	} {
		e := newUpdateEnv(t, "v0.1.0", "v0.2.0", updatetest.Scav(t, "v0.2.0"), trusted)
		e.idp.releaseStatus = status
		code, _, stderr := runUpdate()
		if code != 1 || stderr != want {
			t.Fatalf("%d: code %d stderr %q", status, code, stderr)
		}
		e.unchanged(t)
	}
}
