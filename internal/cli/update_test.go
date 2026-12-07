package cli

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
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
