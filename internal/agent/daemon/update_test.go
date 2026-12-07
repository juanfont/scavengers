package daemon

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/api"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/update"
)

// release is a signed scav the fake server carries.
type release struct {
	pub  *mldsa.PublicKey
	data []byte
	sig  []byte
	sum  string
}

func newRelease(t *testing.T, data string) release {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	must(t, err)
	sig, err := k.Sign(nil, []byte(data), &mldsa.Options{Context: update.Context})
	must(t, err)
	s := sha256.Sum256([]byte(data))
	return release{pub: k.PublicKey(), data: []byte(data), sig: []byte(base64.StdEncoding.EncodeToString(sig) + "\n"), sum: hex.EncodeToString(s[:])}
}

// useFetch serves rel at the release paths for the test and counts the
// fetches of the binary.
func useFetch(t *testing.T, rel release) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	old := releaseFetch
	releaseFetch = func(node, string, string, *mldsa.PrivateKey) fetchFunc {
		return func(_ context.Context, path string) ([]byte, error) {
			switch path {
			case joinproto.ReleasePath:
				n.Add(1)
				return rel.data, nil
			case joinproto.ReleasePath + ".sig":
				return rel.sig, nil
			}
			return nil, errors.New("no such path")
		}
	}
	t.Cleanup(func() { releaseFetch = old })
	return &n
}

// updateFixture is a joined machine running v0.1.0 from a release build:
// carried k3s and hook under BinDir, the base spec on the carried hook, and
// scav at Exe. The server answers with srv.
func updateFixture(t *testing.T, srv *answerServer, rel release) *fixture {
	t.Helper()
	f := joinedWith(t, srv)
	f.cfg.Version = "v0.1.0"
	f.cfg.BinDir = t.TempDir()
	f.cfg.K3s = ""
	f.cfg.K3sFile = carried("k3s", "v1.37.3+k3s1", "#!/bin/sh\nexec sleep 60\n")
	f.cfg.HookFile = carried("scav-hook", "v0.1.0", "#!/bin/sh\n")
	f.cfg.BaseSpec = writeSpec(t, filepath.Join(f.cfg.BinDir, "v0.1.0", "scav-hook"))
	f.cfg.Exe = filepath.Join(t.TempDir(), "scav")
	must(t, os.WriteFile(f.cfg.Exe, []byte("scav v0.1.0"), 0o755))
	f.cfg.ReleasePub = rel.pub
	f.cfg.InstallCarried = func(_ context.Context, exe, binDir string) (string, error) {
		b, err := os.ReadFile(exe)
		if err != nil || string(b) != string(rel.data) {
			return "", errors.New("not the new scav")
		}
		hook := filepath.Join(binDir, "v0.2.0", "scav-hook")
		if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
			return "", err
		}
		return hook, os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755)
	}
	return f
}

// runUntilExit starts the agent and returns a channel that gets Run's error.
func (f *fixture) runUntilExit() <-chan error {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		done <- Run(ctx, f.cfg)
		close(finished)
	}()
	f.t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(15 * time.Second):
			f.t.Error("Run did not return")
		}
	})
	eventually(f.t, "the owner socket", func() bool {
		c, err := net.Dial("unix", f.cfg.OwnerSocket)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	return done
}

func readString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	must(t, err)
	return string(b)
}

// TestAgentUpdateRewritesSpecBeforeExit checks an update puts the new scav
// in place, keeps the old one, has the new scav extract its hook, points the
// base spec at it and only then makes Run return ErrUpdated. The old
// version's files stay for containerd until the next start. That start runs
// k3s, then prunes them and drops the old scav.
func TestAgentUpdateRewritesSpecBeforeExit(t *testing.T) {
	rel := newRelease(t, "scav v0.2.0")
	useFetch(t, rel)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f := updateFixture(t, srv, rel)
	done := f.runUntilExit()
	f.waitPhase(state.Lending)

	srv.set(joinproto.ReportAnswer{LivePods: []string{}, Update: &joinproto.AgentUpdate{Version: "v0.2.0", SHA256: rel.sum}}, nil)
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent did not exit to update")
	}
	if !errors.Is(err, ErrUpdated) {
		t.Fatalf("Run = %v, want ErrUpdated", err)
	}
	if got := readString(t, f.cfg.Exe); got != "scav v0.2.0" {
		t.Fatalf("exe holds %q", got)
	}
	if got := readString(t, f.cfg.Exe+".old"); got != "scav v0.1.0" {
		t.Fatalf("exe.old holds %q", got)
	}
	newHook := filepath.Join(f.cfg.BinDir, "v0.2.0", "scav-hook")
	if hook, err := join.SpecHook(f.cfg.BaseSpec); err != nil || hook != newHook {
		t.Fatalf("base spec runs %q, %v, want %s", hook, err, newHook)
	}
	if !strings.Contains(readString(t, f.cfg.BaseSpec), `"scav-hook"`) {
		t.Fatalf("base spec args:\n%s", readString(t, f.cfg.BaseSpec))
	}
	oldHook := filepath.Join(f.cfg.BinDir, "v0.1.0", "scav-hook")
	if _, err := os.Stat(oldHook); err != nil {
		t.Fatalf("the old hook is gone before the restart: %v", err)
	}
	if st := f.loadState(); len(st.Holds) != 0 {
		t.Fatalf("holds after the update %v", st.Holds)
	}

	// The next start, as v0.2.0.
	f.cfg.Version = "v0.2.0"
	f.cfg.HookFile = carried("scav-hook", "v0.2.0", "#!/bin/sh\n")
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f.runUntilExit()
	eventually(t, "the old version pruned", func() bool {
		_, err := os.Stat(filepath.Dir(oldHook))
		return errors.Is(err, os.ErrNotExist)
	})
	if _, err := os.Stat(f.cfg.Exe + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("exe.old after a good start: %v", err)
	}
	for _, p := range []string{newHook, filepath.Join(f.cfg.BinDir, "v1.37.3+k3s1", "k3s")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("pruned too much: %v", err)
		}
	}
}

// TestAgentSkipsUpdateDuringReclaim checks an update offered while a reclaim
// runs is not fetched or applied, and goes ahead once the reclaim is done.
func TestAgentSkipsUpdateDuringReclaim(t *testing.T) {
	rel := newRelease(t, "scav v0.2.0")
	fetches := useFetch(t, rel)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f := updateFixture(t, srv, rel)
	inStop := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	f.rt.stopHook = func(string) {
		once.Do(func() { close(inStop) })
		<-unblock
	}
	f.rt.add(tenantID)
	done := f.runUntilExit()
	f.waitPhase(state.Lending)

	reclaimed := make(chan api.Reply, 1)
	go func() { reclaimed <- f.do(api.OpReclaim) }()
	select {
	case <-inStop:
	case <-time.After(5 * time.Second):
		t.Fatal("the reclaim never stopped the tenant")
	}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}, Update: &joinproto.AgentUpdate{Version: "v0.2.0", SHA256: rel.sum}}, nil)
	// Many reports, and answers, pass.
	time.Sleep(500 * time.Millisecond)
	if n := fetches.Load(); n != 0 {
		t.Fatalf("fetched the release %d times during a reclaim", n)
	}
	if got := readString(t, f.cfg.Exe); got != "scav v0.1.0" {
		t.Fatalf("exe replaced during a reclaim: %q", got)
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned during a reclaim: %v", err)
	default:
	}

	close(unblock)
	if rep := <-reclaimed; !rep.OK {
		t.Fatalf("reclaim = %+v", rep)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrUpdated) {
			t.Fatalf("Run = %v, want ErrUpdated", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no update after the reclaim")
	}
	if got := readString(t, f.cfg.Exe); got != "scav v0.2.0" {
		t.Fatalf("exe holds %q", got)
	}
}

// TestAgentRefusesBadUpdate checks a release that fails a check, or is not
// newer, is never written, the agent keeps running, and a failure waits
// UpdateRetry before the next try.
func TestAgentRefusesBadUpdate(t *testing.T) {
	good := newRelease(t, "scav v0.2.0")
	other := newRelease(t, "scav v0.2.0")
	for _, c := range []struct {
		name    string
		serve   release
		offer   joinproto.AgentUpdate
		fetched bool
		log     string
	}{
		{"signed by another key", release{data: good.data, sig: other.sig}, joinproto.AgentUpdate{Version: "v0.2.0", SHA256: good.sum}, true, "update failed: release signature not valid"},
		{"truncated signature", release{data: good.data, sig: good.sig[:100]}, joinproto.AgentUpdate{Version: "v0.2.0", SHA256: good.sum}, true, "update failed: "},
		{"hash differs", release{data: []byte("scav v0.2.0 partial"), sig: good.sig}, joinproto.AgentUpdate{Version: "v0.2.0", SHA256: good.sum}, true, "update failed: "},
		{"same version", good, joinproto.AgentUpdate{Version: "v0.1.0", SHA256: good.sum}, false, ""},
		{"older version", good, joinproto.AgentUpdate{Version: "v0.0.9", SHA256: good.sum}, false, ""},
		{"not a version", good, joinproto.AgentUpdate{Version: "latest", SHA256: good.sum}, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			logs := captureLog(t)
			fetches := useFetch(t, c.serve)
			srv := &answerServer{}
			srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
			f := updateFixture(t, srv, good)
			f.cfg.UpdateRetry = time.Hour
			done := f.runUntilExit()
			f.waitPhase(state.Lending)
			srv.set(joinproto.ReportAnswer{LivePods: []string{}, Update: &c.offer}, nil)
			time.Sleep(500 * time.Millisecond)
			if c.fetched && fetches.Load() != 1 {
				t.Fatalf("fetched %d times, want once and then wait", fetches.Load())
			}
			if !c.fetched && fetches.Load() != 0 {
				t.Fatalf("fetched %d times, want none", fetches.Load())
			}
			if c.log != "" && !strings.Contains(logs.String(), c.log) {
				t.Fatalf("log lacks %q:\n%s", c.log, logs.String())
			}
			if got := readString(t, f.cfg.Exe); got != "scav v0.1.0" {
				t.Fatalf("exe holds %q", got)
			}
			if _, err := os.Stat(f.cfg.Exe + ".old"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("exe.old: %v", err)
			}
			hook, err := join.SpecHook(f.cfg.BaseSpec)
			if err != nil || hook != filepath.Join(f.cfg.BinDir, "v0.1.0", "scav-hook") {
				t.Fatalf("base spec runs %q, %v", hook, err)
			}
			select {
			case err := <-done:
				t.Fatalf("Run returned: %v", err)
			default:
			}
			f.waitPhase(state.Lending)
		})
	}
}

// TestAgentRollsBackWhenNewScavFails checks a new scav that cannot extract
// its hook is replaced by the old one, and the base spec is left alone.
func TestAgentRollsBackWhenNewScavFails(t *testing.T) {
	rel := newRelease(t, "scav v0.2.0")
	useFetch(t, rel)
	logs := captureLog(t)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f := updateFixture(t, srv, rel)
	f.cfg.InstallCarried = func(context.Context, string, string) (string, error) {
		return "", errors.New("exec format error")
	}
	done := f.runUntilExit()
	f.waitPhase(state.Lending)
	srv.set(joinproto.ReportAnswer{LivePods: []string{}, Update: &joinproto.AgentUpdate{Version: "v0.2.0", SHA256: rel.sum}}, nil)
	eventually(t, "the failure logged", func() bool { return strings.Contains(logs.String(), "update failed: ") })
	if got := readString(t, f.cfg.Exe); got != "scav v0.1.0" {
		t.Fatalf("exe holds %q after a rollback", got)
	}
	hook, err := join.SpecHook(f.cfg.BaseSpec)
	if err != nil || hook != filepath.Join(f.cfg.BinDir, "v0.1.0", "scav-hook") {
		t.Fatalf("base spec runs %q, %v", hook, err)
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned: %v", err)
	default:
	}
}

// TestAgentPointsSpecAtItsHook checks a start whose base spec runs another
// version's carried hook points it at its own before k3s starts.
func TestAgentPointsSpecAtItsHook(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	_, record := f.joined()
	f.cfg.BinDir = t.TempDir()
	f.cfg.HookFile = carried("scav-hook", "v0.2.0", "#!/bin/sh\n")
	old := filepath.Join(f.cfg.BinDir, "v0.1.0", "scav-hook")
	must(t, os.MkdirAll(filepath.Dir(old), 0o755))
	must(t, os.WriteFile(old, []byte("#!/bin/sh\n"), 0o755))
	f.cfg.BaseSpec = writeSpec(t, old)
	f.start()
	eventually(t, "k3s", func() bool {
		b, _ := os.ReadFile(record)
		return strings.Contains(string(b), "agent --config")
	})
	if hook, err := join.SpecHook(f.cfg.BaseSpec); err != nil || hook != filepath.Join(f.cfg.BinDir, "v0.2.0", "scav-hook") {
		t.Fatalf("base spec runs %q, %v", hook, err)
	}
}
