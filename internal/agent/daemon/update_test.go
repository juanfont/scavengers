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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/api"
	"github.com/juanfont/scavengers/internal/agent/hook"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/update"
	"github.com/juanfont/scavengers/internal/update/updatetest"
)

// tenantState is the OCI state of a tenant container start, as containerd
// hands it to the hook.
const tenantState = `{"id":"c1","annotations":{"io.kubernetes.cri.container-type":"container",` +
	`"io.kubernetes.cri.sandbox-namespace":"team","io.kubernetes.cri.sandbox-name":"p",` +
	`"io.kubernetes.cri.sandbox-uid":"uid-1","io.kubernetes.cri.container-name":"main"}}`

// release is a signed scav the fake server carries.
type release struct {
	pub  *mldsa.PublicKey
	data []byte
	sig  []byte
	sum  string
}

// newRelease is a stand-in scav built as version ver, signed with a new key.
func newRelease(t *testing.T, ver string) release {
	t.Helper()
	return signed(t, updatetest.Scav(t, ver))
}

// signed signs data with a new key.
func signed(t *testing.T, data []byte) release {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	must(t, err)
	sig, err := k.Sign(nil, data, &mldsa.Options{Context: update.Context})
	must(t, err)
	s := sha256.Sum256(data)
	return release{pub: k.PublicKey(), data: data, sig: []byte(base64.StdEncoding.EncodeToString(sig) + "\n"), sum: hex.EncodeToString(s[:])}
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

// oldScav is what Exe holds before an update.
const oldScav = "scav v0.1.0"

// updateFixture is a joined machine running v0.1.0 from a release build:
// carried k3s and hook under BinDir, the base spec on the carried hook, and
// scav at Exe. The server answers with srv. installs counts the runs of
// the new scav's install-carried.
func updateFixture(t *testing.T, srv *answerServer, rel release) (*fixture, *atomic.Int32) {
	t.Helper()
	f := joinedWith(t, srv)
	f.cfg.Version = "v0.1.0"
	f.cfg.BinDir = t.TempDir()
	f.cfg.K3s = ""
	f.cfg.K3sFile = carried("k3s", "v1.37.3+k3s1", "#!/bin/sh\nexec sleep 60\n")
	f.cfg.HookFile = carried("scav-hook", "v0.1.0", "#!/bin/sh\n")
	f.cfg.BaseSpec = writeSpec(t, filepath.Join(f.cfg.BinDir, "v0.1.0", "scav-hook"))
	f.cfg.Exe = filepath.Join(t.TempDir(), "scav")
	must(t, os.WriteFile(f.cfg.Exe, []byte(oldScav), 0o755))
	f.cfg.ReleasePub = rel.pub
	var installs atomic.Int32
	f.cfg.InstallCarried = func(_ context.Context, exe, binDir string) (string, error) {
		installs.Add(1)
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
	return f, &installs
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
	rel := newRelease(t, "v0.2.0")
	useFetch(t, rel)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f, _ := updateFixture(t, srv, rel)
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
	if got := readString(t, f.cfg.Exe); got != string(rel.data) {
		t.Fatal("exe is not the new scav")
	}
	if got := readString(t, f.cfg.Exe+".old"); got != oldScav {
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

	// A containerd that read the spec before the rewrite still runs the old
	// hook. With no agent up, it refuses.
	oldHookStart := func() error {
		return hook.Decide(strings.NewReader(tenantState), map[string]bool{}, hook.AdmitVia(f.cfg.HookSocket))
	}
	if err := oldHookStart(); err == nil {
		t.Fatal("a start was admitted with no agent running")
	}

	// The next start, as v0.2.0. Until containerd answers it prunes
	// nothing, and the old hook's starts reach the new agent.
	f.cfg.Version = "v0.2.0"
	f.cfg.HookFile = carried("scav-hook", "v0.2.0", "#!/bin/sh\n")
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f.rt.mu.Lock()
	f.rt.listErr = errors.New("containerd not up")
	f.rt.mu.Unlock()
	f.runUntilExit()
	f.waitPhase(state.Lending)
	time.Sleep(5 * f.cfg.DNATInterval)
	if _, err := os.Stat(oldHook); err != nil {
		t.Fatalf("the old hook went before containerd answered: %v", err)
	}
	if err := oldHookStart(); err != nil {
		t.Fatalf("the old hook's start, answered by the new agent: %v", err)
	}
	if err := f.do(api.OpPause); !err.OK {
		t.Fatalf("pause = %+v", err)
	}
	if err := oldHookStart(); err == nil {
		t.Fatal("the new agent admitted a start while paused")
	}
	f.do(api.OpResume)
	f.rt.mu.Lock()
	f.rt.listErr = nil
	f.rt.mu.Unlock()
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
	rel := newRelease(t, "v0.2.0")
	fetches := useFetch(t, rel)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f, _ := updateFixture(t, srv, rel)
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
	if got := readString(t, f.cfg.Exe); got != oldScav {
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
	if got := readString(t, f.cfg.Exe); got != string(rel.data) {
		t.Fatal("exe is not the new scav")
	}
}

// TestAgentRefusesBadUpdate checks a release that fails a check, or is not
// newer, is never written or run, the agent keeps running, and a failure
// waits UpdateRetry before the next try. The version must come from the
// signed bytes: a signed older scav offered as a newer one is refused.
func TestAgentRefusesBadUpdate(t *testing.T) {
	good := newRelease(t, "v0.2.0")
	other := newRelease(t, "v0.2.0")
	older := newRelease(t, "v0.0.9")
	same := newRelease(t, "v0.1.0")
	third := newRelease(t, "v0.3.0")
	unversioned := newRelease(t, "")
	plain := signed(t, []byte("not a Go binary"))
	offer := func(r release, v string) joinproto.AgentUpdate {
		return joinproto.AgentUpdate{Version: v, SHA256: r.sum}
	}
	for _, c := range []struct {
		name    string
		running string
		serve   release
		offer   joinproto.AgentUpdate
		fetched bool
		log     string
	}{
		{"signed by another key", "", release{data: good.data, sig: other.sig}, offer(good, "v0.2.0"), true, "update failed: release signature not valid"},
		{"truncated signature", "", release{data: good.data, sig: good.sig[:100]}, offer(good, "v0.2.0"), true, "update failed: "},
		{"hash differs", "", release{data: append(slices.Clone(good.data), 0), sig: good.sig}, offer(good, "v0.2.0"), true, "update failed: "},
		{"signed older scav offered as newer", "", older, offer(older, "v0.2.0"), true, "update failed: the scav offered as v0.2.0 is v0.0.9"},
		{"signed running scav offered as newer", "", same, offer(same, "v9.9.9"), true, "update failed: the scav offered as v9.9.9 is v0.1.0"},
		{"signed scav of another version", "", third, offer(third, "v0.2.0"), true, "update failed: the scav offered as v0.2.0 is v0.3.0"},
		{"signed scav without a version", "", unversioned, offer(unversioned, "v0.2.0"), true, "update failed: the scav offered as v0.2.0: built without a version"},
		{"signed bytes that are no binary", "", plain, offer(plain, "v0.2.0"), true, "update failed: the scav offered as v0.2.0: no Go build info"},
		{"same version", "", good, offer(good, "v0.1.0"), false, ""},
		{"older version", "", good, offer(good, "v0.0.9"), false, ""},
		{"not a version", "", good, offer(good, "latest"), false, ""},
		// A running version that is not a release never updates, as
		// nothing says the offer is newer.
		{"running a dev build", "dev-abc123", good, offer(good, "v0.2.0"), false, "update: running dev-abc123, not a release, so updates are ignored"},
		{"running a prerelease", "v0.2.0-rc1", same, offer(same, "v0.1.0"), false, "update: running v0.2.0-rc1, not a release, so updates are ignored"},
	} {
		t.Run(c.name, func(t *testing.T) {
			logs := captureLog(t)
			fetches := useFetch(t, c.serve)
			srv := &answerServer{}
			srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
			f, installs := updateFixture(t, srv, good)
			if c.running != "" {
				f.cfg.Version = c.running
			}
			if c.serve.pub != nil {
				f.cfg.ReleasePub = c.serve.pub
			}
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
			if n := installs.Load(); n != 0 {
				t.Fatalf("the refused scav ran %d times", n)
			}
			if got := readString(t, f.cfg.Exe); got != oldScav {
				t.Fatal("exe replaced")
			}
			ents, _ := os.ReadDir(filepath.Dir(f.cfg.Exe))
			if len(ents) != 1 {
				t.Fatalf("next to exe: %v, want exe alone", ents)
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

// TestOwnerReclaimDuringUpdate checks an owner reclaim asked for while the
// new scav extracts its files is not held up by the update, succeeds, and
// the update follows it.
func TestOwnerReclaimDuringUpdate(t *testing.T) {
	rel := newRelease(t, "v0.2.0")
	useFetch(t, rel)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f, _ := updateFixture(t, srv, rel)
	extract := f.cfg.InstallCarried
	inInstall := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	f.cfg.InstallCarried = func(ctx context.Context, exe, binDir string) (string, error) {
		once.Do(func() { close(inInstall) })
		<-unblock
		return extract(ctx, exe, binDir)
	}
	f.rt.add(tenantID)
	done := f.runUntilExit()
	f.waitPhase(state.Lending)
	srv.set(joinproto.ReportAnswer{LivePods: []string{}, Update: &joinproto.AgentUpdate{Version: "v0.2.0", SHA256: rel.sum}}, nil)
	select {
	case <-inInstall:
	case <-time.After(10 * time.Second):
		t.Fatal("the update never ran the new scav")
	}

	reclaimed := make(chan api.Reply, 1)
	go func() { reclaimed <- f.do(api.OpReclaim) }()
	var unblocked sync.Once
	t.Cleanup(func() { unblocked.Do(func() { close(unblock) }) })
	select {
	case rep := <-reclaimed:
		if !rep.OK {
			t.Fatalf("reclaim during an update = %+v", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reclaim waited for the update")
	}
	if !slices.Contains(f.rt.stopped(), tenantID) {
		t.Fatal("tenant not stopped")
	}
	if got := readString(t, f.cfg.Exe); got != oldScav {
		t.Fatal("exe replaced before the reclaim was done")
	}

	unblocked.Do(func() { close(unblock) })
	select {
	case err := <-done:
		if !errors.Is(err, ErrUpdated) {
			t.Fatalf("Run = %v, want ErrUpdated", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("no update after the reclaim")
	}
	if got := readString(t, f.cfg.Exe); got != string(rel.data) {
		t.Fatal("exe is not the new scav")
	}
	if _, ok := f.loadState().Holds[state.Owner]; !ok {
		t.Fatal("the owner hold did not outlive the update")
	}
}

// TestAgentWaitsForExecSession checks no update starts while an owner
// session is open, and one follows once it ends.
func TestAgentWaitsForExecSession(t *testing.T) {
	rel := newRelease(t, "v0.2.0")
	fetches := useFetch(t, rel)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f, _ := updateFixture(t, srv, rel)
	done := f.runUntilExit()
	f.waitPhase(state.Lending)

	c, err := api.Dial(f.cfg.OwnerSocket)
	must(t, err)
	sess, rep, err := c.Exec(context.Background())
	must(t, err)
	if !rep.OK {
		t.Fatalf("exec = %+v", rep)
	}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}, Update: &joinproto.AgentUpdate{Version: "v0.2.0", SHA256: rel.sum}}, nil)
	time.Sleep(500 * time.Millisecond)
	if n := fetches.Load(); n != 0 {
		t.Fatalf("fetched the release %d times during a session", n)
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned during a session: %v", err)
	default:
	}

	sess.Release()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUpdated) {
			t.Fatalf("Run = %v, want ErrUpdated", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("no update after the session ended")
	}
}

// TestAgentKeepsOldScavWhenNewScavFails checks a new scav that cannot
// extract its hook never replaces the old one, and the base spec is left
// alone.
func TestAgentKeepsOldScavWhenNewScavFails(t *testing.T) {
	rel := newRelease(t, "v0.2.0")
	useFetch(t, rel)
	logs := captureLog(t)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f, _ := updateFixture(t, srv, rel)
	f.cfg.InstallCarried = func(context.Context, string, string) (string, error) {
		return "", errors.New("exec format error")
	}
	f.cfg.UpdateRetry = time.Hour
	done := f.runUntilExit()
	f.waitPhase(state.Lending)
	srv.set(joinproto.ReportAnswer{LivePods: []string{}, Update: &joinproto.AgentUpdate{Version: "v0.2.0", SHA256: rel.sum}}, nil)
	eventually(t, "the failure logged", func() bool { return strings.Contains(logs.String(), "update failed: ") })
	if got := readString(t, f.cfg.Exe); got != oldScav {
		t.Fatal("exe replaced after a failed update")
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

// TestAgentRollsBackWhenSpecCannotBeWritten checks a base spec that cannot
// be rewritten puts the old scav back, and the agent keeps running.
func TestAgentRollsBackWhenSpecCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	rel := newRelease(t, "v0.2.0")
	useFetch(t, rel)
	logs := captureLog(t)
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f, _ := updateFixture(t, srv, rel)
	f.cfg.UpdateRetry = time.Hour
	done := f.runUntilExit()
	f.waitPhase(state.Lending)
	specDir := filepath.Dir(f.cfg.BaseSpec)
	must(t, os.Chmod(specDir, 0o555))
	t.Cleanup(func() { os.Chmod(specDir, 0o755) })
	srv.set(joinproto.ReportAnswer{LivePods: []string{}, Update: &joinproto.AgentUpdate{Version: "v0.2.0", SHA256: rel.sum}}, nil)
	eventually(t, "the failure logged", func() bool { return strings.Contains(logs.String(), "old scav put back") })
	if got := readString(t, f.cfg.Exe); got != oldScav {
		t.Fatal("the new scav stayed after the spec could not be written")
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned: %v", err)
	default:
	}
	// The lock was given back: reclaims still run.
	if rep := f.do(api.OpReclaim); !rep.OK {
		t.Fatalf("reclaim after a failed update = %+v", rep)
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
