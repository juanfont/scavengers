package join

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/internal/agent/dnat"
	"github.com/juanfont/scavengers/internal/agent/podfw"
	"github.com/juanfont/scavengers/internal/agent/podns"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// ErrNotJoined means there is nothing for leave to do.
var ErrNotJoined = errors.New("this machine has not joined")

// Leave first kills every process in the pods' cgroups and checks they are
// gone, through the GPU backend too when there is one. If it cannot show that,
// it returns ErrBorrowedRunning and changes nothing else. Then it tells the
// server this install is leaving, and removes what install.json lists, newest
// first, and join.json and the key last. It also removes the agent's DNAT rule
// and tailnet state, k3s's node identity, Scav's pod bridge and the island's
// address leases, the pods' resolv.conf, and every k3s and scav-hook
// extracted into BinDir. A file that changed since join wrote it is left in
// place and returned; join.json, the key, the lock file and the installed
// scav are scav's own and go whatever they hold. It refuses while
// the agent, or another join or leave, runs. When the server cannot be told it
// warns and goes on: an admin can retire the machine on the portal's Machines
// page or with scav-server machine retire.
func Leave(ctx context.Context, o Options) (kept []string, err error) {
	o = o.withDefaults()
	if err := checkStateDir(o); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotJoined
	} else if err != nil {
		return nil, err
	}
	lock, err := acquire(o)
	if err != nil {
		return nil, err
	}
	defer lock.Release()
	// A lock file this call made is removed again on every way out, unless
	// install.json takes it over below.
	dropLock := lock.Created
	defer func() {
		if dropLock {
			os.Remove(lock.Path)
		}
	}()

	m, err := LoadManifest(o.path(ManifestPath))
	if errors.Is(err, os.ErrNotExist) {
		if _, serr := os.Lstat(o.path(StatePath)); serr != nil {
			return nil, ErrNotJoined
		}
		return nil, recoverState(ctx, o)
	}
	if err != nil {
		return nil, fmt.Errorf("%w, nothing removed", err)
	}
	if agentRunning(o.path(o.OwnerSocket)) {
		return nil, errors.New("the scav agent is running, stop it first")
	}
	if err := checkLinkTool(o); err != nil {
		return nil, fmt.Errorf("%w, nothing changed", err)
	}
	if err := killBorrowed(o); err != nil {
		return nil, err
	}

	clearServerState(o)
	tellServer(ctx, o)
	removeAgentState(ctx, o)
	if err := cleanK3s(ctx, o); err != nil {
		return nil, fmt.Errorf("%w, run scav leave again once that is fixed", err)
	}
	if err := removeBin(o); err != nil {
		return nil, fmt.Errorf("%w, run scav leave again once that is fixed", err)
	}

	if lock.Created {
		m.put(Entry{Kind: KindFile, Path: LockPath, SHA256: sum(nil)})
		dropLock = false
	}
	l := &leaver{o: o, m: m}
	return l.run()
}

// recoverState handles join.json without install.json: it tells the server,
// then removes join.json, the key and BinDir, so join can run again. What
// else join wrote is unknown, so it stays.
func recoverState(ctx context.Context, o Options) error {
	if agentRunning(o.path(o.OwnerSocket)) {
		return errors.New("the scav agent is running, stop it first")
	}
	if err := checkLinkTool(o); err != nil {
		return fmt.Errorf("%w, nothing changed", err)
	}
	if err := killBorrowed(o); err != nil {
		return err
	}
	clearServerState(o)
	tellServer(ctx, o)
	removeAgentState(ctx, o)
	if err := cleanK3s(ctx, o); err != nil {
		return err
	}
	if err := removeBin(o); err != nil {
		return err
	}
	for _, p := range []string{StatePath, IdentityPath} {
		if err := os.Remove(o.path(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	fmt.Fprintf(o.Stderr, "%s was missing, so only %s, %s and %s were removed. Anything else join wrote is still there\n", ManifestPath, StatePath, IdentityPath, BinDir)
	return nil
}

// clearServerState drops what came from the server in the agent's state
// file: the Admin, podfw, podns, hook and runtime holds, NeedsReconcile and LastExchange. Nothing
// would clear them once the machine no longer talks to the server or runs
// k3s, and a later join starts its silence count from the agent start. Every
// other hold stays. A missing or corrupt file is left alone, since the agent holds the machine on a
// corrupt one. Failing to save is a warning, and keeps both.
func clearServerState(o Options) {
	path := o.path(AgentStatePath)
	st, err := state.Load(path)
	if err != nil {
		return
	}
	_, admin := st.Holds[state.Admin]
	_, podFW := st.Holds[state.PodFW]
	_, podNS := st.Holds[state.PodNS]
	_, hook := st.Holds[state.Hook]
	_, rt := st.Holds[state.Runtime]
	if !admin && !podFW && !podNS && !hook && !rt && !st.NeedsReconcile && st.LastExchange.IsZero() {
		return
	}
	delete(st.Holds, state.Admin)
	delete(st.Holds, state.PodFW)
	delete(st.Holds, state.PodNS)
	delete(st.Holds, state.Hook)
	delete(st.Holds, state.Runtime)
	st.NeedsReconcile = false
	st.LastExchange = time.Time{}
	if err := state.Save(path, st); err != nil {
		fmt.Fprintf(o.Stderr, "could not clear the server's admin hold, reconcile flag and last exchange in %s: %v\n", AgentStatePath, err)
	}
}

// removeAgentState removes what the agent leaves behind when it stops: its
// DNAT rule and pod firewall, which it keeps after a crash, and its tailnet
// state. Any of them failing is a warning, since leave must still finish.
func removeAgentState(ctx context.Context, o Options) {
	if _, err := dnat.Remove(ctx, o.Iptables); err != nil && !errors.Is(err, exec.ErrNotFound) {
		fmt.Fprintf(o.Stderr, "could not remove the DNAT rule for %s: %v\n", joinproto.APIAddress, err)
	}
	if err := podfw.Remove(ctx, o.PodFW); err != nil && !errors.Is(err, exec.ErrNotFound) {
		fmt.Fprintf(o.Stderr, "could not remove the tenant pod firewall: %v\n", err)
	}
	// The agent wrote pods' resolv.conf, and it may be gone already.
	if err := os.Remove(o.path(podns.ResolvConfPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(o.Stderr, "could not remove %s: %v\n", podns.ResolvConfPath, err)
	}
	os.Remove(filepath.Dir(o.path(podns.ResolvConfPath)))
	if err := os.RemoveAll(o.path(TailnetDir)); err != nil {
		fmt.Fprintf(o.Stderr, "could not remove %s: %v\n", TailnetDir, err)
	}
}

// removeBin removes BinDir, the k3s and scav-hook versions join and the agent
// extracted, and the scav.old an update left. k3s is stopped by now and the
// base spec goes with the rest.
func removeBin(o Options) error {
	if err := os.RemoveAll(o.path(BinDir)); err != nil {
		return fmt.Errorf("removing %s: %w", BinDir, err)
	}
	// The scav an update replaced, until the agent's next good start.
	if err := os.Remove(o.path(ScavPath + ".old")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing %s.old: %w", ScavPath, err)
	}
	return nil
}

// agentRunning reports whether something answers on the owner socket.
func agentRunning(path string) bool {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// tellServer sends the signed leave. Failing is a warning.
func tellServer(ctx context.Context, o Options) {
	st, err := Load(o.path(StatePath))
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(o.Stderr, "the last join did not finish, and the server may or may not have seen it. If the machine shows a pending install, an admin can retire it with Retire on the portal's Machines page, or with scav-server machine retire <machine id>")
		return
	}
	if err != nil {
		fmt.Fprintf(o.Stderr, "could not tell the server: %v. An admin can retire this machine with Retire on the portal's Machines page, or with scav-server machine retire <machine id>\n", err)
		return
	}
	if err := sendLeave(ctx, o, st); err != nil {
		fmt.Fprintf(o.Stderr, "could not tell the server: %v. %s\n", err, retireHint(st.MachineID))
	}
}

// retireHint says how an admin retires machine id.
func retireHint(id string) string {
	if id == "" {
		id = "<machine id>"
	}
	return fmt.Sprintf("An admin can retire machine %s with Retire on the portal's Machines page, or with scav-server machine retire %s", id, id)
}

func sendLeave(ctx context.Context, o Options, st State) error {
	priv, err := LoadIdentity(o.path(IdentityPath))
	if err != nil {
		return err
	}
	base, err := serverURL(st.ServerURL)
	if err != nil {
		return err
	}
	ca := o.CAFile
	if ca == "" {
		ca = st.CAFile
	}
	if o.Client, err = o.client(ca); err != nil {
		return err
	}
	body, err := json.Marshal(joinproto.LeaveRequest{NodeName: st.NodeName, IncarnationID: st.IncarnationID})
	if err != nil {
		return err
	}
	_, err = post(ctx, o, base, "/api/leave", body, priv)
	return err
}

type leaver struct {
	o    Options
	m    Manifest
	kept []string
}

// run removes entries in four passes: files and links newest first, then
// join.json and the key, then directories, then install.json and the
// directories that held it. It stops at the first pass that failed, saving
// what is left in install.json, so running leave again finishes the job.
func (l *leaver) run() ([]string, error) {
	last := map[string]bool{StatePath: true, IdentityPath: true, LockPath: true}
	holdsManifest := func(p string) bool { return strings.HasPrefix(ManifestPath, p+"/") }

	passes := []func(Entry) bool{
		func(e Entry) bool { return e.Kind != KindDir && !last[e.Path] },
		func(e Entry) bool { return e.Kind != KindDir && last[e.Path] && e.Path != LockPath },
		func(e Entry) bool { return e.Kind == KindDir && !holdsManifest(e.Path) },
	}
	for _, pass := range passes {
		if err := l.pass(pass); err != nil {
			return l.kept, err
		}
	}
	var rest []Entry
	var lockEntry *Entry
	for _, e := range l.m.Entries {
		if e.Path == LockPath {
			lockEntry = &e
		} else if e.Kind == KindDir && holdsManifest(e.Path) {
			rest = append(rest, e)
		} else {
			// Every other entry was handled above.
			return l.kept, fmt.Errorf("install.json still lists %s", e.Path)
		}
	}
	if err := os.Remove(l.o.path(ManifestPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return l.kept, err
	}
	// The lock is held through this; unlinking a locked file is fine.
	if lockEntry != nil {
		if err := os.Remove(l.o.path(LockPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return l.kept, fmt.Errorf("install.json is gone, but %s is left: %w", LockPath, err)
		}
	}
	for i := len(rest) - 1; i >= 0; i-- {
		if _, err := l.remove(rest[i]); err != nil {
			return l.kept, fmt.Errorf("install.json is gone, but %s is left: %w", rest[i].Path, err)
		}
	}
	return l.kept, nil
}

// pass removes the entries match picks, newest first.
func (l *leaver) pass(match func(Entry) bool) error {
	var errs []error
	for i := len(l.m.Entries) - 1; i >= 0; i-- {
		e := l.m.Entries[i]
		if !match(e) {
			continue
		}
		done, err := l.remove(e)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Path, err))
			continue
		}
		if done {
			l.m.drop(e.Path)
			if err := l.m.Save(l.o.path(ManifestPath)); err != nil {
				return err
			}
		}
	}
	return errors.Join(errs...)
}

// remove removes what e names if it is still what join made. done means the
// entry is settled: removed, already gone, or left because it changed.
func (l *leaver) remove(e Entry) (done bool, err error) {
	p := l.o.path(e.Path)
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	switch e.Kind {
	case KindFile:
		if scavOwned[e.Path] {
			// scav's own state: the agent may have rewritten it.
			break
		}
		if !info.Mode().IsRegular() {
			l.keep(e.Path)
			return true, nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return false, err
		}
		if sum(b) != e.SHA256 {
			l.keep(e.Path)
			return true, nil
		}
	case KindSymlink:
		target, err := os.Readlink(p)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 || target != e.Target {
			l.keep(e.Path)
			return true, nil
		}
	case KindDir:
		if !info.IsDir() {
			return true, nil
		}
		if err := os.Remove(p); err != nil {
			if errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
				// Something else lives there now. It stays, and so does the
				// directory. The agent's own state is reported by the caller,
				// through AgentStateKept.
				if !(e.Path == StateDir && onlyAgentState(p)) {
					fmt.Fprintf(l.o.Stderr, "kept %s, it is not empty\n", e.Path)
				}
				return true, nil
			}
			return false, err
		}
		return true, syncDir(filepath.Dir(p))
	}
	if err := os.Remove(p); err != nil {
		return false, err
	}
	return true, syncDir(filepath.Dir(p))
}

func (l *leaver) keep(p string) { l.kept = append(l.kept, p) }

// scavOwned are files only scav uses. leave removes them whatever they hold.
// An update replaces ScavPath and points BaseSpecPath at the new hook.
var scavOwned = map[string]bool{StatePath: true, IdentityPath: true, LockPath: true, ScavPath: true, BaseSpecPath: true}

// AgentStateKept reports whether the agent's own state file is on the machine.
// leave keeps it, since join did not write it.
func AgentStateKept(o Options) bool {
	o = o.withDefaults()
	info, err := os.Lstat(o.path(AgentStatePath))
	return err == nil && info.Mode().IsRegular()
}

// onlyAgentState reports whether dir holds the agent's state file and nothing
// else.
func onlyAgentState(dir string) bool {
	names, err := os.ReadDir(dir)
	return err == nil && len(names) == 1 && names[0].Name() == filepath.Base(AgentStatePath)
}
