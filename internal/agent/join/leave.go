package join

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
)

// ErrNotJoined means there is nothing for leave to do.
var ErrNotJoined = errors.New("this machine has not joined")

// Leave tells the server this install is leaving, then removes what
// install.json lists, newest first, and join.json and the key last. A file that
// changed since join wrote it is left in place and returned. It refuses while
// the agent runs. When the server cannot be told it warns and goes on: an admin
// can retire the install from the portal.
func Leave(ctx context.Context, o Options) (kept []string, err error) {
	o = o.withDefaults()
	m, err := LoadManifest(o.path(ManifestPath))
	if errors.Is(err, os.ErrNotExist) {
		if _, serr := os.Lstat(o.path(StatePath)); serr == nil {
			return nil, fmt.Errorf("%s is there but %s is not, so scav cannot tell what join wrote", StatePath, ManifestPath)
		}
		return nil, ErrNotJoined
	}
	if err != nil {
		return nil, fmt.Errorf("%w, nothing removed", err)
	}
	if agentRunning(o.path(o.OwnerSocket)) {
		return nil, errors.New("the scav agent is running, stop it first")
	}

	tellServer(ctx, o)

	l := &leaver{o: o, m: m}
	return l.run()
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
		fmt.Fprintln(o.Stderr, "the last join did not finish, so the server was not told. Retire any pending install of this machine from the portal")
		return
	}
	if err != nil {
		fmt.Fprintf(o.Stderr, "could not tell the server: %v. Retire this machine from the portal\n", err)
		return
	}
	if err := sendLeave(ctx, o, st); err != nil {
		fmt.Fprintf(o.Stderr, "could not tell the server: %v. Retire %s from the portal\n", err, st.NodeName)
	}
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
	last := map[string]bool{StatePath: true, IdentityPath: true}
	holdsManifest := func(p string) bool { return strings.HasPrefix(ManifestPath, p+"/") }

	passes := []func(Entry) bool{
		func(e Entry) bool { return e.Kind != KindDir && !last[e.Path] },
		func(e Entry) bool { return e.Kind != KindDir && last[e.Path] },
		func(e Entry) bool { return e.Kind == KindDir && !holdsManifest(e.Path) },
	}
	for _, pass := range passes {
		if err := l.pass(pass); err != nil {
			return l.kept, err
		}
	}
	var rest []Entry
	for _, e := range l.m.Entries {
		if e.Kind == KindDir && holdsManifest(e.Path) {
			rest = append(rest, e)
		} else {
			// Every other entry was handled above.
			return l.kept, fmt.Errorf("install.json still lists %s", e.Path)
		}
	}
	if err := os.Remove(l.o.path(ManifestPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return l.kept, err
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
				// directory.
				fmt.Fprintf(l.o.Stderr, "kept %s, it is not empty\n", e.Path)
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
