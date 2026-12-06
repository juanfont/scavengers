package join

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/juanfont/scavengers/internal/agent/proc"
	"github.com/juanfont/scavengers/internal/agent/runtime"
)

// ErrBorrowedRunning means leave could not show that every borrowed process
// is gone, so it removed nothing.
var ErrBorrowedRunning = errors.New("borrowed containers still running")

// kubepodsCgroups are the cgroups the kubelet puts every pod in: kubepods
// with the cgroupfs driver, kubepods.slice with systemd's.
var kubepodsCgroups = []string{"kubepods", "kubepods.slice"}

// killBorrowed kills every process in the pods' cgroups with cgroup.kill and
// waits until the cgroups are empty. Then, with a GPU backend, it checks that
// no process on the card is in them. Stopping the agent stops k3s, but runc's
// shims and the containers they run stay, so this is what takes the borrowed
// processes off the machine. Anything it cannot show gone returns
// ErrBorrowedRunning.
func killBorrowed(o Options) error {
	root := o.path(o.CgroupRoot)
	var live []string
	var killErrs []string
	busy := false
	for _, k := range kubepodsCgroups {
		dir := filepath.Join(root, k)
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return fmt.Errorf("%w, %v", ErrBorrowedRunning, err)
		}
		live = append(live, k)
		if p, err := populated(dir); err == nil && p {
			busy = true
		}
		if err := runtime.KillCgroup(root, k); err != nil {
			killErrs = append(killErrs, fmt.Sprintf("killing %s: %v", k, err))
		}
	}

	deadline := time.Now().Add(o.KillWait)
	for {
		var left []string
		for _, k := range live {
			p, err := populated(filepath.Join(root, k))
			if err != nil {
				left = append(left, fmt.Sprintf("cannot read %s: %v", k, err))
			} else if p {
				left = append(left, k+" still has processes")
			}
		}
		if len(left) == 0 {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w, %s", ErrBorrowedRunning, strings.Join(append(left, killErrs...), ", "))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if busy {
		fmt.Fprintln(o.Stderr, "killed the borrowed containers still running")
	}

	if o.GPU == nil {
		if len(live) == 0 {
			// No pod ever ran here, so none can be on the card.
			return nil
		}
		why := o.NoGPU
		if why == "" {
			why = "no GPU backend"
		}
		fmt.Fprintf(o.Stderr, "GPU not checked, %s. The pods' cgroups are empty\n", why)
		return nil
	}
	return checkGPU(o)
}

// checkGPU refuses while any process on the card is in a pod's cgroup, or
// when it cannot tell.
func checkGPU(o Options) error {
	devs, err := o.GPU.Devices()
	if err != nil {
		return fmt.Errorf("%w, cannot read the GPU: %v", ErrBorrowedRunning, err)
	}
	procRoot := o.path(o.ProcRoot)
	for _, d := range devs {
		ps, err := o.GPU.Processes(d.UUID)
		if err != nil {
			return fmt.Errorf("%w, cannot read the processes on %s: %v", ErrBorrowedRunning, d.UUID, err)
		}
		for _, p := range ps {
			cg, err := proc.CgroupPath(procRoot, p.PID)
			if errors.Is(err, os.ErrNotExist) {
				// Gone since the GPU listed it.
				continue
			}
			if err != nil {
				return fmt.Errorf("%w, cannot tell whose process %d on %s is: %v", ErrBorrowedRunning, p.PID, d.UUID, err)
			}
			if inKubepods(cg) {
				return fmt.Errorf("%w, process %d on %s is in %s", ErrBorrowedRunning, p.PID, d.UUID, cg)
			}
		}
	}
	return nil
}

func inKubepods(cgroup string) bool {
	for _, k := range kubepodsCgroups {
		if cgroup == "/"+k || strings.HasPrefix(cgroup, "/"+k+"/") {
			return true
		}
	}
	return false
}

// populated reads the populated field of a cgroup's cgroup.events, which
// counts every cgroup below it too.
func populated(dir string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, "cgroup.events"))
	if err != nil {
		return false, err
	}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "populated "); ok {
			return v != "0", nil
		}
	}
	return false, errors.New("cgroup.events has no populated field")
}
