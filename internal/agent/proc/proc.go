// Package proc maps host processes to containers using /proc.
package proc

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const idLen = 64

// ContainerOf returns the container ID of pid from its cgroup v2 path.
// ok is false when the process is not in a container, or has no v2 entry.
// A missing pid returns the raw read error, so os.IsNotExist holds.
func ContainerOf(procRoot string, pid int) (id string, ok bool, err error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", false, err
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		path, found := strings.CutPrefix(sc.Text(), "0::")
		if !found {
			continue
		}
		id, ok := containerID(path)
		return id, ok, nil
	}
	return "", false, sc.Err()
}

func containerID(cgroupPath string) (string, bool) {
	last := cgroupPath[strings.LastIndex(cgroupPath, "/")+1:]
	last = strings.TrimSuffix(last, ".scope")
	if i := strings.LastIndex(last, "-"); i >= 0 && strings.HasPrefix(last, "cri-containerd-") {
		last = last[i+1:]
	}
	if len(last) != idLen {
		return "", false
	}
	for _, c := range last {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return last, true
}

// StartTime returns field 22 of /proc/<pid>/stat, the start time in clock
// ticks since boot. Together with the pid it identifies a process, so a
// reused pid can be told apart.
func StartTime(procRoot string, pid int) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	// comm (field 2) may contain spaces and ")", so parse after the last ")".
	s := string(data)
	i := strings.LastIndex(s, ")")
	if i < 0 {
		return 0, fmt.Errorf("proc: malformed stat for pid %d", pid)
	}
	// Fields after comm start at field 3 (state), so field 22 is index 19.
	fields := strings.Fields(s[i+1:])
	if len(fields) < 20 {
		return 0, fmt.Errorf("proc: short stat for pid %d", pid)
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("proc: bad start time for pid %d: %w", pid, err)
	}
	return v, nil
}

// CgroupPath returns the cgroup v2 path of pid, the part after "0::" in
// /proc/<pid>/cgroup. It is an error if there is no such line.
func CgroupPath(procRoot string, pid int) (string, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(data)) {
		if path, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), "0::"); ok {
			return path, nil
		}
	}
	return "", fmt.Errorf("proc: no cgroup v2 entry for pid %d", pid)
}
