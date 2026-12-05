//go:build integration

// Package integration runs the real scav binary on a k3s node in Docker,
// with the fake-mirror GPU, and checks the agent's promises end to end.
// See README.md.
package integration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	nodeName     = "scav-it-node"
	defaultImage = "rancher/k3s:v1.37.3-k3s1"
	tenantNS     = "team-a"

	scavBin       = "/opt/scav/bin/scav"
	agentPIDFile  = "/run/scav/agent.pid"
	agentLog      = "/var/log/scav-agent.log"
	stateFile     = "/var/lib/scav/state.json"
	fakeExtraFile = "/run/scav/fake-extra"
	hookDelayFile = "/run/scav/hook-delay"
	k3sPIDFile    = "/run/scav-it-k3s.pid"
)

// agentArgs is how the harness runs the agent inside the node.
var agentArgs = []string{scavBin, "agent", "--gpu=fake-mirror",
	"--gpu-fake-extra=" + fakeExtraFile, "--nri=/var/run/nri/nri.sock"}

// nodeInit is PID 1 of the node. k3s's own init exits when the server
// does, which would take the containers with it, so a shell stands in:
// it moves itself out of the root cgroup as k3s init would, runs the
// server in the background, records its pid and reaps orphans.
const nodeInit = `mkdir -p /sys/fs/cgroup/init
for p in $(cat /sys/fs/cgroup/cgroup.procs); do echo $p > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null; done
sed -e 's/ / +/g' -e 's/^/+/' /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
/bin/k3s server "$@" &
echo $! > ` + k3sPIDFile + `
while :; do sleep 1; done`

// Node is the k3s node under test.
type Node struct {
	Name, Image string
	// dir holds the scav binary, base spec and drop-in for the mounts.
	dir    string
	images string
}

var node *Node

// setup builds scav, generates the base spec and starts the node. It
// returns a skip reason when the suite cannot run here.
func setup() (skip string, err error) {
	images := os.Getenv("SCAV_IT_IMAGES")
	if images == "" {
		return "SCAV_IT_IMAGES is not set; see test/integration/README.md", nil
	}
	for _, f := range []string{"k3s-airgap-images-amd64.tar.zst", "busybox.tar"} {
		if _, err := os.Stat(filepath.Join(images, f)); err != nil {
			return "", fmt.Errorf("SCAV_IT_IMAGES: %w", err)
		}
	}
	if err := exec.Command("docker", "version").Run(); err != nil {
		return "docker is not available: " + err.Error(), nil
	}
	images, err = filepath.Abs(images)
	if err != nil {
		return "", err
	}
	image := os.Getenv("SCAV_IT_K3S_IMAGE")
	if image == "" {
		image = defaultImage
	}
	n := &Node{Name: nodeName, Image: image, images: images}
	if n.dir, err = os.MkdirTemp("", "scav-it-"); err != nil {
		return "", err
	}
	// Docker mounts it as the node's root, so others need to read it.
	if err := os.Chmod(n.dir, 0o755); err != nil {
		return "", err
	}
	root := repoRoot()
	logf("building scav without cgo")
	build := exec.Command("go", "build", "-o", filepath.Join(n.dir, "bin", "scav"), "./cmd/scav")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build scav: %v\n%s", err, out)
	}
	logf("generating the base spec from %s", image)
	gen := exec.Command(filepath.Join(root, "deploy/k3s/gen-base-spec.sh"), filepath.Join(n.dir, "base-spec.json"),
		"docker", "run", "--rm", "--entrypoint", "ctr", image)
	if out, err := gen.CombinedOutput(); err != nil {
		return "", fmt.Errorf("gen-base-spec: %v\n%s", err, out)
	}
	dropIn, err := os.ReadFile(filepath.Join(root, "deploy/k3s/scav-gate.toml"))
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(n.dir, "scav-gate.toml"), dropIn, 0o644); err != nil {
		return "", err
	}
	node = n
	return "", n.start()
}

func teardown() {
	if node == nil {
		return
	}
	if os.Getenv("SCAV_IT_KEEP") != "" {
		logf("SCAV_IT_KEEP set, leaving %s running; files in %s", node.Name, node.dir)
		return
	}
	_ = exec.Command("docker", "rm", "-f", node.Name).Run()
	os.RemoveAll(node.dir)
}

func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s harness: %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
}

func (n *Node) start() error {
	_ = exec.Command("docker", "rm", "-f", n.Name).Run()
	args := []string{"run", "-d", "--name", n.Name, "--privileged",
		"--tmpfs", "/run", "--tmpfs", "/var/run",
		"-v", filepath.Join(n.dir, "bin") + ":/opt/scav/bin:ro",
		"-v", filepath.Join(n.dir, "base-spec.json") + ":/etc/scav/base-spec.json:ro",
		"-v", filepath.Join(n.dir, "scav-gate.toml") + ":/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/scav-gate.toml:ro",
		"-v", n.images + ":/var/lib/rancher/k3s/agent/images:ro",
		"--entrypoint", "/bin/sh", n.Image, "-c", nodeInit, "sh",
		"--disable", "traefik", "--disable", "metrics-server", "--disable", "servicelb"}
	logf("starting node %s", n.Name)
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("docker run: %v\n%s", err, out)
	}
	if err := n.waitReady(); err != nil {
		return err
	}
	if _, err := Kubectl("create", "namespace", tenantNS); err != nil {
		return err
	}
	return nil
}

// waitReady waits for the node Ready, coredns running and busybox imported.
func (n *Node) waitReady() error {
	steps := []struct {
		what string
		ok   func() bool
	}{
		{"node Ready", func() bool {
			out, err := Kubectl("get", "nodes", "--no-headers")
			return err == nil && strings.Contains(out, " Ready")
		}},
		{"coredns running", func() bool {
			out, err := Kubectl("-n", "kube-system", "get", "pods", "-l", "k8s-app=kube-dns", "--no-headers")
			return err == nil && strings.Contains(out, "Running")
		}},
		{"busybox imported", func() bool {
			out, err := NodeExec("crictl", "images", "-q", "docker.io/library/busybox:1.37")
			return err == nil && strings.TrimSpace(out) != ""
		}},
	}
	for _, s := range steps {
		if err := waitFor(3*time.Minute, 500*time.Millisecond, s.ok); err != nil {
			return fmt.Errorf("waiting for %s: %w", s.what, err)
		}
	}
	logf("node ready")
	return nil
}

// errTimeout is what waitFor returns when ok never held.
var errTimeout = errors.New("timed out")

func waitFor(timeout, every time.Duration, ok func() bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if ok() {
			return nil
		}
		if time.Now().After(deadline) {
			return errTimeout
		}
		time.Sleep(every)
	}
}

func run(stdin io.Reader, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = stdin
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// NodeExec runs a command inside the node as root.
func NodeExec(args ...string) (string, error) {
	return run(nil, "docker", append([]string{"exec", node.Name}, args...)...)
}

// NodeSh runs a shell script inside the node.
func NodeSh(script string) (string, error) {
	return NodeExec("sh", "-c", script)
}

// Kubectl runs kubectl inside the node.
func Kubectl(args ...string) (string, error) {
	return NodeExec(append([]string{"kubectl"}, args...)...)
}

// KubectlApply applies a manifest.
func KubectlApply(manifest string) error {
	_, err := run(strings.NewReader(manifest), "docker", "exec", "-i", node.Name, "kubectl", "apply", "-f", "-")
	return err
}

// Scav runs the scav CLI inside the node as root, on the default owner
// socket.
func Scav(args ...string) (string, error) {
	return NodeExec(append([]string{scavBin}, args...)...)
}

// Status is the parsed output of scav status.
type Status struct {
	Phase string
	Holds []string
}

// ScavStatus runs scav status.
func ScavStatus() (Status, error) {
	out, err := Scav("status")
	if err != nil {
		return Status{}, err
	}
	var st Status
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "phase: "); ok {
			st.Phase = v
		}
		if v, ok := strings.CutPrefix(l, "holds: "); ok && v != "none" {
			st.Holds = strings.Split(v, ", ")
		}
	}
	return st, nil
}

// StartAgent starts the agent in the background and waits until it answers.
func StartAgent() error {
	cmd := fmt.Sprintf("mkdir -p /run/scav; echo $$ > %s; exec %s >> %s 2>&1",
		agentPIDFile, strings.Join(agentArgs, " "), agentLog)
	if _, err := NodeExec("sh", "-c", "mkdir -p /run/scav"); err != nil {
		return err
	}
	if _, err := run(nil, "docker", "exec", "-d", node.Name, "sh", "-c", cmd); err != nil {
		return err
	}
	if err := waitFor(30*time.Second, 200*time.Millisecond, func() bool {
		_, err := Scav("status")
		return err == nil
	}); err != nil {
		tail, _ := NodeExec("tail", "-n", "20", agentLog)
		return fmt.Errorf("agent did not answer: %w\n%s", err, tail)
	}
	return nil
}

// StopAgent kills the agent by its pid, never by name: the hook is the same
// binary. It is a crash, not a clean stop.
func StopAgent() error {
	_, err := NodeSh(fmt.Sprintf(`p=$(cat %[1]s 2>/dev/null) || exit 0
kill -9 "$p" 2>/dev/null
while [ -d /proc/"$p" ] && ! grep -q '^State:.*Z' /proc/"$p"/status 2>/dev/null; do sleep 0.05; done
rm -f %[1]s`, agentPIDFile))
	return err
}

// RestartAgent kills the agent and starts it again.
func RestartAgent() error {
	if err := StopAgent(); err != nil {
		return err
	}
	return StartAgent()
}

// Release puts the agent back to lending for the next test: it stops the
// agent, clears the fake GPU's extra processes, the hook delay and the
// state file, and starts the agent. scav release would start a 10 minute
// cooldown; a missing state file starts the agent lending.
func Release() error {
	if err := StopAgent(); err != nil {
		return err
	}
	if _, err := NodeExec("rm", "-f", stateFile, fakeExtraFile, hookDelayFile); err != nil {
		return err
	}
	if err := StartAgent(); err != nil {
		return err
	}
	return waitFor(10*time.Second, 200*time.Millisecond, func() bool {
		st, err := ScavStatus()
		return err == nil && st.Phase == "lending"
	})
}

// FakeExtra writes the fake GPU's extra processes, "pid usedBytes compute"
// per line. No lines removes the file.
func FakeExtra(lines ...string) error {
	if len(lines) == 0 {
		_, err := NodeExec("rm", "-f", fakeExtraFile)
		return err
	}
	return writeNodeFile(fakeExtraFile, strings.Join(lines, "\n")+"\n")
}

// HookDelay makes every admitted start wait d in the hook. Zero removes it.
func HookDelay(d time.Duration) error {
	if d == 0 {
		_, err := NodeExec("rm", "-f", hookDelayFile)
		return err
	}
	return writeNodeFile(hookDelayFile, d.String()+"\n")
}

func writeNodeFile(path, content string) error {
	_, err := run(strings.NewReader(content), "docker", "exec", "-i", node.Name, "sh", "-c",
		fmt.Sprintf("mkdir -p %s && cat > %s.tmp && mv %s.tmp %s", filepath.Dir(path), path, path, path))
	return err
}

// LogMark writes a marker line to the agent log and returns it.
func LogMark(name string) (string, error) {
	mark := fmt.Sprintf("=== %s %d ===", name, time.Now().UnixNano())
	_, err := NodeSh(fmt.Sprintf("echo '%s' >> %s", mark, agentLog))
	return mark, err
}

// AgentLogSince returns the agent log after mark.
func AgentLogSince(mark string) string {
	out, err := NodeExec("cat", agentLog)
	if err != nil {
		return ""
	}
	if i := strings.LastIndex(out, mark); i >= 0 {
		return out[i+len(mark):]
	}
	return ""
}

// StartHostProcess starts a long running process in the node, outside any
// container, and returns its pid.
func StartHostProcess() (int, error) {
	f := fmt.Sprintf("/run/scav-it-host-%d.pid", time.Now().UnixNano())
	if _, err := run(nil, "docker", "exec", "-d", node.Name, "sh", "-c",
		fmt.Sprintf("echo $$ > %s; exec sleep 300", f)); err != nil {
		return 0, err
	}
	var pid int
	err := waitFor(5*time.Second, 50*time.Millisecond, func() bool {
		out, err := NodeExec("cat", f)
		if err != nil {
			return false
		}
		pid, err = strconv.Atoi(strings.TrimSpace(out))
		return err == nil
	})
	return pid, err
}

// KillNodePID kills a pid inside the node.
func KillNodePID(pid int) error {
	_, err := NodeSh(fmt.Sprintf("kill -9 %d 2>/dev/null; true", pid))
	return err
}

// PIDGone reports whether pid has exited inside the node (gone or a zombie).
func PIDGone(pid int) bool {
	out, err := NodeSh(fmt.Sprintf("grep '^State:' /proc/%d/status 2>/dev/null || echo gone", pid))
	if err != nil {
		return false
	}
	return strings.Contains(out, "gone") || strings.Contains(out, "Z")
}

// KillK3s kills the k3s server, which runs the API server and kubelet and
// is the parent of containerd. Container shims and tenants live on.
func KillK3s() error {
	_, err := NodeSh(fmt.Sprintf("kill -9 $(cat %s)", k3sPIDFile))
	return err
}

// KillContainerd kills containerd by pid: the process named exactly
// containerd, never its shims, which hold the tenants.
func KillContainerd() error {
	_, err := NodeSh(`for p in /proc/[0-9]*; do
  [ "$(cat $p/comm 2>/dev/null)" = containerd ] && kill -9 "${p#/proc/}"
done; true`)
	return err
}

// waitContainerdDown waits until crictl gets no answer.
func waitContainerdDown(timeout time.Duration) error {
	return waitFor(timeout, 200*time.Millisecond, func() bool {
		_, err := NodeExec("crictl", "--timeout", "1s", "ps")
		return err != nil
	})
}

// RestartNode reboots the node: docker restart with no grace, then waits
// until the node is Ready. The agent is not started.
func RestartNode() error {
	logf("restarting node")
	if out, err := exec.Command("docker", "restart", "-t", "0", node.Name).CombinedOutput(); err != nil {
		return fmt.Errorf("docker restart: %v\n%s", err, out)
	}
	return node.waitReady()
}

// Pod creates a busybox pod in the tenant namespace that ignores TERM.
// extra is appended to the pod spec, indented as its fields.
func Pod(name, restartPolicy, extra string) error {
	manifest := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: %s}
spec:
  restartPolicy: %s
  terminationGracePeriodSeconds: 30
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap '' TERM; while true; do sleep 1; done"]
%s`, name, tenantNS, restartPolicy, extra)
	// The namespace's default service account can lag its creation.
	var err error
	for range 20 {
		if err = KubectlApply(manifest); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

// CleanNamespace deletes every tenant pod and waits until no tenant
// container runs.
func CleanNamespace() error {
	if _, err := Kubectl("-n", tenantNS, "delete", "pod", "--all", "--grace-period=0", "--force", "--wait=false"); err != nil {
		return err
	}
	if err := waitFor(2*time.Minute, 500*time.Millisecond, func() bool {
		out, err := Kubectl("-n", tenantNS, "get", "pods", "-o", "name")
		return err == nil && !strings.Contains(out, "pod/")
	}); err != nil {
		return fmt.Errorf("pods not deleted: %w", err)
	}
	return waitFor(time.Minute, 500*time.Millisecond, func() bool {
		cs, err := RunningTenants()
		return err == nil && len(cs) == 0
	})
}

// Container is a tenant container as containerd sees it.
type Container struct {
	ID, Name, Pod string
}

// RunningTenants lists running tenant containers, straight from containerd.
func RunningTenants() ([]Container, error) {
	out, err := NodeExec("crictl", "ps", "--state", "running", "-o", "json",
		"--label", "io.kubernetes.pod.namespace="+tenantNS)
	if err != nil {
		return nil, err
	}
	var v struct {
		Containers []struct {
			ID       string `json:"id"`
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Labels map[string]string `json:"labels"`
		} `json:"containers"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return nil, fmt.Errorf("crictl ps: %w", err)
	}
	var cs []Container
	for _, c := range v.Containers {
		cs = append(cs, Container{ID: c.ID, Name: c.Metadata.Name, Pod: c.Labels["io.kubernetes.pod.name"]})
	}
	return cs, nil
}

// WaitRunning waits until n tenant containers run and returns them.
func WaitRunning(n int, timeout time.Duration) ([]Container, error) {
	var cs []Container
	err := waitFor(timeout, 200*time.Millisecond, func() bool {
		var err error
		cs, err = RunningTenants()
		return err == nil && len(cs) == n
	})
	if err != nil {
		return cs, fmt.Errorf("waiting for %d running tenant containers, have %v: %w", n, cs, err)
	}
	return cs, nil
}

// ContainerPID is the host (node) pid of a container's init process.
func ContainerPID(id string) (int, error) {
	out, err := NodeExec("crictl", "inspect", "-o", "json", id)
	if err != nil {
		return 0, err
	}
	var v struct {
		Info struct {
			PID int `json:"pid"`
		} `json:"info"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return 0, err
	}
	if v.Info.PID == 0 {
		return 0, fmt.Errorf("no pid for %s", id)
	}
	return v.Info.PID, nil
}

// StartedAfter lists tenant containers that containerd started after t, as
// "id name startedAt state". If containerd cannot be asked, the error is
// the one entry, so a caller expecting none fails.
func StartedAfter(t time.Time) []string {
	ids, err := NodeExec("crictl", "ps", "-a", "-q", "--label", "io.kubernetes.pod.namespace="+tenantNS)
	if err != nil {
		return []string{"cannot list containers: " + err.Error()}
	}
	fields := strings.Fields(ids)
	if len(fields) == 0 {
		return nil
	}
	// One at a time: kubelet removes failed containers as it retries, and
	// one gone between the list and the inspect is no start.
	var statuses []inspectStatus
	for _, id := range fields {
		out, err := NodeExec("crictl", "inspect", "-o", "json", id)
		if err != nil {
			if strings.Contains(err.Error(), "NotFound") {
				continue
			}
			return []string{"cannot inspect container: " + err.Error()}
		}
		st, err := parseInspect(out)
		if err != nil {
			return []string{"cannot parse crictl inspect: " + err.Error()}
		}
		statuses = append(statuses, st...)
	}
	var late []string
	for _, s := range statuses {
		if s.StartedAt.After(t) {
			late = append(late, fmt.Sprintf("%.12s %s %s %s", s.ID, s.Metadata.Name, s.StartedAt.Format(time.RFC3339Nano), s.State))
		}
	}
	return late
}

type inspectStatus struct {
	ID       string `json:"id"`
	State    string `json:"state"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	StartedAt time.Time `json:"startedAt"`
}

// parseInspect reads crictl inspect output: one JSON object per container,
// or an array of them.
func parseInspect(out string) ([]inspectStatus, error) {
	dec := json.NewDecoder(strings.NewReader(out))
	var res []inspectStatus
	add := func(raw json.RawMessage) error {
		var v struct {
			Status inspectStatus `json:"status"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		res = append(res, v.Status)
		return nil
	}
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err == io.EOF {
			return res, nil
		} else if err != nil {
			return nil, err
		}
		if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '[' {
			var arr []json.RawMessage
			if err := json.Unmarshal(raw, &arr); err != nil {
				return nil, err
			}
			for _, r := range arr {
				if err := add(r); err != nil {
					return nil, err
				}
			}
			continue
		}
		if err := add(raw); err != nil {
			return nil, err
		}
	}
}

// Refusals counts kubelet events on pod that carry the hook's refusal.
func Refusals(pod string) (int, error) {
	out, err := Kubectl("-n", tenantNS, "get", "events", "--field-selector", "involvedObject.name="+pod, "-o", "json")
	if err != nil {
		return 0, err
	}
	var v struct {
		Items []struct {
			Message string `json:"message"`
			Count   int    `json:"count"`
			Series  *struct {
				Count int `json:"count"`
			} `json:"series"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return 0, err
	}
	n := 0
	for _, e := range v.Items {
		if !strings.Contains(e.Message, "scav gate") {
			continue
		}
		c := max(e.Count, 1)
		if e.Series != nil {
			c = max(c, e.Series.Count)
		}
		n += c
	}
	return n, nil
}

// percentile of sorted durations, nearest rank.
func percentile(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := slices.Clone(d)
	slices.Sort(s)
	i := int(p*float64(len(s))+0.999999) - 1
	return s[min(max(i, 0), len(s)-1)]
}
