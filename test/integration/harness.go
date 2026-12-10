//go:build integration

// Package integration runs the real scav binary on a k3s node in Docker,
// with the fake-mirror GPU, and checks the agent's promises end to end.
// See README.md.
package integration

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/juanfont/scavengers/internal/update"
)

const (
	nodeName     = "scav-it-node"
	defaultImage = "rancher/k3s:v1.37.3-k3s1"
	tenantNS     = "team-a"

	// oldVersion is the scav the machines run, newVersion the one
	// scav-server is and carries, in releaseName next to the binaries.
	oldVersion  = "v0.0.1"
	newVersion  = "v0.0.2"
	releaseName = "scav-release"

	scavBin       = "/opt/scav/bin/scav"
	hookBin       = "/opt/scav/bin/scav-hook"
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
	dir string
	src imageSource
}

var (
	node *Node
	// suite is what setup prepared for both the node and the server tests.
	suite struct {
		src        imageSource
		image, dir string
	}
	nodeOnce sync.Once
	nodeErr  error
)

// setup builds scav and scav-server and checks what the tests need. The node
// and the server topology start on first use. It returns a skip reason when
// the suite cannot run here.
func setup() (skip string, err error) {
	if err := exec.Command("docker", "version").Run(); err != nil {
		return "docker is not available: " + err.Error(), nil
	}
	is, err := chooseImageSource(os.Getenv("SCAV_IT_IMAGES"), fileExists)
	if err != nil {
		return "", err
	}
	if !is.pull() {
		if is.dir, err = filepath.Abs(is.dir); err != nil {
			return "", err
		}
		logf("images from %s", is.dir)
	} else {
		logf("SCAV_IT_IMAGES is not set, the nodes pull their images")
	}
	suite.src = is
	suite.image = os.Getenv("SCAV_IT_K3S_IMAGE")
	if suite.image == "" {
		suite.image = defaultImage
	}
	if suite.dir, err = os.MkdirTemp("", "scav-it-"); err != nil {
		return "", err
	}
	// Docker mounts parts of it in the containers, so others need to read it.
	if err := os.Chmod(suite.dir, 0o755); err != nil {
		return "", err
	}
	root := repoRoot()
	// scav-server carries a newer scav than the machines run, for
	// TestAgentUpdates: releaseName, signed with a key made for this run.
	for _, b := range []struct{ cmd, out, version string }{
		{"scav", "scav", oldVersion},
		{"scav-hook", "scav-hook", oldVersion},
		{"scav-server", "scav-server", newVersion},
		{"scav", releaseName, newVersion},
	} {
		logf("building %s %s without cgo", b.out, b.version)
		build := exec.Command("go", "build", "-ldflags", "-X github.com/juanfont/scavengers/internal/version.Version="+b.version,
			"-o", filepath.Join(suite.dir, "bin", b.out), "./cmd/"+b.cmd)
		build.Dir = root
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			return "", fmt.Errorf("build %s: %v\n%s", b.out, err, out)
		}
	}
	if err := signRelease(filepath.Join(suite.dir, "bin")); err != nil {
		return "", err
	}
	src := filepath.Join(suite.dir, "unixget-src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(unixGet), 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module unixget\n\ngo 1.24\n"), 0o644); err != nil {
		return "", err
	}
	build := exec.Command("go", "build", "-o", filepath.Join(suite.dir, "bin", "unixget"), ".")
	build.Dir = src
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOFLAGS=")
	if out, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build unixget: %v\n%s", err, out)
	}
	for _, cmd := range []string{"fakeidp", "keycheck"} {
		logf("building %s without cgo", cmd)
		build = exec.Command("go", "build", "-o", filepath.Join(suite.dir, "bin", cmd), "./test/integration/"+cmd)
		build.Dir = root
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			return "", fmt.Errorf("build %s: %v\n%s", cmd, err, out)
		}
	}
	return "", nil
}

// signRelease makes an ML-DSA-87 key for this run, writes its public half to
// dir/release.pub and signs dir/releaseName into releaseName.sig, as a
// release is signed.
func signRelease(dir string) error {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(dir, releaseName))
	if err != nil {
		return err
	}
	sig, err := k.Sign(nil, data, &mldsa.Options{Context: update.Context})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, releaseName+".sig"), []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "release.pub"), []byte(base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())+"\n"), 0o644)
}

// startNode prepares and starts the agent tests' node, once.
func startNode() error {
	nodeOnce.Do(func() {
		n := &Node{Name: nodeName, Image: suite.image, src: suite.src, dir: suite.dir}
		root := repoRoot()
		logf("generating the base spec from %s", n.Image)
		gen := exec.Command(filepath.Join(root, "deploy/k3s/gen-base-spec.sh"), filepath.Join(n.dir, "base-spec.json"),
			"docker", "run", "--rm", "--entrypoint", "ctr", n.Image)
		gen.Env = append(os.Environ(), "HOOK_BIN="+hookBin)
		if out, err := gen.CombinedOutput(); err != nil {
			nodeErr = fmt.Errorf("gen-base-spec: %v\n%s", err, out)
			return
		}
		dropIn, err := os.ReadFile(filepath.Join(root, "deploy/k3s/scav-gate.toml"))
		if err != nil {
			nodeErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(n.dir, "scav-gate.toml"), dropIn, 0o644); err != nil {
			nodeErr = err
			return
		}
		node = n
		nodeErr = n.start()
	})
	return nodeErr
}

func teardown() {
	teardownServer()
	if suite.dir == "" {
		return
	}
	if os.Getenv("SCAV_IT_KEEP") != "" {
		logf("SCAV_IT_KEEP set, leaving the containers running; files in %s", suite.dir)
		return
	}
	if node != nil {
		_ = exec.Command("docker", "rm", "-f", node.Name).Run()
	}
	os.RemoveAll(suite.dir)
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
	}
	args = append(args, n.src.mount()...)
	args = append(args, "--entrypoint", "/bin/sh", n.Image, "-c", nodeInit, "sh",
		"--disable", "traefik", "--disable", "metrics-server", "--disable", "servicelb")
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
			if err == nil && strings.TrimSpace(out) != "" {
				return true
			}
			if err == nil && n.src.pull() {
				// No air-gap tarball to import, so pull it. A failure retries.
				_, _ = NodeExec("crictl", "pull", "docker.io/library/busybox:1.37")
			}
			return false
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
func StartedAfter(t time.Time) []string { return startedAfter(NodeExec, t) }

// startedAfter is StartedAfter on the machine that run reaches.
func startedAfter(run func(args ...string) (string, error), t time.Time) []string {
	ids, err := run("crictl", "ps", "-a", "-q", "--label", "io.kubernetes.pod.namespace="+tenantNS)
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
		out, err := run("crictl", "inspect", "-o", "json", id)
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

// The server topology: scav-server on a k3s server, and a machine that joins
// it with scav join while running its own Tailscale on another tailnet.
//
//	scav-it-srv        scav-server serve in managed mode, which runs k3s
//	scav-it-oidc       the fake identity provider, test/integration/fakeidp,
//	                   on scav-it-wan
//	scav-it-client     a user's machine with kubectl and scav, on scav-it-wan,
//	                   started by the admission tests
//	scav-it-agent      k3s image, the donor's kernel tailscaled, scav join
//	                   and scav agent, which runs the k3s agent
//	scav-it-donorhs    the donor's own Headscale, stock binary
//	scav-it-donorpeer  a peer on the donor's tailnet with an HTTP server
//	scav-it-probe      busybox on scav-it-wan with no fence, started by
//	                   TestAPIServerOffTheNetwork
//
// scav-it-srv and scav-it-agent share scav-it-wan. The agent and the donor's
// containers share scav-it-donor. The agent drops all TCP to the server's
// address except the portal and Headscale's two ports, so the API server is
// reached only through Scav's tailnet. UDP stays open for WireGuard, STUN
// and DERP's STUN. The server's own firewall, which keeps 6443
// off the network, is checked from scav-it-probe.
const (
	srvName       = "scav-it-srv"
	oidcName      = "scav-it-oidc"
	agentName     = "scav-it-agent"
	donorHSName   = "scav-it-donorhs"
	donorPeerName = "scav-it-donorpeer"
	probeName     = "scav-it-probe"
	clientName    = "scav-it-client"
	wanNet        = "scav-it-wan"
	donorNet      = "scav-it-donor"

	portalPort = 8443
	// controlPort is Headscale's plain HTTP control port, and derpPort the
	// self-signed TLS port that HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR
	// opens for DERP. Production serves both on one TLS port.
	controlPort = 8080
	derpPort    = 8444
	oidcPort    = 9999

	// serverPodCIDR is the server node's own pod range. The server hands
	// agents /24s from 10.40.0.0/13 and kube-controller-manager allocates
	// none, so the server node takes a fixed range outside that pool.
	serverPodCIDR = "10.39.255.0/24"

	serverLog = "/var/log/scav-server.log"
	// serverPIDFile holds scav-server's PID, for RestartServer.
	serverPIDFile = "/run/scav-server.pid"
	// srvK3sLog is where managed mode writes k3s's output, in data_dir.
	srvK3sLog    = "/var/lib/scav-server/k3s.log"
	serverConfig = "/etc/scav-server/config.yml"
	serverBin    = "/opt/scav/bin/scav-server"
	// serverRelease is the scav scav-server serves agents, with its .sig.
	serverRelease = "/opt/scav/bin/" + releaseName
	donorTSLog    = "/var/log/donor-ts.log"
	caPath        = "/ca.pem"
	// donorCAPath is the donor tailnet's CA, trusted only by the donor's
	// own tailscaled.
	donorCAPath  = "/donor-ca.pem"
	machineClass = "rtx4090-24g"
	machineOwner = "owner@example.com"
)

// joinedAgentArgs is how the harness runs the agent on the joined machine.
// Updates are checked against the key the harness signed the release with.
var joinedAgentArgs = []string{scavBin, "agent", "--gpu=fake-mirror",
	"--gpu-fake-extra=" + fakeExtraFile, "--nri=/var/run/nri/nri.sock", "--k3s=/bin/k3s",
	"--release-pub=/opt/scav/bin/release.pub"}

// cgroupInit moves PID 1's shell out of the root cgroup, as k3s's own init
// would, so containers can get their own.
const cgroupInit = `mkdir -p /sys/fs/cgroup/init
for p in $(cat /sys/fs/cgroup/cgroup.procs); do echo $p > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null; done
sed -e 's/ / +/g' -e 's/^/+/' /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
`

// srvInit is PID 1 of the server. scav-server serve sets up the host and
// runs k3s itself, in managed mode.
const srvInit = cgroupInit + `while :; do sleep 1; done`

// agentInit is PID 1 of the joining machine: the fence to the server, then
// the donor's own kernel tailscaled. k3s runs only once scav agent starts it.
// The fence is in the raw table, ahead of every chain k3s and tailscaled add.
var agentInit = cgroupInit + fmt.Sprintf(`for p in %d %d %d; do iptables -t raw -A OUTPUT -d "$SRV_IP" -p tcp --dport $p -j ACCEPT; done
iptables -t raw -A OUTPUT -d "$SRV_IP" -p tcp -j DROP
mkdir -p /var/lib/donor-ts /var/run/tailscale
SSL_CERT_FILE=`+donorCAPath+` /opt/net/tailscaled --state=/var/lib/donor-ts/state > %s 2>&1 &
while :; do sleep 1; done`, portalPort, controlPort, derpPort, donorTSLog)

// donorHeadscale is the donor's Headscale config. It serves TLS with its own
// test CA and runs the embedded DERP server. Without a reachable DERP region
// tailscaled's netcheck fails, it rebinds every 3 s and drops the direct path
// it just found, which made the donor tailnet take from 17 s to over 2 min.
const donorHeadscale = `server_url: https://` + donorHSName + `:8080
listen_addr: 0.0.0.0:8080
tls_cert_path: /etc/headscale/server.pem
tls_key_path: /etc/headscale/server.key
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: donor
    region_name: donor
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: /var/lib/headscale/derp_server_private.key
    automatically_add_embedded_derp_region: true
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: false
  override_local_dns: false
  nameservers:
    global: []
unix_socket: /var/run/headscale/headscale.sock
unix_socket_permission: "0770"
log:
  level: info
`

// unixGet is a helper the harness builds for the server: it sends a GET over
// a unix socket and prints the body. The server image has nothing that can.
const unixGet = `package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
)

func main() {
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", os.Args[1])
	}}}
	resp, err := c.Get("http://local" + os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	io.Copy(os.Stdout, resp.Body)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, resp.Status)
		os.Exit(1)
	}
}
`

// Topology is the running server topology.
type Topology struct {
	dir                string
	srvIP, peerIP      string
	machineID, token   string
	bootstrapSecret    string
	nodeName           string
	stage              map[string]bool
	tailscaleSnapshots []string
}

var (
	topo     *Topology
	topoOnce sync.Once
	topoErr  error
	topoSkip string
)

// startTopology starts the server topology once. It needs a directory with
// stock headscale, tailscale and tailscaled for the donor's own tailnet:
// SCAV_IT_NETBIN, or netbin in the images directory.
func startTopology() (skip string, err error) {
	topoOnce.Do(func() {
		netbin, skip := chooseNetbin(os.Getenv("SCAV_IT_NETBIN"), suite.src, fileExists)
		if skip != "" {
			topoSkip = skip
			return
		}
		for _, f := range netbinFiles {
			if _, err := os.Stat(filepath.Join(netbin, f)); err != nil {
				topoErr = fmt.Errorf("SCAV_IT_NETBIN: %w", err)
				return
			}
		}
		netbin, err := filepath.Abs(netbin)
		if err == nil {
			netbin, err = filepath.EvalSymlinks(netbin)
		}
		if err != nil {
			topoErr = err
			return
		}
		t := &Topology{dir: filepath.Join(suite.dir, "srv"), stage: map[string]bool{}}
		topo = t
		topoErr = t.start(netbin)
	})
	return topoSkip, topoErr
}

func teardownServer() {
	if topo == nil {
		return
	}
	if os.Getenv("SCAV_IT_KEEP") != "" {
		return
	}
	for _, c := range []string{listenName, clientName, probeName, agentName, donorPeerName, donorHSName, oidcName, srvName} {
		_ = exec.Command("docker", "rm", "-f", c).Run()
	}
	for _, n := range []string{wanNet, donorNet} {
		_ = exec.Command("docker", "network", "rm", n).Run()
	}
}

func (t *Topology) write(rel, content string, mode os.FileMode) error {
	p := filepath.Join(t.dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(content), mode)
}

func (t *Topology) start(netbin string) error {
	for _, c := range []string{listenName, clientName, probeName, agentName, donorPeerName, donorHSName, oidcName, srvName} {
		_ = exec.Command("docker", "rm", "-f", c).Run()
	}
	for _, n := range []string{wanNet, donorNet} {
		_ = exec.Command("docker", "network", "rm", n).Run()
		if out, err := exec.Command("docker", "network", "create", n).CombinedOutput(); err != nil {
			return fmt.Errorf("docker network create %s: %v\n%s", n, err, out)
		}
	}
	if err := t.startServer(); err != nil {
		return err
	}
	if err := t.startDonorTailnet(netbin); err != nil {
		return err
	}
	return t.startAgentMachine(netbin)
}

// issuer is the fake identity provider's issuer. The portal, the proxy and
// the CLI all reach it by this one name.
var issuer = fmt.Sprintf("http://%s:%d", oidcName, oidcPort)

// idpGroupA and idpGroupB are the identity provider groups of team-a and
// team-b.
const (
	idpGroupA = "eng-team-a"
	idpGroupB = "eng-team-b"
)

func (t *Topology) startServer() error {
	files := map[string]string{
		"etc/config.yml": fmt.Sprintf(`listen_addr: "0.0.0.0:%[1]d"
advertise_url: "https://%[2]s:%[1]d"
classes: [rtx4090-24g, fake-1g]
slots:
  rtx4090-24g: {cpu: "4", memory: 8Gi}
  fake-1g: {cpu: "1", memory: 1Gi}
teams:
  - name: team-a
    group: %[5]s
  - name: team-b
    group: %[6]s
database:
  path: /var/lib/scav-server/scav.db
session:
  authentication_key: "0123456789abcdef0123456789abcdef"
  encryption_key: "fedcba9876543210fedcba9876543210"
  cookie_name: scav_it
  cookie_expiry: 1h
oidc:
  issuer: %[3]q
  client_id: scav-it
  cli_client_id: scav-it-cli
  client_secret: scav-it
portal:
  tls_cert: /etc/scav-server/tls/server.pem
  tls_key: /etc/scav-server/tls/server.key
tailnet:
  server_url: "http://%[2]s:%[4]d"
  listen_addr: "0.0.0.0:%[4]d"
  data_dir: /var/lib/scav-server/tailnet
  stun_addr: "0.0.0.0:3478"
tenant:
  egress_cidrs: ["0.0.0.0/0"]
data_dir: /var/lib/scav-server
k3s:
  managed: true
  server_pod_cidr: %[7]q
  binary: /bin/k3s
  kubeconfig: /etc/rancher/k3s/k3s.yaml
  api_upstream: "127.0.0.1:6443"
  runtime_handler: runc
`, portalPort, srvName, issuer, controlPort, idpGroupA, idpGroupB, serverPodCIDR),
	}
	for rel, c := range files {
		if err := t.write(rel, c, 0o644); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(t.dir, "tls"), 0o755); err != nil {
		return err
	}
	args := append([]string{"run", "-d", "--name", srvName, "--hostname", srvName, "--privileged",
		"--network", wanNet,
		"--tmpfs", "/run", "--tmpfs", "/var/run",
		"-e", "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR=0.0.0.0:" + strconv.Itoa(derpPort),
		"-v", filepath.Join(suite.dir, "bin") + ":/opt/scav/bin:ro",
		"-v", filepath.Join(t.dir, "etc/config.yml") + ":" + serverConfig + ":ro",
		"-v", filepath.Join(t.dir, "tls") + ":/etc/scav-server/tls:ro",
	}, suite.src.mount()...)
	args = append(args, "--entrypoint", "/bin/sh", suite.image, "-c", srvInit)
	logf("starting %s", srvName)
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("docker run %s: %v\n%s", srvName, err, out)
	}
	ip, err := run(nil, "docker", "inspect", "-f", "{{(index .NetworkSettings.Networks \""+wanNet+"\").IPAddress}}", srvName)
	if err != nil {
		return err
	}
	t.srvIP = strings.TrimSpace(ip)
	if err := writeTLS(filepath.Join(t.dir, "tls"), srvName, t.srvIP); err != nil {
		return err
	}
	if out, err := exec.Command("docker", "run", "-d", "--name", oidcName, "--hostname", oidcName, "--network", wanNet,
		"-v", filepath.Join(suite.dir, "bin")+":/opt/scav/bin:ro", "busybox:1.37",
		"/opt/scav/bin/fakeidp", "-issuer", issuer, "-listen", ":"+strconv.Itoa(oidcPort)).CombinedOutput(); err != nil {
		return fmt.Errorf("docker run %s: %v\n%s", oidcName, err, out)
	}

	// scav-server starts k3s, waits up to 3 minutes for its node, applies
	// Kueue and the device plugin and waits for Kueue's webhook before the
	// portal listens.
	if err := startScavServer(); err != nil {
		return err
	}
	_, err = SrvKubectl("create", "namespace", tenantNS)
	return err
}

// startScavServer starts scav-server serve on the server and waits until its
// portal listens. It records its PID in serverPIDFile.
func startScavServer() error {
	mark := fmt.Sprintf("=== scav-server start %d ===", time.Now().UnixNano())
	logf("starting scav-server")
	if _, err := run(nil, "docker", "exec", "-d", srvName, "sh", "-c",
		fmt.Sprintf("mkdir -p /var/lib/scav-server; echo '%s' >> %s; echo $$ > %s; exec %s serve -c %s --agent-release %s >> %s 2>&1",
			mark, serverLog, serverPIDFile, serverBin, serverConfig, serverRelease, serverLog)); err != nil {
		return err
	}
	since := func() string {
		out, _ := Exec(srvName, "cat", serverLog)
		if i := strings.LastIndex(out, mark); i >= 0 {
			return out[i:]
		}
		return ""
	}
	if err := waitFor(12*time.Minute, time.Second, func() bool {
		out := since()
		return strings.Contains(out, "Portal listening") || strings.Contains(out, "\nError: ")
	}); err != nil {
		tail, _ := Exec(srvName, "tail", "-n", "40", serverLog)
		k3sTail, _ := Exec(srvName, "tail", "-n", "30", srvK3sLog)
		return fmt.Errorf("scav-server did not start: %w\n%s\nk3s:\n%s", err, tail, k3sTail)
	}
	if out := since(); !strings.Contains(out, "Portal listening") {
		k3sTail, _ := Exec(srvName, "tail", "-n", "30", srvK3sLog)
		return fmt.Errorf("scav-server did not start:\n%s\nk3s:\n%s", out, k3sTail)
	}
	return nil
}

// RestartServer stops scav-server with SIGTERM, which stops its k3s, waits
// for it to exit and starts it again.
func RestartServer() error {
	if _, err := Exec(srvName, "sh", "-c", fmt.Sprintf(`p=$(cat %s)
kill -TERM "$p"
i=0
while [ -d /proc/"$p" ] && ! grep -q '^State:.*Z' /proc/"$p"/status 2>/dev/null; do
  i=$((i+1)); [ $i -gt 900 ] && { echo "scav-server still running after 90 s"; exit 1; }
  sleep 0.1
done`, serverPIDFile)); err != nil {
		return fmt.Errorf("stopping scav-server: %w", err)
	}
	return startScavServer()
}

// writeTLS writes a CA and a server certificate for name and ip into dir:
// ca.pem, server.pem and server.key.
func writeTLS(dir, name, ip string) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "scav-it CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{name}, IPAddresses: []net.IP{net.ParseIP(ip)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	for f, b := range map[string][]byte{
		"ca.pem":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		"server.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		// scav-server runs as root in the container; the key file is only in
		// the test's temp dir.
		"server.key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (t *Topology) startDonorTailnet(netbin string) error {
	if err := t.write("donor/headscale.yaml", donorHeadscale, 0o644); err != nil {
		return err
	}
	if err := writeTLS(filepath.Join(t.dir, "donor"), donorHSName, "127.0.0.1"); err != nil {
		return err
	}
	logf("starting the donor's tailnet")
	if out, err := exec.Command("docker", "run", "-d", "--name", donorHSName, "--hostname", donorHSName,
		"--network", donorNet, "-v", netbin+":/opt/net:ro",
		"-v", filepath.Join(t.dir, "donor")+":/etc/headscale:ro", "busybox:1.37", "sh", "-c",
		"mkdir -p /var/lib/headscale /var/run/headscale; exec /opt/net/headscale -c /etc/headscale/headscale.yaml serve").CombinedOutput(); err != nil {
		return fmt.Errorf("docker run %s: %v\n%s", donorHSName, err, out)
	}
	hs := func(args ...string) (string, error) {
		return Exec(donorHSName, append([]string{"/opt/net/headscale", "-c", "/etc/headscale/headscale.yaml"}, args...)...)
	}
	if err := waitFor(time.Minute, 500*time.Millisecond, func() bool {
		_, err := hs("users", "list")
		return err == nil
	}); err != nil {
		return fmt.Errorf("donor headscale did not start: %w", err)
	}
	if _, err := hs("users", "create", "donor"); err != nil {
		return err
	}
	out, err := hs("users", "list", "-o", "json")
	if err != nil {
		return err
	}
	var users []struct {
		ID   json.Number `json:"id"`
		Name string      `json:"name"`
	}
	if err := json.Unmarshal([]byte(out), &users); err != nil {
		return fmt.Errorf("headscale users list: %w: %s", err, out)
	}
	var uid string
	for _, u := range users {
		if u.Name == "donor" {
			uid = u.ID.String()
		}
	}
	out, err = hs("preauthkeys", "create", "--user", uid, "--reusable", "--expiration", "2h", "-o", "json")
	if err != nil {
		return err
	}
	var key struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal([]byte(out), &key); err != nil || key.Key == "" {
		return fmt.Errorf("headscale preauthkeys create: %v: %s", err, out)
	}
	donorKey = key.Key

	if out, err := exec.Command("docker", "run", "-d", "--name", donorPeerName, "--hostname", donorPeerName,
		"--privileged", "--network", donorNet, "-v", netbin+":/opt/net:ro",
		"-v", filepath.Join(t.dir, "donor", "ca.pem")+":"+donorCAPath+":ro", "busybox:1.37", "sh", "-c",
		`mkdir -p /var/run/tailscale /var/lib/ts /www; echo donor-tailnet-ok > /www/index.html
SSL_CERT_FILE=`+donorCAPath+` /opt/net/tailscaled --state=/var/lib/ts/state --tun=userspace-networking > /tmp/ts.log 2>&1 &
until /opt/net/tailscale up --login-server=https://`+donorHSName+`:8080 --authkey=`+donorKey+` --hostname=`+donorPeerName+`; do sleep 1; done
exec httpd -f -p 8000 -h /www`).CombinedOutput(); err != nil {
		return fmt.Errorf("docker run %s: %v\n%s", donorPeerName, err, out)
	}
	if err := waitFor(time.Minute, time.Second, func() bool {
		out, err := Exec(donorPeerName, "/opt/net/tailscale", "ip", "-4")
		t.peerIP = strings.TrimSpace(out)
		return err == nil && net.ParseIP(t.peerIP) != nil
	}); err != nil {
		return fmt.Errorf("donor peer has no tailnet address: %w", err)
	}
	return nil
}

// donorKey is the donor tailnet's pre-auth key.
var donorKey string

func (t *Topology) startAgentMachine(netbin string) error {
	logf("starting %s", agentName)
	// A copy of the binaries the machine may write, as an update replaces
	// /opt/scav/bin/scav.
	bin := filepath.Join(t.dir, "agent-bin")
	if out, err := exec.Command("cp", "-a", filepath.Join(suite.dir, "bin"), bin).CombinedOutput(); err != nil {
		return fmt.Errorf("copying the binaries for %s: %v\n%s", agentName, err, out)
	}
	args := []string{"create", "--name", agentName, "--hostname", agentName, "--privileged",
		"--network", wanNet,
		"--tmpfs", "/run", "--tmpfs", "/var/run",
		"-e", "SRV_IP=" + t.srvIP,
		"-v", bin + ":/opt/scav/bin",
		"-v", netbin + ":/opt/net:ro",
		"-v", filepath.Join(t.dir, "tls", "ca.pem") + ":" + caPath + ":ro",
		"-v", filepath.Join(t.dir, "donor", "ca.pem") + ":" + donorCAPath + ":ro",
	}
	args = append(args, suite.src.mount()...)
	args = append(args, "--entrypoint", "/bin/sh", suite.image, "-c", agentInit)
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("docker create %s: %v\n%s", agentName, err, out)
	}
	if out, err := exec.Command("docker", "network", "connect", donorNet, agentName).CombinedOutput(); err != nil {
		return fmt.Errorf("docker network connect: %v\n%s", err, out)
	}
	if out, err := exec.Command("docker", "start", agentName).CombinedOutput(); err != nil {
		return fmt.Errorf("docker start %s: %v\n%s", agentName, err, out)
	}
	if err := waitFor(time.Minute, time.Second, func() bool {
		_, err := AgentExec("/opt/net/tailscale", "up", "--login-server=https://"+donorHSName+":8080",
			"--authkey="+donorKey, "--hostname="+agentName, "--timeout=10s")
		return err == nil
	}); err != nil {
		tail, _ := AgentExec("tail", "-n", "30", donorTSLog)
		return fmt.Errorf("donor tailscale up on %s: %w\n%s", agentName, err, tail)
	}
	return nil
}

// Exec runs a command in a container as root.
func Exec(container string, args ...string) (string, error) {
	return run(nil, "docker", append([]string{"exec", container}, args...)...)
}

// Exec2 runs a command in a container and returns stdout and stderr apart.
func Exec2(container string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command("docker", append([]string{"exec", container}, args...)...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err = cmd.Run(); err != nil {
		err = fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(e.String()))
	}
	return o.String(), e.String(), err
}

// AgentExec runs a command on the joining machine.
func AgentExec(args ...string) (string, error) { return Exec(agentName, args...) }

// AgentSh runs a shell script on the joining machine.
func AgentSh(script string) (string, error) { return Exec(agentName, "sh", "-c", script) }

// SrvKubectl runs kubectl on the server.
func SrvKubectl(args ...string) (string, error) {
	return Exec(srvName, append([]string{"kubectl"}, args...)...)
}

// SrvKubectlApply applies a manifest on the server.
func SrvKubectlApply(manifest string) error {
	var err error
	// The namespace's default service account can lag its creation.
	for range 20 {
		if _, err = run(strings.NewReader(manifest), "docker", "exec", "-i", srvName, "kubectl", "apply", "-f", "-"); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

// ScavServer runs the scav-server CLI on the server, on its config.
func ScavServer(args ...string) (stdout, stderr string, err error) {
	return Exec2(srvName, append([]string{serverBin}, append(args, "-c", serverConfig)...)...)
}

// ScavJoin runs scav join on the joining machine with token on stdin. The
// test build of scav carries no k3s or scav-hook, so join is given both.
func ScavJoin(token string) (string, error) {
	return run(strings.NewReader(token+"\n"), "docker", "exec", "-i", agentName, scavBin, "join", "--hook", hookBin,
		"--server", fmt.Sprintf("https://%s:%d", srvName, portalPort), "--ca", caPath, "--k3s", "/bin/k3s")
}

// StartJoinedAgent starts scav agent on the joined machine and waits until it
// answers on its owner socket.
func StartJoinedAgent() error { return startJoinedAgentWith(joinedAgentArgs) }

// startJoinedAgentWith starts the agent on the joined machine with args. It
// starts it again when it exits 75 after an update, as join's unit does,
// and keeps the running agent's pid in agentPIDFile.
func startJoinedAgentWith(args []string) error {
	cmd := fmt.Sprintf(`mkdir -p /run/scav
while :; do
  %[1]s >> %[2]s 2>&1 &
  echo $! > %[3]s
  wait $!
  rc=$?
  [ "$rc" -eq 75 ] || break
  echo "=== scav agent exited 75, starting it again ===" >> %[2]s
  sleep 1
done`, strings.Join(args, " "), agentLog, agentPIDFile)
	if _, err := run(nil, "docker", "exec", "-d", agentName, "sh", "-c", cmd); err != nil {
		return err
	}
	if err := waitFor(60*time.Second, 500*time.Millisecond, func() bool {
		_, err := AgentExec(scavBin, "status")
		return err == nil
	}); err != nil {
		tail, _ := AgentExec("tail", "-n", "30", agentLog)
		return fmt.Errorf("agent did not answer: %w\n%s", err, tail)
	}
	return nil
}

// StopJoinedAgent stops scav agent with SIGTERM, so it stops k3s and takes
// its DNAT rule out, and waits for it to exit.
func StopJoinedAgent() error {
	_, err := AgentSh(fmt.Sprintf(`p=$(cat %[1]s 2>/dev/null) || exit 0
kill -TERM "$p" 2>/dev/null
i=0
while [ -d /proc/"$p" ] && ! grep -q '^State:.*Z' /proc/"$p"/status 2>/dev/null; do
  i=$((i+1)); [ $i -gt 600 ] && { echo "agent still running after 60 s"; exit 1; }
  sleep 0.1
done
rm -f %[1]s`, agentPIDFile))
	return err
}

// AgentLogTail is the end of the joined agent's log.
func AgentLogTail(n int) string {
	out, _ := AgentExec("tail", "-n", strconv.Itoa(n), agentLog)
	return out
}

// AgentLogMark writes a marker line to the joined agent's log and returns it.
func AgentLogMark(name string) (string, error) {
	mark := fmt.Sprintf("=== %s %d ===", name, time.Now().UnixNano())
	_, err := AgentSh(fmt.Sprintf("mkdir -p %s; echo '%s' >> %s", filepath.Dir(agentLog), mark, agentLog))
	return mark, err
}

// AgentLogSinceMark is the joined agent's log after mark, empty if mark is
// not in it.
func AgentLogSinceMark(mark string) string {
	out, err := AgentExec("cat", agentLog)
	if err != nil {
		return ""
	}
	if i := strings.LastIndex(out, mark); i >= 0 {
		return out[i+len(mark):]
	}
	return ""
}

// ServerLogTail is the end of scav-server's log.
func ServerLogTail(n int) string {
	out, _ := Exec(srvName, "tail", "-n", strconv.Itoa(n), serverLog)
	return out
}

// ScavTailnetNodes lists the nodes of the Headscale embedded in scav-server,
// from its API on its unix socket.
func ScavTailnetNodes() ([]TailnetNode, error) {
	out, err := Exec(srvName, "/opt/scav/bin/unixget", "/var/lib/scav-server/tailnet/headscale.sock", "/api/v1/node")
	if err != nil {
		return nil, err
	}
	var v struct {
		Nodes []TailnetNode `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return nil, fmt.Errorf("headscale nodes: %w: %s", err, out)
	}
	return v.Nodes, nil
}

// TailnetNode is a node as Headscale's API shows it.
type TailnetNode struct {
	Name      string     `json:"name"`
	GivenName string     `json:"givenName"`
	Expiry    *time.Time `json:"expiry"`
}

// Expired reports whether the node's expiry has passed.
func (n TailnetNode) Expired() bool {
	return n.Expiry != nil && n.Expiry.Before(time.Now())
}

// DonorTailscale describes the donor's own Tailscale on the joining machine:
// tailscale0's address, every route through it in any table, and
// tailscaled's ip rules.
func DonorTailscale() (string, error) {
	return AgentSh(`echo "## addr"; ip -4 -o addr show dev tailscale0 | awk '{print $4}'
echo "## routes"; ip route show table all dev tailscale0 | sort
echo "## rules"; ip rule show | awk -F: '$1 >= 5200 && $1 < 5300' | sort`)
}

// PeerReachable fetches the donor peer's page over the donor's tailnet from
// the joining machine. It retries for up to timeout, since a fresh path
// can take a moment.
func (t *Topology) PeerReachable(timeout time.Duration) error {
	var last error
	err := waitFor(timeout, time.Second, func() bool {
		out, err := AgentExec("wget", "-q", "-T", "3", "-O-", "http://"+t.peerIP+":8000/")
		last = err
		return err == nil && strings.Contains(out, "donor-tailnet-ok")
	})
	if err != nil {
		return fmt.Errorf("donor peer %s not reachable over the donor's tailnet: %v", t.peerIP, last)
	}
	return nil
}
