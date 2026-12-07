//go:build integration

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/k3shost"
)

// The server tests run in this order on one topology, each building on the
// one before: join, replay, reclaim, update, leave, reconnect after
// retirement, and the donor's own Tailscale checked across all of it. The
// check that the API server is off the network comes last. Run first, it
// delayed the donor's tailnet reaching its peer past the two minutes
// snapshotDonor allows.

const (
	labelMachine  = "node-restriction.kubernetes.io/scav-machine"
	labelGPUClass = "node-restriction.kubernetes.io/scav-gpu-class"
	tenantPod     = "tenant"
	pinnedPod     = "pinned"
	// oldState is where TestLeave keeps a copy of what join wrote, for
	// TestRetiredReconnect to bring back.
	oldState = "/var/lib/scav-it-old-state.tar"
)

// beginServer starts a server test. It needs the earlier tests' stages, and
// dumps the agent's and the server's logs if the test fails.
func beginServer(t *testing.T, needs ...string) *Topology {
	t.Helper()
	tp := beginTopology(t)
	// The controller tests run first, on the same machine.
	must(t, tp.ctrlLeave())
	for _, s := range needs {
		if !topo.stage[s] {
			t.Fatalf("needs %s, which did not pass. Run the server tests together, in order", s)
		}
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("scav agent log, last lines:\n%s", AgentLogTail(60))
			t.Logf("scav-server log, last lines:\n%s", ServerLogTail(60))
		}
	})
	return tp
}

// beginTopology skips when the server topology cannot run and starts it.
func beginTopology(t *testing.T) *Topology {
	t.Helper()
	if skipReason != "" {
		t.Skip(skipReason)
	}
	skip, err := startTopology()
	if skip != "" {
		t.Skip(skip)
	}
	must(t, err)
	// The donor's Tailscale as it was before Scav touched the machine, for
	// TestOwnTailscaleUntouched. The controller tests join it first.
	if len(topo.tailscaleSnapshots) == 0 {
		topo.snapshotDonor(t, "before join")
	}
	return topo
}

func (tp *Topology) done(t *testing.T) {
	if !t.Failed() {
		tp.stage[t.Name()] = true
	}
}

// snapshotDonor records the donor's Tailscale and checks its peer answers.
func (tp *Topology) snapshotDonor(t *testing.T, when string) {
	t.Helper()
	snap, err := DonorTailscale()
	must(t, err)
	if !strings.Contains(snap, "## routes\n100.") || strings.Contains(snap, "## addr\n## routes") {
		t.Fatalf("%s: tailscale0 has no address or routes:\n%s", when, snap)
	}
	start := time.Now()
	must(t, tp.PeerReachable(2*time.Minute))
	t.Logf("%s: donor peer reachable after %v", when, time.Since(start).Round(time.Millisecond))
	tp.tailscaleSnapshots = append(tp.tailscaleSnapshots, when+"\n"+snap)
}

var addedRE = regexp.MustCompile(`machine ([a-z2-7]+) added for `)

// nodeJSON is the part of a Node the tests read.
type nodeJSON struct {
	Metadata struct {
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		PodCIDR string `json:"podCIDR"`
		Taints  []struct {
			Key, Value, Effect string
		} `json:"taints"`
	} `json:"spec"`
}

// tainted reports whether the node carries the pending taint.
func (n nodeJSON) tainted() bool {
	for _, t := range n.Spec.Taints {
		if t.Key == joinproto.PendingTaint && t.Effect == "NoSchedule" {
			return true
		}
	}
	return false
}

// tenantManifest is the tenant pod, placed on the machine by its label.
func (tp *Topology) tenantManifest() string {
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: %s}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  nodeSelector: {%s: %q}
  dnsPolicy: Default
  terminationGracePeriodSeconds: 1
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
    command: ["sh", "-c", "echo hello-from-scav; httpd -p 8080 -h /tmp; while true; do sleep 1; done"]
`, tenantPod, tenantNS, labelMachine, tp.machineID)
}

// getNode returns the Node, or ok false when it does not exist.
func getNode(t *testing.T, name string) (n nodeJSON, ok bool) {
	t.Helper()
	out, err := SrvKubectl("get", "node", name, "-o", "json", "--ignore-not-found")
	must(t, err)
	if strings.TrimSpace(out) == "" {
		return n, false
	}
	must(t, json.Unmarshal([]byte(out), &n))
	return n, true
}

func scavLabels(n nodeJSON) map[string]string {
	got := map[string]string{}
	for k, v := range n.Metadata.Labels {
		if strings.HasPrefix(k, "node-restriction.kubernetes.io/scav-") {
			got[k] = v
		}
	}
	return got
}

// bootstrapAuth tries the k3s bootstrap token secret against the API server
// as a bearer token, and returns kubectl's output.
func bootstrapAuth(secret string) (string, error) {
	return Exec(srvName, "sh", "-c", fmt.Sprintf(`printf 'apiVersion: v1\nkind: Config\n' > /tmp/empty.kubeconfig
kubectl --kubeconfig /tmp/empty.kubeconfig --server https://127.0.0.1:6443 --insecure-skip-tls-verify --token %q get --raw /api`, secret))
}

// tcpProbe sends plain HTTP to ip:port from the machine and returns what wget
// said. A TLS server that gets the connection answers 400; a dropped one times
// out.
func tcpProbe(ip string, port int) string {
	out, err := AgentExec("timeout", "10", "wget", "-T", "3", "-q", "-O-", fmt.Sprintf("http://%s:%d/", ip, port))
	if err != nil {
		return out + err.Error()
	}
	return out
}

// podFetch fetches url from inside pod.
func podFetch(ns, pod, url string) error {
	_, err := SrvKubectl("-n", ns, "exec", pod, "--", "wget", "-q", "-T", "3", "-O-", url)
	return err
}

func TestJoinApproveRun(t *testing.T) {
	tp := beginServer(t)
	defer tp.done(t)

	// The machine reaches the server's portal over TCP, but not its API
	// server: that goes only through Scav's tailnet.
	if out := tcpProbe(tp.srvIP, portalPort); !strings.Contains(out, "400") {
		t.Fatalf("positive control: no TCP answer from the portal at %s:%d: %q", tp.srvIP, portalPort, out)
	}
	if out := tcpProbe(tp.srvIP, 6443); strings.Contains(out, "400") || !strings.Contains(out, "timed out") {
		t.Fatalf("the machine reaches the API server at %s:6443 directly: %q", tp.srvIP, out)
	}

	// The server applied the device plugin at start. Its pods need a GPU
	// machine, so only the DaemonSet is checked.
	if out, err := SrvKubectl("-n", "kube-system", "get", "daemonset", "nvidia-device-plugin-daemonset",
		"-o", "jsonpath={.spec.template.spec.runtimeClassName} {.metadata.managedFields[*].manager}"); err != nil ||
		!strings.Contains(out, "nvidia") || !strings.Contains(out, "scav-server") {
		t.Fatalf("device plugin DaemonSet: %q, %v", out, err)
	}

	stdout, stderr, err := ScavServer("machine", "add", "--owner", machineOwner, "--class", machineClass, "--team", tenantNS)
	must(t, err)
	m := addedRE.FindStringSubmatch(stderr)
	if m == nil {
		t.Fatalf("machine add said %q", stderr)
	}
	tp.machineID, tp.token = m[1], strings.TrimSpace(stdout)
	tp.nodeName = "scav-" + tp.machineID + "-1"

	start := time.Now()
	out, err := ScavJoin(tp.token)
	must(t, err)
	if want := "joined as " + tp.nodeName + ", waiting for approval\n"; out != want {
		t.Fatalf("scav join said %q, want %q", out, want)
	}
	t.Logf("scav join took %v", time.Since(start).Round(time.Millisecond))
	conf, err := AgentExec("cat", "/var/lib/scav/k3s-agent.yaml")
	must(t, err)
	tm := regexp.MustCompile(`token: "K10[0-9a-f]+::([a-z0-9]{6}\.[a-z0-9]{16})"`).FindStringSubmatch(conf)
	if tm == nil {
		t.Fatalf("no bootstrap token in k3s-agent.yaml:\n%s", conf)
	}
	tp.bootstrapSecret = tm[1]

	must(t, StartJoinedAgent())
	start = time.Now()
	if err := waitFor(4*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("get", "node", tp.nodeName, "--no-headers")
		return err == nil && strings.Contains(out, " Ready")
	}); err != nil {
		t.Fatalf("node %s not Ready: %v", tp.nodeName, err)
	}
	t.Logf("node %s Ready %v after the agent started", tp.nodeName, time.Since(start).Round(time.Millisecond))
	n, _ := getNode(t, tp.nodeName)
	if l := scavLabels(n); len(l) != 0 || n.Spec.PodCIDR != "" {
		t.Fatalf("before approval: labels %v, pod range %q, want none", l, n.Spec.PodCIDR)
	}
	if !n.tainted() {
		t.Fatalf("before approval: taints %+v, want the pending taint", n.Spec.Taints)
	}
	if out, err := bootstrapAuth(tp.bootstrapSecret); err != nil {
		t.Fatalf("positive control: the bootstrap token does not authenticate before approval: %v %s", err, out)
	}

	must(t, SrvKubectlApply(tp.tenantManifest()))
	// A pod pinned to the node by name, with no placement label to wait for,
	// is kept off it by the pending taint alone.
	must(t, SrvKubectlApply(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: %s}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  affinity:
    nodeAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms:
        - matchFields: [{key: metadata.name, operator: In, values: [%s]}]
  dnsPolicy: Default
  terminationGracePeriodSeconds: 1
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
    command: ["sh", "-c", "while true; do sleep 1; done"]
`, pinnedPod, tenantNS, tp.nodeName)))
	time.Sleep(10 * time.Second)
	phase, err := SrvKubectl("-n", tenantNS, "get", "pod", tenantPod, "-o", "jsonpath={.status.phase} {.spec.nodeName}")
	must(t, err)
	if strings.TrimSpace(phase) != "Pending" {
		t.Fatalf("before approval the pod is %q, want Pending and unscheduled", phase)
	}
	phase, err = SrvKubectl("-n", tenantNS, "get", "pod", pinnedPod, "-o", "jsonpath={.status.phase} {.spec.nodeName}")
	must(t, err)
	why, err := SrvKubectl("-n", tenantNS, "get", "pod", pinnedPod, "-o", `jsonpath={.status.conditions[?(@.type=="PodScheduled")].message}`)
	must(t, err)
	// The scheduler does not name the taint. The pending taint is the node's
	// only one, so it is the one that keeps the pod off.
	n, _ = getNode(t, tp.nodeName)
	if strings.TrimSpace(phase) != "Pending" || !strings.Contains(why, "untolerated taint") || len(n.Spec.Taints) != 1 || !n.tainted() {
		t.Fatalf("before approval the pinned pod is %q, %q, node taints %+v, want Pending for the pending taint alone", phase, why, n.Spec.Taints)
	}
	t.Logf("pinned pod before approval: %s", why)

	out, err = func() (string, error) { o, _, err := ScavServer("enrolment", "approve", tp.machineID); return o, err }()
	must(t, err)
	t.Logf("approve: %s", strings.TrimSpace(out))
	start = time.Now()
	want := map[string]string{labelMachine: tp.machineID, labelGPUClass: machineClass}
	if err := waitFor(time.Minute, time.Second, func() bool {
		n, _ = getNode(t, tp.nodeName)
		l := scavLabels(n)
		return l[labelMachine] == want[labelMachine] && l[labelGPUClass] == want[labelGPUClass] && n.Spec.PodCIDR != ""
	}); err != nil {
		t.Fatalf("labels %v and pod range %q after approval, want %v and a range", scavLabels(n), n.Spec.PodCIDR, want)
	}
	t.Logf("labelled %v after approval, pod range %s", time.Since(start).Round(time.Millisecond), n.Spec.PodCIDR)
	if err := waitFor(time.Minute, time.Second, func() bool {
		n, _ = getNode(t, tp.nodeName)
		return !n.tainted()
	}); err != nil {
		t.Fatalf("pending taint still on the node after approval: %+v", n.Spec.Taints)
	}
	cidr, err := netip.ParsePrefix(n.Spec.PodCIDR)
	if err != nil || cidr.Bits() != 24 || !netip.MustParsePrefix("10.40.0.0/13").Contains(cidr.Addr()) {
		t.Fatalf("pod range %q is not a /24 in 10.40.0.0/13", n.Spec.PodCIDR)
	}
	cni, err := AgentExec("cat", "/etc/cni/net.d/10-scav-island.conflist")
	must(t, err)
	if !strings.Contains(cni, `"subnet": "`+n.Spec.PodCIDR+`"`) {
		t.Fatalf("the node's pod range %s is not the one join wrote:\n%s", n.Spec.PodCIDR, cni)
	}

	if err := waitFor(2*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("-n", tenantNS, "get", "pod", tenantPod, "-o", "jsonpath={.status.phase} {.spec.nodeName}")
		phase = out
		return err == nil && out == "Running "+tp.nodeName
	}); err != nil {
		desc, _ := SrvKubectl("-n", tenantNS, "describe", "pod", tenantPod)
		t.Fatalf("pod is %q, want Running on %s:\n%s", phase, tp.nodeName, desc)
	}
	if err := waitFor(2*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("-n", tenantNS, "get", "pod", pinnedPod, "-o", "jsonpath={.status.phase} {.spec.nodeName}")
		phase = out
		return err == nil && out == "Running "+tp.nodeName
	}); err != nil {
		t.Fatalf("pinned pod is %q after approval, want Running on %s", phase, tp.nodeName)
	}
	// The later tests count one tenant.
	if _, err := SrvKubectl("-n", tenantNS, "delete", "pod", pinnedPod, "--grace-period=0", "--force", "--wait"); err != nil {
		t.Fatal(err)
	}
	podIP, err := SrvKubectl("-n", tenantNS, "get", "pod", tenantPod, "-o", "jsonpath={.status.podIP}")
	must(t, err)
	if ip, err := netip.ParseAddr(podIP); err != nil || !cidr.Contains(ip) {
		t.Fatalf("pod IP %q is not in the node's range %s", podIP, cidr)
	}
	logs, err := SrvKubectl("-n", tenantNS, "logs", tenantPod)
	must(t, err)
	if !strings.Contains(logs, "hello-from-scav") {
		t.Fatalf("kubectl logs: %q", logs)
	}

	tp.snapshotDonor(t, "after join")

	// The server set the pod range after the node registered. Network policy
	// must still hold on it: a pod in a namespace with no policy reaches the
	// tenant pod's port only if the tenant's default deny is not applied.
	// The tenant pod reaching that pod's port shows the path works. Both
	// listen with busybox httpd on an empty directory, so any answer is a
	// 404. The donor's tailnet is out of reach of every pod: the agent's pod
	// firewall drops it, whatever the namespace.
	must(t, SrvKubectlApply(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: openprobe, namespace: default}
spec:
  nodeName: %s
  terminationGracePeriodSeconds: 1
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "httpd -p 8080 -h /tmp; while true; do sleep 1; done"]
`, tp.nodeName)))
	defer func() { _, _ = SrvKubectl("delete", "pod", "openprobe", "--wait=false") }()
	if err := waitFor(time.Minute, time.Second, func() bool {
		_, err := SrvKubectl("-n", tenantNS, "get", "networkpolicy", "scav-default-deny")
		return err == nil
	}); err != nil {
		t.Fatal("the controller made no default-deny policy in the tenant namespace")
	}
	ipOf := func(ns, pod string) string {
		out, err := SrvKubectl("-n", ns, "get", "pod", pod, "-o", "jsonpath={.status.podIP}")
		must(t, err)
		return out
	}
	// fetch404 reports whether a fetch from pod got the other httpd's 404.
	fetch404 := func(ns, pod, url string) (bool, string) {
		out, err := SrvKubectl("-n", ns, "exec", pod, "--", "wget", "-q", "-T", "3", "-O-", url)
		if err != nil {
			out += err.Error()
		}
		return strings.Contains(out, "404 Not Found"), out
	}
	if err := waitFor(2*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("-n", "default", "get", "pod", "openprobe", "-o", "jsonpath={.status.phase}")
		return err == nil && out == "Running"
	}); err != nil {
		t.Fatal("pod openprobe not running")
	}
	probeURL := "http://" + ipOf("default", "openprobe") + ":8080/"
	tenantURL := "http://" + ipOf(tenantNS, tenantPod) + ":8080/"
	if err := waitFor(time.Minute, time.Second, func() bool {
		ok, _ := fetch404(tenantNS, tenantPod, probeURL)
		return ok
	}); err != nil {
		_, out := fetch404(tenantNS, tenantPod, probeURL)
		t.Fatalf("positive control: the tenant pod cannot reach openprobe at %s: %s", probeURL, out)
	}
	for i := range 3 {
		if ok, out := fetch404("default", "openprobe", tenantURL); ok {
			t.Fatalf("attempt %d: openprobe reached the tenant pod at %s under default deny: %s", i+1, tenantURL, out)
		}
		must(t, tp.PeerReachable(time.Minute))
		if err := podFetch("default", "openprobe", "http://"+tp.peerIP+":8000/"); err == nil {
			t.Fatalf("attempt %d: a pod outside the tenant namespaces reached the donor peer", i+1)
		}
	}
	for i := range 3 {
		// The host's own path to the peer is up and exec into the pod works,
		// so a failure below is the policy, not the donor's tailnet flapping
		// or a broken exec.
		must(t, tp.PeerReachable(time.Minute))
		if _, err := SrvKubectl("-n", tenantNS, "exec", tenantPod, "--", "true"); err != nil {
			t.Fatalf("attempt %d: exec into the pod fails, so a refused fetch proves nothing: %v", i+1, err)
		}
		if err := podFetch(tenantNS, tenantPod, "http://"+tp.peerIP+":8000/"); err == nil {
			t.Fatalf("attempt %d: the pod reached the donor peer under the tenant policies", i+1)
		}
	}

	// Pods cannot reach CoreDNS, so the agent serves DNS on the bridge
	// gateway and kubelet points pods at it. The Docker network's resolver
	// knows the server by name, and nothing here reaches the internet.
	gw := cidr.Masked().Addr().Next().String()
	rc, err := SrvKubectl("-n", tenantNS, "exec", tenantPod, "--", "cat", "/etc/resolv.conf")
	must(t, err)
	if !strings.Contains(rc, "nameserver "+gw+"\n") {
		t.Fatalf("the pod's resolv.conf does not name the gateway %s:\n%s", gw, rc)
	}
	if err := waitFor(30*time.Second, time.Second, func() bool {
		out, err := SrvKubectl("-n", tenantNS, "exec", tenantPod, "--", "nslookup", srvName)
		return err == nil && strings.Contains(out, tp.srvIP)
	}); err != nil {
		out, _ := SrvKubectl("-n", tenantNS, "exec", tenantPod, "--", "nslookup", srvName)
		t.Fatalf("the pod cannot resolve %s through the gateway, want %s:\n%s", srvName, tp.srvIP, out)
	}
}

func TestReplayRefused(t *testing.T) {
	tp := beginServer(t, "TestJoinApproveRun")
	defer tp.done(t)

	tokensBefore, err := Exec(srvName, "k3s", "token", "list")
	must(t, err)

	// The machine has joined, so scav join refuses to run again there. A
	// second, empty root on the same machine stands in for another machine
	// that got hold of the token: scav join runs in a chroot with only what it
	// needs, and a k3s that only tells its version. The test build carries no
	// k3s or scav-hook, so it is given both, as ScavJoin does.
	out, err := AgentSh(fmt.Sprintf(`set -e
R=/tmp/replay-root; rm -rf $R; mkdir -p $R/bin $R/dev $R/sys/fs/cgroup $R/opt/scav/bin
mknod $R/dev/null c 1 3; chmod 666 $R/dev/null
cp /bin/busybox $R/bin/; ln -s busybox $R/bin/sh
printf '#!/bin/sh\necho "k3s version %s (replay)"\n' > $R/bin/k3s; chmod +x $R/bin/k3s
echo cpu > $R/sys/fs/cgroup/cgroup.controllers
cp %s $R/opt/scav/bin/scav; cp %s $R/opt/scav/bin/scav-hook; cp %s $R/ca.pem
echo %s | chroot $R /opt/scav/bin/scav join --server https://%s:%d --ca /ca.pem --k3s /bin/k3s --hook /opt/scav/bin/scav-hook 2>&1 || echo "exit $?"
rm -rf $R`, join.K3sVersion, scavBin, hookBin, caPath, tp.token, tp.srvIP, portalPort))
	must(t, err)
	t.Logf("scav join with the used token: %s", strings.TrimSpace(out))
	if !strings.Contains(out, "the server said 403 join token not valid") || !strings.Contains(out, "exit 1") {
		t.Fatalf("scav join with the used token said %q, want a 403 refusal", out)
	}

	tokensAfter, err := Exec(srvName, "k3s", "token", "list")
	must(t, err)
	if tokensAfter != tokensBefore {
		t.Fatalf("the replay changed k3s's tokens:\nbefore\n%s\nafter\n%s", tokensBefore, tokensAfter)
	}
	nodes, err := SrvKubectl("get", "nodes", "-o", "name")
	must(t, err)
	if got := strings.Fields(nodes); len(got) != 2 {
		t.Fatalf("nodes after the replay: %v, want the server and %s", got, tp.nodeName)
	}

	id, _, _ := strings.Cut(tp.bootstrapSecret, ".")
	if strings.Contains(tokensAfter, id) {
		t.Fatalf("bootstrap token %s still listed after the node joined:\n%s", id, tokensAfter)
	}
	out, err = bootstrapAuth(tp.bootstrapSecret)
	if err == nil || !strings.Contains(out+err.Error(), "Unauthorized") {
		t.Fatalf("deleted bootstrap token: %v %s, want Unauthorized", err, out)
	}
}

func TestReclaimAfterJoin(t *testing.T) {
	tp := beginServer(t, "TestJoinApproveRun")
	defer tp.done(t)

	before, err := agentTenants()
	must(t, err)
	if len(before) != 1 {
		t.Fatalf("tenant containers before reclaim: %v, want the tenant pod's", before)
	}
	out, err := AgentExec(scavBin, "reclaim", "--wait")
	must(t, err)
	if !yoursRE.MatchString(out) {
		t.Fatalf("scav reclaim said %q", out)
	}
	t.Logf("scav reclaim: %s", strings.TrimSpace(out))
	after, err := agentTenants()
	must(t, err)
	if len(after) != 0 {
		t.Fatalf("tenant containers after reclaim: %v", after)
	}

	// A pod bound to the held machine: the hook refuses its start and the
	// pod fails. It must carry the reclaimed mark, or its Job would lose a
	// retry for it.
	const refusedPod = "refused"
	mark, err := AgentLogMark("refused pod")
	must(t, err)
	must(t, SrvKubectlApply(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: %s}
spec:
  nodeName: %s
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  dnsPolicy: Default
  terminationGracePeriodSeconds: 1
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
    command: ["sh", "-c", "sleep 3600"]
`, refusedPod, tenantNS, tp.nodeName)))
	defer func() {
		_, _ = SrvKubectl("-n", tenantNS, "delete", "pod", refusedPod, "--grace-period=0", "--force", "--wait")
	}()
	var pod refusedState
	if err := waitFor(2*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("-n", tenantNS, "get", "pod", refusedPod, "-o", "json")
		if err != nil || json.Unmarshal([]byte(out), &pod) != nil {
			return false
		}
		st, reason := pod.condition(reclaimedCond)
		return pod.Status.Phase == "Failed" && st == "True" && reason == "Reclaimed"
	}); err != nil {
		desc, _ := SrvKubectl("-n", tenantNS, "describe", "pod", refusedPod)
		t.Fatalf("the refused pod is %s without the %s condition, or did not fail:\n%s", pod.Status.Phase, reclaimedCond, desc)
	}
	if log := AgentLogSinceMark(mark); !strings.Contains(log, "hook: refused") || !strings.Contains(log, "("+pod.Metadata.UID+") reported as reclaimed") {
		t.Fatalf("the agent log does not show the hook refusing the pod and reporting it:\n%s", log)
	}
	t.Logf("refused pod marked at %s, its container ended at %s", pod.markedAt(), pod.finishedAt())
}

// TestNoP256Keys checks k3s runs on P-384 keys alone: every certificate and
// key under the server's and the joined machine's k3s data dir, the
// k3s-serving Secret, and the certificates served on 6443, 6444 and both
// kubelets' 10250, before and after scav-server restarts.
func TestNoP256Keys(t *testing.T) {
	tp := beginServer(t, "TestJoinApproveRun")
	defer tp.done(t)

	checkP384(t, tp.nodeName, "after join")
	must(t, RestartServer())
	if err := waitFor(3*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("get", "node", tp.nodeName, "--no-headers")
		return err == nil && strings.Contains(out, " Ready")
	}); err != nil {
		t.Fatalf("node %s not Ready after the server restarted: %v", tp.nodeName, err)
	}
	checkP384(t, tp.nodeName, "after a restart")
}

// checkP384 checks every certificate and key keycheck finds is P-384 and
// every certificate is signed with ECDSA and SHA-384. The kube-apiserver's
// loopback certificate, in memory and in temporary-certs, is the
// exception: kube-apiserver makes it RSA at every start and only it uses
// it, so it must only not be elliptic.
func checkP384(t *testing.T, nodeName, when string) {
	t.Helper()
	const keycheck = "/opt/scav/bin/keycheck"
	type place struct{ container, dir string }
	certs := map[string]int{}
	var bad []string
	look := func(container string, args ...string) {
		// A restarted kubelet listens a little after its node reads Ready
		// again, from the status it last posted.
		var out string
		var err error
		waitFor(2*time.Minute, 2*time.Second, func() bool {
			out, err = Exec(container, append([]string{keycheck}, args...)...)
			return err == nil || args[0] != "tls"
		})
		if err != nil {
			t.Fatalf("%s: keycheck %v on %s: %v\n%s", when, args, container, err, out)
		}
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			f := strings.Split(line, "\t")
			if len(f) != 4 {
				t.Fatalf("%s: keycheck said %q", when, line)
			}
			where, kind, key, sig := container+":"+f[0], f[1], f[2], f[3]
			if kind == "cert" {
				certs[container]++
			}
			if strings.Contains(where, "/temporary-certs/") {
				if !strings.HasPrefix(key, "RSA-") {
					bad = append(bad, line)
				}
				continue
			}
			if key != "P-384" || (kind == "cert" && sig != "ECDSA-SHA384") {
				bad = append(bad, where+" "+kind+" "+key+" "+sig)
			}
		}
	}
	for _, p := range []place{{srvName, "/var/lib/rancher/k3s"}, {agentName, "/var/lib/rancher/k3s"}} {
		look(p.container, "files", p.dir)
	}
	look(srvName, "tls", "127.0.0.1:6443")
	look(srvName, "tls", "127.0.0.1:6444")
	// The server's kubelet listens on the API server's virtual address, the
	// machine's on its node address.
	look(srvName, "tls", net.JoinHostPort(k3shost.VIP, "10250"))
	ip, err := SrvKubectl("get", "node", nodeName, "-o", `jsonpath={.status.addresses[?(@.type=="InternalIP")].address}`)
	must(t, err)
	look(agentName, "tls", net.JoinHostPort(strings.TrimSpace(ip), "10250"))
	// The server's own node and the joined one each hold their client and
	// serving certificates and the CAs; the server holds the rest.
	if certs[srvName] < 20 || certs[agentName] < 5 {
		t.Fatalf("%s: keycheck found %d certificates on the server and %d on the machine, too few to prove anything", when, certs[srvName], certs[agentName])
	}

	out, err := SrvKubectl("-n", "kube-system", "get", "secret", "k3s-serving", "-o", "jsonpath={.data.tls\\.crt}")
	must(t, err)
	pemBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	must(t, err)
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		t.Fatalf("%s: k3s-serving holds no certificate", when)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	must(t, err)
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P384() {
		bad = append(bad, fmt.Sprintf("secret kube-system/k3s-serving %T", c.PublicKey))
	}
	if len(bad) > 0 {
		t.Fatalf("%s: not P-384:\n%s", when, strings.Join(bad, "\n"))
	}
	t.Logf("%s: %d certificates on the server and %d on the machine, all P-384", when, certs[srvName], certs[agentName])
}

// refusedState is the part of the refused pod TestReclaimAfterJoin reads.
type refusedState struct {
	Metadata struct {
		UID string `json:"uid"`
	} `json:"metadata"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type, Status, Reason string
			LastTransitionTime   string `json:"lastTransitionTime"`
		} `json:"conditions"`
		ContainerStatuses []struct {
			State struct {
				Terminated *struct {
					FinishedAt string `json:"finishedAt"`
				} `json:"terminated"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

func (p refusedState) condition(typ string) (status, reason string) {
	for _, c := range p.Status.Conditions {
		if c.Type == typ {
			return c.Status, c.Reason
		}
	}
	return "", ""
}

func (p refusedState) markedAt() string {
	for _, c := range p.Status.Conditions {
		if c.Type == reclaimedCond {
			return c.LastTransitionTime
		}
	}
	return ""
}

func (p refusedState) finishedAt() string {
	for _, c := range p.Status.ContainerStatuses {
		if c.State.Terminated != nil {
			return c.State.Terminated.FinishedAt
		}
	}
	return ""
}

// agentTenants lists running tenant containers on the joined machine.
func agentTenants() ([]string, error) {
	out, err := AgentExec("crictl", "ps", "--state", "running", "-q", "--label", "io.kubernetes.pod.namespace="+tenantNS)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// ansi matches the colour codes in scav-server's console log.
var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

// borrowerPod crash loops on the machine, so kubelet keeps starting its
// container, also while the agent updates.
const borrowerPod = "borrower"

// TestAgentUpdates checks machine update: the agent fetches the scav the
// server carries, checks it and starts again on it, and every container
// that ran meanwhile was admitted by a hook. The machine runs join --hook,
// so the base spec rewrite and the prune of the old version are left to the
// daemon's unit tests and the hardware run.
func TestAgentUpdates(t *testing.T) {
	tp := beginServer(t, "TestJoinApproveRun")
	defer tp.done(t)

	if out, err := AgentExec(scavBin, "version"); err != nil || strings.TrimSpace(out) != oldVersion {
		t.Fatalf("scav version before the update: %q, %v, want %s", out, err, oldVersion)
	}
	// Lending, so the hook admits while the gate is open. A missing state
	// file starts the agent lending, as in TestLeave.
	must(t, StopJoinedAgent())
	if _, err := AgentExec("rm", "-f", stateFile); err != nil {
		t.Fatal(err)
	}
	must(t, StartJoinedAgent())
	if err := waitFor(30*time.Second, 500*time.Millisecond, func() bool {
		out, err := AgentExec(scavBin, "status")
		return err == nil && strings.Contains(out, "lending")
	}); err != nil {
		out, _ := AgentExec(scavBin, "status")
		t.Fatalf("agent not lending: %s", out)
	}
	if _, err := SrvKubectl("-n", tenantNS, "delete", "pod", "--all", "--grace-period=0", "--force", "--wait"); err != nil {
		t.Fatal(err)
	}
	mark, err := AgentLogMark("update")
	must(t, err)
	since := time.Now()
	must(t, SrvKubectlApply(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: %s}
spec:
  nodeName: %s
  restartPolicy: Always
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  dnsPolicy: Default
  terminationGracePeriodSeconds: 1
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
    command: ["sh", "-c", "sleep 3; exit 1"]
`, borrowerPod, tenantNS, tp.nodeName)))
	defer func() {
		_, _ = SrvKubectl("-n", tenantNS, "delete", "pod", borrowerPod, "--grace-period=0", "--force", "--wait")
	}()
	admitted := regexp.MustCompile(`hook: admitted \S+ ` + tenantNS + `/` + borrowerPod)
	if err := waitFor(2*time.Minute, time.Second, func() bool {
		return admitted.MatchString(AgentLogSinceMark(mark))
	}); err != nil {
		desc, _ := SrvKubectl("-n", tenantNS, "describe", "pod", borrowerPod)
		t.Fatalf("the borrower never started before the update:\n%s", desc)
	}

	out, _, err := ScavServer("machine", "update", tp.machineID, "--agent-release", serverRelease)
	must(t, err)
	if want := "machine " + tp.machineID + " will update to " + newVersion + "\n"; out != want {
		t.Fatalf("machine update said %q, want %q", out, want)
	}
	asked := time.Now()
	const exited = "scav agent: updated, exiting 75"
	var log string
	if err := waitFor(3*time.Minute, time.Second, func() bool {
		log = AgentLogSinceMark(mark)
		i := strings.Index(log, exited)
		return i >= 0 && strings.Contains(log[i:], "agent started")
	}); err != nil {
		t.Fatalf("the agent did not update and start again:\n%s", log)
	}
	t.Logf("the agent started again on the new scav %v after machine update", time.Since(asked).Round(time.Millisecond))
	if out, err := AgentExec(scavBin, "version"); err != nil || strings.TrimSpace(out) != newVersion {
		t.Fatalf("scav version after the update: %q, %v, want %s", out, err, newVersion)
	}
	if err := waitFor(time.Minute, time.Second, func() bool {
		l := ansi.ReplaceAllString(ServerLogTail(400), "")
		return strings.Contains(l, "Agent runs a new version") && strings.Contains(l, "to="+newVersion)
	}); err != nil {
		t.Fatalf("the server never saw the agent report %s:\n%s", newVersion, ServerLogTail(40))
	}

	// No agent writes the log while none runs, so the log cannot show the
	// gate shut during the restart. The check below that every container
	// that ran was admitted covers it: with no agent, the hook refuses.
	// kubelet starts the borrower again once k3s is back: the new agent
	// admits or refuses it.
	decided := regexp.MustCompile(`hook: (admitted|refused) \S+ ` + tenantNS + `/` + borrowerPod)
	if err := waitFor(3*time.Minute, time.Second, func() bool {
		log = AgentLogSinceMark(mark)
		j := strings.Index(log, exited)
		return decided.MatchString(log[j+strings.Index(log[j:], "agent started"):])
	}); err != nil {
		desc, _ := SrvKubectl("-n", tenantNS, "describe", "pod", borrowerPod)
		t.Fatalf("no start of the borrower reached the new agent's hook:\n%s\n%s", log, desc)
	}
	// Every container that ran since the mark was admitted by a hook.
	started := startedAfter(AgentExec, since)
	if len(started) == 0 {
		t.Fatal("no tenant container ran, so the test proves nothing")
	}
	log = AgentLogSinceMark(mark)
	for _, c := range started {
		id := strings.Fields(c)[0]
		if !strings.Contains(log, "hook: admitted "+id) {
			t.Fatalf("container %s ran without a hook admitting it:\n%s", c, log)
		}
	}
	t.Logf("%d borrower starts since the mark, each admitted by a hook", len(started))

	// The next start keeps scav.old until k3s runs, then drops it.
	if err := waitFor(2*time.Minute, time.Second, func() bool {
		_, err := AgentExec("test", "-e", scavBin+".old")
		return err != nil
	}); err != nil {
		t.Fatalf("%s.old still there after the agent started k3s", scavBin)
	}
	if out, err := AgentExec(scavBin, "status"); err != nil {
		t.Fatalf("scav status after the update: %v %s", err, out)
	}
}

func TestLeave(t *testing.T) {
	tp := beginServer(t, "TestJoinApproveRun")
	defer tp.done(t)

	// A tenant runs when the owner stops the agent. Stopping it stops k3s,
	// and the tenant's container lives on. leave must kill it.
	// scav release would start a 10 minute cooldown. A missing state file
	// starts the agent lending, as the agent tests' Release does.
	must(t, StopJoinedAgent())
	if _, err := AgentExec("rm", "-f", stateFile); err != nil {
		t.Fatal(err)
	}
	must(t, StartJoinedAgent())
	if err := waitFor(30*time.Second, 500*time.Millisecond, func() bool {
		out, err := AgentExec(scavBin, "status")
		return err == nil && strings.Contains(out, "lending")
	}); err != nil {
		out, _ := AgentExec(scavBin, "status")
		t.Fatalf("agent not lending after the restart: %s", out)
	}
	if _, err := SrvKubectl("-n", tenantNS, "delete", "pod", "--all", "--grace-period=0", "--force", "--wait"); err != nil {
		t.Fatal(err)
	}
	must(t, SrvKubectlApply(tp.tenantManifest()))
	var ids []string
	if err := waitFor(3*time.Minute, time.Second, func() bool {
		ids, _ = agentTenants()
		return len(ids) == 1
	}); err != nil {
		desc, _ := SrvKubectl("-n", tenantNS, "describe", "pod", tenantPod)
		t.Fatalf("tenant not running on the machine: %v\n%s", ids, desc)
	}
	pidOut, err := AgentExec("crictl", "inspect", "--output", "go-template", "--template", "{{.info.pid}}", ids[0])
	must(t, err)
	pid := strings.TrimSpace(pidOut)
	alive := func() bool {
		out, err := AgentSh("grep '^State:' /proc/" + pid + "/status 2>/dev/null || echo gone")
		return err == nil && !strings.Contains(out, "gone") && !strings.Contains(out, "Z")
	}

	manifest, err := AgentExec("cat", "/var/lib/scav/install.json")
	must(t, err)
	var m struct {
		Entries []struct {
			Path string `json:"path"`
		} `json:"entries"`
	}
	must(t, json.Unmarshal([]byte(manifest), &m))

	must(t, StopJoinedAgent())
	if !alive() {
		t.Fatalf("positive control: the tenant's process %s died with the agent, so leave has nothing to kill", pid)
	}
	t.Logf("tenant process %s still running with the agent stopped", pid)
	// TestRetiredReconnect brings this back after the retirement.
	// It keeps k3s's node identity too, which leave removes, as an owner who
	// copied it away before leaving would.
	if _, err := AgentSh("tar -cf " + oldState + " /var/lib/scav /etc/scav /etc/cni/net.d/10-scav-island.conflist " +
		"/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/scav-gate.toml " + strings.Join(join.K3sIdentity, " ")); err != nil {
		t.Fatal(err)
	}
	ls, err := AgentSh("ls -p /var/lib/rancher/k3s/agent /etc/rancher/node")
	must(t, err)
	t.Logf("k3s's agent dir and node dir before leave:\n%s", ls)

	// join never wrote the agent's hold state, so when the agent has written
	// it leave keeps it and says so. The GPU here is the agent's fake, which
	// leave cannot open, so it checks the cgroups only and says so.
	_, err = AgentExec("test", "-f", stateFile)
	hadState := err == nil
	out, warn, err := Exec2(agentName, scavBin, "leave")
	must(t, err)
	want := ""
	if hadState {
		want = "kept /var/lib/scav/state.json, the agent's own state. Remove it if you won't run scav again\n"
	}
	want += "removed k3s's node identity and the cni0 bridge\n" +
		"kept the rest of /var/lib/rancher/k3s and k3s's iptables chains. Remove them by hand if you won't run k3s again\n" +
		"left, removed what join wrote\n"
	if out != want {
		t.Fatalf("scav leave said %q, %q, want %q", out, warn, want)
	}
	t.Logf("scav leave warned: %q", warn)
	if !strings.Contains(warn, "killed the borrowed containers still running\n") || !strings.Contains(warn, "GPU not checked, ") {
		t.Fatalf("scav leave did not say it killed the tenant and left the GPU unchecked: %q", warn)
	}
	if alive() {
		t.Fatalf("the tenant's process %s is still running after leave", pid)
	}
	if ev, err := AgentExec("cat", "/sys/fs/cgroup/kubepods/cgroup.events"); err != nil || !strings.Contains(ev, "populated 0") {
		t.Fatalf("kubepods after leave: %q, %v", ev, err)
	}
	if strings.Contains(warn, "could not tell the server") {
		t.Fatalf("leave did not reach the server: %q", warn)
	}

	if err := waitFor(30*time.Second, time.Second, func() bool {
		_, ok := getNode(t, tp.nodeName)
		return !ok
	}); err != nil {
		t.Fatalf("node %s not deleted after leave", tp.nodeName)
	}
	tp.waitTailnetExpired(t)

	// Every file and link join wrote is gone. A directory join made stays
	// only when something else lives in it now, and leave says so: k3s's
	// own config under its data dir on stderr, and the agent's hold state in
	// /var/lib/scav on stdout, above.
	others := map[string]string{
		"/var/lib/scav":                             "state.json",
		"/var/lib/rancher/k3s/agent":                "",
		"/var/lib/rancher/k3s/agent/etc":            "",
		"/var/lib/rancher/k3s/agent/etc/containerd": "config.toml",
	}
	for _, e := range m.Entries {
		if _, err := AgentExec("ls", "-d", e.Path); err != nil {
			continue
		}
		want, ok := others[e.Path]
		said := e.Path == "/var/lib/scav" || strings.Contains(warn, "kept "+e.Path+", it is not empty")
		if !ok || !said {
			t.Errorf("%s is still there after leave", e.Path)
			continue
		}
		if want == "" {
			continue
		}
		ls, err := AgentExec("ls", "-A", e.Path)
		must(t, err)
		if strings.TrimSpace(ls) != want {
			t.Errorf("%s holds %q after leave, want only %s", e.Path, ls, want)
		}
	}
	if _, err := AgentExec("ls", "-d", "/var/lib/scav/tailnet"); err == nil {
		t.Errorf("/var/lib/scav/tailnet is still there after leave")
	}
	if err := k3sCleaned(); err != nil {
		t.Errorf("after leave: %v", err)
	}
	// Images stay, so joining again pulls nothing.
	if out, err := AgentSh("ls /var/lib/rancher/k3s/agent/containerd | grep -c ."); err != nil || strings.TrimSpace(out) == "0" {
		t.Errorf("containerd's data gone after leave: %q, %v", out, err)
	}
	nat, err := AgentExec("iptables", "-t", "nat", "-S", "OUTPUT")
	must(t, err)
	if strings.Contains(nat, "198.18.0.1") {
		t.Errorf("DNAT rule still there after leave:\n%s", nat)
	}

	tp.snapshotDonor(t, "after leave")
}

// k3sCleaned checks that k3s's node identity, the cni0 bridge and the
// island's address leases are gone from the machine. Any certificate, key or kubeconfig left in k3s's agent
// dir counts, so a file k3s writes that join.K3sIdentity misses shows here.
func k3sCleaned() error {
	out, err := AgentSh(`cd /var/lib/rancher/k3s/agent && ls -d *.crt *.key *.kubeconfig 2>/dev/null
ls -d /etc/rancher/node/password 2>/dev/null
ls -d /sys/class/net/cni0 2>/dev/null
ls -d /var/lib/cni/networks/scav-island 2>/dev/null
true`)
	if err != nil {
		return err
	}
	if left := strings.TrimSpace(out); left != "" {
		return fmt.Errorf("still there: %s", strings.Join(strings.Fields(left), ", "))
	}
	return nil
}

// waitTailnetExpired waits until the incarnation's tailnet node on Scav's
// tailnet is expired.
func (tp *Topology) waitTailnetExpired(t *testing.T) {
	t.Helper()
	var nodes []TailnetNode
	var last error
	if err := waitFor(90*time.Second, 2*time.Second, func() bool {
		nodes, last = ScavTailnetNodes()
		if last != nil {
			return false
		}
		found := false
		for _, n := range nodes {
			if n.Name == tp.nodeName || n.GivenName == tp.nodeName {
				found = true
				if !n.Expired() {
					return false
				}
			}
		}
		return found
	}); err != nil {
		t.Fatalf("tailnet node %s not expired: %v %+v", tp.nodeName, last, nodes)
	}
}

func TestRetiredReconnect(t *testing.T) {
	tp := beginServer(t, "TestLeave")
	defer tp.done(t)

	if _, err := AgentExec("tar", "-xpf", oldState, "-C", "/"); err != nil {
		t.Fatal(err)
	}
	mark, err := AgentLogMark(t.Name())
	must(t, err)
	srvLines := serverLogLines(t)
	start := time.Now()
	must(t, StartJoinedAgent())
	defer func() {
		if err := StopJoinedAgent(); err != nil {
			t.Error(err)
			return
		}
		if out, err := AgentExec(scavBin, "leave"); err != nil {
			t.Errorf("scav leave after the reconnect: %v %s", err, out)
		}
	}()

	// Positive control: this incarnation of the agent runs k3s, or a Node
	// staying gone proves nothing.
	if err := waitFor(30*time.Second, time.Second, func() bool {
		l := AgentLogSinceMark(mark)
		return strings.Contains(l, "joined: starting /bin/k3s agent") && strings.Contains(l, "k3s: ")
	}); err != nil {
		t.Fatalf("the restored agent never ran k3s:\n%s", AgentLogSinceMark(mark))
	}

	// The old install has its node key, its k3s config and k3s's client
	// certificates. Its tailnet node is expired, so it never reaches the API
	// server, and the Node stays gone. The webhook would keep the Node out
	// too, so the API server must not have seen the old kubelet at all.
	seen := false
	for time.Since(start) < 90*time.Second {
		if n, ok := getNode(t, tp.nodeName); ok {
			seen = true
			if l := scavLabels(n); len(l) != 0 {
				t.Fatalf("the retired install's node got labels %v", l)
			}
		}
		time.Sleep(2 * time.Second)
	}
	if _, ok := getNode(t, tp.nodeName); ok {
		t.Fatalf("node %s is back 90 s after the retired install started again", tp.nodeName)
	}
	t.Logf("retired install running 90 s, node seen: %v", seen)
	user := "system:node:" + tp.nodeName
	for _, l := range strings.Split(serverLogAfter(srvLines), "\n") {
		if strings.Contains(l, "Request denied") && strings.Contains(l, user) {
			t.Fatalf("the old kubelet reached the API server, the webhook refused it: %s", l)
		}
	}
	var k3sLines []string
	for _, l := range strings.Split(AgentLogSinceMark(mark), "\n") {
		if strings.Contains(l, "k3s: ") {
			k3sLines = append(k3sLines, l)
		}
	}
	k3sLog := strings.Join(k3sLines, "\n")
	if strings.Contains(k3sLog, "is retired") || strings.Contains(k3sLog, "forbidden") || strings.Contains(k3sLog, "Forbidden") {
		t.Fatalf("the old kubelet got answers from the API server:\n%s", k3sLog)
	}
	// A failure on the path to the API server: its virtual address, or the
	// k3s agent's load balancer in front of it.
	failed := regexp.MustCompile(`(?i)(198\.18\.0\.1:6443|127\.0\.0\.1:6444).*(deadline exceeded|timeout|timed out|refused|EOF|unreachable|reset by peer|no route)`)
	if !failed.MatchString(k3sLog) {
		t.Fatalf("the old k3s agent logged no failure to reach the API server:\n%s", k3sLog)
	}
	t.Logf("the old k3s agent's first failure to reach the API server: %s", firstLine(k3sLog, failed))
	tp.waitTailnetExpired(t)

	// Should the old kubelet reach the API server some other way, its
	// certificate is still valid, but the authorization webhook refuses a
	// retired node, so it cannot register its Node again.
	for _, f := range []string{"client-kubelet.crt", "client-kubelet.key"} {
		b, err := AgentExec("cat", "/var/lib/rancher/k3s/agent/"+f)
		must(t, err)
		if _, err := run(strings.NewReader(b), "docker", "exec", "-i", srvName, "sh", "-c", "cat > /tmp/"+f); err != nil {
			t.Fatal(err)
		}
	}
	// create --raw skips discovery and validation, which the webhook refuses
	// too, so the refusal of the create itself shows.
	nodeBody := fmt.Sprintf(`{"apiVersion":"v1","kind":"Node","metadata":{"name":%q}}`, tp.nodeName)
	out, err := run(strings.NewReader(nodeBody), "docker", "exec", "-i", srvName, "sh", "-c",
		`printf 'apiVersion: v1\nkind: Config\n' > /tmp/empty.kubeconfig
kubectl --kubeconfig /tmp/empty.kubeconfig --server https://127.0.0.1:6443 --insecure-skip-tls-verify \
  --client-certificate /tmp/client-kubelet.crt --client-key /tmp/client-kubelet.key create --raw /api/v1/nodes -f -`)
	if err == nil || !strings.Contains(err.Error(), "scav: node "+tp.nodeName+" is retired") {
		t.Fatalf("registering the node with the old kubelet's credentials: %v %s, want the webhook's refusal", err, out)
	}
	if _, ok := getNode(t, tp.nodeName); ok {
		t.Fatalf("node %s is back after the old kubelet's refused registration", tp.nodeName)
	}
}

// firstLine is the first line of s that re matches.
func firstLine(s string, re *regexp.Regexp) string {
	for _, l := range strings.Split(s, "\n") {
		if re.MatchString(l) {
			return l
		}
	}
	return ""
}

func TestOwnTailscaleUntouched(t *testing.T) {
	tp := beginServer(t, "TestJoinApproveRun", "TestLeave")
	defer tp.done(t)

	tp.snapshotDonor(t, "at the end")
	if len(tp.tailscaleSnapshots) < 4 {
		t.Fatalf("have %d snapshots of the donor's Tailscale, want before join, after join, after leave and at the end", len(tp.tailscaleSnapshots))
	}
	_, first, _ := strings.Cut(tp.tailscaleSnapshots[0], "\n")
	t.Logf("donor's Tailscale before join:\n%s", first)
	for _, s := range tp.tailscaleSnapshots[1:] {
		when, snap, _ := strings.Cut(s, "\n")
		if snap != first {
			t.Errorf("donor's Tailscale %s differs from before join:\n%s", when, snap)
		}
	}
}

// probeDial reports whether the probe container opens a TCP connection to
// ip:port within 3 seconds.
func probeDial(ip string, port int) bool {
	_, err := Exec(probeName, "nc", "-z", "-w", "3", ip, strconv.Itoa(port))
	return err == nil
}

// TestAPIServerOffTheNetwork checks that the server host keeps the API server
// off the network. It dials from a neighbour on the server's network that the
// harness does not fence. A retired machine keeps valid client certificates,
// so the tailnet must be its only way to the API server.
func TestAPIServerOffTheNetwork(t *testing.T) {
	tp := beginServer(t)
	defer tp.done(t)

	clusterIP, err := SrvKubectl("get", "service", "kubernetes", "-o", "jsonpath={.spec.clusterIP}")
	must(t, err)
	_ = exec.Command("docker", "rm", "-f", probeName).Run()
	if out, err := exec.Command("docker", "run", "-d", "--name", probeName, "--cap-add", "NET_ADMIN",
		"--network", wanNet, "busybox:1.37", "sleep", "3600").CombinedOutput(); err != nil {
		t.Fatalf("docker run %s: %v\n%s", probeName, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", probeName).Run() })
	// A neighbour can route any address through the server. Linux takes a
	// packet for a local address on any interface, and kube-proxy rewrites
	// the cluster IP to 198.18.0.1:6443 whatever interface it came in on.
	for _, dst := range []string{"198.18.0.1/32", clusterIP + "/32"} {
		_, err := Exec(probeName, "ip", "route", "add", dst, "via", tp.srvIP)
		must(t, err)
	}

	if !probeDial(tp.srvIP, portalPort) {
		t.Fatalf("positive control: the portal at %s:%d does not answer", tp.srvIP, portalPort)
	}
	if !probeDial("198.18.0.1", portalPort) {
		t.Fatalf("positive control: the portal does not answer at 198.18.0.1:%d routed through the server", portalPort)
	}
	for _, a := range []struct {
		ip   string
		port int
	}{{tp.srvIP, 6443}, {tp.srvIP, 6444}, {"198.18.0.1", 6443}, {clusterIP, 443}} {
		if probeDial(a.ip, a.port) {
			t.Errorf("a neighbour reaches the API server at %s:%d", a.ip, a.port)
		}
	}

	// k3s listens on 6443 only on loopback and the virtual address.
	ln, err := Exec(srvName, "netstat", "-ltn")
	must(t, err)
	for _, l := range strings.Split(ln, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || !strings.HasSuffix(f[3], ":6443") {
			continue
		}
		switch strings.TrimSuffix(f[3], ":6443") {
		case "127.0.0.1", "::1", "198.18.0.1":
		default:
			t.Errorf("k3s listens on %s", f[3])
		}
	}

	// The host itself and a pod on the server node still reach it.
	if _, err := Exec(srvName, "kubectl", "get", "--raw", "/readyz"); err != nil {
		t.Errorf("kubectl on the server: %v", err)
	}
	if out, _ := Exec(srvName, "wget", "-T", "3", "-q", "-O-", "http://127.0.0.1:6443/"); !strings.Contains(out, "400") {
		t.Errorf("no answer at 127.0.0.1:6443 on the server: %q", out)
	}
	// Not in tenantNS, where the controller's default-deny policy
	// blocks egress.
	must(t, SrvKubectlApply(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: apiprobe, namespace: default}
spec:
  nodeName: %s
  terminationGracePeriodSeconds: 1
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "while true; do sleep 1; done"]
`, srvName)))
	defer func() { _, _ = SrvKubectl("delete", "pod", "apiprobe", "--wait=false") }()
	_, err = SrvKubectl("wait", "--for=condition=Ready", "pod/apiprobe", "--timeout=2m")
	must(t, err)
	out, _ := SrvKubectl("exec", "apiprobe", "--", "wget", "-T", "3", "-q", "-O-", "http://"+clusterIP+":443/")
	if !strings.Contains(out, "400") {
		t.Errorf("a pod on the server node gets no answer from the kubernetes service at %s:443: %q", clusterIP, out)
	}
}
