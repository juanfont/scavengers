//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The admission tests run on the server topology with the controller tests'
// machine: team-a, class fake-1g, the fake card. A user logs in from
// scav-it-client through the fake identity provider and works through the
// portal's API proxy. They run in this order. TestWebhookDownFailsSafe needs
// the machine joined, and TestRetiredNodeRefused retires it, so it comes
// last and makes the machine leave.

const (
	// listenName is a container in the machine's network namespace with a
	// TCP listener on ::, started by TestPodsOffTailnet.
	listenName = "scav-it-listen"
	alice      = "alice@example.org"
	aliceUser  = "oidc:" + alice
	clientKube = "/root/.kube/config"
	clientXDG  = "/root/.config"
	// sessionFile is the CLI's session in the client container.
	sessionFile = clientXDG + "/scav/token.json"
	// webhookPort is the authorization webhook's port, k3s.authz_listen.
	webhookPort = 7445
	// proxyDenied is the webhook's reason for an impersonation it refuses.
	proxyDenied = "scav: the proxy may only impersonate oidc: users and scav: groups"
)

// clientPath has scav first, since the kubeconfig login writes runs scav
// token by name.
const clientPath = "/opt/scav/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/bin/aux"

var adm struct {
	clientUp bool
	loggedIn bool
}

// beginAdmission starts an admission test: the controller tests' machine
// lending with no tenants, and the client container.
func beginAdmission(t *testing.T) *Topology {
	t.Helper()
	tp := beginController(t)
	if !adm.clientUp {
		must(t, startClient(tp))
		adm.clientUp = true
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := run(nil, "docker", "logs", "--tail", "40", oidcName)
			t.Logf("fake IdP log, last lines:\n%s", logs)
		}
	})
	return tp
}

// startClient starts scav-it-client, a user's machine on scav-it-wan with
// kubectl and scav, which trusts the portal's CA.
func startClient(tp *Topology) error {
	_ = exec.Command("docker", "rm", "-f", clientName).Run()
	logf("starting %s", clientName)
	args := []string{"run", "-d", "--name", clientName, "--hostname", clientName, "--network", wanNet,
		"-e", "PATH=" + clientPath, "-e", "KUBECONFIG=" + clientKube, "-e", "XDG_CONFIG_HOME=" + clientXDG,
		"-v", filepath.Join(suite.dir, "bin") + ":/opt/scav/bin:ro",
		"-v", filepath.Join(tp.dir, "tls", "ca.pem") + ":" + caPath + ":ro",
		"--entrypoint", "/bin/sh", suite.image, "-c", "while :; do sleep 1; done"}
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("docker run %s: %v\n%s", clientName, err, out)
	}
	// kubectl in the k3s image unpacks k3s's data on first use.
	return waitFor(time.Minute, time.Second, func() bool {
		_, err := ClientExec("kubectl", "version", "--client")
		return err == nil
	})
}

// ClientExec runs a command in the client container.
func ClientExec(args ...string) (string, error) { return Exec(clientName, args...) }

// ClientKubectl runs kubectl as the logged in user, through the proxy.
func ClientKubectl(args ...string) (string, error) {
	return ClientExec(append([]string{"kubectl"}, args...)...)
}

// ClientApply runs kubectl apply as the logged in user.
func ClientApply(manifest string) (string, error) {
	return run(strings.NewReader(manifest), "docker", "exec", "-i", clientName, "kubectl", "apply", "-f", "-")
}

// idp calls the fake identity provider's admin API from the client.
func idp(path string) (string, error) {
	return ClientExec("wget", "-q", "-O-", fmt.Sprintf("http://%s:%d%s", oidcName, oidcPort, path))
}

// idpRefreshes is how many refresh grants the fake identity provider served.
func idpRefreshes(t *testing.T) int {
	t.Helper()
	out, err := idp("/admin/stats")
	must(t, err)
	var v struct {
		Refreshes int `json:"refreshes"`
	}
	must(t, json.Unmarshal([]byte(out), &v))
	return v.Refreshes
}

// login logs the client in as email in the identity provider's groups with
// the device flow, and returns what scav login printed.
func login(t *testing.T, email, groups string) string {
	t.Helper()
	_, err := idp("/admin/next?email=" + email + "&groups=" + groups)
	must(t, err)
	stdout, stderr, err := Exec2(clientName, "scav", "login", "--server",
		fmt.Sprintf("https://%s:%d", srvName, portalPort), "--device", "--ca", caPath)
	if err != nil {
		t.Fatalf("scav login: %v\nstdout %s", err, stdout)
	}
	t.Logf("scav login said on stderr: %s", strings.TrimSpace(stderr))
	return strings.TrimSpace(stdout)
}

// ensureLogin logs alice in once, so each test can run alone.
func ensureLogin(t *testing.T) {
	t.Helper()
	if adm.loggedIn {
		return
	}
	if out := login(t, alice, idpGroupA); out != "logged in as "+alice+", teams team-a" {
		t.Fatalf("scav login said %q", out)
	}
	adm.loggedIn = true
}

// session is the part of the CLI's session file the tests read.
type session struct {
	IDToken string    `json:"id_token"`
	Expiry  time.Time `json:"expiry"`
}

func readSession(t *testing.T) session {
	t.Helper()
	out, err := ClientExec("cat", sessionFile)
	must(t, err)
	var s session
	must(t, json.Unmarshal([]byte(out), &s))
	if s.IDToken == "" || s.Expiry.IsZero() {
		t.Fatalf("session file has no ID token or expiry")
	}
	return s
}

var submittedRE = regexp.MustCompile(`^job team-a/([a-z0-9.-]+) submitted\n$`)

// scavRun runs scav run in the client and returns the Job's name.
func scavRun(t *testing.T, args ...string) string {
	t.Helper()
	stdout, stderr, err := Exec2(clientName, append([]string{"scav", "run"}, args...)...)
	if err != nil {
		t.Fatalf("scav run: %v\nstdout %s", err, stdout)
	}
	m := submittedRE.FindStringSubmatch(stdout)
	if m == nil {
		t.Fatalf("scav run said %q, %q", stdout, stderr)
	}
	return m[1]
}

// waitJobPod waits until the Job's one pod is in phase on the machine.
func waitJobPod(t *testing.T, job, phase string, timeout time.Duration) podState {
	t.Helper()
	var pods []podState
	if err := waitFor(timeout, time.Second, func() bool {
		pods, _ = jobPods(job)
		return len(pods) == 1 && pods[0].Status.Phase == phase && pods[0].Spec.NodeName == ctrl.node
	}); err != nil {
		desc, _ := SrvKubectl("-n", ctrlTeam, "describe", "job,pods,workloads")
		t.Fatalf("job %s has no pod %s on %s: %+v\n%s", job, phase, ctrl.node, pods, desc)
	}
	return pods[0]
}

// waitJobComplete waits for the Job's Complete condition.
func waitJobComplete(t *testing.T, job string, timeout time.Duration) {
	t.Helper()
	if err := waitFor(timeout, time.Second, func() bool {
		return jobCondition(job, "Complete") == "True"
	}); err != nil {
		desc, _ := SrvKubectl("-n", ctrlTeam, "describe", "job,pods,workloads")
		t.Fatalf("job %s did not complete:\n%s", job, desc)
	}
}

// forbiddenAs checks that err is a Forbidden for user.
func forbiddenAs(t *testing.T, what string, out string, err error, user string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s worked: %s", what, out)
	}
	if msg := err.Error(); !strings.Contains(msg, "Forbidden") && !strings.Contains(msg, "forbidden") ||
		!strings.Contains(msg, `User "`+user+`"`) {
		t.Fatalf("%s: %v, want Forbidden for %s", what, err, user)
	}
}

func TestLoginAndKubectl(t *testing.T) {
	beginAdmission(t)

	if out := login(t, alice, idpGroupA); out != "logged in as "+alice+", teams team-a" {
		t.Fatalf("scav login said %q", out)
	}
	adm.loggedIn = true
	mode, err := ClientExec("stat", "-c", "%a", sessionFile)
	must(t, err)
	if strings.TrimSpace(mode) != "600" {
		t.Fatalf("session file mode %s, want 600", mode)
	}

	if _, err := ClientKubectl("get", "pods", "-n", "team-a"); err != nil {
		t.Fatalf("get pods in team-a: %v", err)
	}
	out, err := ClientKubectl("get", "pods", "-n", "team-b")
	forbiddenAs(t, "get pods in team-b", out, err, aliceUser)
	out, err = ClientKubectl("get", "nodes")
	forbiddenAs(t, "get nodes", out, err, aliceUser)

	// The proxy drops the client's own impersonation headers.
	out, err = ClientKubectl("--as=system:admin", "--as-group=system:masters", "get", "nodes")
	forbiddenAs(t, "get nodes as system:admin in system:masters", out, err, aliceUser)
	out, err = ClientKubectl("--as=system:admin", "--as-group=system:masters", "auth", "whoami", "-o", "json")
	must(t, err)
	var who struct {
		Status struct {
			UserInfo struct {
				Username string   `json:"username"`
				Groups   []string `json:"groups"`
			} `json:"userInfo"`
		} `json:"status"`
	}
	must(t, json.Unmarshal([]byte(out), &who))
	u := who.Status.UserInfo
	if u.Username != aliceUser || !contains(u.Groups, "scav:team-a") || contains(u.Groups, "system:masters") {
		t.Fatalf("whoami with --as system:admin: %s in %v, want %s in scav:team-a", u.Username, u.Groups, aliceUser)
	}
	t.Logf("whoami with --as system:admin: %s in %v", u.Username, u.Groups)
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestScavRunOnBorrowedGPU(t *testing.T) {
	beginAdmission(t)
	ensureLogin(t)

	job := scavRun(t, "busybox:1.37", "--", "sh", "-c", "echo done")
	waitJobComplete(t, job, 3*time.Minute)
	pods, err := jobPods(job)
	must(t, err)
	if len(pods) != 1 || pods[0].Spec.NodeName != ctrl.node {
		t.Fatalf("job %s ran %+v, want one pod on %s", job, pods, ctrl.node)
	}
	rc, err := SrvKubectl("-n", ctrlTeam, "get", "pod", pods[0].Metadata.Name, "-o", "jsonpath={.spec.runtimeClassName}")
	must(t, err)
	if rc != "scav" {
		t.Fatalf("job %s's pod has runtimeClassName %q, want scav", job, rc)
	}
	logs, err := ClientKubectl("-n", "team-a", "logs", "job/"+job)
	must(t, err)
	if strings.TrimSpace(logs) != "done" {
		t.Fatalf("logs of job %s: %q", job, logs)
	}

	// A Job that keeps running, followed with logs -f from before the ID
	// token is refreshed to after.
	ticker := scavRun(t, "--name", "ticker", "busybox:1.37", "--", "sh", "-c",
		"i=0; while :; do echo tick $i; i=$((i+1)); sleep 1; done")
	waitJobPod(t, ticker, "Running", 3*time.Minute)
	if _, err := run(nil, "docker", "exec", "-d", clientName, "sh", "-c",
		"exec kubectl -n team-a logs -f job/"+ticker+" > /tmp/ticker.log 2>&1"); err != nil {
		t.Fatal(err)
	}
	before := readSession(t)
	refreshes := idpRefreshes(t)
	// scav token refreshes once less than 60 s remain.
	wait := time.Until(before.Expiry.Add(-60*time.Second)) + 5*time.Second
	t.Logf("waiting %v for the ID token to need a refresh", wait.Round(time.Second))
	time.Sleep(wait)
	ticksAt := func() int {
		out, _ := ClientExec("cat", "/tmp/ticker.log")
		return strings.Count(out, "tick ")
	}
	beforeExec := ticksAt()

	out, err := ClientKubectl("-n", "team-a", "exec", "job/"+ticker, "--", "echo", "exec-ok")
	if err != nil || strings.TrimSpace(out) != "exec-ok" {
		t.Fatalf("kubectl exec after the refresh: %q %v", out, err)
	}
	after := readSession(t)
	if after.IDToken == before.IDToken || !after.Expiry.After(before.Expiry) || idpRefreshes(t) <= refreshes {
		t.Fatalf("no refresh: expiry %v then %v, refreshes %d then %d", before.Expiry, after.Expiry, refreshes, idpRefreshes(t))
	}
	time.Sleep(3 * time.Second)
	if n := ticksAt(); n <= beforeExec {
		log, _ := ClientExec("cat", "/tmp/ticker.log")
		t.Fatalf("logs -f stopped streaming across the refresh: %d ticks, %d before\n%s", n, beforeExec, log)
	}
	out, _ = ClientExec("sh", "-c", "timeout 5 kubectl -n team-a logs -f --tail=1 job/"+ticker+"; true")
	if strings.Count(out, "tick ") < 2 {
		t.Fatalf("a new logs -f after the refresh: %q", out)
	}
	t.Logf("logs -f streamed %d ticks across the refresh, exec and a new logs -f work after it", ticksAt())
}

// tenantJob is a Job in team-a that the rules admit, changed by edit.
func tenantJob(name string, command string, edit func(string) string) string {
	m := fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s, namespace: team-a}
spec:
  backoffLimit: 6
  podFailurePolicy:
    rules:
    - action: Ignore
      onPodConditions: [{type: scav.dev/Reclaimed, status: "True"}]
  template:
    spec:
      restartPolicy: Never
      terminationGracePeriodSeconds: 30
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: job
        image: busybox:1.37
        command: ["sh", "-c", %q]
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
        resources:
          requests: {cpu: "1", memory: 1Gi, ephemeral-storage: 1Gi, nvidia.com/gpu: "1"}
          limits: {cpu: "1", memory: 1Gi, ephemeral-storage: 1Gi, nvidia.com/gpu: "1"}
`, name, command)
	if edit != nil {
		m = edit(m)
	}
	return m
}

func TestRulesRejectOnApply(t *testing.T) {
	beginAdmission(t)
	ensureLogin(t)

	noPolicy := tenantJob("no-policy", "true", func(m string) string {
		return regexp.MustCompile(`(?s)  podFailurePolicy:.*?status: "True"}\]\n`).ReplaceAllString(m, "")
	})
	if strings.Contains(noPolicy, "podFailurePolicy") {
		t.Fatalf("the edit left the policy in:\n%s", noPolicy)
	}
	out, err := ClientApply(noPolicy)
	if err == nil || !strings.Contains(err.Error(), "scav rule reclaim-policy: ") {
		t.Fatalf("Job without the reclaim policy: %v %s, want scav rule reclaim-policy", err, out)
	}
	withClass := tenantJob("with-class", "true", func(m string) string {
		return strings.Replace(m, "      restartPolicy: Never\n", "      restartPolicy: Never\n      runtimeClassName: scav\n", 1)
	})
	out, err = ClientApply(withClass)
	if err == nil || !strings.Contains(err.Error(), "scav rule no-runtime-class: ") {
		t.Fatalf("Job with runtimeClassName: %v %s, want scav rule no-runtime-class", err, out)
	}

	pod := `apiVersion: v1
kind: Pod
metadata: {name: bare, namespace: team-a}
spec:
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: main
    image: busybox:1.37
    command: ["true"]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
`
	// A tenant may not create pods at all.
	out, err = ClientApply(pod)
	forbiddenAs(t, "bare Pod from alice", out, err, aliceUser)
	// A user who may, short of a system identity, meets the rule.
	_, err = run(strings.NewReader(pod), "docker", "exec", "-i", srvName, "kubectl",
		"--as=admin@example.org", "--as-group=system:masters", "create", "-f", "-")
	if err == nil || !strings.Contains(err.Error(), "scav rule no-bare-pods: submit a Job, not a Pod") {
		t.Fatalf("bare Pod from a cluster admin: %v, want scav rule no-bare-pods", err)
	}

	// No queue label: Kueue puts it in team-a's default queue, and its own
	// updates to the Job pass the rules.
	if _, err := ClientApply(tenantJob("unqueued", "echo unqueued", nil)); err != nil {
		t.Fatalf("valid Job without a queue label: %v", err)
	}
	queue, err := SrvKubectl("-n", ctrlTeam, "get", "job", "unqueued", "-o", `jsonpath={.metadata.labels.kueue\.x-k8s\.io/queue-name}`)
	must(t, err)
	if queue != "default" {
		t.Fatalf("Job unqueued has queue %q, want default", queue)
	}
	waitJobComplete(t, "unqueued", 3*time.Minute)
	sel, err := SrvKubectl("-n", ctrlTeam, "get", "job", "unqueued", "-o", "jsonpath={.spec.template.spec.nodeSelector}")
	must(t, err)
	if !strings.Contains(sel, ctrlClass) {
		t.Fatalf("Job unqueued completed without Kueue's node selector: %q", sel)
	}
	t.Logf("Job unqueued completed in queue default with node selector %s", sel)
}

// proxyKubectl runs kubectl on the server as the proxy's service account,
// with a token from the TokenRequest API kept in a file.
func proxyKubectl(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return Exec(srvName, "sh", "-c", `printf 'apiVersion: v1\nkind: Config\n' > /tmp/empty.kubeconfig
exec kubectl --kubeconfig /tmp/empty.kubeconfig --server https://127.0.0.1:6443 --insecure-skip-tls-verify \
  --token "$(cat /tmp/proxy.token)" `+strings.Join(args, " "))
}

func proxyToken(t *testing.T) {
	t.Helper()
	if _, err := Exec(srvName, "sh", "-c",
		"kubectl -n kube-system create token scav-proxy --duration=10m > /tmp/proxy.token"); err != nil {
		t.Fatal(err)
	}
}

func TestProxyCannotImpersonateSystem(t *testing.T) {
	beginAdmission(t)
	proxyToken(t)

	// kubectl get hides the API server's message behind discovery errors,
	// get --raw shows it.
	out, err := proxyKubectl(t, "--as=system:kube-controller-manager", "get", "--raw", "/api/v1/namespaces/team-a/pods")
	if err == nil || !strings.Contains(err.Error(), proxyDenied) {
		t.Fatalf("proxy as system:kube-controller-manager: %v %s, want %q", err, out, proxyDenied)
	}
	out, err = proxyKubectl(t, "--as=oidc:x@example.org", "--as-group=system:masters", "get", "--raw", "/api/v1/nodes")
	if err == nil || !strings.Contains(err.Error(), proxyDenied) {
		t.Fatalf("proxy as oidc:x in system:masters: %v %s, want %q", err, out, proxyDenied)
	}
	if out, err := proxyKubectl(t, "--as=oidc:x@example.org", "--as-group=scav:team-a", "get", "pods", "-n", "team-a"); err != nil {
		t.Fatalf("proxy as oidc:x in scav:team-a: %v %s", err, out)
	}
}

// podfwDrops is the packet count of the first DROP rule in the agent's pod
// firewall, ip6tables when v6, whose listing holds every word in match:
// 100.64.0.0/10 for the tailnet, ADDRTYPE and LOCAL for the host's own
// addresses.
func podfwDrops(t *testing.T, v6 bool, match ...string) int64 {
	t.Helper()
	bin := "iptables"
	if v6 {
		bin = "ip6tables"
	}
	out, err := AgentExec(bin, "-t", "mangle", "-L", "SCAV-PODS", "-v", "-x", "-n")
	must(t, err)
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || f[2] != "DROP" {
			continue
		}
		all := true
		for _, m := range match {
			all = all && slices.Contains(f, m)
		}
		if all {
			n, err := strconv.ParseInt(f[0], 10, 64)
			must(t, err)
			return n
		}
	}
	t.Fatalf("no DROP rule with %v in %s SCAV-PODS:\n%s", match, bin, out)
	return 0
}

func TestPodsOffTailnet(t *testing.T) {
	tp := beginAdmission(t)
	ensureLogin(t)

	job := scavRun(t, "--name", "offnet", "busybox:1.37", "--", "sh", "-c", "while :; do sleep 1; done")
	waitJobPod(t, job, "Running", 3*time.Minute)
	podExec := func(args ...string) (string, error) {
		return ClientKubectl(append([]string{"-n", "team-a", "exec", "job/" + job, "--"}, args...)...)
	}

	// The harness opens egress to 0.0.0.0/0, so the pod reaches the fake IdP
	// on scav-it-wan. The tailnet is all that is left out.
	idpURL := fmt.Sprintf("http://%s:%d/.well-known/openid-configuration", oidcName, oidcPort)
	if err := waitFor(30*time.Second, time.Second, func() bool {
		out, err := podExec("wget", "-q", "-T", "3", "-O-", idpURL)
		return err == nil && strings.Contains(out, issuer)
	}); err != nil {
		out, err := podExec("wget", "-q", "-T", "3", "-O-", idpURL)
		t.Fatalf("positive control: the pod cannot reach the fake IdP through its egress CIDR: %v %s", err, out)
	}

	for i := range 3 {
		// The machine reaches the peer and exec works, so a failed fetch is
		// the pod's containment.
		must(t, tp.PeerReachable(time.Minute))
		if _, err := podExec("true"); err != nil {
			t.Fatalf("attempt %d: exec into the pod fails: %v", i+1, err)
		}
		before := podfwDrops(t, false, "100.64.0.0/10")
		if out, err := podExec("wget", "-q", "-T", "3", "-O-", "http://"+tp.peerIP+":8000/"); err == nil {
			t.Fatalf("attempt %d: the pod reached the donor peer %s: %q", i+1, tp.peerIP, out)
		}
		// The NetworkPolicy leaves the tailnet out of the egress CIDR too.
		// The agent's own firewall dropping it shows that layer holds alone.
		if after := podfwDrops(t, false, "100.64.0.0/10"); after <= before {
			t.Fatalf("attempt %d: the pod firewall dropped nothing to the tailnet (%d then %d)", i+1, before, after)
		}
	}

	// The machine's own address is inside the egress CIDR, and the
	// NetworkPolicy lets it through. The pod firewall keeps the host's
	// kubelet from the pod. The client, off the machine, reaches it.
	hostIP, err := run(nil, "docker", "inspect", "-f", "{{(index .NetworkSettings.Networks \""+wanNet+"\").IPAddress}}", agentName)
	must(t, err)
	kubelet := "http://" + strings.TrimSpace(hostIP) + ":10250/"
	if out, err := ClientExec("wget", "-q", "-T", "3", "-O-", kubelet); err == nil || !strings.Contains(err.Error(), "400 Bad Request") {
		t.Fatalf("positive control: the client gets no answer from the machine's kubelet at %s: %v %s", kubelet, err, out)
	}
	before := podfwDrops(t, false, "ADDRTYPE", "LOCAL")
	if out, err := podExec("wget", "-q", "-T", "3", "-O-", kubelet); err == nil || strings.Contains(err.Error(), "400 Bad Request") {
		t.Fatalf("the pod reached the machine's kubelet at %s: %v %s", kubelet, err, out)
	}
	if after := podfwDrops(t, false, "ADDRTYPE", "LOCAL"); after <= before {
		t.Fatalf("the pod firewall dropped nothing to the host (%d then %d)", before, after)
	}

	// The bridge and the pod have IPv6 link-local addresses even on this
	// v4 cluster, so a host service bound to :: is one hop away. The
	// machine itself connects to it, the pod does not.
	ll, err := AgentSh(`ip -6 -o addr show dev cni0 scope link | awk '{print $4}' | cut -d/ -f1`)
	must(t, err)
	ll = strings.TrimSpace(ll)
	if !strings.HasPrefix(ll, "fe80:") {
		t.Fatalf("cni0 has no link-local address: %q", ll)
	}
	_ = exec.Command("docker", "rm", "-f", listenName).Run()
	if out, err := exec.Command("docker", "run", "-d", "--name", listenName, "--network", "container:"+agentName,
		"busybox:1.37", "nc", "-lk", "-p", "7777", "-e", "echo", "v6-listener-ok").CombinedOutput(); err != nil {
		t.Fatalf("docker run %s: %v\n%s", listenName, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", listenName).Run() })
	if err := waitFor(15*time.Second, time.Second, func() bool {
		out, _ := run(nil, "docker", "run", "--rm", "--network", "container:"+agentName, "busybox:1.37",
			"nc", "-w", "3", ll+"%cni0", "7777")
		return strings.Contains(out, "v6-listener-ok")
	}); err != nil {
		out, _ := run(nil, "docker", "run", "--rm", "--network", "container:"+agentName, "busybox:1.37",
			"nc", "-w", "3", ll+"%cni0", "7777")
		t.Fatalf("positive control: the machine cannot connect to its own listener at [%s%%cni0]:7777: %s", ll, out)
	}
	if out, _ := podExec("nc", "-w", "3", ll+"%eth0", "7777"); strings.Contains(out, "v6-listener-ok") {
		t.Fatalf("the pod reached the host's listener on :: at [%s%%eth0]:7777", ll)
	}
	// Again, counted by the v6 pod firewall.
	before6 := podfwDrops(t, true, "tcp", "ADDRTYPE", "LOCAL")
	_, _ = podExec("nc", "-w", "3", ll+"%eth0", "7777")
	if after := podfwDrops(t, true, "tcp", "ADDRTYPE", "LOCAL"); after <= before6 {
		t.Fatalf("the v6 pod firewall dropped nothing to the host (%d then %d)", before6, after)
	}

	cidr, err := SrvKubectl("get", "node", ctrl.node, "-o", "jsonpath={.spec.podCIDR}")
	must(t, err)
	p, err := netip.ParsePrefix(cidr)
	must(t, err)
	gw := p.Masked().Addr().Next().String()
	rc, err := podExec("cat", "/etc/resolv.conf")
	must(t, err)
	if !strings.Contains(rc, "nameserver "+gw+"\n") {
		t.Fatalf("the pod's resolv.conf does not name the gateway %s:\n%s", gw, rc)
	}
	if err := waitFor(30*time.Second, time.Second, func() bool {
		out, err := podExec("nslookup", srvName)
		return err == nil && strings.Contains(out, tp.srvIP)
	}); err != nil {
		out, _ := podExec("nslookup", srvName)
		t.Fatalf("the pod cannot resolve %s through the gateway, want %s:\n%s", srvName, tp.srvIP, out)
	}
	// Port 53 to an egress CIDR is the operator's choice, so a query sent
	// straight to an outside address is not checked here.
}

// webhookDown makes the authorization webhook refuse connections, as when
// it is not running, and breaks the API server's kept-alive ones, without stopping the rest of scav-server: the API
// server's path to the machine runs through scav-server's tailnet node.
func webhookDown(down bool) error {
	if !down {
		_, err := Exec(srvName, "sh", "-c", "nft delete table inet scav-it-webhook 2>/dev/null; true")
		return err
	}
	_, err := Exec(srvName, "sh", "-c", fmt.Sprintf(`nft -f - <<'NFT'
table inet scav-it-webhook {
  chain output {
    type filter hook output priority filter; policy accept;
    oifname "lo" tcp dport %d reject with tcp reset
  }
}
NFT`, webhookPort))
	return err
}

// failOpen is the API server's count of webhook calls that failed open.
func failOpen(t *testing.T) int {
	t.Helper()
	out, err := SrvKubectl("get", "--raw", "/metrics")
	must(t, err)
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "apiserver_authorization_webhook_evaluations_fail_open_total{") && strings.Contains(l, `name="scav-nodes"`) {
			f := strings.Fields(l)
			v, err := strconv.ParseFloat(f[len(f)-1], 64)
			must(t, err)
			n += int(v)
		}
	}
	return n
}

// leaseRenewed is the machine's node lease renew time.
func leaseRenewed(t *testing.T) string {
	t.Helper()
	out, err := SrvKubectl("-n", "kube-node-lease", "get", "lease", ctrl.node, "-o", "jsonpath={.spec.renewTime}")
	must(t, err)
	return out
}

func TestWebhookDownFailsSafe(t *testing.T) {
	beginAdmission(t)
	ensureLogin(t)
	proxyToken(t)

	// Positive controls with the webhook up.
	if _, err := ClientKubectl("get", "pods", "-n", "team-a"); err != nil {
		t.Fatalf("positive control: alice through the proxy: %v", err)
	}
	if out, err := proxyKubectl(t, "--as=oidc:up@example.org", "--as-group=scav:team-a", "get", "pods", "-n", "team-a"); err != nil {
		t.Fatalf("positive control: the proxy's identity as oidc:up: %v %s", err, out)
	}
	openBefore := failOpen(t)

	must(t, webhookDown(true))
	t.Cleanup(func() {
		if err := webhookDown(false); err != nil {
			t.Errorf("webhook back up: %v", err)
		}
	})
	start := time.Now()
	leaseBefore := leaseRenewed(t)
	for time.Since(start) < 60*time.Second {
		out, err := SrvKubectl("get", "node", ctrl.node, "--no-headers")
		if err != nil || !strings.Contains(out, " Ready") {
			t.Fatalf("%v into the outage the machine is %q %v, want Ready", time.Since(start).Round(time.Second), out, err)
		}
		if _, err := SrvKubectl("get", "pods", "-A"); err != nil {
			t.Fatalf("admin kubectl with the webhook down: %v", err)
		}
		time.Sleep(5 * time.Second)
	}
	if l := leaseRenewed(t); l == leaseBefore {
		t.Fatalf("the machine's lease was not renewed in 60 s with the webhook down: %s", l)
	}
	if n := failOpen(t); n <= openBefore {
		t.Fatalf("the API server counted no scav-nodes call failing open (%d then %d), so the webhook was not down", openBefore, n)
	}

	// The proxy's identity can do nothing, under names not in the decision
	// cache. An impersonation is Forbidden. Any other request fails on the
	// webhook it cannot reach, as the Deny failure policy has it.
	refused := fmt.Sprintf("127.0.0.1:%d: connect: connection refused", webhookPort)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--as=oidc:down@example.org", "--as-group=scav:team-a", "get", "--raw", "/api/v1/namespaces/team-a/pods"},
			`User "system:serviceaccount:kube-system:scav-proxy" cannot impersonate resource "users"`},
		{[]string{"get", "pods", "-n", "team-a"}, refused},
		{[]string{"auth", "whoami"}, refused},
	} {
		out, err := proxyKubectl(t, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("the proxy's identity with the webhook down, %v: %v %s, want %q", c.args, err, out, c.want)
		}
		t.Logf("the proxy's identity with the webhook down, %v: %s", c.args, c.want)
	}
	out, err := ClientKubectl("get", "pods", "-n", "team-a")
	if err == nil {
		t.Fatalf("alice through the proxy with the webhook down: %s", out)
	}
	t.Logf("alice through the proxy with the webhook down: %v", err)
}

func TestRetiredNodeRefused(t *testing.T) {
	tp := beginAdmission(t)
	t.Cleanup(func() {
		if err := tp.ctrlLeave(); err != nil {
			t.Errorf("the retired machine leaves: %v", err)
		}
	})

	// The kubelet's credentials, taken before the retirement, as an owner
	// might.
	for _, f := range []string{"client-kubelet.crt", "client-kubelet.key"} {
		b, err := AgentExec("cat", "/var/lib/rancher/k3s/agent/"+f)
		must(t, err)
		if _, err := run(strings.NewReader(b), "docker", "exec", "-i", srvName, "sh", "-c", "cat > /tmp/retired-"+f); err != nil {
			t.Fatal(err)
		}
	}
	kubelet := func(args ...string) (string, error) {
		return Exec(srvName, "sh", "-c", `printf 'apiVersion: v1\nkind: Config\n' > /tmp/empty.kubeconfig
exec kubectl --kubeconfig /tmp/empty.kubeconfig --server https://127.0.0.1:6443 --insecure-skip-tls-verify \
  --client-certificate /tmp/retired-client-kubelet.crt --client-key /tmp/retired-client-kubelet.key `+strings.Join(args, " "))
	}
	if out, err := kubelet("get", "node", ctrl.node); err != nil {
		t.Fatalf("positive control: the kubelet's credentials before retirement: %v %s", err, out)
	}

	if _, _, err := ScavServer("machine", "retire", ctrl.machineID); err != nil {
		t.Fatal(err)
	}
	retired := time.Now()
	want := "scav: node " + ctrl.node + " is retired"
	// Each try reads a different object, so no allowed decision is cached.
	var last string
	i := 0
	if err := waitFor(10*time.Second, 500*time.Millisecond, func() bool {
		i++
		out, err := kubelet("get", "--raw", fmt.Sprintf("/api/v1/namespaces/kube-system/configmaps/retired-probe-%d", i))
		last = out
		if err != nil {
			last = err.Error()
		}
		return strings.Contains(last, want)
	}); err != nil {
		t.Fatalf("the retired node's request after 10 s: %s, want %q", last, want)
	}
	t.Logf("retired node refused %v after the retirement", time.Since(retired).Round(time.Millisecond))
}
