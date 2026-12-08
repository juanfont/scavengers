//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
)

// The controller tests run on the server topology before the server tests,
// with a machine of their own: team-a, class fake-1g, and an agent that
// reports every second, cools down for 5 s and needs a reconcile after 20 s
// of silence. Each test starts from that machine lending with no tenants.
// The first server test makes the machine leave.

const (
	ctrlClass = "fake-1g"
	ctrlTeam  = tenantNS
	otherTeam = "team-b"
	heldTaint = "scav.dev/held"
	// reclaimedCond is the pod condition the server sets on a pod a reclaim
	// killed.
	reclaimedCond = "scav.dev/Reclaimed"
	needsMsg      = "will reconcile once it lists the live pods"
)

// ctrlAgentArgs is how the controller tests run the agent.
var ctrlAgentArgs = append(append([]string(nil), joinedAgentArgs...),
	"--report-interval=1s", "--cooldown=5s", "--unreconciled-after=20s")

// ctrl is the controller tests' machine.
var ctrl struct {
	joined    bool
	err       error
	machineID string
	node      string
}

// beginController starts a controller test: the topology, the machine joined
// and approved once, then lending with no tenants and its quota in Kueue.
func beginController(t *testing.T) *Topology {
	t.Helper()
	tp := beginTopology(t)
	if ctrl.err != nil {
		t.Fatalf("needs the controller tests' machine, which did not join: %v", ctrl.err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("scav agent log, last lines:\n%s", AgentLogTail(80))
			t.Logf("scav-server log, last lines:\n%s", ServerLogTail(60))
		}
	})
	if !ctrl.joined {
		if ctrl.err = ctrlJoin(t); ctrl.err != nil {
			t.Fatalf("controller tests' machine: %v", ctrl.err)
		}
		ctrl.joined = true
	}
	must(t, ctrlReset(t))
	return tp
}

// ctrlJoin adds the machine to team-a, joins it, starts the agent and
// approves it.
func ctrlJoin(t *testing.T) error {
	start := time.Now()
	stdout, stderr, err := ScavServer("machine", "add", "--owner", machineOwner, "--class", ctrlClass, "--team", ctrlTeam)
	if err != nil {
		return err
	}
	m := addedRE.FindStringSubmatch(stderr)
	if m == nil {
		return fmt.Errorf("machine add said %q", stderr)
	}
	ctrl.machineID, ctrl.node = m[1], "scav-"+m[1]+"-1"
	out, err := ScavJoin(strings.TrimSpace(stdout))
	if err != nil {
		return err
	}
	if want := "joined as " + ctrl.node + ", waiting for approval\n"; out != want {
		return fmt.Errorf("scav join said %q, want %q", out, want)
	}
	if err := startJoinedAgentWith(ctrlAgentArgs); err != nil {
		return err
	}
	if err := waitFor(4*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("get", "node", ctrl.node, "--no-headers")
		return err == nil && strings.Contains(out, " Ready")
	}); err != nil {
		return fmt.Errorf("node %s not Ready: %w", ctrl.node, err)
	}
	if _, _, err := ScavServer("enrolment", "approve", ctrl.machineID); err != nil {
		return err
	}
	if err := waitFor(time.Minute, time.Second, func() bool {
		n, ok := getNode(t, ctrl.node)
		return ok && n.Metadata.Labels[labelGPUClass] == ctrlClass
	}); err != nil {
		return fmt.Errorf("node %s not labelled after approval: %w", ctrl.node, err)
	}
	t.Logf("controller machine %s joined and approved in %v", ctrl.machineID, time.Since(start).Round(time.Millisecond))
	return nil
}

// ctrlReset puts the machine back to lending with no tenants, its fake card
// on the node and its quota in team-a's queue.
func ctrlReset(t *testing.T) error {
	if err := ctrlThaw(); err != nil {
		return err
	}
	if _, err := AgentExec(scavBin, "status"); err != nil {
		if err := startJoinedAgentWith(ctrlAgentArgs); err != nil {
			return err
		}
	}
	st, err := agentStatus()
	if err != nil {
		return err
	}
	if st.Phase != "lending" || len(st.Holds) != 0 {
		// scav release would wait out the cooldown. A missing state file
		// starts the agent lending, as the agent tests' Release does.
		if err := StopJoinedAgent(); err != nil {
			return err
		}
		if _, err := AgentExec("rm", "-f", stateFile); err != nil {
			return err
		}
		if err := startJoinedAgentWith(ctrlAgentArgs); err != nil {
			return err
		}
	}
	if err := ctrlCleanTenants(); err != nil {
		return err
	}
	return waitLends(t, 2*time.Minute)
}

// ctrlCleanTenants deletes every Job and pod in team-a and waits until no
// tenant container runs on the machine.
func ctrlCleanTenants() error {
	if _, err := SrvKubectl("-n", ctrlTeam, "delete", "jobs", "--all", "--wait=false"); err != nil {
		return err
	}
	if _, err := SrvKubectl("-n", ctrlTeam, "delete", "pods", "--all", "--grace-period=0", "--force", "--wait=false"); err != nil {
		return err
	}
	if err := waitFor(2*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("-n", ctrlTeam, "get", "pods,jobs", "-o", "name")
		return err == nil && strings.TrimSpace(out) == ""
	}); err != nil {
		return fmt.Errorf("team-a's pods and jobs not deleted: %w", err)
	}
	return waitFor(time.Minute, time.Second, func() bool {
		ids, err := agentTenants()
		return err == nil && len(ids) == 0
	})
}

// waitLends waits until team-a's queue has the machine's card and its node no
// held taint, putting the fake card back on the node when the kubelet took it.
func waitLends(t *testing.T, timeout time.Duration) error {
	var q queueState
	var held bool
	err := waitFor(timeout, time.Second, func() bool {
		if err := ensureFakeGPU(ctrl.node); err != nil {
			return false
		}
		var err error
		q, err = clusterQueue(ctrlTeam)
		if err != nil {
			return false
		}
		n, _ := getNode(t, ctrl.node)
		held = n.held()
		return q.gpus[ctrlClass] == 1 && !held
	})
	if err != nil {
		st, _ := agentStatus()
		return fmt.Errorf("machine not lending: team-a quota %v, held %v, agent %+v", q.gpus, held, st)
	}
	return nil
}

// ensureFakeGPU gives the node one nvidia.com/gpu through a status patch, as
// spike/kueue did, when it has none. The kubelet zeroes it when it registers
// again. This is a test-only step.
func ensureFakeGPU(node string) error {
	out, err := SrvKubectl("get", "node", node, "-o", `jsonpath={.status.capacity.nvidia\.com/gpu} {.status.allocatable.nvidia\.com/gpu}`)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) == "1 1" {
		return nil
	}
	logf("test-only: giving %s one fake nvidia.com/gpu through a status patch, it had %q", node, strings.TrimSpace(out))
	_, err = SrvKubectl("patch", "node", node, "--subresource=status", "--type=json", "-p",
		`[{"op":"add","path":"/status/capacity/nvidia.com~1gpu","value":"1"},`+
			`{"op":"add","path":"/status/allocatable/nvidia.com~1gpu","value":"1"}]`)
	return err
}

// held reports whether the node carries the held taint.
func (n nodeJSON) held() bool {
	for _, t := range n.Spec.Taints {
		if t.Key == heldTaint && t.Value == "true" && t.Effect == "NoSchedule" {
			return true
		}
	}
	return false
}

// queueState is the part of a team's ClusterQueue the tests read.
type queueState struct {
	stopPolicy string
	// gpus is the nvidia.com/gpu nominal quota by flavor.
	gpus map[string]int64
}

func clusterQueue(team string) (queueState, error) {
	out, err := SrvKubectl("get", "clusterqueue", team, "-o", "json")
	if err != nil {
		return queueState{}, err
	}
	var cq struct {
		Spec struct {
			StopPolicy     string `json:"stopPolicy"`
			ResourceGroups []struct {
				Flavors []struct {
					Name      string `json:"name"`
					Resources []struct {
						Name         string `json:"name"`
						NominalQuota string `json:"nominalQuota"`
					} `json:"resources"`
				} `json:"flavors"`
			} `json:"resourceGroups"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(out), &cq); err != nil {
		return queueState{}, err
	}
	q := queueState{stopPolicy: cq.Spec.StopPolicy, gpus: map[string]int64{}}
	for _, g := range cq.Spec.ResourceGroups {
		for _, f := range g.Flavors {
			for _, r := range f.Resources {
				if r.Name != "nvidia.com/gpu" {
					continue
				}
				n, err := strconv.ParseInt(r.NominalQuota, 10, 64)
				if err != nil {
					return queueState{}, fmt.Errorf("%s quota %q: %w", team, r.NominalQuota, err)
				}
				q.gpus[f.Name] = n
			}
		}
	}
	return q, nil
}

// agentStatus is scav status on the joined machine.
func agentStatus() (Status, error) {
	out, err := AgentExec(scavBin, "status")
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

// waitHeld waits until team-a's queue has no card for the machine and its
// node carries the held taint, and returns how long that took.
func waitHeld(t *testing.T, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	var q queueState
	var held bool
	err := waitFor(timeout, 200*time.Millisecond, func() bool {
		var err error
		if q, err = clusterQueue(ctrlTeam); err != nil {
			return false
		}
		n, _ := getNode(t, ctrl.node)
		held = n.held()
		return q.gpus[ctrlClass] == 0 && held
	})
	if err != nil {
		return 0, fmt.Errorf("after %v team-a quota %v, held taint %v", time.Since(start).Round(time.Millisecond), q.gpus, held)
	}
	return time.Since(start), nil
}

// jobManifest is a team-a Job that takes one card and never retries. It exits 1
// once /tmp/die exists. With
// ignoreReclaim it carries the podFailurePolicy rule that spares a reclaimed
// pod the retry.
func jobManifest(name string, ignoreReclaim bool) string {
	policy := ""
	if ignoreReclaim {
		policy = `
  podFailurePolicy:
    rules:
    - action: Ignore
      onPodConditions: [{type: ` + reclaimedCond + `}]`
	}
	return fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s, namespace: %s}
spec:
  backoffLimit: 0%s
  template:
    spec:
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      restartPolicy: Never
      dnsPolicy: Default
      terminationGracePeriodSeconds: 1
      containers:
      - name: main
        image: busybox:1.37
        imagePullPolicy: IfNotPresent
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
        command: ["sh", "-c", "while [ ! -f /tmp/die ]; do sleep 1; done; exit 1"]
        resources:
          limits: {nvidia.com/gpu: 1}
`, name, ctrlTeam, policy)
}

// podState is the part of a pod the tests read.
type podState struct {
	Metadata struct {
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"metadata"`
	Spec struct {
		NodeName string `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type, Status, Reason string
		} `json:"conditions"`
	} `json:"status"`
}

func (p podState) condition(typ string) (status, reason string) {
	for _, c := range p.Status.Conditions {
		if c.Type == typ {
			return c.Status, c.Reason
		}
	}
	return "", ""
}

// jobPods lists the pods of a team-a Job.
func jobPods(job string) ([]podState, error) {
	out, err := SrvKubectl("-n", ctrlTeam, "get", "pods", "-l", "job-name="+job, "-o", "json")
	if err != nil {
		return nil, err
	}
	var v struct {
		Items []podState `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return nil, err
	}
	return v.Items, nil
}

// runJob creates a Job and waits for its pod to run on the machine.
func runJob(t *testing.T, name string, ignoreReclaim bool) podState {
	t.Helper()
	must(t, SrvKubectlApply(jobManifest(name, ignoreReclaim)))
	var pods []podState
	if err := waitFor(3*time.Minute, time.Second, func() bool {
		pods, _ = jobPods(name)
		return len(pods) == 1 && pods[0].Status.Phase == "Running" && pods[0].Spec.NodeName == ctrl.node
	}); err != nil {
		desc, _ := SrvKubectl("-n", ctrlTeam, "describe", "job,pods,workloads")
		t.Fatalf("job %s not running on %s: %+v\n%s", name, ctrl.node, pods, desc)
	}
	return pods[0]
}

// jobCondition is the status of a Job's condition, empty without it.
func jobCondition(job, typ string) string {
	out, _ := SrvKubectl("-n", ctrlTeam, "get", "job", job, "-o",
		fmt.Sprintf(`jsonpath={.status.conditions[?(@.type=="%s")].status}`, typ))
	return strings.TrimSpace(out)
}

// serverLogLines is how many lines scav-server's log has.
func serverLogLines(t *testing.T) int {
	t.Helper()
	out, err := Exec(srvName, "sh", "-c", "wc -l < "+serverLog)
	must(t, err)
	n, err := strconv.Atoi(strings.TrimSpace(out))
	must(t, err)
	return n
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

// serverLogAfter is scav-server's log after its first n lines, without
// colours.
func serverLogAfter(n int) string {
	out, _ := Exec(srvName, "tail", "-n", fmt.Sprintf("+%d", n+1), serverLog)
	return ansiRE.ReplaceAllString(out, "")
}

// agentReclaim runs scav reclaim --wait on the machine.
func agentReclaim(t *testing.T) {
	t.Helper()
	out, err := AgentExec(scavBin, "reclaim", "--wait")
	must(t, err)
	if !yoursRE.MatchString(out) {
		t.Fatalf("scav reclaim said %q", out)
	}
	t.Logf("scav reclaim: %s", strings.TrimSpace(out))
}

// agentRelease runs scav release on the machine.
func agentRelease(t *testing.T) {
	t.Helper()
	out, err := AgentExec(scavBin, "release")
	must(t, err)
	t.Logf("scav release: %s", strings.TrimSpace(out))
}

func TestQuotaFollowsLending(t *testing.T) {
	beginController(t)

	q, err := clusterQueue(ctrlTeam)
	must(t, err)
	other, err := clusterQueue(otherTeam)
	must(t, err)
	if q.gpus[ctrlClass] != 1 || other.gpus[ctrlClass] != 0 {
		t.Fatalf("fake-1g cards: team-a %d, team-b %d, want 1 and 0", q.gpus[ctrlClass], other.gpus[ctrlClass])
	}
	if _, ok := other.gpus[ctrlClass]; !ok {
		t.Fatalf("team-b's queue does not list fake-1g: %v", other.gpus)
	}

	start := time.Now()
	agentReclaim(t)
	took, err := waitHeld(t, 5*time.Second)
	if err != nil {
		t.Fatalf("after scav reclaim: %v", err)
	}
	t.Logf("quota 0 and held taint %v after scav reclaim returned, %v after it began",
		took.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))

	agentRelease(t)
	released := time.Now()
	// The quota stays at 0 through the cooldown. The queue is read after
	// the agent says cooldown, so each sample is inside it.
	samples := 0
	for time.Since(released) < 10*time.Second {
		st, err := agentStatus()
		must(t, err)
		if st.Phase != "cooldown" {
			break
		}
		q, err := clusterQueue(ctrlTeam)
		must(t, err)
		if st, err := agentStatus(); err != nil || st.Phase != "cooldown" {
			break
		}
		if q.gpus[ctrlClass] != 0 {
			t.Fatalf("team-a quota %v during the cooldown, %v after scav release, want 0", q.gpus, time.Since(released).Round(time.Millisecond))
		}
		samples++
		time.Sleep(200 * time.Millisecond)
	}
	if samples < 5 {
		t.Fatalf("only %d samples of the quota during the cooldown", samples)
	}
	t.Logf("quota 0 in %d samples during the cooldown", samples)
	must(t, waitLends(t, 20*time.Second))
	t.Logf("quota 1 and no held taint %v after scav release, cooldown 5 s", time.Since(released).Round(time.Millisecond))
}

func TestReclaimCostsNoRetry(t *testing.T) {
	beginController(t)

	// One Job reclaimed again and again. Each reclaim marks the pod, takes it
	// off the Job controller's books and requeues the Workload, so the Job
	// keeps its retry and runs again as fast after the fifth reclaim as after
	// the first. Before this, Kubernetes and Kueue doubled their wait each time.
	pod := runJob(t, "spared", true)
	var waits []time.Duration
	for i := 1; i <= 5; i++ {
		lines := serverLogLines(t)
		agentReclaim(t)
		if i == 1 {
			if err := waitFor(10*time.Second, 200*time.Millisecond, func() bool {
				pods, _ := jobPods("spared")
				for _, p := range pods {
					if p.Metadata.UID == pod.Metadata.UID {
						st, reason := p.condition(reclaimedCond)
						return st == "True" && reason == "Reclaimed"
					}
				}
				// Gone means Kueue suspended the Job and its pod was deleted.
				return true
			}); err != nil {
				t.Fatalf("the reclaimed pod %s has no %s condition", pod.Metadata.Name, reclaimedCond)
			}
			log := serverLogAfter(lines)
			m := regexp.MustCompile(`marked reclaimed pod.*since_report=([0-9.]+)`).FindStringSubmatch(log)
			if m == nil {
				t.Fatalf("scav-server did not log marking the pod:\n%s", log)
			}
			t.Logf("scav-server marked the pod %s ms after it received the report", m[1])
		}
		// While the machine is held the Workload is requeued and waits.
		if err := waitFor(30*time.Second, 500*time.Millisecond, func() bool {
			on, marked := workloadState(t, "spared")
			return on && !marked
		}); err != nil {
			on, marked := workloadState(t, "spared")
			t.Fatalf("reclaim %d: workload of spared active=%v marked=%v 30 s later", i, on, marked)
		}
		if c := jobCondition("spared", "Failed"); c != "" {
			t.Fatalf("reclaim %d: job spared has Failed %q", i, c)
		}
		agentRelease(t)
		start := time.Now()
		pod = waitJobRunning(t, "spared", pod.Metadata.UID, time.Minute)
		waits = append(waits, time.Since(start))
		t.Logf("reclaim %d: job spared running again %v after scav release", i, waits[i-1].Round(time.Millisecond))
	}
	// Release waits out the 5 s cooldown, so 20 s leaves room for a pod start
	// and still fails the doubling, which reached 80 s by the fifth reclaim.
	for i, w := range waits {
		if w > 20*time.Second {
			t.Fatalf("reclaim %d: job spared took %v to run again, want under 20 s: %v", i+1, w, waits)
		}
	}
	if f := jobFailed(t, "spared"); f != "" && f != "0" {
		t.Fatalf("job spared counts %s failed pods after 5 reclaims", f)
	}

	// The finalizer alone keeps the retry. A Job without the rule survives a
	// reclaim too.
	_, err := SrvKubectl("-n", ctrlTeam, "delete", "job", "spared", "--wait=false")
	must(t, err)
	must(t, ctrlCleanTenants())
	must(t, waitLends(t, time.Minute))
	plain := runJob(t, "plain", false)
	agentReclaim(t)
	time.Sleep(10 * time.Second)
	if c := jobCondition("plain", "Failed"); c != "" {
		t.Fatalf("job plain without the rule has Failed %q after a reclaim", c)
	}
	agentRelease(t)
	plain = waitJobRunning(t, "plain", plain.Metadata.UID, time.Minute)

	// Positive control: the same Job fails when its own process does.
	_, err = SrvKubectl("-n", ctrlTeam, "exec", plain.Metadata.Name, "--", "touch", "/tmp/die")
	must(t, err)
	start := time.Now()
	if err := waitFor(time.Minute, time.Second, func() bool { return jobCondition("plain", "Failed") == "True" }); err != nil {
		t.Fatal("positive control: job plain did not fail when its process exited 1")
	}
	t.Logf("positive control: job plain failed %v after its process exited 1", time.Since(start).Round(time.Millisecond))
}

// waitJobRunning waits for a pod of job other than old to run on the machine.
func waitJobRunning(t *testing.T, job, old string, timeout time.Duration) podState {
	t.Helper()
	var pods []podState
	var found podState
	if err := waitFor(timeout, 250*time.Millisecond, func() bool {
		pods, _ = jobPods(job)
		for _, p := range pods {
			if p.Metadata.UID != old && p.Status.Phase == "Running" && p.Spec.NodeName == ctrl.node {
				found = p
				return true
			}
		}
		return false
	}); err != nil {
		desc, _ := SrvKubectl("-n", ctrlTeam, "describe", "job,workloads")
		t.Fatalf("job %s does not run again: %+v, Failed %q\n%s", job, pods, jobCondition(job, "Failed"), desc)
	}
	return found
}

// workloadState says whether the Workload of a team-a Job is active and
// whether it carries the server's requeue mark.
func workloadState(t *testing.T, job string) (active, marked bool) {
	t.Helper()
	out, err := SrvKubectl("-n", ctrlTeam, "get", "workloads", "-o", "json")
	must(t, err)
	var v struct {
		Items []struct {
			Metadata struct {
				Annotations     map[string]string       `json:"annotations"`
				OwnerReferences []struct{ Name string } `json:"ownerReferences"`
			} `json:"metadata"`
			Spec struct {
				Active *bool `json:"active"`
			} `json:"spec"`
		} `json:"items"`
	}
	must(t, json.Unmarshal([]byte(out), &v))
	for _, w := range v.Items {
		for _, o := range w.Metadata.OwnerReferences {
			if o.Name == job {
				_, marked = w.Metadata.Annotations["scav.dev/reclaim-requeue"]
				return w.Spec.Active == nil || *w.Spec.Active, marked
			}
		}
	}
	return false, false
}

// jobFailed is a Job's status.failed, empty when unset.
func jobFailed(t *testing.T, job string) string {
	t.Helper()
	out, err := SrvKubectl("-n", ctrlTeam, "get", "job", job, "-o", "jsonpath={.status.failed}")
	must(t, err)
	return strings.TrimSpace(out)
}

func TestStaleReportTaints(t *testing.T) {
	beginController(t)

	start := time.Now()
	must(t, StopJoinedAgent())
	// A report is fresh for 15 s and the controller passes every 2 s.
	if _, err := waitHeld(t, 30*time.Second-time.Since(start)); err != nil {
		t.Fatalf("with the agent stopped: %v", err)
	}
	t.Logf("quota 0 and held taint %v after the agent began to stop", time.Since(start).Round(time.Millisecond))

	start = time.Now()
	must(t, startJoinedAgentWith(ctrlAgentArgs))
	must(t, waitLends(t, 3*time.Minute))
	t.Logf("quota 1 and no held taint %v after the agent started again", time.Since(start).Round(time.Millisecond))
}

func TestAdminHoldReachesAgent(t *testing.T) {
	beginController(t)
	defer func() { _, _, _ = ScavServer("machine", "release", ctrl.machineID) }()

	st, err := agentStatus()
	must(t, err)
	if st.Phase != "lending" || len(st.Holds) != 0 {
		t.Fatalf("positive control: the agent is %+v before the hold, want lending with no holds", st)
	}
	out, _, err := ScavServer("machine", "hold", ctrl.machineID, "--note", "integration test")
	must(t, err)
	t.Logf("machine hold: %s", strings.TrimSpace(out))
	start := time.Now()
	if err := waitFor(15*time.Second, 200*time.Millisecond, func() bool {
		st, err = agentStatus()
		return err == nil && st.Phase == "quarantined" && len(st.Holds) == 1 && st.Holds[0] == "admin"
	}); err != nil {
		t.Fatalf("after machine hold the agent is %+v, want quarantined with the admin hold", st)
	}
	t.Logf("agent quarantined with the admin hold %v after machine hold", time.Since(start).Round(time.Millisecond))
	saved, err := AgentExec("cat", stateFile)
	must(t, err)
	if !strings.Contains(saved, `"admin":{`) || !strings.Contains(saved, "integration test") {
		t.Fatalf("the admin hold is not in the agent's state file: %s", saved)
	}
	if _, err := waitHeld(t, 10*time.Second); err != nil {
		t.Fatalf("after machine hold: %v", err)
	}

	out, _, err = ScavServer("machine", "release", ctrl.machineID)
	must(t, err)
	t.Logf("machine release: %s", strings.TrimSpace(out))
	start = time.Now()
	if err := waitFor(15*time.Second, 200*time.Millisecond, func() bool {
		st, err = agentStatus()
		return err == nil && st.Phase == "lending" && len(st.Holds) == 0
	}); err != nil {
		t.Fatalf("after machine release the agent is %+v, want lending with no holds", st)
	}
	t.Logf("agent lending %v after machine release", time.Since(start).Round(time.Millisecond))
	must(t, waitLends(t, 20*time.Second))
}

// containerRunning reports whether a container runs on the machine.
func containerRunning(id string) bool {
	out, err := AgentExec("crictl", "inspect", "-o", "go-template", "--template", "{{.status.state}}", id)
	return err == nil && strings.TrimSpace(out) == "CONTAINER_RUNNING"
}

// podContainer is the running container of a team-a pod on the machine.
func podContainer(t *testing.T, pod string) string {
	t.Helper()
	out, err := AgentExec("crictl", "ps", "--state", "running", "-q",
		"--label", "io.kubernetes.pod.namespace="+ctrlTeam, "--label", "io.kubernetes.pod.name="+pod)
	must(t, err)
	ids := strings.Fields(out)
	if len(ids) != 1 {
		t.Fatalf("running containers of pod %s: %v, want one", pod, ids)
	}
	return ids[0]
}

// k3sPID is the pid of the k3s agent the joined agent supervises.
func k3sPID(t *testing.T) string {
	t.Helper()
	out, err := AgentSh(fmt.Sprintf(`a=$(cat %s)
for d in /proc/[0-9]*; do
  s=$(cat $d/stat 2>/dev/null) || continue
  set -- ${s##*\) }
  [ "$2" = "$a" ] || continue
  case "$(cat $d/comm)" in k3s*) echo ${d#/proc/};; esac
done`, agentPIDFile))
	must(t, err)
	pids := strings.Fields(out)
	if len(pids) != 1 {
		t.Fatalf("k3s children of the agent: %v, want one", pids)
	}
	return pids[0]
}

// blackoutRules cut the machine off from the server: every packet to it and
// from it, UDP for WireGuard and STUN and TCP to Headscale, DERP and the
// portal. They go first in the raw table, ahead of the fence.
var blackoutRules = [][]string{
	{"OUTPUT", "-d", "$SRV_IP", "-j", "DROP"},
	{"PREROUTING", "-s", "$SRV_IP", "-j", "DROP"},
}

func blackout(on bool) error {
	var script strings.Builder
	for _, r := range blackoutRules {
		rule := strings.Join(r[1:], " ")
		if on {
			fmt.Fprintf(&script, "iptables -t raw -I %s 1 %s\n", r[0], rule)
		} else {
			fmt.Fprintf(&script, "while iptables -t raw -D %s %s 2>/dev/null; do :; done\n", r[0], rule)
		}
	}
	_, err := AgentSh(script.String())
	return err
}

// ctrlThaw lifts a blackout and wakes a frozen k3s, which a failed test can
// leave behind.
func ctrlThaw() error {
	if err := blackout(false); err != nil {
		return err
	}
	_, err := AgentSh(`for d in /proc/[0-9]*; do
  case "$(cat $d/comm 2>/dev/null)" in k3s*) kill -CONT ${d#/proc/} 2>/dev/null;; esac
done; true`)
	return err
}

func TestUnreconciledWorkReconciles(t *testing.T) {
	beginController(t)
	defer func() {
		if err := ctrlThaw(); err != nil {
			t.Error(err)
		}
	}()

	live := runJob(t, "live", false)
	liveID := podContainer(t, live.Metadata.Name)
	must(t, SrvKubectlApply(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: orphan, namespace: %s}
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
    command: ["sh", "-c", "while true; do sleep 1; done"]
`, ctrlTeam, labelMachine, ctrl.machineID)))
	if err := waitFor(2*time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("-n", ctrlTeam, "get", "pod", "orphan", "-o", "jsonpath={.status.phase}")
		return err == nil && out == "Running"
	}); err != nil {
		t.Fatal("pod orphan not running")
	}
	orphanID := podContainer(t, "orphan")

	// The kubelet must not act on the deletion, or it kills the orphan
	// itself and the agent proves nothing.
	k3s := k3sPID(t)
	mark, err := AgentLogMark(t.Name())
	must(t, err)
	_, err = AgentExec("kill", "-STOP", k3s)
	must(t, err)
	must(t, blackout(true))
	start := time.Now()
	t.Logf("k3s %s frozen, machine cut off from the server", k3s)

	if err := waitFor(45*time.Second, 500*time.Millisecond, func() bool {
		return strings.Contains(AgentLogSinceMark(mark), needsMsg)
	}); err != nil {
		t.Fatalf("the agent did not log that it needs a reconcile:\n%s", AgentLogSinceMark(mark))
	}
	t.Logf("agent needs a reconcile %v into the blackout", time.Since(start).Round(time.Millisecond))
	saved, err := AgentExec("cat", stateFile)
	must(t, err)
	if !strings.Contains(saved, `"NeedsReconcile":true`) {
		t.Fatalf("NeedsReconcile not saved: %s", saved)
	}
	// The control plane is down. Nothing is killed.
	if !containerRunning(liveID) || !containerRunning(orphanID) {
		t.Fatalf("during the blackout: live running %v, orphan running %v, want both", containerRunning(liveID), containerRunning(orphanID))
	}
	if st, err := agentStatus(); err != nil || st.Phase != "lending" {
		t.Fatalf("during the blackout the agent is %+v, %v, want lending", st, err)
	}

	_, err = SrvKubectl("-n", ctrlTeam, "delete", "pod", "orphan", "--force", "--grace-period=0")
	must(t, err)
	if out, _ := SrvKubectl("-n", ctrlTeam, "get", "pod", "orphan", "--ignore-not-found", "-o", "name"); strings.TrimSpace(out) != "" {
		t.Fatalf("pod orphan still in the API after the forced delete: %s", out)
	}
	// Positive control: the orphan's container still runs, so a kill after
	// the blackout is the agent's.
	if !containerRunning(orphanID) {
		t.Fatalf("positive control: the orphan's container %.12s stopped before the blackout ended", orphanID)
	}
	t.Logf("blackout lasted %v", time.Since(start).Round(time.Millisecond))
	must(t, blackout(false))
	unblocked := time.Now()

	var l string
	if err := waitFor(90*time.Second, 500*time.Millisecond, func() bool {
		l = AgentLogSinceMark(mark)
		return strings.Contains(l, "reconcile: done") || strings.Contains(l, "reconcile failed")
	}); err != nil {
		t.Fatalf("no reconcile after the blackout:\n%s", l)
	}
	t.Logf("agent reconciled %v after the blackout ended", time.Since(unblocked).Round(time.Millisecond))
	killed := regexp.MustCompile(`reconcile: killed \[([^\]]*)\]`).FindAllStringSubmatch(l, -1)
	if len(killed) != 1 || killed[0][1] != orphanID[:12] {
		t.Fatalf("the agent killed %v, want only the orphan %.12s:\n%s", killed, orphanID, l)
	}
	if !strings.Contains(l, "reconcile: done") {
		t.Fatalf("reconcile failed:\n%s", l)
	}
	if containerRunning(orphanID) {
		t.Fatalf("the orphan's container %.12s still runs", orphanID)
	}
	if !containerRunning(liveID) {
		t.Fatalf("the live pod's container %.12s was killed", liveID)
	}
	saved, err = AgentExec("cat", stateFile)
	must(t, err)
	if strings.Contains(saved, `"NeedsReconcile":true`) {
		t.Fatalf("NeedsReconcile still set: %s", saved)
	}
	if st, err := agentStatus(); err != nil || st.Phase != "lending" || len(st.Holds) != 0 {
		t.Fatalf("after the reconcile the agent is %+v, %v, want lending with no holds", st, err)
	}

	_, err = AgentExec("kill", "-CONT", k3s)
	must(t, err)
	must(t, waitLends(t, 2*time.Minute))
	if !containerRunning(liveID) {
		t.Fatalf("the live pod's container %.12s stopped after k3s woke", liveID)
	}
}

func TestHoldAll(t *testing.T) {
	beginController(t)
	defer func() { _, _, _ = ScavServer("release", "--all") }()

	out, _, err := ScavServer("hold", "--all")
	must(t, err)
	t.Logf("hold --all: %s", strings.TrimSpace(out))
	var q queueState
	if err := waitFor(15*time.Second, 500*time.Millisecond, func() bool {
		q, err = clusterQueue(ctrlTeam)
		return err == nil && q.stopPolicy == "Hold"
	}); err != nil {
		t.Fatalf("team-a's stopPolicy %q after hold --all, want Hold", q.stopPolicy)
	}
	must(t, SrvKubectlApply(jobManifest("waits", false)))
	time.Sleep(20 * time.Second)
	if pods, err := jobPods("waits"); err != nil || len(pods) != 0 {
		t.Fatalf("job waits has pods %+v, %v during hold --all", pods, err)
	}
	suspended, err := SrvKubectl("-n", ctrlTeam, "get", "job", "waits", "-o", "jsonpath={.spec.suspend}")
	must(t, err)
	if suspended != "true" {
		t.Fatalf("job waits has suspend %q during hold --all, want true", suspended)
	}

	out, _, err = ScavServer("release", "--all")
	must(t, err)
	t.Logf("release --all: %s", strings.TrimSpace(out))
	start := time.Now()
	var pods []podState
	if err := waitFor(2*time.Minute, time.Second, func() bool {
		pods, _ = jobPods("waits")
		return len(pods) == 1 && pods[0].Status.Phase == "Running" && pods[0].Spec.NodeName == ctrl.node
	}); err != nil {
		t.Fatalf("job waits not running after release --all: %+v", pods)
	}
	t.Logf("job waits running %v after release --all", time.Since(start).Round(time.Millisecond))
}

// ctrlLeave makes the controller tests' machine leave, so the server tests
// join it afresh. It does nothing when the machine has not joined.
func (tp *Topology) ctrlLeave() error {
	if !ctrl.joined {
		return nil
	}
	logf("the controller tests' machine leaves")
	if err := ctrlThaw(); err != nil {
		return err
	}
	_, _, _ = ScavServer("release", "--all")
	if _, err := SrvKubectl("-n", ctrlTeam, "delete", "jobs", "--all", "--wait=false"); err != nil {
		return err
	}
	if _, err := SrvKubectl("-n", ctrlTeam, "delete", "pods", "--all", "--grace-period=0", "--force", "--wait=false"); err != nil {
		return err
	}
	if err := StopJoinedAgent(); err != nil {
		return err
	}
	if out, err := AgentExec(scavBin, "leave"); err != nil {
		return fmt.Errorf("scav leave: %w: %s", err, out)
	}
	if err := waitFor(time.Minute, time.Second, func() bool {
		out, err := SrvKubectl("get", "node", ctrl.node, "--ignore-not-found", "-o", "name")
		return err == nil && strings.TrimSpace(out) == ""
	}); err != nil {
		return fmt.Errorf("node %s not deleted after leave", ctrl.node)
	}
	// The server tests join this machine again, as a new node. That works
	// only because leave removed k3s's node identity and the cni0 bridge.
	if err := k3sCleaned(); err != nil {
		return fmt.Errorf("after leave: %w", err)
	}
	ctrl.joined = false
	return nil
}

// nodeQuantity reads a node's capacity or allocatable resource as a quantity.
func nodeQuantity(t *testing.T, node, field, res string) resource.Quantity {
	t.Helper()
	out, err := SrvKubectl("get", "node", node, "-o", "jsonpath={.status."+field+"."+res+"}")
	must(t, err)
	q, err := resource.ParseQuantity(strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("node %s %s %s = %q: %v", node, field, res, out, err)
	}
	return q
}

// TestNodeReservesForOwner checks the node leaves out the owner's reservation
// and the kubelet limits pod pids, as the server's node config says.
func TestNodeReservesForOwner(t *testing.T) {
	beginController(t)

	cpu := nodeQuantity(t, ctrl.node, "capacity", "cpu")
	cpu.Sub(nodeQuantity(t, ctrl.node, "allocatable", "cpu"))
	if want := resource.MustParse("2"); cpu.Cmp(want) != 0 {
		t.Fatalf("capacity minus allocatable cpu = %s, want 2", cpu.String())
	}
	// The kubelet's eviction threshold comes out of memory as well.
	mem := nodeQuantity(t, ctrl.node, "capacity", "memory")
	mem.Sub(nodeQuantity(t, ctrl.node, "allocatable", "memory"))
	if want := resource.MustParse("4Gi"); mem.Cmp(want) < 0 {
		t.Fatalf("capacity minus allocatable memory = %s, want at least 4Gi", mem.String())
	}
	conf, err := AgentExec("cat", "/var/lib/scav/k3s-agent.yaml")
	must(t, err)
	if want := `kubelet-arg: ["pod-max-pids=4096", "system-reserved=cpu=2,memory=4Gi"]`; !strings.Contains(conf, want) {
		t.Fatalf("k3s-agent.yaml lacks %s:\n%s", want, conf)
	}
}
