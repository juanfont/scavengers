//go:build integration

package integration

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

var skipReason string

func TestMain(m *testing.M) {
	skip, err := setup()
	if err != nil {
		fmt.Fprintf(os.Stderr, "integration setup: %v\n", err)
		teardown()
		os.Exit(1)
	}
	skipReason = skip
	code := m.Run()
	teardown()
	os.Exit(code)
}

// begin starts a test from a lending agent and an empty tenant namespace,
// and dumps the agent log if the test fails.
func begin(t *testing.T) {
	t.Helper()
	if skipReason != "" {
		t.Skip(skipReason)
	}
	must(t, startNode())
	must(t, HookDelay(0))
	must(t, CleanNamespace())
	must(t, Release())
	mark, err := LogMark(t.Name())
	must(t, err)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent log since the test began:\n%s", AgentLogSince(mark))
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// borrower starts a restartPolicy Never pod and waits for it to run.
func borrower(t *testing.T, name string) Container {
	t.Helper()
	must(t, Pod(name, "Never", ""))
	cs, err := WaitRunning(1, 2*time.Minute)
	must(t, err)
	return cs[0]
}

func noneStartedAfter(t *testing.T, since time.Time, when string) {
	t.Helper()
	if late := StartedAfter(since); len(late) > 0 {
		t.Fatalf("%s: tenant containers started after the gate shut:\n%s", when, strings.Join(late, "\n"))
	}
}

// startsSeen is the positive control for noneStartedAfter: once a pod
// created after before is running, StartedAfter(before) must list it, or
// an empty list later proves nothing.
func startsSeen(t *testing.T, before time.Time) {
	t.Helper()
	got := StartedAfter(before)
	for _, s := range got {
		if strings.HasPrefix(s, "cannot ") {
			t.Fatalf("positive control: %s", s)
		}
	}
	if len(got) == 0 {
		t.Fatal("positive control: StartedAfter lists no start for a pod created after the mark and running, so its empty answers prove nothing")
	}
}

func noneRunning(t *testing.T, when string) {
	t.Helper()
	cs, err := RunningTenants()
	must(t, err)
	if len(cs) > 0 {
		t.Fatalf("%s: tenant containers running: %v", when, cs)
	}
}

func reclaim(t *testing.T) {
	t.Helper()
	out, err := Scav("reclaim", "--wait")
	if err != nil {
		t.Fatalf("scav reclaim: %v", err)
	}
	t.Logf("scav reclaim: %s", strings.TrimSpace(out))
}

var yoursRE = regexp.MustCompile(`machine is yours \(([^)]+)\)`)

// 1. The owner runs a command while a borrower fills the card. The command
// starts every time.
func TestExecWithBorrowerFillingCard(t *testing.T) {
	begin(t)
	const runs = 20
	var walls, totals []time.Duration
	for i := range runs {
		if i > 0 {
			must(t, Release())
		}
		name := fmt.Sprintf("borrower-%d", i)
		borrower(t, name)
		start := time.Now()
		out, err := Scav("exec", "--", "true")
		wall := time.Since(start)
		if err != nil {
			t.Fatalf("run %d: scav exec: %v", i+1, err)
		}
		m := yoursRE.FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("run %d: no handover in %q", i+1, out)
		}
		total, err := time.ParseDuration(m[1])
		must(t, err)
		noneRunning(t, fmt.Sprintf("run %d after exec", i+1))
		walls, totals = append(walls, wall), append(totals, total)
		t.Logf("run %2d: reclaim %v, scav exec wall %v (wall includes docker exec)", i+1, total, wall.Round(time.Millisecond))
		if _, err := Kubectl("-n", tenantNS, "delete", "pod", name, "--wait=false"); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("reclaim (agent): p50 %v max %v", percentile(totals, 0.5), percentile(totals, 1))
	t.Logf("scav exec wall:  p50 %v max %v", percentile(walls, 0.5).Round(time.Millisecond), percentile(walls, 1).Round(time.Millisecond))
}

// 2. A GPU job the owner started without telling Scav: the borrower goes
// and the machine is owner-held, then cools down when the job ends.
func TestUnannouncedHostJob(t *testing.T) {
	begin(t)
	borrower(t, "borrower")
	pid, err := StartHostProcess()
	must(t, err)
	defer KillNodePID(pid)
	start := time.Now()
	must(t, FakeExtra(fmt.Sprintf("%d %d true", pid, 4<<30)))
	var st Status
	err = waitFor(10*time.Second, 200*time.Millisecond, func() bool {
		cs, err := RunningTenants()
		if err != nil || len(cs) > 0 {
			return false
		}
		st, err = ScavStatus()
		return err == nil && st.Phase == "owner-held"
	})
	if err != nil {
		t.Fatalf("within 10 s of the host job: borrower not gone or machine not owner-held (status %+v): %v", st, err)
	}
	t.Logf("borrower gone and owner-held %v after the host job appeared", time.Since(start).Round(time.Millisecond))

	must(t, KillNodePID(pid))
	must(t, FakeExtra())
	err = waitFor(15*time.Second, 200*time.Millisecond, func() bool {
		st, err = ScavStatus()
		return err == nil && st.Phase == "cooldown"
	})
	if err != nil {
		t.Fatalf("host job ended, phase %q, want cooldown: %v", st.Phase, err)
	}
}

// 3. The owner reclaims with the kubelet and API server dead and containerd
// gone with them. The kill falls back to cgroup.kill and still verifies.
func TestReclaimWithKubeletStopped(t *testing.T) {
	begin(t)
	c := borrower(t, "borrower")
	// The borrower has been on the card a while, long enough for the fake
	// GPU to have seen it.
	time.Sleep(5 * time.Second)
	pid, err := ContainerPID(c.ID)
	must(t, err)
	cg, err := NodeSh(fmt.Sprintf("sed -n 's/^0:://p' /proc/%d/cgroup", pid))
	must(t, err)
	cg = strings.TrimSpace(cg)
	defer func() {
		if err := RestartNode(); err != nil {
			t.Error(err)
			return
		}
		if err := StartAgent(); err != nil {
			t.Error(err)
		}
	}()

	mark, err := LogMark("t3 runtime down")
	must(t, err)
	must(t, KillK3s())
	// containerd is a child of k3s and usually goes with it. If it still
	// answers, kill it by pid, or the fallback is never exercised.
	if err := waitContainerdDown(15 * time.Second); err != nil {
		t.Logf("containerd still answers after k3s was killed, killing it")
		must(t, KillContainerd())
		if err := waitContainerdDown(15 * time.Second); err != nil {
			t.Fatal("containerd still answers after it was killed, the test proves nothing")
		}
	}
	t.Logf("k3s and containerd are down")
	if PIDGone(pid) {
		t.Fatalf("borrower pid %d died with k3s, the test proves nothing", pid)
	}

	reclaim(t)
	if !PIDGone(pid) {
		t.Fatalf("borrower pid %d still running after reclaim", pid)
	}
	fallback := regexp.MustCompile(`reclaim: killed by cgroup\.kill, the runtime did not stop them: \[[^]]*\b` + c.ID[:12] + `\b`)
	if log := AgentLogSince(mark); !fallback.MatchString(log) {
		t.Fatalf("the agent log does not show the borrower %s killed by cgroup.kill:\n%s", c.ID[:12], log)
	}
	procs, err := NodeSh(fmt.Sprintf("cat /sys/fs/cgroup%s/cgroup.procs 2>/dev/null; true", cg))
	must(t, err)
	if strings.TrimSpace(procs) != "" {
		t.Fatalf("borrower cgroup %s still has processes: %s", cg, procs)
	}
}

// 4. A start admitted by the hook and held just after it, then a reclaim.
// Nothing tenant runs after reclaim returns, and with NRI the container
// never runs at all.
func TestStartHeldAfterHook(t *testing.T) {
	begin(t)
	// The t4 pod never runs, so a control pod checks that StartedAfter
	// sees starts at all. It is gone before t4 is created.
	before := time.Now()
	borrower(t, "t4-control")
	startsSeen(t, before)
	must(t, CleanNamespace())
	must(t, HookDelay(5*time.Second))
	mark, err := LogMark("t4 pod")
	must(t, err)
	created := time.Now()
	must(t, Pod("t4", "Never", ""))
	admitted := regexp.MustCompile(`hook: admitted \S+ team-a/t4`)
	if err := waitFor(2*time.Minute, 50*time.Millisecond, func() bool {
		return admitted.MatchString(AgentLogSince(mark))
	}); err != nil {
		t.Fatalf("the hook never admitted t4: %v", err)
	}
	reclaim(t)
	returned := time.Now()
	noneRunning(t, "when reclaim returned")
	must(t, HookDelay(0))
	time.Sleep(6 * time.Second) // past the hook delay
	noneRunning(t, "after the hook delay")
	noneStartedAfter(t, returned, "after reclaim returned")
	noneStartedAfter(t, created, "with NRI, since the pod was created")

	// NRI refused the start, so the pod failed. This agent has not joined
	// and has no report to send, but the refusal reached the report path
	// with the pod's UID.
	uid, err := Kubectl("-n", tenantNS, "get", "pod", "t4", "-o", "jsonpath={.metadata.uid}")
	must(t, err)
	want := "report: refused start of " + tenantNS + "/t4 (" + strings.TrimSpace(uid) + ") not reported, the machine has not joined"
	if err := waitFor(10*time.Second, 200*time.Millisecond, func() bool {
		return strings.Contains(AgentLogSince(mark), want)
	}); err != nil {
		t.Fatalf("the agent log does not have %q", want)
	}
}

// 5. The agent restarts, then the node reboots, while the owner holds the
// machine and a restartPolicy Always pod keeps asking. Nothing starts.
func TestAgentRestartAndReboot(t *testing.T) {
	begin(t)
	before := time.Now()
	must(t, Pod("t5", "Always", ""))
	_, err := WaitRunning(1, 2*time.Minute)
	must(t, err)
	startsSeen(t, before)
	reclaim(t)
	shut := time.Now()

	must(t, StopAgent())
	time.Sleep(5 * time.Second) // kubelet retries with the agent down
	noneStartedAfter(t, shut, "agent down")
	must(t, StartAgent())
	time.Sleep(5 * time.Second)
	noneStartedAfter(t, shut, "agent restarted")

	must(t, RestartNode())
	time.Sleep(10 * time.Second) // node up, no agent yet
	noneStartedAfter(t, shut, "node rebooted, agent not started")
	must(t, StartAgent())
	st, err := ScavStatus()
	must(t, err)
	if st.Phase != "owner-held" {
		t.Fatalf("after reboot the machine is %q, want owner-held", st.Phase)
	}
	time.Sleep(10 * time.Second)
	noneStartedAfter(t, shut, "node rebooted, agent started")
	noneRunning(t, "end")
	n, err := Refusals("t5")
	must(t, err)
	t.Logf("hook refusals recorded by kubelet: %d", n)
	if n < 1 {
		t.Fatal("no hook refusal recorded, so no restart was attempted and the test proves nothing")
	}
}

// 6. A plain sidecar and a native sidecar restart during a hold. Every
// restart is refused.
func TestSidecarRestartDuringHold(t *testing.T) {
	begin(t)
	before := time.Now()
	must(t, Pod("t6", "Always", `  - name: sidecar
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "while true; do sleep 1; done"]
  initContainers:
  - name: native-sidecar
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    restartPolicy: Always
    command: ["sh", "-c", "while true; do sleep 1; done"]
`))
	_, err := WaitRunning(3, 2*time.Minute)
	must(t, err)
	startsSeen(t, before)
	reclaim(t)
	shut := time.Now()
	for end := shut.Add(20 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Second) {
		noneStartedAfter(t, shut, "during the hold")
	}
	noneStartedAfter(t, shut, "after 20 s")
	noneRunning(t, "after 20 s")
	n, err := Refusals("t6")
	must(t, err)
	t.Logf("hook refusals recorded by kubelet: %d", n)
	if n < 1 {
		t.Fatal("no hook refusal recorded, so no restart was attempted and the test proves nothing")
	}
}

// 7. The owner already has 8 GiB on the card when they reclaim. Only Scav
// processes count, so verification passes.
func TestOwnerMemoryAlreadyOnCard(t *testing.T) {
	begin(t)
	borrower(t, "borrower")
	pid, err := StartHostProcess()
	must(t, err)
	defer KillNodePID(pid)
	defer FakeExtra()
	mark, err := LogMark("t7 owner memory")
	must(t, err)
	must(t, FakeExtra(fmt.Sprintf("%d %d true", pid, 8<<30)))
	reclaim(t)
	noneRunning(t, "after reclaim")
	st, err := ScavStatus()
	must(t, err)
	if st.Phase != "owner-held" {
		t.Fatalf("machine is %q with holds %v, want owner-held", st.Phase, st.Holds)
	}
	if log := AgentLogSince(mark); strings.Contains(log, "reclaim: failed") {
		t.Fatalf("a reclaim failed with the owner's memory on the card:\n%s", log)
	}
}
