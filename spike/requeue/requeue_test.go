//go:build integration

// Package requeue measures how long a Job waits for its next pod after each
// reclaim, on the cluster spike/requeue/up.sh starts. Throwaway spike code.
//
//	RQ_KUBECONFIG=... RQ_SCENARIO=A RQ_MODE=baseline go test -tags integration -v -timeout 120m ./spike/requeue/
package requeue

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/juanfont/scavengers/internal/cli/jobspec"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/controller"
)

const (
	ns   = "team-a"
	team = "team-a"
)

// RQ_PREFIX names the cluster's containers, as in up.sh.
var (
	prefix = getenv("RQ_PREFIX", "rq")
	nodeA  = prefix + "-gpu1"
	nodeB  = prefix + "-gpu2"
)

var (
	workloadGVR = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "workloads"}
	cqGVR       = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "clusterqueues"}
)

type env struct {
	t    *testing.T
	ctx  context.Context
	kube kubernetes.Interface
	dyn  dynamic.Interface
	job  string
	mode string
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func newEnv(t *testing.T) *env {
	cfgPath := os.Getenv("RQ_KUBECONFIG")
	if cfgPath == "" {
		t.Skip("RQ_KUBECONFIG not set")
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.QPS, cfg.Burst = 100, 200
	// The API server is reached through docker exec, see stdiobridge.
	cfg.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dockerConn(ctx)
	}
	return &env{
		t:    t,
		ctx:  context.Background(),
		kube: kubernetes.NewForConfigOrDie(cfg),
		dyn:  dynamic.NewForConfigOrDie(cfg),
		mode: getenv("RQ_MODE", "baseline"),
	}
}

func (e *env) logf(format string, args ...any) {
	fmt.Printf("%s "+format+"\n", append([]any{time.Now().Format("15:04:05.000")}, args...)...)
}

func (e *env) setHeld(node string, held bool) {
	n, err := e.kube.CoreV1().Nodes().Get(e.ctx, node, metav1.GetOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	var taints []corev1.Taint
	for _, tt := range n.Spec.Taints {
		if tt.Key != controller.TaintHeld {
			taints = append(taints, tt)
		}
	}
	if held {
		taints = append(taints, corev1.Taint{Key: controller.TaintHeld, Value: "true", Effect: corev1.TaintEffectNoSchedule})
	}
	n.Spec.Taints = taints
	if _, err := e.kube.CoreV1().Nodes().Update(e.ctx, n, metav1.UpdateOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

// setQuota sets team-a's GPU quota, the way the controller follows lending.
func (e *env) setQuota(gpus int) {
	p := fmt.Sprintf(`[{"op":"replace","path":"/spec/resourceGroups/0/flavors/0/resources/2/nominalQuota","value":"%d"}]`, gpus)
	if _, err := e.dyn.Resource(cqGVR).Patch(e.ctx, team, k8stypes.JSONPatchType, []byte(p), metav1.PatchOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

// kill stops every team-a container on node with timeout 0, as the agent's
// reclaim does through CRI.
func (e *env) kill(node string) {
	out, err := exec.Command("docker", "exec", node, "sh", "-c",
		`ids=$(crictl ps -q --label io.kubernetes.pod.namespace=team-a); [ -n "$ids" ] && crictl stop -t 0 $ids >/dev/null; echo $ids`).CombinedOutput()
	if err != nil {
		e.t.Fatalf("kill on %s: %v %s", node, err, out)
	}
}

func (e *env) pods() []corev1.Pod {
	l, err := e.kube.CoreV1().Pods(ns).List(e.ctx, metav1.ListOptions{LabelSelector: "batch.kubernetes.io/job-name=" + e.job})
	if err != nil {
		e.t.Fatal(err)
	}
	return l.Items
}

func ready(p corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// running returns the Job's running pod other than not, if any.
func (e *env) running(not k8stypes.UID) *corev1.Pod {
	for _, p := range e.pods() {
		if p.UID != not && p.Status.Phase == corev1.PodRunning && p.DeletionTimestamp == nil {
			return &p
		}
	}
	return nil
}

func (e *env) waitRunning(not k8stypes.UID, timeout time.Duration) (*corev1.Pod, time.Time) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if p := e.running(not); p != nil {
			return p, time.Now()
		}
		time.Sleep(100 * time.Millisecond)
	}
	e.t.Fatalf("no running pod within %v", timeout)
	return nil, time.Time{}
}

func (e *env) workload() *unstructured.Unstructured {
	l, err := e.dyn.Resource(workloadGVR).Namespace(ns).List(e.ctx, metav1.ListOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, w := range l.Items {
		for _, o := range w.GetOwnerReferences() {
			if o.Kind == "Job" && o.Name == e.job {
				return &w
			}
		}
	}
	return nil
}

func wlCond(w *unstructured.Unstructured, typ string) (string, string) {
	conds, _, _ := unstructured.NestedSlice(w.Object, "status", "conditions")
	for _, c := range conds {
		m := c.(map[string]any)
		if m["type"] == typ {
			return fmt.Sprint(m["status"]), fmt.Sprint(m["reason"])
		}
	}
	return "", ""
}

func (e *env) wlSummary() string {
	w := e.workload()
	if w == nil {
		return "no workload"
	}
	rs, _, _ := unstructured.NestedMap(w.Object, "status", "requeueState")
	_, ev := wlCond(w, "Evicted")
	adm, _ := wlCond(w, "Admitted")
	return fmt.Sprintf("admitted=%s evicted=%s requeue=%v", adm, ev, rs)
}

func (e *env) waitPodsReady(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if w := e.workload(); w != nil {
			if s, _ := wlCond(w, "PodsReady"); s == "True" {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	e.t.Fatalf("workload not PodsReady within %v", timeout)
}

func (e *env) failed() int32 {
	j, err := e.kube.BatchV1().Jobs(ns).Get(e.ctx, e.job, metav1.GetOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	return j.Status.Failed
}

func (e *env) createJob() {
	o := jobspec.Options{
		Name: e.job, Team: ns, Image: "busybox:1.37",
		Command: []string{"sh", "-c", "while true; do sleep 1; done"},
		CPU:     resource.MustParse("100m"), Memory: resource.MustParse("64Mi"), Storage: resource.MustParse("100Mi"),
		UID: 1000, Backoff: 6,
	}
	j := jobspec.Build(o)
	j.Spec.Template.Spec.Containers[0].ImagePullPolicy = corev1.PullIfNotPresent
	// Every Job of an earlier run goes, so its quota and card are free.
	bg := metav1.DeletePropagationForeground
	_ = e.kube.BatchV1().Jobs(ns).DeleteCollection(e.ctx, metav1.DeleteOptions{PropagationPolicy: &bg}, metav1.ListOptions{})
	for {
		l, err := e.kube.BatchV1().Jobs(ns).List(e.ctx, metav1.ListOptions{})
		pods, err2 := e.kube.CoreV1().Pods(ns).List(e.ctx, metav1.ListOptions{})
		if err == nil && err2 == nil && len(l.Items) == 0 && len(pods.Items) == 0 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if _, err := e.kube.BatchV1().Jobs(ns).Create(e.ctx, j, metav1.CreateOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

// mark is what the controller does when the agent reports the pod reclaimed.
func (e *env) mark(p *corev1.Pod) {
	n, err := controller.MarkReclaimed(e.ctx, e.kube, p.Spec.NodeName, []string{team},
		[]joinproto.PodRef{{Namespace: p.Namespace, Name: p.Name, UID: string(p.UID)}})
	if err != nil || n != 1 {
		e.t.Fatalf("mark %s: %d %v", p.Name, n, err)
	}
}

// fix runs the candidate controller actions after the mark. RQ_MODE joins
// them with "+".
func (e *env) fix(p *corev1.Pod) {
	for _, m := range strings.Split(e.mode, "+") {
		switch m {
		case "baseline":
		case "unfinalize":
			e.unfinalize(p)
		case "delete":
			// Delete the reclaimed pod once the Job controller has seen it fail.
			e.waitFailedSeen(p)
			e.deletePod(p)
		case "delete-now":
			e.deletePod(p)
		case "deactivate":
			e.deactivate()
		case "delete-wl":
			e.deleteWorkload()
		default:
			e.t.Fatalf("unknown mode %s", m)
		}
	}
}

func (e *env) deletePod(p *corev1.Pod) {
	if err := e.kube.CoreV1().Pods(ns).Delete(e.ctx, p.Name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &p.UID},
	}); err != nil && !apierrors.IsNotFound(err) {
		e.t.Fatal(err)
	}
}

// unfinalize removes the Job controller's tracking finalizer, so the Job
// controller skips the pod when it fails and never records the failure.
func (e *env) unfinalize(p *corev1.Pod) {
	patch := fmt.Sprintf(`{"metadata":{"uid":%q,"$deleteFromPrimitiveList/finalizers":["batch.kubernetes.io/job-tracking"]}}`, p.UID)
	if _, err := e.kube.CoreV1().Pods(ns).Patch(e.ctx, p.Name, k8stypes.StrategicMergePatchType, []byte(patch), metav1.PatchOptions{}); err != nil && !apierrors.IsNotFound(err) {
		e.t.Fatal(err)
	}
}

// deleteWorkload deletes the Job's Workload. Kueue stops the Job and makes a
// new Workload for it once its pods are gone.
func (e *env) deleteWorkload() {
	w := e.workload()
	if err := e.dyn.Resource(workloadGVR).Namespace(ns).Delete(e.ctx, w.GetName(), metav1.DeleteOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

// waitFailedSeen waits until the pod is Failed and the Job controller has
// removed its tracking finalizer, so it has been accounted.
func (e *env) waitFailedSeen(p *corev1.Pod) {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		cur, err := e.kube.CoreV1().Pods(ns).Get(e.ctx, p.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return
		}
		if err != nil {
			e.t.Fatal(err)
		}
		fin := false
		for _, f := range cur.Finalizers {
			if f == "batch.kubernetes.io/job-tracking" {
				fin = true
			}
		}
		if cur.Status.Phase == corev1.PodFailed && !fin {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatalf("pod %s not accounted within 30s", p.Name)
}

func (e *env) setActive(active bool) {
	w := e.workload()
	for i := 0; w == nil && i < 50; i++ {
		time.Sleep(200 * time.Millisecond)
		w = e.workload()
	}
	if w == nil {
		e.t.Fatal("no workload")
	}
	p := fmt.Sprintf(`{"spec":{"active":%t}}`, active)
	if _, err := e.dyn.Resource(workloadGVR).Namespace(ns).Patch(e.ctx, w.GetName(), k8stypes.MergePatchType, []byte(p), metav1.PatchOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

// deactivate sets the Workload inactive, waits for Kueue to suspend the Job,
// and sets it active again.
func (e *env) deactivate() {
	e.setActive(false)
	deadline := time.Now().Add(30 * time.Second)
	for {
		j, err := e.kube.BatchV1().Jobs(ns).Get(e.ctx, e.job, metav1.GetOptions{})
		if err != nil {
			e.t.Fatal(err)
		}
		if j.Spec.Suspend != nil && *j.Spec.Suspend {
			break
		}
		if time.Now().After(deadline) {
			e.t.Fatal("job not suspended within 30s")
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.logf("  suspended: %s", e.wlSummary())
	e.setActive(true)
}

// lag waits RQ_LAG after the kill, to stand for a slow report from the agent.
func (e *env) lag() {
	if d, err := time.ParseDuration(os.Getenv("RQ_LAG")); err == nil {
		time.Sleep(d)
	}
}

func secs(d time.Duration) string { return strconv.FormatFloat(d.Seconds(), 'f', 1, 64) }

func (e *env) n() int {
	n, _ := strconv.Atoi(getenv("RQ_N", "7"))
	return n
}

// TestScenarioA is a free card on the other node. Each reclaim hits the node
// the Job runs on. The delay is from the kill to the replacement Running.
func TestScenarioA(t *testing.T) {
	e := newEnv(t)
	e.job = "a-" + strings.ReplaceAll(e.mode, "+", "-")
	e.setHeld(nodeA, false)
	e.setHeld(nodeB, false)
	e.setQuota(2)
	e.createJob()
	p, _ := e.waitRunning("", 3*time.Minute)
	e.waitPodsReady(2 * time.Minute)
	runFor, _ := time.ParseDuration(getenv("RQ_RUN", "15s"))
	fmt.Printf("RESULT scenario=A mode=%s\n", e.mode)
	for i := 1; i <= e.n(); i++ {
		time.Sleep(runFor)
		node := p.Spec.NodeName
		before := e.failed()
		e.setHeld(node, true)
		e.setQuota(1)
		t0 := time.Now()
		e.kill(node)
		e.lag()
		e.mark(p)
		markAfter := time.Since(t0)
		e.fix(p)
		np, at := e.waitRunning(p.UID, 20*time.Minute)
		created := np.CreationTimestamp.Sub(t0.Truncate(time.Second))
		delay := at.Sub(t0)
		after := e.failed()
		fmt.Printf("RESULT A %s reclaim=%d delay=%ss created=%ss mark=%dms failed=%d->%d from=%s to=%s %s\n",
			e.mode, i, secs(delay), secs(created), markAfter.Milliseconds(), before, after, node, np.Spec.NodeName, e.wlSummary())
		e.setHeld(node, false)
		e.setQuota(2)
		e.waitPodsReady(5 * time.Minute)
		p = np
	}
}

// TestScenarioB has no free card. nodeB stays held, so the Job only fits on
// nodeA. The delay is from the release to the next pod Running.
func TestScenarioB(t *testing.T) {
	e := newEnv(t)
	e.job = "b-" + strings.ReplaceAll(e.mode, "+", "-")
	e.setHeld(nodeA, false)
	e.setHeld(nodeB, true)
	e.setQuota(1)
	e.createJob()
	p, _ := e.waitRunning("", 3*time.Minute)
	e.waitPodsReady(2 * time.Minute)
	hold, _ := time.ParseDuration(getenv("RQ_HOLD", "60s"))
	runFor, _ := time.ParseDuration(getenv("RQ_RUN", "15s"))
	fmt.Printf("RESULT scenario=B mode=%s hold=%v\n", e.mode, hold)
	for i := 1; i <= e.n(); i++ {
		time.Sleep(runFor)
		before := e.failed()
		e.setHeld(nodeA, true)
		e.setQuota(0)
		t0 := time.Now()
		e.kill(nodeA)
		e.lag()
		e.mark(p)
		markAfter := time.Since(t0)
		e.fix(p)
		time.Sleep(hold - time.Since(t0))
		if r := e.running(p.UID); r != nil {
			t.Fatalf("pod %s running on a held node", r.Name)
		}
		duringHold := e.wlSummary()
		tr := time.Now()
		e.setHeld(nodeA, false)
		e.setQuota(1)
		np, at := e.waitRunning(p.UID, 20*time.Minute)
		delay := at.Sub(tr)
		created := np.CreationTimestamp.Sub(tr.Truncate(time.Second))
		after := e.failed()
		fmt.Printf("RESULT B %s reclaim=%d delay=%ss created=%ss mark=%dms failed=%d->%d hold[%s] now[%s]\n",
			e.mode, i, secs(delay), secs(created), markAfter.Milliseconds(), before, after, duringHold, e.wlSummary())
		e.waitPodsReady(5 * time.Minute)
		p = np
	}
	e.setHeld(nodeB, false)
}

// dockerConn is a net.Conn to the API server over docker exec's stdio.
func dockerConn(ctx context.Context) (net.Conn, error) {
	cmd := exec.Command("docker", "exec", "-i", prefix+"-srv", "/bin/stdiobridge", "127.0.0.1:6443")
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &pipeConn{r: out, w: in, cmd: cmd}, nil
}

type pipeConn struct {
	r   io.ReadCloser
	w   io.WriteCloser
	cmd *exec.Cmd
}

func (c *pipeConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *pipeConn) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c *pipeConn) Close() error {
	c.w.Close()
	c.r.Close()
	_ = c.cmd.Process.Kill()
	go c.cmd.Wait()
	return nil
}
func (c *pipeConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *pipeConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }
