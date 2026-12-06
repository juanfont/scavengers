package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	"sigs.k8s.io/yaml"

	"github.com/juanfont/scavengers/internal/cli/session"
	"github.com/juanfont/scavengers/internal/joinproto"
)

var testClasses = []joinproto.ClassSlot{
	{Name: "big", CPU: "16", Memory: "64Gi"},
	{Name: "small", CPU: "4", Memory: "16Gi"},
}

// runSession logs in as alice, in the teams the proxy reports.
func runSession(t *testing.T, idp *fakeIdP) {
	t.Helper()
	env(t)
	idp.classes = testClasses
	f := &session.File{Server: idp.URL, APIServer: idp.URL + "/k8s/", Issuer: idp.URL, ClientID: "scav-cli",
		IDToken: idp.mint(t, time.Now().Add(time.Hour), "", ""), RefreshToken: "rt1", Expiry: time.Now().Add(time.Hour)}
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = Main(append([]string{"run"}, args...), &o, &e)
	return code, o.String(), e.String()
}

func TestRunTwoTeams(t *testing.T) {
	idp := newFakeIdP(t)
	idp.proxyGroups = []string{"scav:vision", "scav:ml"}
	runSession(t, idp)
	var posts atomic.Int32
	idp.jobs = func(http.ResponseWriter, *http.Request) { posts.Add(1) }
	code, _, stderr := runCLI("busybox", "--", "true")
	if code != 2 || !strings.Contains(stderr, "you are in teams ml, vision; pick one with --team") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if posts.Load() != 0 {
		t.Fatal("a request was made")
	}
}

func TestRunNoTeamAndTeamsError(t *testing.T) {
	idp := newFakeIdP(t)
	idp.proxyGroups = []string{"system:authenticated"}
	runSession(t, idp)
	if code, _, stderr := runCLI("busybox"); code != 2 || !strings.Contains(stderr, "you are in no scav team") {
		t.Fatalf("no team: code %d stderr %q", code, stderr)
	}
	idp.proxyFail = true
	code, _, stderr := runCLI("busybox")
	if code != 1 || !strings.Contains(stderr, "cannot tell your teams: ") || !strings.Contains(stderr, "; pick one with --team") {
		t.Fatalf("teams error: code %d stderr %q", code, stderr)
	}
}

func TestRunDryRun(t *testing.T) {
	idp := newFakeIdP(t)
	runSession(t, idp)
	var posts atomic.Int32
	idp.jobs = func(http.ResponseWriter, *http.Request) { posts.Add(1) }
	code, stdout, stderr := runCLI("--dry-run", "-o", "yaml", "--class", "big", "--env", "A=1", "ghcr.io/acme/train:v1", "--", "python", "t.py")
	if code != 0 {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if posts.Load() != 0 {
		t.Fatal("a request was made")
	}
	var j batchv1.Job
	if err := yaml.UnmarshalStrict([]byte(stdout), &j); err != nil {
		t.Fatalf("%v\n%s", err, stdout)
	}
	c := j.Spec.Template.Spec.Containers[0]
	cpu, mem := c.Resources.Limits["cpu"], c.Resources.Limits["memory"]
	if j.Namespace != "ml" || j.GenerateName != "train-" || cpu.String() != "16" || mem.String() != "64Gi" ||
		strings.Join(c.Command, " ") != "python t.py" || c.Env[0].Name != "A" {
		t.Fatalf("job %s", stdout)
	}
	if strings.Contains(stdout, "creationTimestamp") || strings.Contains(stdout, "\nstatus:") {
		t.Fatalf("noise in\n%s", stdout)
	}
}

func TestRunSubmits(t *testing.T) {
	idp := newFakeIdP(t)
	runSession(t, idp)
	type seen struct {
		method, path, auth, ctype string
		body                      []byte
	}
	got := make(chan seen, 1)
	idp.jobs = func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), b}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"kind":"Job","metadata":{"name":"train-x7k2p","namespace":"ml"}}`))
	}
	code, stdout, stderr := runCLI("--team", "ml", "--backoff", "8", "--uid", "2000", "--storage", "50Gi", "--name", "", "train:v1")
	if code != 0 || stdout != "job ml/train-x7k2p submitted\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
	}
	s := <-got
	if s.method != "POST" || s.path != "/k8s/apis/batch/v1/namespaces/ml/jobs" || s.ctype != "application/json" ||
		s.auth != "Bearer "+mustToken(t) {
		t.Fatalf("request %+v", s)
	}
	var j batchv1.Job
	if err := json.Unmarshal(s.body, &j); err != nil {
		t.Fatal(err)
	}
	c := j.Spec.Template.Spec.Containers[0]
	cpu, st := c.Resources.Limits["cpu"], c.Resources.Limits["ephemeral-storage"]
	// No class given, so the smallest slot.
	if *j.Spec.BackoffLimit != 8 || *j.Spec.Template.Spec.SecurityContext.RunAsUser != 2000 || cpu.String() != "4" || st.String() != "50Gi" || j.GenerateName != "train-" {
		t.Fatalf("job %s", s.body)
	}
}

func mustToken(t *testing.T) string {
	t.Helper()
	f, err := session.Load()
	if err != nil {
		t.Fatal(err)
	}
	return f.IDToken
}

func TestRunTeamSkipsLookup(t *testing.T) {
	idp := newFakeIdP(t)
	idp.proxyFail = true
	runSession(t, idp)
	code, stdout, stderr := runCLI("--team", "ml", "--cpu", "2", "--memory", "8Gi", "--dry-run", "-o", "yaml", "busybox")
	if code != 0 || !strings.Contains(stdout, "namespace: ml") {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

func TestRunPolicyError(t *testing.T) {
	idp := newFakeIdP(t)
	runSession(t, idp)
	idp.jobs = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","code":422,"reason":"Invalid","message":"scav rule backoff: backoffLimit must be at least 6, so reclaims do not use it up"}`))
	}
	code, stdout, stderr := runCLI("--team", "ml", "--backoff", "1", "busybox")
	if code != 1 || stdout != "" || stderr != "scav rule backoff: backoffLimit must be at least 6, so reclaims do not use it up\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

func TestRunUnknownClassAndUsage(t *testing.T) {
	idp := newFakeIdP(t)
	runSession(t, idp)
	if code, _, stderr := runCLI("--team", "ml", "--class", "huge", "busybox"); code != 2 || !strings.Contains(stderr, "unknown class huge") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if code, _, _ := runCLI("--team", "ml"); code != 2 {
		t.Fatalf("no image: code %d", code)
	}
	if code, _, _ := runCLI("--team", "ml", "busybox", "true"); code != 2 {
		t.Fatalf("command without --: code %d", code)
	}
	if code, _, _ := runCLI("--team", "ml", "--env", "NOEQUALS", "busybox"); code != 2 {
		t.Fatalf("bad env: code %d", code)
	}
}

func TestRunNoSession(t *testing.T) {
	env(t)
	code, _, stderr := runCLI("busybox")
	if code != 1 || !strings.Contains(stderr, "run scav login") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
}
