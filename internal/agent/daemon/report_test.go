package daemon

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/api"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/reclaim"
	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// hungServer is a server that takes every report and never answers, until
// the test ends.
type hungServer struct {
	mu       sync.Mutex
	entered  []joinproto.Report
	returned int
	release  chan struct{}
}

func (h *hungServer) post(_ context.Context, body []byte) ([]byte, error) {
	var rep joinproto.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		return nil, err
	}
	h.mu.Lock()
	h.entered = append(h.entered, rep)
	h.mu.Unlock()
	<-h.release
	h.mu.Lock()
	h.returned++
	h.mu.Unlock()
	return nil, errors.New("released")
}

func (h *hungServer) reclaimed() []joinproto.PodRef {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []joinproto.PodRef
	for _, r := range h.entered {
		out = append(out, r.Reclaimed...)
	}
	return out
}

// usePost replaces the report post for the test and counts its builds.
func usePost(t *testing.T, post func(context.Context, []byte) ([]byte, error)) *int {
	t.Helper()
	var mu sync.Mutex
	built := 0
	old := reportPost
	reportPost = func(node, string, *mldsa.PrivateKey) func(context.Context, []byte) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		built++
		return post
	}
	t.Cleanup(func() { reportPost = old })
	return &built
}

func writeIdentity(t *testing.T, f *fixture) *mldsa.PrivateKey {
	t.Helper()
	seed := make([]byte, mldsa.PrivateKeySize)
	seed[0] = 7
	must(t, os.WriteFile(filepath.Join(filepath.Dir(f.cfg.StatePath), "identity"), seed, 0o600))
	return testKey(t, seed)
}

func testKey(t *testing.T, seed []byte) *mldsa.PrivateKey {
	t.Helper()
	k, err := joinproto.NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// reclaimWith runs one owner reclaim of a running tenant and returns its
// result. With srv set the machine is joined and reports to srv.
func reclaimWith(t *testing.T, srv *hungServer) (reclaim.Result, api.Reply) {
	t.Helper()
	f := newFixture(t)
	built := usePost(t, func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no server") })
	if srv != nil {
		nodes(t)
		f.joined()
		writeIdentity(t, f)
		built = usePost(t, srv.post)
	}
	results := make(chan reclaim.Result, 4)
	afterReclaim = func(r reclaim.Result) { results <- r }
	t.Cleanup(func() { afterReclaim = nil })
	f.rt.add(tenantID)
	f.run()
	if srv != nil {
		// Runs before the agent stops: cleanups run last in first out.
		t.Cleanup(func() { close(srv.release) })
	}
	f.waitPhase(state.Lending)

	// The reclaim runs in a goroutine, so one stuck behind a hung post
	// fails the test instead of hanging it.
	replies := make(chan api.Reply, 1)
	go func() {
		var rep api.Reply
		c, err := api.Dial(f.cfg.OwnerSocket)
		if err == nil {
			rep, err = c.Do(api.Request{Op: api.OpReclaim})
		}
		if err != nil {
			rep.Error = "owner socket: " + err.Error()
		}
		replies <- rep
	}()
	var rep api.Reply
	var res reclaim.Result
	for i := 0; i < 2; i++ {
		select {
		case rep = <-replies:
		case res = <-results:
		case <-time.After(5 * time.Second):
			t.Fatal("reclaim did not finish")
		}
	}
	if srv == nil && *built != 0 {
		t.Fatalf("a machine that is not joined built %d report posts", *built)
	}
	return res, rep
}

// TestReclaimUnaffectedByServer checks a reclaim finishes, with the same
// result, while every report to the server hangs.
func TestReclaimUnaffectedByServer(t *testing.T) {
	want, wantRep := reclaimWith(t, nil)

	srv := &hungServer{release: make(chan struct{})}
	got, gotRep := reclaimWith(t, srv)

	srv.mu.Lock()
	returned := srv.returned
	srv.mu.Unlock()
	if returned != 0 {
		t.Fatalf("%d posts returned, the server was meant to hang", returned)
	}
	if !slices.Equal(got.Killed, want.Killed) || !slices.Equal(got.CgroupKilled, want.CgroupKilled) {
		t.Fatalf("killed %v %v, without a reporter %v %v", got.Killed, got.CgroupKilled, want.Killed, want.CgroupKilled)
	}
	if (got.Err == nil) != (want.Err == nil) || gotRep.OK != wantRep.OK || gotRep.Error != wantRep.Error {
		t.Fatalf("result %v %+v, without a reporter %v %+v", got.Err, gotRep, want.Err, wantRep)
	}
	if len(got.Killed) != 1 || got.Killed[0] != tenantID {
		t.Fatalf("killed %v", got.Killed)
	}
	eventually(t, "the reclaimed pod posted", func() bool {
		return slices.Contains(srv.reclaimed(), joinproto.PodRef{Namespace: "team", Name: "p-" + tenantID[:4]})
	})
}

func TestReportPostSigned(t *testing.T) {
	priv := testKey(t, make([]byte, mldsa.PrivateKeySize))
	var mu sync.Mutex
	var verr error
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		path = r.URL.Path
		verr = joinproto.Verify(priv.PublicKey(), r.Header, http.MethodPost, joinproto.ReportPath, body, time.Now())
		mu.Unlock()
		w.Write([]byte(`{"admin_hold":true}`))
	}))
	defer srv.Close()
	n := &fakeNode{up: srv.Listener.Addr().String()}

	post := reportPost(n, "100.64.0.1", priv)
	out, err := post(context.Background(), []byte(`{"node_name":"scav-m1-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"admin_hold":true}` {
		t.Fatalf("answer %q", out)
	}
	mu.Lock()
	defer mu.Unlock()
	if verr != nil || path != joinproto.ReportPath {
		t.Fatalf("path %q, signature %v", path, verr)
	}
	if !slices.Equal(n.dialed, []string{net.JoinHostPort("100.64.0.1", "7443")}) {
		t.Fatalf("dialed %v", n.dialed)
	}
}

func TestReportPostRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "refused", http.StatusUnauthorized)
	}))
	defer srv.Close()
	n := &fakeNode{up: srv.Listener.Addr().String()}
	post := reportPost(n, "100.64.0.1", testKey(t, make([]byte, mldsa.PrivateKeySize)))
	if _, err := post(context.Background(), []byte(`{}`)); err == nil {
		t.Fatal("a 401 read as taken")
	}
}

func TestPodRefs(t *testing.T) {
	got := podRefs([]runtime.Container{
		{ID: "a", Namespace: "team", Pod: "job-1", PodUID: "u1"},
		{ID: "b", Namespace: "team", Pod: "job-1", PodUID: "u1"},
		{ID: "c", Namespace: "team", Pod: "job-2"},
		{ID: "d", Namespace: "team"},
	})
	want := []joinproto.PodRef{
		{Namespace: "team", Name: "job-1", UID: "u1"},
		{Namespace: "team", Name: "job-2"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("pod refs %+v", got)
	}
}

func TestReportDefaults(t *testing.T) {
	c := Config{StatePath: "/var/lib/scav/state.json"}.withDefaults()
	if c.IdentityPath != join.IdentityPath || c.ReportInterval != 5*time.Second {
		t.Fatalf("defaults %q %s", c.IdentityPath, c.ReportInterval)
	}
}
