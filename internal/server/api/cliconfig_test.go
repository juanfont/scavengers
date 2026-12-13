package api

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/juanfont/scavengers/internal/update"
)

func TestCLIConfig(t *testing.T) {
	var issuer string
	e := newTestEnvWith(t, func(c *types.Config) {
		c.AdvertiseURL = "https://scav.example.com/"
		c.OIDC.CLIClientID = "scav-cli"
		issuer = c.OIDC.Issuer
		c.Classes = []string{"rtx4090-24g", "a100-80g"}
		c.Slots = map[string]types.Slot{
			"rtx4090-24g": {CPU: resource.MustParse("8"), Memory: resource.MustParse("32Gi")},
			"a100-80g":    {CPU: resource.MustParse("16"), Memory: resource.MustParse("128Gi")},
		}
		c.Teams = []types.Team{{Name: "team-b"}, {Name: "team-a"}}
	})
	rec := e.do(t, http.MethodGet, "/api/cli/config", nil, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %q", rec.Code, rec.Body.String())
	}
	want := `{"issuer":"` + issuer + `","client_id":"scav-cli","api_server":"https://scav.example.com/k8s",` +
		`"classes":[{"name":"a100-80g","cpu":"16","memory":"128Gi"},{"name":"rtx4090-24g","cpu":"8","memory":"32Gi"}],` +
		`"teams":["team-a","team-b"]}` + "\n"
	if got := rec.Body.String(); got != want {
		t.Fatalf("body\n got %s\nwant %s", got, want)
	}
}

func TestCLIReleaseServed(t *testing.T) {
	e := newTestEnvWith(t, nil)
	// With nothing carried, the config names no version and both paths are 404.
	for _, p := range []string{joinproto.CLIReleasePath, joinproto.CLIReleasePath + ".sig"} {
		if rec := e.do(t, http.MethodGet, p, nil, nil, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("%s with no release: %d", p, rec.Code)
		}
	}
	if rec := e.do(t, http.MethodGet, joinproto.CLIConfigPath, nil, nil, ""); strings.Contains(rec.Body.String(), `"version"`) {
		t.Fatalf("config names a version: %s", rec.Body)
	}

	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("scav v0.2.0")
	sig, err := k.Sign(nil, data, &mldsa.Options{Context: update.Context})
	if err != nil {
		t.Fatal(err)
	}
	sigFile := []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
	rel, err := agentapi.NewRelease("v0.2.0", data, sigFile)
	if err != nil {
		t.Fatal(err)
	}
	e.app.SetRelease(rel)

	rec := e.do(t, http.MethodGet, joinproto.CLIReleasePath, nil, nil, "")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("scav: %d %q", rec.Code, rec.Body)
	}
	rec = e.do(t, http.MethodGet, joinproto.CLIReleasePath+".sig", nil, nil, "")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), sigFile) {
		t.Fatalf("sig: %d %q", rec.Code, rec.Body)
	}
	rec = e.do(t, http.MethodGet, joinproto.CLIConfigPath, nil, nil, "")
	var cfg joinproto.CLIConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Version != "v0.2.0" || cfg.SHA256 != rel.SHA256 {
		t.Fatalf("config version %q sha %q", cfg.Version, cfg.SHA256)
	}
	if rec := e.do(t, http.MethodPost, joinproto.CLIReleasePath, nil, nil, ""); rec.Code == http.StatusOK {
		t.Fatal("POST served the release")
	}
}

// fakeRelease is a signed release of size bytes for the download tests.
func fakeRelease(t *testing.T, size int) *agentapi.Release {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("s"), size)
	sig, err := k.Sign(nil, data, &mldsa.Options{Context: update.Context})
	if err != nil {
		t.Fatal(err)
	}
	rel, err := agentapi.NewRelease("v0.2.0", data, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

// One address gets 30 binaries an hour. The .sig is not counted.
func TestCLIReleaseRateLimit(t *testing.T) {
	e := newTestEnvWith(t, nil)
	e.app.SetRelease(fakeRelease(t, 16))
	for i := range 30 {
		if rec := e.do(t, http.MethodGet, joinproto.CLIReleasePath, nil, nil, "192.0.2.7:1234"); rec.Code != http.StatusOK {
			t.Fatalf("binary %d: %d", i+1, rec.Code)
		}
		if rec := e.do(t, http.MethodGet, joinproto.CLIReleasePath+".sig", nil, nil, "192.0.2.7:1234"); rec.Code != http.StatusOK {
			t.Fatalf("sig %d: %d", i+1, rec.Code)
		}
	}
	rec := e.do(t, http.MethodGet, joinproto.CLIReleasePath, nil, nil, "192.0.2.7:1234")
	if rec.Code != http.StatusTooManyRequests || rec.Body.String() != "too many requests\n" {
		t.Fatalf("31st: %d %q", rec.Code, rec.Body)
	}
	if rec := e.do(t, http.MethodGet, joinproto.CLIReleasePath, nil, nil, "192.0.2.8:1234"); rec.Code != http.StatusOK {
		t.Fatalf("other address: %d", rec.Code)
	}
}

// With every download slot taken the binary is refused, the .sig is not,
// and the refusal costs no budget.
func TestCLIReleaseBusy(t *testing.T) {
	e := newTestEnvWith(t, nil)
	e.app.SetRelease(fakeRelease(t, 16))
	if cap(e.app.releaseSlots) != 4 {
		t.Fatalf("%d download slots, want 4", cap(e.app.releaseSlots))
	}
	for range cap(e.app.releaseSlots) {
		e.app.releaseSlots <- struct{}{}
	}
	for range 40 {
		rec := e.do(t, http.MethodGet, joinproto.CLIReleasePath, nil, nil, "192.0.2.7:1234")
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "30" || rec.Body.String() != "busy, try again shortly\n" {
			t.Fatalf("busy: %d %q %q", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
		}
	}
	if rec := e.do(t, http.MethodGet, joinproto.CLIReleasePath+".sig", nil, nil, "192.0.2.7:1234"); rec.Code != http.StatusOK {
		t.Fatalf("sig while busy: %d", rec.Code)
	}
	for range cap(e.app.releaseSlots) {
		<-e.app.releaseSlots
	}
	if rec := e.do(t, http.MethodGet, joinproto.CLIReleasePath, nil, nil, "192.0.2.7:1234"); rec.Code != http.StatusOK {
		t.Fatalf("after the busy spell: %d", rec.Code)
	}
}

// A client that stops reading loses its slot at the write deadline.
func TestCLIReleaseStalledClientFreesSlot(t *testing.T) {
	old := cliReleaseWriteTimeout
	cliReleaseWriteTimeout = 300 * time.Millisecond
	t.Cleanup(func() { cliReleaseWriteTimeout = old })
	e := newTestEnvWith(t, nil)
	e.app.SetRelease(fakeRelease(t, 64<<20))
	srv := httptest.NewServer(e.router)
	t.Cleanup(srv.Close)

	var stalled []net.Conn
	for range cap(e.app.releaseSlots) {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", joinproto.CLIReleasePath)
		stalled = append(stalled, c)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(srv.URL + joinproto.CLIReleasePath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slots still taken by %d stalled clients: %s", len(stalled), resp.Status)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
