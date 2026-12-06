package tailnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/envknob"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// freePort returns a port that was free a moment ago on 127.0.0.1.
func freePort(t *testing.T, network string) int {
	t.Helper()
	switch network {
	case "udp":
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	default:
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
}

// testConfig is a Config for a test Headscale on loopback. Control is plain
// HTTP; DERP is served over TLS with a self-signed certificate on a second
// port through HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR, which clients
// accept. That knob is process-wide, so these tests are not parallel.
func testConfig(t *testing.T, dataDir string) Config {
	t.Helper()
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR",
		fmt.Sprintf("127.0.0.1:%d", freePort(t, "tcp")))
	port := freePort(t, "tcp")
	return Config{
		ServerURL:  fmt.Sprintf("http://127.0.0.1:%d", port),
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", port),
		DataDir:    dataDir,
		STUNAddr:   fmt.Sprintf("127.0.0.1:%d", freePort(t, "udp")),
	}
}

func startTailnet(t *testing.T, c Config) *Tailnet {
	t.Helper()
	tn, err := Start(context.Background(), c)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { tn.Close() })
	return tn
}

func TestStartAndKey(t *testing.T) {
	tn := startTailnet(t, testConfig(t, t.TempDir()))

	key, err := tn.NodeKey(context.Background(), false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatalf("NodeKey: %v", err)
	}
	if key == "" {
		t.Fatal("NodeKey returned an empty key")
	}

	pak, err := tn.app.GetState().GetPreAuthKey(key)
	if err != nil {
		t.Fatalf("GetPreAuthKey: %v", err)
	}
	if pak.Reusable {
		t.Error("key is reusable, want single use")
	}
	if !slices.Equal(pak.Tags, []string{TagNode}) {
		t.Errorf("key tags %v, want [%s]", pak.Tags, TagNode)
	}
	if pak.User == nil || pak.User.Name != User {
		t.Errorf("key user %v, want %s", pak.User, User)
	}
	if pak.Expiration == nil || time.Until(*pak.Expiration) > 15*time.Minute || time.Until(*pak.Expiration) < 14*time.Minute {
		t.Errorf("key expiry %v, want about 15 minutes from now", pak.Expiration)
	}

	reusable, err := tn.NodeKey(context.Background(), true, []string{TagServer}, time.Hour)
	if err != nil {
		t.Fatalf("NodeKey reusable: %v", err)
	}
	pak, err = tn.app.GetState().GetPreAuthKey(reusable)
	if err != nil {
		t.Fatal(err)
	}
	if !pak.Reusable {
		t.Error("reusable key is single use")
	}

	if _, err := tn.NodeKey(context.Background(), false, []string{"tag:other"}, time.Hour); err == nil {
		t.Error("NodeKey accepted a tag the policy does not own")
	}
}

func TestPolicyAllowsOnlyServerPorts(t *testing.T) {
	var pol struct {
		TagOwners map[string][]string `json:"tagOwners"`
		ACLs      []struct {
			Action string   `json:"action"`
			Src    []string `json:"src"`
			Dst    []string `json:"dst"`
		} `json:"acls"`
		Grants []json.RawMessage `json:"grants"`
	}
	if err := json.Unmarshal(Policy(), &pol); err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	if len(pol.ACLs) != 1 {
		t.Fatalf("policy has %d rules, want 1", len(pol.ACLs))
	}
	if len(pol.Grants) != 0 {
		t.Fatalf("policy has %d grants, want none", len(pol.Grants))
	}
	r := pol.ACLs[0]
	if r.Action != "accept" {
		t.Errorf("action %q, want accept", r.Action)
	}
	if !slices.Equal(r.Src, []string{"tag:scav-node"}) {
		t.Errorf("src %v, want [tag:scav-node]", r.Src)
	}
	if !slices.Equal(r.Dst, []string{"tag:scav-server:6443", "tag:scav-server:7443"}) {
		t.Errorf("dst %v, want [tag:scav-server:6443 tag:scav-server:7443]", r.Dst)
	}
	for _, tag := range []string{"tag:scav-node", "tag:scav-server"} {
		if !slices.Equal(pol.TagOwners[tag], []string{"scav@"}) {
			t.Errorf("owners of %s: %v, want [scav@]", tag, pol.TagOwners[tag])
		}
	}
	if len(pol.TagOwners) != 2 {
		t.Errorf("policy owns %d tags, want 2", len(pol.TagOwners))
	}
	if _, err := config.CheckPolicyData(Policy()); err != nil {
		t.Errorf("Headscale refuses the policy: %v", err)
	}
}

func TestRestartKeepsState(t *testing.T) {
	dir := t.TempDir()
	c := testConfig(t, dir)

	tn, err := Start(context.Background(), c)
	if err != nil {
		t.Fatalf("first Start: %v", err)
	}
	key, err := tn.NodeKey(context.Background(), false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		tn.Close()
		t.Fatalf("NodeKey: %v", err)
	}
	if err := tn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	tn = startTailnet(t, c)

	// The key minted before the restart joins a node.
	ts := &tsnet.Server{
		Dir:        filepath.Join(t.TempDir(), "agent"),
		Hostname:   "agent-1",
		ControlURL: c.ServerURL,
		AuthKey:    key,
		Ephemeral:  false,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := ts.Up(ctx); err != nil {
		t.Fatalf("join with a key minted before the restart: %v", err)
	}

	var found bool
	for _, nv := range tn.app.GetState().ListNodes().All() {
		if nv.Hostname() == "agent-1" {
			found = true
			if !nv.HasTag(TagNode) {
				t.Errorf("joined node tags %v, want %s", nv.Tags().AsSlice(), TagNode)
			}
		}
	}
	if !found {
		t.Fatal("joined node not in Headscale")
	}

	if err := tn.ExpireNode(context.Background(), "agent-1"); err != nil {
		t.Fatalf("ExpireNode: %v", err)
	}
	for _, nv := range tn.app.GetState().ListNodes().All() {
		if nv.Hostname() == "agent-1" && !nv.IsExpired() {
			t.Error("node not expired")
		}
	}

	err = tn.ExpireNode(context.Background(), "no-such-host")
	if !errors.Is(err, ErrNodeNotFound) {
		t.Errorf("ExpireNode of an unknown host: %v, want ErrNodeNotFound", err)
	}
	if err != nil && !strings.Contains(err.Error(), "no-such-host") {
		t.Errorf("error %q does not name the host", err)
	}
}

// TestStartWithTLS serves control over HTTPS from certificate files, as
// production does.
func TestStartWithTLS(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, pool := selfSigned(t, dir)
	port := freePort(t, "tcp")
	c := Config{
		ServerURL:   fmt.Sprintf("https://127.0.0.1:%d", port),
		ListenAddr:  fmt.Sprintf("127.0.0.1:%d", port),
		DataDir:     filepath.Join(dir, "hs"),
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
		STUNAddr:    fmt.Sprintf("127.0.0.1:%d", freePort(t, "udp")),
	}
	startTailnet(t, c)

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	resp, err := client.Get(c.ServerURL + "/health")
	if err != nil {
		t.Fatalf("GET /health over TLS: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health: %s", resp.Status)
	}
}

// selfSigned writes a certificate for 127.0.0.1 and its key into dir.
func selfSigned(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

// TestStartFailsWhenPortTaken: a Headscale that cannot bind its listener
// fails Start instead of reporting success.
func TestStartFailsWhenPortTaken(t *testing.T) {
	c := testConfig(t, t.TempDir())
	l, err := net.Listen("tcp", c.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	tn, err := Start(context.Background(), c)
	if err == nil {
		tn.Close()
		t.Fatal("Start succeeded with ListenAddr already taken")
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Errorf("Start error %v, want address in use", err)
	}
}

// TestDoneWhenHeadscaleStops: Headscale stopping after Start is visible
// through Done and Err.
func TestDoneWhenHeadscaleStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tn, err := Start(ctx, testConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer tn.Close()

	select {
	case <-tn.Done():
		t.Fatal("Done closed while Headscale runs")
	default:
	}
	if err := tn.Err(); err != nil {
		t.Fatalf("Err while running: %v", err)
	}

	cancel()
	select {
	case <-tn.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("Done not closed after Headscale stopped")
	}
	if tn.Err() == nil {
		t.Fatal("Err is nil after Headscale stopped on its own")
	}

	// A clean Close reports no error.
	tn2 := startTailnet(t, testConfig(t, t.TempDir()))
	if err := tn2.Close(); err != nil {
		t.Errorf("clean Close: %v", err)
	}
	<-tn2.Done()
}

// TestCompiledFilterOnlyServerPorts checks the filter Headscale compiles from
// the policy, with one server node and two agent nodes registered through
// their keys: agents accept nothing, the server accepts the agents on 6443
// and 7443 only.
func TestCompiledFilterOnlyServerPorts(t *testing.T) {
	tn := startTailnet(t, testConfig(t, t.TempDir()))
	st := tn.app.GetState()

	register := func(hostname, tag string) hsnode {
		t.Helper()
		k, err := tn.NodeKey(context.Background(), false, []string{tag}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		nv, ch, err := st.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
			NodeKey:  key.NewNode().Public(),
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: k},
			Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
		}, key.NewMachine().Public())
		if err != nil {
			t.Fatalf("register %s: %v", hostname, err)
		}
		tn.app.Change(ch)
		if len(nv.IPs()) == 0 {
			t.Fatalf("%s has no tailnet IPs", hostname)
		}
		return hsnode{id: nv.ID(), ips: nv.IPs()}
	}
	server := register("scav-server", TagServer)
	agents := []hsnode{register("agent-1", TagNode), register("agent-2", TagNode)}

	for _, a := range agents {
		nv, _ := st.GetNodeByID(a.id)
		rules, err := st.FilterForNode(nv)
		if err != nil {
			t.Fatal(err)
		}
		if len(rules) != 0 {
			t.Errorf("agent %v accepts %+v, want nothing", a.ips, rules)
		}
	}

	nv, _ := st.GetNodeByID(server.id)
	rules, err := st.FilterForNode(nv)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 {
		t.Fatalf("server filter has %d rules, want 1: %+v", len(rules), rules)
	}
	r := rules[0]

	var wantSrc []string
	for _, a := range agents {
		for _, ip := range a.ips {
			wantSrc = append(wantSrc, ip.String())
		}
	}
	gotSrc := slices.Clone(r.SrcIPs)
	slices.Sort(gotSrc)
	slices.Sort(wantSrc)
	if !slices.Equal(gotSrc, wantSrc) {
		t.Errorf("server rule sources %v, want the agents %v", r.SrcIPs, wantSrc)
	}

	serverIPs := map[string]bool{}
	for _, ip := range server.ips {
		serverIPs[ip.String()] = true
	}
	if len(r.DstPorts) == 0 {
		t.Fatal("server rule has no destinations")
	}
	ports := map[string][]int{}
	for _, d := range r.DstPorts {
		if !serverIPs[d.IP] {
			t.Errorf("destination %s is not a server IP %v", d.IP, server.ips)
		}
		if d.Ports.First != d.Ports.Last {
			t.Errorf("destination %s ports %d-%d, want single ports", d.IP, d.Ports.First, d.Ports.Last)
		}
		ports[d.IP] = append(ports[d.IP], int(d.Ports.First))
	}
	for ip := range serverIPs {
		got := ports[ip]
		slices.Sort(got)
		if !slices.Equal(got, []int{APIPort, AgentAPIPort}) {
			t.Errorf("server %s accepts ports %v, want [%d %d]", ip, got, APIPort, AgentAPIPort)
		}
	}
}

type hsnode struct {
	id  types.NodeID
	ips []netip.Addr
}
