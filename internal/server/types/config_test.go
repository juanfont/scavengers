package types

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"k8s.io/apimachinery/pkg/api/resource"
)

const baseConfig = `
classes: [rtx4090-24g]
slots:
  rtx4090-24g: {cpu: "8", memory: 32Gi}
listen_addr: "127.0.0.1:8080"
advertise_url: "http://localhost:8080"
database:
  path: "scav.db"
session:
  authentication_key: "0123456789abcdef0123456789abcdef"
  encryption_key: "fedcba9876543210fedcba9876543210"
oidc:
  issuer: "https://issuer.example.com"
  client_id: "id"
  cli_client_id: "cli"
tailnet:
  server_url: "https://scav.example.com:8443"
  listen_addr: "0.0.0.0:8443"
  data_dir: "/var/lib/scav-server/tailnet"
  stun_addr: "0.0.0.0:3478"
`

func loadConfig(t *testing.T, yml string) (*Config, error) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReadViperConfig(path, true); err != nil {
		t.Fatal(err)
	}
	return GetConfig()
}

func TestTailnetAndK3sConfig(t *testing.T) {
	cfg, err := loadConfig(t, baseConfig+`
  tls_cert: "/etc/scav/cert.pem"
  tls_key: "/etc/scav/key.pem"
`)
	if err != nil {
		t.Fatal(err)
	}
	want := TailnetConfig{
		ServerURL:  "https://scav.example.com:8443",
		ListenAddr: "0.0.0.0:8443",
		DataDir:    "/var/lib/scav-server/tailnet",
		TLSCert:    "/etc/scav/cert.pem",
		TLSKey:     "/etc/scav/key.pem",
		STUNAddr:   "0.0.0.0:3478",
	}
	if cfg.Tailnet != want {
		t.Errorf("tailnet = %+v, want %+v", cfg.Tailnet, want)
	}
	// A release build runs the k3s it carries, so it has no binary to fall
	// back to.
	binary := "k3s"
	if bundle.Release {
		binary = ""
	}
	k := K3sConfig{Managed: bundle.Release, Binary: binary, Kubeconfig: "/etc/rancher/k3s/k3s.yaml", APIUpstream: "127.0.0.1:6443", AuthzListen: "127.0.0.1:7445", RuntimeHandler: "nvidia",
		ServerPodCIDR: netip.MustParsePrefix("10.39.255.0/24")}
	if cfg.K3s != k {
		t.Errorf("k3s defaults = %+v, want %+v", cfg.K3s, k)
	}
	if cfg.DataDir != "/var/lib/scav-server" {
		t.Errorf("data_dir = %q", cfg.DataDir)
	}
}

func TestTailnetConfigErrors(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "")
	for name, tc := range map[string]struct{ yml, want string }{
		"no TLS": {baseConfig, "tailnet.tls_cert and tailnet.tls_key are required"},
		"cert only": {baseConfig + `
  tls_cert: "/etc/scav/cert.pem"
`, "tailnet.tls_cert and tailnet.tls_key are required"},
		"no server url": {strings.Replace(baseConfig, `server_url: "https://scav.example.com:8443"`, "", 1) + `
  tls_cert: c
  tls_key: k
`, "tailnet.server_url is required"},
		"server url without scheme": {strings.Replace(baseConfig, `server_url: "https://scav.example.com:8443"`, `server_url: "scav.example.com:8443"`, 1) + `
  tls_cert: c
  tls_key: k
`, "tailnet.server_url must be an http or https URL with a host"},
		"server url without host": {strings.Replace(baseConfig, `server_url: "https://scav.example.com:8443"`, `server_url: "https://"`, 1) + `
  tls_cert: c
  tls_key: k
`, "tailnet.server_url must be an http or https URL with a host"},
		"shared port": {strings.Replace(baseConfig, `listen_addr: "0.0.0.0:8443"`, `listen_addr: "127.0.0.1:8080"`, 1) + `
  tls_cert: c
  tls_key: k
`, "tailnet.listen_addr must differ from listen_addr"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadConfig(t, tc.yml)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// Tests run Headscale without TLS through its debug knob. Then a missing
// certificate is allowed.
func TestTailnetInsecureForTests(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tailnet.TLSCert != "" {
		t.Fatalf("tls_cert = %q", cfg.Tailnet.TLSCert)
	}
}

func TestPortalTLS(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig+`
portal:
  tls_cert: "/etc/scav/portal.pem"
  tls_key: "/etc/scav/portal.key"
`)
	if err != nil {
		t.Fatal(err)
	}
	want := PortalConfig{TLSCert: "/etc/scav/portal.pem", TLSKey: "/etc/scav/portal.key"}
	if cfg.Portal != want {
		t.Fatalf("portal = %+v, want %+v", cfg.Portal, want)
	}

	cfg, err = loadConfig(t, baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Portal != (PortalConfig{}) {
		t.Fatalf("portal without TLS = %+v", cfg.Portal)
	}

	for name, yml := range map[string]string{
		"cert only": "portal:\n  tls_cert: c\n",
		"key only":  "portal:\n  tls_key: k\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadConfig(t, baseConfig+yml)
			if err == nil || !strings.Contains(err.Error(), "portal.tls_cert and portal.tls_key go together") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestConfigTeams(t *testing.T) {
	cfg, err := loadConfig(t, baseConfig+`
  tls_cert: c
  tls_key: k
teams:
  - name: team-a
    group: a-people
  - name: team-b
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Team{{Name: "team-a", Group: "a-people"}, {Name: "team-b"}}
	if len(cfg.Teams) != 2 || cfg.Teams[0] != want[0] || cfg.Teams[1] != want[1] {
		t.Fatalf("teams = %+v, want %+v", cfg.Teams, want)
	}
	for name, tc := range map[string]struct{ teams, want string }{
		"uppercase": {"[{name: Team}]", `teams: "Team"`},
		"space":     {"[{name: a b}]", `teams: "a b"`},
		"empty":     {`[{name: ""}]`, `teams: ""`},
		"dash":      {"[{name: -a}]", `teams: "-a"`},
		"too long":  {"[{name: " + strings.Repeat("a", 64) + "}]", "teams: "},
		"duplicate": {"[{name: a}, {name: a}]", `teams: "a" is listed twice`},
		"default":   {"[{name: default}]", `teams: "default" is a reserved namespace`},
		"system":    {"[{name: kube-system}]", `teams: "kube-system" is a reserved namespace`},
		"public":    {"[{name: kube-public}]", `teams: "kube-public" is a reserved namespace`},
		"lease":     {"[{name: kube-node-lease}]", `teams: "kube-node-lease" is a reserved namespace`},
		"kueue":     {"[{name: kueue-system}]", `teams: "kueue-system" is a reserved namespace`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadConfig(t, baseConfig+"  tls_cert: c\n  tls_key: k\nteams: "+tc.teams+"\n")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestConfigClasses(t *testing.T) {
	tls := "  tls_cert: c\n  tls_key: k\n"
	with := func(classes string) string {
		return strings.Replace(baseConfig, "classes: [rtx4090-24g]\n", classes, 1) + tls
	}
	cfg, err := loadConfig(t, strings.Replace(with("classes: [rtx4090-24g, a100-80g]\n"), "slots:\n", "slots:\n  a100-80g: {cpu: \"4\", memory: 8Gi}\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Classes) != 2 || cfg.Classes[0] != "rtx4090-24g" {
		t.Fatalf("classes = %v", cfg.Classes)
	}
	for name, tc := range map[string]struct{ yml, want string }{
		"none":      {"", "classes: at least one"},
		"empty":     {"classes: []\n", "classes: at least one"},
		"uppercase": {"classes: [RTX]\n", `classes: "RTX"`},
		"duplicate": {"classes: [a, a]\n", `classes: "a" is listed twice`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadConfig(t, with(tc.yml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

const twoClasses = `classes: [a, b]
slots:
  a: {cpu: "8", memory: 32Gi}
  b: {cpu: "16", memory: 16Gi}
`

func withTwoClasses() string {
	return strings.Replace(baseConfig, "classes: [rtx4090-24g]\nslots:\n  rtx4090-24g: {cpu: \"8\", memory: 32Gi}\n", twoClasses, 1)
}

func TestSlotsRequiredForEveryClass(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	yml := strings.Replace(withTwoClasses(), "  b: {cpu: \"16\", memory: 16Gi}\n", "", 1)
	_, err := loadConfig(t, yml)
	if err == nil || !strings.Contains(err.Error(), "slots.b is required") {
		t.Fatalf("err = %v", err)
	}
}

func TestSlotParse(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Slots["rtx4090-24g"]
	if s.CPU.Cmp(resource.MustParse("8")) != 0 || s.Memory.Cmp(resource.MustParse("32Gi")) != 0 {
		t.Fatalf("slot = %+v", s)
	}
}

func TestSlotNotPositive(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	for want, yml := range map[string]string{
		"slots.rtx4090-24g.cpu must be positive":    strings.Replace(baseConfig, `cpu: "8"`, `cpu: "0"`, 1),
		"slots.rtx4090-24g.memory must be positive": strings.Replace(baseConfig, `memory: 32Gi`, `memory: 0`, 1),
		"slots.rtx4090-24g.cpu is not a quantity":   strings.Replace(baseConfig, `cpu: "8"`, `cpu: "lots"`, 1),
	} {
		_, err := loadConfig(t, yml)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}

func TestCLIClientIDRequired(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	_, err := loadConfig(t, strings.Replace(baseConfig, "  cli_client_id: \"cli\"\n", "", 1))
	if err == nil || !strings.Contains(err.Error(), "oidc.cli_client_id is required") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoginDefaults(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDC.CLIClientID != "cli" || cfg.OIDC.GroupsClaim != "groups" {
		t.Fatalf("oidc = %+v", cfg.OIDC)
	}
	if len(cfg.Tenant.EgressCIDRs) != 0 {
		t.Fatalf("tenant = %+v", cfg.Tenant)
	}
}

func TestAuthzListenLoopback(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	for _, addr := range []string{"0.0.0.0:7445", ":7445", "10.0.0.1:7445", "localhost:7445", "127.0.0.1"} {
		_, err := loadConfig(t, baseConfig+"k3s:\n  authz_listen: \""+addr+"\"\n")
		if err == nil || !strings.Contains(err.Error(), "k3s.authz_listen must be a loopback address") {
			t.Errorf("%s: err = %v", addr, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:9000", "[::1]:7445"} {
		cfg, err := loadConfig(t, baseConfig+"k3s:\n  authz_listen: \""+addr+"\"\n")
		if err != nil || cfg.K3s.AuthzListen != addr {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func TestRuntimeHandler(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig+"k3s:\n  runtime_handler: runc\n")
	if err != nil || cfg.K3s.RuntimeHandler != "runc" {
		t.Fatalf("%v %+v", err, cfg.K3s)
	}
}

// Tenant pods may only run under a runtime the Scav drop-in gives the hook.
func TestRuntimeHandlerMustBeGated(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	for _, h := range []string{"runc", "nvidia"} {
		if _, err := loadConfig(t, baseConfig+"k3s:\n  runtime_handler: "+h+"\n"); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	_, err := loadConfig(t, baseConfig+"k3s:\n  runtime_handler: crun\n")
	if err == nil || !strings.Contains(err.Error(), "k3s.runtime_handler must be runc or nvidia, the runtimes the Scav hook covers") {
		t.Fatalf("crun: %v", err)
	}
}

func TestEgressCIDRs(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig+"tenant:\n  egress_cidrs: [\"10.0.0.0/24\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Tenant.EgressCIDRs; len(got) != 1 || got[0] != netip.MustParsePrefix("10.0.0.0/24") {
		t.Fatalf("egress = %v", got)
	}
	_, err = loadConfig(t, baseConfig+"tenant:\n  egress_cidrs: [\"10.0.0.0/24\", \"nope\"]\n")
	if err == nil || !strings.Contains(err.Error(), `tenant.egress_cidrs: "nope"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestSmallestSlot(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, withTwoClasses())
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.SmallestSlot()
	if s.CPU.Cmp(resource.MustParse("8")) != 0 || s.Memory.Cmp(resource.MustParse("16Gi")) != 0 {
		t.Fatalf("smallest = cpu %s memory %s", s.CPU.String(), s.Memory.String())
	}
}

func TestSmallestSlotOfMap(t *testing.T) {
	s := SmallestSlot(map[string]Slot{
		"a": {CPU: resource.MustParse("8"), Memory: resource.MustParse("64Gi")},
		"b": {CPU: resource.MustParse("16"), Memory: resource.MustParse("32Gi")},
	})
	if s.CPU.Cmp(resource.MustParse("8")) != 0 || s.Memory.Cmp(resource.MustParse("32Gi")) != 0 {
		t.Fatalf("smallest %v", s)
	}
}

func TestEgressInsideTailnetLogged(t *testing.T) {
	var buf bytes.Buffer
	old := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = old })
	_, err := loadConfig(t, baseConfig+`  tls_cert: c
  tls_key: k
tenant:
  egress_cidrs: ["100.100.0.0/16", "0.0.0.0/0", "fd7a:115c:a1e0:ab::/64"]
`)
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, c := range []string{"100.100.0.0/16", "fd7a:115c:a1e0:ab::/64"} {
		if strings.Count(out, c) != 1 {
			t.Errorf("log does not name %s once:\n%s", c, out)
		}
	}
	if strings.Contains(out, "0.0.0.0/0") {
		t.Errorf("log names 0.0.0.0/0, which is kept:\n%s", out)
	}
}

func TestEgressCIDRsAreMasked(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig+"tenant:\n  egress_cidrs: [\"10.0.0.5/24\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Tenant.EgressCIDRs; len(got) != 1 || got[0].String() != "10.0.0.0/24" {
		t.Fatalf("egress %v, want 10.0.0.0/24", got)
	}
}

func TestConfigNodeDefaults(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Node.PodMaxPIDs != 4096 || cfg.Node.Reserve.CPU != "2" || cfg.Node.Reserve.Memory != "4Gi" {
		t.Fatalf("node = %+v", cfg.Node)
	}
	cfg, err = loadConfig(t, baseConfig+"node:\n  pod_max_pids: 100\n  reserve: {cpu: 500m, memory: 1Gi}\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Node.PodMaxPIDs != 100 || cfg.Node.Reserve.CPU != "500m" || cfg.Node.Reserve.Memory != "1Gi" {
		t.Fatalf("node = %+v", cfg.Node)
	}
}

func TestConfigNodeInvalid(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	for want, extra := range map[string]string{
		"node.pod_max_pids must be positive":    "node: {pod_max_pids: 0}\n",
		"node.reserve.cpu is not a quantity":    "node: {reserve: {cpu: lots}}\n",
		"node.reserve.memory is not a quantity": "node: {reserve: {memory: \"4 GB\"}}\n",
		"node.reserve.cpu must be positive":     "node: {reserve: {cpu: \"0\"}}\n",
	} {
		_, err := loadConfig(t, baseConfig+extra)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}

func TestK3sUnmanaged(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig+"k3s:\n  managed: false\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.K3s.Managed || cfg.K3s.Binary != "k3s" {
		t.Fatalf("k3s = %+v", cfg.K3s)
	}
}

func TestK3sManaged(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	cfg, err := loadConfig(t, baseConfig+"data_dir: /srv/scav\nk3s:\n  managed: true\n  binary: /bin/k3s\n  server_pod_cidr: 10.38.0.0/24\n")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.K3s.Managed || cfg.K3s.Binary != "/bin/k3s" || cfg.K3s.ServerPodCIDR != netip.MustParsePrefix("10.38.0.0/24") || cfg.DataDir != "/srv/scav" {
		t.Fatalf("k3s = %+v, data_dir = %q", cfg.K3s, cfg.DataDir)
	}
}

// A build without k3s inside has nothing to run in managed mode unless the
// config names a binary.
func TestK3sManagedNeedsBinaryInDevBuilds(t *testing.T) {
	if bundle.Release {
		t.Skip("release build")
	}
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	_, err := loadConfig(t, baseConfig+"k3s:\n  managed: true\n")
	if err == nil || !strings.Contains(err.Error(), "k3s.managed needs k3s.binary in a build without k3s inside") {
		t.Fatalf("err = %v", err)
	}
}

func TestK3sServerPodCIDRInvalid(t *testing.T) {
	t.Setenv("HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", "127.0.0.1:0")
	for want, cidr := range map[string]string{
		`k3s.server_pod_cidr: "nope" is not a CIDR`:                  "nope",
		"k3s.server_pod_cidr must be IPv4":                           "fd00::/64",
		"k3s.server_pod_cidr overlaps the agents' pool 10.40.0.0/13": "10.41.0.0/24",
	} {
		_, err := loadConfig(t, baseConfig+"k3s:\n  server_pod_cidr: \""+cidr+"\"\n")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", cidr, err, want)
		}
	}
}

func TestAgentPoolIsEnrolClusterCIDR(t *testing.T) {
	if agentPool != enrol.ClusterCIDR {
		t.Fatalf("agentPool %v, enrol.ClusterCIDR %v", agentPool, enrol.ClusterCIDR)
	}
}
