package types

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

const baseConfig = `
classes: [rtx4090-24g]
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
	k := K3sConfig{Binary: "k3s", Kubeconfig: "/etc/rancher/k3s/k3s.yaml", APIUpstream: "127.0.0.1:6443"}
	if cfg.K3s != k {
		t.Errorf("k3s defaults = %+v, want %+v", cfg.K3s, k)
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
	cfg, err := loadConfig(t, with("classes: [rtx4090-24g, a100-80g]\n"))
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
