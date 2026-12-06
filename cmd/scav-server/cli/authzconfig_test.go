package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestAuthzConfigCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a: #b")
	authzConfigFlags.dir = dir
	authzConfigFlags.listen = "127.0.0.1:7445"
	var out bytes.Buffer
	authzConfigCmd.SetOut(&out)
	if err := runAuthzConfig(authzConfigCmd, nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"authz.yaml", "authz-kubeconfig.yaml"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %v %v", f, st, err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "authz.yaml"))
	var cfg struct {
		Authorizers []struct {
			Webhook struct {
				ConnectionInfo struct{ KubeConfigFile string }
			}
		}
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil || cfg.Authorizers[0].Webhook.ConnectionInfo.KubeConfigFile != filepath.Join(dir, "authz-kubeconfig.yaml") {
		t.Fatalf("authz.yaml does not name its kubeconfig: %v\n%s", err, b)
	}
	want := "--kube-apiserver-arg=authorization-config=" + filepath.Join(dir, "authz.yaml") + "\n"
	if out.String() != want {
		t.Fatalf("printed %q, want %q", out.String(), want)
	}
}

func TestAuthzConfigRefusesNonLoopback(t *testing.T) {
	authzConfigFlags.dir = t.TempDir()
	defer func() { authzConfigFlags.listen = "127.0.0.1:7445" }()
	for _, addr := range []string{":7445", "0.0.0.0:7445", "127.0.0.1"} {
		authzConfigFlags.listen = addr
		if err := runAuthzConfig(authzConfigCmd, nil); err == nil {
			t.Fatalf("%q accepted", addr)
		}
	}
}
