package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthzConfigCommand(t *testing.T) {
	dir := t.TempDir()
	authzConfigFlags.dir = dir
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
	if !strings.Contains(string(b), "kubeConfigFile: "+filepath.Join(dir, "authz-kubeconfig.yaml")) {
		t.Fatalf("authz.yaml does not name its kubeconfig:\n%s", b)
	}
	want := "--kube-apiserver-arg=authorization-config=" + filepath.Join(dir, "authz.yaml") + "\n"
	if out.String() != want {
		t.Fatalf("printed %q, want %q", out.String(), want)
	}
}
