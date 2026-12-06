package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/juanfont/scavengers/internal/server/authz"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/spf13/cobra"
)

var authzConfigFlags struct {
	dir    string
	listen string
}

var k3sCmd = &cobra.Command{
	Use:   "k3s",
	Short: "Help set up the k3s server",
}

var authzConfigCmd = &cobra.Command{
	Use:   "authz-config --dir <dir>",
	Short: "Write the API server's authorization config",
	Long: "Write authz.yaml and authz-kubeconfig.yaml to a directory and print the k3s\n" +
		"flag that uses them. Needs no database and no running server.",
	Args: cobra.NoArgs,
	RunE: runAuthzConfig,
}

func init() {
	authzConfigCmd.Flags().StringVar(&authzConfigFlags.dir, "dir", "", "Directory to write to")
	authzConfigCmd.Flags().StringVar(&authzConfigFlags.listen, "listen", "127.0.0.1:7445", "Address the webhook listens on, k3s.authz_listen")
	k3sCmd.AddCommand(authzConfigCmd)
}

func runAuthzConfig(cmd *cobra.Command, args []string) error {
	if authzConfigFlags.dir == "" {
		return errors.New("authz-config needs --dir")
	}
	if !types.LoopbackAddr(authzConfigFlags.listen) {
		return errors.New("--listen must be a loopback address with a port, like 127.0.0.1:7445")
	}
	dir, err := filepath.Abs(authzConfigFlags.dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	kubePath := filepath.Join(dir, "authz-kubeconfig.yaml")
	authzYAML, kubeYAML := authz.K3sFiles(authzConfigFlags.listen, kubePath)
	authzPath := filepath.Join(dir, "authz.yaml")
	for path, data := range map[string][]byte{authzPath: authzYAML, kubePath: kubeYAML} {
		if err := writeFile(path, data); err != nil {
			return err
		}
	}
	fmt.Fprintf(cmd.OutOrStdout(), "--kube-apiserver-arg=authorization-config=%s\n", authzPath)
	return nil
}

// writeFile writes data with mode 0644 whatever the umask or an older file.
func writeFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	return os.Chmod(path, 0o644)
}
