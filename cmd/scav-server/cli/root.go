package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "scav-server",
	Short: "Scavengers server",
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.AddCommand(serveCmd)
	rootCmd.AddCommand(workerCmd)
	rootCmd.AddCommand(makeAdminCmd)
	rootCmd.AddCommand(listAdminsCmd)
	rootCmd.AddCommand(removeAdminCmd)
	rootCmd.AddCommand(dbCmd)
	rootCmd.AddCommand(enrolmentCmd)
	rootCmd.AddCommand(machineCmd)
	rootCmd.AddCommand(holdCmd)
	rootCmd.AddCommand(releaseCmd)
	rootCmd.AddCommand(k3sCmd)
	rootCmd.AddCommand(versionCmd)
}
