package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/version"
)

var versionFlags struct {
	bundle bool
}

var versionCmd = &cobra.Command{
	Use:   "version [--bundle]",
	Short: "Print the version, or the files this build carries",
	Args:  cobra.NoArgs,
	// A release build that lacks a file is not a usage error.
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if !versionFlags.bundle {
			fmt.Fprintln(cmd.OutOrStdout(), version.String())
			return nil
		}
		if bundleReport(cmd.OutOrStdout(), cmd.ErrOrStderr(), bundle.Release, bundle.K3s, bundle.Hook, bundle.Scav) != 0 {
			return errors.New("this build lacks files it must carry")
		}
		return nil
	},
}

func init() {
	versionCmd.Flags().BoolVar(&versionFlags.bundle, "bundle", false, "Print name, version and SHA-256 of each file this build carries")
}

// bundleReport prints the files a release scav-server carries. It returns 1
// if one is missing or does not match its pin.
func bundleReport(stdout, stderr io.Writer, release bool, k3s, hook, scav func() (bundle.File, bool)) int {
	return bundle.Report(stdout, stderr, release,
		bundle.Entry{Name: "k3s", Get: k3s}, bundle.Entry{Name: "scav-hook", Get: hook}, bundle.Entry{Name: "scav", Get: scav})
}
