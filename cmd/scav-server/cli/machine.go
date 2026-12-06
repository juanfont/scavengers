package cli

import (
	"context"
	"fmt"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/spf13/cobra"
)

var machineFlags struct {
	configPath string
	owner      string
	class      string
}

var machineCmd = &cobra.Command{
	Use:   "machine",
	Short: "Manage machines",
}

var machineAddCmd = &cobra.Command{
	Use:   "add --owner <email> --class <class>",
	Short: "Add a machine and print its join token",
	Args:  cobra.NoArgs,
	RunE:  runMachineAdd,
}

func init() {
	machineCmd.PersistentFlags().StringVarP(&machineFlags.configPath, "config", "c", "", "Path to config file")
	machineAddCmd.Flags().StringVar(&machineFlags.owner, "owner", "", "Owner's email")
	machineAddCmd.Flags().StringVar(&machineFlags.class, "class", "", "GPU class, like rtx4090-24g")
	machineAddCmd.MarkFlagRequired("owner")
	machineAddCmd.MarkFlagRequired("class")
	machineCmd.AddCommand(machineAddCmd)
}

// runMachineAdd prints only the join token on stdout, so scripts can take it.
// Logs keep zerolog's default, stderr.
func runMachineAdd(cmd *cobra.Command, args []string) error {
	if err := types.ReadViperConfig(machineFlags.configPath, machineFlags.configPath != ""); err != nil {
		return err
	}
	config, err := types.GetConfig()
	if err != nil {
		return err
	}
	db, err := database.New(config.Database.Path)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	m, token, err := addMachine(cmd.Context(), db, machineFlags.owner, machineFlags.class)
	if token == "" {
		return err
	}
	// The token is shown only now, so print it even if the audit log failed.
	fmt.Fprintln(cmd.OutOrStdout(), token)
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "machine %s added for %s, token valid %d minutes\n",
		m.ID, m.OwnerEmail, int(enrol.TokenTTL.Minutes()))
	return nil
}

// addMachine creates a machine for owner and records it in the audit log. When
// only the audit log fails, it returns the token with the error.
func addMachine(ctx context.Context, db *database.Database, owner, class string) (enrol.Machine, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m, token, err := enrol.New(db.DB(), enrol.Config{}).CreateMachine(ctx, owner, class)
	if err != nil {
		return enrol.Machine{}, "", err
	}
	entry := types.NewAuditLog(nil, "machine.create", "machine", m.ID).
		WithChanges(map[string]interface{}{
			"class":       m.Class,
			"owner_email": m.OwnerEmail,
			"via":         "cli",
		})
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return m, token, fmt.Errorf("added machine %s, but writing the audit log failed: %w", m.ID, err)
	}
	return m, token, nil
}
