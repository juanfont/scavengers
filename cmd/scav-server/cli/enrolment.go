package cli

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

var enrolmentFlags struct {
	configPath string
}

var enrolmentCmd = &cobra.Command{
	Use:   "enrolment",
	Short: "Manage machine enrolments",
}

var enrolmentApproveCmd = &cobra.Command{
	Use:   "approve <machine id>",
	Short: "Approve a machine's newest pending install so it gets tenants",
	Args:  cobra.ExactArgs(1),
	RunE:  runEnrolmentApprove,
}

func init() {
	enrolmentCmd.PersistentFlags().StringVarP(&enrolmentFlags.configPath, "config", "c", "", "Path to config file")
	enrolmentCmd.AddCommand(enrolmentApproveCmd)
}

func runEnrolmentApprove(cmd *cobra.Command, args []string) error {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout})

	if err := types.ReadViperConfig(enrolmentFlags.configPath, enrolmentFlags.configPath != ""); err != nil {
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

	ctx := context.Background()
	inc, err := approve(ctx, db, args[0])
	if errors.Is(err, enrol.ErrNotFound) {
		return fmt.Errorf("machine %s has no pending install", args[0])
	}
	if err != nil {
		return err
	}
	fmt.Printf("Approved %s for machine %s. The server labels the node within a few seconds.\n", inc.NodeName, inc.MachineID)
	return nil
}

// approve approves machineID's newest pending incarnation straight in the database
// and records it in the audit log. The running server's binder picks it up on its
// next poll.
func approve(ctx context.Context, db *database.Database, machineID string) (enrol.Incarnation, error) {
	inc, err := enrol.New(db.DB(), enrol.Config{}).Approve(ctx, machineID)
	if err != nil {
		return enrol.Incarnation{}, err
	}
	entry := types.NewAuditLog(nil, "incarnation.approve", "incarnation", inc.NodeName).
		WithChanges(map[string]interface{}{
			"machine_id": inc.MachineID,
			"node_name":  inc.NodeName,
			"state":      inc.State,
			"via":        "cli",
		})
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return inc, fmt.Errorf("approved %s, but writing the audit log failed: %w", inc.NodeName, err)
	}
	return inc, nil
}
