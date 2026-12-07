package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/spf13/cobra"
)

var updateFlags struct {
	all          bool
	agentRelease string
}

var machineUpdateCmd = &cobra.Command{
	Use:   "update <machine id> | --all",
	Short: "Update a machine's agent to the scav this server carries",
	Long: "Ask a machine, or with --all every machine, to run the scav this server\n" +
		"carries, which is this build's version. Each agent fetches it on its next\n" +
		"report, checks its signature and starts again on it. An agent that runs\n" +
		"that version or a newer one already is left alone. A build that carries\n" +
		"no signed scav of its own version refuses.",
	Args: cobra.MaximumNArgs(1),
	RunE: runMachineUpdate,
}

func init() {
	machineUpdateCmd.Flags().BoolVar(&updateFlags.all, "all", false, "Every machine that is not retired")
	machineUpdateCmd.Flags().StringVar(&updateFlags.agentRelease, "agent-release", "", "The scav serve was given with --agent-release. For tests only")
	machineUpdateCmd.Flags().MarkHidden("agent-release")
	machineCmd.AddCommand(machineUpdateCmd)
}

func runMachineUpdate(cmd *cobra.Command, args []string) error {
	all, file := updateFlags.all, updateFlags.agentRelease
	// Flags keep their value between runs in one process, as in tests.
	updateFlags.all, updateFlags.agentRelease = false, ""
	switch {
	case all && len(args) == 1:
		return errors.New("give a machine id or --all, not both")
	case !all && len(args) == 0:
		return errors.New("update needs a machine id or --all")
	}
	rel, err := agentapi.CarriedRelease(file)
	if err != nil {
		return err
	}
	if rel == nil {
		return errors.New("this server carries no signed scav to update to")
	}
	db, _, err := openMachineDB()
	if err != nil {
		return err
	}
	defer db.Close()
	v := rel.Version
	if all {
		n, err := updateMachines(cmd.Context(), db, "", v)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%d machines will update to %s\n", n, v)
		return nil
	}
	_, err = updateMachines(cmd.Context(), db, args[0], v)
	if errors.Is(err, enrol.ErrNotFound) {
		return fmt.Errorf("machine %s does not exist or is retired", args[0])
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "machine %s will update to %s\n", args[0], v)
	return nil
}

// updateMachines sets the version machineID, or every machine when it is
// empty, should run, and records it in the audit log.
func updateMachines(ctx context.Context, db *database.Database, machineID, ver string) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	store := enrol.New(db.DB(), enrol.Config{})
	n, resource := int64(1), machineID
	var err error
	if machineID == "" {
		resource = "all"
		n, err = store.SetDesiredVersionAll(ctx, ver)
	} else {
		err = store.SetDesiredVersion(ctx, machineID, ver)
	}
	if err != nil {
		return 0, err
	}
	entry := types.NewAuditLog(nil, "machine.update", "machine", resource).
		WithChanges(map[string]interface{}{"via": "cli", "version": ver})
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return n, fmt.Errorf("asked for %s, but writing the audit log failed: %w", ver, err)
	}
	return n, nil
}
