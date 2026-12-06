package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/spf13/cobra"
)

var holdFlags struct {
	configPath string
	note       string
	all        bool
}

var machineHoldCmd = &cobra.Command{
	Use:   "hold <machine id> --note <reason>",
	Short: "Hold a machine so it lends nothing",
	Long: "Hold a machine so it lends nothing. Its agent takes the machine back on its\n" +
		"next report. The hold stays until machine release, across installs.",
	Args: cobra.ExactArgs(1),
	RunE: runMachineHold,
}

var machineReleaseCmd = &cobra.Command{
	Use:   "release <machine id>",
	Short: "Release a machine's admin hold",
	Args:  cobra.ExactArgs(1),
	RunE:  runMachineRelease,
}

var holdCmd = &cobra.Command{
	Use:   "hold --all",
	Short: "Stop every new admission",
	Long: "Stop every new admission on every team queue. Running pods keep running.\n" +
		"The hold stays until release --all, across server restarts.",
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return runHoldAll(cmd, true) },
}

var releaseCmd = &cobra.Command{
	Use:   "release --all",
	Short: "Let admissions start again",
	Args:  cobra.NoArgs,
	RunE:  func(cmd *cobra.Command, args []string) error { return runHoldAll(cmd, false) },
}

func init() {
	machineHoldCmd.Flags().StringVar(&holdFlags.note, "note", "", "Why the machine is held, shown to its owner")
	for _, c := range []*cobra.Command{holdCmd, releaseCmd} {
		c.Flags().StringVarP(&holdFlags.configPath, "config", "c", "", "Path to config file")
		c.Flags().BoolVar(&holdFlags.all, "all", false, "Every team queue")
	}
}

func runMachineHold(cmd *cobra.Command, args []string) error {
	return runMachineHoldOrRelease(cmd, args[0], holdFlags.note, true)
}

func runMachineRelease(cmd *cobra.Command, args []string) error {
	return runMachineHoldOrRelease(cmd, args[0], "", false)
}

func runMachineHoldOrRelease(cmd *cobra.Command, id, note string, on bool) error {
	db, _, err := openMachineDB()
	if err != nil {
		return err
	}
	defer db.Close()

	err = holdMachine(cmd.Context(), db, id, note, on)
	if errors.Is(err, enrol.ErrNotFound) {
		return fmt.Errorf("machine %s does not exist or is retired", id)
	}
	if err != nil {
		return err
	}
	switch {
	case !on:
		fmt.Fprintf(cmd.OutOrStdout(), "machine %s released\n", id)
	case note == "":
		fmt.Fprintf(cmd.OutOrStdout(), "machine %s held\n", id)
	default:
		fmt.Fprintf(cmd.OutOrStdout(), "machine %s held: %s\n", id, note)
	}
	return nil
}

func runHoldAll(cmd *cobra.Command, on bool) error {
	if !holdFlags.all {
		if on {
			return errors.New("hold needs --all. To hold one machine use machine hold <id>")
		}
		return errors.New("release needs --all. To release one machine use machine release <id>")
	}
	// Flags keep their value between runs in one process, as in tests.
	holdFlags.all = false
	db, _, err := openDBAt(holdFlags.configPath)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := holdAll(cmd.Context(), db, on); err != nil {
		return err
	}
	if on {
		fmt.Fprintln(cmd.OutOrStdout(), "all admissions held")
	} else {
		fmt.Fprintln(cmd.OutOrStdout(), "admissions released")
	}
	return nil
}

// holdMachine holds or releases a machine and records it in the audit log.
func holdMachine(ctx context.Context, db *database.Database, machineID, note string, on bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := enrol.New(db.DB(), enrol.Config{}).SetAdminHold(ctx, machineID, note, on); err != nil {
		return err
	}
	action, changes := "machine.release", map[string]interface{}{"via": "cli"}
	if on {
		action, changes["note"] = "machine.hold", note
	}
	entry := types.NewAuditLog(nil, action, "machine", machineID).WithChanges(changes)
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return fmt.Errorf("changed the hold of machine %s, but writing the audit log failed: %w", machineID, err)
	}
	return nil
}

// holdAll sets or clears the global hold and records it in the audit log.
func holdAll(ctx context.Context, db *database.Database, on bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := enrol.New(db.DB(), enrol.Config{}).SetGlobalHold(ctx, on); err != nil {
		return err
	}
	action := "release.all"
	if on {
		action = "hold.all"
	}
	entry := types.NewAuditLog(nil, action, "settings", "global_hold").
		WithChanges(map[string]interface{}{"via": "cli"})
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return fmt.Errorf("changed the global hold, but writing the audit log failed: %w", err)
	}
	return nil
}
