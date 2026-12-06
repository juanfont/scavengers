package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/spf13/cobra"
)

var machineFlags struct {
	configPath string
	owner      string
	class      string
	team       string
}

var machineCmd = &cobra.Command{
	Use:   "machine",
	Short: "Manage machines",
}

var machineAddCmd = &cobra.Command{
	Use:   "add --owner <email> --class <class> [--team <team>]",
	Short: "Add a machine and print its join token",
	Args:  cobra.NoArgs,
	RunE:  runMachineAdd,
}

var machineTeamCmd = &cobra.Command{
	Use:   "team <machine id> <team>",
	Short: "Set a machine's team, or clear it with an empty team",
	Args:  cobra.ExactArgs(2),
	RunE:  runMachineTeam,
}

var machineTokenCmd = &cobra.Command{
	Use:   "token <machine id>",
	Short: "Print a new join token for a machine",
	Long: "Print a new join token for a machine that is not retired. An install that\n" +
		"joins with it replaces the machine's current one.",
	Args: cobra.ExactArgs(1),
	RunE: runMachineToken,
}

var machineRetireCmd = &cobra.Command{
	Use:   "retire <machine id>",
	Short: "Retire a machine and every install of it",
	Long: "Retire a machine and every install of it. Its join tokens stop working at\n" +
		"once, and the running server deletes its nodes and expires its tailnet\n" +
		"nodes on its next sweep.",
	Args: cobra.ExactArgs(1),
	RunE: runMachineRetire,
}

func init() {
	machineCmd.PersistentFlags().StringVarP(&machineFlags.configPath, "config", "c", "", "Path to config file")
	machineAddCmd.Flags().StringVar(&machineFlags.owner, "owner", "", "Owner's email")
	machineAddCmd.Flags().StringVar(&machineFlags.class, "class", "", "GPU class, like rtx4090-24g")
	machineAddCmd.Flags().StringVar(&machineFlags.team, "team", "", "Team from the config, none by default")
	machineAddCmd.MarkFlagRequired("owner")
	machineAddCmd.MarkFlagRequired("class")
	machineCmd.AddCommand(machineAddCmd, machineTeamCmd, machineTokenCmd, machineRetireCmd, machineHoldCmd, machineReleaseCmd)
}

// openMachineDB reads the config and opens the database.
func openMachineDB() (*database.Database, *types.Config, error) {
	return openDBAt(machineFlags.configPath)
}

// openDBAt reads the config at path, or the default one when path is empty,
// and opens the database.
func openDBAt(path string) (*database.Database, *types.Config, error) {
	if err := types.ReadViperConfig(path, path != ""); err != nil {
		return nil, nil, err
	}
	config, err := types.GetConfig()
	if err != nil {
		return nil, nil, err
	}
	db, err := database.New(config.Database.Path)
	if err != nil {
		return nil, nil, fmt.Errorf("opening database: %w", err)
	}
	return db, config, nil
}

// machineStore is a store that knows the configured classes and teams.
func machineStore(db *database.Database, cfg *types.Config) *enrol.Store {
	return enrol.New(db.DB(), enrol.Config{Classes: cfg.Classes, Teams: cfg.TeamNames()})
}

// runMachineAdd prints only the join token on stdout, so scripts can take it.
// Logs keep zerolog's default, stderr.
func runMachineAdd(cmd *cobra.Command, args []string) error {
	db, cfg, err := openMachineDB()
	if err != nil {
		return err
	}
	defer db.Close()

	m, token, err := addMachine(cmd.Context(), db, cfg, machineFlags.owner, machineFlags.class, machineFlags.team)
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

func runMachineTeam(cmd *cobra.Command, args []string) error {
	db, cfg, err := openMachineDB()
	if err != nil {
		return err
	}
	defer db.Close()

	err = setTeam(cmd.Context(), db, cfg, args[0], args[1])
	if errors.Is(err, enrol.ErrNotFound) {
		return fmt.Errorf("machine %s does not exist or is retired", args[0])
	}
	if err != nil {
		return err
	}
	if args[1] == "" {
		fmt.Fprintf(cmd.OutOrStdout(), "machine %s has no team\n", args[0])
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "machine %s is in team %s\n", args[0], args[1])
	}
	return nil
}

// runMachineToken prints only the join token on stdout, like machine add.
func runMachineToken(cmd *cobra.Command, args []string) error {
	db, _, err := openMachineDB()
	if err != nil {
		return err
	}
	defer db.Close()

	token, err := issueToken(cmd.Context(), db, args[0])
	if errors.Is(err, enrol.ErrNotFound) {
		return fmt.Errorf("machine %s does not exist or is retired", args[0])
	}
	if token == "" {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), token)
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "new join token for machine %s, valid %d minutes\n",
		args[0], int(enrol.TokenTTL.Minutes()))
	return nil
}

func runMachineRetire(cmd *cobra.Command, args []string) error {
	db, _, err := openMachineDB()
	if err != nil {
		return err
	}
	defer db.Close()

	retired, err := retireMachine(cmd.Context(), db, args[0])
	if errors.Is(err, enrol.ErrNotFound) {
		return fmt.Errorf("machine %s does not exist", args[0])
	}
	if err != nil {
		return err
	}
	if len(retired) == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "machine %s is retired, no install was left to retire\n", args[0])
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "machine %s is retired with %s\n", args[0], strings.Join(retired, ", "))
	}
	fmt.Fprintln(cmd.OutOrStdout(), "the running server deletes its nodes and expires its tailnet nodes within 30 seconds")
	return nil
}

// addMachine creates a machine for owner and records it in the audit log. When
// only the audit log fails, it returns the token with the error.
func addMachine(ctx context.Context, db *database.Database, cfg *types.Config, owner, class, team string) (enrol.Machine, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m, token, err := machineStore(db, cfg).CreateMachine(ctx, owner, class, team)
	if err != nil {
		return enrol.Machine{}, "", err
	}
	entry := types.NewAuditLog(nil, "machine.create", "machine", m.ID).
		WithChanges(map[string]interface{}{
			"class":       m.Class,
			"team":        m.Team,
			"owner_email": m.OwnerEmail,
			"via":         "cli",
		})
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return m, token, fmt.Errorf("added machine %s, but writing the audit log failed: %w", m.ID, err)
	}
	return m, token, nil
}

// setTeam sets a machine's team and records it in the audit log.
func setTeam(ctx context.Context, db *database.Database, cfg *types.Config, machineID, team string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := machineStore(db, cfg).SetTeam(ctx, machineID, team); err != nil {
		return err
	}
	entry := types.NewAuditLog(nil, "machine.team", "machine", machineID).
		WithChanges(map[string]interface{}{"team": team, "via": "cli"})
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return fmt.Errorf("set the team of machine %s, but writing the audit log failed: %w", machineID, err)
	}
	return nil
}

// issueToken makes a new join token for machineID and records it in the audit
// log. When only the audit log fails, it returns the token with the error.
func issueToken(ctx context.Context, db *database.Database, machineID string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	token, err := enrol.New(db.DB(), enrol.Config{}).IssueToken(ctx, machineID)
	if err != nil {
		return "", err
	}
	entry := types.NewAuditLog(nil, "machine.token", "machine", machineID).
		WithChanges(map[string]interface{}{"via": "cli"})
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return token, fmt.Errorf("made a token for machine %s, but writing the audit log failed: %w", machineID, err)
	}
	return token, nil
}

// retireMachine retires machineID straight in the database and records it in
// the audit log. This process has no k3s or tailnet, so the cleanup it cannot
// do is left to the running server's sweep.
func retireMachine(ctx context.Context, db *database.Database, machineID string) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	retired, err := enrol.New(db.DB(), enrol.Config{}).RetireMachine(ctx, machineID)
	if err != nil && !errors.Is(err, enrol.ErrCleanupPending) {
		return nil, err
	}
	if retired == nil {
		retired = []string{}
	}
	entry := types.NewAuditLog(nil, "machine.retire", "machine", machineID).
		WithChanges(map[string]interface{}{"retired": retired, "via": "cli"})
	if err := db.CreateAuditLog(ctx, entry); err != nil {
		return retired, fmt.Errorf("retired machine %s, but writing the audit log failed: %w", machineID, err)
	}
	return retired, nil
}
