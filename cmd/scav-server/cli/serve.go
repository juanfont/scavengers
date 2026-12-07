package cli

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/juanfont/scavengers/internal/server"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

var serveFlags struct {
	configPath   string
	agentRelease string
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the server",
	RunE:  runServe,
	// A component that stopped is not a usage error.
	SilenceUsage: true,
}

func init() {
	serveCmd.Flags().StringVarP(&serveFlags.configPath, "config", "c", "", "Path to config file")
	serveCmd.Flags().StringVar(&serveFlags.agentRelease, "agent-release", "", "Serve agents this scav and its .sig instead of the one this build carries. For tests only")
	serveCmd.Flags().MarkHidden("agent-release")
}

func runServe(cmd *cobra.Command, args []string) error {
	// Setup logging
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout})

	// Load config
	if err := types.ReadViperConfig(serveFlags.configPath, serveFlags.configPath != ""); err != nil {
		return err
	}

	config, err := types.GetConfig()
	if err != nil {
		return err
	}

	config.AgentRelease = serveFlags.agentRelease

	// Before anything verifies TLS, as Go reads the system roots only once.
	if err := trustTailnetCA(config.Tailnet.CAFile, config.DataDir); err != nil {
		return err
	}

	// SIGINT and SIGTERM stop every component. A component that stops on its
	// own makes Serve return an error, and the process exits non-zero.
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := server.Serve(ctx, config); err != nil {
		return err
	}
	log.Info().Msg("Shutdown complete")
	return nil
}
