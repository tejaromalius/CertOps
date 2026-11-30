// Package cli defines the Cobra CLI commands for CertOps.
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/security"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

const Version = "0.1.0-dev"

// NewRootCmd builds the root `certops` Cobra command.
func NewRootCmd() *cobra.Command {
	// Allow double-clicking certops.exe in Windows Explorer to launch the TUI directly.
	cobra.MousetrapHelpText = ""
	var cfgPath string

	root := &cobra.Command{
		Use:          "certops",
		Short:        "CertOps — certificate monitoring, diagnosis and safe recovery",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runTUI(cmd.Context(), &cfgPath, "", "", false)
		},
	}
	root.PersistentFlags().StringVar(&cfgPath, "config", "", "path to certops.yaml")

	root.AddCommand(
		&cobra.Command{
			Use:   "version",
			Short: "Print CertOps version",
			Run: func(cmd *cobra.Command, _ []string) {
				fmt.Fprintf(cmd.OutOrStdout(), "certops %s\n", Version)
			},
		},
		newInitDBCmd(&cfgPath),
		newProbeCmd(&cfgPath),
		newScanCmd(&cfgPath),
		newDiagnoseCmd(&cfgPath),
		newTUICmd(&cfgPath),
		newPlanCmd(&cfgPath),
		newApplyCmd(&cfgPath),
		newRollbackCmd(&cfgPath),
		newCleanupCmd(&cfgPath),
		newBackupCmd(&cfgPath),
		newRenewalCmd(&cfgPath),
		newDeployCmd(&cfgPath),
		newMonitorCmd(&cfgPath),
	)

	return root
}

func newInitDBCmd(cfgPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "init-db",
		Short: "Initialize or migrate the local SQLite database",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}
			logger := security.NewLogger(os.Stderr, cfg.Logging.Level, cfg.Logging.Format, cfg.Logging.RedactSecrets)
			store, err := sqlite.Open(cfg.Storage.Database)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			logger.Info("database initialized", "path", cfg.Storage.Database)
			fmt.Fprintf(cmd.OutOrStdout(), "SQLite database ready: %s\n", cfg.Storage.Database)
			return nil
		},
	}
}
