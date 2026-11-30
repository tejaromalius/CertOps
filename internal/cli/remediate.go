package cli

import (
	"encoding/json"
	"fmt"
	"os/user"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/collectors"
	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/remediation"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

func newPlanCmd(cfgPath *string) *cobra.Command {
	var (
		fixturePath string
		saveDB      bool
	)

	planCmd := &cobra.Command{
		Use:   "plan",
		Short: "Generate and inspect remediation plans",
	}

	repairCmd := &cobra.Command{
		Use:   "repair [incident-id]",
		Short: "Propose safe binding repair plans from a Snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}

			var snap domain.Snapshot
			if fixturePath != "" {
				collectors.RunAll(cmd.Context(), []collectors.Collector{
					collectors.FixtureCollector{Path: fixturePath},
				}, &snap)
			}

			incID := "INC-DEPLOY-001"
			if len(args) > 0 {
				incID = args[0]
			}
			plans, err := remediation.ProposeBindingRepairPlans(snap, incID, time.Now().UTC())
			if err != nil {
				return err
			}

			if saveDB && len(plans) > 0 {
				store, err := sqlite.Open(cfg.Storage.Database)
				if err != nil {
					return err
				}
				defer func() { _ = store.Close() }()
				for _, p := range plans {
					if err := store.SavePlan(cmd.Context(), p); err != nil {
						return err
					}
				}
			}

			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(plans)
		},
	}
	repairCmd.Flags().StringVar(&fixturePath, "fixture", "", "Snapshot JSON fixture")
	repairCmd.Flags().BoolVar(&saveDB, "save", true, "persist proposed plans to SQLite")

	planCmd.AddCommand(repairCmd)
	return planCmd
}

func newApplyCmd(cfgPath *string) *cobra.Command {
	var approve bool

	cmd := &cobra.Command{
		Use:   "apply <plan-id>",
		Short: "Execute an approved remediation plan",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}
			if cfg.Remediation.Mode == "read_only" {
				return fmt.Errorf("remediation.mode is set to read_only; mutations are disabled")
			}
			store, err := sqlite.Open(cfg.Storage.Database)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			plan, err := store.LoadPlan(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			if approve {
				who := "operator"
				if u, err := user.Current(); err == nil {
					who = u.Username
				}
				if err := store.RecordApproval(cmd.Context(), uuid.NewString(), plan.ID, who, time.Now().UTC()); err != nil {
					return err
				}
			}

			runner := &remediation.Runner{
				Store:    store,
				DBPath:   cfg.Storage.Database,
				Executor: remediation.WindowsExecutor{},
			}
			execID, err := runner.ExecutePlan(cmd.Context(), plan, time.Now().UTC())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Execution %s committed successfully.\n", execID)
			return nil
		},
	}
	cmd.Flags().BoolVar(&approve, "approve", false, "record explicit operator approval before applying")
	return cmd
}

func newRollbackCmd(cfgPath *string) *cobra.Command {
	var forceExpired bool
	cmd := &cobra.Command{
		Use:   "rollback <execution-id>",
		Short: "Roll back a previous remediation execution if safe",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}
			if cfg.Remediation.Mode == "read_only" {
				return fmt.Errorf("remediation.mode is set to read_only; mutations are disabled")
			}
			store, err := sqlite.Open(cfg.Storage.Database)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			rec, err := store.LoadExecution(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			plan, err := store.LoadPlan(cmd.Context(), rec.PlanID)
			if err != nil {
				return err
			}
			exec := remediation.WindowsExecutor{}
			now := time.Now().UTC()
			for _, op := range plan.Operations {
				if op.ID != rec.OperationID {
					continue
				}
				if !forceExpired && op.Kind == domain.OpUpdateBinding {
					var before remediation.BindingMutationState
					if err := json.Unmarshal(op.BeforeState, &before); err == nil && before.CertNotAfter != "" {
						if na, err := time.Parse(time.RFC3339, before.CertNotAfter); err == nil && now.After(na) {
							return fmt.Errorf("previous certificate %s is expired (%s); pass --force-expired to override", before.CertSHA1, before.CertNotAfter)
						}
					}
				}
				if err := exec.Rollback(cmd.Context(), op); err != nil {
					return err
				}
				rec.State = string(remediation.StateRolledBack)
				rec.FinishedAt = now.Format(time.RFC3339)
				if err := store.UpsertExecution(cmd.Context(), rec); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Rolled back execution %s.\n", rec.ID)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&forceExpired, "force-expired", false, "allow rollback even if the previous certificate is expired")
	return cmd
}
