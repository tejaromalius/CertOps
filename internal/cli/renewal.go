package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/config"
	winacmeprov "github.com/cyberhub/certops/internal/providers/winacme"
)

func newRenewalCmd(cfgPath *string) *cobra.Command {
	var fixturePath string
	cmd := &cobra.Command{
		Use:   "renewal",
		Short: "Inspect win-acme renewals and overlapping definitions",
	}

	overlapsCmd := &cobra.Command{
		Use:   "overlaps",
		Short: "Detect overlapping effective hostname sets across renewal definitions",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}
			snap := collectSnapshot(cmd.Context(), cfg, fixturePath, false)
			overlaps := winacmeprov.DetectRenewalOverlaps(snap.Renewals)
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(overlaps)
		},
	}
	overlapsCmd.Flags().StringVar(&fixturePath, "fixture", "", "Snapshot JSON fixture")

	cmd.AddCommand(overlapsCmd)
	return cmd
}

func newDeployCmd(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "deploy",
		Short: "Policy-governed certificate deployment commands",
	}

	var oldThumb, newThumb, storeName, policyName, fixturePath string
	fromRenewalCmd := &cobra.Command{
		Use:   "from-renewal",
		Short: "Build a policy-governed deployment plan after win-acme renewal",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}
			snap := collectSnapshot(cmd.Context(), cfg, fixturePath, false)
			pol := winacmeprov.DeploymentPolicy{
				Name:                policyName,
				AllowedStores:       []string{"WebHosting", "My"},
				PreserveTLSPolicies: true,
			}
			plan, err := winacmeprov.BuildRenewalDeploymentPlan(snap, oldThumb, newThumb, storeName, pol, time.Now().UTC())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Generated renewal deployment plan %s (%d operations)\n", plan.ID, len(plan.Operations))
			return nil
		},
	}
	fromRenewalCmd.Flags().StringVar(&oldThumb, "old-thumbprint", "", "previous certificate SHA-1 thumbprint")
	fromRenewalCmd.Flags().StringVar(&newThumb, "new-thumbprint", "", "new certificate SHA-1 thumbprint")
	fromRenewalCmd.Flags().StringVar(&storeName, "store", "WebHosting", "target certificate store")
	fromRenewalCmd.Flags().StringVar(&policyName, "policy", "production-wildcard", "standing deployment policy name")
	fromRenewalCmd.Flags().StringVar(&fixturePath, "fixture", "", "Snapshot JSON fixture")
	_ = fromRenewalCmd.MarkFlagRequired("old-thumbprint")
	_ = fromRenewalCmd.MarkFlagRequired("new-thumbprint")

	cmd.AddCommand(fromRenewalCmd)
	return cmd
}
