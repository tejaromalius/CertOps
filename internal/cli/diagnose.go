package cli

import (
	"encoding/json"
	"net/netip"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/collectors"
	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/reporting"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

func newDiagnoseCmd(cfgPath *string) *cobra.Command {
	var (
		fixturePath string
		snapshotID  string
		formatJSON  bool
	)

	cmd := &cobra.Command{
		Use:   "diagnose <hostname>",
		Short: "Diagnose TLS and certificate binding failures for a hostname",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := ""
			if len(args) > 0 {
				target = args[0]
			}

			var snap domain.Snapshot
			if fixturePath != "" {
				collectors.RunAll(cmd.Context(), []collectors.Collector{
					collectors.FixtureCollector{Path: fixturePath},
				}, &snap)
			} else if snapshotID != "" {
				cfg := config.Default()
				if *cfgPath != "" {
					var err error
					cfg, err = config.Load(*cfgPath)
					if err != nil {
						return err
					}
				}
				store, err := sqlite.Open(cfg.Storage.Database)
				if err != nil {
					return err
				}
				defer func() { _ = store.Close() }()
				snap, err = store.LoadSnapshot(cmd.Context(), snapshotID)
				if err != nil {
					return err
				}
			}

			eng := diagnose.NewDefaultEngine()
			rep := eng.Evaluate(snap, target, time.Now().UTC())

			if formatJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(rep)
			}

			var prec *diagnose.PrecedenceResult
			if target != "" {
				for _, obs := range snap.Observations {
					if obs.Hostname == target && !obs.DestinationIP.IsLoopback() {
						p := diagnose.AnalyzePrecedence(snap, target, obs.DestinationIP, obs.Port)
						prec = &p
						break
					}
				}
				if prec == nil {
					p := diagnose.AnalyzePrecedence(snap, target, netip.Addr{}, 443)
					prec = &p
				}
			}
			reporting.WriteDiagnosisText(os.Stdout, snap, rep, prec)
			return nil
		},
	}

	cmd.Flags().StringVar(&fixturePath, "fixture", "", "diagnose from a Snapshot JSON fixture")
	cmd.Flags().StringVar(&snapshotID, "snapshot", "", "diagnose from a stored SQLite snapshot ID")
	cmd.Flags().BoolVar(&formatJSON, "json", false, "output diagnostic report as JSON")
	return cmd
}
