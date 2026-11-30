package cli

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/monitoring"
)

func newMonitorCmd(cfgPath *string) *cobra.Command {
	var (
		listenAddr  string
		fixturePath string
	)

	cmd := &cobra.Command{
		Use:   "monitor",
		Short: "Run continuous monitoring, Prometheus /metrics, and incident detection",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}

			metrics := &monitoring.MetricsHandler{}
			mux := http.NewServeMux()
			mux.Handle("/metrics", metrics)
			srv := &http.Server{Addr: listenAddr, Handler: mux}
			go func() { _ = srv.ListenAndServe() }()
			defer func() { _ = srv.Close() }()

			fmt.Fprintf(cmd.OutOrStdout(), "CertOps monitor listening on %s/metrics\n", listenAddr)
			eng := diagnose.NewDefaultEngine()
			monitoring.RunLoop(cmd.Context(), cfg.Monitoring.TLSInterval, func(ctx context.Context) {
				snap := collectSnapshot(ctx, cfg, fixturePath, true)
				rep := eng.Evaluate(snap, "", time.Now().UTC())
				metrics.Update(monitoring.ComputeMetrics(snap, rep, time.Now().UTC()))
			})
			return nil
		},
	}

	cmd.Flags().StringVar(&listenAddr, "listen", "127.0.0.1:9108", "HTTP listen address for /metrics")
	cmd.Flags().StringVar(&fixturePath, "fixture", "", "optional Snapshot JSON fixture")
	return cmd
}
