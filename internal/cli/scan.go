package cli

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

func newScanCmd(cfgPath *string) *cobra.Command {
	var (
		fixturePath string
		formatJSON  bool
		saveDB      bool
		withProbes  bool
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Collect local certificate, binding, IIS, and renewal inventory into a Snapshot",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}

			snap := collectSnapshot(cmd.Context(), cfg, fixturePath, withProbes)

			if saveDB {
				store, err := sqlite.Open(cfg.Storage.Database)
				if err != nil {
					return err
				}
				defer func() { _ = store.Close() }()
				if err := store.SaveSnapshot(cmd.Context(), snap); err != nil {
					return err
				}
			}

			if formatJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(snap)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Snapshot %s (%s): certs=%d bindings=%d websites=%d renewals=%d\n",
				snap.ID, snap.Host, len(snap.Certificates), len(snap.Bindings), len(snap.Websites), len(snap.Renewals))
			for name, res := range snap.CollectionStatus {
				fmt.Fprintf(cmd.OutOrStdout(), "  %-12s %s %s\n", name+":", res.Status, res.Error)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&fixturePath, "fixture", "", "load a Snapshot JSON fixture instead of live collectors")
	cmd.Flags().BoolVar(&formatJSON, "json", false, "output Snapshot as JSON")
	cmd.Flags().BoolVar(&saveDB, "save", true, "persist Snapshot to SQLite")
	cmd.Flags().BoolVar(&withProbes, "probe", false, "also run TLS probes against discovered/configured hostnames")
	return cmd
}
