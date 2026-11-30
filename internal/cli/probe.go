package cli

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/probe"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

func newProbeCmd(cfgPath *string) *cobra.Command {
	var (
		connectAddr string
		noSNI       bool
		tlsVer      string
		diagnostic  bool
		formatJSON  bool
	)

	cmd := &cobra.Command{
		Use:   "probe <hostname>",
		Short: "Probe a TLS endpoint and inspect the presented certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hostname := args[0]
			ctx := cmd.Context()

			var ips []netip.Addr
			port := uint16(443)
			if connectAddr != "" {
				ap, err := netip.ParseAddrPort(connectAddr)
				if err != nil {
					addr, err2 := netip.ParseAddr(connectAddr)
					if err2 != nil {
						return fmt.Errorf("invalid --connect address %q: %w", connectAddr, err)
					}
					ips = []netip.Addr{addr}
				} else {
					ips = []netip.Addr{ap.Addr()}
					port = ap.Port()
				}
			} else {
				dnsRes, err := probe.ResolveDNS(ctx, hostname, "", 5*time.Second)
				if err != nil {
					return err
				}
				ips = dnsRes.Addrs
			}

			var ver uint16
			switch tlsVer {
			case "1.2":
				ver = tls.VersionTLS12
			case "1.3":
				ver = tls.VersionTLS13
			case "":
			default:
				return fmt.Errorf("unsupported --tls-version %q (use 1.2 or 1.3)", tlsVer)
			}

			var results []domain.TLSObservation
			for i, ip := range ips {
				obs, _ := probe.ProbeTLS(ctx, probe.ProbeTarget{
					ProbeID:    fmt.Sprintf("cli-%d", i+1),
					Origin:     "cli",
					Hostname:   hostname,
					DestIP:     ip,
					Port:       port,
					DisableSNI: noSNI,
					Diagnostic: diagnostic,
					TLSVersion: ver,
					CheckHTTP:  true,
				})
				results = append(results, obs)
			}

			if formatJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(results)
			}

			for _, obs := range results {
				fmt.Fprintf(cmd.OutOrStdout(), "%s -> %s:%d | valid=%v | leaf=%s | err=%s\n",
					obs.Hostname, obs.DestinationIP, obs.Port, obs.ValidationOK, obs.LeafFingerprint, obs.ValidationError)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&connectAddr, "connect", "", "explicit IP or IP:port to connect to")
	cmd.Flags().BoolVar(&noSNI, "no-sni", false, "omit SNI in TLS ClientHello")
	cmd.Flags().StringVar(&tlsVer, "tls-version", "", "pin TLS version (1.2 or 1.3)")
	cmd.Flags().BoolVar(&diagnostic, "diagnostic", true, "complete handshake to inspect invalid certificates")
	cmd.Flags().BoolVar(&formatJSON, "json", false, "output observations as JSON")

	cmd.AddCommand(newProbeImportCmd(cfgPath))
	return cmd
}

func newProbeImportCmd(cfgPath *string) *cobra.Command {
	var snapshotID string
	cmd := &cobra.Command{
		Use:   "import <file-or-dash>",
		Short: "Import TLSObservation JSON from certops-probe into SQLite",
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

			var r io.Reader = os.Stdin
			if args[0] != "-" {
				f, err := os.Open(args[0])
				if err != nil {
					return err
				}
				defer func() { _ = f.Close() }()
				r = f
			}

			var obs []domain.TLSObservation
			if err := json.NewDecoder(r).Decode(&obs); err != nil {
				return fmt.Errorf("decode observations JSON: %w", err)
			}

			store, err := sqlite.Open(cfg.Storage.Database)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			if err := store.SaveObservations(cmd.Context(), snapshotID, obs); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Imported %d observation(s)\n", len(obs))
			return nil
		},
	}
	cmd.Flags().StringVar(&snapshotID, "snapshot", "standalone", "snapshot ID to associate observations with")
	return cmd
}
