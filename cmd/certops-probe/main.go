package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/cli"
	"github.com/cyberhub/certops/internal/probe"
)

func main() {
	root := &cobra.Command{
		Use:          "certops-probe",
		Short:        "CertOps external TLS monitoring probe",
		SilenceUsage: true,
	}

	root.AddCommand(
		&cobra.Command{
			Use:   "version",
			Short: "Print certops-probe version",
			Run: func(cmd *cobra.Command, _ []string) {
				fmt.Fprintf(cmd.OutOrStdout(), "certops-probe %s\n", cli.Version)
			},
		},
		newRunCmd(),
	)

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func newRunCmd() *cobra.Command {
	var (
		origin     string
		port       uint16
		connectIPs []string
		noSNI      bool
		tls12      bool
		tls13      bool
	)

	cmd := &cobra.Command{
		Use:   "run <hostname>...",
		Short: "Probe target hostnames and emit TLSObservation JSON to stdout",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var ips []netip.Addr
			for _, raw := range connectIPs {
				addr, err := netip.ParseAddr(raw)
				if err != nil {
					return fmt.Errorf("invalid --ip %q: %w", raw, err)
				}
				ips = append(ips, addr)
			}
			if len(ips) == 0 {
				dnsRes, err := probe.ResolveDNS(ctx, args[0], "", 5*time.Second)
				if err != nil {
					return err
				}
				ips = dnsRes.Addrs
			}

			obs := probe.ProbeMatrix(ctx, probe.MatrixConfig{
				Origin:         origin,
				Hostnames:      args,
				DestIPs:        ips,
				Port:           port,
				TestWithoutSNI: noSNI,
				TestTLS12:      tls12,
				TestTLS13:      tls13,
				Diagnostic:     true,
				CheckHTTP:      true,
			})

			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(obs)
		},
	}

	cmd.Flags().StringVar(&origin, "origin", "external-probe", "network origin label")
	cmd.Flags().Uint16Var(&port, "port", 443, "target TCP port")
	cmd.Flags().StringSliceVar(&connectIPs, "ip", nil, "explicit destination IP(s) bypassing DNS")
	cmd.Flags().BoolVar(&noSNI, "no-sni", false, "also test without SNI")
	cmd.Flags().BoolVar(&tls12, "tls12", false, "also test pinned TLS 1.2")
	cmd.Flags().BoolVar(&tls13, "tls13", false, "also test pinned TLS 1.3")
	return cmd
}
