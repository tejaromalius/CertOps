// Package reporting formats diagnostic reports for terminal, Markdown, and JSON output.
package reporting

import (
	"fmt"
	"io"
	"strings"

	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
)

// WriteDiagnosisText renders the Section 30 CERTOPS — CERTIFICATE DIAGNOSIS view.
func WriteDiagnosisText(w io.Writer, snap domain.Snapshot, rep diagnose.Report, prec *diagnose.PrecedenceResult) {
	fmt.Fprintln(w, "CERTOPS — CERTIFICATE DIAGNOSIS")
	fmt.Fprintln(w, "══════════════════════════════════════════════════════")
	if rep.Target != "" {
		fmt.Fprintf(w, "\nTarget: %s:443\n", rep.Target)
	}

	if prec != nil && prec.Selected != nil {
		fmt.Fprintln(w, "\nBINDING ANALYSIS")
		fmt.Fprintf(w, "  Selected binding (%s): %s:%d\n", prec.Selected.Kind, prec.Selected.IPAddress, prec.Selected.Port)
		fmt.Fprintf(w, "  Certificate:      %s\n", prec.Selected.CertSHA1)
		if prec.ShadowedSNI != nil {
			fmt.Fprintf(w, "\n  Shadowed SNI:     %s:%d\n", prec.ShadowedSNI.Hostname, prec.ShadowedSNI.Port)
			fmt.Fprintf(w, "  Certificate:      %s\n", prec.ShadowedSNI.CertSHA1)
		}
	}

	if len(rep.Incidents) > 0 {
		inc := rep.Incidents[0]
		fmt.Fprintln(w, "\nROOT CAUSE")
		fmt.Fprintf(w, "  %s\n", inc.PrimaryRootCause)
		for _, c := range inc.ContributingCauses {
			fmt.Fprintf(w, "  - %s\n", c)
		}
		for _, e := range inc.AdditionalEvidence {
			fmt.Fprintf(w, "  - %s\n", e)
		}
		if inc.PreferredRemediation != "" {
			fmt.Fprintln(w, "\nPREFERRED REMEDIATION")
			fmt.Fprintf(w, "  %s\n", inc.PreferredRemediation)
		}
		if len(inc.OutstandingRisks) > 0 {
			fmt.Fprintln(w, "\nOUTSTANDING RISKS")
			for _, r := range inc.OutstandingRisks {
				fmt.Fprintf(w, "  - %s\n", r)
			}
		}
		fmt.Fprintln(w, "\nCONFIDENCE")
		fmt.Fprintf(w, "  %s — supported by live/snapshot evidence.\n", strings.Title(string(inc.Confidence)))
	} else {
		fmt.Fprintln(w, "\nROOT CAUSE")
		fmt.Fprintln(w, "  No critical or high certificate incidents detected.")
	}

	fmt.Fprintf(w, "\nFindings (%d total):\n", len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Fprintf(w, "  [%s/%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, f.Title, f.Explanation)
	}
	_ = domain.CollectionSuccess
	fmt.Fprintln(w, "\nNo configuration changes have been performed.")
}
