package diagnose

import (
	"fmt"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
)

// Incident groups correlated findings into a single actionable root cause.
type Incident struct {
	ID                  string            `json:"id"`
	Title               string            `json:"title"`
	PrimaryRootCause    string            `json:"primary_root_cause"`
	ContributingCauses  []string          `json:"contributing_causes,omitempty"`
	AdditionalEvidence  []string          `json:"additional_evidence,omitempty"`
	PreferredRemediation string           `json:"preferred_remediation,omitempty"`
	RejectedRemediation string            `json:"rejected_remediation,omitempty"`
	OutstandingRisks    []string          `json:"outstanding_risks,omitempty"`
	Severity            domain.Severity   `json:"severity"`
	Confidence          domain.Confidence `json:"confidence"`
	FindingIDs          []string          `json:"finding_ids"`
}

// Correlate collapses related findings (e.g., N expired binding refs + exact-IP shadowing + local/public skew)
// into cohesive operational incidents.
func Correlate(snap domain.Snapshot, findings []domain.Finding) []Incident {
	var expiredServed, expiredBindings, exactShadows, validUnused, netDiff []domain.Finding
	var lifecycle []domain.Finding

	for _, f := range findings {
		switch f.RuleID {
		case "CERT-001":
			expiredServed = append(expiredServed, f)
		case "BIND-002":
			expiredBindings = append(expiredBindings, f)
		case "BIND-004":
			exactShadows = append(exactShadows, f)
		case "BIND-003":
			validUnused = append(validUnused, f)
		case "NET-001":
			netDiff = append(netDiff, f)
		case "ACME-001", "ACME-002", "ACME-003", "ACME-004", "ACME-005":
			lifecycle = append(lifecycle, f)
		}
	}

	var incidents []Incident

	if len(expiredServed) > 0 || len(expiredBindings) > 0 || len(exactShadows) > 0 {
		inc := Incident{
			ID:               "INC-DEPLOY-001",
			Title:            "Expired certificate served due to shared/exact-IP binding",
			PrimaryRootCause: "Expired certificate presented by production endpoint.",
			Severity:         domain.SeverityCritical,
			Confidence:       domain.ConfidenceConfirmed,
		}

		var fids []string
		for _, f := range expiredServed {
			fids = append(fids, f.ID)
		}
		for _, f := range expiredBindings {
			fids = append(fids, f.ID)
		}
		if len(expiredBindings) > 0 {
			inc.ContributingCauses = append(inc.ContributingCauses,
				fmt.Sprintf("Shared/IP HTTP.sys associations (%d) still reference expired certificate.", len(expiredBindings)))
		}
		for _, f := range exactShadows {
			fids = append(fids, f.ID)
			inc.ContributingCauses = append(inc.ContributingCauses, f.Explanation)
		}
		if len(validUnused) > 0 || len(exactShadows) > 0 {
			for _, f := range validUnused {
				fids = append(fids, f.ID)
			}
			inc.AdditionalEvidence = append(inc.AdditionalEvidence, "Valid hostname-specific or replacement certificates already exist locally.")
			inc.PreferredRemediation = "Deploy suitable valid certificate (e.g., wildcard) to affected shared bindings while preserving TLS policies."
			inc.RejectedRemediation = "Reissue all individual certificates unnecessarily."
		} else {
			inc.PreferredRemediation = "Inspect expired bindings and deploy a valid replacement certificate (or renew via win-acme)."
		}
		for _, f := range netDiff {
			fids = append(fids, f.ID)
			inc.AdditionalEvidence = append(inc.AdditionalEvidence, "Local and external TLS observations differ.")
		}
		for _, f := range lifecycle {
			fids = append(fids, f.ID)
			inc.OutstandingRisks = append(inc.OutstandingRisks, f.Title)
		}
		inc.FindingIDs = fids
		incidents = append(incidents, inc)
		return incidents
	}

	// Fallback: emit one incident per remaining high/critical finding with actionable remediation guidance.
	for _, f := range findings {
		if f.Severity == domain.SeverityCritical || f.Severity == domain.SeverityHigh {
			pref := "Inspect affected binding and certificate store references before making changes."
			switch f.RuleID {
			case "CERT-003":
				pref = "Select or issue a certificate whose SANs cover the affected hostname, then update the active binding."
			case "CERT-004", "CERT-005":
				pref = "Restore private key from verified PFX backup or reissue certificate with accessible key permissions."
			case "CERT-007":
				pref = "Install or transmit missing intermediate CA certificate in the server TLS chain."
			case "BIND-001":
				pref = "Replace dangling binding thumbprint with a valid certificate from the local store."
			case "BIND-007":
				pref = "Reconcile IIS applicationHost.config and HTTP.sys SSL binding state."
			case "ACME-001", "ACME-002":
				pref = "Review and update the win-acme renewal definition and scheduled task."
			}
			incidents = append(incidents, Incident{
				ID:                   "INC-" + strings.ToUpper(f.ID),
				Title:                f.Title,
				PrimaryRootCause:     f.RootCause,
				AdditionalEvidence:   []string{f.Explanation},
				PreferredRemediation: pref,
				Severity:             f.Severity,
				Confidence:           f.Confidence,
				FindingIDs:           []string{f.ID},
			})
		}
	}
	return incidents
}
