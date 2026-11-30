package rules

import (
	"fmt"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/graph"
)

// CleanupRules returns CLEAN-001 through CLEAN-006.
func CleanupRules() []DiagnosticRule {
	return []DiagnosticRule{
		cleanDuplicateRule{},
		cleanUnboundNoBackupRule{},
		cleanRecoverableRule{},
		cleanPFXPasswordRule{},
		cleanNonExportableRule{},
		cleanProtectedSystemRule{},
	}
}

type cleanDuplicateRule struct{}

func (cleanDuplicateRule) ID() string { return "CLEAN-001" }
func (cleanDuplicateRule) Evaluate(ctx EvalContext) []domain.Finding {
	bySubj := make(map[string][]string)
	for _, c := range ctx.Snapshot.Certificates {
		k := strings.ToLower(c.Subject)
		bySubj[k] = append(bySubj[k], c.SHA1Thumbprint)
	}
	var out []domain.Finding
	for subj, thumbs := range bySubj {
		if len(thumbs) > 1 {
			out = append(out, domain.Finding{
				ID:                "CLEAN-001-" + subj,
				RuleID:            "CLEAN-001",
				Severity:          domain.SeverityLow,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Duplicate or overlapping certificates for subject",
				Explanation:       fmt.Sprintf("Subject %q has %d stored certificates", subj, len(thumbs)),
				RootCause:         "Repeated issuance or uncleaned historical certificates",
				AffectedResources: thumbs,
			})
		}
	}
	return out
}

type cleanUnboundNoBackupRule struct{}

func (cleanUnboundNoBackupRule) ID() string { return "CLEAN-002" }
func (cleanUnboundNoBackupRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, c := range ctx.Snapshot.Certificates {
		if c.Deployment == domain.DeploymentUnbound && !c.KeyExportable {
			out = append(out, domain.Finding{
				ID:                "CLEAN-002-" + c.SHA256,
				RuleID:            "CLEAN-002",
				Severity:          domain.SeverityInfo,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Unbound certificate lacks verified backup",
				Explanation:       fmt.Sprintf("Certificate %s (%s) is unbound and non-exportable; removal blocked pending recovery verification", c.Subject, c.SHA1Thumbprint),
				RootCause:         "Non-exportable private key with no verified independent backup",
				AffectedResources: []string{c.SHA1Thumbprint},
			})
		}
	}
	return out
}

type cleanRecoverableRule struct{}

func (cleanRecoverableRule) ID() string { return "CLEAN-003" }
func (cleanRecoverableRule) Evaluate(_ EvalContext) []domain.Finding { return nil }

type cleanPFXPasswordRule struct{}

func (cleanPFXPasswordRule) ID() string { return "CLEAN-004" }
func (cleanPFXPasswordRule) Evaluate(_ EvalContext) []domain.Finding { return nil }

type cleanNonExportableRule struct{}

func (cleanNonExportableRule) ID() string { return "CLEAN-005" }
func (cleanNonExportableRule) Evaluate(_ EvalContext) []domain.Finding { return nil }

type cleanProtectedSystemRule struct{}

func (cleanProtectedSystemRule) ID() string { return "CLEAN-006" }
func (cleanProtectedSystemRule) Evaluate(ctx EvalContext) []domain.Finding {
	var count int
	for _, c := range ctx.Snapshot.Certificates {
		for _, s := range c.Stores {
			if strings.EqualFold(s, "Root") || strings.EqualFold(s, "CA") {
				_ = graph.AssessCertificateImpact(ctx.Graph, c.SHA256)
				count++
				break
			}
		}
	}
	if count == 0 {
		return nil
	}
	return []domain.Finding{{
		ID:                "CLEAN-006-system",
		RuleID:            "CLEAN-006",
		Severity:          domain.SeverityInfo,
		Confidence:        domain.ConfidenceConfirmed,
		Title:             "Protected system or CA certificates excluded",
		Explanation:       fmt.Sprintf("%d certificate(s) in Root/CA stores are protected and excluded from routine cleanup", count),
		RootCause:         "System trust store protection",
		AffectedResources: []string{"LocalMachine\\Root", "LocalMachine\\CA"},
	}}
}
