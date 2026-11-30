package rules

import (
	"fmt"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
)

// RenewalRules returns ACME-001 through ACME-008.
func RenewalRules() []DiagnosticRule {
	return []DiagnosticRule{
		acmeTaskDisabledRule{},
		acmeWildcardHTTP01Rule{},
		acmeManualDNSRule{},
		acmeMissingInstallRule{},
		acmeOverlappingRenewalsRule{},
		acmeRepeatedIssuanceRule{},
		acmePublicUnchangedRule{},
		acmeRateLimitRule{},
	}
}

type acmeTaskDisabledRule struct{}

func (acmeTaskDisabledRule) ID() string { return "ACME-001" }
func (acmeTaskDisabledRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, r := range ctx.Snapshot.Renewals {
		if !r.Enabled {
			out = append(out, domain.Finding{
				ID:                "ACME-001-" + r.ID,
				RuleID:            "ACME-001",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Renewal task disabled",
				Explanation:       fmt.Sprintf("Renewal definition %q (%s) is disabled", r.Name, r.ID),
				RootCause:         "Automatic certificate renewal is disabled",
				AffectedResources: []string{r.ID, r.Name},
			})
		}
	}
	return out
}

type acmeWildcardHTTP01Rule struct{}

func (acmeWildcardHTTP01Rule) ID() string { return "ACME-002" }
func (acmeWildcardHTTP01Rule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, r := range ctx.Snapshot.Renewals {
		hasWildcard := false
		for _, h := range r.Hostnames {
			if strings.HasPrefix(h, "*.") {
				hasWildcard = true
				break
			}
		}
		if hasWildcard && strings.Contains(strings.ToLower(r.ValidationPlugin), "http") || (hasWildcard && strings.EqualFold(r.ValidationPlugin, "SelfHosting")) {
			out = append(out, domain.Finding{
				ID:                "ACME-002-" + r.ID,
				RuleID:            "ACME-002",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Wildcard renewal configured with HTTP-01",
				Explanation:       fmt.Sprintf("Renewal %q requests a wildcard certificate with %s validation (DNS-01 required)", r.Name, r.ValidationPlugin),
				RootCause:         "Incompatible ACME validation plugin for wildcard identifier",
				AffectedResources: []string{r.ID, r.Name},
			})
		}
	}
	return out
}

type acmeManualDNSRule struct{}

func (acmeManualDNSRule) ID() string { return "ACME-003" }
func (acmeManualDNSRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, r := range ctx.Snapshot.Renewals {
		if strings.EqualFold(r.ValidationPlugin, "Manual") {
			out = append(out, domain.Finding{
				ID:                "ACME-003-" + r.ID,
				RuleID:            "ACME-003",
				Severity:          domain.SeverityMedium,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Manual DNS verification prevents unattended renewal",
				Explanation:       fmt.Sprintf("Renewal %q uses manual DNS verification", r.Name),
				RootCause:         "Manual DNS-01 requires operator intervention",
				AffectedResources: []string{r.ID, r.Name},
			})
		}
	}
	return out
}

type acmeMissingInstallRule struct{}

func (acmeMissingInstallRule) ID() string { return "ACME-004" }
func (acmeMissingInstallRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, r := range ctx.Snapshot.Renewals {
		if strings.EqualFold(r.InstallPlugin, "Null") || r.InstallPlugin == "" {
			out = append(out, domain.Finding{
				ID:                "ACME-004-" + r.ID,
				RuleID:            "ACME-004",
				Severity:          domain.SeverityMedium,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Renewal missing automatic installation",
				Explanation:       fmt.Sprintf("Renewal %q has no installation plugin (%q)", r.Name, r.InstallPlugin),
				RootCause:         "Renewed certificates are stored but not deployed to bindings",
				AffectedResources: []string{r.ID, r.Name},
			})
		}
	}
	return out
}

type acmeOverlappingRenewalsRule struct{}

func (acmeOverlappingRenewalsRule) ID() string { return "ACME-005" }
func (acmeOverlappingRenewalsRule) Evaluate(ctx EvalContext) []domain.Finding {
	byHost := make(map[string][]string)
	for _, r := range ctx.Snapshot.Renewals {
		for _, h := range r.Hostnames {
			k := strings.ToLower(h)
			byHost[k] = append(byHost[k], r.ID)
		}
	}
	var out []domain.Finding
	for host, ids := range byHost {
		if len(ids) > 1 {
			out = append(out, domain.Finding{
				ID:                "ACME-005-" + host,
				RuleID:            "ACME-005",
				Severity:          domain.SeverityLow,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Overlapping renewal definitions",
				Explanation:       fmt.Sprintf("Hostname %s is covered by %d renewals: %v", host, len(ids), ids),
				RootCause:         "Multiple ACME renewal definitions cover the same identifier",
				AffectedResources: ids,
			})
		}
	}
	return out
}

type acmeRepeatedIssuanceRule struct{}

func (acmeRepeatedIssuanceRule) ID() string { return "ACME-006" }
func (acmeRepeatedIssuanceRule) Evaluate(_ EvalContext) []domain.Finding { return nil }

type acmePublicUnchangedRule struct{}

func (acmePublicUnchangedRule) ID() string { return "ACME-007" }
func (acmePublicUnchangedRule) Evaluate(_ EvalContext) []domain.Finding { return nil }

type acmeRateLimitRule struct{}

func (acmeRateLimitRule) ID() string { return "ACME-008" }
func (acmeRateLimitRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, r := range ctx.Snapshot.Renewals {
		if strings.Contains(strings.ToLower(r.LastError), "rate limit") || strings.Contains(strings.ToLower(r.LastError), "too many") {
			out = append(out, domain.Finding{
				ID:                "ACME-008-" + r.ID,
				RuleID:            "ACME-008",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "CA rate limit encountered",
				Explanation:       fmt.Sprintf("Renewal %q hit CA rate limit: %s", r.Name, r.LastError),
				RootCause:         "ACME rate limit reached",
				AffectedResources: []string{r.ID, r.Name},
			})
		}
	}
	return out
}
