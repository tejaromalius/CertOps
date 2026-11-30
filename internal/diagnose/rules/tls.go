package rules

import (
	"fmt"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
)

// TLSRules returns TLS-001 through TLS-003.
func TLSRules() []DiagnosticRule {
	return []DiagnosticRule{
		tlsNegotiationFailRule{},
		tlsTrustSkewRule{},
		tlsHTTPOnlyErrorRule{},
	}
}

type tlsNegotiationFailRule struct{}

func (tlsNegotiationFailRule) ID() string { return "TLS-001" }
func (tlsNegotiationFailRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, obs := range ctx.Snapshot.Observations {
		if obs.LeafFingerprint == "" && obs.ValidationError != "" && !strings.Contains(strings.ToLower(obs.ValidationError), "tcp dial") {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("TLS-001-%s-%s", obs.Hostname, obs.DestinationIP),
				RuleID:            "TLS-001",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "TLS protocol negotiation failed",
				Explanation:       obs.ValidationError,
				RootCause:         "TLS version or cipher suite mismatch",
				AffectedResources: []string{obs.Hostname, obs.DestinationIP.String()},
			})
		}
	}
	return out
}

type tlsTrustSkewRule struct{}

func (tlsTrustSkewRule) ID() string { return "TLS-002" }
func (tlsTrustSkewRule) Evaluate(_ EvalContext) []domain.Finding { return nil }

type tlsHTTPOnlyErrorRule struct{}

func (tlsHTTPOnlyErrorRule) ID() string { return "TLS-003" }
func (tlsHTTPOnlyErrorRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, obs := range ctx.Snapshot.Observations {
		if obs.ValidationOK && obs.HTTPStatus >= 400 {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("TLS-003-%s-%s", obs.Hostname, obs.DestinationIP),
				RuleID:            "TLS-003",
				Severity:          domain.SeverityInfo,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "TLS valid but HTTP returned error status",
				Explanation:       fmt.Sprintf("%s on %s:%d passed TLS validation but returned HTTP %d", obs.Hostname, obs.DestinationIP, obs.Port, obs.HTTPStatus),
				RootCause:         "Application-layer HTTP error (not a certificate failure)",
				AffectedResources: []string{obs.Hostname},
			})
		}
	}
	return out
}
