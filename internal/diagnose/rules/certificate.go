package rules

import (
	"fmt"
	"strings"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

// CertificateRules returns CERT-001 through CERT-008.
func CertificateRules() []DiagnosticRule {
	return []DiagnosticRule{
		certExpiredRule{},
		certExpiringRule{},
		certSANMismatchRule{},
		certMissingKeyRule{},
		certInaccessibleKeyRule{},
		certNotYetValidRule{},
		certInvalidChainRule{},
		certUntrustedRootRule{},
	}
}

type certExpiredRule struct{}

func (certExpiredRule) ID() string { return "CERT-001" }
func (certExpiredRule) Evaluate(ctx EvalContext) []domain.Finding {
	bySHA256 := certBySHA256Map(ctx.Snapshot.Certificates)
	var out []domain.Finding
	for _, obs := range ctx.Snapshot.Observations {
		if obs.ValidationOK {
			continue
		}
		if c, ok := bySHA256[strings.ToUpper(obs.LeafFingerprint)]; ok && ctx.Now.After(c.NotAfter) {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("CERT-001-%s-%s", obs.Hostname, obs.DestinationIP),
				RuleID:            "CERT-001",
				Severity:          domain.SeverityCritical,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Served certificate expired",
				Explanation:       fmt.Sprintf("%s on %s:%d presented expired certificate %s (expired %s)", obs.Hostname, obs.DestinationIP, obs.Port, c.Subject, c.NotAfter.Format(time.RFC3339)),
				RootCause:         "Expired certificate presented by TLS endpoint",
				AffectedResources: []string{obs.Hostname, obs.DestinationIP.String(), c.SHA1Thumbprint},
				Evidence: []domain.Evidence{{
					Kind:    "tls_observation",
					Source:  obs.Origin,
					Summary: fmt.Sprintf("leaf=%s expired=%s", c.SHA1Thumbprint, c.NotAfter.Format(time.RFC3339)),
				}},
			})
		} else if strings.Contains(strings.ToLower(obs.ValidationError), "expired") {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("CERT-001-%s-%s", obs.Hostname, obs.DestinationIP),
				RuleID:            "CERT-001",
				Severity:          domain.SeverityCritical,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Served certificate expired",
				Explanation:       fmt.Sprintf("%s on %s:%d failed validation: %s", obs.Hostname, obs.DestinationIP, obs.Port, obs.ValidationError),
				RootCause:         "Expired certificate presented by TLS endpoint",
				AffectedResources: []string{obs.Hostname, obs.DestinationIP.String()},
			})
		}
	}
	return out
}

type certExpiringRule struct{}

func (certExpiringRule) ID() string { return "CERT-002" }
func (certExpiringRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, c := range ctx.Snapshot.Certificates {
		if c.Deployment != domain.DeploymentBound {
			continue
		}
		rem := c.NotAfter.Sub(ctx.Now)
		if rem > 0 && rem <= 30*24*time.Hour {
			sev := domain.SeverityMedium
			if rem <= 7*24*time.Hour {
				sev = domain.SeverityCritical
			} else if rem <= 14*24*time.Hour {
				sev = domain.SeverityHigh
			}
			out = append(out, domain.Finding{
				ID:                "CERT-002-" + c.SHA256,
				RuleID:            "CERT-002",
				Severity:          sev,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Bound certificate approaching expiration",
				Explanation:       fmt.Sprintf("Certificate %s (%s) expires in %d days", c.Subject, c.SHA1Thumbprint, int(rem.Hours()/24)),
				RootCause:         "Certificate validity window nearing end",
				AffectedResources: []string{c.SHA1Thumbprint, c.Subject},
			})
		}
	}
	return out
}

type certSANMismatchRule struct{}

func (certSANMismatchRule) ID() string { return "CERT-003" }
func (certSANMismatchRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, obs := range ctx.Snapshot.Observations {
		if !obs.ValidationOK && strings.Contains(strings.ToLower(obs.ValidationError), "certificate is valid for") {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("CERT-003-%s-%s", obs.Hostname, obs.DestinationIP),
				RuleID:            "CERT-003",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "SAN hostname mismatch",
				Explanation:       fmt.Sprintf("%s on %s:%d failed hostname verification: %s", obs.Hostname, obs.DestinationIP, obs.Port, obs.ValidationError),
				RootCause:         "Served certificate SANs do not cover requested hostname",
				AffectedResources: []string{obs.Hostname, obs.DestinationIP.String()},
			})
		}
	}
	return out
}

type certMissingKeyRule struct{}

func (certMissingKeyRule) ID() string { return "CERT-004" }
func (certMissingKeyRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, c := range ctx.Snapshot.Certificates {
		if c.Deployment == domain.DeploymentBound && (!c.HasPrivateKey || c.KeyStatus == domain.KeyMissing) {
			out = append(out, domain.Finding{
				ID:                "CERT-004-" + c.SHA256,
				RuleID:            "CERT-004",
				Severity:          domain.SeverityCritical,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Bound certificate missing private key",
				Explanation:       fmt.Sprintf("Certificate %s (%s) has no associated private key", c.Subject, c.SHA1Thumbprint),
				RootCause:         "Private key missing from certificate store",
				AffectedResources: []string{c.SHA1Thumbprint, c.Subject},
			})
		}
	}
	return out
}

type certInaccessibleKeyRule struct{}

func (certInaccessibleKeyRule) ID() string { return "CERT-005" }
func (certInaccessibleKeyRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, c := range ctx.Snapshot.Certificates {
		if c.HasPrivateKey && c.KeyStatus == domain.KeyInaccessible {
			out = append(out, domain.Finding{
				ID:                "CERT-005-" + c.SHA256,
				RuleID:            "CERT-005",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Certificate private key inaccessible",
				Explanation:       fmt.Sprintf("Private key for %s (%s) is present but inaccessible", c.Subject, c.SHA1Thumbprint),
				RootCause:         "Key ACL or cryptographic provider access failure",
				AffectedResources: []string{c.SHA1Thumbprint, c.Subject},
			})
		}
	}
	return out
}

type certNotYetValidRule struct{}

func (certNotYetValidRule) ID() string { return "CERT-006" }
func (certNotYetValidRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, c := range ctx.Snapshot.Certificates {
		if c.Deployment == domain.DeploymentBound && ctx.Now.Before(c.NotBefore) {
			out = append(out, domain.Finding{
				ID:                "CERT-006-" + c.SHA256,
				RuleID:            "CERT-006",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Bound certificate not yet valid",
				Explanation:       fmt.Sprintf("Certificate %s (%s) is not valid until %s", c.Subject, c.SHA1Thumbprint, c.NotBefore.Format(time.RFC3339)),
				RootCause:         "Certificate NotBefore is in the future or clock skew exists",
				AffectedResources: []string{c.SHA1Thumbprint},
			})
		}
	}
	return out
}

type certInvalidChainRule struct{}

func (certInvalidChainRule) ID() string { return "CERT-007" }
func (certInvalidChainRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, obs := range ctx.Snapshot.Observations {
		if !obs.ValidationOK && strings.Contains(strings.ToLower(obs.ValidationError), "unknown authority") && len(obs.PeerCertificates) == 1 {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("CERT-007-%s-%s", obs.Hostname, obs.DestinationIP),
				RuleID:            "CERT-007",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceProbable,
				Title:             "Incomplete or invalid certificate chain",
				Explanation:       fmt.Sprintf("%s on %s:%d transmitted only 1 certificate (missing intermediate)", obs.Hostname, obs.DestinationIP, obs.Port),
				RootCause:         "Server is not transmitting intermediate CA certificate",
				AffectedResources: []string{obs.Hostname, obs.DestinationIP.String()},
			})
		}
	}
	return out
}

type certUntrustedRootRule struct{}

func (certUntrustedRootRule) ID() string { return "CERT-008" }
func (certUntrustedRootRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, obs := range ctx.Snapshot.Observations {
		if !obs.ValidationOK && strings.Contains(strings.ToLower(obs.ValidationError), "unknown authority") && len(obs.PeerCertificates) > 1 {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("CERT-008-%s-%s", obs.Hostname, obs.DestinationIP),
				RuleID:            "CERT-008",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Untrusted root certificate",
				Explanation:       fmt.Sprintf("%s on %s:%d chain is not trusted by profile %q", obs.Hostname, obs.DestinationIP, obs.Port, obs.TrustProfile),
				RootCause:         "Root CA not present in client trust profile",
				AffectedResources: []string{obs.Hostname, obs.TrustProfile},
			})
		}
	}
	return out
}
