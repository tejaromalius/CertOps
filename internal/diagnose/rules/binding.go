package rules

import (
	"fmt"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
)

// BindingRules returns BIND-001 through BIND-008.
func BindingRules() []DiagnosticRule {
	return []DiagnosticRule{
		bindingDanglingCertRule{},
		bindingExpiredCertRule{},
		bindingUnusedValidCertRule{},
		bindingExactIPShadowsSNIRule{},
		bindingMixedSNIRule{},
		bindingIncompleteCoverageRule{},
		bindingIISMismatchRule{},
		bindingPolicyDriftRule{},
	}
}

type bindingDanglingCertRule struct{}

func (bindingDanglingCertRule) ID() string { return "BIND-001" }
func (bindingDanglingCertRule) Evaluate(ctx EvalContext) []domain.Finding {
	bySHA1 := certBySHA1Map(ctx.Snapshot.Certificates)
	var out []domain.Finding
	for _, b := range ctx.Snapshot.Bindings {
		if _, ok := bySHA1[strings.ToUpper(b.CertSHA1)]; !ok {
			out = append(out, domain.Finding{
				ID:                "BIND-001-" + b.ID,
				RuleID:            "BIND-001",
				Severity:          domain.SeverityCritical,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Binding references nonexistent certificate",
				Explanation:       fmt.Sprintf("Binding %s references missing thumbprint %s", b.ID, b.CertSHA1),
				RootCause:         "Dangling certificate thumbprint in HTTP.sys binding",
				AffectedResources: []string{b.ID, b.CertSHA1},
			})
		}
	}
	return out
}

type bindingExpiredCertRule struct{}

func (bindingExpiredCertRule) ID() string { return "BIND-002" }
func (bindingExpiredCertRule) Evaluate(ctx EvalContext) []domain.Finding {
	bySHA1 := certBySHA1Map(ctx.Snapshot.Certificates)
	var out []domain.Finding
	for _, b := range ctx.Snapshot.Bindings {
		if c, ok := bySHA1[strings.ToUpper(b.CertSHA1)]; ok && ctx.Now.After(c.NotAfter) {
			out = append(out, domain.Finding{
				ID:                "BIND-002-" + b.ID,
				RuleID:            "BIND-002",
				Severity:          domain.SeverityCritical,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Binding references expired certificate",
				Explanation:       fmt.Sprintf("Binding %s (%s:%d) references expired certificate %s (%s)", b.ID, b.IPAddress, b.Port, c.Subject, c.SHA1Thumbprint),
				RootCause:         "Expired certificate still bound in HTTP.sys",
				AffectedResources: []string{b.ID, c.SHA1Thumbprint},
			})
		}
	}
	return out
}

type bindingUnusedValidCertRule struct{}

func (bindingUnusedValidCertRule) ID() string { return "BIND-003" }
func (bindingUnusedValidCertRule) Evaluate(ctx EvalContext) []domain.Finding {
	bySHA1 := certBySHA1Map(ctx.Snapshot.Certificates)
	var out []domain.Finding
	for _, b := range ctx.Snapshot.Bindings {
		boundCert, ok := bySHA1[strings.ToUpper(b.CertSHA1)]
		if !ok || isValidAt(boundCert, ctx.Now) {
			continue
		}
		targetHost := b.Hostname
		if targetHost == "" {
			targetHost = boundCert.Subject
		}
		for _, candidate := range ctx.Snapshot.Certificates {
			if candidate.SHA256 == boundCert.SHA256 || !isValidAt(candidate, ctx.Now) || !candidate.HasPrivateKey || candidate.KeyStatus != domain.KeyAccessible {
				continue
			}
			if matchHostname(targetHost, candidate) {
				out = append(out, domain.Finding{
					ID:                fmt.Sprintf("BIND-003-%s-%s", b.ID, candidate.SHA1Thumbprint),
					RuleID:            "BIND-003",
					Severity:          domain.SeverityMedium,
					Confidence:        domain.ConfidenceConfirmed,
					Title:             "Valid replacement certificate exists locally",
					Explanation:       fmt.Sprintf("Valid certificate %s (%s) exists in %v and covers %s", candidate.Subject, candidate.SHA1Thumbprint, candidate.Stores, targetHost),
					RootCause:         "Valid certificate issued/stored but not deployed to active binding",
					AffectedResources: []string{b.ID, candidate.SHA1Thumbprint},
				})
				break
			}
		}
	}
	return out
}

type bindingExactIPShadowsSNIRule struct{}

func (bindingExactIPShadowsSNIRule) ID() string { return "BIND-004" }
func (bindingExactIPShadowsSNIRule) Evaluate(ctx EvalContext) []domain.Finding {
	bySHA1 := certBySHA1Map(ctx.Snapshot.Certificates)
	var out []domain.Finding
	for _, exact := range ctx.Snapshot.Bindings {
		if exact.Kind != domain.BindingExactIP {
			continue
		}
		exactCert, ok := bySHA1[strings.ToUpper(exact.CertSHA1)]
		if !ok || isValidAt(exactCert, ctx.Now) {
			continue
		}
		for _, sni := range ctx.Snapshot.Bindings {
			if sni.Kind != domain.BindingSNI || sni.Port != exact.Port {
				continue
			}
			sniCert, ok := bySHA1[strings.ToUpper(sni.CertSHA1)]
			if ok && isValidAt(sniCert, ctx.Now) {
				out = append(out, domain.Finding{
					ID:                fmt.Sprintf("BIND-004-%s-%s", exact.ID, sni.ID),
					RuleID:            "BIND-004",
					Severity:          domain.SeverityCritical,
					Confidence:        domain.ConfidenceConfirmed,
					Title:             "Exact IP association shadows valid SNI association",
					Explanation:       fmt.Sprintf("Exact IP binding %s:%d (expired %s) takes precedence over valid SNI binding %s:%d (%s)", exact.IPAddress, exact.Port, exactCert.SHA1Thumbprint, sni.Hostname, sni.Port, sniCert.SHA1Thumbprint),
					RootCause:         "Higher-priority exact IP HTTP.sys association references expired certificate",
					AffectedResources: []string{exact.ID, sni.ID, exact.IPAddress.String(), sni.Hostname},
				})
			}
		}
	}
	return out
}

type bindingMixedSNIRule struct{}

func (bindingMixedSNIRule) ID() string { return "BIND-005" }
func (bindingMixedSNIRule) Evaluate(ctx EvalContext) []domain.Finding {
	var hasSNI, hasNonSNI bool
	for _, b := range ctx.Snapshot.Bindings {
		if b.Kind == domain.BindingSNI {
			hasSNI = true
		} else {
			hasNonSNI = true
		}
	}
	if hasSNI && hasNonSNI {
		return []domain.Finding{{
			ID:         "BIND-005-mixed",
			RuleID:     "BIND-005",
			Severity:   domain.SeverityInfo,
			Confidence: domain.ConfidenceConfirmed,
			Title:      "Mixed SNI and non-SNI bindings present",
			Explanation: "Server mixes SNI and IP/wildcard HTTP.sys bindings; exact IP bindings take precedence over SNI",
			RootCause:  "Coexisting IP-based and SNI-based SSL associations",
		}}
	}
	return nil
}

type bindingIncompleteCoverageRule struct{}

func (bindingIncompleteCoverageRule) ID() string { return "BIND-006" }
func (bindingIncompleteCoverageRule) Evaluate(_ EvalContext) []domain.Finding {
	// Evaluated during remediation planning when checking shared-binding replacement candidates.
	return nil
}

type bindingIISMismatchRule struct{}

func (bindingIISMismatchRule) ID() string { return "BIND-007" }
func (bindingIISMismatchRule) Evaluate(ctx EvalContext) []domain.Finding {
	httpByHost := make(map[string]string)
	for _, b := range ctx.Snapshot.Bindings {
		if b.Hostname != "" {
			httpByHost[strings.ToLower(b.Hostname)] = strings.ToUpper(b.CertSHA1)
		}
	}
	var out []domain.Finding
	for _, w := range ctx.Snapshot.Websites {
		if w.Protocol != "HTTPS" || w.Hostname == "" || w.CertSHA1 == "" {
			continue
		}
		if httpHash, ok := httpByHost[strings.ToLower(w.Hostname)]; ok && httpHash != strings.ToUpper(w.CertSHA1) {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("BIND-007-%d-%s", w.SiteID, w.Hostname),
				RuleID:            "BIND-007",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "IIS and HTTP.sys certificate mismatch",
				Explanation:       fmt.Sprintf("IIS site %q (%s) references %s while HTTP.sys references %s", w.Name, w.Hostname, w.CertSHA1, httpHash),
				RootCause:         "IIS applicationHost.config and HTTP.sys SSL state diverged",
				AffectedResources: []string{w.Name, w.Hostname},
			})
		}
	}
	return out
}

type bindingPolicyDriftRule struct{}

func (bindingPolicyDriftRule) ID() string { return "BIND-008" }
func (bindingPolicyDriftRule) Evaluate(_ EvalContext) []domain.Finding {
	// Evaluated during post-mutation verification against saved BeforeState TLSPolicy.
	return nil
}
