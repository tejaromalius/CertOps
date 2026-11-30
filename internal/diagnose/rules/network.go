package rules

import (
	"fmt"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
)

// NetworkRules returns NET-001 through NET-004.
func NetworkRules() []DiagnosticRule {
	return []DiagnosticRule{
		netLocalVsPublicDiffRule{},
		netDNSUnexpectedRule{},
		netTCPFailRule{},
		netIPv4VsIPv6DiffRule{},
	}
}

type netLocalVsPublicDiffRule struct{}

func (netLocalVsPublicDiffRule) ID() string { return "NET-001" }
func (netLocalVsPublicDiffRule) Evaluate(ctx EvalContext) []domain.Finding {
	byHost := make(map[string][]domain.TLSObservation)
	for _, obs := range ctx.Snapshot.Observations {
		byHost[strings.ToLower(obs.Hostname)] = append(byHost[strings.ToLower(obs.Hostname)], obs)
	}
	var out []domain.Finding
	for host, list := range byHost {
		var localOK, externalFail *domain.TLSObservation
		for i := range list {
			o := &list[i]
			if o.DestinationIP.IsLoopback() && o.ValidationOK {
				localOK = o
			}
			if !o.DestinationIP.IsLoopback() && !o.ValidationOK {
				externalFail = o
			}
		}
		if localOK != nil && externalFail != nil && localOK.LeafFingerprint != externalFail.LeafFingerprint {
			out = append(out, domain.Finding{
				ID:                "NET-001-" + host,
				RuleID:            "NET-001",
				Severity:          domain.SeverityCritical,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "Local and external certificates differ",
				Explanation:       fmt.Sprintf("%s is valid on %s (%s) but fails on %s (%s)", host, localOK.DestinationIP, localOK.LeafFingerprint, externalFail.DestinationIP, externalFail.LeafFingerprint),
				RootCause:         "Certificate selection differs by destination interface or TLS termination path",
				AffectedResources: []string{host, localOK.DestinationIP.String(), externalFail.DestinationIP.String()},
			})
		}
	}
	return out
}

type netDNSUnexpectedRule struct{}

func (netDNSUnexpectedRule) ID() string { return "NET-002" }
func (netDNSUnexpectedRule) Evaluate(_ EvalContext) []domain.Finding { return nil }

type netTCPFailRule struct{}

func (netTCPFailRule) ID() string { return "NET-003" }
func (netTCPFailRule) Evaluate(ctx EvalContext) []domain.Finding {
	var out []domain.Finding
	for _, obs := range ctx.Snapshot.Observations {
		if strings.Contains(strings.ToLower(obs.ValidationError), "tcp dial") {
			out = append(out, domain.Finding{
				ID:                fmt.Sprintf("NET-003-%s-%s", obs.Hostname, obs.DestinationIP),
				RuleID:            "NET-003",
				Severity:          domain.SeverityCritical,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "TCP connection failed",
				Explanation:       obs.ValidationError,
				RootCause:         "Listener down, firewall drop, or broken port-forwarding",
				AffectedResources: []string{obs.Hostname, obs.DestinationIP.String()},
			})
		}
	}
	return out
}

type netIPv4VsIPv6DiffRule struct{}

func (netIPv4VsIPv6DiffRule) ID() string { return "NET-004" }
func (netIPv4VsIPv6DiffRule) Evaluate(ctx EvalContext) []domain.Finding {
	byHost := make(map[string][]domain.TLSObservation)
	for _, obs := range ctx.Snapshot.Observations {
		if obs.LeafFingerprint != "" {
			byHost[strings.ToLower(obs.Hostname)] = append(byHost[strings.ToLower(obs.Hostname)], obs)
		}
	}
	var out []domain.Finding
	for host, list := range byHost {
		var v4, v6 *domain.TLSObservation
		for i := range list {
			if list[i].DestinationIP.Is4() && v4 == nil {
				v4 = &list[i]
			}
			if list[i].DestinationIP.Is6() && v6 == nil {
				v6 = &list[i]
			}
		}
		if v4 != nil && v6 != nil && v4.LeafFingerprint != v6.LeafFingerprint {
			out = append(out, domain.Finding{
				ID:                "NET-004-" + host,
				RuleID:            "NET-004",
				Severity:          domain.SeverityHigh,
				Confidence:        domain.ConfidenceConfirmed,
				Title:             "IPv4 and IPv6 return different certificates",
				Explanation:       fmt.Sprintf("%s returned %s on IPv4 (%s) vs %s on IPv6 (%s)", host, v4.LeafFingerprint, v4.DestinationIP, v6.LeafFingerprint, v6.DestinationIP),
				RootCause:         "Inconsistent IPv4 and IPv6 SSL bindings",
				AffectedResources: []string{host, v4.DestinationIP.String(), v6.DestinationIP.String()},
			})
		}
	}
	return out
}
