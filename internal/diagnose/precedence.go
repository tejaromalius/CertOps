// Package diagnose implements HTTP.sys precedence analysis, deterministic rules, and correlation.
package diagnose

import (
	"net/netip"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
)

// PrecedenceResult models which HTTP.sys binding wins for a (hostname, destIP, port) tuple
// and whether a lower-priority SNI binding is shadowed.
type PrecedenceResult struct {
	Hostname         string
	DestIP           netip.Addr
	Port             uint16
	Selected         *domain.Binding
	ShadowedSNI      *domain.Binding
	ObservedLeaf     string
	ExpectedCertSHA1 string
	Discrepancy      bool
}

// AnalyzePrecedence evaluates HTTP.sys selection order:
// 1. Exact IP:port -> 2. SNI hostname:port -> 3. CCS -> 4. Wildcard IP:port.
func AnalyzePrecedence(snap domain.Snapshot, hostname string, destIP netip.Addr, port uint16) PrecedenceResult {
	if port == 0 {
		port = 443
	}
	res := PrecedenceResult{
		Hostname: hostname,
		DestIP:   destIP,
		Port:     port,
	}

	var exact, sni, ccs, wildcard *domain.Binding
	for i := range snap.Bindings {
		b := &snap.Bindings[i]
		if b.Port != port {
			continue
		}
		switch b.Kind {
		case domain.BindingExactIP:
			if b.IPAddress == destIP {
				exact = b
			}
		case domain.BindingSNI:
			if strings.EqualFold(b.Hostname, hostname) {
				sni = b
			}
		case domain.BindingCCS:
			ccs = b
		case domain.BindingWildcard:
			wildcard = b
		}
	}

	switch {
	case exact != nil:
		res.Selected = exact
		if sni != nil {
			res.ShadowedSNI = sni
		}
	case sni != nil:
		res.Selected = sni
	case ccs != nil:
		res.Selected = ccs
	case wildcard != nil:
		res.Selected = wildcard
	}

	if res.Selected != nil {
		res.ExpectedCertSHA1 = strings.ToUpper(res.Selected.CertSHA1)
	}

	certBySHA256 := make(map[string]domain.Certificate, len(snap.Certificates))
	for _, c := range snap.Certificates {
		certBySHA256[strings.ToUpper(c.SHA256)] = c
	}

	for _, obs := range snap.Observations {
		if strings.EqualFold(obs.Hostname, hostname) && obs.DestinationIP == destIP && obs.Port == port {
			res.ObservedLeaf = strings.ToUpper(obs.LeafFingerprint)
			if c, ok := certBySHA256[res.ObservedLeaf]; ok && res.ExpectedCertSHA1 != "" {
				if !strings.EqualFold(c.SHA1Thumbprint, res.ExpectedCertSHA1) {
					res.Discrepancy = true
				}
			}
			break
		}
	}

	return res
}

// HostnameCoveredByCert checks exact and single-label wildcard SAN coverage.
func HostnameCoveredByCert(hostname string, cert domain.Certificate) bool {
	h := strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, san := range cert.SANDNSNames {
		s := strings.ToLower(strings.TrimSuffix(san, "."))
		if s == h {
			return true
		}
		if strings.HasPrefix(s, "*.") {
			suffix := s[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) && strings.Count(strings.TrimSuffix(h, suffix), ".") == 0 && len(h) > len(suffix) {
				return true
			}
		}
	}
	return false
}
