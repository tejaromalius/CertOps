// Package rules implements CertOps's deterministic diagnostic rule library.
package rules

import (
	"strings"
	"time"

	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/graph"
)

// EvalContext provides the normalized Snapshot, dependency Graph, and evaluation timestamp.
type EvalContext struct {
	Snapshot domain.Snapshot
	Graph    *graph.Graph
	Now      time.Time
}

// DiagnosticRule evaluates a Snapshot and emits deterministic Findings.
type DiagnosticRule interface {
	ID() string
	Evaluate(ctx EvalContext) []domain.Finding
}

func matchHostname(hostname string, cert domain.Certificate) bool {
	h := strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, san := range cert.SANDNSNames {
		s := strings.ToLower(strings.TrimSuffix(san, "."))
		if s == h {
			return true
		}
		if strings.HasPrefix(s, "*.") {
			suffix := s[1:]
			if strings.HasSuffix(h, suffix) && strings.Count(strings.TrimSuffix(h, suffix), ".") == 0 && len(h) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func certBySHA1Map(certs []domain.Certificate) map[string]domain.Certificate {
	m := make(map[string]domain.Certificate, len(certs))
	for _, c := range certs {
		if c.SHA1Thumbprint != "" {
			m[strings.ToUpper(c.SHA1Thumbprint)] = c
		}
	}
	return m
}

func certBySHA256Map(certs []domain.Certificate) map[string]domain.Certificate {
	m := make(map[string]domain.Certificate, len(certs))
	for _, c := range certs {
		if c.SHA256 != "" {
			m[strings.ToUpper(c.SHA256)] = c
		}
	}
	return m
}

func isValidAt(c domain.Certificate, now time.Time) bool {
	return !now.Before(c.NotBefore) && !now.After(c.NotAfter)
}
