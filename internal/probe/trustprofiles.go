// Package probe implements DNS, TCP, TLS, HTTP, and interface-matrix network probing.
package probe

import (
	"crypto/x509"
	"fmt"
)

// TrustProfile represents a named root certificate bundle used for independent chain verification.
type TrustProfile struct {
	Name    string
	Version string
	Roots   *x509.CertPool
}

// DefaultTrustProfile returns a profile backed by the host OS system root pool.
func DefaultTrustProfile() (TrustProfile, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		return TrustProfile{}, fmt.Errorf("load system cert pool: %w", err)
	}
	return TrustProfile{
		Name:    "system",
		Version: "os-default",
		Roots:   pool,
	}, nil
}

// CustomTrustProfile builds a TrustProfile from explicit root certificates.
func CustomTrustProfile(name, version string, roots ...*x509.Certificate) TrustProfile {
	pool := x509.NewCertPool()
	for _, c := range roots {
		if c != nil {
			pool.AddCert(c)
		}
	}
	return TrustProfile{
		Name:    name,
		Version: version,
		Roots:   pool,
	}
}
