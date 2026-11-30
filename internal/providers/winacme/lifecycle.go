// Package winacme implements win-acme lifecycle analysis, issuance validation, and policy-governed deployment hooks.
package winacme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/remediation"
)

// CertificateRequest describes a requested certificate issuance.
type CertificateRequest struct {
	Authority        string   `json:"authority"`
	Domains          []string `json:"domains"`
	ValidationMethod string   `json:"validation_method"` // "dns-01", "http-01"
	Store            string   `json:"store"`
}

// CertificateProvider abstracts ACME/CA providers (win-acme, future lego, manual PFX).
type CertificateProvider interface {
	Name() string
	ValidateRequest(ctx context.Context, req CertificateRequest) error
}

// WinAcmeProvider implements CertificateProvider for win-acme.
type WinAcmeProvider struct{}

func (WinAcmeProvider) Name() string { return "win-acme" }

// ValidateRequest enforces CA/ACME constraints (e.g. wildcard requires DNS-01).
func (WinAcmeProvider) ValidateRequest(_ context.Context, req CertificateRequest) error {
	if len(req.Domains) == 0 {
		return errors.New("at least one domain is required")
	}
	hasWildcard := false
	for _, d := range req.Domains {
		if strings.HasPrefix(strings.TrimSpace(d), "*.") {
			hasWildcard = true
			break
		}
	}
	if hasWildcard && strings.EqualFold(req.ValidationMethod, "http-01") {
		return errors.New("wildcard certificate requires dns-01 validation (http-01 is not supported)")
	}
	return nil
}

// RenewalOverlap describes two renewal definitions sharing effective hostnames.
type RenewalOverlap struct {
	RenewalA    string   `json:"renewal_a"`
	RenewalB    string   `json:"renewal_b"`
	SharedHosts []string `json:"shared_hosts"`
}

// DetectRenewalOverlaps compares effective hostname sets across renewal definitions.
func DetectRenewalOverlaps(renewals []domain.Renewal) []RenewalOverlap {
	var overlaps []RenewalOverlap
	for i := 0; i < len(renewals); i++ {
		setA := make(map[string]struct{}, len(renewals[i].Hostnames))
		for _, h := range renewals[i].Hostnames {
			setA[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
		}
		for j := i + 1; j < len(renewals); j++ {
			var shared []string
			for _, h := range renewals[j].Hostnames {
				norm := strings.ToLower(strings.TrimSpace(h))
				if _, ok := setA[norm]; ok {
					shared = append(shared, norm)
				}
			}
			if len(shared) > 0 {
				overlaps = append(overlaps, RenewalOverlap{
					RenewalA:    renewals[i].ID,
					RenewalB:    renewals[j].ID,
					SharedHosts: shared,
				})
			}
		}
	}
	return overlaps
}

// DeploymentPolicy defines the standing authorization for unattended `certops deploy from-renewal`.
type DeploymentPolicy struct {
	Name                string   `json:"name"`
	AllowedStores       []string `json:"allowed_stores"`
	PreserveTLSPolicies bool     `json:"preserve_tls_policies"`
}

// BuildRenewalDeploymentPlan constructs a policy-checked RemediationPlan replacing oldThumb with newThumb.
func BuildRenewalDeploymentPlan(snap domain.Snapshot, oldThumb, newThumb, store string, policy DeploymentPolicy, now time.Time) (domain.RemediationPlan, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if len(policy.AllowedStores) > 0 {
		allowed := false
		for _, s := range policy.AllowedStores {
			if strings.EqualFold(s, store) {
				allowed = true
				break
			}
		}
		if !allowed {
			return domain.RemediationPlan{}, fmt.Errorf("store %q is not permitted by deployment policy %q", store, policy.Name)
		}
	}

	var newCert *domain.Certificate
	for i := range snap.Certificates {
		if strings.EqualFold(snap.Certificates[i].SHA1Thumbprint, newThumb) {
			newCert = &snap.Certificates[i]
			break
		}
	}
	if newCert == nil {
		return domain.RemediationPlan{}, fmt.Errorf("new certificate %q not found in snapshot", newThumb)
	}
	if !newCert.HasPrivateKey || newCert.KeyStatus != domain.KeyAccessible {
		return domain.RemediationPlan{}, fmt.Errorf("new certificate %q lacks an accessible private key", newThumb)
	}

	var ops []domain.Operation
	for _, b := range snap.Bindings {
		if !strings.EqualFold(b.CertSHA1, oldThumb) {
			continue
		}
		before := remediation.BindingMutationState{
			BindingID: b.ID,
			Kind:      b.Kind,
			IPAddress: b.IPAddress,
			Port:      b.Port,
			Hostname:  b.Hostname,
			CertSHA1:  b.CertSHA1,
			CertStore: b.CertStore,
			Policy:    b.Policy,
		}
		desired := before
		desired.CertSHA1 = newCert.SHA1Thumbprint
		desired.CertStore = store
		desired.CertNotAfter = newCert.NotAfter.UTC().Format(time.RFC3339)

		bJSON, _ := json.Marshal(before)
		dJSON, _ := json.Marshal(desired)
		ops = append(ops, domain.Operation{
			ID:           "op-renew-" + b.ID,
			Kind:         domain.OpUpdateBinding,
			ResourceID:   b.ID,
			BeforeState:  bJSON,
			DesiredState: dJSON,
			Risk:         "low",
		})
	}
	if len(ops) == 0 {
		return domain.RemediationPlan{}, fmt.Errorf("no bindings reference old thumbprint %q", oldThumb)
	}

	return domain.RemediationPlan{
		ID:            fmt.Sprintf("plan-renewal-%s", strings.ToLower(newThumb)),
		IncidentID:    "RENEWAL-" + policy.Name,
		CreatedAt:     now.UTC(),
		ExpiresAt:     now.UTC().Add(15 * time.Minute),
		Operations:    ops,
		RequiresAdmin: true,
	}, nil
}
