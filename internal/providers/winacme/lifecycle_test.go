package winacme

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

func TestValidateRequestWildcardHTTP01Rejected(t *testing.T) {
	p := WinAcmeProvider{}
	err := p.ValidateRequest(context.Background(), CertificateRequest{
		Domains:          []string{"*.example.com"},
		ValidationMethod: "http-01",
	})
	if err == nil {
		t.Fatal("expected wildcard + http-01 to be rejected")
	}
	if err := p.ValidateRequest(context.Background(), CertificateRequest{
		Domains:          []string{"*.example.com"},
		ValidationMethod: "dns-01",
	}); err != nil {
		t.Fatalf("expected wildcard + dns-01 to succeed, got %v", err)
	}
}

func TestDetectRenewalOverlapsAndDeploymentPlan(t *testing.T) {
	overlaps := DetectRenewalOverlaps([]domain.Renewal{
		{ID: "r1", Hostnames: []string{"*.example.com", "example.com"}},
		{ID: "r2", Hostnames: []string{"*.example.com", "app.example.com"}},
	})
	if len(overlaps) != 1 || overlaps[0].SharedHosts[0] != "*.example.com" {
		t.Fatalf("expected 1 overlap on *.example.com, got %+v", overlaps)
	}

	now := time.Now().UTC()
	snap := domain.Snapshot{
		Certificates: []domain.Certificate{
			{SHA1Thumbprint: "NEW123", HasPrivateKey: true, KeyStatus: domain.KeyAccessible, NotAfter: now.Add(90 * 24 * time.Hour)},
		},
		Bindings: []domain.Binding{
			{ID: "b1", Kind: domain.BindingExactIP, IPAddress: netip.MustParseAddr("203.0.113.10"), Port: 443, CertSHA1: "OLD123", CertStore: "WebHosting"},
		},
	}

	policy := DeploymentPolicy{Name: "production-wildcard", AllowedStores: []string{"WebHosting"}, PreserveTLSPolicies: true}
	plan, err := BuildRenewalDeploymentPlan(snap, "OLD123", "NEW123", "WebHosting", policy, now)
	if err != nil {
		t.Fatalf("BuildRenewalDeploymentPlan failed: %v", err)
	}
	if len(plan.Operations) != 1 {
		t.Fatalf("expected 1 operation, got %d", len(plan.Operations))
	}

	if _, err := BuildRenewalDeploymentPlan(snap, "OLD123", "NEW123", "Root", policy, now); err == nil {
		t.Fatal("expected disallowed store Root to be rejected by standing policy")
	}
}
