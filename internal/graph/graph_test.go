package graph

import (
	"net/netip"
	"testing"

	"github.com/cyberhub/certops/internal/domain"
)

func TestBuildFromSnapshotAndImpact(t *testing.T) {
	snap := domain.Snapshot{
		ID:   "snap-1",
		Host: "win-01",
		Certificates: []domain.Certificate{
			{
				SHA256:         "sha-wild",
				SHA1Thumbprint: "DEAD0001",
				Subject:        "*.example.com",
				SANDNSNames:    []string{"*.example.com"},
				Stores:         []string{"WebHosting"},
			},
		},
		Bindings: []domain.Binding{
			{
				ID:        "b1",
				Kind:      domain.BindingExactIP,
				IPAddress: netip.MustParseAddr("203.0.113.10"),
				Port:      443,
				CertSHA1:  "DEAD0001",
			},
		},
		Websites: []domain.Website{
			{SiteID: 69, Name: "AppSite", Hostname: "app.example.com", CertSHA1: "DEAD0001"},
		},
	}

	g := BuildFromSnapshot(snap)
	impact := AssessCertificateImpact(g, "sha-wild")
	if !impact.RemovalBlocked || impact.DeletionRisk != "critical" {
		t.Fatalf("expected critical blocked impact, got %+v", impact)
	}
	if impact.BindingReferences != 1 || impact.WebsiteReferences != 1 {
		t.Fatalf("expected 1 binding and 1 website ref, got %+v", impact)
	}
}
