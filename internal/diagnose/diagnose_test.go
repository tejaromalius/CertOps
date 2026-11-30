package diagnose

import (
	"net/netip"
	"testing"

	"github.com/cyberhub/certops/internal/domain"
)

func TestAnalyzePrecedenceExactIPShadowsSNI(t *testing.T) {
	snap := domain.Snapshot{
		Bindings: []domain.Binding{
			{ID: "exact", Kind: domain.BindingExactIP, IPAddress: netip.MustParseAddr("203.0.113.10"), Port: 443, CertSHA1: "DEAD0001"},
			{ID: "sni", Kind: domain.BindingSNI, Hostname: "app.example.com", Port: 443, CertSHA1: "BEEF0001"},
		},
	}

	res := AnalyzePrecedence(snap, "app.example.com", netip.MustParseAddr("203.0.113.10"), 443)
	if res.Selected == nil || res.Selected.ID != "exact" {
		t.Fatalf("expected exact IP binding to win, got %+v", res.Selected)
	}
	if res.ShadowedSNI == nil || res.ShadowedSNI.ID != "sni" {
		t.Fatalf("expected SNI binding to be marked shadowed, got %+v", res.ShadowedSNI)
	}
}

func TestHostnameCoveredByCert(t *testing.T) {
	wild := domain.Certificate{SANDNSNames: []string{"*.example.com"}}
	if !HostnameCoveredByCert("app.example.com", wild) {
		t.Error("expected *.example.com to cover app.example.com")
	}
	if HostnameCoveredByCert("deep.sub.example.com", wild) {
		t.Error("expected *.example.com NOT to cover multi-label deep.sub.example.com")
	}
}
