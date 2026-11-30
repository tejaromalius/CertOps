package integration

import (
	"bytes"
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberhub/certops/internal/collectors"
	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/reporting"
)

func TestHistoricalIncidentReplay(t *testing.T) {
	fixture := filepath.Join("..", "..", "testdata", "incidents", "expired-shared-binding", "snapshot.json")
	var snap domain.Snapshot
	collectors.RunAll(context.Background(), []collectors.Collector{
		collectors.FixtureCollector{Path: fixture},
	}, &snap)

	if snap.CollectionStatus["fixture"].Status != domain.CollectionSuccess {
		t.Fatalf("fixture load failed: %+v", snap.CollectionStatus["fixture"])
	}

	now := time.Date(2026, 11, 30, 10, 5, 0, 0, time.UTC)
	eng := diagnose.NewDefaultEngine()
	rep := eng.Evaluate(snap, "app.example.com", now)

	// Must fire key rules from the historical incident.
	ruleHits := make(map[string]bool)
	for _, f := range rep.Findings {
		ruleHits[f.RuleID] = true
	}
	for _, required := range []string{"CERT-001", "BIND-002", "BIND-003", "BIND-004", "NET-001", "ACME-001", "ACME-003", "ACME-004", "ACME-005"} {
		if !ruleHits[required] {
			t.Errorf("expected rule %s to fire on incident fixture", required)
		}
	}

	if len(rep.Incidents) != 1 {
		t.Fatalf("expected 1 correlated incident, got %d", len(rep.Incidents))
	}
	inc := rep.Incidents[0]
	if inc.Confidence != domain.ConfidenceConfirmed {
		t.Errorf("expected Confirmed confidence, got %q", inc.Confidence)
	}
	if !strings.Contains(strings.ToLower(inc.PreferredRemediation), "wildcard") {
		t.Errorf("expected wildcard deployment recommendation, got %q", inc.PreferredRemediation)
	}
	if !strings.Contains(strings.ToLower(inc.RejectedRemediation), "reissue") {
		t.Errorf("expected rejected individual reissuance note, got %q", inc.RejectedRemediation)
	}

	prec := diagnose.AnalyzePrecedence(snap, "app.example.com", netip.MustParseAddr("203.0.113.10"), 443)
	var out bytes.Buffer
	reporting.WriteDiagnosisText(&out, snap, rep, &prec)
	text := out.String()
	if !strings.Contains(text, "CERTOPS — CERTIFICATE DIAGNOSIS") || !strings.Contains(text, "Confirmed") {
		t.Fatalf("unexpected rendered diagnosis report:\n%s", text)
	}
}
