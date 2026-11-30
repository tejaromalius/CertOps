package domain

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestSeverityAndConfidenceValidation(t *testing.T) {
	for _, s := range []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo} {
		if !s.Valid() {
			t.Errorf("expected severity %q to be valid", s)
		}
	}
	if Severity("unknown").Valid() {
		t.Error("expected unknown severity to be invalid")
	}

	for _, c := range []Confidence{ConfidenceConfirmed, ConfidenceProbable, ConfidencePossible, ConfidenceUnknown} {
		if !c.Valid() {
			t.Errorf("expected confidence %q to be valid", c)
		}
	}
	if Confidence("high").Valid() {
		t.Error("expected 'high' confidence to be invalid")
	}
}

func TestSnapshotJSONRoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := Snapshot{
		ID:          "snap-1",
		Host:        "prod-iis-01",
		CollectedAt: now,
		Certificates: []Certificate{
			{
				SHA256:         "abc123",
				SHA1Thumbprint: "DEAD0001",
				Subject:        "*.example.com",
				Issuer:         "Sectigo",
				NotBefore:      now.Add(-24 * time.Hour),
				NotAfter:       now.Add(-1 * time.Hour),
				HasPrivateKey:  true,
				KeyStatus:      KeyAccessible,
				Validity:       ValidityExpired,
				Deployment:     DeploymentBound,
			},
		},
		Bindings: []Binding{
			{
				ID:        "bind-1",
				Kind:      BindingExactIP,
				IPAddress: netip.MustParseAddr("203.0.113.10"),
				Port:      443,
				CertSHA1:  "DEAD0001",
				CertStore: "WebHosting",
			},
		},
		CollectionStatus: map[string]CollectorResult{
			"httpsys": {Status: CollectionSuccess},
			"iis":     {Status: CollectionAccessDenied, Error: "access denied"},
		},
	}

	data, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	var decoded Snapshot
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}

	if decoded.ID != orig.ID || len(decoded.Certificates) != 1 || len(decoded.Bindings) != 1 {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
	if decoded.CollectionStatus["iis"].Status != CollectionAccessDenied {
		t.Fatalf("expected ACCESS_DENIED status, got %+v", decoded.CollectionStatus["iis"])
	}
}
