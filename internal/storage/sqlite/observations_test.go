package sqlite

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

func TestSaveAndListObservations(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "obs.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	in := []domain.TLSObservation{
		{
			ProbeID:         "p1",
			Timestamp:       now,
			Origin:          "external-probe",
			Hostname:        "app.example.com",
			DestinationIP:   netip.MustParseAddr("203.0.113.10"),
			Port:            443,
			SNI:             "app.example.com",
			LeafFingerprint: "dead0001",
			ValidationOK:    false,
			ValidationError: "certificate has expired",
		},
		{
			ProbeID:         "p2",
			Timestamp:       now,
			Origin:          "local",
			Hostname:        "app.example.com",
			DestinationIP:   netip.MustParseAddr("127.0.0.1"),
			Port:            443,
			SNI:             "app.example.com",
			LeafFingerprint: "beef0001",
			ValidationOK:    true,
		},
	}

	ctx := context.Background()
	if err := store.SaveObservations(ctx, "snap-1", in); err != nil {
		t.Fatalf("SaveObservations failed: %v", err)
	}

	got, err := store.ListObservations(ctx, "app.example.com")
	if err != nil {
		t.Fatalf("ListObservations failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 observations, got %d", len(got))
	}
	if got[0].ValidationOK || !got[1].ValidationOK {
		t.Fatalf("unexpected validation flags: %+v", got)
	}
}
