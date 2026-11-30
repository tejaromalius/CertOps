package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

func TestStoreOpenMigrateAndSnapshotRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "certops.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Re-open to verify migration idempotency.
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	store, err = Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open failed: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	snap := domain.Snapshot{
		ID:          "snap-test-1",
		Host:        "win-iis-01",
		CollectedAt: now,
		Certificates: []domain.Certificate{
			{
				SHA256:         "deadbeef",
				SHA1Thumbprint: "BEEF0001",
				Subject:        "app.example.com",
				Issuer:         "Let's Encrypt",
				NotBefore:      now.Add(-time.Hour),
				NotAfter:       now.Add(24 * time.Hour),
				Validity:       domain.ValidityValid,
				Deployment:     domain.DeploymentBound,
				KeyStatus:      domain.KeyAccessible,
			},
		},
	}

	ctx := context.Background()
	if err := store.SaveSnapshot(ctx, snap); err != nil {
		t.Fatalf("SaveSnapshot failed: %v", err)
	}

	got, err := store.LoadSnapshot(ctx, "snap-test-1")
	if err != nil {
		t.Fatalf("LoadSnapshot failed: %v", err)
	}
	if got.Host != snap.Host || len(got.Certificates) != 1 || got.Certificates[0].SHA256 != "deadbeef" {
		t.Fatalf("unexpected loaded snapshot: %+v", got)
	}
}
