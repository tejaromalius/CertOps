package backup

import (
	"bytes"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/cyberhub/certops/internal/domain"
)

func TestEncryptedBackupCreateAndVerify(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "backups", "cert.enc")
	secret := []byte("mock-pfx-bytes-with-private-key")

	m, err := CreateEncryptedBackup("sha256-1", "SHA1-1", outPath, secret, "correct-horse-battery")
	if err != nil {
		t.Fatalf("CreateEncryptedBackup failed: %v", err)
	}
	if !m.Verified || m.BackupSHA256 == "" {
		t.Fatalf("expected verified manifest with sha256, got %+v", m)
	}

	got, err := VerifyEncryptedBackup(m, "correct-horse-battery")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("VerifyEncryptedBackup mismatch: err=%v", err)
	}

	if _, err := VerifyEncryptedBackup(m, "wrong-password"); err == nil {
		t.Fatal("expected error for wrong passphrase")
	}
}

func TestAuditCleanupCandidatesGuards(t *testing.T) {
	snap := domain.Snapshot{
		Certificates: []domain.Certificate{
			{SHA256: "ROOT1", SHA1Thumbprint: "R1", Subject: "Root CA", Stores: []string{"Root"}},
			{SHA256: "BOUND1", SHA1Thumbprint: "B1", Subject: "Bound", Stores: []string{"WebHosting"}},
			{SHA256: "NOBACKUP1", SHA1Thumbprint: "N1", Subject: "NoBackup", Stores: []string{"WebHosting"}},
			{SHA256: "READY1", SHA1Thumbprint: "OK1", Subject: "Recoverable", Stores: []string{"WebHosting"}},
		},
		Bindings: []domain.Binding{
			{ID: "bind-1", Kind: domain.BindingExactIP, IPAddress: netip.MustParseAddr("203.0.113.10"), Port: 443, CertSHA1: "B1"},
		},
		CollectionStatus: map[string]domain.CollectorResult{
			"certstore": {Status: domain.CollectionSuccess},
			"httpsys":   {Status: domain.CollectionSuccess},
			"iis":       {Status: domain.CollectionSuccess},
		},
	}

	backups := map[string]BackupManifest{
		"READY1": {ID: "bm-1", CertSHA256: "READY1", Verified: true},
	}

	res := AuditCleanupCandidates(snap, backups)
	if res.ProtectedCount != 1 || res.ReferencedCount != 1 || res.InvestigateCount != 1 || res.RecoverableCount != 1 {
		t.Fatalf("unexpected audit counts: %+v", res)
	}

	// Incomplete audit (iis ACCESS_DENIED) must block READY1 from removal_candidate.
	snap.CollectionStatus["iis"] = domain.CollectorResult{Status: domain.CollectionAccessDenied}
	resIncomplete := AuditCleanupCandidates(snap, backups)
	if resIncomplete.RecoverableCount != 0 || resIncomplete.InvestigateCount != 2 {
		t.Fatalf("incomplete audit must block cleanup, got %+v", resIncomplete)
	}
}
