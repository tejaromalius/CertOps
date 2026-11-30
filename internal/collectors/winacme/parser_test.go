package winacme

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cyberhub/certops/internal/domain"
)

const sampleRenewal = `{
  "Id": "ren-wildcard-01",
  "FriendlyName": "Wildcard example.com",
  "Disabled": true,
  "TargetPluginOptions": {
    "Plugin": "Manual",
    "CommonName": "*.example.com",
    "ManualHostNames": ["*.example.com", "example.com"]
  },
  "ValidationPluginOptions": {
    "Plugin": "SelfHosting"
  },
  "StorePluginOptions": [{"Plugin": "CertificateStore"}],
  "InstallationPluginOptions": [{"Plugin": "Null"}]
}`

func TestParseRenewalFileAndCollectDir(t *testing.T) {
	ren, err := ParseRenewalFile(strings.NewReader(sampleRenewal))
	if err != nil {
		t.Fatalf("ParseRenewalFile failed: %v", err)
	}
	if ren.ID != "ren-wildcard-01" || ren.Enabled {
		t.Fatalf("expected disabled renewal ren-wildcard-01, got %+v", ren)
	}
	if ren.ValidationPlugin != "SelfHosting" || ren.InstallPlugin != "Null" {
		t.Fatalf("unexpected plugins: %+v", ren)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.renewal.json"), []byte(sampleRenewal), 0o600); err != nil {
		t.Fatal(err)
	}

	var snap domain.Snapshot
	res := Collector{Directory: dir}.Collect(context.Background(), &snap)
	if res.Status != domain.CollectionSuccess || len(snap.Renewals) != 1 {
		t.Fatalf("expected 1 renewal and SUCCESS, got %+v (%d)", res, len(snap.Renewals))
	}
}
