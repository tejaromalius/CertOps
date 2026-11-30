package collectors

import (
	"context"
	"testing"

	"github.com/cyberhub/certops/internal/domain"
)

type stubCollector struct {
	name string
	res  domain.CollectorResult
}

func (s stubCollector) Name() string { return s.name }
func (s stubCollector) Collect(_ context.Context, _ *domain.Snapshot) domain.CollectorResult {
	return s.res
}

func TestRunAllRecordsExplicitStatuses(t *testing.T) {
	var snap domain.Snapshot
	RunAll(context.Background(), []Collector{
		stubCollector{name: "httpsys", res: domain.CollectorResult{Status: domain.CollectionSuccess}},
		stubCollector{name: "iis", res: domain.CollectorResult{Status: domain.CollectionAccessDenied, Error: "permission denied"}},
		stubCollector{name: "broken", res: domain.CollectorResult{}},
	}, &snap)

	if snap.CollectionStatus["httpsys"].Status != domain.CollectionSuccess {
		t.Fatalf("expected SUCCESS, got %+v", snap.CollectionStatus["httpsys"])
	}
	if snap.CollectionStatus["iis"].Status != domain.CollectionAccessDenied {
		t.Fatalf("expected ACCESS_DENIED, got %+v", snap.CollectionStatus["iis"])
	}
	if snap.CollectionStatus["broken"].Status != domain.CollectionError {
		t.Fatalf("expected empty status to normalize to ERROR, got %+v", snap.CollectionStatus["broken"])
	}
}
