// Package collectors defines inventory collector interfaces and runners.
package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cyberhub/certops/internal/domain"
)

// Collector inspects one subsystem and populates fields on a Snapshot.
type Collector interface {
	Name() string
	Collect(ctx context.Context, snap *domain.Snapshot) domain.CollectorResult
}

// RunAll executes all collectors and records every collector's explicit status on snap.
func RunAll(ctx context.Context, list []Collector, snap *domain.Snapshot) {
	if snap.CollectionStatus == nil {
		snap.CollectionStatus = make(map[string]domain.CollectorResult, len(list))
	}
	for _, c := range list {
		if ctx.Err() != nil {
			snap.CollectionStatus[c.Name()] = domain.CollectorResult{
				Status: domain.CollectionError,
				Error:  ctx.Err().Error(),
			}
			continue
		}
		res := c.Collect(ctx, snap)
		if res.Status == "" {
			res.Status = domain.CollectionError
			res.Error = "collector returned empty status"
		}
		snap.CollectionStatus[c.Name()] = res
	}
}

// FixtureCollector loads a pre-recorded Snapshot JSON file for Linux/unit testing.
type FixtureCollector struct {
	Path string
}

func (f FixtureCollector) Name() string { return "fixture" }

func (f FixtureCollector) Collect(_ context.Context, snap *domain.Snapshot) domain.CollectorResult {
	data, err := os.ReadFile(f.Path)
	if err != nil {
		return domain.CollectorResult{Status: domain.CollectionError, Error: fmt.Sprintf("read fixture: %v", err)}
	}
	var loaded domain.Snapshot
	if err := json.Unmarshal(data, &loaded); err != nil {
		return domain.CollectorResult{Status: domain.CollectionError, Error: fmt.Sprintf("parse fixture: %v", err)}
	}
	snap.Certificates = append(snap.Certificates, loaded.Certificates...)
	snap.Bindings = append(snap.Bindings, loaded.Bindings...)
	snap.Websites = append(snap.Websites, loaded.Websites...)
	snap.Endpoints = append(snap.Endpoints, loaded.Endpoints...)
	snap.Observations = append(snap.Observations, loaded.Observations...)
	snap.Renewals = append(snap.Renewals, loaded.Renewals...)
	for k, v := range loaded.CollectionStatus {
		if snap.CollectionStatus == nil {
			snap.CollectionStatus = make(map[string]domain.CollectorResult)
		}
		snap.CollectionStatus[k] = v
	}
	return domain.CollectorResult{Status: domain.CollectionSuccess}
}
