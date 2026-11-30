//go:build !windows

// Package httpsys enumerates Windows HTTP.sys SSL bindings.
package httpsys

import (
	"context"

	"github.com/cyberhub/certops/internal/domain"
)

// Collector enumerates HTTP.sys SSL bindings (stub on non-Windows).
type Collector struct{}

func (c Collector) Name() string { return "httpsys" }

func (c Collector) Collect(_ context.Context, _ *domain.Snapshot) domain.CollectorResult {
	return domain.CollectorResult{
		Status: domain.CollectionError,
		Error:  "HTTP.sys collector requires Windows",
	}
}
