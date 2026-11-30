//go:build !windows

// Package certstore enumerates Windows certificate stores.
package certstore

import (
	"context"

	"github.com/cyberhub/certops/internal/domain"
)

// Collector enumerates machine-level Windows certificate stores (stub on non-Windows).
type Collector struct {
	Stores []string
}

func (c Collector) Name() string { return "certstore" }

func (c Collector) Collect(_ context.Context, _ *domain.Snapshot) domain.CollectorResult {
	return domain.CollectorResult{
		Status: domain.CollectionError,
		Error:  "windows certificate store collector requires Windows",
	}
}
