# Phase 09 — Continuous Monitoring & Alerting

**Priority:** P1| **Prerequisites:** [Phase 02](phase-02-tls-probe.md), [Phase 04](phase-04-diagnosis-graph.md)

## Goal
Run `certops` and `certops-probe` continuously with bounded worker pools, jittered schedules, Prometheus metrics, and deduplicated incident notifications.

## Deliverables
- `internal/monitoring/`: `scheduler.go`, `workers.go`, `metrics.go`, `alerts.go`
- Prometheus `/metrics` exporter with low-cardinality labels (all 12 metrics in TDD Section 16)
- Notifier interface + implementations: SMTP, Microsoft Teams webhook, generic webhook, Windows Event Log
- CLI commands: `certops monitor`, `certops agent run`, `certops probe-agent run`, `certops report health/incident/audit/inventory`

## Steps & Verification

1. **Implement jittered scheduler & bounded worker pool**
   - Configure intervals (1m TLS/fingerprint, 5m DNS/HTTP.sys drift, 15m inventory/renewals/tasks, 1h expiry, 24h duplicates/backups/topology) with randomized jitter.
   - Verify: load test confirms bounded concurrency and no burst spikes.
2. **Implement adaptive expiration & alert deduplication**
   - Correlate shared-certificate expiration/failure into one incident rather than N per-site alerts.
   - Verify: 40-endpoint wildcard expiry test emits 1 correlated alert.
3. **Implement Prometheus metrics & notifiers**
   - Export all 12 `certops_*` metrics without high-cardinality serial/fingerprint labels.
   - Verify: scrape test validates metric names/types; mock webhook/SMTP tests verify redacted alert payloads.

## Acceptance Criteria
- Certificate and binding drift failures are detected and reported independently of user reports.
