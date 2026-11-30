# Phase 04 — Diagnosis & Dependency Graph (Read-Only MVP)

**Priority:** P0| **Prerequisites:** [Phase 02](phase-02-tls-probe.md), [Phase 03](phase-03-windows-discovery.md)

## Goal
Build the certificate dependency graph, HTTP.sys binding precedence analyzer, deterministic rule engine (35 rules), root-cause correlation, and `certops diagnose` CLI command—validated by replaying the sanitized historical outage fixture.

## Deliverables
- `internal/graph/`: `graph.go`, `dependencies.go`, `impact.go` (9 node kinds, 10 edge types)
- `internal/diagnose/precedence.go` (Exact IP -> SNI -> CCS -> Wildcard IP model)
- `internal/diagnose/rules/`: `certificate.go` (`CERT-001..008`), `binding.go` (`BIND-001..008`), `network.go` (`NET-001..004`), `tls.go` (`TLS-001..003`), `renewal.go` (`ACME-001..008`), `cleanup.go` (`CLEAN-001..006`)
- `internal/diagnose/correlation.go` (group related findings into single incidents)
- `internal/reporting/` (human-readable `certops diagnose` output + JSON/Markdown)
- `testdata/incidents/expired-shared-binding/` (sanitized historical outage fixture)

## Steps & Verification

1. **Build the dependency graph**
   - Construct nodes/edges (`STORED_IN`, `REFERENCED_BY`, `SERVES`, `ROUTES_TO`, `OBSERVED_ON`, `COVERS`, `MANAGED_BY`, `RECOVERABLE_FROM`, `OVERLAPS_WITH`, `SUPERSEDES`) from a `Snapshot`.
   - Verify: impact query on wildcard `AAAABBBB` reports all dependent bindings and blocks unsafe deletion.
2. **Implement binding precedence analyzer**
   - Model Windows HTTP.sys certificate selection per `(destinationIP, port, SNI)` and compare predicted vs. observed certificates.
   - Flag unexplained discrepancies when modeled != observed.
   - Verify: unit tests cover Exact IP shadowing valid SNI (`BIND-004`).
3. **Implement deterministic rules & correlation**
   - Implement P0 rules (`CERT-*`, `BIND-*`, `NET-*`, `TLS-*`) and P1 rules (`ACME-*`, `CLEAN-*`) with separate `Severity` and `Confidence`.
   - Correlate shared-dependency alerts (e.g., 43 expired binding references -> 1 primary deployment incident).
   - Verify: unit tests for every rule in TDD Section 9.2 and test scenarios in Section 26.
4. **Incident replay integration test & `certops diagnose` CLI**
   - Create sanitized `testdata/incidents/expired-shared-binding/` fixture (101 certs, 50 HTTP.sys refs, 46 orders, 5 overlapping renewals, disabled task, local-valid/external-expired observations).
   - Verify: `go test ./tests/integration/...` asserts the exact expected diagnosis from TDD Section 25 and renders the Section 30 report.

## Acceptance Criteria
- `certops diagnose app.example.com` runs end-to-end in read-only mode.
- Historical production outage fixture is diagnosed with `Confirmed` confidence and recommends deploying an existing suitable wildcard rather than reissuing individual certificates.
