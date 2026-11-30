# Phase 01 — Foundation

**Priority:** P0| **Prerequisites:** None

## Goal
Establish the Go module, platform-isolated repository layout, core domain models, SQLite persistence layer, structured logging, configuration loader, and Cobra CLI skeleton.

## Deliverables
- `go.mod`, `go.sum`, `Makefile`, `configs/certops.example.yaml`
- `cmd/certops/main.go`, `cmd/certops-probe/main.go`
- `internal/domain/`: `certificate.go`, `binding.go`, `endpoint.go`, `observation.go`, `finding.go`, `renewal.go`, `remediation.go`, `policy.go`, `snapshot.go`
- `internal/config/` (YAML loading + validation)
- `internal/storage/sqlite/` + `internal/storage/migrations/` (`modernc.org/sqlite`, WAL mode, `busy_timeout`)
- `internal/security/redaction.go` (secret redaction for `log/slog`)
- `internal/cli/` (root Cobra command + `version`, `scan`, `inventory`)

## Steps & Verification

1. **Initialize Go module & directory layout**
   - Create `cmd/`, `internal/`, `testdata/`, `tests/`, `configs/` per TDD Section 20.
   - Verify: `go build ./cmd/certops ./cmd/certops-probe` succeeds on Linux and `GOOS=windows GOARCH=amd64 go build ./cmd/certops`.
2. **Define `internal/domain` types**
   - Implement `Certificate`, `Binding`, `Website`, `Endpoint`, `TLSObservation`, `Finding` (with typed `Severity` and `Confidence` enums), `Snapshot` (with `CollectionStatus`), `RemediationPlan`, and `Operation`.
   - Verify: `go test ./internal/domain/...` passes unit tests for enum validation and JSON round-tripping.
3. **Implement configuration & structured logging**
   - Parse `certops.yaml` (TDD Section 23) with safe defaults (`mode: approval_required`, all dangerous mutations `false`).
   - Configure `log/slog` JSON/text logger with secret redaction.
   - Verify: unit tests confirm invalid/missing config fails closed and secrets are redacted in log output.
4. **Implement SQLite schema & migrations**
   - Use `modernc.org/sqlite` with `PRAGMA journal_mode=WAL` and `PRAGMA busy_timeout=5000`.
   - Create initial migration for all 18 tables in TDD Section 22 (`hosts`, `certificates`, `bindings`, `snapshots`, etc.) with UTC timestamps.
   - Verify: `go test ./internal/storage/...` persists and queries a normalized `Snapshot`.

## Acceptance Criteria
- Application compiles cleanly for both `linux/amd64` and `windows/amd64`.
- Normalized `Snapshot` can be persisted to and loaded from SQLite without storing private keys or secrets.
