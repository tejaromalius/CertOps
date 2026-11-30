# Phase 06 — Safe Remediation Engine

**Priority:** P0| **Prerequisites:** [Phase 04](phase-04-diagnosis-graph.md)

## Goal
Implement the typed, allowlisted remediation planner and compensating-transaction executor with policy preservation, stale-plan detection, crash-recoverable execution journals, and laboratory-verified binding repair.

## Deliverables
- `internal/remediation/`: `planner.go`, `executor.go`, `preconditions.go`, `verification.go`, `rollback.go`, `journal.go`
- Typed `BeforeState` / `DesiredState` structs for all 9 `OperationKind` values (TDD Section 12)
- `internal/security/approval.go`, `internal/security/permissions.go` (OS-level named mutex/lockfile)
- Windows `OperationExecutor` (`//go:build windows`) implementing `RepairBinding` via `HttpUpdateServiceConfiguration` + coupled `applicationHost.config` backup/update
- CLI commands: `certops plan ...`, `certops apply <plan-id>`, `certops verify <plan-id>`, `certops rollback <execution-id>`

## Steps & Verification

1. **Implement Remediation Planner**
   - Generate ranked alternatives (favoring smallest change: e.g., deploy existing valid wildcard before reissuance).
   - Compute `SnapshotHash`, affected endpoints, prerequisites, and rollback feasibility (flagging expired rollback certs).
   - Verify: unit tests ensure `BIND-006` (incomplete SAN coverage) blocks unsafe shared-binding plans.
2. **Implement State Machine & Execution Journal**
   - Enforce `PLAN -> VALIDATE -> PREVIEW -> APPROVE -> BACKUP -> APPLY -> VERIFY -> COMMIT`.
   - Acquire OS lock, re-read live state immediately before `APPLY`, reject stale plans, and persist journal entries to SQLite before each step.
   - Verify: fault-injection tests simulate mid-apply crash and verify journal recovery + reverse-order rollback evaluation.
3. **Implement `RepairBinding` on Windows (`//go:build windows`)**
   - Check OS build support for `HttpUpdateServiceConfiguration`; block automatic mutation on unsupported properties/builds.
   - Update only `CertificateHash` and `CertificateStoreName`; re-read and compare all TLS security policy flags (`HTTP/2`, `QUIC`, OCSP, revocation).
   - Update/reconcile coupled IIS `applicationHost.config` binding when applicable.
   - Verify: Windows Server VM lab test repairs an expired binding without resetting any TLS policy flags, then verifies via external TLS probe.

## Acceptance Criteria
- Single-binding recovery is verified in a Windows IIS laboratory VM.
- Stale plans, policy drift, missing private keys, and incomplete SAN coverage all halt execution safely.
