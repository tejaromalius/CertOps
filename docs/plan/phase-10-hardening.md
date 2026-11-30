# Phase 10 — Production Hardening & Release

**Priority:** P1| **Prerequisites:** [Phase 06](phase-06-remediation.md), [Phase 07](phase-07-cleanup-recovery.md), [Phase 08](phase-08-winacme-lifecycle.md), [Phase 09](phase-09-monitoring.md)

## Goal
Harden privilege boundaries, fuzz-test parsers, run failure-injection and Windows Server VM integration suites, and package standalone signed executables.

## Deliverables
- Elevated service / ACL-protected named-pipe IPC for Windows executor (optional upgrade from elevated CLI)
- Fuzz test suite (`go test -fuzz`) for certificate, `applicationHost.config`, `httpapi`, `win-acme`, Unicode/IDNA, IPv6, and malformed log inputs
- Failure-injection test suite (interrupted operations, `ACCESS_DENIED`, concurrent binding drift)
- `.github/workflows/` CI (Linux/Windows build + unit/golden/fuzz) and Windows Server VM integration checklist
- Signed/checksummed release binaries (`certops.exe`, `certops-probe`) and `docs/threat-model.md`, `docs/remediation-safety.md`

## Steps & Verification

1. **Audit mandatory security requirements (TDD Section 24)**
   - Verify zero arbitrary shell execution, zero plaintext key persistence, zero secrets in logs/SQLite, and full audit trail (`user`, `host`, `timestamp`, `resource`, `plan hash`, `verification`).
   - Verify: static checks + secret-scanning tests pass.
2. **Run fuzz & failure-injection suites**
   - Fuzz all parsers and run simulated crash/drift tests against the remediation journal.
   - Verify: zero panics across fuzz corpus; 100% journal recovery in fault-injection tests.
3. **Execute Windows Server IIS Lab & Release Checklist**
   - Run full 21-item P0 + P1 checklist (TDD Section 29) on a dedicated Windows Server VM with IIS + win-acme.
   - Verify: all 21 acceptance items pass without skipped assertions.

## Acceptance Criteria
- All 21 items in TDD Section 29 pass verification in a Windows Server IIS laboratory environment.
