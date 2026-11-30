# Phase 07 — Cleanup & PFX Recovery

**Priority:** P1| **Prerequisites:** [Phase 03](phase-03-windows-discovery.md), [Phase 06](phase-06-remediation.md)

## Goal
Automate duplicate-certificate classification, multi-service dependency auditing, win-acme cached PFX recovery for non-exportable keys, encrypted backup verification, and guarded certificate removal.

## Deliverables
- `internal/backup/`: `pfx.go`, `cache.go`, `manifest.go`, `recovery.go`
- In-memory PFX loader (`PFXImportCertStore` with non-persistence flags on Windows) + sign-and-verify key match check
- Pluggable dependency audit adapters (`HTTP.sys`, `IIS`, `FTP`, `RDP`, `WinRM`, `PostgreSQL`, `CCS`, user exclusions)
- CLI commands: `certops cleanup audit`, `certops cleanup candidates`, `certops backup create/verify`, `certops cleanup plan`, `certops restore certificate`

## Steps & Verification

1. **Implement duplicate detection & dependency audit**
   - Classify identical, same-subject, same-SAN, same-public-key, and wildcard-overlapping certificates.
   - Record user exclusions as explicit assumptions, never as verified absence of dependencies.
   - Verify: unit tests against 101-cert fixture identify 89 candidates and block removal of referenced/protected certs.
2. **Implement win-acme PFX cache recovery & encrypted backup**
   - Correlate `ProgramData\win-acme\...\Certificates\` PFX files with renewal definitions.
   - Prompt/obtain PFX password securely (never persist in SQLite or logs), load into memory, verify leaf fingerprint + private key sign/verify, write independent encrypted backup, and verify by reopening + SHA-256 check.
   - Verify: test scenarios for non-exportable key, wrong PFX password (`CLEAN-004`), and missing recovery file (88 recoverable, 1 excluded).
3. **Implement guarded `RemoveCertificate` & `RestoreCertificate`**
   - Enforce all 6 removal preconditions in TDD Section 14.2.
   - Verify: Windows VM test removes an unreferenced recoverable cert and restores it from backup.

## Acceptance Criteria
- Redundant certificates can be removed only after verified encrypted backup, complete dependency audit, and explicit user approval.
