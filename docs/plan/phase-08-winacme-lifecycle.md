# Phase 08 — Win-acme Lifecycle Integration

**Priority:** P1| **Prerequisites:** [Phase 04](phase-04-diagnosis-graph.md), [Phase 06](phase-06-remediation.md)

## Goal
Integrate win-acme renewal management: effective hostname overlap detection, interactive issuance wizard, and policy-governed post-renewal deployment hook (`certops deploy from-renewal`).

## Deliverables
- `internal/providers/winacme/` & `internal/providers/manual/` implementing `CertificateProvider`
- `internal/collectors/winacme/` enhanced with effective hostname set expansion
- Interactive issuance wizard (CA, domain coverage, validation method check e.g. DNS-01 for wildcards, key type, store, policy)
- Standing deployment policy evaluator for `certops deploy from-renewal`
- CLI commands: `certops renewal list/audit/overlaps/plan/status`, `certops deploy from-renewal`

## Steps & Verification

1. **Implement effective-hostname renewal overlap detector**
   - Expand IIS site filters, regexes, and domain lists into concrete hostname sets and detect overlaps (`ACME-005`) without auto-canceling intentional splits.
   - Verify: fixture test with 5 overlapping renewals produces accurate overlap report.
2. **Implement issuance wizard & validation guards**
   - Block wildcard requests configured with `HTTP-01` (`ACME-002`), warn on manual DNS (`ACME-003`), and check CA rate-limit history (`ACME-008`).
   - Verify: unit tests reject invalid wildcard + HTTP-01 plans.
3. **Implement `certops deploy from-renewal` hook**
   - Accept `--old-thumbprint`, `--new-thumbprint`, `--store`, `--policy`.
   - Enforce pre-approved standing policy (allowed domains, resource types, preserved TLS properties) and run external TLS verification (`ACME-007`).
   - Verify: end-to-end lab test triggers win-acme renewal -> `certops deploy from-renewal` -> external probe confirms new cert served.

## Acceptance Criteria
- Renewal-to-deployment pipeline works end to end under explicit standing authorization policies.
