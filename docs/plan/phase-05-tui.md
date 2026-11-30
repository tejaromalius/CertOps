# Phase 05 — Interactive Terminal UI

**Priority:** P0| **Prerequisites:** [Phase 04](phase-04-diagnosis-graph.md)

## Goal
Build the Bubble Tea + Lip Gloss interactive terminal console with full read-only inspection parity and remediation preview/approval workflows.

## Deliverables
- `internal/tui/`: Bubble Tea model/update/view architecture, Lip Gloss theme
- 12 screens per TDD Section 17.1: Dashboard, Certificates, Bindings, Endpoints, Topology, Renewals, Incidents, Remediation, Cleanup, Backups, History, Settings
- Vim-style + arrow keybindings (`j/k`, `h/l`, `/`, `Enter`, `Tab`, `r`, `d`, `p`, `a`, `v`, `b`, `Esc`, `q`)
- `certops` default interactive launch command

## Steps & Verification

1. **Implement TUI shell, navigation & search**
   - Tabbed console header with summary counters and keyboard shortcut bar.
   - Live `/` filtering across tables.
   - Verify: `teatest` / Bubble Tea model update tests verify tab switching and Vim navigation.
2. **Implement P0 read-only screens**
   - Dashboard, Certificates (multi-dimension classifications), Bindings (HTTP.sys vs. IIS side-by-side + TLS policy flags), Endpoints (interface matrix), Topology (dependency graph), Incidents (root cause + evidence + unknowns).
   - Verify: load `expired-shared-binding` fixture into TUI and snapshot-test rendered views.
3. **Implement Remediation preview & approval screens**
   - Render interactive alternative selector, exact before/after diffs, risk, prerequisites, and explicit approval confirmation (wiring into Phase 06).
   - Verify: ensure approval cannot be bypassed and no mutations occur from read-only screens.

## Acceptance Criteria
- Operator can inspect certificates, bindings, interface discrepancies, and incidents without running PowerShell commands.
- Every TUI operation has a matching scriptable CLI command.
