# CertOps Implementation Plan

Master multi-step implementation plan See [testing-strategy.md](../testing-strategy.md) for how Linux-first development and Windows target testing are split.

## Release Strategy: P0 vs. P1

| Release | Scope | Phases |
| :--- | :--- | :--- |
| **P0 (MVP — Read-Only Diagnosis)** | Diagnose the historical outage end-to-end (`certops diagnose <hostname>`) | Phases 1–4 |
| **P0 (Production-Capable)** | Interactive TUI + safe, journaled single-binding repair | Phases 5–6 |
| **P1 (Full Lifecycle Platform)** | Duplicate cleanup, PFX recovery, win-acme hooks, continuous monitoring, hardening | Phases 7–10 |

## Phase Dependency Flow

```mermaid
flowchart LR
    P1[Phase 1: Foundation] --> P2[Phase 2: TLS Probe]
    P1 --> P3[Phase 3: Windows Discovery]
    P2 --> P4[Phase 4: Diagnosis & Graph]
    P3 --> P4
    P4 --> P5[Phase 5: Interactive TUI]
    P4 --> P6[Phase 6: Safe Remediation]
    P3 --> P7[Phase 7: Cleanup & Recovery]
    P6 --> P7
    P4 --> P8[Phase 8: Win-acme Lifecycle]
    P6 --> P8
    P2 --> P9[Phase 9: Continuous Monitoring]
    P4 --> P9
    P6 --> P10[Phase 10: Production Hardening]
    P7 --> P10
    P8 --> P10
    P9 --> P10
```

## Phases

| Phase | Priority | Plan File |
| :--- | :--- | :--- |
| 01. Foundation | P0 | [phase-01-foundation.md](phase-01-foundation.md) |
| 02. TLS Probe Engine | P0 | [phase-02-tls-probe.md](phase-02-tls-probe.md) |
| 03. Windows Discovery | P0 | [phase-03-windows-discovery.md](phase-03-windows-discovery.md) |
| 04. Diagnosis & Dependency Graph | P0 | [phase-04-diagnosis-graph.md](phase-04-diagnosis-graph.md) |
| 05. Interactive TUI | P0 | [phase-05-tui.md](phase-05-tui.md) |
| 06. Safe Remediation | P0 | [phase-06-remediation.md](phase-06-remediation.md) |
| 07. Cleanup & Recovery | P1 | [phase-07-cleanup-recovery.md](phase-07-cleanup-recovery.md) |
| 08. Win-acme Lifecycle | P1 | [phase-08-winacme-lifecycle.md](phase-08-winacme-lifecycle.md) |
| 09. Continuous Monitoring | P1 | [phase-09-monitoring.md](phase-09-monitoring.md) |
| 10. Production Hardening | P1 | [phase-10-hardening.md](phase-10-hardening.md) |
