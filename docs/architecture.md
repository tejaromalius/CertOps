# CertOps Architecture

## 1. High-Level Components

```mermaid
flowchart LR
    W["Windows Collectors\n(certstore, httpapi, IIS XML, win-acme, netsh)"] --> S[("SQLite WAL\n(modernc.org/sqlite)")]
    P["certops-probe\n(DNS, TCP, Strict/Diagnostic TLS, HTTP)"] --> S
    S --> G["Dependency Graph\n(internal/graph)"]
    G --> D["Deterministic Diagnosis Engine\n(35 rules + precedence + correlation)"]
    D --> TUI["Bubble Tea TUI / Cobra CLI"]
    D --> REM["Remediation Planner & Runner\n(lockfile, journal, HttpUpdateServiceConfiguration)"]
    S --> MON["Monitoring & /metrics\n(Prometheus + Webhook Deduplication)"]
```

## 2. Platform Isolation Boundary

* **OS-agnostic core (`internal/domain`, `graph`, `diagnose`, `probe`, `remediation` planner/runner, `backup` audit/crypto, `monitoring`, `storage`, `tui`, `cli`):** Pure Go, zero Win32 imports, tested natively on Linux with `-race`.
* **Pure parsers (`internal/collectors/windows/iis`, `internal/collectors/network`, `internal/collectors/winacme`):** Parse `applicationHost.config` XML, `netsh` portproxy output, and `win-acme` `.renewal.json` files without OS APIs so they can be unit-, golden-, and fuzz-tested on Linux.
* **Windows adapters (`//go:build windows`):** Thin Win32 syscall wrappers in `internal/collectors/windows/certstore`, `internal/collectors/windows/httpsys`, `internal/remediation/windows_executor.go`, and `internal/backup/pfx_windows.go`, paired with `!windows` stubs and cross-compile vetted on Linux.

## 3. Six-State Certificate Model

CertOps tracks every certificate across six independent stages:
1. **Issued** — CA issued the certificate (e.g., Let's Encrypt / Sectigo).
2. **Stored** — Present in a Windows certificate store (`My`, `WebHosting`, `Root`, `CA`).
3. **Usable** — Accessible matching private key and `ServerAuth` EKU.
4. **Bound** — Referenced by HTTP.sys (`ExactIP`, `SNI`, `CCS`, `Wildcard`) or IIS.
5. **Served** — Presented on the wire during TLS handshakes (verified per destination IP & SNI).
6. **Trusted** — Accepted by the target client `TrustProfile` (validity, SANs, chain).
