# CertOps Threat Model

## Trust Boundaries
1. **Unprivileged Observation vs. Privileged Mutation:** `certops-probe` and `certops diagnose`/`tui` operate read-only; only `certops apply` mutates Windows HTTP.sys/IIS state.
2. **Untrusted Network & Log Inputs:** Certificate subjects, SANs, HTTP responses, `applicationHost.config`, and `win-acme` logs are treated as untrusted data. No shell commands are ever constructed from diagnostic text.
3. **Secret Material:** Private keys, PFX passwords, and API credentials are never persisted in SQLite or emitted in `log/slog` output (`[REDACTED]`).

## Mitigations
* Allowlisted, typed `OperationKind` structs (`internal/remediation/types.go`).
* Explicit approval records (`approvals` table) and `ExpiresAt` plan bounds.
* AES-256-GCM + PBKDF2-SHA256 encrypted backups verified by disk reopen before cleanup.
