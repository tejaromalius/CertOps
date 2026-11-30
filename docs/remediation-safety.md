# CertOps Remediation Safety Guarantees

1. **Read-Only Default:** `certops` never mutates configuration during `scan`, `probe`, `diagnose`, or `tui`.
2. **Pre-Apply Verification:**
   * Acquires an exclusive cross-process lockfile (`<db>.lock`).
   * Verifies an explicit `approvals` record exists for the `plan_id`.
   * Re-reads live HTTP.sys state and aborts (`stale plan`) if `CertSHA1` or `TLSPolicy` drifted since planning.
3. **Policy Preservation:** `RepairBinding` uses `HttpUpdateServiceConfiguration` in-place, preserving `HTTP/2`, `QUIC`, `OCSP`, and revocation flags (`BIND-008` guard).
4. **Safe Rollback:** Unexpected post-apply drift triggers rollback evaluation, but refuses automatic rollback if the previous certificate is already expired.
5. **Crash Recovery:** Every state transition (`VALIDATE -> BACKUP -> APPLY -> VERIFY -> COMMIT`) is journaled to SQLite `executions` before execution.
