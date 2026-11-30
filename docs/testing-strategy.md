# Testing Strategy (Linux Development → Windows Target)

Because primary development runs on **Linux** while the target agent runs on **Windows Server / IIS**, the test suite is split into four layers so ~90% of logic is verified locally on Linux and the remaining Win32/IIS surface is cross-compiled on Linux and executed in Windows CI or a Windows Server lab VM.

---

## 1. Platform Isolation Rule

* **OS-agnostic packages** (`domain`, `graph`, `diagnose`, `probe`, `remediation` planner/journal/rollback, `storage`, `monitoring`, `cli`, `tui`) must **never** import `golang.org/x/sys/windows` or use `//go:build windows`.
* **Pure parsers stay OS-agnostic:** XML parsing of `applicationHost.config`, JSON parsing of `win-acme` renewal/order files, and `netsh`/binding text parsers live in regular `.go` files so they are unit-, golden-, and fuzz-tested on Linux.
* **Thin Win32 adapters (`//go:build windows`):** Only syscall wrappers (`crypt32.dll`, `httpapi.dll`, `PFXImportCertStore`, named mutex/pipe) sit behind `//go:build windows`, implementing interfaces defined in OS-agnostic packages (`Collector`, `OperationExecutor`, `SecretStore`).

---

## 2. Test Layers & Where They Run

| Layer | Command (on Linux) | Runs On | What It Verifies |
| :--- | :--- | :--- | :--- |
| **1. Unit & Fixture Tests** | `go test ./...` | Linux (local + CI) | Domain models, `modernc.org/sqlite` migrations/WAL, graph impact, all 35 diagnostic rules, precedence model, correlation, planner, journal/rollback state machine (mock `OperationExecutor`), TUI (`teatest`). |
| **2. Local Network / TLS Probe Tests** | `go test ./internal/probe/...` | Linux (local + CI) | Ephemeral `crypto/tls` + `net.Listen` servers on `127.0.0.1`/`::1` and mock `miekg/dns` servers simulating expired certs, wrong SANs, missing intermediates, SNI vs. no-SNI, TLS 1.2/1.3, and HTTP 403 after valid TLS. |
| **3. Golden & Incident-Replay Tests** | `go test ./tests/integration/...` | Linux (local + CI) | Parses sanitized `testdata/` fixtures (`applicationHost.config`, `httpapi` dumps, `win-acme` configs) and replays `testdata/incidents/expired-shared-binding/` end-to-end. |
| **4. Fuzz Tests** | `go test -fuzz=. ./internal/...` | Linux (local + CI) | Malformed X.509/PFX bytes, `applicationHost.config` XML, `win-acme` JSON, Unicode/IDNA hostnames, IPv6 literals, and corrupted logs. |
| **5. Windows Cross-Compile Gate** | `GOOS=windows GOARCH=amd64 go vet ./...` & `GOOS=windows GOARCH=amd64 go test -c ./...` | Linux (local + CI) | Guarantees all `//go:build windows` files, syscalls, and test suites compile cleanly from Linux on every commit. |
| **6. Windows API Smoke Tests** | `go test -tags=windows_api ./...` | GitHub Actions `windows-latest` | Real `CertOpenStore`, `CertEnumCertificatesInStore`, `CryptAcquireCertificatePrivateKey`, `PFXImportCertStore` (using ephemeral test certs in `CurrentUser\My`), and `HttpInitialize`/`HttpQueryServiceConfiguration`. |
| **7. IIS / HTTP.sys Lab Integration** | Cross-compile `.test.exe` on Linux → run on Windows Server VM | Dedicated Windows Server VM | Real `HttpUpdateServiceConfiguration` in-place updates, TLS policy flag preservation (`HTTP/2`, `QUIC`, OCSP), `applicationHost.config` coupling, W3SVC/WAS reload survival, and external probe verification from Linux. |

---

## 3. Running Windows Integration Tests from Linux

To test Windows-only code without developing inside Windows:

1. **Cross-compile the integration test binary on Linux:**
   ```bash
   GOOS=windows GOARCH=amd64 go test -c -tags=integration ./tests/windows -o bin/windows-integration.test.exe
   ```
2. **Copy and execute on the Windows Server lab VM** (via SSH or WinRM):
   ```powershell
   .\windows-integration.test.exe -test.v
   ```
3. **External probe verification:** Run `certops-probe` directly from the Linux dev machine against the Windows VM's public/lab IP to verify real network TLS behavior (`127.0.0.1` vs. external interface).

---

## 4. `Makefile` Targets (Planned for Phase 01)

* `make test` — Runs `go test -race ./...` on Linux (unit, probe, golden, incident replay).
* `make check-windows` — Runs `GOOS=windows GOARCH=amd64 go vet ./...` and compiles Windows test binaries to catch `//go:build windows` regressions immediately on Linux.
* `make test-fuzz` — Runs short-duration fuzz smoke checks on parsers.
* `make build-windows-tests` — Produces `.test.exe` binaries for the Windows Server lab VM.
