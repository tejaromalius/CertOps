# Phase 03 — Windows Discovery

**Priority:** P0| **Prerequisites:** [Phase 01](phase-01-foundation.md)

## Goal
Implement read-only Windows collectors behind `//go:build windows` build tags plus fixture-backed mock collectors for Linux development.

## Deliverables
- `internal/collectors/windows/certstore/` (`CertOpenStore`, `CertEnumCertificatesInStore`, `CryptAcquireCertificatePrivateKey`)
- `internal/collectors/windows/httpsys/` (`httpapi.dll`: `HttpInitialize`, `HttpQueryServiceConfiguration`, `HttpTerminate` for IP, IPv6, wildcard, SNI, CCS, and full TLS policy properties)
- `internal/collectors/windows/iis/` (read-only XML parser for `%windir%\System32\inetsrv\config\applicationHost.config`)
- `internal/collectors/windows/services/`, `scheduledtasks/`, `rdp/`, `ftp/`, `winrm/`
- `internal/collectors/network/` (interfaces, listening sockets, `netsh` portproxy rules)
- `internal/collectors/winacme/` (read-only parser for `ProgramData\win-acme` renewals, orders, logs)
- Fixture-backed `Collector` implementations for non-Windows test runs

## Steps & Verification

1. **Define `Collector` interface & failure semantics**
   - Ensure failed or access-denied collectors record explicit `CollectionStatus` (`ACCESS_DENIED`, `USER_EXCLUDED`, `ERROR`) and never return an empty `SUCCESS`.
   - Verify: unit tests confirm `ACCESS_DENIED` blocks "no dependencies" assumptions.
2. **Implement Windows Certificate Store collector (`//go:build windows`)**
   - Enumerate `LocalMachine\My`, `WebHosting`, `Root`, `CA`, `Remote Desktop`, `TrustedPeople`.
   - Extract SHA-256, SHA-1 thumbprint, SANs, key usage, private key presence/accessibility/exportability.
   - Verify: Windows VM integration test + golden-file tests on Linux.
3. **Implement HTTP.sys native collector (`//go:build windows`)**
   - Marshal `httpapi.dll` structs for Exact IPv4/IPv6, Wildcard, SNI, and CCS records, including all TLS security policy flags (HTTP/2, QUIC, OCSP stapling, TLS 1.2/1.3, revocation flags).
   - Detect OS build capabilities cleanly.
   - Verify: Windows VM test compares collector output against `netsh http show sslcert`.
4. **Implement IIS XML & network/portproxy collectors**
   - Parse `applicationHost.config` independently of HTTP.sys.
   - Discover port-forwarding relationships (e.g., port `10003` -> `localhost:10000`).
   - Verify: golden-file tests on sanitized `applicationHost.config` and `netsh` fixtures.

## Acceptance Criteria
- Reconstructs complete local certificate, HTTP.sys, IIS, and network binding inventory on Windows Server.
- Compiles and passes all collector unit/golden tests on Linux via fixture-backed implementations.
