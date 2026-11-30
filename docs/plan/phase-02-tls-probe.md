# Phase 02 — TLS Probe Engine

**Priority:** P0| **Prerequisites:** [Phase 01](phase-01-foundation.md)

## Goal
Build the cross-platform DNS, TCP, TLS, and HTTP probing engine (`internal/probe/` and `cmd/certops-probe`) capable of strict vs. diagnostic handshakes, interface-specific matrix probing, and trust-profile verification.

## Deliverables
- `internal/probe/dns.go` (A, AAAA, CNAME resolution via `miekg/dns` + `net`)
- `internal/probe/tcp.go` (explicit IP:port dialer with timeout)
- `internal/probe/tls.go` (strict mode, diagnostic `InsecureSkipVerify` + independent `x509.Verify`, SNI vs. no-SNI, TLS 1.2 vs. 1.3)
- `internal/probe/http.go` (HTTP status probe separated from TLS status)
- `internal/probe/matrix.go` (hostname × destination IP matrix)
- `internal/probe/trustprofiles.go` (versioned root bundles: Modern Linux, Windows, Android API profiles, custom roots)
- CLI commands: `certops probe <host>`, `certops-probe` JSON output & `serve` endpoint

## Steps & Verification

1. **Implement DNS & TCP probers**
   - Resolve A/AAAA/CNAME records and dial explicit destination IPs without altering the target hostname.
   - Verify: unit tests against local listener and mock DNS server.
2. **Implement dual-mode TLS prober**
   - Strict mode: standard `crypto/tls` verification.
   - Diagnostic mode: capture wire `PeerCertificates` (SHA-256 fingerprints), then run independent `x509.Verify` per trust profile. Never send credentials/app data in diagnostic mode.
   - Verify: tests against synthetic expired, wrong-SAN, missing-intermediate, and valid TLS test servers.
3. **Implement interface matrix & HTTP separation**
   - Probe all combinations of `(hostname, destinationIP, SNI/no-SNI, IPv4/IPv6, TLS 1.2/1.3)` and retain origin/destination metadata on every `TLSObservation`.
   - Perform HTTP HEAD/GET only after TLS succeeds to separate TLS errors from HTTP 403/500 (`TLS-003`).
   - Verify: matrix test confirms a passing `127.0.0.1` probe never overwrites a failing `203.0.113.10` probe.
4. **Implement `certops-probe` ingestion contract**
   - Support JSON stdout (`certops-probe run --target ...`) and `certops probe import -` for P0, plus authenticated HTTPS endpoint (`certops-probe serve`).
   - Verify: end-to-end test piping `certops-probe` JSON into `certops` SQLite storage.

## Acceptance Criteria
- Explains externally observable TLS failures (expired, SAN mismatch, missing intermediate, protocol mismatch, HTTP-only error).
- `TLSObservation` records preserve network origin, destination IP, SNI, and trust profile.
