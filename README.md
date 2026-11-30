<div align="center">
  <img src="assets/certops-logo.png" alt="CertOps Logo" width="128" />
  <h1>CertOps</h1>
  <p><strong>Certificate Monitoring, Root-Cause Diagnosis, and Safe Recovery for Windows Server / IIS &amp; Linux</strong></p>
</div>

---

Most certificate tools only check expiration dates. When HTTPS breaks in production, however, the problem is rarely that simple:

- A valid certificate can be **stored on disk**, yet **unbound** in HTTP.sys.
- An endpoint can **pass on `127.0.0.1`**, yet **serve an expired certificate externally** because a higher-priority exact-IP HTTP.sys binding shadows a valid SNI binding.
- Renewing or reissuing certificates blindly can hit **CA rate limits** or leave production broken, while updating a binding without care can **silently reset TLS policy flags** (`HTTP/2`, `QUIC`, OCSP stapling, revocation settings).

**CertOps** solves this by inspecting the entire certificate lifecycle across six independent stages:

> **Issued** → **Stored** → **Usable** *(accessible private key)* → **Bound** *(HTTP.sys / IIS)* → **Served** *(on the wire per IP & SNI)* → **Trusted** *(by real clients)*

Instead of guessing or regenerating certificates, CertOps correlates Windows certificate stores, native `httpapi.dll` bindings, IIS `applicationHost.config`, `win-acme` renewals, and multi-interface TLS probes into **deterministic root-cause explanations**—and gates every production change behind an **approval-required, policy-preserving remediation plan**.

---

## Screenshots

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>1. Executive Dashboard</strong><br />
      <sub>KPI cards, collector health, primary incident, and probe highlights.</sub><br /><br />
      <img src="assets/screenshots/01-dashboard.png" alt="CertOps Dashboard" width="100%" />
    </td>
    <td width="50%" valign="top">
      <strong>2. Certificate Inventory &amp; Inspector</strong><br />
      <sub>Prioritizes server-store &amp; expired certs with live SHA-1/SHA-256 &amp; SAN details.</sub><br /><br />
      <img src="assets/screenshots/02-certificates.png" alt="CertOps Certificates" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>3. Interface-Specific TLS Probes</strong><br />
      <sub>Exposes loopback vs. external IP discrepancies and exact <code>x509</code> errors.</sub><br /><br />
      <img src="assets/screenshots/03-endpoints.png" alt="CertOps Endpoints" width="100%" />
    </td>
    <td width="50%" valign="top">
      <strong>4. Safe Remediation Planner</strong><br />
      <sub>SAN-verified, policy-preserving plans gated by <code>a</code> &rarr; <code>y</code> confirmation.</sub><br /><br />
      <img src="assets/screenshots/04-remediation.png" alt="CertOps Remediation" width="100%" />
    </td>
  </tr>
</table>

---

## Quick Start

### Interactive TUI (Windows & Linux)
Launching `certops.exe` (or `certops`) with no arguments opens the interactive console immediately and runs local discovery + parallel TLS probes in the background:

```powershell
.\certops.exe
```

To explore an offline incident fixture (great for testing on Linux or reviewing an outage):

```bash
./certops tui --fixture testdata/incidents/expired-shared-binding/snapshot.json
```

### TUI Keybindings

| Key | Action |
| :--- | :--- |
| `j` / `k` (or `↑` / `↓`) | Move selection |
| `h` / `l` / `Tab` / `Shift+Tab` | Switch console tab |
| `/` | Filter current table (`Esc` to clear) |
| `Enter` | Toggle detail inspector pane |
| `r` | Rescan local inventory and re-probe endpoints |
| `g` | Ad-hoc probe (`<host> [--connect ip[:port]] [--no-sni] [--tls 1.2\|1.3]`) |
| `e` | Export diagnosis report (`certops-report-<timestamp>.txt`) |
| `a` | Approve & apply selected `[PLAN]` on `Remediation` (`y`/`n` confirmation) |
| `u` | Roll back selected execution on `History` (`y`/`n` confirmation) |
| `c` / `b` | Create (`c`) or verify (`b`) encrypted backups on `Backups` |
| `d` / `p` | Jump to `Incidents` / `Remediation` |
| `q` | Quit |

---

## CLI Reference

Every core workflow is also scriptable from the command line:

```bash
# Discovery & Probing
certops scan [--fixture <path>] [--probe] [--save] [--json]
certops probe <hostname> [--connect <ip[:port]>] [--no-sni] [--tls-version 1.2|1.3] [--json]
certops probe import <file-or-dash> [--snapshot <id>]
certops-probe run <hostname>... [--ip <addr>] [--no-sni] [--tls12] [--tls13]

# Deterministic Diagnosis
certops diagnose <hostname> [--fixture <path>] [--snapshot <id>] [--json]

# Safe Remediation (approval-gated)
certops plan repair [incident-id] [--fixture <path>]
certops apply <plan-id> --approve
certops rollback <execution-id> [--force-expired]

# Cleanup, Encrypted Backups & Win-acme Lifecycle
certops cleanup audit [--fixture <path>]
certops backup create --sha256 <hash> --in <file.pfx> --out <backup.enc>
certops backup verify [--passphrase <pass>]
certops renewal overlaps [--fixture <path>]
certops deploy from-renewal --old-thumbprint <old> --new-thumbprint <new> --store WebHosting --policy production-wildcard

# Continuous Monitoring & Storage
certops monitor [--listen 127.0.0.1:9108]
certops init-db
certops version
```

---

## Safety Model

* **Read-only by default** with respect to Windows configuration (`configs/certops.example.yaml` sets `remediation.mode: approval_required`). Setting `remediation.mode: read_only` blocks all `apply`/`rollback` mutations in both CLI and TUI.
* **Stale-plan & policy-drift protection:** `certops apply` acquires an exclusive lockfile, re-reads live HTTP.sys state before mutating, preserves TLS policy flags (`HTTP/2`, `QUIC`, `OCSP`, revocation), and refuses blind rollback to an already-expired certificate.
* **Zero secret persistence:** Private keys, PFX passphrases, and API tokens are never stored in SQLite or printed in structured logs (`[REDACTED]`).

---

## Building & Testing

```bash
make test           # Run all Linux unit, probe, and incident-replay tests (-race)
make check-windows  # Vet & cross-compile all //go:build windows packages on Linux
make build          # Build Linux binaries in bin/
make build-windows  # Build Windows amd64 binaries (with embedded icon) in bin/
make test-fuzz      # Run short fuzz smoke checks on IIS/netsh/win-acme parsers
```

---

## Documentation

* [Architecture Overview](docs/architecture.md)
* [Testing Strategy (Linux Dev → Windows Target)](docs/testing-strategy.md)
* [Threat Model](docs/threat-model.md)
* [Remediation Safety Guarantees](docs/remediation-safety.md)
* [Implementation Plan](docs/plan/README.md)
