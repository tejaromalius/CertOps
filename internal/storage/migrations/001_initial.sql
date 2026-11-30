-- Initial CertOps schema (all timestamps stored in UTC RFC3339).

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    sha256 TEXT PRIMARY KEY,
    sha1_thumbprint TEXT NOT NULL,
    subject TEXT NOT NULL,
    friendly_name TEXT,
    issuer TEXT NOT NULL,
    serial_number TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    public_key_algo TEXT NOT NULL,
    public_key_bits INTEGER NOT NULL,
    signature_algo TEXT NOT NULL,
    has_private_key INTEGER NOT NULL,
    key_exportable INTEGER NOT NULL,
    key_status TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificate_locations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_sha256 TEXT NOT NULL,
    host_id TEXT NOT NULL,
    store_name TEXT NOT NULL,
    UNIQUE(cert_sha256, host_id, store_name)
);

CREATE TABLE IF NOT EXISTS bindings (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    ip_address TEXT,
    port INTEGER NOT NULL,
    hostname TEXT,
    cert_sha1 TEXT NOT NULL,
    cert_store TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS websites (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    site_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    state TEXT NOT NULL,
    protocol TEXT NOT NULL,
    address TEXT NOT NULL,
    port INTEGER NOT NULL,
    hostname TEXT,
    cert_sha1 TEXT,
    cert_store TEXT,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    address TEXT,
    port INTEGER NOT NULL,
    is_public INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id TEXT NOT NULL,
    probe_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    origin TEXT NOT NULL,
    hostname TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    sni TEXT,
    leaf_fingerprint TEXT,
    validation_ok INTEGER NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trust_profiles (
    name TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    description TEXT
);

CREATE TABLE IF NOT EXISTS renewals (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    name TEXT NOT NULL,
    provider TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    next_due TEXT,
    last_success TEXT,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    target_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    title TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    snapshot_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS executions (
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    state TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backups (
    id TEXT PRIMARY KEY,
    cert_sha256 TEXT NOT NULL,
    backup_path TEXT NOT NULL,
    backup_sha256 TEXT NOT NULL,
    verified INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    sent_at TEXT NOT NULL,
    summary TEXT NOT NULL
);
