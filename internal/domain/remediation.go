package domain

import (
	"encoding/json"
	"time"
)

// Renewal describes a certificate renewal definition (e.g., win-acme).
type Renewal struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Provider         string    `json:"provider"`
	Enabled          bool      `json:"enabled"`
	SourcePlugin     string    `json:"source_plugin"`
	ValidationPlugin string    `json:"validation_plugin"`
	StorePlugin      string    `json:"store_plugin"`
	InstallPlugin    string    `json:"install_plugin"`
	Hostnames        []string  `json:"hostnames,omitempty"`
	NextDue          time.Time `json:"next_due,omitempty"`
	LastSuccess      time.Time `json:"last_success,omitempty"`
	LastError        string    `json:"last_error,omitempty"`
}

// OperationKind enumerates the allowlisted mutating operations.
type OperationKind string

const (
	OpUpdateBinding      OperationKind = "update_binding"
	OpRestoreBinding     OperationKind = "restore_binding"
	OpImportCertificate  OperationKind = "import_certificate"
	OpRemoveCertificate  OperationKind = "remove_certificate"
	OpExportCertificate  OperationKind = "export_certificate"
	OpRestoreCertificate OperationKind = "restore_certificate"
	OpUpdateRenewal      OperationKind = "update_renewal"
	OpCancelRenewal      OperationKind = "cancel_renewal"
	OpEnableTask         OperationKind = "enable_task"
)

// Operation is a single typed, allowlisted configuration change.
type Operation struct {
	ID           string          `json:"id"`
	Kind         OperationKind   `json:"kind"`
	ResourceID   string          `json:"resource_id"`
	BeforeState  json.RawMessage `json:"before_state"`
	DesiredState json.RawMessage `json:"desired_state"`
	Risk         string          `json:"risk"`
}

// RemediationPlan groups validated operations awaiting approval and execution.
type RemediationPlan struct {
	ID            string      `json:"id"`
	IncidentID    string      `json:"incident_id"`
	SnapshotHash  string      `json:"snapshot_hash"`
	CreatedAt     time.Time   `json:"created_at"`
	ExpiresAt     time.Time   `json:"expires_at"`
	Operations    []Operation `json:"operations"`
	RequiresAdmin bool        `json:"requires_admin"`
}
