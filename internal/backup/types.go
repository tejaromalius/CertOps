// Package backup implements dependency-aware cleanup auditing, PFX cache recovery, and encrypted backups.
package backup

import "time"

// BackupManifest records metadata and integrity hash for an encrypted certificate backup.
type BackupManifest struct {
	ID           string    `json:"id"`
	CertSHA256   string    `json:"cert_sha256"`
	CertSHA1     string    `json:"cert_sha1"`
	BackupPath   string    `json:"backup_path"`
	BackupSHA256 string    `json:"backup_sha256"`
	Verified     bool      `json:"verified"`
	CreatedAt    time.Time `json:"created_at"`
}

// CleanupDecision classifies a certificate's removal eligibility.
type CleanupDecision string

const (
	DecisionRetain         CleanupDecision = "retain"
	DecisionInvestigate    CleanupDecision = "investigate"
	DecisionRemovalReady   CleanupDecision = "removal_candidate"
	DecisionProtected      CleanupDecision = "protected"
)

// CleanupCandidate holds the full dependency and recovery assessment for one certificate.
type CleanupCandidate struct {
	SHA256         string          `json:"sha256"`
	SHA1Thumbprint string          `json:"sha1_thumbprint"`
	Subject        string          `json:"subject"`
	Stores         []string        `json:"stores"`
	Decision       CleanupDecision `json:"decision"`
	Reason         string          `json:"reason"`
	HasBackup      bool            `json:"has_backup"`
	BindingRefs    int             `json:"binding_refs"`
}

// CleanupAuditResult summarizes an inventory-wide cleanup audit.
type CleanupAuditResult struct {
	TotalCertificates int                `json:"total_certificates"`
	ProtectedCount    int                `json:"protected_count"`
	ReferencedCount   int                `json:"referenced_count"`
	RecoverableCount  int                `json:"recoverable_count"`
	InvestigateCount  int                `json:"investigate_count"`
	Candidates        []CleanupCandidate `json:"candidates"`
}
