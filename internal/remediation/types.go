// Package remediation implements safe, journaled, approval-gated configuration changes.
package remediation

import (
	"context"
	"net/netip"

	"github.com/cyberhub/certops/internal/domain"
)

// ExecutionState tracks an operation through the safety state machine.
type ExecutionState string

const (
	StatePlan       ExecutionState = "PLAN"
	StateValidate   ExecutionState = "VALIDATE"
	StatePreview    ExecutionState = "PREVIEW"
	StateApprove    ExecutionState = "APPROVE"
	StateBackup     ExecutionState = "BACKUP"
	StateApply      ExecutionState = "APPLY"
	StateVerify     ExecutionState = "VERIFY"
	StateCommit     ExecutionState = "COMMIT"
	StateRolledBack ExecutionState = "ROLLED_BACK"
	StateFailed     ExecutionState = "FAILED"
)

// BindingMutationState is the strongly-typed BeforeState/DesiredState for OpUpdateBinding and OpRestoreBinding.
type BindingMutationState struct {
	BindingID    string             `json:"binding_id"`
	Kind         domain.BindingKind `json:"kind"`
	IPAddress    netip.Addr         `json:"ip_address,omitempty"`
	Port         uint16             `json:"port"`
	Hostname     string             `json:"hostname,omitempty"`
	CertSHA1     string             `json:"cert_sha1"`
	CertStore    string             `json:"cert_store"`
	Policy       domain.TLSPolicy   `json:"policy"`
	UpdateIIS    bool               `json:"update_iis,omitempty"`
	IISSiteID    int                `json:"iis_site_id,omitempty"`
	CertNotAfter string             `json:"cert_not_after,omitempty"`
}

// ExecutionResult captures the outcome of applying a single Operation.
type ExecutionResult struct {
	Applied   bool   `json:"applied"`
	Message   string `json:"message"`
	LiveState []byte `json:"live_state,omitempty"`
}

// VerificationResult captures post-apply live state and TLS policy checks.
type VerificationResult struct {
	OK            bool     `json:"ok"`
	PolicyDrift   bool     `json:"policy_drift"`
	Discrepancies []string `json:"discrepancies,omitempty"`
}

// OperationExecutor executes typed, allowlisted operations against a host (or test double).
type OperationExecutor interface {
	ReadLiveBinding(ctx context.Context, bindingID string) (BindingMutationState, error)
	Validate(ctx context.Context, op domain.Operation) error
	Apply(ctx context.Context, op domain.Operation) (ExecutionResult, error)
	Verify(ctx context.Context, op domain.Operation) (VerificationResult, error)
	Rollback(ctx context.Context, op domain.Operation) error
}
