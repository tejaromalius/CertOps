//go:build !windows

package remediation

import (
	"context"
	"errors"

	"github.com/cyberhub/certops/internal/domain"
)

// WindowsExecutor is a non-Windows stub; real HTTP.sys mutations require Windows.
type WindowsExecutor struct{}

func (WindowsExecutor) ReadLiveBinding(_ context.Context, _ string) (BindingMutationState, error) {
	return BindingMutationState{}, errors.New("WindowsExecutor requires Windows")
}

func (WindowsExecutor) Validate(_ context.Context, _ domain.Operation) error {
	return errors.New("WindowsExecutor requires Windows")
}

func (WindowsExecutor) Apply(_ context.Context, _ domain.Operation) (ExecutionResult, error) {
	return ExecutionResult{}, errors.New("WindowsExecutor requires Windows")
}

func (WindowsExecutor) Verify(_ context.Context, _ domain.Operation) (VerificationResult, error) {
	return VerificationResult{}, errors.New("WindowsExecutor requires Windows")
}

func (WindowsExecutor) Rollback(_ context.Context, _ domain.Operation) error {
	return errors.New("WindowsExecutor requires Windows")
}
