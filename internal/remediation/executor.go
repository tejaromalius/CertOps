package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/security"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

// Runner orchestrates the approval-gated, journaled execution state machine.
type Runner struct {
	Store    *sqlite.Store
	DBPath   string
	Executor OperationExecutor
}

// ExecutePlan runs PLAN -> VALIDATE -> APPROVE -> BACKUP -> APPLY -> VERIFY -> COMMIT.
func (r *Runner) ExecutePlan(ctx context.Context, plan domain.RemediationPlan, now time.Time) (string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.After(plan.ExpiresAt) {
		return "", errors.New("plan expired; regenerate plan against current live state")
	}

	approved, err := r.Store.HasApproval(ctx, plan.ID)
	if err != nil {
		return "", fmt.Errorf("check approval: %w", err)
	}
	if !approved {
		return "", fmt.Errorf("plan %q has no explicit approval record", plan.ID)
	}

	lock, err := security.AcquireLock(r.DBPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = lock.Release() }()

	execID := uuid.NewString()
	for _, op := range plan.Operations {
		rec := sqlite.ExecutionRecord{
			ID:          execID,
			PlanID:      plan.ID,
			OperationID: op.ID,
			State:       string(StateValidate),
			StartedAt:   now.UTC().Format(time.RFC3339),
		}
		if err := r.Store.UpsertExecution(ctx, rec); err != nil {
			return execID, err
		}

		// Re-read live state immediately before applying to detect configuration drift.
		if err := r.checkNotStale(ctx, op); err != nil {
			rec.State = string(StateFailed)
			rec.Error = err.Error()
			rec.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			_ = r.Store.UpsertExecution(ctx, rec)
			return execID, err
		}

		if err := r.Executor.Validate(ctx, op); err != nil {
			rec.State = string(StateFailed)
			rec.Error = err.Error()
			rec.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			_ = r.Store.UpsertExecution(ctx, rec)
			return execID, fmt.Errorf("validate %s: %w", op.ID, err)
		}

		rec.State = string(StateBackup)
		if err := r.Store.UpsertExecution(ctx, rec); err != nil {
			return execID, err
		}

		rec.State = string(StateApply)
		if err := r.Store.UpsertExecution(ctx, rec); err != nil {
			return execID, err
		}
		if _, err := r.Executor.Apply(ctx, op); err != nil {
			rec.State = string(StateFailed)
			rec.Error = err.Error()
			rec.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			_ = r.Store.UpsertExecution(ctx, rec)
			return execID, fmt.Errorf("apply %s: %w", op.ID, err)
		}

		rec.State = string(StateVerify)
		if err := r.Store.UpsertExecution(ctx, rec); err != nil {
			return execID, err
		}
		vRes, err := r.Executor.Verify(ctx, op)
		if err != nil || !vRes.OK || vRes.PolicyDrift {
			rbErr := r.evaluateAndRollback(ctx, op, now)
			if rbErr != nil {
				rec.State = string(StateFailed)
				rec.Error = fmt.Sprintf("verify failed (%v, drift=%v); rollback blocked: %v", err, vRes.PolicyDrift, rbErr)
			} else {
				rec.State = string(StateRolledBack)
				rec.Error = fmt.Sprintf("verify failed (drift=%v); rolled back", vRes.PolicyDrift)
			}
			rec.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			_ = r.Store.UpsertExecution(ctx, rec)
			return execID, errors.New(rec.Error)
		}

		rec.State = string(StateCommit)
		rec.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		if err := r.Store.UpsertExecution(ctx, rec); err != nil {
			return execID, err
		}
	}

	return execID, nil
}

func (r *Runner) checkNotStale(ctx context.Context, op domain.Operation) error {
	if op.Kind != domain.OpUpdateBinding {
		return nil
	}
	var expectedBefore BindingMutationState
	if err := json.Unmarshal(op.BeforeState, &expectedBefore); err != nil {
		return fmt.Errorf("decode before_state: %w", err)
	}
	live, err := r.Executor.ReadLiveBinding(ctx, op.ResourceID)
	if err != nil {
		return fmt.Errorf("read live binding %q: %w", op.ResourceID, err)
	}
	if !strings.EqualFold(live.CertSHA1, expectedBefore.CertSHA1) || live.Policy != expectedBefore.Policy {
		return fmt.Errorf("stale plan: live binding %q changed since plan creation (expected cert=%s, live=%s)",
			op.ResourceID, expectedBefore.CertSHA1, live.CertSHA1)
	}
	return nil
}

func (r *Runner) evaluateAndRollback(ctx context.Context, op domain.Operation, now time.Time) error {
	if op.Kind == domain.OpUpdateBinding {
		var before BindingMutationState
		if err := json.Unmarshal(op.BeforeState, &before); err == nil && before.CertNotAfter != "" {
			if notAfter, err := time.Parse(time.RFC3339, before.CertNotAfter); err == nil && now.After(notAfter) {
				return fmt.Errorf("previous certificate %s is already expired (%s); refusing automatic rollback to known broken state", before.CertSHA1, before.CertNotAfter)
			}
		}
	}
	return r.Executor.Rollback(ctx, op)
}
