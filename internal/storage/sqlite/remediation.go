package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

// ExecutionRecord represents a persisted operation journal entry.
type ExecutionRecord struct {
	ID          string `json:"id"`
	PlanID      string `json:"plan_id"`
	OperationID string `json:"operation_id"`
	State       string `json:"state"`
	StartedAt   string `json:"started_at"`
	FinishedAt  string `json:"finished_at,omitempty"`
	Error       string `json:"error,omitempty"`
}

// SavePlan stores a RemediationPlan in SQLite.
func (s *Store) SavePlan(ctx context.Context, plan domain.RemediationPlan) error {
	raw, err := json.Marshal(plan)
	if err != nil {
		return fmt.Errorf("marshal plan: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO plans (id, incident_id, snapshot_hash, created_at, expires_at, raw_json) VALUES (?, ?, ?, ?, ?, ?)`,
		plan.ID, plan.IncidentID, plan.SnapshotHash,
		plan.CreatedAt.UTC().Format(time.RFC3339),
		plan.ExpiresAt.UTC().Format(time.RFC3339),
		string(raw),
	)
	return err
}

// LoadPlan retrieves a RemediationPlan by ID.
func (s *Store) LoadPlan(ctx context.Context, id string) (domain.RemediationPlan, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT raw_json FROM plans WHERE id = ?`, id).Scan(&raw)
	if err != nil {
		return domain.RemediationPlan{}, fmt.Errorf("load plan %q: %w", id, err)
	}
	var plan domain.RemediationPlan
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		return domain.RemediationPlan{}, fmt.Errorf("unmarshal plan %q: %w", id, err)
	}
	return plan, nil
}

// RecordApproval stores an explicit user authorization for a plan.
func (s *Store) RecordApproval(ctx context.Context, id, planID, approvedBy string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO approvals (id, plan_id, approved_by, approved_at) VALUES (?, ?, ?, ?)`,
		id, planID, approvedBy, at.UTC().Format(time.RFC3339),
	)
	return err
}

// HasApproval reports whether planID has an explicit approval record.
func (s *Store) HasApproval(ctx context.Context, planID string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals WHERE plan_id = ?`, planID).Scan(&count)
	return count > 0, err
}

// UpsertExecution writes or updates an execution journal record before/after each state transition.
func (s *Store) UpsertExecution(ctx context.Context, rec ExecutionRecord) error {
	raw, _ := json.Marshal(rec)
	_, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO executions (id, plan_id, operation_id, state, started_at, finished_at, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.PlanID, rec.OperationID, rec.State, rec.StartedAt, rec.FinishedAt, string(raw),
	)
	return err
}

// LoadExecution retrieves an ExecutionRecord by ID.
func (s *Store) LoadExecution(ctx context.Context, id string) (ExecutionRecord, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT raw_json FROM executions WHERE id = ?`, id).Scan(&raw)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("load execution %q: %w", id, err)
	}
	var rec ExecutionRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return ExecutionRecord{}, fmt.Errorf("unmarshal execution %q: %w", id, err)
	}
	return rec, nil
}

// ListExecutions returns recent execution records ordered newest first.
func (s *Store) ListExecutions(ctx context.Context, limit int) ([]ExecutionRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT raw_json FROM executions ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ExecutionRecord
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var rec ExecutionRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ListUnfinishedExecutions returns execution records that did not reach COMMIT or ROLLED_BACK (for crash recovery).
func (s *Store) ListUnfinishedExecutions(ctx context.Context) ([]ExecutionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT raw_json FROM executions WHERE state NOT IN ('COMMIT', 'ROLLED_BACK') ORDER BY started_at ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ExecutionRecord
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var rec ExecutionRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
