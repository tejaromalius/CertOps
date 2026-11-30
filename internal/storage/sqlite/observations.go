package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

// SaveObservations persists a batch of TLSObservation records linked to a snapshot (or "standalone").
func (s *Store) SaveObservations(ctx context.Context, snapshotID string, obsList []domain.TLSObservation) error {
	if snapshotID == "" {
		snapshotID = "standalone"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO observations (
			snapshot_id, probe_id, timestamp, origin, hostname,
			destination_ip, port, sni, leaf_fingerprint, validation_ok, raw_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("prepare insert observation: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, obs := range obsList {
		raw, err := json.Marshal(obs)
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("marshal observation: %w", err)
		}
		valid := 0
		if obs.ValidationOK {
			valid = 1
		}
		if _, err := stmt.ExecContext(ctx,
			snapshotID,
			obs.ProbeID,
			obs.Timestamp.UTC().Format(time.RFC3339),
			obs.Origin,
			obs.Hostname,
			obs.DestinationIP.String(),
			int(obs.Port),
			obs.SNI,
			obs.LeafFingerprint,
			valid,
			string(raw),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("insert observation: %w", err)
		}
	}
	return tx.Commit()
}

// ListObservations retrieves stored TLSObservation records for a hostname (or all if empty).
func (s *Store) ListObservations(ctx context.Context, hostname string) ([]domain.TLSObservation, error) {
	query := `SELECT raw_json FROM observations`
	var args []any
	if hostname != "" {
		query += ` WHERE hostname = ?`
		args = append(args, hostname)
	}
	query += ` ORDER BY id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query observations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []domain.TLSObservation
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan observation: %w", err)
		}
		var obs domain.TLSObservation
		if err := json.Unmarshal([]byte(raw), &obs); err != nil {
			return nil, fmt.Errorf("unmarshal observation: %w", err)
		}
		out = append(out, obs)
	}
	return out, rows.Err()
}
