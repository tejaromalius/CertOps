package sqlite

import (
	"context"
	"time"
)

// BackupRecord mirrors a persisted backup manifest row.
type BackupRecord struct {
	ID           string
	CertSHA256   string
	BackupPath   string
	BackupSHA256 string
	Verified     bool
	CreatedAt    time.Time
}

// SaveBackup inserts or updates a backup manifest record.
func (s *Store) SaveBackup(ctx context.Context, b BackupRecord) error {
	v := 0
	if b.Verified {
		v = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO backups (id, cert_sha256, backup_path, backup_sha256, verified, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		b.ID, b.CertSHA256, b.BackupPath, b.BackupSHA256, v, b.CreatedAt.UTC().Format(time.RFC3339),
	)
	return err
}

// ListBackups returns all stored backup manifest records.
func (s *Store) ListBackups(ctx context.Context) ([]BackupRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, cert_sha256, backup_path, backup_sha256, verified, created_at FROM backups ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []BackupRecord
	for rows.Next() {
		var r BackupRecord
		var v int
		var ts string
		if err := rows.Scan(&r.ID, &r.CertSHA256, &r.BackupPath, &r.BackupSHA256, &v, &ts); err != nil {
			return nil, err
		}
		r.Verified = v == 1
		r.CreatedAt, _ = time.Parse(time.RFC3339, ts)
		out = append(out, r)
	}
	return out, rows.Err()
}
