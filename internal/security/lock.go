package security

import (
	"fmt"
	"os"
	"path/filepath"
)

// FileLock provides a simple cross-process mutual exclusion lock via exclusive file creation.
type FileLock struct {
	path string
}

// AcquireLock creates an exclusive lockfile alongside the database.
func AcquireLock(dbPath string) (*FileLock, error) {
	lockPath := dbPath + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, fmt.Errorf("prepare lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("acquire operation lock %q: %w", lockPath, err)
	}
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	_ = f.Close()
	return &FileLock{path: lockPath}, nil
}

// Release removes the lockfile.
func (l *FileLock) Release() error {
	if l == nil || l.path == "" {
		return nil
	}
	return os.Remove(l.path)
}
