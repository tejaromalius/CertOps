package backup

import (
	"io/fs"
	"path/filepath"
	"strings"
)

// FindCachedPFXFiles locates candidate cached PFX files under a win-acme directory.
func FindCachedPFXFiles(winAcmeDir string) ([]string, error) {
	if winAcmeDir == "" {
		return nil, nil
	}
	var out []string
	err := filepath.WalkDir(winAcmeDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".pfx") {
			out = append(out, path)
		}
		return nil
	})
	return out, err
}
