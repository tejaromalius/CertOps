//go:build !windows

package backup

import "errors"

// VerifyPFXInMemory requires Windows CryptoAPI PFXImportCertStore.
func VerifyPFXInMemory(_, _ string) (string, error) {
	return "", errors.New("PFXImportCertStore requires Windows")
}
