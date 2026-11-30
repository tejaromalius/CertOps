package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
)

const (
	saltSize       = 16
	pbkdf2Iter     = 100_000
	aes256KeyBytes = 32
)

// CreateEncryptedBackup encrypts payload with AES-256-GCM (PBKDF2-SHA256 key derivation),
// writes it to outPath, and immediately reopens and verifies integrity before returning.
func CreateEncryptedBackup(certSHA256, certSHA1, outPath string, payload []byte, passphrase string) (BackupManifest, error) {
	if passphrase == "" {
		return BackupManifest{}, errors.New("backup passphrase must not be empty")
	}
	if len(payload) == 0 {
		return BackupManifest{}, errors.New("backup payload must not be empty")
	}

	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return BackupManifest{}, fmt.Errorf("generate salt: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iter, aes256KeyBytes)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return BackupManifest{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return BackupManifest{}, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return BackupManifest{}, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, payload, nil)
	blob := make([]byte, 0, len(salt)+len(nonce)+len(ciphertext))
	blob = append(blob, salt...)
	blob = append(blob, nonce...)
	blob = append(blob, ciphertext...)

	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return BackupManifest{}, fmt.Errorf("create backup dir: %w", err)
	}
	if err := os.WriteFile(outPath, blob, 0o600); err != nil {
		return BackupManifest{}, fmt.Errorf("write backup %q: %w", outPath, err)
	}

	sum := sha256.Sum256(blob)
	manifest := BackupManifest{
		ID:           uuid.NewString(),
		CertSHA256:   certSHA256,
		CertSHA1:     certSHA1,
		BackupPath:   outPath,
		BackupSHA256: hex.EncodeToString(sum[:]),
		CreatedAt:    time.Now().UTC(),
	}

	// Verify recoverability by reopening and decrypting from disk.
	if _, err := VerifyEncryptedBackup(manifest, passphrase); err != nil {
		return BackupManifest{}, fmt.Errorf("verify newly created backup: %w", err)
	}
	manifest.Verified = true
	return manifest, nil
}

// VerifyEncryptedBackup reads the backup file, checks its SHA-256, and decrypts it.
func VerifyEncryptedBackup(m BackupManifest, passphrase string) ([]byte, error) {
	blob, err := os.ReadFile(m.BackupPath)
	if err != nil {
		return nil, fmt.Errorf("read backup %q: %w", m.BackupPath, err)
	}
	sum := sha256.Sum256(blob)
	if m.BackupSHA256 != "" && hex.EncodeToString(sum[:]) != m.BackupSHA256 {
		return nil, errors.New("backup SHA-256 integrity mismatch")
	}
	if len(blob) < saltSize+12 {
		return nil, errors.New("corrupted backup file (too short)")
	}

	salt := blob[:saltSize]
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iter, aes256KeyBytes)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(blob) < saltSize+ns {
		return nil, errors.New("corrupted backup file (missing nonce)")
	}
	nonce := blob[saltSize : saltSize+ns]
	ciphertext := blob[saltSize+ns:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt backup (invalid passphrase or tampered data): %w", err)
	}
	return plaintext, nil
}
