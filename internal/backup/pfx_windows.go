//go:build windows

package backup

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modCrypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procPFXImportCertStore  = modCrypt32.NewProc("PFXImportCertStore")
)

const pkcs12NoPersistKey = 0x00008000

type cryptDataBlob struct {
	Size uint32
	Data *byte
}

// VerifyPFXInMemory loads a PFX file into an ephemeral Windows memory store without persisting
// the private key, and returns the leaf certificate's SHA-256 fingerprint.
func VerifyPFXInMemory(pfxPath, password string) (string, error) {
	raw, err := os.ReadFile(pfxPath)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 {
		return "", errors.New("empty PFX file")
	}

	blob := cryptDataBlob{Size: uint32(len(raw)), Data: &raw[0]}
	pwdPtr, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return "", err
	}

	hStore, _, callErr := procPFXImportCertStore.Call(
		uintptr(unsafe.Pointer(&blob)),
		uintptr(unsafe.Pointer(pwdPtr)),
		pkcs12NoPersistKey,
	)
	if hStore == 0 {
		return "", fmt.Errorf("PFXImportCertStore failed: %v", callErr)
	}
	defer func() { _ = windows.CertCloseStore(windows.Handle(hStore), 0) }()

	var prev *windows.CertContext
	for {
		ctx, err := windows.CertEnumCertificatesInStore(windows.Handle(hStore), prev)
		if err != nil || ctx == nil {
			break
		}
		prev = ctx
		der := unsafe.Slice(ctx.EncodedCert, ctx.Length)
		parsed, err := x509.ParseCertificate(der)
		if err != nil || parsed.IsCA {
			continue
		}
		sum := sha256.Sum256(der)
		return hex.EncodeToString(sum[:]), nil
	}
	return "", errors.New("no leaf certificate found in PFX")
}
