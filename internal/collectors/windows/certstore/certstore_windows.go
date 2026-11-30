//go:build windows

package certstore

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/cyberhub/certops/internal/domain"
)

var (
	modCrypt32                         = windows.NewLazySystemDLL("crypt32.dll")
	procCryptAcquireCertificatePrivKey = modCrypt32.NewProc("CryptAcquireCertificatePrivateKey")
)

const (
	cryptAcquireSilentFlag      = 0x00000040
	cryptAcquireAllowNCryptFlag = 0x00010000
	certLocalMachineStore       = 0x00020000 // CERT_SYSTEM_STORE_LOCAL_MACHINE
)

// Collector enumerates machine-level Windows certificate stores via CryptoAPI.
type Collector struct {
	Stores []string
}

func (c Collector) Name() string { return "certstore" }

func (c Collector) Collect(_ context.Context, snap *domain.Snapshot) domain.CollectorResult {
	stores := c.Stores
	if len(stores) == 0 {
		stores = []string{"My", "WebHosting", "Root", "CA", "Remote Desktop", "TrustedPeople"}
	}

	now := time.Now().UTC()
	seen := make(map[string]int) // sha256 -> index in snap.Certificates

	for _, storeName := range stores {
		namePtr, err := windows.UTF16PtrFromString(storeName)
		if err != nil {
			continue
		}
		hStore, err := windows.CertOpenStore(
			windows.CERT_STORE_PROV_SYSTEM,
			0,
			0,
			certLocalMachineStore|windows.CERT_STORE_READONLY_FLAG,
			uintptr(unsafe.Pointer(namePtr)),
		)
		if err != nil {
			if err == windows.ERROR_ACCESS_DENIED {
				return domain.CollectorResult{Status: domain.CollectionAccessDenied, Error: fmt.Sprintf("open store %s: %v", storeName, err)}
			}
			continue
		}

		var prev *windows.CertContext
		for {
			ctx, err := windows.CertEnumCertificatesInStore(hStore, prev)
			if err != nil || ctx == nil {
				break
			}
			prev = ctx

			der := unsafe.Slice(ctx.EncodedCert, ctx.Length)
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}

			sum256 := sha256.Sum256(der)
			fp256 := hex.EncodeToString(sum256[:])
			sum1 := sha1.Sum(der)
			fp1 := strings.ToUpper(hex.EncodeToString(sum1[:]))

			if idx, ok := seen[fp256]; ok {
				snap.Certificates[idx].Stores = append(snap.Certificates[idx].Stores, storeName)
				continue
			}

			hasKey, accessible := checkPrivateKey(ctx)
			keyStatus := domain.KeyMissing
			if hasKey && accessible {
				keyStatus = domain.KeyAccessible
			} else if hasKey {
				keyStatus = domain.KeyInaccessible
			}

			validity := domain.ValidityValid
			if now.Before(parsed.NotBefore) {
				validity = domain.ValidityNotYetValid
			} else if now.After(parsed.NotAfter) {
				validity = domain.ValidityExpired
			} else if parsed.NotAfter.Sub(now) <= 30*24*time.Hour {
				validity = domain.ValidityExpiring
			}

			var sanIPs []string
			for _, ip := range parsed.IPAddresses {
				sanIPs = append(sanIPs, ip.String())
			}

			seen[fp256] = len(snap.Certificates)
			snap.Certificates = append(snap.Certificates, domain.Certificate{
				SHA256:         fp256,
				SHA1Thumbprint: fp1,
				Subject:        parsed.Subject.String(),
				Issuer:         parsed.Issuer.String(),
				SerialNumber:   parsed.SerialNumber.Text(16),
				SANDNSNames:    parsed.DNSNames,
				SANIPAddresses: sanIPs,
				NotBefore:      parsed.NotBefore.UTC(),
				NotAfter:       parsed.NotAfter.UTC(),
				PublicKeyAlgo:  parsed.PublicKeyAlgorithm.String(),
				SignatureAlgo:  parsed.SignatureAlgorithm.String(),
				HasPrivateKey:  hasKey,
				KeyStatus:      keyStatus,
				Stores:         []string{storeName},
				Validity:       validity,
				Deployment:     domain.DeploymentUnknown,
			})
		}
		_ = windows.CertCloseStore(hStore, 0)
	}

	return domain.CollectorResult{Status: domain.CollectionSuccess}
}

func checkPrivateKey(ctx *windows.CertContext) (hasKey, accessible bool) {
	var handle uintptr
	var keySpec uint32
	var free int32
	r1, _, _ := procCryptAcquireCertificatePrivKey.Call(
		uintptr(unsafe.Pointer(ctx)),
		cryptAcquireSilentFlag|cryptAcquireAllowNCryptFlag,
		0,
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(&keySpec)),
		uintptr(unsafe.Pointer(&free)),
	)
	if r1 == 0 {
		return false, false
	}
	return true, true
}
