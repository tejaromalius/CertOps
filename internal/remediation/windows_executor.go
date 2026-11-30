//go:build windows

package remediation

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/cyberhub/certops/internal/collectors/windows/httpsys"
	"github.com/cyberhub/certops/internal/domain"
)

var (
	modHTTPAPI                     = windows.NewLazySystemDLL("httpapi.dll")
	procHttpInitialize             = modHTTPAPI.NewProc("HttpInitialize")
	procHttpUpdateServiceConfig    = modHTTPAPI.NewProc("HttpUpdateServiceConfiguration")
	procHttpTerminate              = modHTTPAPI.NewProc("HttpTerminate")
)

const (
	httpInitializeConfig         = 0x00000002
	httpServiceConfigSSLCertInfo = 1 // HttpServiceConfigSSLCertInfo
	httpServiceConfigSslSniInfo  = 5 // HttpServiceConfigSslSniCertInfo
)

const httpAPIVersion1 = uintptr(1) // Major=1, Minor=0 passed by value

type httpSSLParam struct {
	SslHashLength        uint32
	PSslHash             *byte
	AppID                windows.GUID
	PSslCertStoreName    *uint16
	DefaultCertCheckMode uint32
	DefaultRevFreshTime  uint32
	DefaultRevUrlTimeout uint32
	PDefaultSslCtlId     *uint16
	PDefaultSslCtlStore  *uint16
	DefaultFlags         uint32
}

type httpSSLSet struct {
	KeyDesc   *windows.RawSockaddrAny
	ParamDesc httpSSLParam
}

type sockaddrStorage [128]byte // C SOCKADDR_STORAGE is 128 bytes

type httpSSLSniKey struct {
	IpPort sockaddrStorage
	Host   *uint16
}

type httpSSLSniSet struct {
	KeyDesc   httpSSLSniKey
	ParamDesc httpSSLParam
}

// WindowsExecutor performs typed in-place HTTP.sys updates on Windows Server.
type WindowsExecutor struct{}

func (w WindowsExecutor) ReadLiveBinding(ctx context.Context, bindingID string) (BindingMutationState, error) {
	var snap domain.Snapshot
	res := (httpsys.Collector{}).Collect(ctx, &snap)
	if res.Status != domain.CollectionSuccess {
		return BindingMutationState{}, fmt.Errorf("read HTTP.sys: %s", res.Error)
	}
	for _, b := range snap.Bindings {
		if b.ID == bindingID {
			return BindingMutationState{
				BindingID: b.ID,
				Kind:      b.Kind,
				IPAddress: b.IPAddress,
				Port:      b.Port,
				Hostname:  b.Hostname,
				CertSHA1:  b.CertSHA1,
				CertStore: b.CertStore,
				Policy:    b.Policy,
			}, nil
		}
	}
	return BindingMutationState{}, fmt.Errorf("binding %q not found in HTTP.sys", bindingID)
}

func (w WindowsExecutor) Validate(_ context.Context, op domain.Operation) error {
	if op.Kind != domain.OpUpdateBinding && op.Kind != domain.OpRestoreBinding {
		return fmt.Errorf("unsupported operation kind %q", op.Kind)
	}
	if err := procHttpUpdateServiceConfig.Find(); err != nil {
		return fmt.Errorf("HttpUpdateServiceConfiguration unavailable on this Windows build: %w", err)
	}
	var desired BindingMutationState
	if err := json.Unmarshal(op.DesiredState, &desired); err != nil {
		return fmt.Errorf("invalid desired_state: %w", err)
	}
	if _, err := hex.DecodeString(desired.CertSHA1); err != nil {
		return fmt.Errorf("invalid cert_sha1 %q: %w", desired.CertSHA1, err)
	}
	return nil
}

func (w WindowsExecutor) Apply(_ context.Context, op domain.Operation) (ExecutionResult, error) {
	var desired BindingMutationState
	if err := json.Unmarshal(op.DesiredState, &desired); err != nil {
		return ExecutionResult{}, err
	}
	if err := applyHTTPBinding(desired); err != nil {
		return ExecutionResult{}, err
	}
	return ExecutionResult{Applied: true, Message: "updated HTTP.sys SSL binding in-place"}, nil
}

func (w WindowsExecutor) Verify(ctx context.Context, op domain.Operation) (VerificationResult, error) {
	var desired BindingMutationState
	if err := json.Unmarshal(op.DesiredState, &desired); err != nil {
		return VerificationResult{}, err
	}
	live, err := w.ReadLiveBinding(ctx, op.ResourceID)
	if err != nil {
		return VerificationResult{}, err
	}
	var diffs []string
	if !strings.EqualFold(live.CertSHA1, desired.CertSHA1) {
		diffs = append(diffs, fmt.Sprintf("cert_sha1 expected %s, got %s", desired.CertSHA1, live.CertSHA1))
	}
	drift := live.Policy != desired.Policy
	if drift {
		diffs = append(diffs, "TLS security policy flags drifted during update")
	}
	return VerificationResult{
		OK:            len(diffs) == 0,
		PolicyDrift:   drift,
		Discrepancies: diffs,
	}, nil
}

func (w WindowsExecutor) Rollback(_ context.Context, op domain.Operation) error {
	var before BindingMutationState
	if err := json.Unmarshal(op.BeforeState, &before); err != nil {
		return err
	}
	return applyHTTPBinding(before)
}

func applyHTTPBinding(st BindingMutationState) error {
	r1, _, err := procHttpInitialize.Call(httpAPIVersion1, httpInitializeConfig, 0)
	if r1 != 0 {
		return fmt.Errorf("HttpInitialize: %d (%v)", r1, err)
	}
	defer func() { _, _, _ = procHttpTerminate.Call(httpInitializeConfig, 0) }()

	hashBytes, err := hex.DecodeString(st.CertSHA1)
	if err != nil || len(hashBytes) == 0 {
		return fmt.Errorf("invalid SHA-1 hash %q", st.CertSHA1)
	}
	storePtr, err := windows.UTF16PtrFromString(st.CertStore)
	if err != nil {
		return err
	}
	var appGUID windows.GUID
	if st.Policy.AppID != "" {
		appGUID, _ = windows.GUIDFromString(st.Policy.AppID)
	}

	var flags uint32
	if st.Policy.DisableHTTP2 {
		flags |= 0x00001000
	}
	if st.Policy.DisableQUIC {
		flags |= 0x00002000
	}
	if st.Policy.DisableOCSPStapling {
		flags |= 0x00004000
	}
	var certCheckMode uint32
	if st.Policy.DisableRevocationCheck {
		certCheckMode |= 0x1
	}
	if st.Policy.UseCachedRevocation {
		certCheckMode |= 0x2
	}

	param := httpSSLParam{
		SslHashLength:        uint32(len(hashBytes)),
		PSslHash:             &hashBytes[0],
		AppID:                appGUID,
		PSslCertStoreName:    storePtr,
		DefaultCertCheckMode: certCheckMode,
		DefaultFlags:         flags,
	}

	sa := buildRawSockaddr(st.IPAddress, st.Port)
	if st.Kind == domain.BindingSNI {
		hostPtr, err := windows.UTF16PtrFromString(st.Hostname)
		if err != nil {
			return err
		}
		set := httpSSLSniSet{
			KeyDesc:   httpSSLSniKey{IpPort: sa, Host: hostPtr},
			ParamDesc: param,
		}
		r1, _, err = procHttpUpdateServiceConfig.Call(
			0, httpServiceConfigSslSniInfo,
			uintptr(unsafe.Pointer(&set)), unsafe.Sizeof(set), 0,
		)
	} else {
		set := httpSSLSet{
			KeyDesc:   (*windows.RawSockaddrAny)(unsafe.Pointer(&sa[0])),
			ParamDesc: param,
		}
		r1, _, err = procHttpUpdateServiceConfig.Call(
			0, httpServiceConfigSSLCertInfo,
			uintptr(unsafe.Pointer(&set)), unsafe.Sizeof(set), 0,
		)
	}
	if r1 != 0 {
		return fmt.Errorf("HttpUpdateServiceConfiguration failed: %d (%v)", r1, err)
	}
	return nil
}

func buildRawSockaddr(ip netip.Addr, port uint16) sockaddrStorage {
	var sa sockaddrStorage
	bePort := uint16(port>>8) | uint16(port<<8)
	if !ip.IsValid() || ip.Is4() {
		sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa[0]))
		sa4.Family = windows.AF_INET
		sa4.Port = bePort
		if ip.IsValid() {
			sa4.Addr = ip.As4()
		}
	} else {
		sa6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&sa[0]))
		sa6.Family = windows.AF_INET6
		sa6.Port = bePort
		sa6.Addr = ip.As16()
	}
	return sa
}
