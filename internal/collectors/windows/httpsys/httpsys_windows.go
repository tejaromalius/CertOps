//go:build windows

package httpsys

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/cyberhub/certops/internal/domain"
)

var (
	modHTTPAPI                   = windows.NewLazySystemDLL("httpapi.dll")
	procHttpInitialize           = modHTTPAPI.NewProc("HttpInitialize")
	procHttpQueryServiceConfig   = modHTTPAPI.NewProc("HttpQueryServiceConfiguration")
	procHttpTerminate            = modHTTPAPI.NewProc("HttpTerminate")
)

const (
	httpInitializeConfig         = 0x00000002
	httpServiceConfigSSLCertInfo = 1 // HttpServiceConfigSSLCertInfo
	httpServiceConfigSslSniInfo  = 5 // HttpServiceConfigSslSniCertInfo
	errorFileNotFound            = 2
	errorNoMoreItems             = 259
	errorInsufficientBuffer      = 122
)

// HTTPAPI_VERSION is passed by value as a packed 32-bit integer (Major in low 16 bits, Minor in high 16 bits).
const httpAPIVersion1 = uintptr(1) // Major=1, Minor=0

type httpServiceConfigSSLQuery struct {
	QueryDesc uint32
	KeyDesc   uintptr
	Token     uint32
}

type httpServiceConfigSSLParam struct {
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

type httpServiceConfigSSLSet struct {
	KeyDesc   *windows.RawSockaddrAny
	ParamDesc httpServiceConfigSSLParam
}

type sockaddrStorage [128]byte // C SOCKADDR_STORAGE is 128 bytes

type httpServiceConfigSSLSniKey struct {
	IpPort sockaddrStorage
	Host   *uint16
}

type httpServiceConfigSSLSniQuery struct {
	QueryDesc uint32
	_         uint32 // alignment padding for KeyDesc
	KeyDesc   httpServiceConfigSSLSniKey
	Token     uint32
	_         uint32 // trailing struct alignment padding
}

type httpServiceConfigSSLSniSet struct {
	KeyDesc   httpServiceConfigSSLSniKey
	ParamDesc httpServiceConfigSSLParam
}

// Collector enumerates HTTP.sys SSL bindings via httpapi.dll.
type Collector struct{}

func (c Collector) Name() string { return "httpsys" }

func (c Collector) Collect(_ context.Context, snap *domain.Snapshot) domain.CollectorResult {
	r1, _, err := procHttpInitialize.Call(
		httpAPIVersion1,
		httpInitializeConfig,
		0,
	)
	if r1 != 0 {
		return domain.CollectorResult{Status: domain.CollectionError, Error: fmt.Sprintf("HttpInitialize: %d (%v)", r1, err)}
	}
	defer func() {
		_, _, _ = procHttpTerminate.Call(httpInitializeConfig, 0)
	}()

	ipBindings, err := querySSLBindings()
	if err != nil {
		return domain.CollectorResult{Status: domain.CollectionError, Error: err.Error()}
	}
	snap.Bindings = append(snap.Bindings, ipBindings...)

	sniBindings, err := querySNIBindings()
	if err != nil {
		return domain.CollectorResult{Status: domain.CollectionError, Error: err.Error()}
	}
	snap.Bindings = append(snap.Bindings, sniBindings...)

	return domain.CollectorResult{Status: domain.CollectionSuccess}
}

func querySSLBindings() ([]domain.Binding, error) {
	var out []domain.Binding
	for token := uint32(0); ; token++ {
		q := httpServiceConfigSSLQuery{QueryDesc: 1, Token: token} // HttpServiceConfigQueryNext = 1
		var reqLen uint32
		r1, _, _ := procHttpQueryServiceConfig.Call(
			0, httpServiceConfigSSLCertInfo,
			uintptr(unsafe.Pointer(&q)), unsafe.Sizeof(q),
			0, 0, uintptr(unsafe.Pointer(&reqLen)), 0,
		)
		if r1 == errorNoMoreItems || r1 == errorFileNotFound {
			break
		}
		if r1 != errorInsufficientBuffer || reqLen == 0 {
			return out, fmt.Errorf("HttpQueryServiceConfiguration(SSL) size error: %d", r1)
		}
		buf := make([]byte, reqLen)
		r1, _, _ = procHttpQueryServiceConfig.Call(
			0, httpServiceConfigSSLCertInfo,
			uintptr(unsafe.Pointer(&q)), unsafe.Sizeof(q),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(reqLen), uintptr(unsafe.Pointer(&reqLen)), 0,
		)
		if r1 != 0 {
			return out, fmt.Errorf("HttpQueryServiceConfiguration(SSL) read error: %d", r1)
		}
		rec := (*httpServiceConfigSSLSet)(unsafe.Pointer(&buf[0]))
		ip, port := parseSockaddr(rec.KeyDesc)
		kind := domain.BindingExactIP
		if ip.IsUnspecified() {
			kind = domain.BindingWildcard
		}
		out = append(out, buildBinding(fmt.Sprintf("httpsys-ip-%d", token), kind, ip, port, "", rec.ParamDesc))
	}
	return out, nil
}

func querySNIBindings() ([]domain.Binding, error) {
	var out []domain.Binding
	for token := uint32(0); ; token++ {
		q := httpServiceConfigSSLSniQuery{QueryDesc: 1, Token: token}
		var reqLen uint32
		r1, _, _ := procHttpQueryServiceConfig.Call(
			0, httpServiceConfigSslSniInfo,
			uintptr(unsafe.Pointer(&q)), unsafe.Sizeof(q),
			0, 0, uintptr(unsafe.Pointer(&reqLen)), 0,
		)
		if r1 == errorNoMoreItems || r1 == errorFileNotFound {
			break
		}
		if r1 != errorInsufficientBuffer || reqLen == 0 {
			return out, fmt.Errorf("HttpQueryServiceConfiguration(SNI) size error: %d", r1)
		}
		buf := make([]byte, reqLen)
		r1, _, _ = procHttpQueryServiceConfig.Call(
			0, httpServiceConfigSslSniInfo,
			uintptr(unsafe.Pointer(&q)), unsafe.Sizeof(q),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(reqLen), uintptr(unsafe.Pointer(&reqLen)), 0,
		)
		if r1 != 0 {
			return out, fmt.Errorf("HttpQueryServiceConfiguration(SNI) read error: %d", r1)
		}
		rec := (*httpServiceConfigSSLSniSet)(unsafe.Pointer(&buf[0]))
		ip, port := parseSockaddr((*windows.RawSockaddrAny)(unsafe.Pointer(&rec.KeyDesc.IpPort[0])))
		host := ""
		if rec.KeyDesc.Host != nil {
			host = windows.UTF16PtrToString(rec.KeyDesc.Host)
		}
		out = append(out, buildBinding(fmt.Sprintf("httpsys-sni-%d", token), domain.BindingSNI, ip, port, host, rec.ParamDesc))
	}
	return out, nil
}

func buildBinding(id string, kind domain.BindingKind, ip netip.Addr, port uint16, host string, p httpServiceConfigSSLParam) domain.Binding {
	var sha1Hex string
	if p.PSslHash != nil && p.SslHashLength > 0 && p.SslHashLength <= 64 {
		hashBytes := unsafe.Slice(p.PSslHash, p.SslHashLength)
		sha1Hex = strings.ToUpper(hex.EncodeToString(hashBytes))
	}
	storeName := "MY"
	if p.PSslCertStoreName != nil {
		storeName = windows.UTF16PtrToString(p.PSslCertStoreName)
	}
	return domain.Binding{
		ID:        id,
		Kind:      kind,
		IPAddress: ip,
		Port:      port,
		Hostname:  host,
		CertSHA1:  sha1Hex,
		CertStore: storeName,
		Policy: domain.TLSPolicy{
			AppID:                 p.AppID.String(),
			DisableRevocationCheck: p.DefaultCertCheckMode&0x1 != 0,
			UseCachedRevocation:   p.DefaultCertCheckMode&0x2 != 0,
			DisableHTTP2:          p.DefaultFlags&0x00001000 != 0,
			DisableQUIC:           p.DefaultFlags&0x00002000 != 0,
			DisableOCSPStapling:   p.DefaultFlags&0x00004000 != 0,
		},
	}
}

func parseSockaddr(rsa *windows.RawSockaddrAny) (netip.Addr, uint16) {
	if rsa == nil {
		return netip.Addr{}, 0
	}
	switch rsa.Addr.Family {
	case windows.AF_INET:
		sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(rsa))
		port := uint16(sa4.Port>>8) | uint16(sa4.Port<<8)
		return netip.AddrFrom4(sa4.Addr), port
	case windows.AF_INET6:
		sa6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(rsa))
		port := uint16(sa6.Port>>8) | uint16(sa6.Port<<8)
		return netip.AddrFrom16(sa6.Addr), port
	default:
		return netip.Addr{}, 0
	}
}
