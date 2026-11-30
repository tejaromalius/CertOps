package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

// ProbeTarget defines parameters for a single TLS probe.
type ProbeTarget struct {
	ProbeID      string
	Origin       string
	Hostname     string
	DestIP       netip.Addr
	Port         uint16
	SNI          string
	DisableSNI   bool
	Diagnostic   bool   // Complete handshake without strict verification to inspect broken certs
	TLSVersion   uint16 // Optional: tls.VersionTLS12 or tls.VersionTLS13
	TrustProfile TrustProfile
	Timeout      time.Duration
	CheckHTTP    bool
	Now          time.Time // Optional override for deterministic testing
}

// ProbeTLS executes a TCP + TLS handshake (and optional HTTP check) against an explicit IP:port.
func ProbeTLS(ctx context.Context, target ProbeTarget) (domain.TLSObservation, error) {
	if target.Port == 0 {
		target.Port = 443
	}
	if target.Timeout <= 0 {
		target.Timeout = 10 * time.Second
	}
	if target.Origin == "" {
		target.Origin = "local"
	}
	profile := target.TrustProfile
	if profile.Roots == nil {
		var err error
		profile, err = DefaultTrustProfile()
		if err != nil {
			return domain.TLSObservation{}, err
		}
	}

	now := target.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	obs := domain.TLSObservation{
		ProbeID:       target.ProbeID,
		Timestamp:     now.UTC(),
		Origin:        target.Origin,
		Hostname:      target.Hostname,
		DestinationIP: target.DestIP,
		Port:          target.Port,
		TrustProfile:  profile.Name,
	}

	sni := target.SNI
	if sni == "" && !target.DisableSNI {
		sni = target.Hostname
	}
	obs.SNI = sni

	conn, tcpLatency, err := DialTCP(ctx, target.DestIP, target.Port, target.Timeout)
	if err != nil {
		obs.Latency = tcpLatency
		obs.ValidationError = err.Error()
		return obs, err
	}

	tlsCfg := &tls.Config{
		ServerName:         sni,
		RootCAs:            profile.Roots,
		InsecureSkipVerify: target.Diagnostic, // Only used in Diagnostic mode to inspect broken certs
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if target.TLSVersion != 0 {
		tlsCfg.MinVersion = target.TLSVersion
		tlsCfg.MaxVersion = target.TLSVersion
	}

	tlsConn := tls.Client(conn, tlsCfg)
	defer func() { _ = tlsConn.Close() }()

	if deadlineErr := tlsConn.SetDeadline(time.Now().Add(target.Timeout)); deadlineErr != nil {
		obs.ValidationError = deadlineErr.Error()
		return obs, deadlineErr
	}

	start := time.Now()
	hsErr := tlsConn.HandshakeContext(ctx)
	obs.Latency = tcpLatency + time.Since(start)

	if hsErr != nil {
		obs.ValidationError = hsErr.Error()
		return obs, hsErr
	}

	state := tlsConn.ConnectionState()
	obs.TLSVersion = state.Version
	obs.CipherSuite = state.CipherSuite
	obs.ALPN = state.NegotiatedProtocol

	if len(state.PeerCertificates) > 0 {
		obs.LeafFingerprint = sha256Hex(state.PeerCertificates[0].Raw)
		for _, c := range state.PeerCertificates {
			obs.PeerCertificates = append(obs.PeerCertificates, sha256Hex(c.Raw))
		}
		verifyCertificateChain(&obs, state.PeerCertificates, target.Hostname, profile, now)
	} else {
		obs.ValidationError = "server presented no certificates"
	}

	// Never send HTTP application data when diagnostic mode failed validation.
	if target.CheckHTTP && obs.ValidationOK {
		status, httpErr := checkHTTPStatus(ctx, target.DestIP, target.Port, target.Hostname, tlsCfg, target.Timeout)
		obs.HTTPStatus = status
		if httpErr != nil && obs.ValidationError == "" {
			obs.ValidationError = fmt.Sprintf("http check: %v", httpErr)
		}
	}

	return obs, nil
}

func verifyCertificateChain(obs *domain.TLSObservation, peerCerts []*x509.Certificate, hostname string, profile TrustProfile, now time.Time) {
	intermediates := x509.NewCertPool()
	for _, c := range peerCerts[1:] {
		intermediates.AddCert(c)
	}

	opts := x509.VerifyOptions{
		DNSName:       hostname,
		Intermediates: intermediates,
		Roots:         profile.Roots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	chains, err := peerCerts[0].Verify(opts)
	if err != nil {
		obs.ValidationOK = false
		obs.ValidationError = fmt.Sprintf("x509 verify: %v", err)
		return
	}

	obs.ValidationOK = true
	for _, chain := range chains {
		var fps []string
		for _, c := range chain {
			fps = append(fps, sha256Hex(c.Raw))
		}
		obs.VerifiedChains = append(obs.VerifiedChains, fps)
	}
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
