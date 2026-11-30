package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func generateTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CertOps Test Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func generateLeafCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, sans []string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sans[0]},
		DNSNames:     sans,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func startTLSServer(t *testing.T, cfg *tls.Config, handler http.Handler) uint16 {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func TestResolveExplicitDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc("app.example.com.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		switch r.Question[0].Qtype {
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.10").To4(),
			})
		case dns.TypeAAAA:
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("2001:db8::10"),
			})
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	res, err := ResolveDNS(context.Background(), "app.example.com", pc.LocalAddr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("ResolveDNS failed: %v", err)
	}
	if len(res.Addrs) != 2 {
		t.Fatalf("expected 2 addresses (A + AAAA), got %v", res.Addrs)
	}
}

func TestProbeTLSValidWithHTTP403(t *testing.T) {
	ca, caKey := generateTestCA(t)
	profile := CustomTrustProfile("test-ca", "1", ca)
	validCert := generateLeafCert(t, ca, caKey, []string{"app.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))

	port := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{validCert}}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))

	obs, err := ProbeTLS(context.Background(), ProbeTarget{
		ProbeID:      "p-valid",
		Origin:       "test",
		Hostname:     "app.example.com",
		DestIP:       netip.MustParseAddr("127.0.0.1"),
		Port:         port,
		TrustProfile: profile,
		CheckHTTP:    true,
	})
	if err != nil {
		t.Fatalf("ProbeTLS failed: %v", err)
	}
	if !obs.ValidationOK {
		t.Fatalf("expected ValidationOK=true, got err=%q", obs.ValidationError)
	}
	if obs.HTTPStatus != http.StatusForbidden {
		t.Fatalf("expected HTTP 403, got %d", obs.HTTPStatus)
	}
	if obs.LeafFingerprint == "" || len(obs.VerifiedChains) == 0 {
		t.Fatal("expected LeafFingerprint and VerifiedChains to be populated")
	}
}

func TestProbeTLSExpiredStrictVsDiagnostic(t *testing.T) {
	ca, caKey := generateTestCA(t)
	profile := CustomTrustProfile("test-ca", "1", ca)
	expiredCert := generateLeafCert(t, ca, caKey, []string{"*.example.com"}, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))

	httpCalled := false
	port := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{expiredCert}}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	// Strict mode must fail handshake.
	_, err := ProbeTLS(context.Background(), ProbeTarget{
		Hostname:     "app.example.com",
		DestIP:       netip.MustParseAddr("127.0.0.1"),
		Port:         port,
		Diagnostic:   false,
		TrustProfile: profile,
	})
	if err == nil {
		t.Fatal("expected strict mode to fail on expired certificate")
	}

	// Diagnostic mode must inspect the certificate and mark ValidationOK=false without sending HTTP.
	obs, err := ProbeTLS(context.Background(), ProbeTarget{
		Hostname:     "app.example.com",
		DestIP:       netip.MustParseAddr("127.0.0.1"),
		Port:         port,
		Diagnostic:   true,
		TrustProfile: profile,
		CheckHTTP:    true,
	})
	if err != nil {
		t.Fatalf("diagnostic ProbeTLS returned transport error: %v", err)
	}
	if obs.ValidationOK {
		t.Fatal("expected ValidationOK=false for expired certificate")
	}
	if !strings.Contains(obs.ValidationError, "expired") {
		t.Fatalf("expected expired error, got %q", obs.ValidationError)
	}
	if obs.LeafFingerprint == "" {
		t.Fatal("expected LeafFingerprint in diagnostic mode")
	}
	if httpCalled {
		t.Fatal("HTTP request must not be sent when validation fails")
	}
}

func TestProbeMatrixSNIVsNoSNI(t *testing.T) {
	ca, caKey := generateTestCA(t)
	profile := CustomTrustProfile("test-ca", "1", ca)
	sniCert := generateLeafCert(t, ca, caKey, []string{"app.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	defaultExpired := generateLeafCert(t, ca, caKey, []string{"*.example.com"}, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))

	port := startTLSServer(t, &tls.Config{
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi.ServerName == "app.example.com" {
				return &sniCert, nil
			}
			return &defaultExpired, nil
		},
	}, http.NewServeMux())

	results := ProbeMatrix(context.Background(), MatrixConfig{
		Origin:         "matrix-test",
		Hostnames:      []string{"app.example.com"},
		DestIPs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Port:           port,
		TestWithoutSNI: true,
		Diagnostic:     true,
		TrustProfile:   profile,
	})

	if len(results) != 2 {
		t.Fatalf("expected 2 observations (SNI + no-SNI), got %d", len(results))
	}

	var sniOK, noSNIFail bool
	for _, obs := range results {
		if obs.SNI == "app.example.com" && obs.ValidationOK {
			sniOK = true
		}
		if obs.SNI == "" && !obs.ValidationOK {
			noSNIFail = true
		}
	}
	if !sniOK || !noSNIFail {
		t.Fatalf("expected SNI=valid and no-SNI=invalid, got %+v", results)
	}
}
