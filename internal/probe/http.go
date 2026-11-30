package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// checkHTTPStatus performs an unauthenticated HEAD request over a verified TLS connection
// to separate TLS-layer health from application-layer HTTP errors (TLS-003).
func checkHTTPStatus(ctx context.Context, ip netip.Addr, port uint16, hostname string, tlsCfg *tls.Config, timeout time.Duration) (int, error) {
	addr := netip.AddrPortFrom(ip, port).String()
	dialer := &net.Dialer{Timeout: timeout}

	// Use HTTP/1.1 explicitly when dialing a custom IP via DialContext so ALPN h2 does not
	// mismatch net/http's HTTP/1.1 transport framing.
	cfg := tlsCfg.Clone()
	cfg.NextProtos = []string{"http/1.1"}

	transport := &http.Transport{
		TLSClientConfig:   cfg,
		ForceAttemptHTTP2: false,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	url := fmt.Sprintf("https://%s:%d/", hostname, port)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
