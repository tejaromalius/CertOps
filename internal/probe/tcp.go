package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// DialTCP opens a TCP connection to an explicit destination IP and port.
func DialTCP(ctx context.Context, ip netip.Addr, port uint16, timeout time.Duration) (net.Conn, time.Duration, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	addr := netip.AddrPortFrom(ip, port).String()
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	latency := time.Since(start)
	if err != nil {
		return nil, latency, fmt.Errorf("tcp dial %s: %w", addr, err)
	}
	return conn, latency, nil
}
