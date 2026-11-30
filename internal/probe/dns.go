package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

// DNSResult holds A, AAAA, and CNAME records resolved for a hostname.
type DNSResult struct {
	Hostname string
	Addrs    []netip.Addr
	CNAMEs   []string
}

// ResolveDNS queries A, AAAA, and CNAME records. If nameserver is empty, the system resolver is used.
func ResolveDNS(ctx context.Context, hostname, nameserver string, timeout time.Duration) (DNSResult, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if nameserver == "" {
		return resolveSystemDNS(ctx, hostname)
	}
	return resolveExplicitDNS(ctx, hostname, nameserver, timeout)
}

func resolveSystemDNS(ctx context.Context, hostname string) (DNSResult, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", hostname)
	if err != nil {
		return DNSResult{Hostname: hostname}, fmt.Errorf("dns lookup %q: %w", hostname, err)
	}
	res := DNSResult{Hostname: hostname, Addrs: ips}
	if cname, err := net.DefaultResolver.LookupCNAME(ctx, hostname); err == nil && cname != "" && cname != hostname+"." {
		res.CNAMEs = append(res.CNAMEs, cname)
	}
	return res, nil
}

func resolveExplicitDNS(ctx context.Context, hostname, nameserver string, timeout time.Duration) (DNSResult, error) {
	client := &dns.Client{Timeout: timeout}
	fqdn := dns.Fqdn(hostname)
	res := DNSResult{Hostname: hostname}
	seen := make(map[netip.Addr]struct{})

	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
		msg := new(dns.Msg)
		msg.SetQuestion(fqdn, qtype)
		msg.RecursionDesired = true

		reply, _, err := client.ExchangeContext(ctx, msg, nameserver)
		if err != nil {
			return res, fmt.Errorf("dns query %s (%s): %w", hostname, dns.TypeToString[qtype], err)
		}
		for _, ans := range reply.Answer {
			switch rr := ans.(type) {
			case *dns.A:
				if addr, ok := netip.AddrFromSlice(rr.A.To4()); ok {
					if _, dup := seen[addr]; !dup {
						seen[addr] = struct{}{}
						res.Addrs = append(res.Addrs, addr)
					}
				}
			case *dns.AAAA:
				if addr, ok := netip.AddrFromSlice(rr.AAAA.To16()); ok {
					if _, dup := seen[addr]; !dup {
						seen[addr] = struct{}{}
						res.Addrs = append(res.Addrs, addr)
					}
				}
			case *dns.CNAME:
				res.CNAMEs = append(res.CNAMEs, rr.Target)
			}
		}
	}
	return res, nil
}
