// Package network collects local interfaces and Windows portproxy forwarding rules.
package network

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// PortProxyRule represents a Windows `netsh interface portproxy` forwarding entry.
type PortProxyRule struct {
	ListenAddress  string `json:"listen_address"`
	ListenPort     uint16 `json:"listen_port"`
	ConnectAddress string `json:"connect_address"`
	ConnectPort    uint16 `json:"connect_port"`
}

// ParseNetshPortProxy parses the tabular output of `netsh interface portproxy show all`.
func ParseNetshPortProxy(r io.Reader) ([]PortProxyRule, error) {
	var rules []PortProxyRule
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(line, "Listen") || strings.HasPrefix(line, "Address") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 {
			continue
		}
		lp, err1 := strconv.ParseUint(fields[1], 10, 16)
		cp, err2 := strconv.ParseUint(fields[3], 10, 16)
		if err1 != nil || err2 != nil {
			continue
		}
		rules = append(rules, PortProxyRule{
			ListenAddress:  fields[0],
			ListenPort:     uint16(lp),
			ConnectAddress: fields[2],
			ConnectPort:    uint16(cp),
		})
	}
	return rules, scanner.Err()
}

// LocalInterfaceAddrs returns all non-multicast IPv4/IPv6 addresses configured on local interfaces.
func LocalInterfaceAddrs() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		ifAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range ifAddrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsMulticast() {
				continue
			}
			if parsed, ok := netip.AddrFromSlice(ip); ok {
				addrs = append(addrs, parsed.Unmap())
			}
		}
	}
	return addrs, nil
}
