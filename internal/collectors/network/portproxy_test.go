package network

import (
	"strings"
	"testing"
)

const sampleNetsh = `
Listen on ipv4:             Connect to ipv4:

Address         Port        Address         Port
--------------- ----------  --------------- ----------
0.0.0.0         10003       127.0.0.1       10000
`

func TestParseNetshPortProxy(t *testing.T) {
	rules, err := ParseNetshPortProxy(strings.NewReader(sampleNetsh))
	if err != nil {
		t.Fatalf("ParseNetshPortProxy failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}
	r := rules[0]
	if r.ListenAddress != "0.0.0.0" || r.ListenPort != 10003 || r.ConnectAddress != "127.0.0.1" || r.ConnectPort != 10000 {
		t.Fatalf("unexpected rule: %+v", r)
	}
}

func TestLocalInterfaceAddrs(t *testing.T) {
	addrs, err := LocalInterfaceAddrs()
	if err != nil {
		t.Fatalf("LocalInterfaceAddrs failed: %v", err)
	}
	if len(addrs) == 0 {
		t.Fatal("expected at least one local interface address (e.g. loopback)")
	}
}
