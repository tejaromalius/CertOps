package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

// MatrixConfig controls how a hostname is probed across multiple destination IPs and TLS modes.
type MatrixConfig struct {
	Origin         string
	Hostnames      []string
	DestIPs        []netip.Addr
	Port           uint16
	TestWithoutSNI bool
	TestTLS12      bool
	TestTLS13      bool
	Diagnostic     bool
	CheckHTTP      bool
	TrustProfile   TrustProfile
	Timeout        time.Duration
	Workers        int
}

// ProbeMatrix probes every (hostname, destIP, SNI/no-SNI, TLS version) combination concurrently
// while preserving each observation's distinct origin, destination IP, SNI, and trust profile.
func ProbeMatrix(ctx context.Context, cfg MatrixConfig) []domain.TLSObservation {
	if cfg.Port == 0 {
		cfg.Port = 443
	}
	if cfg.Workers < 1 {
		cfg.Workers = 4
	}

	var targets []ProbeTarget
	seq := 0
	for _, host := range cfg.Hostnames {
		for _, ip := range cfg.DestIPs {
			sniModes := []bool{false}
			if cfg.TestWithoutSNI {
				sniModes = append(sniModes, true)
			}
			versions := []uint16{0}
			if cfg.TestTLS12 {
				versions = append(versions, tls.VersionTLS12)
			}
			if cfg.TestTLS13 {
				versions = append(versions, tls.VersionTLS13)
			}

			for _, noSNI := range sniModes {
				for _, ver := range versions {
					seq++
					targets = append(targets, ProbeTarget{
						ProbeID:      fmt.Sprintf("probe-%d", seq),
						Origin:       cfg.Origin,
						Hostname:     host,
						DestIP:       ip,
						Port:         cfg.Port,
						DisableSNI:   noSNI,
						Diagnostic:   cfg.Diagnostic,
						TLSVersion:   ver,
						TrustProfile: cfg.TrustProfile,
						Timeout:      cfg.Timeout,
						CheckHTTP:    cfg.CheckHTTP && !noSNI && ver == 0,
					})
				}
			}
		}
	}

	results := make([]domain.TLSObservation, len(targets))
	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < cfg.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				obs, _ := ProbeTLS(ctx, targets[idx])
				results[idx] = obs
			}
		}()
	}
	wg.Wait()
	return results
}
