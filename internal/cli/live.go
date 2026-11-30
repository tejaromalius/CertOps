package cli

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cyberhub/certops/internal/collectors"
	"github.com/cyberhub/certops/internal/collectors/winacme"
	"github.com/cyberhub/certops/internal/collectors/windows/certstore"
	"github.com/cyberhub/certops/internal/collectors/windows/httpsys"
	"github.com/cyberhub/certops/internal/collectors/windows/iis"
	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/probe"
)

// collectSnapshot runs either a fixture or live collectors + optional domain TLS probes.
func collectSnapshot(ctx context.Context, cfg config.Config, fixturePath string, runProbes bool) domain.Snapshot {
	host, _ := os.Hostname()
	if cfg.Server.Name != "" {
		host = cfg.Server.Name
	}

	snap := domain.Snapshot{
		ID:          uuid.NewString(),
		Host:        host,
		CollectedAt: time.Now().UTC(),
	}

	var list []collectors.Collector
	if fixturePath != "" {
		list = append(list, collectors.FixtureCollector{Path: fixturePath})
	} else {
		list = append(list, certstore.Collector{Stores: cfg.Discovery.WindowsCertificateStores})
		if cfg.Discovery.HTTPSys {
			list = append(list, httpsys.Collector{})
		}
		if cfg.Discovery.IIS {
			list = append(list, iis.Collector{})
		}
		if cfg.Discovery.WinAcme {
			list = append(list, winacme.Collector{Directory: cfg.WinAcme.Directory})
		}
	}

	collectors.RunAll(ctx, list, &snap)

	if runProbes && fixturePath == "" {
		var hosts []string
		seen := make(map[string]struct{})
		for _, w := range snap.Websites {
			if w.Protocol == "HTTPS" && w.Hostname != "" {
				if _, ok := seen[w.Hostname]; !ok {
					seen[w.Hostname] = struct{}{}
					hosts = append(hosts, w.Hostname)
				}
			}
		}
		for _, d := range cfg.Domains {
			if len(d) > 0 && d[0] != '*' {
				if _, ok := seen[d]; !ok {
					seen[d] = struct{}{}
					hosts = append(hosts, d)
				}
			}
		}
		probeTimeout := cfg.Monitoring.Timeout
		if probeTimeout <= 0 || probeTimeout > 3*time.Second {
			probeTimeout = 3 * time.Second
		}
		workers := cfg.Monitoring.Workers
		if workers < 1 {
			workers = 8
		}

		jobs := make(chan string, len(hosts))
		for _, h := range hosts {
			jobs <- h
		}
		close(jobs)

		var (
			mu sync.Mutex
			wg sync.WaitGroup
		)
		for w := 0; w < workers && w < len(hosts); w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for h := range jobs {
					dnsRes, err := probe.ResolveDNS(ctx, h, "", probeTimeout)
					if err != nil || len(dnsRes.Addrs) == 0 {
						continue
					}
					obs := probe.ProbeMatrix(ctx, probe.MatrixConfig{
						Origin:         "local-tui",
						Hostnames:      []string{h},
						DestIPs:        dnsRes.Addrs,
						Port:           443,
						TestWithoutSNI: cfg.Probes.TestWithoutSNI,
						Diagnostic:     true,
						CheckHTTP:      true,
						Timeout:        probeTimeout,
						Workers:        4,
					})
					mu.Lock()
					snap.Observations = append(snap.Observations, obs...)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}

	return snap
}
