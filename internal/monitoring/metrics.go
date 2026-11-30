// Package monitoring implements jittered scheduling, Prometheus metrics, and deduplicated alerts.
package monitoring

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
)

// MetricsSnapshot holds low-cardinality gauge values derived from a Snapshot and Report.
type MetricsSnapshot struct {
	Host                    string
	TLSProbesOK             int
	TLSProbesFail           int
	BindingMismatches       int
	RenewalsEnabled         int
	RenewalsOverdue         int
	UnusedCertificates      int
	UnrecoverableCerts      int
	ConfigurationDrift      int
	OpenIncidents           int
	MinDaysRemaining        float64
	MinExpiryUnix           float64
	AvgHandshakeSeconds     float64
	LastRenewalSuccessUnix  float64
}

// ComputeMetrics derives low-cardinality metrics without serial/fingerprint labels.
func ComputeMetrics(snap domain.Snapshot, rep diagnose.Report, now time.Time) MetricsSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ms := MetricsSnapshot{
		Host:          snap.Host,
		OpenIncidents: len(rep.Incidents),
	}

	var totalLatency time.Duration
	for _, o := range snap.Observations {
		totalLatency += o.Latency
		if o.ValidationOK {
			ms.TLSProbesOK++
		} else {
			ms.TLSProbesFail++
		}
	}
	if len(snap.Observations) > 0 {
		ms.AvgHandshakeSeconds = totalLatency.Seconds() / float64(len(snap.Observations))
	}

	firstCert := true
	for _, c := range snap.Certificates {
		if c.Deployment == domain.DeploymentUnbound {
			ms.UnusedCertificates++
		}
		if !c.KeyExportable && c.HasPrivateKey {
			ms.UnrecoverableCerts++
		}
		days := c.NotAfter.Sub(now).Hours() / 24.0
		exp := float64(c.NotAfter.Unix())
		if firstCert || days < ms.MinDaysRemaining {
			ms.MinDaysRemaining = days
			ms.MinExpiryUnix = exp
			firstCert = false
		}
	}

	for _, r := range snap.Renewals {
		if r.Enabled {
			ms.RenewalsEnabled++
		}
		if !r.NextDue.IsZero() && now.After(r.NextDue) {
			ms.RenewalsOverdue++
		}
		if !r.LastSuccess.IsZero() && float64(r.LastSuccess.Unix()) > ms.LastRenewalSuccessUnix {
			ms.LastRenewalSuccessUnix = float64(r.LastSuccess.Unix())
		}
	}

	for _, f := range rep.Findings {
		if f.RuleID == "BIND-007" || f.RuleID == "BIND-008" {
			ms.ConfigurationDrift++
		}
		if f.RuleID == "BIND-001" || f.RuleID == "BIND-002" || f.RuleID == "BIND-004" {
			ms.BindingMismatches++
		}
	}

	return ms
}

// MetricsHandler serves Prometheus-compatible /metrics over HTTP.
type MetricsHandler struct {
	mu      sync.RWMutex
	current MetricsSnapshot
}

func (h *MetricsHandler) Update(ms MetricsSnapshot) {
	h.mu.Lock()
	h.current = ms
	h.mu.Unlock()
}

func (h *MetricsHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.mu.RLock()
	m := h.current
	h.mu.RUnlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	probeOK := 0
	if m.TLSProbesFail == 0 && m.TLSProbesOK > 0 {
		probeOK = 1
	}
	fmt.Fprintf(w, "certops_tls_probe_success{host=%q} %d\n", m.Host, probeOK)
	fmt.Fprintf(w, "certops_tls_handshake_duration_seconds{host=%q} %.6f\n", m.Host, m.AvgHandshakeSeconds)
	fmt.Fprintf(w, "certops_certificate_expiry_timestamp_seconds{host=%q} %.0f\n", m.Host, m.MinExpiryUnix)
	fmt.Fprintf(w, "certops_certificate_days_remaining{host=%q} %.2f\n", m.Host, m.MinDaysRemaining)
	fmt.Fprintf(w, "certops_binding_mismatch{host=%q} %d\n", m.Host, m.BindingMismatches)
	fmt.Fprintf(w, "certops_renewal_task_enabled{host=%q} %d\n", m.Host, m.RenewalsEnabled)
	fmt.Fprintf(w, "certops_renewal_last_success_timestamp_seconds{host=%q} %.0f\n", m.Host, m.LastRenewalSuccessUnix)
	fmt.Fprintf(w, "certops_renewal_overdue{host=%q} %d\n", m.Host, m.RenewalsOverdue)
	fmt.Fprintf(w, "certops_unused_certificates{host=%q} %d\n", m.Host, m.UnusedCertificates)
	fmt.Fprintf(w, "certops_unrecoverable_certificates{host=%q} %d\n", m.Host, m.UnrecoverableCerts)
	fmt.Fprintf(w, "certops_configuration_drift{host=%q} %d\n", m.Host, m.ConfigurationDrift)
	fmt.Fprintf(w, "certops_open_incidents{host=%q} %d\n", m.Host, m.OpenIncidents)
}
