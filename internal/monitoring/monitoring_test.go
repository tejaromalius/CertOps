package monitoring

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
)

type countingNotifier struct{ count int }

func (c *countingNotifier) Name() string { return "counting" }
func (c *countingNotifier) Notify(_ context.Context, _ diagnose.Incident) error {
	c.count++
	return nil
}

func TestMetricsAndAlertDeduplication(t *testing.T) {
	now := time.Now().UTC()
	snap := domain.Snapshot{
		Host: "prod-01",
		Certificates: []domain.Certificate{
			{NotAfter: now.Add(10 * 24 * time.Hour), Deployment: domain.DeploymentBound},
		},
		Observations: []domain.TLSObservation{
			{ValidationOK: true, Latency: 20 * time.Millisecond},
		},
	}
	rep := diagnose.Report{
		Incidents: []diagnose.Incident{{ID: "INC-1", Title: "Test"}},
	}

	h := &MetricsHandler{}
	h.Update(ComputeMetrics(snap, rep, now))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, metric := range []string{"certops_tls_probe_success", "certops_open_incidents", "certops_certificate_days_remaining"} {
		if !strings.Contains(body, metric) {
			t.Fatalf("missing metric %s in:\n%s", metric, body)
		}
	}

	cn := &countingNotifier{}
	disp := &DeduplicatingDispatcher{Cooldown: time.Hour, Notifiers: []Notifier{cn}}
	disp.Dispatch(context.Background(), rep.Incidents, now)
	disp.Dispatch(context.Background(), rep.Incidents, now.Add(5*time.Minute))
	if cn.count != 1 {
		t.Fatalf("expected deduplication to send 1 alert, got %d", cn.count)
	}
}
