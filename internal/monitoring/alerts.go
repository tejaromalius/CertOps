package monitoring

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/cyberhub/certops/internal/diagnose"
)

// Notifier delivers correlated incident alerts to an external channel.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, inc diagnose.Incident) error
}

// WebhookNotifier sends incident payloads as JSON HTTP POST (generic or Teams webhook).
type WebhookNotifier struct {
	URL    string
	Client *http.Client
}

func (w WebhookNotifier) Name() string { return "webhook" }

func (w WebhookNotifier) Notify(ctx context.Context, inc diagnose.Incident) error {
	body, err := json.Marshal(inc)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// DeduplicatingDispatcher ensures the same correlated incident only alerts once per cooldown.
type DeduplicatingDispatcher struct {
	Cooldown  time.Duration
	Notifiers []Notifier

	mu       sync.Mutex
	lastSent map[string]time.Time
}

// Dispatch sends each incident at most once per Cooldown window.
func (d *DeduplicatingDispatcher) Dispatch(ctx context.Context, incidents []diagnose.Incident, now time.Time) int {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	d.mu.Lock()
	if d.lastSent == nil {
		d.lastSent = make(map[string]time.Time)
	}
	var toSend []diagnose.Incident
	for _, inc := range incidents {
		if prev, ok := d.lastSent[inc.ID]; ok && now.Sub(prev) < d.Cooldown {
			continue
		}
		d.lastSent[inc.ID] = now
		toSend = append(toSend, inc)
	}
	d.mu.Unlock()

	sent := 0
	for _, inc := range toSend {
		for _, n := range d.Notifiers {
			if err := n.Notify(ctx, inc); err == nil {
				sent++
			}
		}
	}
	return sent
}
