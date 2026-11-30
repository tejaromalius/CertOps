package tui

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/cyberhub/certops/internal/collectors"
	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
)

func loadFixtureModel(t *testing.T) Model {
	t.Helper()
	fixture := filepath.Join("..", "..", "testdata", "incidents", "expired-shared-binding", "snapshot.json")
	var snap domain.Snapshot
	collectors.RunAll(context.Background(), []collectors.Collector{
		collectors.FixtureCollector{Path: fixture},
	}, &snap)
	rep := diagnose.NewDefaultEngine().Evaluate(snap, "app.example.com", time.Date(2026, 11, 30, 10, 5, 0, 0, time.UTC))
	return NewModel(snap, rep, config.Default())
}

func TestTUINavigationSearchAndDetail(t *testing.T) {
	m := loadFixtureModel(t)

	// Dashboard renders summary cards.
	view := m.View()
	if !strings.Contains(view, "Certificates") || !strings.Contains(view, "Incidents") {
		t.Fatalf("expected Dashboard cards in view:\n%s", view)
	}

	// Tab to Certificates.
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = next.(Model)
	if m.Active != ScreenCertificates {
		t.Fatalf("expected ScreenCertificates, got %v", m.Active)
	}

	// Move down with 'j' and open detail with Enter.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m = next.(Model)
	if m.Cursor != 1 {
		t.Fatalf("expected cursor=1, got %d", m.Cursor)
	}
	// Detail inspector is visible by default; Enter toggles it.
	if !m.Detail || !strings.Contains(m.View(), "SHA-256:") {
		t.Fatalf("expected detail pane in view:\n%s", m.View())
	}

	// Filter with '/' -> 'beef0001'.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	m = next.(Model)
	for _, r := range "beef0001" {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(Model)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if len(m.currentRows()) != 1 {
		t.Fatalf("expected 1 filtered certificate, got %d", len(m.currentRows()))
	}

	// Jump to Incidents via 'd'.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = next.(Model)
	if m.Active != ScreenIncidents {
		t.Fatalf("expected ScreenIncidents, got %v", m.Active)
	}

	// Trigger live refresh via 'r'.
	m.Refresh = func() (domain.Snapshot, diagnose.Report, error) {
		return m.Snap, m.Report, nil
	}
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m = next.(Model)
	if !m.Refreshing || cmd == nil {
		t.Fatal("expected 'r' to start async refresh command")
	}
	next, _ = m.Update(cmd())
	m = next.(Model)
	if m.Refreshing || !strings.Contains(m.StatusText, "Refreshed") {
		t.Fatalf("expected Refreshed status after refreshMsg, got %q", m.StatusText)
	}

	// Jump to Remediation via 'p', open confirmation via 'a', cancel via 'n', then approve via 'a' + 'y'.
	applied := false
	m.ApplyPlan = func(p domain.RemediationPlan) (string, error) {
		applied = true
		return "exec-999", nil
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m = next.(Model)
	if m.Active != ScreenRemediation || len(m.Plans) == 0 {
		t.Fatalf("expected ScreenRemediation with plans, got active=%v plans=%d", m.Active, len(m.Plans))
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	if !m.Confirming || !strings.Contains(m.View(), "CONFIRM REMEDIATION") {
		t.Fatalf("expected confirmation prompt in view:\n%s", m.View())
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m = next.(Model)
	if m.Confirming || applied {
		t.Fatal("expected 'n' to cancel without applying")
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	next, applyCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = next.(Model)
	if applyCmd == nil {
		t.Fatal("expected 'y' to return async apply command")
	}
	next, _ = m.Update(applyCmd())
	m = next.(Model)
	if !applied || !strings.Contains(m.StatusText, "exec-999") {
		t.Fatalf("expected exec-999 commit status, got applied=%v status=%q", applied, m.StatusText)
	}

	// Verify read_only mode blocks 'a' apply.
	m.Config.Remediation.Mode = "read_only"
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	if m.Confirming || !strings.Contains(m.StatusText, "read_only") {
		t.Fatalf("expected read_only to block remediation, got confirming=%v status=%q", m.Confirming, m.StatusText)
	}
}
