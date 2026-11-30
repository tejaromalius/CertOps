package diagnose

import (
	"time"

	"github.com/cyberhub/certops/internal/diagnose/rules"
	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/graph"
)

// Report is the complete output of a diagnostic run.
type Report struct {
	SnapshotID string            `json:"snapshot_id"`
	Host       string            `json:"host"`
	Target     string            `json:"target,omitempty"`
	EvaluatedAt time.Time        `json:"evaluated_at"`
	Findings   []domain.Finding  `json:"findings"`
	Incidents  []Incident        `json:"incidents"`
}

// Engine runs all registered deterministic rules and correlates findings into incidents.
type Engine struct {
	rules []rules.DiagnosticRule
}

// NewDefaultEngine constructs an Engine with all 35 built-in rules.
func NewDefaultEngine() *Engine {
	var all []rules.DiagnosticRule
	all = append(all, rules.CertificateRules()...)
	all = append(all, rules.BindingRules()...)
	all = append(all, rules.NetworkRules()...)
	all = append(all, rules.TLSRules()...)
	all = append(all, rules.RenewalRules()...)
	all = append(all, rules.CleanupRules()...)
	return &Engine{rules: all}
}

// Evaluate executes every rule deterministically and correlates findings.
func (e *Engine) Evaluate(snap domain.Snapshot, target string, now time.Time) Report {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	g := graph.BuildFromSnapshot(snap)
	ctx := rules.EvalContext{
		Snapshot: snap,
		Graph:    g,
		Now:      now,
	}

	var findings []domain.Finding
	for _, r := range e.rules {
		findings = append(findings, r.Evaluate(ctx)...)
	}

	incidents := Correlate(snap, findings)
	return Report{
		SnapshotID:  snap.ID,
		Host:        snap.Host,
		Target:      target,
		EvaluatedAt: now,
		Findings:    findings,
		Incidents:   incidents,
	}
}
