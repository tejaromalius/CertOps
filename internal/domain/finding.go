package domain

// Severity ranks the operational impact of a diagnostic finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Confidence ranks how strongly direct evidence supports a finding.
type Confidence string

const (
	ConfidenceConfirmed Confidence = "confirmed"
	ConfidenceProbable  Confidence = "probable"
	ConfidencePossible  Confidence = "possible"
	ConfidenceUnknown   Confidence = "unknown"
)

// Evidence links a finding to a concrete observation or configuration record.
type Evidence struct {
	Kind    string `json:"kind"`
	Source  string `json:"source"`
	Summary string `json:"summary"`
}

// Finding represents a single deterministic rule evaluation result.
type Finding struct {
	ID                string     `json:"id"`
	RuleID            string     `json:"rule_id"`
	Severity          Severity   `json:"severity"`
	Confidence        Confidence `json:"confidence"`
	Title             string     `json:"title"`
	Explanation       string     `json:"explanation"`
	RootCause         string     `json:"root_cause"`
	Evidence          []Evidence `json:"evidence,omitempty"`
	Unknowns          []string   `json:"unknowns,omitempty"`
	AffectedResources []string   `json:"affected_resources,omitempty"`
	SuggestedTests    []string   `json:"suggested_tests,omitempty"`
	RemediationIDs    []string   `json:"remediation_ids,omitempty"`
}

// Valid reports whether s is a recognized Severity constant.
func (s Severity) Valid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

// Valid reports whether c is a recognized Confidence constant.
func (c Confidence) Valid() bool {
	switch c {
	case ConfidenceConfirmed, ConfidenceProbable, ConfidencePossible, ConfidenceUnknown:
		return true
	default:
		return false
	}
}
