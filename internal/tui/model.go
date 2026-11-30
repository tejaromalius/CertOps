package tui

import (
	"crypto/tls"
	"fmt"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/cyberhub/certops/internal/backup"
	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/graph"
	"github.com/cyberhub/certops/internal/remediation"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

// Screen identifies one of the 12 console tabs.
type Screen int

const (
	ScreenDashboard Screen = iota
	ScreenCertificates
	ScreenBindings
	ScreenEndpoints
	ScreenTopology
	ScreenRenewals
	ScreenIncidents
	ScreenRemediation
	ScreenCleanup
	ScreenBackups
	ScreenHistory
	ScreenSettings
)

var screenNames = []string{
	"Dashboard",
	"Certificates",
	"Bindings",
	"Endpoints",
	"Topology",
	"Renewals",
	"Incidents",
	"Remediation",
	"Cleanup",
	"Backups",
	"History",
	"Settings",
}

// RefreshFunc re-runs collectors, TLS probes, and diagnosis asynchronously.
type RefreshFunc func() (domain.Snapshot, diagnose.Report, error)

// ApplyPlanFunc approves and executes a RemediationPlan, returning the execution ID.
type ApplyPlanFunc func(plan domain.RemediationPlan) (string, error)

// ProbeHostFunc probes an ad-hoc hostname and returns new observations.
type ProbeHostFunc func(hostname string) ([]domain.TLSObservation, error)

// ExportReportFunc writes the current diagnosis report to a file and returns its path.
type ExportReportFunc func(snap domain.Snapshot, rep diagnose.Report) (string, error)

// VerifyBackupsFunc verifies stored backup files and returns a summary string.
type VerifyBackupsFunc func() (string, error)

// RollbackExecFunc rolls back an execution by ID.
type RollbackExecFunc func(execID string) error

// CreateBackupFunc creates and verifies an encrypted backup from an input file.
type CreateBackupFunc func(inputSpec string) (sqlite.BackupRecord, error)

type refreshMsg struct {
	snap domain.Snapshot
	rep  diagnose.Report
	err  error
}

type applyMsg struct {
	execID string
	err    error
}

type probeHostMsg struct {
	host string
	obs  []domain.TLSObservation
	err  error
}

type backupCreatedMsg struct {
	rec sqlite.BackupRecord
	err error
}

type actionStatusMsg struct {
	msg string
	err error
}

// Model is the Bubble Tea application state.
type Model struct {
	Snap          domain.Snapshot
	Report        diagnose.Report
	Plans         []domain.RemediationPlan
	Backups       []sqlite.BackupRecord
	Executions    []sqlite.ExecutionRecord
	Graph         *graph.Graph
	Config        config.Config
	Refresh       RefreshFunc
	ApplyPlan     ApplyPlanFunc
	ProbeHost     ProbeHostFunc
	ExportReport  ExportReportFunc
	VerifyBackups VerifyBackupsFunc
	CreateBackup  CreateBackupFunc
	RollbackExec  RollbackExecFunc
	Refreshing    bool
	Applying      bool
	Confirming    bool
	PendingPlan   *domain.RemediationPlan
	PendingUndoID string
	ProbingHost   bool
	ProbeInput    string
	CreatingBkp   bool
	BackupInput   string
	StatusText    string
	StatusErr     bool
	Active        Screen
	Cursor        int
	Offset        int
	Detail        bool
	Searching     bool
	Query         string
	Width         int
	Height        int
}

// NewModel initializes the TUI model from a Snapshot, diagnostic Report, and Config.
func NewModel(snap domain.Snapshot, rep diagnose.Report, cfg config.Config) Model {
	plans, _ := remediation.ProposeBindingRepairPlans(snap, "", time.Now().UTC())
	return Model{
		Snap:   snap,
		Report: rep,
		Plans:  plans,
		Graph:  graph.BuildFromSnapshot(snap),
		Config: cfg,
		Active: ScreenDashboard,
		Detail: true, // Always show live inspector pane below lists to use screen space effectively
		Width:  120,
		Height: 36,
	}
}

func (m Model) Init() tea.Cmd {
	if m.Refreshing && m.Refresh != nil {
		fn := m.Refresh
		return func() tea.Msg {
			snap, rep, err := fn()
			return refreshMsg{snap: snap, rep: rep, err: err}
		}
	}
	return nil
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case refreshMsg:
		m.Refreshing = false
		if msg.err != nil {
			m.StatusErr = true
			m.StatusText = "Refresh failed: " + msg.err.Error()
			return m, nil
		}
		m.Snap = msg.snap
		m.Report = msg.rep
		m.Plans, _ = remediation.ProposeBindingRepairPlans(msg.snap, "", time.Now().UTC())
		m.Graph = graph.BuildFromSnapshot(msg.snap)
		m.Cursor = 0
		m.Offset = 0
		m.StatusErr = false
		m.StatusText = fmt.Sprintf("Refreshed (%d certs, %d bindings, %d probes)",
			len(msg.snap.Certificates), len(msg.snap.Bindings), len(msg.snap.Observations))
		return m, nil
	case applyMsg:
		m.Applying = false
		if msg.err != nil {
			m.StatusErr = true
			m.StatusText = "Apply failed: " + msg.err.Error()
			return m, nil
		}
		m.StatusErr = false
		m.StatusText = fmt.Sprintf("Committed execution %s — press [r] to rescan & verify.", msg.execID)
		return m, nil
	case probeHostMsg:
		if msg.err != nil {
			m.StatusErr = true
			m.StatusText = fmt.Sprintf("Probe %s failed: %v", msg.host, msg.err)
			return m, nil
		}
		m.Snap.Observations = append(m.Snap.Observations, msg.obs...)
		m.Report = diagnose.NewDefaultEngine().Evaluate(m.Snap, msg.host, time.Now().UTC())
		m.Plans, _ = remediation.ProposeBindingRepairPlans(m.Snap, "", time.Now().UTC())
		m.Graph = graph.BuildFromSnapshot(m.Snap)
		m.Active = ScreenEndpoints
		m.Cursor = 0
		m.Offset = 0
		m.StatusErr = false
		m.StatusText = fmt.Sprintf("Probed %s (%d observation(s))", msg.host, len(msg.obs))
		return m, nil
	case backupCreatedMsg:
		if msg.err != nil {
			m.StatusErr = true
			m.StatusText = "Backup failed: " + msg.err.Error()
		} else {
			m.Backups = append([]sqlite.BackupRecord{msg.rec}, m.Backups...)
			m.StatusErr = false
			m.StatusText = fmt.Sprintf("Created & verified backup %s", msg.rec.BackupPath)
		}
		return m, nil
	case actionStatusMsg:
		if msg.err != nil {
			m.StatusErr = true
			m.StatusText = msg.err.Error()
		} else {
			m.StatusErr = false
			m.StatusText = msg.msg
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.Width = msg.Width
		m.Height = msg.Height
	case tea.KeyMsg:
		if m.CreatingBkp {
			switch msg.Type {
			case tea.KeyEsc:
				m.CreatingBkp = false
				m.BackupInput = ""
			case tea.KeyEnter:
				spec := strings.TrimSpace(m.BackupInput)
				m.CreatingBkp = false
				m.BackupInput = ""
				if spec != "" && m.CreateBackup != nil {
					m.StatusErr = false
					m.StatusText = "Creating encrypted backup..."
					fn := m.CreateBackup
					return m, func() tea.Msg {
						rec, err := fn(spec)
						return backupCreatedMsg{rec: rec, err: err}
					}
				}
			case tea.KeyBackspace:
				if len(m.BackupInput) > 0 {
					m.BackupInput = m.BackupInput[:len(m.BackupInput)-1]
				}
			default:
				if msg.Type == tea.KeyRunes {
					m.BackupInput += string(msg.Runes)
				}
			}
			return m, nil
		}
		if m.ProbingHost {
			switch msg.Type {
			case tea.KeyEsc:
				m.ProbingHost = false
				m.ProbeInput = ""
			case tea.KeyEnter:
				host := strings.TrimSpace(m.ProbeInput)
				m.ProbingHost = false
				m.ProbeInput = ""
				if host != "" && m.ProbeHost != nil {
					m.StatusErr = false
					m.StatusText = fmt.Sprintf("Probing %s...", host)
					fn := m.ProbeHost
					return m, func() tea.Msg {
						obs, err := fn(host)
						return probeHostMsg{host: host, obs: obs, err: err}
					}
				}
			case tea.KeyBackspace:
				if len(m.ProbeInput) > 0 {
					m.ProbeInput = m.ProbeInput[:len(m.ProbeInput)-1]
				}
			default:
				if msg.Type == tea.KeyRunes {
					m.ProbeInput += string(msg.Runes)
				}
			}
			return m, nil
		}
		if m.Confirming {
			switch msg.String() {
			case "y", "Y":
				plan := m.PendingPlan
				undoID := m.PendingUndoID
				m.Confirming = false
				m.PendingPlan = nil
				m.PendingUndoID = ""
				if plan != nil && m.ApplyPlan != nil && !m.Applying {
					m.Applying = true
					m.StatusErr = false
					m.StatusText = fmt.Sprintf("Applying plan %s...", plan.ID)
					fn := m.ApplyPlan
					p := *plan
					return m, func() tea.Msg {
						execID, err := fn(p)
						return applyMsg{execID: execID, err: err}
					}
				} else if undoID != "" && m.RollbackExec != nil {
					fn := m.RollbackExec
					return m, func() tea.Msg {
						err := fn(undoID)
						return actionStatusMsg{msg: fmt.Sprintf("Rolled back execution %s", undoID), err: err}
					}
				}
			case "n", "N", "esc":
				m.Confirming = false
				m.PendingPlan = nil
				m.PendingUndoID = ""
				m.StatusErr = false
				m.StatusText = "Operation cancelled."
			}
			return m, nil
		}
		if m.Searching {
			switch msg.Type {
			case tea.KeyEsc, tea.KeyEnter:
				m.Searching = false
			case tea.KeyBackspace:
				if len(m.Query) > 0 {
					m.Query = m.Query[:len(m.Query)-1]
					m.Cursor = 0
					m.Offset = 0
				}
			default:
				if msg.Type == tea.KeyRunes {
					m.Query += string(msg.Runes)
					m.Cursor = 0
					m.Offset = 0
				}
			}
			return m, nil
		}

		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "tab", "l", "right":
			m.Active = Screen((int(m.Active) + 1) % len(screenNames))
			m.Cursor = 0
			m.Offset = 0
		case "shift+tab", "h", "left":
			m.Active = Screen((int(m.Active) - 1 + len(screenNames)) % len(screenNames))
			m.Cursor = 0
			m.Offset = 0
		case "j", "down":
			if rows := m.currentRows(); m.Cursor < len(rows)-1 {
				m.Cursor++
				m.ensureCursorVisible()
			}
		case "k", "up":
			if m.Cursor > 0 {
				m.Cursor--
				m.ensureCursorVisible()
			}
		case "/":
			m.Searching = true
		case "enter":
			if len(m.currentRows()) > 0 {
				m.Detail = !m.Detail
				m.ensureCursorVisible()
			}
		case "esc":
			if m.Query != "" {
				m.Query = ""
				m.Cursor = 0
				m.Offset = 0
			} else if m.Detail {
				m.Detail = false
			}
		case "a":
			if m.Active == ScreenRemediation && !m.Applying {
				if m.Config.Remediation.Mode == "read_only" {
					m.StatusErr = true
					m.StatusText = "Blocked: remediation.mode is read_only."
					return m, nil
				}
				rows := m.currentRows()
				if m.Cursor < len(rows) && rows[m.Cursor].Plan != nil {
					p := *rows[m.Cursor].Plan
					m.PendingPlan = &p
					m.Confirming = true
				} else {
					m.StatusErr = true
					m.StatusText = "Select a [PLAN] row to approve & apply."
				}
			}
		case "r":
			if m.Refresh != nil && !m.Refreshing {
				m.Refreshing = true
				m.StatusErr = false
				m.StatusText = "Scanning local inventory and probing endpoints..."
				fn := m.Refresh
				return m, func() tea.Msg {
					snap, rep, err := fn()
					return refreshMsg{snap: snap, rep: rep, err: err}
				}
			}
		case "g":
			if m.ProbeHost != nil {
				m.ProbingHost = true
				m.ProbeInput = ""
			}
		case "e":
			if m.ExportReport != nil {
				fn := m.ExportReport
				snap, rep := m.Snap, m.Report
				return m, func() tea.Msg {
					path, err := fn(snap, rep)
					return actionStatusMsg{msg: "Exported report: " + path, err: err}
				}
			}
		case "c":
			if m.Active == ScreenBackups && m.CreateBackup != nil {
				m.CreatingBkp = true
				m.BackupInput = ""
			}
		case "b":
			if m.VerifyBackups != nil {
				fn := m.VerifyBackups
				return m, func() tea.Msg {
					summary, err := fn()
					return actionStatusMsg{msg: summary, err: err}
				}
			}
		case "u":
			if m.Active == ScreenHistory && m.RollbackExec != nil {
				if m.Config.Remediation.Mode == "read_only" {
					m.StatusErr = true
					m.StatusText = "Blocked: remediation.mode is read_only."
					return m, nil
				}
				rows := m.currentRows()
				if m.Cursor < len(rows) && rows[m.Cursor].ExecID != "" {
					m.PendingUndoID = rows[m.Cursor].ExecID
					m.Confirming = true
				}
			}
		case "d":
			m.Active = ScreenIncidents
			m.Cursor = 0
			m.Offset = 0
		case "p":
			m.Active = ScreenRemediation
			m.Cursor = 0
			m.Offset = 0
		}
	}
	return m, nil
}

func (m Model) View() string {
	w := m.Width
	if w < 80 {
		w = 80
	}
	h := m.Height
	if h < 24 {
		h = 24
	}

	host := m.Snap.Host
	if host == "" {
		host = "local"
	}
	badge := readOnlyBadge.Render("READ-ONLY")
	if m.Refreshing {
		badge = warnStyle.Render("[SCANNING...]")
	} else if m.Config.Remediation.Mode != "read_only" && m.ApplyPlan != nil {
		badge = warnStyle.Render("[" + strings.ToUpper(m.Config.Remediation.Mode) + "]")
	}
	badgeW := lipgloss.Width(badge)
	titleText := fmt.Sprintf(" CertOps | Host: %s | Certs: %d | Bindings: %d | Probes: %d | Incidents: %d",
		host, len(m.Snap.Certificates), len(m.Snap.Bindings), len(m.Snap.Observations), len(m.Report.Incidents))
	header := headerStyle.Width(w - badgeW - 1).Render(titleText)

	var top strings.Builder
	top.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, header, " ", badge))
	top.WriteByte('\n')

	var tabs []string
	for i, name := range screenNames {
		label := name
		if Screen(i) == ScreenIncidents && len(m.Report.Incidents) > 0 {
			label = fmt.Sprintf("%s(%d)", name, len(m.Report.Incidents))
		}
		if Screen(i) == m.Active {
			tabs = append(tabs, activeTabStyle.Render(label))
		} else {
			tabs = append(tabs, inactiveTabStyle.Render(label))
		}
	}
	top.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, tabs...))
	top.WriteString("\n\n")

	if m.CreatingBkp {
		top.WriteString(fmt.Sprintf("Create backup (<pfx-path> [passphrase]): %s_", m.BackupInput))
		top.WriteString("\n\n")
	} else if m.ProbingHost {
		top.WriteString(fmt.Sprintf("Probe (<host> [--connect ip] [--no-sni] [--tls 1.2|1.3]): %s_", m.ProbeInput))
		top.WriteString("\n\n")
	} else if m.Searching {
		top.WriteString(fmt.Sprintf("Filter: %s_", m.Query))
		top.WriteString("\n\n")
	} else if m.Query != "" {
		top.WriteString(mutedStyle.Render(fmt.Sprintf("Filter: %q (Esc to clear)", m.Query)))
		top.WriteString("\n\n")
	}

	body := m.renderScreen(w)

	var footer strings.Builder
	if m.StatusText != "" {
		if m.StatusErr {
			footer.WriteString(criticalStyle.Render(m.StatusText))
		} else {
			footer.WriteString(okStyle.Render(m.StatusText))
		}
		footer.WriteByte('\n')
	}
	footer.WriteString(mutedStyle.Render("j/k: move  h/l/Tab: switch  /: filter  g: probe  e: export  c: new backup  b: verify backups  a: apply  u: rollback  r: rescan  q: quit"))
	// Pin footer to the bottom of the terminal and never exceed h lines.
	topStr := top.String()
	footerStr := footer.String()
	usedLines := strings.Count(topStr, "\n") + strings.Count(body, "\n") + strings.Count(footerStr, "\n") + 1
	padLines := h - usedLines
	if padLines < 1 {
		padLines = 1
	}

	out := topStr + body + strings.Repeat("\n", padLines) + footerStr
	// Hard-cap total lines to h so the top bar never scrolls off-screen in Windows PowerShell.
	if lines := strings.Split(out, "\n"); len(lines) > h {
		keepTop := strings.Count(topStr, "\n") + 1
		keepBot := strings.Count(footerStr, "\n") + 1
		midBudget := h - keepTop - keepBot
		if midBudget < 1 {
			midBudget = 1
		}
		mid := lines[keepTop : keepTop+midBudget]
		rebuilt := append([]string{}, lines[:keepTop]...)
		rebuilt = append(rebuilt, mid...)
		rebuilt = append(rebuilt, lines[len(lines)-keepBot:]...)
		out = strings.Join(rebuilt, "\n")
	}
	return out
}

type rowItem struct {
	Summary     string
	StatusLevel string // "ok", "warn", "crit", ""
	Detail      string
	Plan        *domain.RemediationPlan
	ExecID      string
}

func padCol(s string, width int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) > width {
		if width <= 3 {
			return string(runes[:width])
		}
		return string(runes[:width-3]) + "..."
	}
	if len(runes) < width {
		return s + strings.Repeat(" ", width-len(runes))
	}
	return s
}

func shortHash(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func (m Model) tableHeader(maxW int) string {
	switch m.Active {
	case ScreenCertificates:
		subjW := 32
		if maxW > 120 {
			subjW = 46
		}
		return fmt.Sprintf("  %s %s %s %s %s %s",
			padCol("THUMB", 10), padCol("VALIDITY", 9), padCol("STORE", 12), padCol("KEY", 10), padCol("SUBJECT", subjW), "ISSUER")
	case ScreenBindings:
		return fmt.Sprintf("  %s %s %s %s %s %s",
			padCol("KIND", 9), padCol("ADDRESS", 16), padCol("PORT", 5), padCol("HOSTNAME", 30), padCol("CERT", 10), "STORE")
	case ScreenEndpoints:
		return fmt.Sprintf("  %s %s %s %s %s %s",
			padCol("STATUS", 6), padCol("HOSTNAME", 34), padCol("DEST IP", 16), padCol("HTTP", 4), padCol("ORIGIN", 14), "LEAF")
	case ScreenRenewals:
		return fmt.Sprintf("  %s %s %s %s %s",
			padCol("STATE", 8), padCol("NAME", 28), padCol("VALIDATION", 16), padCol("INSTALL", 16), "HOSTNAMES")
	case ScreenIncidents:
		return fmt.Sprintf("  %s %s %s",
			padCol("SEV/CONF", 18), padCol("ID", 18), "TITLE")
	case ScreenRemediation:
		return fmt.Sprintf("  %s %s %s",
			padCol("TYPE", 8), padCol("ID", 28), "PROPOSED ACTION")
	case ScreenCleanup:
		return fmt.Sprintf("  %s %s %s %s",
			padCol("DECISION", 18), padCol("REFS", 5), padCol("SUBJECT", 30), "REASON")
	case ScreenBackups:
		return fmt.Sprintf("  %s %s %s %s",
			padCol("VERIFIED", 10), padCol("CERT", 14), padCol("CREATED", 22), "PATH")
	case ScreenHistory:
		return fmt.Sprintf("  %s %s %s %s",
			padCol("STATE", 12), padCol("EXECUTION ID", 24), padCol("PLAN ID", 24), "STARTED")
	default:
		return ""
	}
}

func certPriority(c domain.Certificate) int {
	score := 0
	for _, s := range c.Stores {
		if strings.EqualFold(s, "Root") || strings.EqualFold(s, "CA") {
			score += 10
		}
	}
	switch c.Validity {
	case domain.ValidityExpired:
		score += 0
	case domain.ValidityExpiring:
		score += 1
	default:
		score += 2
	}
	return score
}

func (m Model) currentRows() []rowItem {
	maxW := m.Width - 4
	if maxW < 80 {
		maxW = 80
	}
	subjW := 32
	if maxW > 120 {
		subjW = 46
	}

	var rows []rowItem
	switch m.Active {
	case ScreenCertificates:
		now := time.Now().UTC()
		certs := append([]domain.Certificate(nil), m.Snap.Certificates...)
		sort.SliceStable(certs, func(i, j int) bool {
			return certPriority(certs[i]) < certPriority(certs[j])
		})
		for _, c := range certs {
			store := "-"
			if len(c.Stores) > 0 {
				store = c.Stores[0]
			}
			days := int(c.NotAfter.Sub(now).Hours() / 24)
			lvl := "ok"
			if c.Validity == domain.ValidityExpired {
				lvl = "crit"
			} else if c.Validity == domain.ValidityExpiring {
				lvl = "warn"
			}
			rows = append(rows, rowItem{
				StatusLevel: lvl,
				Summary: fmt.Sprintf("%s %s %s %s %s %s",
					padCol(shortHash(c.SHA1Thumbprint, 10), 10),
					padCol(string(c.Validity), 9),
					padCol(store, 12),
					padCol(string(c.KeyStatus), 10),
					padCol(c.Subject, subjW),
					c.Issuer),
				Detail: fmt.Sprintf("IDENTITY\n  Subject:    %s\n  Issuer:     %s\n  SHA-1:      %s\n  SHA-256:    %s\nVALIDITY & DEPLOYMENT\n  Status:     %s (%d days remaining)\n  Window:     %s -> %s\n  Key:        %s (exportable=%v)\n  Deployment: %s | Stores: %v\nSANs\n  %v",
					c.Subject, c.Issuer, c.SHA1Thumbprint, c.SHA256, c.Validity, days,
					c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339),
					c.KeyStatus, c.KeyExportable, c.Deployment, c.Stores, c.SANDNSNames),
			})
		}
	case ScreenBindings:
		for _, b := range m.Snap.Bindings {
			host := b.Hostname
			if host == "" {
				host = "*"
			}
			ipStr := b.IPAddress.String()
			if !b.IPAddress.IsValid() {
				ipStr = "*"
			}
			rows = append(rows, rowItem{
				Summary: fmt.Sprintf("%s %s %s %s %s %s",
					padCol(string(b.Kind), 9),
					padCol(ipStr, 16),
					padCol(fmt.Sprintf("%d", b.Port), 5),
					padCol(host, 30),
					padCol(shortHash(b.CertSHA1, 10), 10),
					b.CertStore),
				Detail: fmt.Sprintf("BINDING\n  ID:         %s\n  Kind:       %s\n  Endpoint:   %s:%d (SNI: %s)\n  Cert SHA-1: %s (Store: %s)\nTLS POLICY\n  HTTP/2 disabled=%v | QUIC disabled=%v | OCSP disabled=%v | Revocation disabled=%v",
					b.ID, b.Kind, ipStr, b.Port, host, b.CertSHA1, b.CertStore,
					b.Policy.DisableHTTP2, b.Policy.DisableQUIC, b.Policy.DisableOCSPStapling, b.Policy.DisableRevocationCheck),
			})
		}
	case ScreenEndpoints:
		obsList := append([]domain.TLSObservation(nil), m.Snap.Observations...)
		sort.SliceStable(obsList, func(i, j int) bool {
			return !obsList[i].ValidationOK && obsList[j].ValidationOK
		})
		for _, o := range obsList {
			status, lvl := "FAIL", "crit"
			if o.ValidationOK {
				status, lvl = "PASS", "ok"
			}
			httpStr := "-"
			if o.HTTPStatus > 0 {
				httpStr = fmt.Sprintf("%d", o.HTTPStatus)
			}
			rows = append(rows, rowItem{
				StatusLevel: lvl,
				Summary: fmt.Sprintf("%s %s %s %s %s %s",
					padCol(status, 6),
					padCol(o.Hostname, 34),
					padCol(o.DestinationIP.String(), 16),
					padCol(httpStr, 4),
					padCol(o.Origin, 14),
					shortHash(o.LeafFingerprint, 12)),
				Detail: fmt.Sprintf("ENDPOINT\n  Hostname:      %s\n  Destination:   %s:%d (SNI: %s)\nTLS HANDSHAKE\n  Version:       %s | ALPN: %s | Latency: %s\n  Leaf SHA-256:  %s\nVERIFICATION\n  Trust Profile: %s | Valid: %v | HTTP: %d\n  Error:         %s",
					o.Hostname, o.DestinationIP, o.Port, o.SNI, tlsVersionName(o.TLSVersion), o.ALPN,
					o.Latency.Round(time.Millisecond), o.LeafFingerprint, o.TrustProfile, o.ValidationOK, o.HTTPStatus, o.ValidationError),
			})
		}
	case ScreenRenewals:
		for _, r := range m.Snap.Renewals {
			state, lvl := "disabled", "warn"
			if r.Enabled {
				state, lvl = "enabled", "ok"
			}
			val := r.ValidationPlugin
			if val == "" {
				val = "-"
			}
			inst := r.InstallPlugin
			if inst == "" {
				inst = "-"
			}
			rows = append(rows, rowItem{
				StatusLevel: lvl,
				Summary: fmt.Sprintf("%s %s %s %s %s",
					padCol(state, 8),
					padCol(r.Name, 28),
					padCol(val, 16),
					padCol(inst, 16),
					strings.Join(r.Hostnames, ", ")),
				Detail: fmt.Sprintf("RENEWAL\n  ID:         %s\n  Name:       %s\n  Enabled:    %v\nPLUGINS\n  Source:     %s\n  Validation: %s\n  Store:      %s\n  Install:    %s\nSCOPE\n  Hostnames:  %v\n  Last Error: %s",
					r.ID, r.Name, r.Enabled, r.SourcePlugin, val, r.StorePlugin, inst, r.Hostnames, r.LastError),
			})
		}
	case ScreenIncidents:
		for _, inc := range m.Report.Incidents {
			sevConf := fmt.Sprintf("%s/%s", strings.ToUpper(string(inc.Severity)), inc.Confidence)
			lvl := "warn"
			if inc.Severity == domain.SeverityCritical {
				lvl = "crit"
			}
			rows = append(rows, rowItem{
				StatusLevel: lvl,
				Summary: fmt.Sprintf("%s %s %s",
					padCol(sevConf, 18),
					padCol(inc.ID, 18),
					inc.Title),
				Detail: fmt.Sprintf("INCIDENT %s (%s / %s)\n  Root Cause: %s\n  Causes:     %v\n  Evidence:   %v\nREMEDIATION\n  Preferred:  %s\n  Rejected:   %s\n  Risks:      %v",
					inc.ID, inc.Severity, inc.Confidence, inc.PrimaryRootCause,
					inc.ContributingCauses, inc.AdditionalEvidence, inc.PreferredRemediation, inc.RejectedRemediation, inc.OutstandingRisks),
			})
		}
	case ScreenRemediation:
		for i := range m.Plans {
			p := &m.Plans[i]
			rows = append(rows, rowItem{
				StatusLevel: "ok",
				Plan:        p,
				Summary: fmt.Sprintf("%s %s %s",
					padCol("PLAN", 8),
					padCol(p.ID, 28),
					fmt.Sprintf("%d operation(s), expires %s", len(p.Operations), p.ExpiresAt.Format(time.RFC3339))),
				Detail: fmt.Sprintf("REMEDIATION PLAN\n  Plan ID:        %s\n  Incident:       %s\n  Mode:           %s\n  Requires Admin: %v\n  Press [a] to approve & apply, or run: certops apply %s --approve",
					p.ID, p.IncidentID, m.Config.Remediation.Mode, p.RequiresAdmin, p.ID),
			})
		}
		for _, inc := range m.Report.Incidents {
			if inc.PreferredRemediation != "" {
				rows = append(rows, rowItem{
					StatusLevel: "warn",
					Summary: fmt.Sprintf("%s %s %s",
						padCol("ACTION", 8),
						padCol(inc.ID, 28),
						inc.PreferredRemediation),
					Detail: fmt.Sprintf("RECOMMENDED ACTION\n  Incident:        %s\n  Root Cause:      %s\n  Action:          %s\n  Mode:            %s\n  Preserve Policy: %v",
						inc.ID, inc.PrimaryRootCause, inc.PreferredRemediation, m.Config.Remediation.Mode, m.Config.Remediation.PreserveTLSPolicies),
				})
			}
		}
	case ScreenCleanup:
		bMap := make(map[string]backup.BackupManifest, len(m.Backups))
		for _, bk := range m.Backups {
			bMap[strings.ToUpper(bk.CertSHA256)] = backup.BackupManifest{
				ID:           bk.ID,
				CertSHA256:   bk.CertSHA256,
				BackupPath:   bk.BackupPath,
				BackupSHA256: bk.BackupSHA256,
				Verified:     bk.Verified,
				CreatedAt:    bk.CreatedAt,
			}
		}
		audit := backup.AuditCleanupCandidates(m.Snap, bMap)
		for _, c := range audit.Candidates {
			lvl := ""
			switch c.Decision {
			case backup.DecisionRemovalReady:
				lvl = "ok"
			case backup.DecisionInvestigate:
				lvl = "warn"
			case backup.DecisionRetain:
				lvl = "crit"
			}
			rows = append(rows, rowItem{
				StatusLevel: lvl,
				Summary: fmt.Sprintf("%s %s %s %s",
					padCol(string(c.Decision), 18),
					padCol(fmt.Sprintf("%d", c.BindingRefs), 5),
					padCol(c.Subject, 30),
					c.Reason),
				Detail: fmt.Sprintf("CLEANUP CANDIDATE\n  Subject:     %s\n  SHA-1:       %s\n  SHA-256:     %s\n  Decision:    %s\n  BindingRefs: %d | HasBackup: %v\n  Stores:      %v\n  Reason:      %s",
					c.Subject, c.SHA1Thumbprint, c.SHA256, c.Decision, c.BindingRefs, c.HasBackup, c.Stores, c.Reason),
			})
		}
	case ScreenBackups:
		for _, bk := range m.Backups {
			v, lvl := "false", "warn"
			if bk.Verified {
				v, lvl = "true", "ok"
			}
			rows = append(rows, rowItem{
				StatusLevel: lvl,
				Summary: fmt.Sprintf("%s %s %s %s",
					padCol(v, 10),
					padCol(shortHash(bk.CertSHA256, 12), 14),
					padCol(bk.CreatedAt.Format(time.RFC3339), 22),
					bk.BackupPath),
				Detail: fmt.Sprintf("BACKUP\n  ID:       %s\n  Cert:     %s\n  SHA-256:  %s\n  Verified: %v\n  Path:     %s",
					bk.ID, bk.CertSHA256, bk.BackupSHA256, bk.Verified, bk.BackupPath),
			})
		}
	case ScreenHistory:
		for _, ex := range m.Executions {
			lvl := "ok"
			if ex.State == string(remediation.StateFailed) {
				lvl = "crit"
			} else if ex.State == string(remediation.StateRolledBack) {
				lvl = "warn"
			}
			rows = append(rows, rowItem{
				StatusLevel: lvl,
				ExecID:      ex.ID,
				Summary: fmt.Sprintf("%s %s %s %s",
					padCol(ex.State, 12),
					padCol(shortHash(ex.ID, 22), 24),
					padCol(ex.PlanID, 24),
					ex.StartedAt),
				Detail: fmt.Sprintf("EXECUTION\n  ID:       %s\n  Plan:     %s\n  Op:       %s\n  State:    %s\n  Started:  %s\n  Finished: %s\n  Error:    %s\n  Press [u] to roll back this execution.",
					ex.ID, ex.PlanID, ex.OperationID, ex.State, ex.StartedAt, ex.FinishedAt, ex.Error),
			})
		}
	}

	if m.Query == "" {
		return rows
	}
	q := strings.ToLower(m.Query)
	var filtered []rowItem
	for _, r := range rows {
		if strings.Contains(strings.ToLower(r.Summary), q) || strings.Contains(strings.ToLower(r.Detail), q) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return "-"
	}
}

func (m *Model) pageSize() int {
	h := m.Height
	if h <= 0 {
		h = 36
	}
	reserve := 10
	if m.Detail || m.Confirming {
		reserve = 22
	}
	if p := h - reserve; p > 4 {
		return p
	}
	return 4
}

func (m *Model) ensureCursorVisible() {
	ps := m.pageSize()
	if m.Cursor < m.Offset {
		m.Offset = m.Cursor
	}
	if m.Cursor >= m.Offset+ps {
		m.Offset = m.Cursor - ps + 1
	}
}

func (m Model) renderDashboard(w int) string {
	expired, expiring, valid := 0, 0, 0
	for _, c := range m.Snap.Certificates {
		switch c.Validity {
		case domain.ValidityExpired:
			expired++
		case domain.ValidityExpiring:
			expiring++
		case domain.ValidityValid:
			valid++
		}
	}
	passProbes, failProbes := 0, 0
	for _, o := range m.Snap.Observations {
		if o.ValidationOK {
			passProbes++
		} else {
			failProbes++
		}
	}
	enabledRen, disabledRen := 0, 0
	for _, r := range m.Snap.Renewals {
		if r.Enabled {
			enabledRen++
		} else {
			disabledRen++
		}
	}

	cardW := (w - 8) / 4
	if cardW < 22 {
		cardW = 22
	}

	cards := lipgloss.JoinHorizontal(lipgloss.Top,
		cardStyle.Width(cardW).Render(fmt.Sprintf("Certificates\nTotal: %d | Valid: %d\nExp: %s | Soon: %s",
			len(m.Snap.Certificates), valid,
			criticalStyle.Render(fmt.Sprintf("%d", expired)),
			warnStyle.Render(fmt.Sprintf("%d", expiring)))),
		" ",
		cardStyle.Width(cardW).Render(fmt.Sprintf("Bindings & IIS\nHTTP.sys: %d\nIIS Sites: %d",
			len(m.Snap.Bindings), len(m.Snap.Websites))),
		" ",
		cardStyle.Width(cardW).Render(fmt.Sprintf("TLS Probes\nPass: %s\nFail: %s",
			okStyle.Render(fmt.Sprintf("%d", passProbes)),
			criticalStyle.Render(fmt.Sprintf("%d", failProbes)))),
		" ",
		cardStyle.Width(cardW).Render(fmt.Sprintf("Lifecycle & Risk\nRenewals: %d/%d on\nIncidents: %s | Plans: %d",
			enabledRen, enabledRen+disabledRen,
			criticalStyle.Render(fmt.Sprintf("%d", len(m.Report.Incidents))),
			len(m.Plans))),
	)

	leftW := (w * 62) / 100
	rightW := w - leftW - 4
	if rightW < 26 {
		rightW = 26
	}

	var leftBox string
	if len(m.Report.Incidents) > 0 {
		inc := m.Report.Incidents[0]
		leftBox = alertCardStyle.Width(leftW).Render(fmt.Sprintf(
			"Primary Incident [%s / %s]\nTitle:  %s\nCause:  %s\nAction: %s",
			strings.ToUpper(string(inc.Severity)), inc.Confidence, inc.Title, inc.PrimaryRootCause, inc.PreferredRemediation))
	} else {
		leftBox = cardStyle.Width(leftW).Render("Primary Incident\nNo critical or high incidents detected.")
	}

	var colLines []string
	colLines = append(colLines, "Collector Health")
	var names []string
	for k := range m.Snap.CollectionStatus {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		st := m.Snap.CollectionStatus[k]
		if st.Status == domain.CollectionSuccess {
			colLines = append(colLines, fmt.Sprintf("  %-11s %s", k+":", okStyle.Render("OK")))
		} else {
			colLines = append(colLines, fmt.Sprintf("  %-11s %s (%s)", k+":", criticalStyle.Render(string(st.Status)), padCol(st.Error, 28)))
		}
	}
	if len(names) == 0 {
		if m.Refreshing {
			colLines = append(colLines, warnStyle.Render("  Scanning local inventory & probing TLS..."))
		} else {
			colLines = append(colLines, "  (no collectors run)")
		}
	}
	rightBox := cardStyle.Width(rightW).Render(strings.Join(colLines, "\n"))

	// Bottom overview panels: Failing Probes + Top Findings so Dashboard uses vertical space analytically.
	var probeLines []string
	probeLines = append(probeLines, "Endpoint Probe Highlights")
	obsSorted := append([]domain.TLSObservation(nil), m.Snap.Observations...)
	sort.SliceStable(obsSorted, func(i, j int) bool {
		return !obsSorted[i].ValidationOK && obsSorted[j].ValidationOK
	})
	limit := 6
	if len(obsSorted) < limit {
		limit = len(obsSorted)
	}
	for i := 0; i < limit; i++ {
		o := obsSorted[i]
		st := okStyle.Render("PASS")
		if !o.ValidationOK {
			st = criticalStyle.Render("FAIL")
		}
		probeLines = append(probeLines, fmt.Sprintf("  %s  %-30s  %-15s  %s",
			st, padCol(o.Hostname, 30), padCol(o.DestinationIP.String(), 15), padCol(o.ValidationError, 40)))
	}
	if limit == 0 {
		probeLines = append(probeLines, "  (no TLS observations)")
	}
	probeBox := cardStyle.Width(w - 2).Render(strings.Join(probeLines, "\n"))

	var sb strings.Builder
	sb.WriteString(cards)
	sb.WriteString("\n\n")
	sb.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, leftBox, "  ", rightBox))
	sb.WriteString("\n\n")
	sb.WriteString(probeBox)
	sb.WriteByte('\n')
	return sb.String()
}

func (m Model) renderScreen(w int) string {
	switch m.Active {
	case ScreenDashboard:
		return m.renderDashboard(w)
	case ScreenTopology:
		counts := make(map[graph.NodeKind]int)
		for _, n := range m.Graph.Nodes {
			counts[n.Kind]++
		}
		edgeCount := 0
		for _, list := range m.Graph.Outgoing {
			edgeCount += len(list)
		}
		return cardStyle.Width(w-2).Render(fmt.Sprintf("Dependency Graph Summary\n  Nodes:        %d\n  Edges:        %d\n  Certificates: %d\n  Stores:       %d\n  Bindings:     %d\n  Websites:     %d\n  Endpoints:    %d\n  Observations: %d\n  Renewals:     %d",
			len(m.Graph.Nodes), edgeCount,
			counts[graph.NodeCertificate], counts[graph.NodeStore], counts[graph.NodeBinding],
			counts[graph.NodeWebsite], counts[graph.NodeEndpoint], counts[graph.NodeObservation], counts[graph.NodeRenewal])) + "\n"
	case ScreenSettings:
		return cardStyle.Width(w-2).Render(fmt.Sprintf("Configuration\n  Remediation Mode:       %s\n  Require Backup:         %v\n  Preserve TLS Policies:  %v\n  Allow Binding Deletion: %v\n  SQLite Database:        %s",
			m.Config.Remediation.Mode, m.Config.Remediation.RequireBackup, m.Config.Remediation.PreserveTLSPolicies,
			m.Config.Remediation.AllowBindingDeletion, m.Config.Storage.Database)) + "\n"
	default:
		rows := m.currentRows()
		if len(rows) == 0 {
			return mutedStyle.Render("(no matching items)") + "\n"
		}
		var detailBox string
		if m.Confirming && m.PendingPlan != nil {
			detailBox = alertCardStyle.Width(w - 2).Render(fmt.Sprintf(
				"CONFIRM REMEDIATION\n  Plan:       %s (%d operation)\n  Mode:       %s\n  Admin Req:  %v\n\n  [y] Approve & Apply to live config   [n/Esc] Cancel",
				m.PendingPlan.ID, len(m.PendingPlan.Operations), m.Config.Remediation.Mode, m.PendingPlan.RequiresAdmin))
		} else if m.Confirming && m.PendingUndoID != "" {
			detailBox = alertCardStyle.Width(w - 2).Render(fmt.Sprintf(
				"CONFIRM ROLLBACK\n  Execution:  %s\n\n  [y] Roll back execution   [n/Esc] Cancel",
				m.PendingUndoID))
		} else if m.Detail && m.Cursor < len(rows) {
			detailBox = cardStyle.Width(w - 2).Render(rows[m.Cursor].Detail)
		}

		// Shrink visible row window dynamically by the actual rendered height of detailBox.
		ps := m.pageSize()
		if detailBox != "" {
			dLines := strings.Count(detailBox, "\n") + 2
			h := m.Height
			if h <= 0 {
				h = 36
			}
			avail := h - 10 - dLines
			if avail < 3 {
				avail = 3
			}
			if avail < ps {
				ps = avail
			}
		}

		start := m.Offset
		if m.Cursor < start {
			start = m.Cursor
		}
		if m.Cursor >= start+ps {
			start = m.Cursor - ps + 1
		}
		if start < 0 {
			start = 0
		}
		end := start + ps
		if end > len(rows) {
			end = len(rows)
		}
		maxW := w - 4
		if maxW < 40 {
			maxW = 40
		}

		var b strings.Builder
		b.WriteString(mutedStyle.Render(fmt.Sprintf("Showing %d-%d of %d", start+1, end, len(rows))))
		b.WriteByte('\n')
		if hdr := m.tableHeader(maxW); hdr != "" {
			b.WriteString(tableHeaderStyle.Render(padCol(hdr, maxW)))
			b.WriteByte('\n')
		}
		for i := start; i < end; i++ {
			lineText := padCol(rows[i].Summary, maxW)
			if i == m.Cursor {
				b.WriteString(selectedRowStyle.Render("> " + lineText))
			} else {
				switch rows[i].StatusLevel {
				case "crit":
					b.WriteString(criticalStyle.Render("  " + lineText))
				case "warn":
					b.WriteString(warnStyle.Render("  " + lineText))
				default:
					b.WriteString("  " + lineText)
				}
			}
			b.WriteByte('\n')
		}
		if detailBox != "" {
			b.WriteByte('\n')
			b.WriteString(detailBox)
			b.WriteByte('\n')
		}
		return b.String()
	}
}
