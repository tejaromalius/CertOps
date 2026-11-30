package cli

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/backup"
	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/probe"
	"github.com/cyberhub/certops/internal/remediation"
	"github.com/cyberhub/certops/internal/reporting"
	"github.com/cyberhub/certops/internal/storage/sqlite"
	"github.com/cyberhub/certops/internal/tui"
)

func runTUI(ctx context.Context, cfgPath *string, fixturePath, snapshotID string, noProbe bool) error {
	cfg := config.Default()
	if cfgPath != nil && *cfgPath != "" {
		var err error
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			return err
		}
	}

	var snap domain.Snapshot
	deferLoad := false
	if snapshotID != "" {
		store, err := sqlite.Open(cfg.Storage.Database)
		if err != nil {
			return err
		}
		defer func() { _ = store.Close() }()
		snap, err = store.LoadSnapshot(ctx, snapshotID)
		if err != nil {
			return err
		}
	} else if fixturePath != "" {
		snap = collectSnapshot(ctx, cfg, fixturePath, false)
	} else {
		host, _ := os.Hostname()
		if cfg.Server.Name != "" {
			host = cfg.Server.Name
		}
		snap = domain.Snapshot{Host: host, CollectedAt: time.Now().UTC()}
		deferLoad = true
	}

	rep := diagnose.NewDefaultEngine().Evaluate(snap, "", time.Now().UTC())
	model := tui.NewModel(snap, rep, cfg)
	if deferLoad {
		model.Refreshing = true
		model.StatusText = "Scanning local inventory and probing endpoints..."
	}
	if store, err := sqlite.Open(cfg.Storage.Database); err == nil {
		if bks, err := store.ListBackups(ctx); err == nil {
			model.Backups = bks
		}
		if exs, err := store.ListExecutions(ctx, 50); err == nil {
			model.Executions = exs
		}
		_ = store.Close()
	}
	if snapshotID == "" {
		model.Refresh = func() (domain.Snapshot, diagnose.Report, error) {
			s := collectSnapshot(context.Background(), cfg, fixturePath, !noProbe)
			if store, err := sqlite.Open(cfg.Storage.Database); err == nil {
				_ = store.SaveSnapshot(context.Background(), s)
				_ = store.Close()
			}
			r := diagnose.NewDefaultEngine().Evaluate(s, "", time.Now().UTC())
			return s, r, nil
		}
	}
	model.ApplyPlan = func(plan domain.RemediationPlan) (string, error) {
		store, err := sqlite.Open(cfg.Storage.Database)
		if err != nil {
			return "", err
		}
		defer func() { _ = store.Close() }()
		if err := store.SavePlan(context.Background(), plan); err != nil {
			return "", err
		}
		who := "tui-operator"
		if u, err := user.Current(); err == nil {
			who = u.Username
		}
		if err := store.RecordApproval(context.Background(), uuid.NewString(), plan.ID, who, time.Now().UTC()); err != nil {
			return "", err
		}
		runner := &remediation.Runner{
			Store:    store,
			DBPath:   cfg.Storage.Database,
			Executor: remediation.WindowsExecutor{},
		}
		return runner.ExecutePlan(context.Background(), plan, time.Now().UTC())
	}
	model.ProbeHost = func(input string) ([]domain.TLSObservation, error) {
		fields := strings.Fields(input)
		if len(fields) == 0 {
			return nil, fmt.Errorf("hostname required")
		}
		hostname := fields[0]
		var (
			connectIP string
			noSNI     bool
			tlsVer    uint16
		)
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "--no-sni":
				noSNI = true
			case "--connect":
				if i+1 < len(fields) {
					connectIP = fields[i+1]
					i++
				}
			case "--tls":
				if i+1 < len(fields) {
					switch fields[i+1] {
					case "1.2":
						tlsVer = tls.VersionTLS12
					case "1.3":
						tlsVer = tls.VersionTLS13
					}
					i++
				}
			}
		}

		var ips []netip.Addr
		port := uint16(443)
		if connectIP != "" {
			if ap, err := netip.ParseAddrPort(connectIP); err == nil {
				ips = []netip.Addr{ap.Addr()}
				port = ap.Port()
			} else if addr, err := netip.ParseAddr(connectIP); err == nil {
				ips = []netip.Addr{addr}
			} else {
				return nil, fmt.Errorf("invalid --connect %q", connectIP)
			}
		} else {
			dnsRes, err := probe.ResolveDNS(context.Background(), hostname, "", cfg.Monitoring.Timeout)
			if err != nil {
				return nil, err
			}
			ips = dnsRes.Addrs
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses for %s", hostname)
		}

		var out []domain.TLSObservation
		for idx, ip := range ips {
			obs, _ := probe.ProbeTLS(context.Background(), probe.ProbeTarget{
				ProbeID:    fmt.Sprintf("tui-%d", idx+1),
				Origin:     "tui-adhoc",
				Hostname:   hostname,
				DestIP:     ip,
				Port:       port,
				DisableSNI: noSNI,
				Diagnostic: true,
				TLSVersion: tlsVer,
				CheckHTTP:  true,
				Timeout:    cfg.Monitoring.Timeout,
			})
			out = append(out, obs)
		}
		return out, nil
	}
	model.CreateBackup = func(spec string) (sqlite.BackupRecord, error) {
		parts := strings.Fields(spec)
		if len(parts) == 0 {
			return sqlite.BackupRecord{}, fmt.Errorf("file path required")
		}
		inFile := parts[0]
		pass := os.Getenv("CERTOPS_BACKUP_PASSPHRASE")
		if len(parts) > 1 {
			pass = parts[1]
		}
		raw, err := os.ReadFile(inFile)
		if err != nil {
			return sqlite.BackupRecord{}, err
		}
		sum := sha256.Sum256(raw)
		certSHA := hex.EncodeToString(sum[:])
		outPath := filepath.Join("backups", filepath.Base(inFile)+".certops.enc")
		m, err := backup.CreateEncryptedBackup(certSHA, "", outPath, raw, pass)
		if err != nil {
			return sqlite.BackupRecord{}, err
		}
		rec := sqlite.BackupRecord{
			ID:           m.ID,
			CertSHA256:   m.CertSHA256,
			BackupPath:   m.BackupPath,
			BackupSHA256: m.BackupSHA256,
			Verified:     m.Verified,
			CreatedAt:    m.CreatedAt,
		}
		store, err := sqlite.Open(cfg.Storage.Database)
		if err != nil {
			return sqlite.BackupRecord{}, err
		}
		defer func() { _ = store.Close() }()
		if err := store.SaveBackup(context.Background(), rec); err != nil {
			return sqlite.BackupRecord{}, err
		}
		return rec, nil
	}
	model.ExportReport = func(s domain.Snapshot, r diagnose.Report) (string, error) {
		outPath := fmt.Sprintf("certops-report-%s.txt", time.Now().UTC().Format("20060102-150405"))
		f, err := os.Create(outPath)
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		reporting.WriteDiagnosisText(f, s, r, nil)
		return outPath, nil
	}
	model.VerifyBackups = func() (string, error) {
		store, err := sqlite.Open(cfg.Storage.Database)
		if err != nil {
			return "", err
		}
		defer func() { _ = store.Close() }()
		recs, err := store.ListBackups(context.Background())
		if err != nil {
			return "", err
		}
		okCount := 0
		for _, r := range recs {
			raw, err := os.ReadFile(r.BackupPath)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(raw)
			if r.BackupSHA256 == "" || hex.EncodeToString(sum[:]) == r.BackupSHA256 {
				okCount++
			}
		}
		return fmt.Sprintf("Verified %d/%d backup file(s) (SHA-256)", okCount, len(recs)), nil
	}
	model.RollbackExec = func(execID string) error {
		store, err := sqlite.Open(cfg.Storage.Database)
		if err != nil {
			return err
		}
		defer func() { _ = store.Close() }()
		rec, err := store.LoadExecution(context.Background(), execID)
		if err != nil {
			return err
		}
		plan, err := store.LoadPlan(context.Background(), rec.PlanID)
		if err != nil {
			return err
		}
		exec := remediation.WindowsExecutor{}
		now := time.Now().UTC()
		for _, op := range plan.Operations {
			if op.ID != rec.OperationID {
				continue
			}
			if op.Kind == domain.OpUpdateBinding {
				var before remediation.BindingMutationState
				if err := json.Unmarshal(op.BeforeState, &before); err == nil && before.CertNotAfter != "" {
					if na, err := time.Parse(time.RFC3339, before.CertNotAfter); err == nil && now.After(na) {
						return fmt.Errorf("previous cert %s is expired; use CLI `certops rollback --force-expired`", before.CertSHA1)
					}
				}
			}
			if err := exec.Rollback(context.Background(), op); err != nil {
				return err
			}
			rec.State = string(remediation.StateRolledBack)
			rec.FinishedAt = now.Format(time.RFC3339)
			return store.UpsertExecution(context.Background(), rec)
		}
		return nil
	}
	p := tea.NewProgram(model, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func newTUICmd(cfgPath *string) *cobra.Command {
	var (
		fixturePath string
		snapshotID  string
		noProbe     bool
	)

	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Launch the interactive CertOps terminal console",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runTUI(cmd.Context(), cfgPath, fixturePath, snapshotID, noProbe)
		},
	}

	cmd.Flags().StringVar(&fixturePath, "fixture", "", "load a Snapshot JSON fixture")
	cmd.Flags().StringVar(&snapshotID, "snapshot", "", "load a stored SQLite snapshot ID")
	cmd.Flags().BoolVar(&noProbe, "no-probe", false, "skip live TLS probing on startup/refresh")
	return cmd
}
