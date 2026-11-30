package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cyberhub/certops/internal/backup"
	"github.com/cyberhub/certops/internal/config"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

func newCleanupCmd(cfgPath *string) *cobra.Command {
	var fixturePath string
	cmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Audit duplicate certificates and guarded removal eligibility",
	}

	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "Audit certificates for safe, reversible cleanup eligibility",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}
			snap := collectSnapshot(cmd.Context(), cfg, fixturePath, false)

			backupsMap := make(map[string]backup.BackupManifest)
			if store, err := sqlite.Open(cfg.Storage.Database); err == nil {
				if recs, err := store.ListBackups(cmd.Context()); err == nil {
					for _, r := range recs {
						backupsMap[strings.ToUpper(r.CertSHA256)] = backup.BackupManifest{
							ID:           r.ID,
							CertSHA256:   r.CertSHA256,
							BackupPath:   r.BackupPath,
							BackupSHA256: r.BackupSHA256,
							Verified:     r.Verified,
							CreatedAt:    r.CreatedAt,
						}
					}
				}
				_ = store.Close()
			}

			res := backup.AuditCleanupCandidates(snap, backupsMap)
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		},
	}
	auditCmd.Flags().StringVar(&fixturePath, "fixture", "", "Snapshot JSON fixture")

	cmd.AddCommand(auditCmd)
	return cmd
}

func newBackupCmd(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Create and verify encrypted certificate backups",
	}

	var passphrase string
	verifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify all recorded encrypted backups in SQLite",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}
			if passphrase == "" {
				passphrase = os.Getenv("CERTOPS_BACKUP_PASSPHRASE")
			}
			store, err := sqlite.Open(cfg.Storage.Database)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			recs, err := store.ListBackups(cmd.Context())
			if err != nil {
				return err
			}
			for _, r := range recs {
				_, vErr := backup.VerifyEncryptedBackup(backup.BackupManifest{
					ID:           r.ID,
					CertSHA256:   r.CertSHA256,
					BackupPath:   r.BackupPath,
					BackupSHA256: r.BackupSHA256,
				}, passphrase)
				if vErr != nil {
					fmt.Fprintf(cmd.OutOrStdout(), "[FAIL] %s (%s): %v\n", r.ID, r.BackupPath, vErr)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "[OK]   %s (%s)\n", r.ID, r.BackupPath)
				}
			}
			return nil
		},
	}
	verifyCmd.Flags().StringVar(&passphrase, "passphrase", "", "backup passphrase (or CERTOPS_BACKUP_PASSPHRASE)")

	var certSHA256, certSHA1, inFile, outFile, createPass string
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Create and verify an encrypted backup from a PFX/certificate file",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Default()
			if *cfgPath != "" {
				var err error
				cfg, err = config.Load(*cfgPath)
				if err != nil {
					return err
				}
			}
			if createPass == "" {
				createPass = os.Getenv("CERTOPS_BACKUP_PASSPHRASE")
			}
			raw, err := os.ReadFile(inFile)
			if err != nil {
				return err
			}
			m, err := backup.CreateEncryptedBackup(certSHA256, certSHA1, outFile, raw, createPass)
			if err != nil {
				return err
			}
			store, err := sqlite.Open(cfg.Storage.Database)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			if err := store.SaveBackup(cmd.Context(), sqlite.BackupRecord{
				ID:           m.ID,
				CertSHA256:   m.CertSHA256,
				BackupPath:   m.BackupPath,
				BackupSHA256: m.BackupSHA256,
				Verified:     m.Verified,
				CreatedAt:    m.CreatedAt,
			}); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created & verified encrypted backup %s -> %s\n", m.ID, m.BackupPath)
			return nil
		},
	}
	createCmd.Flags().StringVar(&certSHA256, "sha256", "", "certificate SHA-256 fingerprint")
	createCmd.Flags().StringVar(&certSHA1, "sha1", "", "certificate SHA-1 thumbprint")
	createCmd.Flags().StringVar(&inFile, "in", "", "input PFX/certificate file")
	createCmd.Flags().StringVar(&outFile, "out", "", "output encrypted backup path")
	createCmd.Flags().StringVar(&createPass, "passphrase", "", "backup passphrase (or CERTOPS_BACKUP_PASSPHRASE)")
	_ = createCmd.MarkFlagRequired("sha256")
	_ = createCmd.MarkFlagRequired("in")
	_ = createCmd.MarkFlagRequired("out")

	cmd.AddCommand(verifyCmd, createCmd)
	return cmd
}
