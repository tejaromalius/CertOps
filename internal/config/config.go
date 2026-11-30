// Package config loads and validates CertOps YAML configuration with safe defaults.
package config

import (
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds the full CertOps configuration.
type Config struct {
	Server      ServerConfig      `yaml:"server"`
	Discovery   DiscoveryConfig   `yaml:"discovery"`
	Domains     []string          `yaml:"domains"`
	Monitoring  MonitoringConfig  `yaml:"monitoring"`
	Probes      ProbesConfig      `yaml:"probes"`
	WinAcme     WinAcmeConfig     `yaml:"winacme"`
	Remediation RemediationConfig `yaml:"remediation"`
	Cleanup     CleanupConfig     `yaml:"cleanup"`
	Storage     StorageConfig     `yaml:"storage"`
	Logging     LoggingConfig     `yaml:"logging"`
}

type ServerConfig struct {
	Name     string `yaml:"name"`
	Platform string `yaml:"platform"`
	Timezone string `yaml:"timezone"`
}

type DiscoveryConfig struct {
	WindowsCertificateStores []string `yaml:"windows_certificate_stores"`
	IIS                      bool     `yaml:"iis"`
	HTTPSys                  bool     `yaml:"httpsys"`
	WinAcme                  bool     `yaml:"winacme"`
	Services                 bool     `yaml:"services"`
	PortProxy                bool     `yaml:"portproxy"`
}

type MonitoringConfig struct {
	TLSInterval       time.Duration    `yaml:"tls_interval"`
	BindingsInterval  time.Duration    `yaml:"bindings_interval"`
	InventoryInterval time.Duration    `yaml:"inventory_interval"`
	RenewalInterval   time.Duration    `yaml:"renewal_interval"`
	Workers           int              `yaml:"workers"`
	Timeout           time.Duration    `yaml:"timeout"`
	Expiration        ExpirationConfig `yaml:"expiration"`
}

type ExpirationConfig struct {
	WarningDays  int `yaml:"warning_days"`
	HighDays     int `yaml:"high_days"`
	CriticalDays int `yaml:"critical_days"`
}

type ProbesConfig struct {
	LocalInterfaces bool `yaml:"local_interfaces"`
	PublicEndpoints bool `yaml:"public_endpoints"`
	IPv4            bool `yaml:"ipv4"`
	IPv6            bool `yaml:"ipv6"`
	TestWithoutSNI  bool `yaml:"test_without_sni"`
	TestTLS12       bool `yaml:"test_tls12"`
	TestTLS13       bool `yaml:"test_tls13"`
}

type WinAcmeConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Directory    string `yaml:"directory"`
	ACMEEndpoint string `yaml:"acme_endpoint"`
}

type RemediationConfig struct {
	Mode                        string `yaml:"mode"`
	RequireBackup               bool   `yaml:"require_backup"`
	RequireLiveStateValidation  bool   `yaml:"require_live_state_validation"`
	PreserveTLSPolicies         bool   `yaml:"preserve_tls_policies"`
	RequireExternalVerification bool   `yaml:"require_external_verification"`
	AllowBindingDeletion        bool   `yaml:"allow_binding_deletion"`
	AllowCertificateRevocation  bool   `yaml:"allow_certificate_revocation"`
	AllowRootStoreMutation      bool   `yaml:"allow_root_store_mutation"`
	AllowServiceRestart         bool   `yaml:"allow_service_restart"`
	AllowBulkSNIMigration       bool   `yaml:"allow_bulk_sni_migration"`
}

type CleanupConfig struct {
	RequireVerifiedRecovery   bool `yaml:"require_verified_recovery"`
	PreservePrivateKeys       bool `yaml:"preserve_private_keys"`
	ProtectSystemCertificates bool `yaml:"protect_system_certificates"`
}

type StorageConfig struct {
	Database string `yaml:"database"`
}

type LoggingConfig struct {
	Level         string `yaml:"level"`
	Format        string `yaml:"format"`
	RedactSecrets bool   `yaml:"redact_secrets"`
}

// Default returns a safe, read-only-by-default configuration.
func Default() Config {
	return Config{
		Server: ServerConfig{
			Timezone: "UTC",
		},
		Discovery: DiscoveryConfig{
			WindowsCertificateStores: []string{"My", "WebHosting", "Root", "CA"},
			IIS:                      true,
			HTTPSys:                  true,
			WinAcme:                  true,
			Services:                 true,
			PortProxy:                true,
		},
		Monitoring: MonitoringConfig{
			TLSInterval:       60 * time.Second,
			BindingsInterval:  300 * time.Second,
			InventoryInterval: 900 * time.Second,
			RenewalInterval:   900 * time.Second,
			Workers:           8,
			Timeout:           10 * time.Second,
			Expiration: ExpirationConfig{
				WarningDays:  30,
				HighDays:     14,
				CriticalDays: 7,
			},
		},
		Probes: ProbesConfig{
			LocalInterfaces: true,
			PublicEndpoints: true,
			IPv4:            true,
			IPv6:            true,
			TestWithoutSNI:  true,
			TestTLS12:       true,
			TestTLS13:       true,
		},
		Remediation: RemediationConfig{
			Mode:                        "approval_required",
			RequireBackup:               true,
			RequireLiveStateValidation:  true,
			PreserveTLSPolicies:         true,
			RequireExternalVerification: true,
		},
		Cleanup: CleanupConfig{
			RequireVerifiedRecovery:   true,
			PreservePrivateKeys:       true,
			ProtectSystemCertificates: true,
		},
		Storage: StorageConfig{
			Database: "certops.db",
		},
		Logging: LoggingConfig{
			Level:         "info",
			Format:        "json",
			RedactSecrets: true,
		},
	}
}

// Load reads and validates a YAML configuration file on top of safe defaults.
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks invariants and fails closed on unsafe or invalid settings.
func (c Config) Validate() error {
	if c.Storage.Database == "" {
		return errors.New("storage.database must not be empty")
	}
	if c.Monitoring.Workers < 1 {
		return errors.New("monitoring.workers must be >= 1")
	}
	if c.Monitoring.Timeout <= 0 {
		return errors.New("monitoring.timeout must be > 0")
	}
	switch c.Remediation.Mode {
	case "approval_required", "read_only", "standing_policy":
	default:
		return fmt.Errorf("invalid remediation.mode %q", c.Remediation.Mode)
	}
	switch c.Logging.Format {
	case "json", "text":
	default:
		return fmt.Errorf("invalid logging.format %q", c.Logging.Format)
	}
	return nil
}
