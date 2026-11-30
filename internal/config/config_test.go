package config

import (
	"path/filepath"
	"testing"
)

func TestLoadExampleConfig(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "certops.example.yaml")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("failed to load example config: %v", err)
	}
	if cfg.Remediation.Mode != "approval_required" {
		t.Errorf("expected approval_required, got %q", cfg.Remediation.Mode)
	}
	if cfg.Remediation.AllowBindingDeletion {
		t.Error("expected allow_binding_deletion to be false")
	}
	if !cfg.Logging.RedactSecrets {
		t.Error("expected redact_secrets to be true")
	}
}

func TestValidateRejectsUnsafeOrInvalid(t *testing.T) {
	cfg := Default()
	cfg.Remediation.Mode = "auto_everything"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid remediation.mode")
	}

	cfg = Default()
	cfg.Storage.Database = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for empty storage.database")
	}
}
