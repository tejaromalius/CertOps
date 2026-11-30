package security

import (
	"bytes"
	"strings"
	"testing"
)

func TestLoggerRedactsSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, "info", "json", true)
	logger.Info("testing redaction",
		"pfx_password", "super-secret-123",
		"api_token", "tok-999",
		"host", "prod-01",
	)

	out := buf.String()
	if strings.Contains(out, "super-secret-123") || strings.Contains(out, "tok-999") {
		t.Fatalf("secret leaked in log output: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in log output: %s", out)
	}
	if !strings.Contains(out, "prod-01") {
		t.Fatalf("expected non-secret field in log output: %s", out)
	}
}
