// Package security provides log redaction, approval checks, and OS-level locking.
package security

import (
	"io"
	"log/slog"
	"strings"
)

var sensitiveKeys = []string{
	"password",
	"secret",
	"token",
	"private_key",
	"pfx_password",
	"api_key",
	"credential",
}

// NewLogger creates a structured slog.Logger with optional secret redaction.
func NewLogger(w io.Writer, level, format string, redact bool) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{
		Level: lvl,
	}
	if redact {
		opts.ReplaceAttr = redactAttr
	}

	var handler slog.Handler
	if strings.EqualFold(format, "text") {
		handler = slog.NewTextHandler(w, opts)
	} else {
		handler = slog.NewJSONHandler(w, opts)
	}
	return slog.New(handler)
}

func redactAttr(_ []string, a slog.Attr) slog.Attr {
	lower := strings.ToLower(a.Key)
	for _, k := range sensitiveKeys {
		if strings.Contains(lower, k) {
			return slog.String(a.Key, "[REDACTED]")
		}
	}
	return a
}
