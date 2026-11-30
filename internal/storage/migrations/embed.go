// Package migrations embeds SQLite schema migrations.
package migrations

import "embed"

// FS contains ordered SQL migration files.
//
//go:embed *.sql
var FS embed.FS
