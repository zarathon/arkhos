package migrations

import "embed"

// FS contains embedded PostgreSQL migration SQL files applied on server startup.
//
//go:embed *.sql
var FS embed.FS
