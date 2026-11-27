// Package migrations embeds the ordered SQL schema migrations applied by
// db.Migrate. Files are append-only: never edit an applied migration, add a
// new numbered file instead.
package migrations

import "embed"

// FS holds every NNNN_name.sql file.
//
//go:embed *.sql
var FS embed.FS
