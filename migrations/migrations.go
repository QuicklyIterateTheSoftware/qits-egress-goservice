// Package migrations embeds the SQL schema migrations for qits-egress-goservice.
package migrations

import (
	"context"
	"embed"

	"qits.wohlben.eu/qits-integrations-golib/db"
)

// FS holds every V000N__*.sql migration in version order.
//
//go:embed *.sql
var FS embed.FS

// Apply runs all unapplied migrations on pool under Postgres advisory lock.
func Apply(ctx context.Context, pool *db.Pool) (int, error) {
	return db.Migrate(ctx, pool, FS, db.MigrateOptions{})
}
