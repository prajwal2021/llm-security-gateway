// Package migrate applies the gateway's Postgres schema.
//
// The SQL is embedded in the binary, so the schema a build expects and the
// schema it can create are the same artefact: there is no separate migration
// image to keep in step, and the gateway can bring up an empty managed
// database on its own.
package migrate

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed sql/*.sql
var schemaFS embed.FS

//go:embed seed/*.sql
var seedFS embed.FS

// lockID serialises migrators. When a rollout starts several replicas at
// once, each tries to migrate; the advisory lock makes them take turns, and
// all but the first find nothing left to do.
const lockID = 0x6c6c6d736563 // "llmsec"

// Run applies every schema migration that has not been applied yet, in file
// name order. With seedDemo it also loads the demo tenants (once).
func Run(ctx context.Context, pool *pgxpool.Pool, seedDemo bool) (applied []string, err error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()

	// Session-level lock on a dedicated connection: held across the per-file
	// transactions below, released explicitly (or by the server if this
	// process dies).
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, int64(lockID)); err != nil {
		return nil, err
	}
	defer conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, int64(lockID)) //nolint:errcheck

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    TEXT PRIMARY KEY,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}

	sets := []struct {
		prefix string
		fsys   embed.FS
		dir    string
	}{{"schema/", schemaFS, "sql"}}
	if seedDemo {
		sets = append(sets, struct {
			prefix string
			fsys   embed.FS
			dir    string
		}{"seed/", seedFS, "seed"})
	}

	for _, set := range sets {
		names, err := fs.Glob(set.fsys, set.dir+"/*.sql")
		if err != nil {
			return applied, err
		}
		sort.Strings(names)
		for _, name := range names {
			version := set.prefix + name[len(set.dir)+1:]
			var exists bool
			if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&exists); err != nil {
				return applied, err
			}
			if exists {
				continue
			}
			sql, err := set.fsys.ReadFile(name)
			if err != nil {
				return applied, err
			}
			// One transaction per file: Postgres DDL is transactional, so a
			// migration either applies completely and is recorded, or leaves
			// no trace and is retried on the next start.
			err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, string(sql)); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version)
				return err
			})
			if err != nil {
				return applied, fmt.Errorf("migration %s: %w", version, err)
			}
			applied = append(applied, version)
		}
	}
	return applied, nil
}
