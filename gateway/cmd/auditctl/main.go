// Command auditctl verifies and checkpoints the audit chain.
//
//	auditctl verify [-tenant ID]      walk every chain from genesis; exit 1 on any break
//	auditctl checkpoint [-tenant ID]  sign the current head of each chain
//	auditctl tail -tenant ID [-n 20]  print the most recent records
//
// DATABASE_URL selects the database. AUDIT_SIGNING_KEY is the checkpoint key;
// it must come from outside the database (a secret manager), otherwise whoever
// can rewrite the log can also re-sign it.
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/llm-security-gateway/gateway/internal/audit"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	tenantID := fs.String("tenant", "", "tenant id (default: all tenants)")
	n := fs.Int("n", 20, "rows to print (tail)")
	_ = fs.Parse(os.Args[2:])

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		fatal(err)
	}
	defer pool.Close()
	var key []byte
	if k := os.Getenv("AUDIT_SIGNING_KEY"); k != "" {
		key = []byte(k)
	}

	switch cmd {
	case "verify":
		ok := true
		for _, id := range tenants(ctx, pool, *tenantID) {
			rep := audit.VerifyTenant(ctx, pool, id, key)
			if rep.Err != nil {
				ok = false
				fmt.Printf("FAIL  %-12s rows=%d  %v\n", id, rep.Rows, rep.Err)
				continue
			}
			fmt.Printf("OK    %-12s rows=%d head_seq=%d checkpoints_verified=%d\n", id, rep.Rows, rep.HeadSeq, rep.CheckpointsOK)
		}
		if !ok {
			os.Exit(1)
		}
	case "checkpoint":
		if key == nil {
			fatal(fmt.Errorf("AUDIT_SIGNING_KEY is required to sign checkpoints"))
		}
		for _, id := range tenants(ctx, pool, *tenantID) {
			seq, err := audit.Checkpoint(ctx, pool, id, key)
			if err != nil {
				fatal(err)
			}
			fmt.Printf("checkpoint  %-12s seq=%d\n", id, seq)
		}
	case "tail":
		if *tenantID == "" {
			fatal(fmt.Errorf("-tenant is required"))
		}
		rows, err := pool.Query(ctx,
			`SELECT seq, ts, request_id, event_type, payload, hash FROM audit_log
			  WHERE tenant_id = $1 ORDER BY seq DESC LIMIT $2`, *tenantID, *n)
		if err != nil {
			fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var (
				seq                 int64
				ts                  time.Time
				reqID, typ, payload string
				hash                []byte
			)
			if err := rows.Scan(&seq, &ts, &reqID, &typ, &payload, &hash); err != nil {
				fatal(err)
			}
			fmt.Printf("%6d  %s  %-18s %s  %s  %s\n", seq, ts.UTC().Format(time.RFC3339Nano), typ, hex.EncodeToString(hash[:6]), reqID, payload)
		}
	default:
		usage()
	}
}

func tenants(ctx context.Context, pool *pgxpool.Pool, only string) []string {
	if only != "" {
		return []string{only}
	}
	// Tenants are taken from the log itself as well as the head table, so a
	// chain whose head row was deleted is still found and checked.
	rows, err := pool.Query(ctx,
		`SELECT tenant_id FROM audit_heads UNION SELECT DISTINCT tenant_id FROM audit_log ORDER BY 1`)
	if err != nil {
		fatal(err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: auditctl verify|checkpoint|tail [-tenant ID] [-n N]")
	os.Exit(2)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "auditctl:", err)
	os.Exit(1)
}
