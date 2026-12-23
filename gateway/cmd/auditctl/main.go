// Command auditctl verifies, checkpoints and proves the audit log.
//
//	auditctl verify [-tenant ID]         walk every chain from genesis and check every signed tree head; exit 1 on any break
//	auditctl checkpoint [-tenant ID]     sign a Merkle tree head over each chain as it stands
//	auditctl prove -tenant ID -seq N     print an offline-verifiable inclusion (and consistency) proof as JSON
//	auditctl verify-proof < proof.json   check such a proof; needs only the public key, no database
//	auditctl pubkey                      print the public key that verifies tree heads
//	auditctl tail -tenant ID [-n 20]     print the most recent records
//
// DATABASE_URL selects the database. AUDIT_SIGNING_KEY is the Ed25519 seed
// (64 hex characters) used to sign tree heads; it must come from outside the
// database (a secret manager), otherwise whoever can rewrite the log can also
// re-sign it. AUDIT_PUBLIC_KEY (hex) is enough for verify and verify-proof.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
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
	seq := fs.Int64("seq", 0, "sequence number of the record to prove")
	_ = fs.Parse(os.Args[2:])

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	priv, pub := keys()

	// Commands that need no database.
	switch cmd {
	case "pubkey":
		if pub == nil {
			fatal(fmt.Errorf("set AUDIT_SIGNING_KEY or AUDIT_PUBLIC_KEY"))
		}
		fmt.Println(hex.EncodeToString(pub))
		return
	case "verify-proof":
		if pub == nil {
			fatal(fmt.Errorf("AUDIT_PUBLIC_KEY (or AUDIT_SIGNING_KEY) is required"))
		}
		var p audit.Proof
		if err := json.NewDecoder(os.Stdin).Decode(&p); err != nil {
			fatal(fmt.Errorf("reading proof: %w", err))
		}
		if err := p.Verify(pub); err != nil {
			fmt.Printf("INVALID  %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("VALID  tenant=%s seq=%d is entry %d of %d in the signed log", p.TenantID, p.Seq, p.Seq, p.TreeSize)
		if p.PrevTreeSize > 0 {
			fmt.Printf("; log is append-only since size %d", p.PrevTreeSize)
		}
		fmt.Println()
		return
	}

	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		fatal(err)
	}
	defer pool.Close()

	switch cmd {
	case "verify":
		ok := true
		for _, id := range tenants(ctx, pool, *tenantID) {
			rep := audit.VerifyTenant(ctx, pool, id, pub)
			if rep.Err != nil {
				ok = false
				fmt.Printf("FAIL  %-12s rows=%d  %v\n", id, rep.Rows, rep.Err)
				continue
			}
			fmt.Printf("OK    %-12s rows=%d head_seq=%d tree_heads_verified=%d\n", id, rep.Rows, rep.HeadSeq, rep.TreeHeadsOK)
		}
		if !ok {
			os.Exit(1)
		}
	case "checkpoint":
		if priv == nil {
			fatal(fmt.Errorf("AUDIT_SIGNING_KEY is required to sign tree heads"))
		}
		for _, id := range tenants(ctx, pool, *tenantID) {
			head, err := audit.Checkpoint(ctx, pool, id, priv)
			if err != nil {
				fatal(err)
			}
			fmt.Printf("tree head  %-12s size=%d root=%s\n", id, head.Size, hex.EncodeToString(head.Root[:8]))
		}
	case "prove":
		if *tenantID == "" || *seq <= 0 {
			fatal(fmt.Errorf("-tenant and -seq are required"))
		}
		p, err := audit.Prove(ctx, pool, *tenantID, *seq)
		if err != nil {
			fatal(err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(p)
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

// keys reads the signing seed and/or public key from the environment.
func keys() (ed25519.PrivateKey, ed25519.PublicKey) {
	if seed := os.Getenv("AUDIT_SIGNING_KEY"); seed != "" {
		raw, err := hex.DecodeString(seed)
		if err != nil {
			fatal(fmt.Errorf("AUDIT_SIGNING_KEY is not hex"))
		}
		priv, err := audit.KeyFromSeed(raw)
		if err != nil {
			fatal(err)
		}
		return priv, priv.Public().(ed25519.PublicKey)
	}
	if pk := os.Getenv("AUDIT_PUBLIC_KEY"); pk != "" {
		raw, err := hex.DecodeString(pk)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			fatal(fmt.Errorf("AUDIT_PUBLIC_KEY must be 64 hex characters"))
		}
		return nil, ed25519.PublicKey(raw)
	}
	return nil, nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: auditctl verify|checkpoint|prove|verify-proof|pubkey|tail [-tenant ID] [-seq N] [-n N]")
	os.Exit(2)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "auditctl:", err)
	os.Exit(1)
}
