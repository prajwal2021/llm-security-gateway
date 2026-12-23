package audit_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/llm-security-gateway/gateway/internal/audit"
	"github.com/llm-security-gateway/gateway/internal/migrate"
)

// Integration test against a real Postgres. Skipped unless
// LLMSEC_TEST_DATABASE_URL points at a disposable database:
//
//	LLMSEC_TEST_DATABASE_URL=postgres://localhost:5432/llmsec_test go test ./internal/audit/
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("LLMSEC_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("LLMSEC_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate.Run(ctx, pool, true); err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestPostgresAuditEndToEnd(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	store := audit.PGStore{Pool: pool}
	key, _ := audit.KeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	pub := key.Public().(ed25519.PublicKey)

	// Migrations are idempotent: a second run applies nothing.
	if applied, err := migrate.Run(ctx, pool, true); err != nil || len(applied) != 0 {
		t.Fatalf("second migration run: applied=%v err=%v", applied, err)
	}

	appendBatch := func(tenant string, writer, n int) error {
		rows := make([]*audit.Row, n)
		for i := range rows {
			rows[i] = &audit.Row{TenantID: tenant, TS: time.Now(), RequestID: fmt.Sprintf("w%d-%d", writer, i),
				EventType: "request.decision", Payload: fmt.Sprintf(`{"decision":"allow","w":%d,"i":%d}`, writer, i)}
		}
		return store.Append(ctx, tenant, rows)
	}

	// Sixteen concurrent writers on two tenants, as several gateway replicas
	// would. The advisory lock must serialise appends per tenant.
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for b := 0; b < 5; b++ {
				if err := appendBatch([]string{"acme", "globex"}[w%2], w, 5); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent append: %v", err)
	}
	for _, tenant := range []string{"acme", "globex"} {
		if rep := audit.VerifyTenant(ctx, pool, tenant, pub); rep.Err != nil || rep.Rows != 200 {
			t.Fatalf("%s: rows=%d err=%v", tenant, rep.Rows, rep.Err)
		}
	}

	// Two tree heads with appends between them.
	h1, err := audit.Checkpoint(ctx, pool, "acme", key)
	if err != nil || h1.Size != 200 {
		t.Fatalf("checkpoint 1: %+v %v", h1, err)
	}
	if err := appendBatch("acme", 99, 37); err != nil {
		t.Fatal(err)
	}
	h2, err := audit.Checkpoint(ctx, pool, "acme", key)
	if err != nil || h2.Size != 237 {
		t.Fatalf("checkpoint 2: %+v %v", h2, err)
	}
	if rep := audit.VerifyTenant(ctx, pool, "acme", pub); rep.Err != nil || rep.TreeHeadsOK != 2 {
		t.Fatalf("verify with tree heads: ok=%d err=%v", rep.TreeHeadsOK, rep.Err)
	}

	// Proofs built from the database verify with the public key alone.
	for _, seq := range []int64{1, 128, 200, 201, 237} {
		p, err := audit.Prove(ctx, pool, "acme", seq)
		if err != nil {
			t.Fatalf("prove %d: %v", seq, err)
		}
		if p.TreeSize != 237 || p.PrevTreeSize != 200 {
			t.Fatalf("proof heads: %d <- %d", p.TreeSize, p.PrevTreeSize)
		}
		if err := p.Verify(pub); err != nil {
			t.Fatalf("verify proof %d: %v", seq, err)
		}
		if len(p.Inclusion) > 8 { // ceil(log2(237)) = 8
			t.Fatalf("inclusion proof for %d has %d hashes", seq, len(p.Inclusion))
		}
	}

	// The table refuses modification outright.
	for _, stmt := range []string{
		`UPDATE audit_log SET payload = '{}' WHERE tenant_id = 'acme' AND seq = 50`,
		`DELETE FROM audit_log WHERE tenant_id = 'acme' AND seq = 50`,
		`TRUNCATE audit_log`,
	} {
		if _, err := pool.Exec(ctx, stmt); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Fatalf("%q was not rejected by the trigger: %v", stmt, err)
		}
	}

	// A privileged attacker who disables the trigger is still caught, and the
	// verifier names the row.
	tamper := func(stmt string) {
		t.Helper()
		for _, s := range []string{`ALTER TABLE audit_log DISABLE TRIGGER USER`, stmt, `ALTER TABLE audit_log ENABLE TRIGGER USER`} {
			if _, err := pool.Exec(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
	}
	tamper(`UPDATE audit_log SET payload = '{"decision":"block"}' WHERE tenant_id = 'acme' AND seq = 50`)
	rep := audit.VerifyTenant(ctx, pool, "acme", pub)
	if rep.Err == nil || !strings.Contains(rep.Err.Error(), "seq=50") {
		t.Fatalf("edited row not pinpointed: %v", rep.Err)
	}

	// Cutting off the tail leaves the remaining rows internally valid. The
	// head pointer (and any tree head past the cut) is what exposes it.
	tamper(`DELETE FROM audit_log WHERE tenant_id = 'globex' AND seq > 150`)
	if _, err := audit.Checkpoint(ctx, pool, "globex", key); err == nil {
		t.Fatal("checkpoint over a truncated log must fail: head says 200, log has 150")
	}
	if rep := audit.VerifyTenant(ctx, pool, "globex", pub); rep.Err == nil || !strings.Contains(rep.Err.Error(), "removed from the tail") {
		t.Fatalf("truncation not detected: %v", rep.Err)
	}
}
