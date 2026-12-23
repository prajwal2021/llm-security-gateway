package tenant_test

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/llm-security-gateway/gateway/internal/migrate"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

// Integration test against a real Postgres (LLMSEC_TEST_DATABASE_URL): the
// embedded migrations build the schema, the seed loads, and the loader turns
// rows into tenants whose keys authenticate.
func TestPostgresLoaderWithSeededTenants(t *testing.T) {
	url := os.Getenv("LLMSEC_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("LLMSEC_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}

	// Without the seed there are no tenants; with it, six.
	applied, err := migrate.Run(ctx, pool, false)
	if err != nil || len(applied) < 2 {
		t.Fatalf("schema migrations: %v %v", applied, err)
	}
	store := tenant.NewStore(tenant.PostgresLoader{Pool: pool})
	if err := store.Refresh(ctx); err != nil || store.Len() != 0 {
		t.Fatalf("empty database: len=%d err=%v", store.Len(), err)
	}
	if applied, err = migrate.Run(ctx, pool, true); err != nil || len(applied) != 2 {
		t.Fatalf("seed: %v %v", applied, err)
	}
	if err := store.Refresh(ctx); err != nil || store.Len() != 6 {
		t.Fatalf("seeded: len=%d err=%v", store.Len(), err)
	}

	acme, ok := store.Lookup("sk-demo-acme-4f1d9a7c2b6e")
	if !ok || acme.ID != "acme" || acme.Policy.PromptLeak != tenant.ActionBlock || acme.HMACSecret != "" {
		t.Fatalf("acme: ok=%v %+v", ok, acme)
	}
	if g, ok := store.Lookup("sk-demo-globex-8c3e5b1a9d7f"); !ok || g.HMACSecret == "" {
		t.Fatal("globex must require signed requests")
	}
	if i, ok := store.Lookup("sk-demo-initech-2a6f8d4c1e9b"); !ok || i.Shadow == nil || i.Policy.OnDetectorError != tenant.FailOpen {
		t.Fatal("initech must carry a shadow policy and fail open")
	}
	if h, ok := store.Lookup("sk-demo-hooli-5d2c7a9e3b1f"); !ok || h.MaxConcurrency != 2 || h.RateLimit.RPS != 2 {
		t.Fatal("hooli limits")
	}
	// The database holds hashes: a dump does not contain a usable key.
	var leaked int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE config::text LIKE '%sk-demo-%' OR name LIKE '%sk-demo-%'`).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("API key material stored in clear: %d rows (%v)", leaked, err)
	}

	// Disabling a tenant revokes its key at the next refresh; a config change
	// (here: a policy) is picked up the same way, with a new policy version.
	before := acme.PolicyVersion
	if _, err := pool.Exec(ctx, `UPDATE tenants SET enabled = false WHERE id = 'hooli';
		UPDATE tenants SET config = jsonb_set(config, '{policy,injection}', '{"threshold":0.5,"action":"flag"}') WHERE id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Lookup("sk-demo-hooli-5d2c7a9e3b1f"); ok {
		t.Fatal("a disabled tenant's key still authenticates")
	}
	if a, _ := store.Lookup("sk-demo-acme-4f1d9a7c2b6e"); a.PolicyVersion == before || a.Policy.Injection.Action != tenant.ActionFlag {
		t.Fatalf("policy change not picked up: %+v", a.Policy.Injection)
	}

	// A row with an invalid policy must fail the whole refresh, leaving the
	// previous snapshot in service rather than loading a half-valid tenant set.
	if _, err := pool.Exec(ctx, `UPDATE tenants SET config = jsonb_set(config, '{policy,injection}', '{"threshold":7,"action":"block"}') WHERE id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx); err == nil {
		t.Fatal("an invalid tenant config was accepted")
	}
	if a, ok := store.Lookup("sk-demo-acme-4f1d9a7c2b6e"); !ok || a.Policy.Injection.Threshold != 0.5 {
		t.Fatal("a failed refresh must keep the last good snapshot")
	}
}
