package tenant

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresLoader reads tenants from the `tenants` table.
type PostgresLoader struct{ Pool *pgxpool.Pool }

// Load implements Loader.
func (l PostgresLoader) Load(ctx context.Context) ([]*Tenant, error) {
	rows, err := l.Pool.Query(ctx,
		`SELECT id, name, api_key_hash, COALESCE(hmac_secret, ''), config
		   FROM tenants WHERE enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Tenant
	for rows.Next() {
		var (
			t    Tenant
			hash []byte
			cfg  []byte
		)
		if err := rows.Scan(&t.ID, &t.Name, &hash, &t.HMACSecret, &cfg); err != nil {
			return nil, err
		}
		if len(hash) != 32 {
			return nil, fmt.Errorf("tenant %s: api_key_hash is %d bytes, want 32", t.ID, len(hash))
		}
		copy(t.APIKeyHash[:], hash)
		if err := t.Finalize(cfg); err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// StaticTenant is the file form of a tenant, for running without Postgres
// (local development and tests). The API key is in clear text here, which is
// exactly why this loader is not the production path.
type StaticTenant struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	APIKey     string          `json:"api_key"`
	HMACSecret string          `json:"hmac_secret"`
	Config     json.RawMessage `json:"config"`
}

// StaticLoader serves a fixed tenant list.
type StaticLoader struct{ Tenants []StaticTenant }

// Load implements Loader.
func (l StaticLoader) Load(context.Context) ([]*Tenant, error) {
	out := make([]*Tenant, 0, len(l.Tenants))
	for _, st := range l.Tenants {
		t := &Tenant{ID: st.ID, Name: st.Name, APIKeyHash: HashAPIKey(st.APIKey), HMACSecret: st.HMACSecret}
		if err := t.Finalize(st.Config); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}
