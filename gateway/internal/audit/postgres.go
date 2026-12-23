package audit

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGStore persists the chain in Postgres.
type PGStore struct{ Pool *pgxpool.Pool }

// Append implements Store.
//
// Concurrency: several gateway replicas append to the same tenant's chain.
// Two writers that both read head n would both write row n+1; one would hit
// the primary key and fail. A transaction-scoped advisory lock keyed on the
// tenant serialises appends per tenant (and only per tenant: other tenants'
// chains proceed in parallel), and is released automatically at commit or
// rollback, including when the connection dies.
func (s PGStore) Append(ctx context.Context, tenantID string, rows []*Row) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "audit:"+tenantID); err != nil {
		return err
	}

	seq, head := int64(0), Genesis(tenantID)
	var stored []byte
	err = tx.QueryRow(ctx, `SELECT seq, hash FROM audit_heads WHERE tenant_id = $1`, tenantID).Scan(&seq, &stored)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return err
	default:
		copy(head[:], stored)
	}

	Link(seq, head, rows)

	// COPY is one round trip regardless of batch size.
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"audit_log"},
		[]string{"tenant_id", "seq", "ts", "request_id", "event_type", "payload", "prev_hash", "hash"},
		pgx.CopyFromSlice(len(rows), func(i int) ([]any, error) {
			r := rows[i]
			return []any{r.TenantID, r.Seq, r.TS, r.RequestID, r.EventType, r.Payload, r.PrevHash[:], r.Hash[:]}, nil
		}))
	if err != nil {
		return err
	}

	last := rows[len(rows)-1]
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_heads (tenant_id, seq, hash) VALUES ($1, $2, $3)
		 ON CONFLICT (tenant_id) DO UPDATE SET seq = EXCLUDED.seq, hash = EXCLUDED.hash`,
		tenantID, last.Seq, last.Hash[:]); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Report is the result of verifying one tenant.
type Report struct {
	TenantID       string
	Rows           int64
	HeadSeq        int64
	CheckpointsOK  int
	CheckpointsBad int
	HeadMismatch   bool // audit_heads disagrees with the verified chain (tail truncated or head forged)
	Err            error
}

// VerifyTenant walks a tenant's chain from genesis and checks every row, the
// head pointer, and any signed checkpoints. checkpointKey may be nil.
func VerifyTenant(ctx context.Context, pool *pgxpool.Pool, tenantID string, checkpointKey []byte) Report {
	rep := Report{TenantID: tenantID}

	cps := map[int64][2][]byte{}
	if checkpointKey != nil {
		rows, err := pool.Query(ctx, `SELECT seq, hash, mac FROM audit_checkpoints WHERE tenant_id = $1`, tenantID)
		if err != nil {
			rep.Err = err
			return rep
		}
		for rows.Next() {
			var seq int64
			var h, mac []byte
			if err := rows.Scan(&seq, &h, &mac); err != nil {
				rows.Close()
				rep.Err = err
				return rep
			}
			cps[seq] = [2][]byte{h, mac}
		}
		rows.Close()
	}

	rows, err := pool.Query(ctx,
		`SELECT seq, ts, request_id, event_type, payload, prev_hash, hash
		   FROM audit_log WHERE tenant_id = $1 ORDER BY seq`, tenantID)
	if err != nil {
		rep.Err = err
		return rep
	}
	defer rows.Close()

	v := NewVerifier(tenantID)
	for rows.Next() {
		r := Row{TenantID: tenantID}
		var prev, hash []byte
		if err := rows.Scan(&r.Seq, &r.TS, &r.RequestID, &r.EventType, &r.Payload, &prev, &hash); err != nil {
			rep.Err = err
			return rep
		}
		copy(r.PrevHash[:], prev)
		copy(r.Hash[:], hash)
		if err := v.Next(&r); err != nil {
			rep.Err = err
			return rep
		}
		rep.Rows++
		if cp, ok := cps[r.Seq]; ok {
			want := CheckpointMAC(checkpointKey, tenantID, r.Seq, r.Hash)
			if string(cp[0]) == string(r.Hash[:]) && hmac.Equal(cp[1], want) {
				rep.CheckpointsOK++
			} else {
				rep.CheckpointsBad++
			}
			delete(cps, r.Seq)
		}
	}
	if err := rows.Err(); err != nil {
		rep.Err = err
		return rep
	}
	// A checkpoint for a seq that no longer exists means the tail it pointed
	// into was cut off.
	rep.CheckpointsBad += len(cps)

	seq, head := v.Head()
	rep.HeadSeq = seq
	var hs int64
	var hh []byte
	err = pool.QueryRow(ctx, `SELECT seq, hash FROM audit_heads WHERE tenant_id = $1`, tenantID).Scan(&hs, &hh)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		rep.HeadMismatch = seq != 0
	case err != nil:
		rep.Err = err
	default:
		rep.HeadMismatch = hs != seq || string(hh) != string(head[:])
	}
	if rep.Err == nil && rep.HeadMismatch {
		rep.Err = fmt.Errorf("audit_heads says seq=%d but the chain verifies to seq=%d: rows were removed from the tail", hs, seq)
	}
	if rep.Err == nil && rep.CheckpointsBad > 0 {
		rep.Err = fmt.Errorf("%d signed checkpoint(s) do not match the chain: it was rewritten after they were taken", rep.CheckpointsBad)
	}
	return rep
}

// Checkpoint signs the current head of a tenant's chain.
func Checkpoint(ctx context.Context, pool *pgxpool.Pool, tenantID string, key []byte) (int64, error) {
	var seq int64
	var h []byte
	err := pool.QueryRow(ctx, `SELECT seq, hash FROM audit_heads WHERE tenant_id = $1`, tenantID).Scan(&seq, &h)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var hash [32]byte
	copy(hash[:], h)
	_, err = pool.Exec(ctx,
		`INSERT INTO audit_checkpoints (tenant_id, seq, hash, mac) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (tenant_id, seq) DO NOTHING`,
		tenantID, seq, h, CheckpointMAC(key, tenantID, seq, hash))
	return seq, err
}
