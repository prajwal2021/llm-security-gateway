package audit

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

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
	TenantID     string
	Rows         int64
	HeadSeq      int64
	TreeHeadsOK  int
	TreeHeadsBad int
	Err          error
}

// VerifyTenant walks a tenant's chain from genesis in one streaming pass and
// checks: every row's hash and linkage; every signed tree head against the
// Merkle root recomputed at that size; and the head pointer. pub may be nil,
// in which case tree heads are not checked.
func VerifyTenant(ctx context.Context, pool *pgxpool.Pool, tenantID string, pub ed25519.PublicKey) Report {
	rep := Report{TenantID: tenantID}

	heads := map[int64]TreeHead{}
	if pub != nil {
		rows, err := pool.Query(ctx, `SELECT tree_size, root_hash, signature FROM audit_tree_heads WHERE tenant_id = $1`, tenantID)
		if err != nil {
			rep.Err = err
			return rep
		}
		for rows.Next() {
			h := TreeHead{TenantID: tenantID}
			var root []byte
			if err := rows.Scan(&h.Size, &root, &h.Signature); err != nil {
				rows.Close()
				rep.Err = err
				return rep
			}
			copy(h.Root[:], root)
			heads[h.Size] = h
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
	var tree TreeBuilder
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
		tree.Append(LeafHash(r.Hash))
		if h, ok := heads[r.Seq]; ok {
			if h.Verify(pub) && h.Root == tree.Root() {
				rep.TreeHeadsOK++
			} else {
				rep.TreeHeadsBad++
			}
			delete(heads, r.Seq)
		}
	}
	if err := rows.Err(); err != nil {
		rep.Err = err
		return rep
	}
	// A tree head for a size the log no longer reaches means the tail it
	// committed to was cut off.
	rep.TreeHeadsBad += len(heads)

	seq, head := v.Head()
	rep.HeadSeq = seq
	var hs int64
	var hh []byte
	err = pool.QueryRow(ctx, `SELECT seq, hash FROM audit_heads WHERE tenant_id = $1`, tenantID).Scan(&hs, &hh)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if seq != 0 {
			rep.Err = errors.New("audit_heads has no row for a tenant that has audit records")
		}
	case err != nil:
		rep.Err = err
	case hs != seq || string(hh) != string(head[:]):
		rep.Err = fmt.Errorf("audit_heads says seq=%d but the chain verifies to seq=%d: rows were removed from the tail", hs, seq)
	}
	if rep.Err == nil && rep.TreeHeadsBad > 0 {
		rep.Err = fmt.Errorf("%d signed tree head(s) do not match the log: it was rewritten or truncated after they were issued", rep.TreeHeadsBad)
	}
	return rep
}

// leafHashes loads the tree leaves for the first `size` rows.
func leafHashes(ctx context.Context, pool *pgxpool.Pool, tenantID string, size int64) ([]Hash, error) {
	rows, err := pool.Query(ctx, `SELECT hash FROM audit_log WHERE tenant_id = $1 AND seq <= $2 ORDER BY seq`, tenantID, size)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var leaves []Hash
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		var row Hash
		copy(row[:], h)
		leaves = append(leaves, LeafHash(row))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if int64(len(leaves)) != size {
		return nil, fmt.Errorf("log has %d rows up to seq %d, expected %d", len(leaves), size, size)
	}
	return leaves, nil
}

// Checkpoint signs a tree head over the tenant's log as it stands now.
// It returns the zero TreeHead if the tenant has no rows.
func Checkpoint(ctx context.Context, pool *pgxpool.Pool, tenantID string, key ed25519.PrivateKey) (TreeHead, error) {
	var size int64
	err := pool.QueryRow(ctx, `SELECT seq FROM audit_heads WHERE tenant_id = $1`, tenantID).Scan(&size)
	if errors.Is(err, pgx.ErrNoRows) {
		return TreeHead{}, nil
	}
	if err != nil {
		return TreeHead{}, err
	}
	leaves, err := leafHashes(ctx, pool, tenantID, size)
	if err != nil {
		return TreeHead{}, err
	}
	head := SignTreeHead(key, tenantID, size, MerkleRoot(leaves))
	_, err = pool.Exec(ctx,
		`INSERT INTO audit_tree_heads (tenant_id, tree_size, root_hash, signature) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (tenant_id, tree_size) DO NOTHING`,
		tenantID, head.Size, head.Root[:], head.Signature)
	return head, err
}

// Proof is a self-contained, offline-verifiable statement that one audit
// record is in the log committed to by a signed tree head, and optionally
// that this tree head extends an earlier one. Hashes are hex-encoded.
type Proof struct {
	TenantID  string    `json:"tenant_id"`
	Seq       int64     `json:"seq"`
	TS        time.Time `json:"ts"`
	RequestID string    `json:"request_id"`
	EventType string    `json:"event_type"`
	Payload   string    `json:"payload"`
	PrevHash  string    `json:"prev_hash"`

	TreeSize  int64    `json:"tree_size"`
	RootHash  string   `json:"root_hash"`
	Signature string   `json:"signature"`
	Inclusion []string `json:"inclusion_proof"`

	// Consistency with an earlier tree head, when one exists.
	PrevTreeSize  int64    `json:"prev_tree_size,omitempty"`
	PrevRootHash  string   `json:"prev_root_hash,omitempty"`
	PrevSignature string   `json:"prev_signature,omitempty"`
	Consistency   []string `json:"consistency_proof,omitempty"`
}

// Prove builds a proof for the row at seq against the tenant's latest tree
// head, plus a consistency proof from the tree head before it.
func Prove(ctx context.Context, pool *pgxpool.Pool, tenantID string, seq int64) (*Proof, error) {
	p := &Proof{TenantID: tenantID, Seq: seq}
	var prev, root, sig []byte
	err := pool.QueryRow(ctx,
		`SELECT ts, request_id, event_type, payload, prev_hash FROM audit_log WHERE tenant_id = $1 AND seq = $2`,
		tenantID, seq).Scan(&p.TS, &p.RequestID, &p.EventType, &p.Payload, &prev)
	if err != nil {
		return nil, fmt.Errorf("row %d: %w", seq, err)
	}
	p.PrevHash = hex.EncodeToString(prev)

	err = pool.QueryRow(ctx,
		`SELECT tree_size, root_hash, signature FROM audit_tree_heads
		  WHERE tenant_id = $1 AND tree_size >= $2 ORDER BY tree_size DESC LIMIT 1`,
		tenantID, seq).Scan(&p.TreeSize, &root, &sig)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("no tree head covers seq %d yet: run `auditctl checkpoint` first", seq)
	}
	if err != nil {
		return nil, err
	}
	p.RootHash, p.Signature = hex.EncodeToString(root), hex.EncodeToString(sig)

	leaves, err := leafHashes(ctx, pool, tenantID, p.TreeSize)
	if err != nil {
		return nil, err
	}
	p.Inclusion = hexAll(InclusionProof(int(seq-1), leaves))

	err = pool.QueryRow(ctx,
		`SELECT tree_size, root_hash, signature FROM audit_tree_heads
		  WHERE tenant_id = $1 AND tree_size < $2 ORDER BY tree_size DESC LIMIT 1`,
		tenantID, p.TreeSize).Scan(&p.PrevTreeSize, &root, &sig)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		p.PrevRootHash, p.PrevSignature = hex.EncodeToString(root), hex.EncodeToString(sig)
		p.Consistency = hexAll(ConsistencyProof(int(p.PrevTreeSize), leaves))
	}
	return p, nil
}

// Verify checks a proof using only the proof itself and the public key. It
// needs no database access: this is what a customer or auditor runs.
func (p *Proof) Verify(pub ed25519.PublicKey) error {
	row := Row{TenantID: p.TenantID, Seq: p.Seq, TS: p.TS, RequestID: p.RequestID, EventType: p.EventType, Payload: p.Payload}
	if err := unhex(p.PrevHash, row.PrevHash[:]); err != nil {
		return fmt.Errorf("prev_hash: %w", err)
	}
	head := TreeHead{TenantID: p.TenantID, Size: p.TreeSize}
	if err := unhex(p.RootHash, head.Root[:]); err != nil {
		return fmt.Errorf("root_hash: %w", err)
	}
	var err error
	if head.Signature, err = hex.DecodeString(p.Signature); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if !head.Verify(pub) {
		return errors.New("tree head signature is not valid for this public key")
	}
	path, err := unhexAll(p.Inclusion)
	if err != nil {
		return fmt.Errorf("inclusion_proof: %w", err)
	}
	// The leaf is recomputed from the record's own fields, so a proof cannot
	// be reused for a record with different contents.
	if !VerifyInclusion(LeafHash(ComputeHash(&row)), int(p.Seq-1), int(p.TreeSize), path, head.Root) {
		return errors.New("record is not included in the signed tree head")
	}
	if p.PrevTreeSize == 0 {
		return nil
	}
	prev := TreeHead{TenantID: p.TenantID, Size: p.PrevTreeSize}
	if err := unhex(p.PrevRootHash, prev.Root[:]); err != nil {
		return fmt.Errorf("prev_root_hash: %w", err)
	}
	if prev.Signature, err = hex.DecodeString(p.PrevSignature); err != nil {
		return fmt.Errorf("prev_signature: %w", err)
	}
	if !prev.Verify(pub) {
		return errors.New("previous tree head signature is not valid")
	}
	cons, err := unhexAll(p.Consistency)
	if err != nil {
		return fmt.Errorf("consistency_proof: %w", err)
	}
	if !VerifyConsistency(int(prev.Size), int(head.Size), prev.Root, head.Root, cons) {
		return errors.New("the log was not append-only between the two tree heads")
	}
	return nil
}

func hexAll(hs []Hash) []string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = hex.EncodeToString(h[:])
	}
	return out
}

func unhex(s string, dst []byte) error {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(dst) {
		return errors.New("not a 32-byte hex string")
	}
	copy(dst, b)
	return nil
}

func unhexAll(ss []string) ([]Hash, error) {
	out := make([]Hash, len(ss))
	for i, s := range ss {
		if err := unhex(s, out[i][:]); err != nil {
			return nil, err
		}
	}
	return out, nil
}
