// Package audit is a tamper-evident, append-only log of security decisions.
//
// Each tenant has its own hash chain: every row commits to the row before it.
// Altering, removing or reordering a row changes its hash, which no longer
// matches the prev_hash stored in the next row, and so on to the head. The
// log does not prevent tampering (nothing stored in a database you do not
// control can); it makes tampering detectable, which is what an auditor asks
// for.
package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"time"
)

// Row is one link of the chain, as stored.
type Row struct {
	TenantID  string
	Seq       int64
	TS        time.Time
	RequestID string
	EventType string
	Payload   string // exact bytes that were hashed
	PrevHash  [32]byte
	Hash      [32]byte
}

// Genesis is the prev_hash of a tenant's first row. Binding the tenant id
// into it means a chain cannot be transplanted under another tenant.
func Genesis(tenantID string) [32]byte {
	return sha256.Sum256([]byte("llmsec-audit-genesis-v1:" + tenantID))
}

// ComputeHash returns the hash of a row.
//
// Every variable-length field is written with an 8-byte length prefix.
// Without that, ("ab", "c") and ("a", "bc") would produce the same byte
// stream, and one record could be swapped for a different one with an
// identical hash. The timestamp is hashed as integer microseconds, because
// that is the precision Postgres stores; hashing nanoseconds would make every
// row fail verification after a round trip through the database.
func ComputeHash(r *Row) [32]byte {
	h := sha256.New()
	writeField(h, []byte(r.TenantID))
	writeUint(h, uint64(r.Seq))
	writeUint(h, uint64(r.TS.UnixMicro()))
	writeField(h, []byte(r.RequestID))
	writeField(h, []byte(r.EventType))
	writeField(h, []byte(r.Payload))
	h.Write(r.PrevHash[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func writeField(h hash.Hash, b []byte) {
	writeUint(h, uint64(len(b)))
	h.Write(b)
}

func writeUint(h hash.Hash, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	h.Write(buf[:])
}

// Link assigns Seq, PrevHash and Hash to rows so that they extend a chain
// whose current head is (headSeq, headHash). Rows are linked in slice order.
func Link(headSeq int64, headHash [32]byte, rows []*Row) {
	for _, r := range rows {
		headSeq++
		r.Seq = headSeq
		r.TS = r.TS.UTC().Truncate(time.Microsecond)
		r.PrevHash = headHash
		r.Hash = ComputeHash(r)
		headHash = r.Hash
	}
}

// VerifyError describes the first inconsistency found in a chain.
type VerifyError struct {
	TenantID string
	Seq      int64
	Reason   string
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("audit chain broken: tenant=%s seq=%d: %s", e.TenantID, e.Seq, e.Reason)
}

// Verifier checks a chain incrementally, in O(1) memory, so a chain of any
// length can be verified by streaming rows out of the database in seq order.
type Verifier struct {
	tenantID string
	seq      int64
	hash     [32]byte
}

// NewVerifier starts verification of a tenant's chain from genesis.
func NewVerifier(tenantID string) *Verifier {
	return &Verifier{tenantID: tenantID, hash: Genesis(tenantID)}
}

// Next checks the next row. Rows must be supplied in ascending seq order.
func (v *Verifier) Next(r *Row) error {
	fail := func(reason string) error {
		return &VerifyError{TenantID: v.tenantID, Seq: r.Seq, Reason: reason}
	}
	if r.TenantID != v.tenantID {
		return fail("row belongs to tenant " + r.TenantID)
	}
	if r.Seq != v.seq+1 {
		return fail(fmt.Sprintf("sequence gap: expected %d (a row was deleted or inserted)", v.seq+1))
	}
	if r.PrevHash != v.hash {
		return fail("prev_hash does not match the previous row (an earlier row was altered or replaced)")
	}
	if ComputeHash(r) != r.Hash {
		return fail("stored hash does not match row contents (this row was altered)")
	}
	v.seq, v.hash = r.Seq, r.Hash
	return nil
}

// Head returns the last verified position.
func (v *Verifier) Head() (int64, [32]byte) { return v.seq, v.hash }

// CheckpointMAC signs a chain position with a key held outside the database.
func CheckpointMAC(key []byte, tenantID string, seq int64, hash [32]byte) []byte {
	m := hmac.New(sha256.New, key)
	writeField(m, []byte(tenantID))
	writeUint(m, uint64(seq))
	m.Write(hash[:])
	return m.Sum(nil)
}
