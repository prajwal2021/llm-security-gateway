package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// A Merkle tree over the audit rows, in the construction used by Certificate
// Transparency (RFC 6962 / RFC 9162).
//
// The hash chain already makes tampering detectable, but only to someone who
// can replay the entire log. The tree adds two properties a customer or an
// auditor can check while holding nothing but a signed tree head (a tenant,
// a size, a root hash and a signature):
//
//   - Inclusion: "this decision record is entry i of the log", proven with
//     about log2(n) hashes.
//   - Consistency: "the log at size n is the log at size m with entries
//     appended, and nothing before m was changed", again with about log2(n)
//     hashes.
//
// Leaves are the rows' chain hashes, so the tree commits to exactly the same
// bytes the chain does.

// Hash is a SHA-256 digest.
type Hash = [32]byte

// Domain separation: leaves and interior nodes are hashed with different
// prefixes. Without it, the concatenation of two child hashes could be
// presented as a leaf with the same hash (a second-preimage attack on the
// tree structure).
const (
	leafPrefix = 0x00
	nodePrefix = 0x01
)

// LeafHash hashes a row's chain hash into a tree leaf.
func LeafHash(rowHash Hash) Hash {
	h := sha256.New()
	h.Write([]byte{leafPrefix})
	h.Write(rowHash[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

func nodeHash(l, r Hash) Hash {
	h := sha256.New()
	h.Write([]byte{nodePrefix})
	h.Write(l[:])
	h.Write(r[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// split returns the largest power of two strictly less than n (n > 1).
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// MerkleRoot computes the root over leaf hashes.
func MerkleRoot(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := split(len(leaves))
	return nodeHash(MerkleRoot(leaves[:k]), MerkleRoot(leaves[k:]))
}

// InclusionProof returns the audit path for leaf index m (0-based).
func InclusionProof(m int, leaves []Hash) []Hash {
	n := len(leaves)
	if n <= 1 {
		return nil
	}
	k := split(n)
	if m < k {
		return append(InclusionProof(m, leaves[:k]), MerkleRoot(leaves[k:]))
	}
	return append(InclusionProof(m-k, leaves[k:]), MerkleRoot(leaves[:k]))
}

// VerifyInclusion checks that leaf is entry `index` of a tree of `size`
// leaves with the given root (RFC 9162, section 2.1.3.2).
func VerifyInclusion(leaf Hash, index, size int, proof []Hash, root Hash) bool {
	if index < 0 || index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

// ConsistencyProof proves that the tree over leaves[:m] is a prefix of the
// tree over all leaves.
func ConsistencyProof(m int, leaves []Hash) []Hash {
	if m <= 0 || m >= len(leaves) {
		return nil
	}
	return subproof(m, leaves, true)
}

func subproof(m int, leaves []Hash, complete bool) []Hash {
	n := len(leaves)
	if m == n {
		if complete {
			return nil
		}
		return []Hash{MerkleRoot(leaves)}
	}
	k := split(n)
	if m <= k {
		return append(subproof(m, leaves[:k], complete), MerkleRoot(leaves[k:]))
	}
	return append(subproof(m-k, leaves[k:], false), MerkleRoot(leaves[:k]))
}

// VerifyConsistency checks that a tree of `second` leaves with root
// secondRoot extends a tree of `first` leaves with root firstRoot
// (RFC 9162, section 2.1.4.2).
func VerifyConsistency(first, second int, firstRoot, secondRoot Hash, proof []Hash) bool {
	switch {
	case first < 0 || first > second:
		return false
	case first == second:
		return len(proof) == 0 && firstRoot == secondRoot
	case first == 0:
		return len(proof) == 0 // the empty tree is a prefix of every tree
	}
	if first&(first-1) == 0 { // power of two: the old root is itself a node of the new tree
		proof = append([]Hash{firstRoot}, proof...)
	}
	if len(proof) == 0 {
		return false
	}
	fn, sn := first-1, second-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = nodeHash(c, fr)
			sr = nodeHash(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = nodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && fr == firstRoot && sr == secondRoot
}

// TreeBuilder computes roots incrementally in O(log n) memory, so a log of
// any length can be checked against its tree heads while streaming rows out
// of the database once. It keeps the roots of the complete subtrees that make
// up the current size (one per set bit of the size).
type TreeBuilder struct {
	size  int
	stack []Hash // roots of complete subtrees, largest first
}

// Append adds a leaf hash.
func (t *TreeBuilder) Append(leaf Hash) {
	t.stack = append(t.stack, leaf)
	t.size++
	// Each trailing zero bit of the new size means two equal-sized subtrees
	// are now adjacent and merge into one.
	for s := t.size; s&1 == 0; s >>= 1 {
		n := len(t.stack)
		t.stack[n-2] = nodeHash(t.stack[n-2], t.stack[n-1])
		t.stack = t.stack[:n-1]
	}
}

// Size is the number of leaves appended.
func (t *TreeBuilder) Size() int { return t.size }

// Root is the Merkle root of the leaves appended so far.
func (t *TreeBuilder) Root() Hash {
	if t.size == 0 {
		return sha256.Sum256(nil)
	}
	r := t.stack[len(t.stack)-1]
	for i := len(t.stack) - 2; i >= 0; i-- {
		r = nodeHash(t.stack[i], r)
	}
	return r
}

// --- signed tree heads -------------------------------------------------------

// TreeHead is a commitment to the first Size rows of a tenant's log.
type TreeHead struct {
	TenantID  string
	Size      int64
	Root      Hash
	Signature []byte
}

// treeHeadMessage is the byte string that is signed. The fixed prefix stops a
// signature made for this purpose from being valid for anything else the same
// key might ever sign.
func treeHeadMessage(tenantID string, size int64, root Hash) []byte {
	msg := []byte("llmsec-audit-tree-head-v1\x00")
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(tenantID)))
	msg = append(msg, n[:]...)
	msg = append(msg, tenantID...)
	binary.BigEndian.PutUint64(n[:], uint64(size))
	msg = append(msg, n[:]...)
	return append(msg, root[:]...)
}

// SignTreeHead signs a tree head with Ed25519.
//
// A signature rather than an HMAC, deliberately: verification needs only the
// public key. An auditor can check tree heads without being trusted with a
// secret that would also let them forge one.
func SignTreeHead(key ed25519.PrivateKey, tenantID string, size int64, root Hash) TreeHead {
	return TreeHead{TenantID: tenantID, Size: size, Root: root,
		Signature: ed25519.Sign(key, treeHeadMessage(tenantID, size, root))}
}

// Verify checks the tree head's signature.
func (h TreeHead) Verify(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize &&
		ed25519.Verify(pub, treeHeadMessage(h.TenantID, h.Size, h.Root), h.Signature)
}

// KeyFromSeed derives the signing key from a 32-byte seed.
func KeyFromSeed(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("audit signing key must be a 32-byte seed (64 hex characters)")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
