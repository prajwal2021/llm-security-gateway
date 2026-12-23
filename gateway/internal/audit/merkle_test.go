package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func testLeaves(n int) []Hash {
	leaves := make([]Hash, n)
	for i := range leaves {
		leaves[i] = LeafHash(sha256.Sum256([]byte(fmt.Sprintf("row-%d", i))))
	}
	return leaves
}

// RFC 6962 defines the root of the empty tree as SHA-256 of the empty string.
func TestEmptyTreeRoot(t *testing.T) {
	want := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := MerkleRoot(nil); hex.EncodeToString(got[:]) != want {
		t.Fatalf("empty root = %x", got)
	}
}

// Exhaustive over every tree size up to 70 and every leaf: each inclusion
// proof verifies, has logarithmic length, and fails for any other leaf,
// index or root.
func TestInclusionProofsExhaustive(t *testing.T) {
	for n := 1; n <= 70; n++ {
		leaves := testLeaves(n)
		root := MerkleRoot(leaves)
		for i := 0; i < n; i++ {
			proof := InclusionProof(i, leaves)
			if !VerifyInclusion(leaves[i], i, n, proof, root) {
				t.Fatalf("n=%d i=%d: valid proof rejected", n, i)
			}
			if len(proof) > 7 { // ceil(log2(70)) = 7
				t.Fatalf("n=%d i=%d: proof has %d hashes, not logarithmic", n, i, len(proof))
			}
			other := leaves[(i+1)%n]
			if n > 1 && VerifyInclusion(other, i, n, proof, root) {
				t.Fatalf("n=%d i=%d: proof accepted for a different leaf", n, i)
			}
			if n > 1 && VerifyInclusion(leaves[i], (i+1)%n, n, proof, root) {
				t.Fatalf("n=%d i=%d: proof accepted at a different index", n, i)
			}
			// Not asserted: rejection under a different *claimed size* with
			// the same root. Some (index, size) pairs share a path shape, so
			// the bare algorithm can accept. Size and root are bound together
			// by the signature on the tree head, which is where that check
			// belongs (see TestSignedTreeHead).
			if len(proof) > 0 {
				bad := append([]Hash(nil), proof...)
				bad[0][0] ^= 1
				if VerifyInclusion(leaves[i], i, n, bad, root) {
					t.Fatalf("n=%d i=%d: corrupted proof accepted", n, i)
				}
			}
		}
	}
}

// Exhaustive over every (m, n) pair: the log at size n provably extends the
// log at size m, and the proof fails if history before m was rewritten.
func TestConsistencyProofsExhaustive(t *testing.T) {
	const max = 70
	leaves := testLeaves(max)
	roots := make([]Hash, max+1)
	for n := 0; n <= max; n++ {
		roots[n] = MerkleRoot(leaves[:n])
	}
	rewritten := append([]Hash(nil), leaves...)
	rewritten[0] = LeafHash(sha256.Sum256([]byte("forged")))

	for n := 1; n <= max; n++ {
		for m := 1; m <= n; m++ {
			proof := ConsistencyProof(m, leaves[:n])
			if !VerifyConsistency(m, n, roots[m], roots[n], proof) {
				t.Fatalf("m=%d n=%d: valid consistency proof rejected", m, n)
			}
			if m < n {
				// A log whose first entry was replaced after the size-m head
				// was issued cannot be proven consistent with that head.
				forgedRoot := MerkleRoot(rewritten[:n])
				forgedProof := ConsistencyProof(m, rewritten[:n])
				if VerifyConsistency(m, n, roots[m], forgedRoot, forgedProof) {
					t.Fatalf("m=%d n=%d: rewritten history accepted as consistent", m, n)
				}
			}
		}
	}
}

func TestTreeBuilderMatchesRecursiveRoot(t *testing.T) {
	leaves := testLeaves(200)
	var b TreeBuilder
	for i, l := range leaves {
		b.Append(l)
		if b.Root() != MerkleRoot(leaves[:i+1]) {
			t.Fatalf("incremental root differs at size %d", i+1)
		}
		// One subtree root per set bit of the size: O(log n) memory.
		if bits := popcount(i + 1); len(b.stack) != bits {
			t.Fatalf("size %d: stack holds %d roots, want %d", i+1, len(b.stack), bits)
		}
	}
}

func popcount(n int) int {
	c := 0
	for ; n > 0; n &= n - 1 {
		c++
	}
	return c
}

func TestLeafAndNodeHashesAreDomainSeparated(t *testing.T) {
	a, b := testLeaves(2)[0], testLeaves(2)[1]
	node := nodeHash(a, b)
	var concat [32]byte
	// If leaves and nodes shared a prefix, a "leaf" whose content is a||b
	// would collide with the interior node over a and b.
	h := sha256.New()
	h.Write([]byte{leafPrefix})
	h.Write(a[:])
	h.Write(b[:])
	h.Sum(concat[:0])
	if node == concat {
		t.Fatal("interior node collides with a leaf over the same bytes")
	}
}

func TestSignedTreeHead(t *testing.T) {
	key, err := KeyFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	root := MerkleRoot(testLeaves(5))
	head := SignTreeHead(key, "acme", 5, root)

	if !head.Verify(pub) {
		t.Fatal("valid tree head rejected")
	}
	for name, mutate := range map[string]func(*TreeHead){
		"size":   func(h *TreeHead) { h.Size = 6 },
		"tenant": func(h *TreeHead) { h.TenantID = "globex" },
		"root":   func(h *TreeHead) { h.Root[0] ^= 1 },
	} {
		forged := head
		mutate(&forged)
		if forged.Verify(pub) {
			t.Errorf("signature still valid after changing %s", name)
		}
	}
	otherKey, _ := KeyFromSeed(append(make([]byte, 31), 1))
	if head.Verify(otherKey.Public().(ed25519.PublicKey)) {
		t.Error("signature verified under a different key")
	}
	if _, err := KeyFromSeed([]byte("short")); err == nil {
		t.Error("short seed accepted")
	}
}

// End to end without a database: a proof assembled from a real chain verifies
// offline, and stops verifying if anything in it is altered.
func TestProofVerifiesOfflineAndDetectsAlteration(t *testing.T) {
	key, _ := KeyFromSeed(make([]byte, 32))
	pub := key.Public().(ed25519.PublicKey)
	rows := chain(t, "acme", 40)
	leaves := make([]Hash, len(rows))
	for i, r := range rows {
		leaves[i] = LeafHash(r.Hash)
	}
	old := SignTreeHead(key, "acme", 25, MerkleRoot(leaves[:25]))
	head := SignTreeHead(key, "acme", 40, MerkleRoot(leaves))

	build := func(seq int) *Proof {
		r := rows[seq-1]
		return &Proof{
			TenantID: "acme", Seq: r.Seq, TS: r.TS, RequestID: r.RequestID, EventType: r.EventType,
			Payload: r.Payload, PrevHash: hex.EncodeToString(r.PrevHash[:]),
			TreeSize: head.Size, RootHash: hex.EncodeToString(head.Root[:]), Signature: hex.EncodeToString(head.Signature),
			Inclusion:    hexAll(InclusionProof(seq-1, leaves)),
			PrevTreeSize: old.Size, PrevRootHash: hex.EncodeToString(old.Root[:]), PrevSignature: hex.EncodeToString(old.Signature),
			Consistency: hexAll(ConsistencyProof(25, leaves)),
		}
	}
	for _, seq := range []int{1, 17, 25, 26, 40} {
		if err := build(seq).Verify(pub); err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
	}
	for name, mutate := range map[string]func(*Proof){
		"payload":         func(p *Proof) { p.Payload = `{"decision":"block"}` },
		"request id":      func(p *Proof) { p.RequestID = "req-other" },
		"sequence number": func(p *Proof) { p.Seq = 18 },
		"tenant":          func(p *Proof) { p.TenantID = "globex" },
		"tree size":       func(p *Proof) { p.TreeSize = 39 },
		"previous root":   func(p *Proof) { p.PrevRootHash = p.RootHash },
	} {
		p := build(17)
		mutate(p)
		if err := p.Verify(pub); err == nil {
			t.Errorf("proof still verifies after altering the %s", name)
		}
	}
}
