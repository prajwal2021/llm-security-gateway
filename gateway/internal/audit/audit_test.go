package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func chain(t *testing.T, tenant string, n int) []*Row {
	t.Helper()
	rows := make([]*Row, n)
	for i := range rows {
		rows[i] = &Row{TenantID: tenant, TS: time.Unix(1_700_000_000+int64(i), 123456789),
			RequestID: fmt.Sprintf("req-%d", i), EventType: "request.decision",
			Payload: fmt.Sprintf(`{"decision":"allow","n":%d}`, i)}
	}
	Link(0, Genesis(tenant), rows)
	return rows
}

func verify(tenant string, rows []*Row) error {
	v := NewVerifier(tenant)
	for _, r := range rows {
		if err := v.Next(r); err != nil {
			return err
		}
	}
	return nil
}

func TestChainVerifies(t *testing.T) {
	rows := chain(t, "acme", 50)
	if err := verify("acme", rows); err != nil {
		t.Fatal(err)
	}
	if rows[0].PrevHash != Genesis("acme") || rows[49].Seq != 50 {
		t.Fatal("chain not anchored at genesis or misnumbered")
	}
}

// Every way of tampering with history must be detected, and at the right row.
func TestTamperingIsDetected(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(rows []*Row) []*Row
		wantSeq int64
		wantMsg string
	}{
		{"payload edited", func(r []*Row) []*Row {
			r[20].Payload = strings.Replace(r[20].Payload, "allow", "block", 1)
			return r
		}, 21, "this row was altered"},
		{"payload edited and its hash recomputed", func(r []*Row) []*Row {
			r[20].Payload = `{"decision":"block"}`
			r[20].Hash = ComputeHash(r[20])
			return r
		}, 22, "earlier row was altered"},
		{"row deleted", func(r []*Row) []*Row { return append(r[:20], r[21:]...) }, 22, "sequence gap"},
		{"rows reordered", func(r []*Row) []*Row { r[20], r[21] = r[21], r[20]; return r }, 22, "sequence gap"},
		{"timestamp edited", func(r []*Row) []*Row { r[5].TS = r[5].TS.Add(time.Hour); return r }, 6, "this row was altered"},
		{"request id edited", func(r []*Row) []*Row { r[5].RequestID = "req-x"; return r }, 6, "this row was altered"},
		{"chain moved to another tenant", func(r []*Row) []*Row {
			for _, x := range r {
				x.TenantID = "acme" // verifier below runs as acme; rows were built for globex
			}
			return r
		}, 1, "prev_hash"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenant := "acme"
			if tc.name == "chain moved to another tenant" {
				tenant = "globex"
			}
			rows := tc.mutate(chain(t, tenant, 50))
			err := verify("acme", rows)
			var ve *VerifyError
			if !errors.As(err, &ve) {
				t.Fatalf("tampering not detected (err=%v)", err)
			}
			if ve.Seq != tc.wantSeq || !strings.Contains(ve.Reason, tc.wantMsg) {
				t.Fatalf("detected at seq %d (%s), want seq %d (%s)", ve.Seq, ve.Reason, tc.wantSeq, tc.wantMsg)
			}
		})
	}
}

// Without length prefixes these two rows would hash the same byte stream.
func TestFieldBoundariesAreUnambiguous(t *testing.T) {
	a := &Row{TenantID: "t", RequestID: "ab", EventType: "c"}
	b := &Row{TenantID: "t", RequestID: "a", EventType: "bc"}
	if ComputeHash(a) == ComputeHash(b) {
		t.Fatal("field boundary collision")
	}
}

// Postgres stores microseconds. A row must hash the same before and after a
// round trip that drops the nanoseconds.
func TestHashSurvivesMicrosecondRoundTrip(t *testing.T) {
	rows := chain(t, "acme", 1)
	stored := *rows[0]
	stored.TS = time.UnixMicro(rows[0].TS.UnixMicro()).In(time.FixedZone("x", 3600))
	if ComputeHash(&stored) != rows[0].Hash {
		t.Fatal("hash depends on sub-microsecond precision or on the time zone")
	}
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestWriterBuildsValidChainsUnderConcurrency(t *testing.T) {
	store := NewMemStore()
	w := NewWriter(store, 4096, 64, time.Millisecond, quiet)
	const writers, each = 16, 100
	var wg sync.WaitGroup
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			tenant := fmt.Sprintf("tenant-%d", g%3)
			for i := 0; i < each; i++ {
				row := &Row{TenantID: tenant, TS: time.Now(), RequestID: fmt.Sprintf("%d-%d", g, i), EventType: "e", Payload: "{}"}
				if i%10 == 0 {
					if err := w.AppendSync(context.Background(), row); err != nil {
						t.Error(err)
					}
				} else if !w.Append(row) {
					t.Error("queue full")
				}
			}
		}(g)
	}
	wg.Wait()
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	total := 0
	for i := 0; i < 3; i++ {
		tenant := fmt.Sprintf("tenant-%d", i)
		rows := store.Rows(tenant)
		total += len(rows)
		if err := verify(tenant, rows); err != nil {
			t.Fatal(err)
		}
	}
	if total != writers*each {
		t.Fatalf("stored %d rows, want %d: Close must drain the queue", total, writers*each)
	}
}

type flakyStore struct {
	inner    *MemStore
	failures atomic.Int32
}

func (f *flakyStore) Append(ctx context.Context, tenant string, rows []*Row) error {
	if f.failures.Add(-1) >= 0 {
		return errors.New("connection reset")
	}
	return f.inner.Append(ctx, tenant, rows)
}

func TestWriterRetriesTransientFailures(t *testing.T) {
	store := &flakyStore{inner: NewMemStore()}
	store.failures.Store(2)
	w := NewWriter(store, 16, 8, time.Millisecond, quiet)
	defer w.Close(context.Background())
	if err := w.AppendSync(context.Background(), &Row{TenantID: "t", TS: time.Now(), Payload: "{}"}); err != nil {
		t.Fatalf("two transient failures must be retried through: %v", err)
	}
	if rows := store.inner.Rows("t"); len(rows) != 1 || verify("t", rows) != nil {
		t.Fatalf("retry produced a bad chain: %d rows", len(rows))
	}
}

func TestWriterReportsFullQueue(t *testing.T) {
	block := make(chan struct{})
	w := NewWriter(blockingStore{block}, 2, 1, time.Millisecond, quiet)
	accepted := 0
	for i := 0; i < 20; i++ {
		if w.Append(&Row{TenantID: "t", TS: time.Now(), Payload: "{}"}) {
			accepted++
		}
	}
	close(block)
	if accepted == 20 {
		t.Fatal("Append must report false instead of blocking or growing without bound")
	}
	_ = w.Close(context.Background())
}

type blockingStore struct{ ch chan struct{} }

func (b blockingStore) Append(context.Context, string, []*Row) error { <-b.ch; return nil }

// --- tests added from mutation testing -----------------------------------

// While the store is down the writer keeps the records and keeps trying; a
// synchronous caller is released by its own deadline, and nothing is lost
// once the store comes back.
func TestWriterHoldsRecordsThroughAnOutage(t *testing.T) {
	store := &outageStore{inner: NewMemStore()}
	store.down.Store(true)
	w := NewWriter(store, 64, 8, time.Millisecond, quiet)

	for i := 0; i < 5; i++ {
		if !w.Append(&Row{TenantID: "t", TS: time.Now(), RequestID: fmt.Sprint(i), Payload: "{}"}) {
			t.Fatal("queue refused a record while it had room")
		}
	}
	// A caller that needs durability is told it did not get it, promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	err := w.AppendSync(ctx, &Row{TenantID: "t", TS: time.Now(), RequestID: "sync", Payload: "{}"})
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("AppendSync during an outage returned %v, want the caller's deadline", err)
	}
	if n := len(store.inner.Rows("t")); n != 0 {
		t.Fatalf("%d rows written while the store was down", n)
	}
	if store.calls.Load() < 2 {
		t.Fatalf("only %d attempts: the writer is not retrying", store.calls.Load())
	}

	store.down.Store(false) // the database comes back
	deadline := time.Now().Add(5 * time.Second)
	for len(store.inner.Rows("t")) < 6 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	rows := store.inner.Rows("t")
	if len(rows) != 6 {
		t.Fatalf("%d of 6 records survived the outage", len(rows))
	}
	if err := verify("t", rows); err != nil {
		t.Fatalf("chain after recovery: %v", err)
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Shutdown must not hang forever on a database that never comes back.
func TestWriterShutdownIsBoundedWhenStoreIsDead(t *testing.T) {
	store := &outageStore{inner: NewMemStore()}
	store.down.Store(true)
	w := NewWriter(store, 16, 8, time.Millisecond, quiet)
	w.Append(&Row{TenantID: "t", TS: time.Now(), Payload: "{}"})
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	if err := w.Close(ctx); err != nil {
		t.Fatalf("Close did not return within its deadline: %v", err)
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("Close took %s with a dead store", d)
	}
}

type outageStore struct {
	inner *MemStore
	down  atomic.Bool
	calls atomic.Int32
}

func (o *outageStore) Append(ctx context.Context, tenant string, rows []*Row) error {
	o.calls.Add(1)
	if o.down.Load() {
		return errors.New("connection refused")
	}
	return o.inner.Append(ctx, tenant, rows)
}

// A batch never exceeds maxBatch, and a full queue is split rather than
// committed as one oversized transaction.
func TestWriterRespectsMaxBatch(t *testing.T) {
	rec := &recordingStore{inner: NewMemStore(), release: make(chan struct{})}
	w := NewWriter(rec, 64, 4, 50*time.Millisecond, quiet)
	for i := 0; i < 10; i++ {
		if !w.Append(&Row{TenantID: "t", TS: time.Now(), Payload: "{}"}) {
			t.Fatal("queue full")
		}
	}
	close(rec.release)
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, n := range rec.sizes() {
		if n > 4 {
			t.Fatalf("a batch of %d exceeded maxBatch=4: %v", n, rec.sizes())
		}
		total += n
	}
	if total != 10 || len(rec.inner.Rows("t")) != 10 {
		t.Fatalf("committed %d of 10 rows in batches %v", total, rec.sizes())
	}
}

type recordingStore struct {
	inner   *MemStore
	release chan struct{}
	mu      sync.Mutex
	batches []int
}

func (r *recordingStore) Append(ctx context.Context, tenant string, rows []*Row) error {
	<-r.release // hold the first commit so the rest of the rows queue up behind it
	r.mu.Lock()
	r.batches = append(r.batches, len(rows))
	r.mu.Unlock()
	return r.inner.Append(ctx, tenant, rows)
}

func (r *recordingStore) sizes() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.batches...)
}

func TestVerifierReportsTheExpectedSequence(t *testing.T) {
	rows := chain(t, "acme", 5)
	err := verify("acme", append(rows[:2], rows[3:]...))
	if err == nil || !strings.Contains(err.Error(), "expected 3") {
		t.Fatalf("the error must name the missing sequence number: %v", err)
	}
}

func TestMerkleArgumentValidation(t *testing.T) {
	leaves := testLeaves(8)
	root := MerkleRoot(leaves)
	proof := InclusionProof(7, leaves)
	if !VerifyInclusion(leaves[7], 7, 8, proof, root) {
		t.Fatal("last leaf must verify")
	}
	for name, idx := range map[string]int{"negative index": -1, "index == size": 8, "index > size": 9} {
		if VerifyInclusion(leaves[7], idx, 8, proof, root) {
			t.Errorf("%s accepted", name)
		}
	}
	// Consistency proofs exist only for a strictly smaller, non-empty prefix.
	for _, m := range []int{-1, 0, 8, 9} {
		if p := ConsistencyProof(m, leaves); p != nil {
			t.Errorf("ConsistencyProof(%d, 8 leaves) = %d hashes, want none", m, len(p))
		}
	}
	if len(ConsistencyProof(1, leaves)) == 0 || len(ConsistencyProof(7, leaves)) == 0 {
		t.Fatal("proofs for m=1 and m=n-1 must exist")
	}
	r4 := MerkleRoot(leaves[:4])
	cases := []struct {
		name          string
		first, second int
		fr, sr        Hash
		proof         []Hash
		want          bool
	}{
		{"same size, same root", 8, 8, root, root, nil, true},
		{"same size, different root", 8, 8, r4, root, nil, false},
		{"same size, non-empty proof", 8, 8, root, root, []Hash{r4}, false},
		{"first > second", 8, 4, root, r4, nil, false},
		{"negative first", -1, 8, root, root, nil, false},
		{"empty tree is a prefix of anything", 0, 8, Hash{}, root, nil, true},
		{"empty tree with a stray proof", 0, 8, Hash{}, root, []Hash{r4}, false},
	}
	for _, c := range cases {
		if got := VerifyConsistency(c.first, c.second, c.fr, c.sr, c.proof); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestProofRejectsMalformedHex(t *testing.T) {
	key, _ := KeyFromSeed(make([]byte, 32))
	p := &Proof{TenantID: "t", Seq: 1, TreeSize: 1, RootHash: "zz", Signature: "00", PrevHash: strings.Repeat("0", 64)}
	if err := p.Verify(key.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("non-hex root accepted")
	}
	p.RootHash = strings.Repeat("0", 62) // valid hex, wrong length
	if err := p.Verify(key.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("short root accepted")
	}
}
