package audit

import (
	"context"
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

func TestCheckpointMACBindsPosition(t *testing.T) {
	rows := chain(t, "acme", 3)
	key := []byte("k")
	mac := CheckpointMAC(key, "acme", 3, rows[2].Hash)
	for name, other := range map[string][]byte{
		"other seq":    CheckpointMAC(key, "acme", 2, rows[2].Hash),
		"other tenant": CheckpointMAC(key, "globex", 3, rows[2].Hash),
		"other hash":   CheckpointMAC(key, "acme", 3, rows[1].Hash),
		"other key":    CheckpointMAC([]byte("k2"), "acme", 3, rows[2].Hash),
	} {
		if string(mac) == string(other) {
			t.Errorf("checkpoint MAC does not depend on: %s", name)
		}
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
