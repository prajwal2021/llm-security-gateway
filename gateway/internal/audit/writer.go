package audit

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/llm-security-gateway/gateway/internal/telemetry"
)

// Store persists rows onto the end of a tenant's chain. Implementations must
// link (Link) and persist atomically: either all rows extend the chain or
// none do.
type Store interface {
	Append(ctx context.Context, tenantID string, rows []*Row) error
}

type entry struct {
	row  *Row
	done chan error // nil for fire-and-forget
}

// Writer batches audit records and commits them in groups.
//
// Why batch: every commit costs a WAL fsync, and extending a chain is serial
// per tenant by definition (row n needs the hash of row n-1). One transaction
// per request would cap throughput at the disk's fsync rate and add that
// latency to every response. Group commit pays one fsync for many records.
//
// Durability trade-off, stated plainly: in async mode a record sits in memory
// for up to `linger` before it is durable (longer while the store is
// unreachable and the writer is retrying), so a hard crash of the gateway
// loses whatever is queued at that moment. Tenants that cannot accept that set
// policy.audit = "sync", and the response is held until the commit returns.
type Writer struct {
	store    Store
	ch       chan entry
	maxBatch int
	linger   time.Duration
	log      *slog.Logger
	wg       sync.WaitGroup
	closing  chan struct{}
	once     sync.Once
}

// ErrQueueFull is returned when the writer cannot accept more records.
var ErrQueueFull = errors.New("audit queue full")

// NewWriter starts the background committer.
func NewWriter(store Store, queue, maxBatch int, linger time.Duration, log *slog.Logger) *Writer {
	w := &Writer{
		store:    store,
		ch:       make(chan entry, queue),
		maxBatch: maxBatch,
		linger:   linger,
		log:      log,
		closing:  make(chan struct{}),
	}
	w.wg.Add(1)
	go w.run()
	return w
}

// Append queues a record without waiting for it to be durable. It reports
// false if the queue is full; the caller decides whether that is acceptable.
func (w *Writer) Append(r *Row) bool {
	select {
	case w.ch <- entry{row: r}:
		return true
	default:
		telemetry.AuditRecords.WithLabelValues("dropped").Inc()
		return false
	}
}

// AppendSync queues a record and waits until it is committed.
func (w *Writer) AppendSync(ctx context.Context, r *Row) error {
	done := make(chan error, 1)
	select {
	case w.ch <- entry{row: r, done: done}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Writer) run() {
	defer w.wg.Done()
	batch := make([]entry, 0, w.maxBatch)
	timer := time.NewTimer(time.Hour)
	timer.Stop()

	for {
		batch = batch[:0]
		select {
		case e := <-w.ch:
			batch = append(batch, e)
		case <-w.closing:
			w.drain()
			return
		}
		timer.Reset(w.linger)
	collect:
		for len(batch) < w.maxBatch {
			select {
			case e := <-w.ch:
				batch = append(batch, e)
			case <-timer.C:
				break collect
			}
		}
		timer.Stop()
		w.commit(batch)
	}
}

// drain commits whatever is still queued at shutdown.
func (w *Writer) drain() {
	for {
		batch := make([]entry, 0, w.maxBatch)
		for len(batch) < w.maxBatch {
			select {
			case e := <-w.ch:
				batch = append(batch, e)
				continue
			default:
			}
			break
		}
		if len(batch) == 0 {
			return
		}
		w.commit(batch)
	}
}

func (w *Writer) commit(batch []entry) {
	telemetry.AuditBatchSize.Observe(float64(len(batch)))

	// Group by tenant, keeping arrival order inside each tenant: the chain
	// order is the order in which decisions were made.
	order := make([]string, 0, 4)
	byTenant := map[string][]entry{}
	for _, e := range batch {
		if _, ok := byTenant[e.row.TenantID]; !ok {
			order = append(order, e.row.TenantID)
		}
		byTenant[e.row.TenantID] = append(byTenant[e.row.TenantID], e)
	}

	for _, tenantID := range order {
		entries := byTenant[tenantID]
		rows := make([]*Row, len(entries))
		for i, e := range entries {
			rows[i] = e.row
		}
		err := w.appendWithRetry(tenantID, rows)
		result := "written"
		if err != nil {
			result = "failed"
			w.log.Error("audit commit failed; records lost", "tenant", tenantID, "records", len(rows), "error", err)
		}
		telemetry.AuditRecords.WithLabelValues(result).Add(float64(len(rows)))
		for _, e := range entries {
			if e.done != nil {
				e.done <- err
			}
		}
	}
}

// appendWithRetry keeps trying until the batch is committed.
//
// An earlier version gave up after four attempts, about one second. A chaos
// test (stop Postgres for 15 s under traffic) showed what that meant: every
// audit record from the outage was dropped. The records are small and the
// queue is bounded, so the better trade is to hold them and keep retrying
// with capped backoff. While the store is down the queue fills; only when it
// is full does Append start refusing records, and that is counted and
// alerted on. Callers that must not proceed without durability use
// AppendSync, whose context deadline bounds their wait.
//
// The loop stops retrying only when the writer is shutting down, and then
// makes a few final attempts so a clean shutdown does not hang forever on a
// dead database.
func (w *Writer) appendWithRetry(tenantID string, rows []*Row) error {
	backoff := 50 * time.Millisecond
	lastChance := 0
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := w.store.Append(ctx, tenantID, rows)
		cancel()
		if err == nil {
			return nil
		}
		telemetry.AuditRecords.WithLabelValues("retry").Inc()
		select {
		case <-w.closing:
			if lastChance++; lastChance >= 3 {
				return err
			}
		default:
		}
		select {
		case <-time.After(backoff):
		case <-w.closing:
		}
		if backoff *= 2; backoff > maxAuditBackoff {
			backoff = maxAuditBackoff
		}
	}
}

// maxAuditBackoff caps the wait between attempts: long enough not to hammer a
// recovering database, short enough that records land within seconds of it
// coming back.
const maxAuditBackoff = 2 * time.Second

// Close stops accepting work and commits everything already queued.
func (w *Writer) Close(ctx context.Context) error {
	w.once.Do(func() { close(w.closing) })
	done := make(chan struct{})
	go func() { w.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// MemStore is an in-memory Store for tests and for running without Postgres.
type MemStore struct {
	mu     sync.Mutex
	chains map[string][]*Row
}

// NewMemStore returns an empty store.
func NewMemStore() *MemStore { return &MemStore{chains: map[string][]*Row{}} }

// Append implements Store.
func (m *MemStore) Append(_ context.Context, tenantID string, rows []*Row) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	chain := m.chains[tenantID]
	seq, head := int64(0), Genesis(tenantID)
	if n := len(chain); n > 0 {
		seq, head = chain[n-1].Seq, chain[n-1].Hash
	}
	Link(seq, head, rows)
	m.chains[tenantID] = append(chain, rows...)
	return nil
}

// Rows returns a tenant's chain.
func (m *MemStore) Rows(tenantID string) []*Row {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*Row(nil), m.chains[tenantID]...)
}
