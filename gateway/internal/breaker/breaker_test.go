package breaker

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTest(cfg Config) (*Breaker, *clock, *[]State) {
	var transitions []State
	b := New(cfg, func(_, to State) { transitions = append(transitions, to) })
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	b.now = c.now
	return b, c, &transitions
}

func call(t *testing.T, b *Breaker, success bool) {
	t.Helper()
	done, err := b.Allow()
	if err != nil {
		t.Fatalf("Allow: %v", err)
	}
	done(success)
}

var cfg = Config{Window: 10 * time.Second, Buckets: 10, MinRequests: 10, FailureRate: 0.5,
	OpenFor: 5 * time.Second, MaxOpenFor: 20 * time.Second, HalfOpenProbes: 2}

func TestStaysClosedBelowMinRequests(t *testing.T) {
	b, _, _ := newTest(cfg)
	for i := 0; i < 9; i++ {
		call(t, b, false)
	}
	if b.State() != Closed {
		t.Fatalf("9 failures with MinRequests=10 must not trip; state=%s", b.State())
	}
}

func TestTripsOnFailureRate(t *testing.T) {
	b, _, tr := newTest(cfg)
	for i := 0; i < 5; i++ {
		call(t, b, true)
	}
	for i := 0; i < 4; i++ {
		call(t, b, false) // 4/9: below MinRequests
	}
	if b.State() != Closed {
		t.Fatal("tripped early")
	}
	call(t, b, false) // 5/10 = 50%
	if b.State() != Open {
		t.Fatalf("want open at 50%% failures, got %s", b.State())
	}
	if _, err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatalf("open breaker must reject, got %v", err)
	}
	if len(*tr) != 1 || (*tr)[0] != Open {
		t.Fatalf("transitions = %v", *tr)
	}
}

func TestOldFailuresRollOutOfWindow(t *testing.T) {
	b, c, _ := newTest(cfg)
	for i := 0; i < 9; i++ {
		call(t, b, false)
	}
	c.advance(11 * time.Second) // the whole window has passed
	call(t, b, false)
	if b.State() != Closed {
		t.Fatal("failures older than the window must not count")
	}
}

func TestHalfOpenLimitsProbesAndCloses(t *testing.T) {
	b, c, _ := newTest(cfg)
	for i := 0; i < 10; i++ {
		call(t, b, false)
	}
	c.advance(5 * time.Second)
	if b.State() != HalfOpen {
		t.Fatalf("want half-open after OpenFor, got %s", b.State())
	}
	d1, err1 := b.Allow()
	d2, err2 := b.Allow()
	_, err3 := b.Allow()
	if err1 != nil || err2 != nil {
		t.Fatal("two probes must be admitted")
	}
	if !errors.Is(err3, ErrOpen) {
		t.Fatal("a third concurrent probe must be rejected")
	}
	d1(true)
	if b.State() != HalfOpen {
		t.Fatal("one success of two required must not close")
	}
	d2(true)
	if b.State() != Closed {
		t.Fatalf("want closed after all probes succeed, got %s", b.State())
	}
	// The window was reset on close: old failures must not re-trip it.
	call(t, b, false)
	if b.State() != Closed {
		t.Fatal("window not reset on close")
	}
}

func TestHalfOpenFailureReopensWithBackoff(t *testing.T) {
	b, c, _ := newTest(cfg)
	for i := 0; i < 10; i++ {
		call(t, b, false)
	}
	for _, wait := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 20 * time.Second} {
		c.advance(wait - time.Millisecond)
		if b.State() != Open {
			t.Fatalf("must still be open 1ms before %s", wait)
		}
		c.advance(time.Millisecond)
		call(t, b, false) // failed probe: interval doubles, capped at MaxOpenFor
		if b.State() != Open {
			t.Fatal("failed probe must reopen")
		}
	}
}

func TestStaleResultIsIgnored(t *testing.T) {
	b, c, _ := newTest(cfg)
	slow, err := b.Allow() // admitted while closed
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		call(t, b, false)
	}
	c.advance(5 * time.Second)
	probe, err := b.Allow()
	if err != nil {
		t.Fatal(err)
	}
	slow(false) // belongs to the earlier closed generation
	if b.State() != HalfOpen {
		t.Fatalf("a stale failure must not fail the probe; state=%s", b.State())
	}
	probe(true)
}

func TestDoneIsIdempotent(t *testing.T) {
	b, _, _ := newTest(Config{MinRequests: 2, FailureRate: 0.5})
	call(t, b, true)
	done, _ := b.Allow()
	done(false)
	done(false) // must not be counted twice: 1/2 trips, but 2/3 would too, so check totals directly
	s, f := b.totals()
	if s+f != 2 {
		t.Fatalf("double-counted Done: successes=%d failures=%d", s, f)
	}
}

func TestMidStreamFail(t *testing.T) {
	b, _, _ := newTest(Config{MinRequests: 2, FailureRate: 0.5})
	call(t, b, true)
	b.Fail()
	if b.State() != Open {
		t.Fatalf("Fail must count against the window; state=%s", b.State())
	}
}

func TestSetIsolatesTenants(t *testing.T) {
	s := NewSet(Config{MinRequests: 1, FailureRate: 0.5}, nil)
	done, _ := s.Get("a", "p").Allow()
	done(false)
	if s.Get("a", "p").State() != Open {
		t.Fatal("tenant a should be open")
	}
	if s.Get("b", "p").State() != Closed {
		t.Fatal("tenant b must be unaffected by tenant a's failures")
	}
	if s.Get("a", "p") != s.Get("a", "p") {
		t.Fatal("Get must return the same breaker for the same key")
	}
}

func TestConcurrentUse(t *testing.T) {
	b := New(Config{MinRequests: 50, FailureRate: 0.9}, nil)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				if done, err := b.Allow(); err == nil {
					done(j%3 != 0)
				}
			}
		}(i)
	}
	wg.Wait() // run with -race
}
