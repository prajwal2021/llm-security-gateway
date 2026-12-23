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

// --- tests added from mutation testing -----------------------------------
// Each of these pins a behaviour that a deliberately injected bug survived.

func TestZeroConfigGetsDocumentedDefaults(t *testing.T) {
	got := Config{}.withDefaults()
	want := Config{Window: 10 * time.Second, Buckets: 10, MinRequests: 10, FailureRate: 0.5,
		OpenFor: 5 * time.Second, MaxOpenFor: 60 * time.Second, HalfOpenProbes: 2}
	if got != want {
		t.Fatalf("defaults = %+v, want %+v", got, want)
	}
	// Explicit values are kept, including ones equal to a default's boundary.
	custom := Config{Window: time.Second, Buckets: 2, MinRequests: 1, FailureRate: 0.01,
		OpenFor: time.Second, MaxOpenFor: time.Second, HalfOpenProbes: 1}
	if custom.withDefaults() != custom {
		t.Fatalf("explicit config was altered: %+v", custom.withDefaults())
	}
	// A cap below the first interval makes no sense and is replaced.
	if c := (Config{OpenFor: 10 * time.Second, MaxOpenFor: time.Second}).withDefaults(); c.MaxOpenFor != 60*time.Second {
		t.Fatalf("MaxOpenFor = %s", c.MaxOpenFor)
	}
}

// Enough requests but a failure rate under the threshold must not trip, even
// when the most recent call failed.
func TestDoesNotTripBelowFailureRate(t *testing.T) {
	b, _, _ := newTest(cfg)
	for i := 0; i < 16; i++ {
		call(t, b, true)
	}
	for i := 0; i < 4; i++ {
		call(t, b, false) // 4/20 = 20% < 50%
	}
	if b.State() != Closed {
		t.Fatalf("tripped at a 20%% failure rate with threshold 50%%: %s", b.State())
	}
}

// The window is a sum over buckets: failures spread across time inside the
// window count together.
func TestFailuresAccumulateAcrossBuckets(t *testing.T) {
	b, c, _ := newTest(cfg)
	for i := 0; i < 10; i++ {
		call(t, b, false)
		if i < 9 {
			c.advance(900 * time.Millisecond) // lands in a new 1 s bucket most steps, all within 10 s
		}
	}
	if b.State() != Open {
		t.Fatalf("10 failures over 8.1 s inside a 10 s window did not trip: %s", b.State())
	}
}

// A result in the oldest bucket still inside the window counts; one bucket
// later it does not.
func TestWindowEdgeIsInclusive(t *testing.T) {
	for _, tc := range []struct {
		advance time.Duration
		want    State
	}{
		{9 * time.Second, Open},    // first failures are in the oldest live bucket
		{10 * time.Second, Closed}, // they have just rolled out
	} {
		b, c, _ := newTest(cfg)
		c.t = time.Unix(1_700_000_000, 0) // aligned to a bucket start
		for i := 0; i < 9; i++ {
			call(t, b, false)
		}
		c.advance(tc.advance)
		call(t, b, false)
		if b.State() != tc.want {
			t.Errorf("after %s: %s, want %s", tc.advance, b.State(), tc.want)
		}
	}
}

// Probe slots are returned when a probe finishes: probes taken one after
// another must all be admitted, not just the first HalfOpenProbes ever.
func TestHalfOpenProbeSlotsAreReleased(t *testing.T) {
	b, c, _ := newTest(Config{MinRequests: 1, FailureRate: 0.5, OpenFor: time.Second, HalfOpenProbes: 3})
	call(t, b, false)
	c.advance(time.Second)
	for i := 0; i < 3; i++ {
		done, err := b.Allow()
		if err != nil {
			t.Fatalf("sequential probe %d rejected: a finished probe did not free its slot", i+1)
		}
		done(true)
	}
	if b.State() != Closed {
		t.Fatalf("three successful probes of three required: %s", b.State())
	}
}

// A mid-stream failure reported while half-open fails the probe phase and
// leaves the probe accounting intact for the next half-open period.
func TestFailDuringHalfOpenReopensWithoutLeakingSlots(t *testing.T) {
	b, c, _ := newTest(Config{MinRequests: 1, FailureRate: 0.5, OpenFor: time.Second, MaxOpenFor: time.Second, HalfOpenProbes: 2})
	call(t, b, false)
	c.advance(time.Second)
	done, err := b.Allow() // one probe in flight
	if err != nil {
		t.Fatal(err)
	}
	b.Fail() // a stream admitted earlier breaks
	if b.State() != Open {
		t.Fatalf("Fail in half-open must reopen: %s", b.State())
	}
	done(true) // the stale probe result must not matter
	c.advance(time.Second)
	for i := 0; i < 2; i++ {
		d, err := b.Allow()
		if err != nil {
			t.Fatalf("probe %d rejected after reopening: slots leaked", i+1)
		}
		d(true)
	}
	if b.State() != Closed {
		t.Fatalf("want closed, got %s", b.State())
	}
}

func TestStateStrings(t *testing.T) {
	// These strings are metric label values; renaming one silently breaks dashboards and alerts.
	for s, want := range map[State]string{Closed: "closed", HalfOpen: "half_open", Open: "open"} {
		if s.String() != want {
			t.Errorf("%d -> %q, want %q", s, s.String(), want)
		}
	}
}

// Successes are summed over the whole window too: recent failures are judged
// against all the successes still in the window, not just the latest bucket's.
func TestSuccessesAccumulateAcrossBuckets(t *testing.T) {
	b, c, _ := newTest(cfg)
	for bucket := 0; bucket < 3; bucket++ {
		for i := 0; i < 9; i++ {
			call(t, b, true)
		}
		c.advance(time.Second)
	}
	for i := 0; i < 10; i++ {
		call(t, b, false) // 10 failures against 27 successes in the window = 27%
	}
	if b.State() != Closed {
		t.Fatalf("tripped at 27%% failures: successes from earlier buckets were not counted (%s)", b.State())
	}
}
