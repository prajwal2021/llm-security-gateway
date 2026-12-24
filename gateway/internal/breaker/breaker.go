// Package breaker is a circuit breaker with a rolling failure-rate window.
//
// One breaker exists per (tenant, provider) pair. Scoping by tenant matters:
// tenants bring their own upstream keys and quotas, so tenant A hammering its
// quota into 429s says nothing about tenant B's ability to reach the same
// provider. A shared breaker would let one tenant open the circuit for all.
//
// State machine:
//
//	Closed    -> Open       failure rate over the window >= threshold
//	Open      -> HalfOpen   after the open interval has elapsed
//	HalfOpen  -> Closed     the allowed probes all succeeded
//	HalfOpen  -> Open       any probe failed (open interval doubles, capped)
//
// Half-open admits a bounded number of probes rather than everything, so a
// provider that is still down is hit by a couple of requests instead of the
// full backlog.
package breaker

import (
	"errors"
	"strings"
	"sync"
	"time"
)

// State is the breaker state.
type State int

// Breaker states. The numeric values are exported as a Prometheus gauge.
const (
	Closed State = iota
	HalfOpen
	Open
)

func (s State) String() string {
	switch s {
	case Closed:
		return "closed"
	case HalfOpen:
		return "half_open"
	default:
		return "open"
	}
}

// ErrOpen is returned by Allow when the circuit rejects the call.
var ErrOpen = errors.New("circuit breaker is open")

// Config tunes a breaker. Zero values are replaced by defaults.
type Config struct {
	Window         time.Duration // length of the rolling window
	Buckets        int           // resolution of the window
	MinRequests    int           // do not judge a window with fewer calls
	FailureRate    float64       // trip at or above this fraction
	OpenFor        time.Duration // first open interval
	MaxOpenFor     time.Duration // cap for exponential backoff of the interval
	HalfOpenProbes int           // concurrent probes allowed in half-open
}

func (c Config) withDefaults() Config {
	if c.Window <= 0 {
		c.Window = 10 * time.Second
	}
	if c.Buckets <= 0 {
		c.Buckets = 10
	}
	if c.MinRequests <= 0 {
		c.MinRequests = 10
	}
	if c.FailureRate <= 0 {
		c.FailureRate = 0.5
	}
	if c.OpenFor <= 0 {
		c.OpenFor = 5 * time.Second
	}
	if c.MaxOpenFor < c.OpenFor {
		c.MaxOpenFor = 60 * time.Second
	}
	if c.HalfOpenProbes <= 0 {
		c.HalfOpenProbes = 2
	}
	return c
}

type bucket struct {
	epoch     int64 // which bucket interval this slot currently holds
	successes int
	failures  int
}

// Breaker is safe for concurrent use.
type Breaker struct {
	cfg      Config
	now      func() time.Time
	onChange func(from, to State)

	mu         sync.Mutex
	state      State
	buckets    []bucket
	bucketDur  time.Duration
	openedAt   time.Time
	openFor    time.Duration
	probes     int // probes currently in flight (half-open)
	probeWins  int
	generation uint64 // bumped on every transition; stale Done calls are ignored
}

// New builds a breaker. onChange may be nil; it is called outside the lock.
func New(cfg Config, onChange func(from, to State)) *Breaker {
	cfg = cfg.withDefaults()
	return &Breaker{
		cfg:       cfg,
		now:       time.Now,
		onChange:  onChange,
		buckets:   make([]bucket, cfg.Buckets),
		bucketDur: cfg.Window / time.Duration(cfg.Buckets),
		openFor:   cfg.OpenFor,
	}
}

// Done reports the outcome of an admitted call. It must be called exactly once.
type Done func(success bool)

// Allow asks to make a call. On success the caller must invoke the returned
// Done with the outcome. On ErrOpen the call must not be made.
func (b *Breaker) Allow() (Done, error) {
	b.mu.Lock()
	var transition *[2]State

	if b.state == Open && b.now().Sub(b.openedAt) >= b.openFor {
		transition = b.setState(HalfOpen)
	}
	switch b.state {
	case Open:
		b.mu.Unlock()
		return nil, ErrOpen
	case HalfOpen:
		if b.probes >= b.cfg.HalfOpenProbes {
			b.mu.Unlock()
			b.notify(transition)
			return nil, ErrOpen
		}
		b.probes++
	}
	gen := b.generation
	b.mu.Unlock()
	b.notify(transition)

	var once sync.Once
	return func(success bool) {
		once.Do(func() { b.report(gen, success) })
	}, nil
}

// Fail records a failure that happened after Done was already reported, e.g. a
// stream that broke halfway. It counts against the window like any failure.
func (b *Breaker) Fail() {
	b.mu.Lock()
	gen := b.generation
	b.mu.Unlock()
	// In half-open any failure reopens the breaker, and reopening resets the
	// probe counters, so no slot accounting is needed here. (An earlier
	// version adjusted the counter first; mutation testing showed the
	// adjustment could be deleted without any observable change.)
	b.report(gen, false)
}

func (b *Breaker) report(gen uint64, success bool) {
	b.mu.Lock()
	// A result that belongs to an earlier state says nothing about the current
	// one: e.g. a slow call admitted while closed that fails after the breaker
	// already went open -> half-open must not count as a failed probe.
	if gen != b.generation {
		b.mu.Unlock()
		return
	}
	var transition *[2]State
	switch b.state {
	case Closed:
		bk := b.currentBucket()
		if success {
			bk.successes++
		} else {
			bk.failures++
		}
		if !success {
			s, f := b.totals()
			if total := s + f; total >= b.cfg.MinRequests && float64(f)/float64(total) >= b.cfg.FailureRate {
				b.openFor = b.cfg.OpenFor
				transition = b.trip()
			}
		}
	case HalfOpen:
		b.probes--
		if !success {
			// Still unhealthy: back off harder before probing again.
			b.openFor *= 2
			if b.openFor > b.cfg.MaxOpenFor {
				b.openFor = b.cfg.MaxOpenFor
			}
			transition = b.trip()
		} else {
			b.probeWins++
			if b.probeWins >= b.cfg.HalfOpenProbes {
				transition = b.setState(Closed)
			}
		}
	}
	b.mu.Unlock()
	b.notify(transition)
}

func (b *Breaker) trip() *[2]State {
	b.openedAt = b.now()
	return b.setState(Open)
}

// setState must be called with the lock held.
func (b *Breaker) setState(to State) *[2]State {
	from := b.state
	if from == to {
		return nil
	}
	b.state = to
	b.generation++
	b.probes, b.probeWins = 0, 0
	if to == Closed {
		for i := range b.buckets {
			b.buckets[i] = bucket{}
		}
		b.openFor = b.cfg.OpenFor
	}
	return &[2]State{from, to}
}

func (b *Breaker) notify(t *[2]State) {
	if t != nil && b.onChange != nil {
		b.onChange(t[0], t[1])
	}
}

func (b *Breaker) currentBucket() *bucket {
	epoch := b.now().UnixNano() / int64(b.bucketDur)
	bk := &b.buckets[int(epoch%int64(len(b.buckets)))]
	if bk.epoch != epoch {
		*bk = bucket{epoch: epoch}
	}
	return bk
}

func (b *Breaker) totals() (successes, failures int) {
	epoch := b.now().UnixNano() / int64(b.bucketDur)
	oldest := epoch - int64(len(b.buckets)) + 1
	for i := range b.buckets {
		if b.buckets[i].epoch >= oldest {
			successes += b.buckets[i].successes
			failures += b.buckets[i].failures
		}
	}
	return
}

// State returns the current state, applying the open -> half-open timeout.
func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == Open && b.now().Sub(b.openedAt) >= b.openFor {
		return HalfOpen
	}
	return b.state
}

// Set holds one breaker per key, created on first use.
type Set struct {
	cfg      Config
	onChange func(tenant, provider string, from, to State)
	m        sync.Map // string -> *Breaker
}

// NewSet builds a breaker set. onChange may be nil.
func NewSet(cfg Config, onChange func(tenant, provider string, from, to State)) *Set {
	return &Set{cfg: cfg, onChange: onChange}
}

// Each calls fn for every breaker created so far.
func (s *Set) Each(fn func(tenant, provider string, state State)) {
	s.m.Range(func(k, v any) bool {
		tenant, provider, _ := strings.Cut(k.(string), "\x00")
		fn(tenant, provider, v.(*Breaker).State())
		return true
	})
}

// Get returns the breaker for a (tenant, provider) pair.
func (s *Set) Get(tenant, provider string) *Breaker {
	key := tenant + "\x00" + provider
	if v, ok := s.m.Load(key); ok {
		return v.(*Breaker)
	}
	var cb func(from, to State)
	if s.onChange != nil {
		cb = func(from, to State) { s.onChange(tenant, provider, from, to) }
	}
	v, _ := s.m.LoadOrStore(key, New(s.cfg, cb))
	return v.(*Breaker)
}
