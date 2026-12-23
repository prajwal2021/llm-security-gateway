package ratelimit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func setup(t *testing.T) (*Limiter, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	return New(rdb, time.Second), mr
}

func TestBurstThenRefill(t *testing.T) {
	l, mr := setup(t)
	now := time.Unix(1_800_000_000, 0)
	mr.SetTime(now)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		if d := l.Allow(ctx, "t", 10, 5); !d.Allowed {
			t.Fatalf("request %d within burst was rejected", i)
		}
	}
	d := l.Allow(ctx, "t", 10, 5)
	if d.Allowed {
		t.Fatal("burst exceeded but request allowed")
	}
	if d.RetryAfter <= 0 || d.RetryAfter > 100*time.Millisecond {
		t.Fatalf("at 10 rps the next token is <=100ms away, got %s", d.RetryAfter)
	}

	mr.SetTime(now.Add(300 * time.Millisecond)) // 3 tokens accrue
	allowed := 0
	for i := 0; i < 5; i++ {
		if l.Allow(ctx, "t", 10, 5).Allowed {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("300ms at 10 rps must refill exactly 3 tokens, got %d", allowed)
	}

	mr.SetTime(now.Add(time.Hour)) // refill is capped at burst
	allowed = 0
	for i := 0; i < 20; i++ {
		if l.Allow(ctx, "t", 10, 5).Allowed {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("an idle bucket must hold at most burst tokens, got %d", allowed)
	}
}

func TestTenantsAreIndependent(t *testing.T) {
	l, mr := setup(t)
	mr.SetTime(time.Unix(1_800_000_000, 0))
	ctx := context.Background()
	for l.Allow(ctx, "a", 1, 3).Allowed {
	}
	if !l.Allow(ctx, "b", 1, 3).Allowed {
		t.Fatal("tenant b was throttled by tenant a's usage")
	}
}

// The script is atomic: concurrent callers can never spend more than burst.
func TestNoOverspendUnderConcurrency(t *testing.T) {
	l, mr := setup(t)
	mr.SetTime(time.Unix(1_800_000_000, 0))
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.Allow(context.Background(), "t", 1, 50).Allowed {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 50 {
		t.Fatalf("200 concurrent requests against burst=50 allowed %d", got)
	}
}

func TestFallsBackToLocalBucketWhenRedisIsDown(t *testing.T) {
	l, mr := setup(t)
	mr.Close()
	ctx := context.Background()
	allowed, degraded := 0, false
	for i := 0; i < 10; i++ {
		d := l.Allow(ctx, "t", 0.001, 3)
		if d.Allowed {
			allowed++
		}
		degraded = degraded || d.Degraded
	}
	if allowed != 3 {
		t.Fatalf("local fallback must still enforce the bucket (3), allowed %d", allowed)
	}
	if !degraded {
		t.Fatal("fallback decisions must be marked degraded")
	}
}

// --- tests added from mutation testing -----------------------------------

func TestDegradedFlagAndRetryAfter(t *testing.T) {
	l, mr := setup(t)
	mr.SetTime(time.Unix(1_800_000_000, 0))
	ctx := context.Background()
	// Healthy Redis: decisions are authoritative, not degraded.
	if d := l.Allow(ctx, "t", 2, 1); !d.Allowed || d.Degraded {
		t.Fatalf("redis up: %+v", d)
	}
	if d := l.Allow(ctx, "t", 2, 1); d.Allowed || d.Degraded || d.RetryAfter != 500*time.Millisecond {
		t.Fatalf("redis up, bucket empty at 2 rps: %+v (want RetryAfter 500ms)", d)
	}
	// No Redis configured at all: the local bucket is the intended mode, so it is not "degraded".
	local := New(nil, time.Second)
	if d := local.Allow(ctx, "t", 4, 1); !d.Allowed || d.Degraded {
		t.Fatalf("local-only allowed: %+v", d)
	}
	if d := local.Allow(ctx, "t", 4, 1); d.Allowed || d.Degraded || d.RetryAfter != 250*time.Millisecond {
		t.Fatalf("local-only rejected at 4 rps: %+v (want RetryAfter 250ms)", d)
	}
	// Changing a tenant's limits takes effect on the fallback limiter too.
	if d := local.Allow(ctx, "t", 4, 5); !d.Allowed {
		t.Fatalf("raising the burst did not take effect: %+v", d)
	}
}
