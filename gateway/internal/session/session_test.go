package session

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func setup(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	return New(rdb, time.Second), mr
}

func TestStateReadsWhatTheScorerWrote(t *testing.T) {
	s, mr := setup(t)
	ctx := context.Background()
	mr.HSet("sess:acme:s1", "state", "degraded", "health", "0.7")
	mr.HSet("sess:acme:s2", "state", "critical")
	mr.HSet("sess:acme:s3", "state", "healthy")
	mr.HSet("sess:acme:s4", "state", "something-new") // an unknown state must not tighten or block

	for session, want := range map[string]string{
		"s1": "degraded", "s2": "critical", "s3": "healthy", "s4": "healthy",
		"never-seen": "healthy", "": "healthy",
	} {
		if got := s.State(ctx, "acme", session); got != want {
			t.Errorf("session %q: state %q, want %q", session, got, want)
		}
	}
	// Keys are scoped by tenant: one tenant's suspended session id means
	// nothing for another tenant that happens to use the same id.
	if got := s.State(ctx, "globex", "s2"); got != "healthy" {
		t.Errorf("tenant isolation: got %q", got)
	}
}

// Losing Redis must never block traffic: session health is an extra signal.
func TestStateFailsOpenWhenRedisIsDownOrSlow(t *testing.T) {
	s, mr := setup(t)
	mr.HSet("sess:acme:s2", "state", "critical")
	mr.Close()
	start := time.Now()
	if got := s.State(context.Background(), "acme", "s2"); got != "healthy" {
		t.Fatalf("redis down: got %q, want healthy", got)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("lookup took %s: the budget is not being enforced", d)
	}
	if got := New(nil, time.Second).State(context.Background(), "acme", "s2"); got != "healthy" {
		t.Fatalf("no redis configured: got %q", got)
	}
}

func TestFirstUseIsAtomicAndExpires(t *testing.T) {
	s, mr := setup(t)
	ctx := context.Background()
	if fresh, err := s.FirstUse(ctx, "acme:sig", time.Minute); err != nil || !fresh {
		t.Fatalf("first use: fresh=%v err=%v", fresh, err)
	}
	if fresh, _ := s.FirstUse(ctx, "acme:sig", time.Minute); fresh {
		t.Fatal("second use of the same nonce reported as fresh")
	}
	mr.FastForward(2 * time.Minute)
	if fresh, _ := s.FirstUse(ctx, "acme:sig", time.Minute); !fresh {
		t.Fatal("nonce must be forgotten after its TTL, or the store grows without bound")
	}
	if fresh, err := New(nil, time.Second).FirstUse(ctx, "x", time.Minute); err != nil || !fresh {
		t.Fatal("without redis every nonce is treated as fresh")
	}
}
