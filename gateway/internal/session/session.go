// Package session reads the session health that the asynchronous drift scorer
// publishes to Redis, and remembers used request signatures.
package session

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// Store is a thin Redis reader with a hard latency budget.
type Store struct {
	rdb     redis.Cmdable
	timeout time.Duration
}

// New builds a store. rdb may be nil; every lookup then reports "healthy".
func New(rdb redis.Cmdable, timeout time.Duration) *Store {
	return &Store{rdb: rdb, timeout: timeout}
}

// State returns the session's state: healthy, degraded or critical.
//
// This is the only place the slow, model-heavy asynchronous pipeline touches
// the request path, and it does so as a single HGET with a few-millisecond
// budget. On timeout, error or a missing key the answer is "healthy": session
// health is an additional signal on top of the per-request detector, so losing
// it must not block traffic.
func (s *Store) State(ctx context.Context, tenantID, sessionID string) string {
	if s.rdb == nil || sessionID == "" {
		return "healthy"
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	state, err := s.rdb.HGet(ctx, "sess:"+tenantID+":"+sessionID, "state").Result()
	if err != nil || (state != "degraded" && state != "critical") {
		return "healthy"
	}
	return state
}

// FirstUse implements auth.NonceStore with SET NX: the write and the
// "was it new" answer are one atomic command.
func (s *Store) FirstUse(ctx context.Context, nonce string, ttl time.Duration) (bool, error) {
	if s.rdb == nil {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.rdb.SetNX(ctx, "nonce:"+nonce, 1, ttl).Result()
}
