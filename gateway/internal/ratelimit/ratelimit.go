// Package ratelimit is a per-tenant token bucket shared by all gateway
// replicas through Redis.
package ratelimit

import (
	"context"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"
)

// The bucket lives in a Redis hash and is refilled lazily: nothing ticks. Each
// call computes how many tokens accrued since the last call, caps at burst,
// and takes one if available.
//
// It is a Lua script because read-compute-write must be atomic. Two replicas
// doing GET then SET would both see the last token and both spend it.
//
// Time comes from Redis (TIME), not from the caller. With N gateway replicas
// there are N clocks; if each sent its own timestamp, a replica running a few
// hundred milliseconds ahead would mint tokens for everyone.
var script = redis.NewScript(`
local rate  = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local t     = redis.call('TIME')
local now   = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local data   = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts     = tonumber(data[2])
if tokens == nil then
  tokens = burst
  ts = now
end

tokens = math.min(burst, tokens + math.max(0, now - ts) / 1000 * rate)

local allowed = 0
local retry_ms = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
else
  retry_ms = math.ceil((1 - tokens) / rate * 1000)
end

redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', now)
redis.call('PEXPIRE', KEYS[1], math.ceil(burst / rate * 2000))
return {allowed, retry_ms}
`)

// Decision is the result of one limiter check.
type Decision struct {
	Allowed    bool
	RetryAfter time.Duration
	Degraded   bool // true when Redis was unreachable and the local fallback answered
}

// Limiter checks a tenant's bucket.
type Limiter struct {
	rdb     redis.Scripter
	timeout time.Duration

	mu    sync.Mutex
	local map[string]*rate.Limiter
}

// New builds a limiter. rdb may be nil, in which case only the local
// fallback is used (single-replica development).
func New(rdb redis.Scripter, timeout time.Duration) *Limiter {
	return &Limiter{rdb: rdb, timeout: timeout, local: map[string]*rate.Limiter{}}
}

// Allow takes one token from the tenant's bucket.
//
// If Redis is down the limiter neither rejects everything (an outage of a
// cache would become an outage of the product) nor allows everything (the
// limiter would vanish exactly when the system is under stress). Each replica
// falls back to an in-memory bucket of the same size. The global limit is
// then N times too generous for N replicas, which is the accepted cost.
func (l *Limiter) Allow(ctx context.Context, tenantID string, rps float64, burst int) Decision {
	if l.rdb != nil {
		ctx, cancel := context.WithTimeout(ctx, l.timeout)
		res, err := script.Run(ctx, l.rdb, []string{"rl:" + tenantID}, rps, burst).Int64Slice()
		cancel()
		if err == nil && len(res) == 2 {
			return Decision{Allowed: res[0] == 1, RetryAfter: time.Duration(res[1]) * time.Millisecond}
		}
	}
	lim := l.localLimiter(tenantID, rps, burst)
	if lim.Allow() {
		return Decision{Allowed: true, Degraded: l.rdb != nil}
	}
	return Decision{RetryAfter: time.Duration(float64(time.Second) / rps), Degraded: l.rdb != nil}
}

func (l *Limiter) localLimiter(tenantID string, rps float64, burst int) *rate.Limiter {
	l.mu.Lock()
	defer l.mu.Unlock()
	lim, ok := l.local[tenantID]
	if !ok || lim.Limit() != rate.Limit(rps) || lim.Burst() != burst {
		lim = rate.NewLimiter(rate.Limit(rps), burst)
		l.local[tenantID] = lim
	}
	return lim
}
