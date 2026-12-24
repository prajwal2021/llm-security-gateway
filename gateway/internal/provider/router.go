package provider

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/llm-security-gateway/gateway/internal/breaker"
	"github.com/llm-security-gateway/gateway/internal/oai"
	"github.com/llm-security-gateway/gateway/internal/telemetry"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

// Attempt outcomes, as recorded in events and metrics.
const (
	OutcomeOK          = "ok"
	OutcomeBreakerOpen = "breaker_open"
	OutcomeError       = "error"
	OutcomeTimeout     = "timeout"
	OutcomeRateLimited = "rate_limited"
)

// Attempt records one provider try.
type Attempt struct {
	Provider string `json:"provider"`
	Outcome  string `json:"outcome"`
	Status   int    `json:"status,omitempty"`
}

// Result is a committed upstream response.
type Result struct {
	*Response
	Provider string
	Attempts []Attempt
	TTFB     time.Duration
	Breaker  *breaker.Breaker // for reporting a failure that happens mid-stream
}

// AllFailedError is returned when no provider produced a usable response.
type AllFailedError struct {
	Attempts   []Attempt
	LastStatus int
	RetryAfter string
}

func (e *AllFailedError) Error() string { return "all upstream providers failed" }

// Router sends a request to the first healthy provider in the tenant's list.
type Router struct {
	providers     map[string]Provider
	breakers      *breaker.Set
	headerTimeout time.Duration
}

// NewRouter builds a router. headerTimeout bounds the time to response
// headers for one attempt.
func NewRouter(providers []Provider, bcfg breaker.Config, headerTimeout time.Duration) *Router {
	r := &Router{providers: map[string]Provider{}, headerTimeout: headerTimeout}
	for _, p := range providers {
		r.providers[p.Name()] = p
	}
	r.breakers = breaker.NewSet(bcfg, func(tenantID, prov string, _, to breaker.State) {
		telemetry.BreakerState.WithLabelValues(tenantID, prov).Set(float64(to))
		telemetry.BreakerTransitions.WithLabelValues(tenantID, prov, to.String()).Inc()
	})
	return r
}

// BreakerStates lists every (tenant, provider) breaker created so far with its
// state name, for the operator console.
func (r *Router) BreakerStates() [][3]string {
	var out [][3]string
	r.breakers.Each(func(tenantID, prov string, st breaker.State) {
		out = append(out, [3]string{tenantID, prov, st.String()})
	})
	return out
}

// retryable reports whether a status means "this provider cannot serve right
// now" as opposed to "this request is wrong". Only the former justifies
// spending another provider's quota on the same request, and only the former
// is evidence about provider health.
func retryable(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout, 529:
		return true
	}
	return false
}

// Chat tries the tenant's providers in order.
//
// Failover is only possible before the response is committed, i.e. before
// headers come back. Once the first byte has gone to the client there is no
// way to switch upstream without the client seeing two different answers
// spliced together, so a mid-stream failure is surfaced to the client and
// counted against the breaker instead (see Result.Breaker).
func (r *Router) Chat(ctx context.Context, t *tenant.Tenant, req *oai.ChatRequest) (*Result, error) {
	span := trace.SpanFromContext(ctx)
	fail := &AllFailedError{}

	for _, name := range t.Providers {
		p, ok := r.providers[name]
		if !ok {
			fail.Attempts = append(fail.Attempts, Attempt{Provider: name, Outcome: OutcomeError})
			continue
		}
		br := r.breakers.Get(t.ID, name)
		done, err := br.Allow()
		if err != nil {
			fail.Attempts = append(fail.Attempts, Attempt{Provider: name, Outcome: OutcomeBreakerOpen})
			telemetry.UpstreamRequests.WithLabelValues(t.ID, name, OutcomeBreakerOpen).Inc()
			continue
		}

		// The attempt gets its own cancellable context. The header timer
		// cancels it if the provider is slow to respond; on success the
		// context stays alive for as long as the body is being read and is
		// released when the body is closed.
		actx, cancel := context.WithCancel(ctx)
		timer := time.AfterFunc(r.headerTimeout, cancel)
		start := time.Now()
		resp, err := p.Chat(actx, req)
		timedOut := !timer.Stop()
		ttfb := time.Since(start)

		if err == nil && timedOut {
			// Headers arrived in the same instant the timer fired. The context
			// is already cancelled, so the body is unreadable: treat it as the
			// timeout it very nearly was.
			resp.Body.Close()
			err = context.DeadlineExceeded
		}
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				// The caller went away or ran out of time. That is not
				// evidence about the provider, so the breaker is not charged.
				done(true)
				return nil, ctx.Err()
			}
			outcome := OutcomeError
			if timedOut {
				outcome = OutcomeTimeout
			}
			done(false)
			fail.Attempts = append(fail.Attempts, Attempt{Provider: name, Outcome: outcome})
			telemetry.UpstreamRequests.WithLabelValues(t.ID, name, outcome).Inc()
			span.AddEvent("upstream.attempt_failed", trace.WithAttributes(
				attribute.String("provider", name), attribute.String("outcome", outcome)))
			continue
		}

		if retryable(resp.Status) {
			outcome := OutcomeError
			if resp.Status == http.StatusTooManyRequests {
				outcome = OutcomeRateLimited
			}
			fail.LastStatus = resp.Status
			fail.RetryAfter = resp.Header.Get("Retry-After")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // let the connection be reused
			resp.Body.Close()
			cancel()
			done(false)
			fail.Attempts = append(fail.Attempts, Attempt{Provider: name, Outcome: outcome, Status: resp.Status})
			telemetry.UpstreamRequests.WithLabelValues(t.ID, name, outcome).Inc()
			span.AddEvent("upstream.attempt_failed", trace.WithAttributes(
				attribute.String("provider", name), attribute.Int("status", resp.Status)))
			continue
		}

		done(true)
		telemetry.UpstreamRequests.WithLabelValues(t.ID, name, OutcomeOK).Inc()
		telemetry.TTFB.WithLabelValues(t.ID, name).Observe(ttfb.Seconds())
		resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
		return &Result{
			Response: resp,
			Provider: name,
			Attempts: append(fail.Attempts, Attempt{Provider: name, Outcome: OutcomeOK, Status: resp.Status}),
			TTFB:     ttfb,
			Breaker:  br,
		}, nil
	}
	return nil, fail
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// IsAllFailed unwraps an AllFailedError.
func IsAllFailed(err error) (*AllFailedError, bool) {
	var af *AllFailedError
	ok := errors.As(err, &af)
	return af, ok
}
