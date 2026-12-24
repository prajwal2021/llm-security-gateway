// Package telemetry owns metrics and tracing setup.
package telemetry

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Bucket layouts. p50/p95/p99 are computed in Prometheus with
// histogram_quantile, so accuracy at a quantile is only as good as the bucket
// boundaries around it. Two layouts because two very different scales are
// measured: gateway-added work (single-digit milliseconds) and whole LLM
// calls (seconds).
var (
	fastBuckets = []float64{.0005, .001, .002, .005, .01, .02, .035, .05, .075, .1, .15, .25, .5, 1, 2.5}
	slowBuckets = []float64{.05, .1, .25, .5, .75, 1, 1.5, 2.5, 5, 10, 20, 30, 60, 120}
)

// Label cardinality: `tenant` is bounded by the number of customers and
// `provider` by configuration. Nothing user-controlled (session, model string,
// request id) is ever a label; that is what traces and ClickHouse are for.
var (
	Requests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_requests_total", Help: "Requests by tenant, decision and HTTP status.",
	}, []string{"tenant", "decision", "status"})

	RequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name: "llmsec_gateway_request_duration_seconds", Help: "End-to-end request time.", Buckets: slowBuckets,
	}, []string{"tenant", "stream"})

	Overhead = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "llmsec_gateway_overhead_seconds",
		Help:    "Time the gateway added before handing the request to an upstream (auth, rate limit, guards).",
		Buckets: fastBuckets,
	}, []string{"tenant"})

	TTFB = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name: "llmsec_gateway_ttfb_seconds", Help: "Upstream time to response headers.", Buckets: slowBuckets,
	}, []string{"tenant", "provider"})

	GuardDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name: "llmsec_gateway_guard_duration_seconds", Help: "Time spent in a guard stage.", Buckets: fastBuckets,
	}, []string{"check"})

	RiskScore = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name: "llmsec_gateway_risk_score", Help: "Detector's fused risk score per request (observed, not enforced).",
		Buckets: []float64{0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99},
	}, []string{"tenant"})

	Detections = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_detections_total", Help: "Guard findings by type and action taken.",
	}, []string{"tenant", "type", "action"})

	UpstreamRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_upstream_requests_total", Help: "Upstream attempts by outcome.",
	}, []string{"tenant", "provider", "outcome"})

	BreakerState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "llmsec_gateway_breaker_state", Help: "0 closed, 1 half-open, 2 open.",
	}, []string{"tenant", "provider"})

	BreakerTransitions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_breaker_transitions_total", Help: "Circuit breaker state changes.",
	}, []string{"tenant", "provider", "to"})

	RateLimited = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_ratelimited_total", Help: "Requests rejected by the rate limiter.",
	}, []string{"tenant"})

	Events = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_events_total", Help: "Interaction events by publish result.",
	}, []string{"result"})

	EventQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "llmsec_gateway_event_queue_depth", Help: "Records buffered in the Kafka producer.",
	})

	AuditRecords = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_audit_records_total", Help: "Audit records by write result.",
	}, []string{"result"})

	AuditBatchSize = promauto.NewHistogram(prometheus.HistogramOpts{
		Name: "llmsec_gateway_audit_batch_size", Help: "Records per audit commit.",
		Buckets: []float64{1, 2, 4, 8, 16, 32, 64, 128, 256},
	})

	ActiveStreams = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "llmsec_gateway_active_streams", Help: "SSE responses currently open.",
	})

	ShadowDecisions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_shadow_decisions_total",
		Help: "Live decision against what the tenant's shadow policy would have decided.",
	}, []string{"tenant", "live", "shadow"})

	Inflight = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "llmsec_gateway_inflight_requests", Help: "Requests currently being served, per tenant (bulkhead occupancy).",
	}, []string{"tenant"})

	BulkheadRejected = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_bulkhead_rejected_total", Help: "Requests refused because the tenant was at its concurrency cap.",
	}, []string{"tenant"})

	AuthFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "llmsec_gateway_auth_failures_total", Help: "Rejected authentication attempts by reason.",
	}, []string{"reason"})
)
