package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/llm-security-gateway/gateway/internal/audit"
	"github.com/llm-security-gateway/gateway/internal/auth"
	"github.com/llm-security-gateway/gateway/internal/console"
	"github.com/llm-security-gateway/gateway/internal/events"
	"github.com/llm-security-gateway/gateway/internal/guard"
	"github.com/llm-security-gateway/gateway/internal/oai"
	"github.com/llm-security-gateway/gateway/internal/provider"
	"github.com/llm-security-gateway/gateway/internal/telemetry"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

// reqState carries one request from the handler into the stream writer.
//
// Fiber recycles *fiber.Ctx as soon as the handler returns, but a streamed
// response is written after that, on another goroutine. Nothing in here
// references the Fiber context: every value needed later is copied out first.
type reqState struct {
	s      *Server
	ctx    context.Context
	cancel context.CancelFunc
	span   trace.Span
	start  time.Time
	id     string

	t         *tenant.Tenant
	sessionID string
	req       *oai.ChatRequest
	verdict   *guard.Verdict
	guardDur  time.Duration

	prompt     string
	context    []string
	promptHash string

	res           *provider.Result
	attempts      []provider.Attempt
	upstreamStart time.Time
	upstreamDur   time.Duration

	status   int
	response strings.Builder
	usage    events.Usage
	masked   int
	canary   string // system-prompt canary for this request; empty when not in use
	leaked   bool   // the canary appeared in the model's output
	slot     bool   // holds one of the tenant's concurrency slots

	once sync.Once
}

func (s *Server) chat(c *fiber.Ctx) error {
	start := time.Now()
	// Not derived from the Fiber context: the request context must outlive the
	// handler for streamed responses and is cancelled explicitly.
	ctx := otel.GetTextMapPropagator().Extract(context.Background(), headerCarrier{c})
	ctx, span := telemetry.Tracer().Start(ctx, "POST /v1/chat/completions", trace.WithSpanKind(trace.SpanKindServer))
	ctx, cancel := context.WithTimeout(ctx, s.Cfg.TotalTimeout)

	rs := &reqState{s: s, ctx: ctx, cancel: cancel, span: span, start: start,
		id: uuid.Must(uuid.NewV7()).String()}
	c.Set("X-Request-ID", rs.id)
	span.SetAttributes(attribute.String("llmsec.request_id", rs.id))

	body := c.Body()
	t, err := s.authenticate(c, body)
	if err != nil {
		rs.status = fiber.StatusUnauthorized
		rs.finish()
		return s.writeAuthError(c, err)
	}
	rs.t = t
	span.SetAttributes(attribute.String("llmsec.tenant", t.ID))

	if d := s.Limiter.Allow(ctx, t.ID, t.RateLimit.RPS, t.RateLimit.Burst); !d.Allowed {
		telemetry.RateLimited.WithLabelValues(t.ID).Inc()
		c.Set("Retry-After", strconv.Itoa(int(math.Ceil(d.RetryAfter.Seconds()))))
		return rs.fail(c, fiber.StatusTooManyRequests, "rate_limit_error", "rate_limit_exceeded",
			"Rate limit exceeded for this API key.")
	}

	if !s.acquire(t) {
		telemetry.BulkheadRejected.WithLabelValues(t.ID).Inc()
		c.Set("Retry-After", "1")
		return rs.fail(c, fiber.StatusTooManyRequests, "rate_limit_error", "concurrency_limit_exceeded",
			"Too many requests in flight for this API key.")
	}
	rs.slot = true

	req, err := oai.ParseChatRequest(body)
	if err != nil {
		return rs.fail(c, fiber.StatusBadRequest, "invalid_request_error", "invalid_body", err.Error())
	}
	rs.req = req
	rs.sessionID = sessionID(c, req, rs.id)
	span.SetAttributes(attribute.String("gen_ai.request.model", req.Model), attribute.Bool("llmsec.stream", req.Stream))

	// --- input guard ---------------------------------------------------
	state := s.Sessions.State(ctx, t.ID, rs.sessionID)
	gctx, gspan := telemetry.Tracer().Start(ctx, "guard.input")
	gstart := time.Now()
	rs.verdict = guard.Inspect(gctx, s.Scanner, t, req, rs.id, state)
	rs.guardDur = time.Since(gstart)
	v := rs.verdict
	// Scores and counts go on the span; prompt text never does. Traces are
	// read by far more people than are allowed to read customer prompts.
	if !v.DetectorError {
		telemetry.RiskScore.WithLabelValues(t.ID).Observe(v.RiskScore)
	}
	gspan.SetAttributes(
		attribute.String("llmsec.decision", v.Decision),
		attribute.String("llmsec.reason", v.Reason),
		attribute.Float64("llmsec.injection_score", v.InjectionScore),
		attribute.Float64("llmsec.jailbreak_score", v.JailbreakScore),
		attribute.Float64("llmsec.risk_score", v.RiskScore),
		attribute.String("llmsec.session_state", v.SessionState),
		attribute.Bool("llmsec.detector_error", v.DetectorError),
	)
	gspan.End()
	telemetry.GuardDuration.WithLabelValues("input").Observe(rs.guardDur.Seconds())
	rs.recordDetections()
	rs.capturePrompt() // after Inspect, so what is recorded is the redacted form
	if v.Shadow != nil {
		telemetry.ShadowDecisions.WithLabelValues(t.ID, v.Decision, v.Shadow.Decision).Inc()
	}
	// After capturePrompt, so the canary is in what the model sees but not in
	// the event's copy of the system prompt.
	if !v.Blocked() && t.Policy.PromptLeak != tenant.ActionOff {
		rs.canary = guard.InjectCanary(req)
	}
	c.Set("X-LLMSec-Decision", v.Decision)

	// The decision is logged before it is acted on. For audit=sync tenants it
	// is durable before a single byte leaves for the upstream.
	if err := rs.auditDecision(); err != nil {
		return rs.fail(c, fiber.StatusServiceUnavailable, "server_error", "audit_unavailable",
			"The request could not be recorded in the audit log and was not processed.")
	}

	if v.Blocked() {
		status, msg := blockResponse(v.Reason)
		return rs.fail(c, status, "invalid_request_error", v.Reason, msg)
	}
	telemetry.Overhead.WithLabelValues(t.ID).Observe(time.Since(start).Seconds())

	// --- upstream ------------------------------------------------------
	uctx, uspan := telemetry.Tracer().Start(ctx, "upstream.chat", trace.WithSpanKind(trace.SpanKindClient))
	rs.upstreamStart = time.Now()
	res, err := s.Router.Chat(uctx, t, req)
	if err != nil {
		uspan.SetStatus(codes.Error, err.Error())
		uspan.End()
		if af, ok := provider.IsAllFailed(err); ok {
			rs.attempts = af.Attempts
			if af.LastStatus == http.StatusTooManyRequests {
				if af.RetryAfter != "" {
					c.Set("Retry-After", af.RetryAfter)
				}
				return rs.fail(c, fiber.StatusTooManyRequests, "rate_limit_error", "upstream_rate_limited",
					"All upstream providers are rate limiting this tenant.")
			}
			return rs.fail(c, fiber.StatusServiceUnavailable, "server_error", "upstream_unavailable",
				"No upstream provider is currently available.")
		}
		return rs.fail(c, fiber.StatusGatewayTimeout, "server_error", "upstream_timeout", "The request timed out.")
	}
	rs.res, rs.attempts = res, res.Attempts
	uspan.SetAttributes(attribute.String("llmsec.provider", res.Provider), attribute.Int("llmsec.attempts", len(res.Attempts)))
	c.Set("X-LLMSec-Provider", res.Provider)

	if req.Stream && res.Status == http.StatusOK {
		return s.respondStream(c, rs, uspan)
	}
	return s.respondBuffered(c, rs, uspan)
}

// fail writes an OpenAI-style error and finishes the request.
func (rs *reqState) fail(c *fiber.Ctx, status int, typ, code, msg string) error {
	rs.status = status
	rs.finish()
	return c.Status(status).JSON(oai.ErrorBody{Error: oai.ErrorDetail{Message: msg, Type: typ, Code: code}})
}

func blockResponse(reason string) (int, string) {
	switch reason {
	case guard.ReasonDetectorDown:
		return fiber.StatusServiceUnavailable, "The content safety service is unavailable and this tenant's policy is to fail closed."
	case guard.ReasonSessionCritical:
		return fiber.StatusForbidden, "This session has been suspended by the security policy."
	case guard.ReasonPII:
		return fiber.StatusBadRequest, "The request contains personal data, which this tenant's policy does not allow."
	default:
		return fiber.StatusBadRequest, "The request was blocked by the security policy."
	}
}

var errUnauthorized = errors.New("unauthorized")

// authenticate resolves the tenant and, if the tenant requires it, verifies
// the request signature. body is nil for requests that have none.
func (s *Server) authenticate(c *fiber.Ctx, body []byte) (*tenant.Tenant, error) {
	key, ok := strings.CutPrefix(c.Get(fiber.HeaderAuthorization), "Bearer ")
	if !ok || key == "" {
		telemetry.AuthFailures.WithLabelValues("missing_key").Inc()
		return nil, errUnauthorized
	}
	t, ok := s.Tenants.Lookup(key)
	if !ok {
		telemetry.AuthFailures.WithLabelValues("unknown_key").Inc()
		return nil, errUnauthorized
	}
	if t.HMACSecret != "" && body != nil {
		err := auth.Verify(c.UserContext(), t.HMACSecret, c.Get(auth.SignatureHeader), body, time.Now(), s.Nonces, t.ID)
		if err != nil {
			telemetry.AuthFailures.WithLabelValues("signature").Inc()
			s.Log.Warn("signature rejected", "tenant", t.ID, "reason", err.Error())
			return nil, errUnauthorized
		}
	}
	return t, nil
}

// writeAuthError returns the same response for every authentication failure,
// so the reply does not tell a caller which part was wrong.
func (s *Server) writeAuthError(c *fiber.Ctx, _ error) error {
	return c.Status(fiber.StatusUnauthorized).JSON(oai.ErrorBody{Error: oai.ErrorDetail{
		Message: "Invalid authentication.", Type: "authentication_error", Code: "invalid_api_key"}})
}

// sessionID picks the conversation identifier: explicit header, then the
// OpenAI `user` field, then the request id (a one-turn session). The value is
// copied because header strings alias Fiber's reusable buffer.
func sessionID(c *fiber.Ctx, req *oai.ChatRequest, requestID string) string {
	id := strings.Clone(c.Get("X-Session-ID"))
	if id == "" {
		id = req.User
	}
	if id == "" {
		return requestID
	}
	if len(id) > 128 {
		sum := sha256.Sum256([]byte(id))
		return hex.EncodeToString(sum[:16])
	}
	return id
}

func (rs *reqState) capturePrompt() {
	rs.prompt = events.Truncate(rs.req.LastUserText())
	sum := sha256.Sum256([]byte(rs.prompt))
	rs.promptHash = hex.EncodeToString(sum[:])
	for i := range rs.req.Messages {
		m := &rs.req.Messages[i]
		if m.Role != "system" && m.Role != "developer" && m.Role != "tool" {
			continue
		}
		if text := m.Text(); text != "" && len(rs.context) < 16 {
			rs.context = append(rs.context, events.Truncate(text))
		}
	}
}

func (rs *reqState) recordDetections() {
	v, id := rs.verdict, rs.t.ID
	if v.Reason != "" {
		telemetry.Detections.WithLabelValues(id, v.Reason, "block").Inc()
	}
	for _, f := range v.Flags {
		telemetry.Detections.WithLabelValues(id, f, "flag").Inc()
	}
	if v.Vault != nil && v.Vault.Len() > 0 {
		telemetry.Detections.WithLabelValues(id, "pii", "redact").Inc()
	}
}

type decisionRecord struct {
	Decision       string         `json:"decision"`
	Reason         string         `json:"reason,omitempty"`
	PolicyVersion  string         `json:"policy_version"`
	SessionID      string         `json:"session_id"`
	SessionState   string         `json:"session_state"`
	Model          string         `json:"model"`
	Stream         bool           `json:"stream"`
	InjectionScore float64        `json:"injection_score"`
	JailbreakScore float64        `json:"jailbreak_score"`
	PII            map[string]int `json:"pii,omitempty"`
	Heuristics     []string       `json:"heuristics,omitempty"`
	Flags          []string       `json:"flags,omitempty"`
	DetectorError  bool           `json:"detector_error,omitempty"`
	// What the candidate policy would have decided, when one is configured.
	ShadowDecision string `json:"shadow_decision,omitempty"`
	ShadowReason   string `json:"shadow_reason,omitempty"`
	ShadowVersion  string `json:"shadow_policy_version,omitempty"`
	// The prompt is represented by its hash. The audit log can then prove
	// which prompt a decision was about without itself becoming a store of
	// customer content with a multi-year retention period.
	PromptSHA256 string `json:"prompt_sha256"`
}

type completionRecord struct {
	Status           int                `json:"status"`
	Provider         string             `json:"provider,omitempty"`
	Attempts         []provider.Attempt `json:"attempts,omitempty"`
	SecretsMasked    int                `json:"secrets_masked,omitempty"`
	PromptLeak       bool               `json:"prompt_leak,omitempty"`
	PromptTokens     int                `json:"prompt_tokens,omitempty"`
	CompletionTokens int                `json:"completion_tokens,omitempty"`
	DurationMS       int64              `json:"duration_ms"`
}

func round4(f float64) float64 { return math.Round(f*1e4) / 1e4 }

func (rs *reqState) auditDecision() error {
	if rs.s.Audit == nil {
		return nil
	}
	v := rs.verdict
	rec := decisionRecord{
		Decision: v.Decision, Reason: v.Reason, PolicyVersion: rs.t.PolicyVersion,
		SessionID: rs.sessionID, SessionState: v.SessionState,
		Model: rs.req.Model, Stream: rs.req.Stream,
		InjectionScore: round4(v.InjectionScore), JailbreakScore: round4(v.JailbreakScore),
		PII: v.PIICounts, Heuristics: v.Heuristics, Flags: v.Flags, DetectorError: v.DetectorError,
		PromptSHA256: rs.promptHash,
	}
	if v.Shadow != nil {
		rec.ShadowDecision, rec.ShadowReason, rec.ShadowVersion = v.Shadow.Decision, v.Shadow.Reason, v.Shadow.PolicyVersion
	}
	payload, _ := json.Marshal(rec)
	row := &audit.Row{TenantID: rs.t.ID, TS: time.Now(), RequestID: rs.id, EventType: "request.decision", Payload: string(payload)}
	if rs.t.Policy.Audit == tenant.AuditSync {
		ctx, cancel := context.WithTimeout(rs.ctx, 3*time.Second)
		defer cancel()
		return rs.s.Audit.AppendSync(ctx, row)
	}
	rs.s.Audit.Append(row)
	return nil
}

// finish runs exactly once per request, after the last byte has been written
// (or the request was rejected). It is the only place that emits the request
// metric, the Kafka event and the completion audit record, so a request can
// never be counted twice or not at all whichever path it took.
func (rs *reqState) finish() {
	rs.once.Do(func() {
		defer rs.cancel()
		total := time.Since(rs.start)
		s := rs.s
		if rs.slot {
			s.release(rs.t)
		}

		tenantID, decision, stream := "unknown", "none", "false"
		if rs.t != nil {
			tenantID = rs.t.ID
		}
		if rs.verdict != nil {
			decision = rs.verdict.Decision
		}
		if rs.req != nil && rs.req.Stream {
			stream = "true"
		}
		telemetry.Requests.WithLabelValues(tenantID, decision, strconv.Itoa(rs.status)).Inc()
		telemetry.RequestDuration.WithLabelValues(tenantID, stream).Observe(total.Seconds())
		if rs.masked > 0 {
			telemetry.Detections.WithLabelValues(tenantID, "secret_out", "mask").Add(float64(rs.masked))
		}
		if rs.leaked {
			telemetry.Detections.WithLabelValues(tenantID, "prompt_leak", rs.t.Policy.PromptLeak).Inc()
		}

		rs.span.SetAttributes(attribute.Int("http.response.status_code", rs.status))
		if rs.status >= 500 {
			rs.span.SetStatus(codes.Error, http.StatusText(rs.status))
		}
		defer rs.span.End()

		// Requests rejected before the guard ran (auth, rate limit, bad body)
		// are visible in metrics; they are not interactions and produce no
		// event or audit record.
		if rs.verdict == nil {
			return
		}
		v := rs.verdict
		ev := &events.Interaction{
			SchemaVersion: 1,
			EventID:       rs.id,
			RequestID:     rs.id,
			TenantID:      tenantID,
			SessionID:     rs.sessionID,
			Timestamp:     rs.start.UTC(),
			Model:         rs.req.Model,
			Stream:        rs.req.Stream,
			Decision:      v.Decision,
			BlockReason:   v.Reason,
			StatusCode:    rs.status,
			Detections: events.Detections{
				InjectionScore: v.InjectionScore, JailbreakScore: v.JailbreakScore,
				PIIEntities: v.PIICounts, Heuristics: orEmpty(v.Heuristics),
				SecretsMasked: rs.masked, SessionState: v.SessionState, DetectorError: v.DetectorError,
				PromptLeak: rs.leaked,
			},
			Prompt:   rs.prompt,
			Context:  orEmpty(rs.context),
			Response: events.Truncate(rs.response.String()),
			Usage:    rs.usage,
			LatencyMS: events.Latency{
				Total: ms(total), Guard: ms(rs.guardDur), UpstreamTotal: ms(rs.upstreamDur),
			},
			Attempts: rs.attempts,
		}
		if ev.Attempts == nil {
			ev.Attempts = []provider.Attempt{}
		}
		if v.Shadow != nil {
			ev.Shadow = &events.Shadow{Decision: v.Shadow.Decision, Reason: v.Shadow.Reason, PolicyVersion: v.Shadow.PolicyVersion}
		}
		if rs.res != nil {
			ev.Provider = rs.res.Provider
			ev.LatencyMS.UpstreamTTFB = ms(rs.res.TTFB)
		}
		s.Events.Publish(rs.ctx, ev)
		s.Console.Record(&console.Record{Interaction: ev, RiskScore: v.RiskScore, Flags: v.Flags, PolicyVersion: rs.t.PolicyVersion})

		if s.Audit != nil {
			payload, _ := json.Marshal(completionRecord{
				Status: rs.status, Provider: ev.Provider, Attempts: rs.attempts, SecretsMasked: rs.masked, PromptLeak: rs.leaked,
				PromptTokens: rs.usage.PromptTokens, CompletionTokens: rs.usage.CompletionTokens,
				DurationMS: total.Milliseconds(),
			})
			s.Audit.Append(&audit.Row{TenantID: tenantID, TS: time.Now(), RequestID: rs.id,
				EventType: "request.completed", Payload: string(payload)})
		}
	})
}

func ms(d time.Duration) float64 { return math.Round(float64(d.Microseconds())/10) / 100 }

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// headerCarrier reads W3C trace headers from the incoming request.
type headerCarrier struct{ c *fiber.Ctx }

func (h headerCarrier) Get(key string) string { return string(h.c.Request().Header.Peek(key)) }
func (h headerCarrier) Set(string, string)    {}
func (h headerCarrier) Keys() []string        { return nil }
