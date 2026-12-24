// Package console is the operator's web console: a live view of what the
// gateway is deciding and why, a playground for sending requests as a tenant,
// and read-only views of tenants, sessions, the audit chain and dependencies.
//
// It is served on the admin listener only (the port that also carries
// /metrics and pprof), never on the public one, and only when CONSOLE=on.
// It shows what the Kafka event already carries: prompt and response text
// after redaction, never the raw PII and never a value from the PII vault.
package console

import (
	"context"
	"crypto/ed25519"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/llm-security-gateway/gateway/internal/audit"
	"github.com/llm-security-gateway/gateway/internal/events"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

//go:embed static
var static embed.FS

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Record is one request as the console shows it: the interaction event plus
// the few things the event does not carry.
type Record struct {
	*events.Interaction
	RiskScore     float64  `json:"risk_score"`
	Flags         []string `json:"flags"`
	PolicyVersion string   `json:"policy_version"`
}

// Breaker is the state of one (tenant, provider) circuit breaker.
type Breaker struct {
	Tenant   string `json:"tenant"`
	Provider string `json:"provider"`
	State    string `json:"state"`
}

// Options are the console's collaborators. Everything except Tenants is
// optional; a view whose source is missing says so instead of failing.
type Options struct {
	Tenants    *tenant.Store
	Pool       *pgxpool.Pool // audit views
	Redis      redis.Cmdable // session view
	GatewayURL string        // the public listener, for the playground (loopback)
	ClickHouse string        // HTTP endpoint, for asynchronous scores
	DepStatus  func() map[string]string
	Breakers   func() []Breaker
	Inflight   func() map[string]int64
	// DemoKeys maps tenant id to its seeded demo API key. Set only when the
	// demo tenants are seeded: the playground offers them so nobody has to
	// paste a key. Real keys are stored as hashes and cannot be shown.
	DemoKeys   map[string]string
	SigningKey ed25519.PrivateKey // enables "sign tree head"; nil disables it
	Capacity   int                // records kept in memory (default 500)
	Version    string
}

// Console keeps the most recent records in memory and serves the UI.
type Console struct {
	o    Options
	mu   sync.RWMutex
	ring []*Record
	next int
	full bool
	seq  uint64
	subs map[chan []byte]struct{}
	mux  *http.ServeMux
	born time.Time
}

// New builds a console.
func New(o Options) *Console {
	if o.Capacity <= 0 {
		o.Capacity = 500
	}
	c := &Console{o: o, ring: make([]*Record, o.Capacity), subs: map[chan []byte]struct{}{}, born: time.Now()}
	m := http.NewServeMux()
	m.HandleFunc("GET /console/api/overview", c.overview)
	m.HandleFunc("GET /console/api/requests", c.requests)
	m.HandleFunc("GET /console/api/requests/{id}", c.request)
	m.HandleFunc("GET /console/api/stream", c.stream)
	m.HandleFunc("GET /console/api/tenants", c.tenants)
	m.HandleFunc("GET /console/api/system", c.system)
	m.HandleFunc("GET /console/api/sessions/{tenant}/{session}", c.session)
	m.HandleFunc("GET /console/api/audit/{tenant}", c.auditRows)
	m.HandleFunc("POST /console/api/audit/{tenant}/verify", c.auditVerify)
	m.HandleFunc("POST /console/api/audit/{tenant}/checkpoint", c.auditCheckpoint)
	m.HandleFunc("GET /console/api/audit/{tenant}/prove/{seq}", c.auditProve)
	m.HandleFunc("POST /console/api/chat", c.chat)
	m.HandleFunc("GET /console/", c.index)
	m.HandleFunc("GET /console", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/console/", http.StatusFound) })
	c.mux = m
	return c
}

// Handler serves /console and /console/api.
func (c *Console) Handler() http.Handler { return c.mux }

// Record adds a finished request. It never blocks the caller: a subscriber
// that is not keeping up misses the update and catches up from the list.
func (c *Console) Record(r *Record) {
	if c == nil || r == nil || r.Interaction == nil {
		return
	}
	if r.Flags == nil {
		r.Flags = []string{}
	}
	c.mu.Lock()
	c.ring[c.next] = r
	c.next = (c.next + 1) % len(c.ring)
	if c.next == 0 {
		c.full = true
	}
	c.seq++
	c.mu.Unlock()

	msg, err := json.Marshal(summarise(r))
	if err != nil {
		return
	}
	c.mu.RLock()
	for ch := range c.subs {
		select {
		case ch <- msg:
		default:
		}
	}
	c.mu.RUnlock()
}

// snapshot returns the records, newest first.
func (c *Console) snapshot() []*Record {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := c.next
	if c.full {
		n = len(c.ring)
	}
	out := make([]*Record, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, c.ring[(c.next-i+len(c.ring))%len(c.ring)])
	}
	return out
}

// summary is a list row: everything needed to scan the feed, no text bodies.
type summary struct {
	ID         string    `json:"id"`
	Time       time.Time `json:"time"`
	Tenant     string    `json:"tenant"`
	Session    string    `json:"session"`
	Decision   string    `json:"decision"`
	Reason     string    `json:"reason"`
	Status     int       `json:"status"`
	Provider   string    `json:"provider"`
	Stream     bool      `json:"stream"`
	Injection  float64   `json:"injection"`
	Jailbreak  float64   `json:"jailbreak"`
	Risk       float64   `json:"risk"`
	PII        int       `json:"pii"`
	Masked     int       `json:"masked"`
	Leak       bool      `json:"leak"`
	Shadow     string    `json:"shadow,omitempty"`
	TotalMS    float64   `json:"total_ms"`
	GuardMS    float64   `json:"guard_ms"`
	Preview    string    `json:"preview"`
	DetectorDn bool      `json:"detector_error"`
}

func summarise(r *Record) summary {
	pii := 0
	for _, n := range r.Detections.PIIEntities {
		pii += n
	}
	s := summary{
		ID: r.RequestID, Time: r.Timestamp, Tenant: r.TenantID, Session: r.SessionID, Decision: r.Decision,
		Reason: r.BlockReason, Status: r.StatusCode, Provider: r.Provider, Stream: r.Stream,
		Injection: r.Detections.InjectionScore, Jailbreak: r.Detections.JailbreakScore, Risk: r.RiskScore,
		PII: pii, Masked: r.Detections.SecretsMasked, Leak: r.Detections.PromptLeak,
		TotalMS: r.LatencyMS.Total, GuardMS: r.LatencyMS.Guard, Preview: preview(r.Prompt, 140),
		DetectorDn: r.Detections.DetectorError,
	}
	if r.Shadow != nil && r.Shadow.Decision != r.Decision {
		s.Shadow = r.Shadow.Decision
	}
	return s
}

func preview(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (c *Console) index(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/console/")
	if name == "" {
		name = "index.html"
	}
	b, err := static.ReadFile("static/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(name, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	}
	// The console shows tenant data: never frame it, never let a proxy keep it.
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

type bucket struct {
	T        int64          `json:"t"` // unix seconds, start of bucket
	Total    int            `json:"total"`
	Decision map[string]int `json:"decision"`
	P95      float64        `json:"p95_ms"`
}

func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	return v[int(float64(len(v)-1)*p)]
}

// overview aggregates the in-memory window. It is the console's own view of
// recent traffic; Prometheus remains the source of truth for history.
func (c *Console) overview(w http.ResponseWriter, _ *http.Request) {
	recs := c.snapshot()
	const span, step = 300, 10 // last five minutes in ten-second buckets
	now := time.Now().Unix() / step * step
	buckets := make([]bucket, span/step)
	lat := make([][]float64, span/step)
	for i := range buckets {
		buckets[i] = bucket{T: now - int64(span-step) + int64(i*step), Decision: map[string]int{}}
	}
	decisions, reasons, byTenant := map[string]int{}, map[string]int{}, map[string]map[string]int{}
	var total, guard, overhead []float64
	recent := 0
	for _, r := range recs {
		age := now + step - r.Timestamp.Unix()
		if age < 0 || age > span {
			continue
		}
		recent++
		decisions[r.Decision]++
		if r.BlockReason != "" {
			reasons[r.BlockReason]++
		}
		if byTenant[r.TenantID] == nil {
			byTenant[r.TenantID] = map[string]int{}
		}
		byTenant[r.TenantID][r.Decision]++
		total = append(total, r.LatencyMS.Total)
		guard = append(guard, r.LatencyMS.Guard)
		overhead = append(overhead, r.LatencyMS.Total-r.LatencyMS.UpstreamTotal)
		if i := int((r.Timestamp.Unix()/step*step - buckets[0].T) / step); i >= 0 && i < len(buckets) {
			buckets[i].Total++
			buckets[i].Decision[r.Decision]++
			lat[i] = append(lat[i], r.LatencyMS.Total)
		}
	}
	for i := range buckets {
		buckets[i].P95 = percentile(lat[i], 0.95)
	}
	c.mu.RLock()
	seen := c.seq
	c.mu.RUnlock()
	out := map[string]any{
		"window_seconds": span, "requests": recent, "seen_since_start": seen,
		"decisions": decisions, "reasons": reasons, "by_tenant": byTenant, "buckets": buckets,
		"latency_ms": map[string]float64{
			"p50": percentile(total, 0.5), "p95": percentile(total, 0.95),
			"guard_p50": percentile(guard, 0.5), "guard_p95": percentile(guard, 0.95),
			"overhead_p50": percentile(overhead, 0.5), "overhead_p95": percentile(overhead, 0.95),
		},
	}
	if c.o.DepStatus != nil {
		out["dependencies"] = c.o.DepStatus()
	}
	if c.o.Breakers != nil {
		out["breakers"] = c.o.Breakers()
	}
	if c.o.Inflight != nil {
		out["inflight"] = c.o.Inflight()
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) requests(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := r.URL.Query()
	out := make([]summary, 0, limit)
	for _, rec := range c.snapshot() {
		if t := q.Get("tenant"); t != "" && rec.TenantID != t {
			continue
		}
		if d := q.Get("decision"); d != "" && rec.Decision != d {
			continue
		}
		if s := q.Get("session"); s != "" && rec.SessionID != s {
			continue
		}
		out = append(out, summarise(rec))
		if len(out) == limit {
			break
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) request(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	for _, rec := range c.snapshot() {
		if rec.RequestID != id {
			continue
		}
		out := map[string]any{"record": rec}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		out["scores"], out["scores_note"] = c.asyncScores(ctx, id)
		if sess := c.sessionHash(ctx, rec.TenantID, rec.SessionID); sess != nil {
			out["session"] = sess
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	fail(w, http.StatusNotFound, "not in the console's window (the audit log and ClickHouse keep history)")
}

// asyncScores reads what the scorers wrote for one event. They run after the
// response is sent, so an empty answer for a fresh request is normal.
func (c *Console) asyncScores(ctx context.Context, eventID string) ([]map[string]any, string) {
	if c.o.ClickHouse == "" {
		return nil, "ClickHouse is not configured"
	}
	// The id goes into a query string, so it must be exactly a UUID: hex and
	// dashes in fixed positions, nothing else.
	if !uuidRE.MatchString(eventID) {
		return nil, "not an event id"
	}
	q := "SELECT scorer, round(score, 4) AS score, label, model, round(latency_ms, 1) AS latency_ms, details " +
		"FROM llmsec.scores FINAL WHERE event_id = '" + eventID + "' ORDER BY scorer FORMAT JSONEachRow"
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.o.ClickHouse, strings.NewReader(q))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "ClickHouse is unreachable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "ClickHouse answered " + resp.Status
	}
	out := []map[string]any{}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	for dec.More() {
		row := map[string]any{}
		if err := dec.Decode(&row); err != nil {
			break
		}
		out = append(out, row)
	}
	if len(out) == 0 {
		return out, "not scored yet: the scorers run after the response is sent"
	}
	return out, ""
}

func (c *Console) sessionHash(ctx context.Context, tenantID, sessionID string) map[string]string {
	if c.o.Redis == nil || sessionID == "" {
		return nil
	}
	h, err := c.o.Redis.HGetAll(ctx, "sess:"+tenantID+":"+sessionID).Result()
	if err != nil || len(h) == 0 {
		return nil
	}
	for k := range h { // fields starting with "_" are private to the drift scorer
		if strings.HasPrefix(k, "_") {
			delete(h, k)
		}
	}
	return h
}

func (c *Console) session(w http.ResponseWriter, r *http.Request) {
	tenantID, sessionID := r.PathValue("tenant"), r.PathValue("session")
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	turns := []summary{}
	for _, rec := range c.snapshot() {
		if rec.TenantID == tenantID && rec.SessionID == sessionID {
			turns = append(turns, summarise(rec))
		}
	}
	state := c.sessionHash(ctx, tenantID, sessionID)
	writeJSON(w, http.StatusOK, map[string]any{"tenant": tenantID, "session": sessionID, "state": state, "turns": turns})
}

// stream is server-sent events: one summary per finished request.
func (c *Console) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	ch := make(chan []byte, 256)
	c.mu.Lock()
	c.subs[ch] = struct{}{}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.subs, ch)
		c.mu.Unlock()
	}()
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", msg)
			fl.Flush()
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

func (c *Console) tenants(w http.ResponseWriter, _ *http.Request) {
	type view struct {
		ID             string           `json:"id"`
		Name           string           `json:"name"`
		PolicyVersion  string           `json:"policy_version"`
		Signed         bool             `json:"requires_signature"`
		RateLimit      tenant.RateLimit `json:"rate_limit"`
		MaxConcurrency int              `json:"max_concurrency"`
		Providers      []string         `json:"providers"`
		Policy         tenant.Policy    `json:"policy"`
		Shadow         *tenant.Policy   `json:"shadow_policy,omitempty"`
		ShadowVersion  string           `json:"shadow_policy_version,omitempty"`
		DemoKey        string           `json:"demo_key,omitempty"`
	}
	out := []view{}
	for _, t := range c.o.Tenants.All() {
		mc := t.MaxConcurrency
		if mc <= 0 {
			mc = tenant.DefaultMaxConcurrency
		}
		out = append(out, view{
			ID: t.ID, Name: t.Name, PolicyVersion: t.PolicyVersion, Signed: t.HMACSecret != "",
			RateLimit: t.RateLimit, MaxConcurrency: mc, Providers: t.Providers, Policy: t.Policy,
			Shadow: t.Shadow, ShadowVersion: t.ShadowVersion, DemoKey: c.o.DemoKeys[t.ID],
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) system(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{
		"version": c.o.Version, "uptime_seconds": int(time.Since(c.born).Seconds()),
		"window_capacity": c.o.Capacity, "audit": c.o.Pool != nil, "sessions": c.o.Redis != nil,
		"scores": c.o.ClickHouse != "", "can_sign": c.o.SigningKey != nil, "playground": c.o.GatewayURL != "",
	}
	if c.o.DepStatus != nil {
		out["dependencies"] = c.o.DepStatus()
	}
	if c.o.Breakers != nil {
		out["breakers"] = c.o.Breakers()
	}
	if c.o.Inflight != nil {
		out["inflight"] = c.o.Inflight()
	}
	writeJSON(w, http.StatusOK, out)
}

// --- audit ---------------------------------------------------------------------

func (c *Console) pool(w http.ResponseWriter) *pgxpool.Pool {
	if c.o.Pool == nil {
		fail(w, http.StatusServiceUnavailable, "the audit log is in memory only (DATABASE_URL is not set)")
	}
	return c.o.Pool
}

func (c *Console) auditRows(w http.ResponseWriter, r *http.Request) {
	pool := c.pool(w)
	if pool == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rows, err := pool.Query(ctx, `SELECT seq, ts, request_id, event_type, payload, prev_hash, hash
		FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT $2`, r.PathValue("tenant"), limit)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "audit store is unavailable")
		return
	}
	defer rows.Close()
	type row struct {
		Seq       int64           `json:"seq"`
		TS        time.Time       `json:"ts"`
		RequestID string          `json:"request_id"`
		EventType string          `json:"event_type"`
		Payload   json.RawMessage `json:"payload"`
		PrevHash  string          `json:"prev_hash"`
		Hash      string          `json:"hash"`
	}
	out := []row{}
	for rows.Next() {
		var x row
		var payload string
		var prev, h []byte
		if err := rows.Scan(&x.Seq, &x.TS, &x.RequestID, &x.EventType, &payload, &prev, &h); err != nil {
			fail(w, http.StatusInternalServerError, "audit row could not be read")
			return
		}
		x.Payload, x.PrevHash, x.Hash = json.RawMessage(payload), hex.EncodeToString(prev), hex.EncodeToString(h)
		out = append(out, x)
	}
	heads := []map[string]any{}
	if hr, err := pool.Query(ctx, `SELECT tree_size, root_hash, created_at FROM audit_tree_heads
		WHERE tenant_id = $1 ORDER BY tree_size DESC LIMIT 5`, r.PathValue("tenant")); err == nil {
		defer hr.Close()
		for hr.Next() {
			var size int64
			var root []byte
			var at time.Time
			if hr.Scan(&size, &root, &at) == nil {
				heads = append(heads, map[string]any{"tree_size": size, "root_hash": hex.EncodeToString(root), "created_at": at})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": out, "tree_heads": heads})
}

func (c *Console) public() ed25519.PublicKey {
	if c.o.SigningKey == nil {
		return nil
	}
	return c.o.SigningKey.Public().(ed25519.PublicKey)
}

func (c *Console) auditVerify(w http.ResponseWriter, r *http.Request) {
	pool := c.pool(w)
	if pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	start := time.Now()
	rep := audit.VerifyTenant(ctx, pool, r.PathValue("tenant"), c.public())
	out := map[string]any{
		"tenant": rep.TenantID, "rows": rep.Rows, "head_seq": rep.HeadSeq, "ok": rep.Err == nil,
		"tree_heads_verified": rep.TreeHeadsOK, "tree_heads_failed": rep.TreeHeadsBad,
		"checked_signatures": c.public() != nil, "took_ms": time.Since(start).Milliseconds(),
	}
	if rep.Err != nil {
		out["error"] = rep.Err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) auditCheckpoint(w http.ResponseWriter, r *http.Request) {
	pool := c.pool(w)
	if pool == nil {
		return
	}
	if c.o.SigningKey == nil {
		fail(w, http.StatusForbidden, "this gateway holds no signing key (AUDIT_SIGNING_KEY); sign tree heads with auditctl")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	th, err := audit.Checkpoint(ctx, pool, r.PathValue("tenant"), c.o.SigningKey)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant": th.TenantID, "tree_size": th.Size, "root_hash": hex.EncodeToString(th.Root[:]),
		"signature": hex.EncodeToString(th.Signature),
	})
}

func (c *Console) auditProve(w http.ResponseWriter, r *http.Request) {
	pool := c.pool(w)
	if pool == nil {
		return
	}
	seq, err := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	if err != nil || seq < 1 {
		fail(w, http.StatusBadRequest, "seq must be a positive integer")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	proof, err := audit.Prove(ctx, pool, r.PathValue("tenant"), seq)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	out := map[string]any{"proof": proof}
	if pub := c.public(); pub != nil {
		verr := proof.Verify(pub)
		out["valid"] = verr == nil
		if verr != nil {
			out["error"] = verr.Error()
		}
	} else {
		out["note"] = "no public key here: verify offline with auditctl verify-proof"
	}
	writeJSON(w, http.StatusOK, out)
}

// --- playground ----------------------------------------------------------------

// chat forwards a playground request to the public listener, so it takes
// exactly the path a customer's request takes: authentication, rate limit,
// guard, upstream, stream filter. The console adds nothing and skips nothing.
func (c *Console) chat(w http.ResponseWriter, r *http.Request) {
	if c.o.GatewayURL == "" {
		fail(w, http.StatusServiceUnavailable, "the playground is not configured")
		return
	}
	target, err := url.Parse(c.o.GatewayURL)
	if err != nil {
		fail(w, http.StatusInternalServerError, "bad gateway address")
		return
	}
	key := r.Header.Get("X-Console-Key")
	if id := r.Header.Get("X-Console-Tenant"); key == "" && id != "" {
		key = c.o.DemoKeys[id]
	}
	if key == "" {
		fail(w, http.StatusBadRequest, "choose a demo tenant or supply an API key")
		return
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.URL.Path = "/v1/chat/completions"
			p.Out.Header.Del("X-Console-Key")
			p.Out.Header.Del("X-Console-Tenant")
			p.Out.Header.Del("Cookie")
			p.Out.Header.Set("Authorization", "Bearer "+key)
		},
		FlushInterval: -1, // stream tokens as they arrive
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			fail(w, http.StatusBadGateway, "the gateway's public listener did not answer")
		},
	}
	proxy.ServeHTTP(w, r)
}
