// Package server is the HTTP surface of the gateway.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/llm-security-gateway/gateway/internal/audit"
	"github.com/llm-security-gateway/gateway/internal/auth"
	"github.com/llm-security-gateway/gateway/internal/config"
	"github.com/llm-security-gateway/gateway/internal/console"
	"github.com/llm-security-gateway/gateway/internal/events"
	"github.com/llm-security-gateway/gateway/internal/guard"
	"github.com/llm-security-gateway/gateway/internal/oai"
	"github.com/llm-security-gateway/gateway/internal/provider"
	"github.com/llm-security-gateway/gateway/internal/ratelimit"
	"github.com/llm-security-gateway/gateway/internal/session"
	"github.com/llm-security-gateway/gateway/internal/telemetry"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

// Deps are the collaborators the server needs. Every one is an interface or a
// nil-tolerant type, so the server runs (degraded) with any subset of the
// infrastructure, and tests can supply in-memory versions.
type Deps struct {
	Cfg      *config.Config
	Log      *slog.Logger
	Tenants  *tenant.Store
	Limiter  *ratelimit.Limiter
	Sessions *session.Store
	Nonces   auth.NonceStore
	Scanner  guard.Scanner
	Router   *provider.Router
	Events   events.Publisher
	Audit    *audit.Writer
	Models   []string
	// Console, when set, is mounted on the admin listener and told about every
	// finished request.
	Console *console.Console
	// ReadyChecks are consulted by /readyz in addition to the built-in ones.
	ReadyChecks map[string]func(context.Context) error
}

// Server owns the Fiber app and the admin listener.
type Server struct {
	Deps
	app      *fiber.App
	admin    *http.Server
	ready    atomic.Bool
	streams  sync.WaitGroup // open SSE responses, for graceful shutdown
	inflight sync.Map       // tenant id -> *atomic.Int64 (bulkhead occupancy)

	depStatus  atomic.Value // map[string]string, written by checkDependencies
	stopChecks context.CancelFunc
}

// acquire takes one of the tenant's concurrency slots. It reports false when
// the tenant is at its cap.
//
// This is a bulkhead. The rate limiter bounds how fast a tenant may *start*
// requests; it says nothing about how many are open at once, and a streamed
// completion can stay open for minutes. Without a cap on concurrency, one
// tenant inside its rate limit can still occupy every detector slot and
// upstream connection. The counter is per replica: the goal is to protect
// this process's shared resources, which a local count does exactly.
func (s *Server) acquire(t *tenant.Tenant) bool {
	v, _ := s.inflight.LoadOrStore(t.ID, new(atomic.Int64))
	ctr := v.(*atomic.Int64)
	if ctr.Add(1) > int64(t.MaxConcurrency) {
		ctr.Add(-1)
		return false
	}
	telemetry.Inflight.WithLabelValues(t.ID).Inc()
	return true
}

func (s *Server) release(t *tenant.Tenant) {
	if v, ok := s.inflight.Load(t.ID); ok {
		v.(*atomic.Int64).Add(-1)
		telemetry.Inflight.WithLabelValues(t.ID).Dec()
	}
}

// New wires routes.
func New(d Deps) *Server {
	s := &Server{Deps: d}
	s.app = fiber.New(fiber.Config{
		DisableStartupMessage: true,
		// "tcp" listens on IPv4 and IPv6. Fiber's default is IPv4 only, and
		// some private networks (Railway's among them) address services over
		// IPv6: the gateway would start, pass its own health check and be
		// unreachable.
		Network:     "tcp",
		BodyLimit:   d.Cfg.BodyLimit,
		ReadTimeout: 30 * time.Second,
		IdleTimeout: 120 * time.Second,
		// No WriteTimeout: it would put a deadline on the whole response and
		// cut every long completion stream. Streams are bounded by the
		// upstream idle timeout and the total request timeout instead.
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			code := fiber.StatusInternalServerError
			var fe *fiber.Error
			if errors.As(err, &fe) {
				code = fe.Code
			}
			typ := "invalid_request_error"
			if code >= 500 {
				typ = "server_error"
			}
			return c.Status(code).JSON(oai.ErrorBody{Error: oai.ErrorDetail{Message: err.Error(), Type: typ}})
		},
	})
	s.app.Post("/v1/chat/completions", s.chat)
	s.app.Get("/v1/models", s.models)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		// Liveness answers one question: is this process able to serve HTTP?
		// It checks no dependency on purpose. If it did, a Redis outage would
		// make Kubernetes restart every gateway pod, which fixes nothing and
		// drops every in-flight stream.
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/readyz", s.readyz)
	// Profiling lives on the admin port, which is never exposed outside the
	// cluster. Being able to pull a CPU or heap profile from a misbehaving
	// production pod, without a redeploy, is worth the few handlers.
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	if d.Console != nil {
		// Same listener as metrics and pprof: reachable by operators inside
		// the cluster, never through the public address.
		mux.Handle("/console", d.Console.Handler())
		mux.Handle("/console/", d.Console.Handler())
	}
	s.admin = &http.Server{Addr: d.Cfg.AdminAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return s
}

// DepStatus is the last known state of each degradable dependency.
func (s *Server) DepStatus() map[string]string {
	st, _ := s.depStatus.Load().(map[string]string)
	out := make(map[string]string, len(st))
	for k, v := range st {
		out[k] = v
	}
	return out
}

// InflightCounts is the number of open requests per tenant on this replica.
func (s *Server) InflightCounts() map[string]int64 {
	out := map[string]int64{}
	s.inflight.Range(func(k, v any) bool {
		out[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	return out
}

// App exposes the Fiber app for tests.
func (s *Server) App() *fiber.App { return s.app }

// readyz reports whether this replica should receive traffic. Only
// conditions without which *no* request can be served make it unready.
// Redis, Kafka, the detector and Postgres-for-audit are degradable: their
// state is reported in the body and never changes the status code.
//
// The handler does no I/O. Dependency state comes from a background checker
// (see checkDependencies), so the answer is immediate whatever the
// dependencies are doing. An earlier version probed them inline and
// sequentially under one deadline: with the detector unreachable the first
// probe used the whole budget, the handler took two seconds, Kubernetes'
// one-second probe timed out, and a healthy gateway was restarted in a loop
// because an optional dependency was down. A readiness endpoint that can be
// slowed by a dependency turns that dependency's outage into its own.
func (s *Server) readyz(w http.ResponseWriter, _ *http.Request) {
	if !s.ready.Load() {
		http.Error(w, "shutting down or not started", http.StatusServiceUnavailable)
		return
	}
	if s.Tenants.Len() == 0 {
		http.Error(w, "no tenants loaded", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	body := "ready\n"
	if st, ok := s.depStatus.Load().(map[string]string); ok {
		names := make([]string, 0, len(st))
		for name := range st {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			body += name + ": " + st[name] + "\n"
		}
	}
	_, _ = w.Write([]byte(body))
}

// checkDependencies probes every degradable dependency concurrently, each
// under its own short deadline, and publishes the results for readyz.
func (s *Server) checkDependencies(ctx context.Context) {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out = make(map[string]string, len(s.ReadyChecks))
	)
	for name, probe := range s.ReadyChecks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			status := "ok"
			if err := probe(cctx); err != nil {
				status = "degraded (" + err.Error() + ")"
			}
			mu.Lock()
			out[name] = status
			mu.Unlock()
		}()
	}
	wg.Wait()
	s.depStatus.Store(out)
}

// watchDependencies refreshes dependency status until ctx is cancelled.
func (s *Server) watchDependencies(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.checkDependencies(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Start begins serving. It returns when a listener fails.
func (s *Server) Start() error {
	errc := make(chan error, 2)
	go func() {
		if err := s.admin.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	go func() { errc <- s.app.Listen(s.Cfg.ListenAddr) }()
	ctx, cancel := context.WithCancel(context.Background())
	s.stopChecks = cancel
	go s.watchDependencies(ctx, 5*time.Second)
	s.ready.Store(true)
	return <-errc
}

// Shutdown drains the server.
//
// Order matters:
//  1. Fail readiness and wait briefly. Kubernetes removes the pod from
//     Service endpoints asynchronously; without the pause, traffic keeps
//     arriving at a listener that is about to close.
//  2. Stop accepting connections and wait for in-flight requests, including
//     open streams, up to the grace period.
//  3. Only then flush the audit writer and the Kafka producer, so the records
//     produced by the last requests are not left in memory.
func (s *Server) Shutdown(ctx context.Context, preStop time.Duration) {
	s.ready.Store(false)
	if s.stopChecks != nil {
		s.stopChecks()
	}
	select {
	case <-time.After(preStop):
	case <-ctx.Done():
	}
	if err := s.app.ShutdownWithContext(ctx); err != nil {
		s.Log.Warn("http shutdown", "error", err)
	}
	done := make(chan struct{})
	go func() { s.streams.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		s.Log.Warn("shutdown grace expired with streams still open")
	}
	if s.Audit != nil {
		if err := s.Audit.Close(ctx); err != nil {
			s.Log.Warn("audit flush", "error", err)
		}
	}
	if err := s.Events.Close(ctx); err != nil {
		s.Log.Warn("event flush", "error", err)
	}
	_ = s.admin.Shutdown(ctx)
}

func (s *Server) models(c *fiber.Ctx) error {
	if _, err := s.authenticate(c, nil); err != nil {
		return s.writeAuthError(c, err)
	}
	type model struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		OwnedBy string `json:"owned_by"`
	}
	data := make([]model, len(s.Models))
	for i, id := range s.Models {
		data[i] = model{ID: id, Object: "model", OwnedBy: "llmsec-gateway"}
	}
	return c.JSON(fiber.Map{"object": "list", "data": data})
}
