// Command gateway is the LLM security gateway: an OpenAI-compatible reverse
// proxy that authenticates tenants, enforces per-tenant security policy on
// prompts and responses, fails over between upstream providers, and emits an
// event and an audit record for every request.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/llm-security-gateway/gateway/internal/audit"
	"github.com/llm-security-gateway/gateway/internal/breaker"
	"github.com/llm-security-gateway/gateway/internal/config"
	"github.com/llm-security-gateway/gateway/internal/console"
	"github.com/llm-security-gateway/gateway/internal/events"
	"github.com/llm-security-gateway/gateway/internal/guard"
	"github.com/llm-security-gateway/gateway/internal/migrate"
	"github.com/llm-security-gateway/gateway/internal/provider"
	"github.com/llm-security-gateway/gateway/internal/ratelimit"
	"github.com/llm-security-gateway/gateway/internal/server"
	"github.com/llm-security-gateway/gateway/internal/session"
	"github.com/llm-security-gateway/gateway/internal/telemetry"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("gateway exited", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	shutdownTracing, err := telemetry.InitTracing(ctx, "llmsec-gateway", cfg.OTLPEndpoint, cfg.TraceSampleRatio)
	if err != nil {
		return err
	}

	ready := map[string]func(context.Context) error{}

	// Postgres: tenant source and audit store. Optional in development.
	var (
		loader     tenant.Loader = tenant.StaticLoader{Tenants: cfg.File.Tenants}
		auditStore audit.Store   = audit.NewMemStore()
		dbPool     *pgxpool.Pool // nil without DATABASE_URL
	)
	if cfg.DatabaseURL != "" {
		pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer pool.Close()
		dbPool = pool
		if cfg.MigrateOnStart {
			applied, err := migrateWithRetry(ctx, pool, cfg.SeedDemo, log)
			if err != nil {
				return err
			}
			log.Info("schema up to date", "applied", applied)
		}
		loader, auditStore = tenant.PostgresLoader{Pool: pool}, audit.PGStore{Pool: pool}
		ready["postgres"] = pool.Ping
	} else {
		log.Warn("DATABASE_URL not set: tenants come from the config file and the audit log is in memory only")
	}

	tenants := tenant.NewStore(loader)
	if err := refreshWithRetry(ctx, tenants, log); err != nil {
		return err
	}
	go refreshLoop(ctx, tenants, cfg.TenantRefresh, log)

	// Redis: rate limiting, session health, signature nonces. Optional.
	var rdb *redis.Client
	if cfg.RedisURL != "" {
		opt, err := redis.ParseURL(cfg.RedisURL)
		if err != nil {
			return err
		}
		// The request path gives Redis a few milliseconds. The pool must not
		// add its own, longer waits on top of that budget.
		opt.DialTimeout, opt.ReadTimeout, opt.WriteTimeout = time.Second, 100*time.Millisecond, 100*time.Millisecond
		opt.PoolSize, opt.MinIdleConns = 64, 8
		rdb = redis.NewClient(opt)
		defer rdb.Close()
		ready["redis"] = func(ctx context.Context) error { return rdb.Ping(ctx).Err() }
	} else {
		log.Warn("REDIS_URL not set: rate limiting is per-replica and session health is disabled")
	}
	var (
		limiter  *ratelimit.Limiter
		sessions *session.Store
	)
	if rdb != nil {
		limiter, sessions = ratelimit.New(rdb, cfg.RedisTimeout), session.New(rdb, cfg.RedisTimeout)
	} else {
		limiter, sessions = ratelimit.New(nil, cfg.RedisTimeout), session.New(nil, cfg.RedisTimeout)
	}

	// Kafka: interaction events. Optional.
	var publisher events.Publisher = events.Noop{}
	if len(cfg.KafkaBrokers) > 0 {
		k, err := events.NewKafka(cfg.KafkaBrokers, cfg.KafkaTopic, log)
		if err != nil {
			return err
		}
		if os.Getenv("KAFKA_ENSURE_TOPICS") == "1" {
			if err := ensureTopicsWithRetry(ctx, k, log); err != nil {
				return err
			}
		}
		publisher = k
		ready["kafka"] = k.Ping
	} else {
		log.Warn("KAFKA_BROKERS not set: interaction events are discarded")
	}

	// Detector. Without one, every tenant is subject to its on_detector_error
	// policy, which for the default policy means requests are refused.
	var scanner guard.Scanner = unavailableScanner{}
	if cfg.DetectorURL != "" {
		scanner = guard.NewClient(cfg.DetectorURL, cfg.DetectorTimeout)
		ready["detector"] = func(ctx context.Context) error {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cfg.DetectorURL+"/readyz", nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return errStatus(resp.StatusCode)
			}
			return nil
		}
	} else {
		log.Warn("DETECTOR_URL not set: tenants with on_detector_error=fail_closed will reject all requests")
	}

	hc := provider.NewHTTPClient()
	var providers []provider.Provider
	modelSet := map[string]struct{}{}
	for _, pc := range cfg.File.Providers {
		p, err := provider.New(pc, hc)
		if err != nil {
			return err
		}
		providers = append(providers, p)
		for m := range pc.ModelMap {
			modelSet[m] = struct{}{}
		}
	}
	models := make([]string, 0, len(modelSet))
	for m := range modelSet {
		models = append(models, m)
	}
	sort.Strings(models)

	// Operator console, on the admin listener. Off unless asked for: it shows
	// redacted prompt text and tenant policy to whoever can reach that port.
	var (
		srv *server.Server
		con *console.Console
	)
	router := provider.NewRouter(providers, breaker.Config{}, cfg.HeaderTimeout)
	if os.Getenv("CONSOLE") == "on" {
		opts := console.Options{
			Tenants: tenants, Pool: dbPool, ClickHouse: os.Getenv("CLICKHOUSE_URL"), Version: "dev",
			GatewayURL: "http://127.0.0.1" + cfg.ListenAddr[strings.LastIndex(cfg.ListenAddr, ":"):],
			DepStatus:  func() map[string]string { return srv.DepStatus() },
			Inflight:   func() map[string]int64 { return srv.InflightCounts() },
			Breakers: func() []console.Breaker {
				var out []console.Breaker
				for _, b := range router.BreakerStates() {
					out = append(out, console.Breaker{Tenant: b[0], Provider: b[1], State: b[2]})
				}
				return out
			},
		}
		if rdb != nil {
			opts.Redis = rdb
		}
		if cfg.SeedDemo {
			opts.DemoKeys = map[string]string{}
			for id, key := range console.DemoKeys {
				if t, ok := tenants.Lookup(key); ok && t.ID == id {
					opts.DemoKeys[id] = key
				}
			}
		}
		if seed, err := hex.DecodeString(os.Getenv("AUDIT_SIGNING_KEY")); err == nil && len(seed) == ed25519.SeedSize {
			opts.SigningKey = ed25519.NewKeyFromSeed(seed)
		}
		con = console.New(opts)
		log.Info("console enabled on the admin listener", "path", "/console/")
	}

	srv = server.New(server.Deps{
		Cfg:         cfg,
		Log:         log,
		Tenants:     tenants,
		Limiter:     limiter,
		Sessions:    sessions,
		Nonces:      sessions,
		Scanner:     scanner,
		Router:      router,
		Console:     con,
		Events:      publisher,
		Audit:       audit.NewWriter(auditStore, 16384, 256, 5*time.Millisecond, log),
		Models:      models,
		ReadyChecks: ready,
	})

	errc := make(chan error, 1)
	go func() { errc <- srv.Start() }()
	log.Info("gateway started", "addr", cfg.ListenAddr, "admin", cfg.AdminAddr,
		"tenants", tenants.Len(), "providers", len(providers))

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutdown signal received; draining")
	sctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownGrace)
	defer cancel()
	srv.Shutdown(sctx, 3*time.Second)
	_ = shutdownTracing(sctx)
	log.Info("gateway stopped")
	return nil
}

// migrateWithRetry waits for Postgres to accept connections, then migrates.
func migrateWithRetry(ctx context.Context, pool *pgxpool.Pool, seed bool, log *slog.Logger) ([]string, error) {
	var err error
	for attempt := 0; attempt < 30; attempt++ {
		if err = pool.Ping(ctx); err == nil {
			return migrate.Run(ctx, pool, seed)
		}
		log.Warn("postgres not reachable yet; retrying", "error", err)
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, err
}

// ensureTopicsWithRetry waits for the broker, then creates missing topics.
func ensureTopicsWithRetry(ctx context.Context, k *events.Kafka, log *slog.Logger) error {
	var err error
	for attempt := 0; attempt < 30; attempt++ {
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = k.EnsureTopics(tctx, 6)
		cancel()
		if err == nil {
			return nil
		}
		log.Warn("kafka not ready for topic creation; retrying", "error", err)
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

// refreshWithRetry loads tenants at startup. Postgres may come up a moment
// after the gateway; crashing would only add restart noise.
func refreshWithRetry(ctx context.Context, s *tenant.Store, log *slog.Logger) error {
	var err error
	for attempt := 0; attempt < 30; attempt++ {
		if err = s.Refresh(ctx); err == nil {
			return nil
		}
		log.Warn("tenant load failed; retrying", "error", err)
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

// refreshLoop picks up tenant and policy changes without a restart.
func refreshLoop(ctx context.Context, s *tenant.Store, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if err := s.Refresh(rctx); err != nil {
				log.Warn("tenant refresh failed; keeping previous snapshot", "error", err)
			}
			cancel()
		}
	}
}

type errStatus int

func (e errStatus) Error() string { return "status " + http.StatusText(int(e)) }

type unavailableScanner struct{}

func (unavailableScanner) Scan(context.Context, *guard.ScanRequest) (*guard.ScanResponse, error) {
	return nil, errStatus(http.StatusServiceUnavailable)
}
