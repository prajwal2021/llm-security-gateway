// Package config loads gateway configuration.
//
// Deployment settings (addresses, timeouts, endpoints) come from environment
// variables, so the same image runs unchanged in every environment. The
// provider list comes from a JSON file, which in Kubernetes is a ConfigMap.
// Secrets (upstream API keys) are neither: the file names the environment
// variable that holds each key.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/llm-security-gateway/gateway/internal/provider"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

// File is the JSON config file.
type File struct {
	Providers []provider.Config     `json:"providers"`
	Tenants   []tenant.StaticTenant `json:"tenants"` // used only when DATABASE_URL is empty
}

// Config is the full runtime configuration.
type Config struct {
	ListenAddr string
	AdminAddr  string
	File       File

	DatabaseURL  string
	RedisURL     string
	KafkaBrokers []string
	KafkaTopic   string
	DetectorURL  string

	DetectorTimeout time.Duration // whole detector call
	RedisTimeout    time.Duration // any single Redis call on the request path
	HeaderTimeout   time.Duration // upstream time to response headers, per attempt
	IdleTimeout     time.Duration // max silence between upstream stream chunks
	TotalTimeout    time.Duration // whole request
	ShutdownGrace   time.Duration
	TenantRefresh   time.Duration

	MigrateOnStart bool // apply embedded schema migrations before serving
	SeedDemo       bool // also load the demo tenants (development and demos only)

	BodyLimit        int
	OTLPEndpoint     string
	TraceSampleRatio float64
	AuditSigningKey  string
}

// Load reads configuration from the environment and the config file.
func Load() (*Config, error) {
	c := &Config{
		ListenAddr:       env("GATEWAY_LISTEN_ADDR", ":8080"),
		AdminAddr:        env("GATEWAY_ADMIN_ADDR", ":9100"),
		DatabaseURL:      os.Getenv("DATABASE_URL"),
		RedisURL:         os.Getenv("REDIS_URL"),
		KafkaTopic:       env("KAFKA_TOPIC", "llm.interactions"),
		DetectorURL:      strings.TrimRight(os.Getenv("DETECTOR_URL"), "/"),
		OTLPEndpoint:     os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
		AuditSigningKey:  os.Getenv("AUDIT_SIGNING_KEY"),
		MigrateOnStart:   os.Getenv("MIGRATE_ON_START") == "1",
		SeedDemo:         os.Getenv("SEED_DEMO_TENANTS") == "1",
		BodyLimit:        4 << 20,
		TraceSampleRatio: 1.0,
	}
	// The OTLP gRPC exporter wants host:port; tolerate the URL form too.
	c.OTLPEndpoint = strings.TrimPrefix(strings.TrimPrefix(c.OTLPEndpoint, "http://"), "https://")
	if b := os.Getenv("KAFKA_BROKERS"); b != "" {
		c.KafkaBrokers = strings.Split(b, ",")
	}

	var err error
	durations := []struct {
		dst  *time.Duration
		name string
		def  time.Duration
	}{
		{&c.DetectorTimeout, "DETECTOR_TIMEOUT", 800 * time.Millisecond},
		{&c.RedisTimeout, "REDIS_TIMEOUT", 25 * time.Millisecond},
		{&c.HeaderTimeout, "UPSTREAM_HEADER_TIMEOUT", 15 * time.Second},
		{&c.IdleTimeout, "UPSTREAM_IDLE_TIMEOUT", 30 * time.Second},
		{&c.TotalTimeout, "REQUEST_TIMEOUT", 10 * time.Minute},
		{&c.ShutdownGrace, "SHUTDOWN_GRACE", 25 * time.Second},
		{&c.TenantRefresh, "TENANT_REFRESH", 30 * time.Second},
	}
	for _, d := range durations {
		if *d.dst, err = envDuration(d.name, d.def); err != nil {
			return nil, err
		}
	}
	if v := os.Getenv("OTEL_TRACES_SAMPLER_ARG"); v != "" {
		if c.TraceSampleRatio, err = strconv.ParseFloat(v, 64); err != nil {
			return nil, fmt.Errorf("OTEL_TRACES_SAMPLER_ARG: %w", err)
		}
	}

	// GATEWAY_CONFIG_JSON carries the document inline, for platforms where
	// mounting a file is awkward (most PaaS). It wins over the file path.
	path := env("GATEWAY_CONFIG", "config/gateway.json")
	raw := []byte(os.Getenv("GATEWAY_CONFIG_JSON"))
	if len(raw) > 0 {
		path = "$GATEWAY_CONFIG_JSON"
	} else if raw, err = os.ReadFile(path); err != nil {
		return nil, fmt.Errorf("config file: %w", err)
	}
	if err := json.Unmarshal(raw, &c.File); err != nil {
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	if len(c.File.Providers) == 0 {
		return nil, fmt.Errorf("config file %s: no providers", path)
	}
	if c.DatabaseURL == "" && len(c.File.Tenants) == 0 {
		return nil, fmt.Errorf("no tenant source: set DATABASE_URL or list tenants in %s", path)
	}
	return c, nil
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envDuration(name string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return d, nil
}
