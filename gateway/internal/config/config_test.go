package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimal = `{"providers":[{"name":"p","kind":"openai","base_url":"http://x"}],"tenants":[{"id":"t","api_key":"k","config":{"providers":["p"]}}]}`

// clearEnv isolates a test from the developer's shell.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"GATEWAY_CONFIG", "GATEWAY_CONFIG_JSON", "DATABASE_URL", "REDIS_URL", "KAFKA_BROKERS",
		"DETECTOR_URL", "DETECTOR_TIMEOUT", "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_TRACES_SAMPLER_ARG",
		"MIGRATE_ON_START", "SEED_DEMO_TENANTS", "GATEWAY_LISTEN_ADDR", "REQUEST_TIMEOUT"} {
		t.Setenv(k, "")
	}
}

func TestLoadDefaultsAndOverrides(t *testing.T) {
	clearEnv(t)
	t.Setenv("GATEWAY_CONFIG_JSON", minimal)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8080" || c.AdminAddr != ":9100" || c.DetectorTimeout != 800*time.Millisecond ||
		c.KafkaTopic != "llm.interactions" || c.TraceSampleRatio != 1.0 || c.MigrateOnStart || len(c.KafkaBrokers) != 0 {
		t.Fatalf("defaults: %+v", c)
	}

	t.Setenv("DETECTOR_TIMEOUT", "3s")
	t.Setenv("DETECTOR_URL", "http://detector:8000/")
	t.Setenv("KAFKA_BROKERS", "a:9092,b:9092")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.25")
	t.Setenv("MIGRATE_ON_START", "1")
	c, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.DetectorTimeout != 3*time.Second || c.DetectorURL != "http://detector:8000" || len(c.KafkaBrokers) != 2 ||
		c.OTLPEndpoint != "collector:4317" || c.TraceSampleRatio != 0.25 || !c.MigrateOnStart {
		t.Fatalf("overrides: %+v", c)
	}
}

func TestInlineConfigWinsOverFile(t *testing.T) {
	clearEnv(t)
	path := filepath.Join(t.TempDir(), "gateway.json")
	if err := os.WriteFile(path, []byte(strings.Replace(minimal, `"name":"p"`, `"name":"from-file"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_CONFIG", path)
	c, err := Load()
	if err != nil || c.File.Providers[0].Name != "from-file" {
		t.Fatalf("file: %v %+v", err, c)
	}
	t.Setenv("GATEWAY_CONFIG_JSON", minimal)
	c, err = Load()
	if err != nil || c.File.Providers[0].Name != "p" {
		t.Fatalf("inline must win: %v %+v", err, c)
	}
}

// A misconfigured gateway must refuse to start with a message that names the
// problem, not start and fail on the first request.
func TestLoadRejectsBadConfiguration(t *testing.T) {
	for want, set := range map[string]map[string]string{
		"config file":             {"GATEWAY_CONFIG": "/does/not/exist.json"},
		"no providers":            {"GATEWAY_CONFIG_JSON": `{"providers":[],"tenants":[]}`},
		"no tenant source":        {"GATEWAY_CONFIG_JSON": `{"providers":[{"name":"p"}]}`},
		"DETECTOR_TIMEOUT":        {"GATEWAY_CONFIG_JSON": minimal, "DETECTOR_TIMEOUT": "fast"},
		"OTEL_TRACES_SAMPLER_ARG": {"GATEWAY_CONFIG_JSON": minimal, "OTEL_TRACES_SAMPLER_ARG": "half"},
		"$GATEWAY_CONFIG_JSON":    {"GATEWAY_CONFIG_JSON": `{not json`},
	} {
		clearEnv(t)
		for k, v := range set {
			t.Setenv(k, v)
		}
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	// With a database the tenant list in the file is optional.
	clearEnv(t)
	t.Setenv("GATEWAY_CONFIG_JSON", `{"providers":[{"name":"p"}]}`)
	t.Setenv("DATABASE_URL", "postgres://x")
	if _, err := Load(); err != nil {
		t.Fatalf("DATABASE_URL should satisfy the tenant source: %v", err)
	}
}
