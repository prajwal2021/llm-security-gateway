// Package provider talks to upstream LLM APIs and normalises them to the
// OpenAI chat-completions format, so the rest of the gateway handles exactly
// one wire format regardless of which vendor served the request.
package provider

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/llm-security-gateway/gateway/internal/oai"
)

// Config describes one upstream.
type Config struct {
	Name      string            `json:"name"`
	Kind      string            `json:"kind"` // openai | anthropic
	BaseURL   string            `json:"base_url"`
	APIKeyEnv string            `json:"api_key_env"` // name of the env var holding the key; the key itself never sits in config
	ModelMap  map[string]string `json:"model_map"`   // requested model -> this provider's model
	Default   string            `json:"default_model"`
}

// Response is an upstream reply in OpenAI format. For streams, Body yields
// OpenAI-style SSE (`data: {...}\n\n` ... `data: [DONE]`).
type Response struct {
	Status int
	Header http.Header
	Body   io.ReadCloser
}

// Provider is one upstream.
type Provider interface {
	Name() string
	// Chat sends the request. A non-nil error means no HTTP response was
	// obtained (dial failure, timeout). An HTTP error status is returned as a
	// Response so the caller can decide whether it is retryable.
	Chat(ctx context.Context, req *oai.ChatRequest) (*Response, error)
}

// New builds a provider from config.
func New(c Config, hc *http.Client) (Provider, error) {
	base := base{cfg: c, hc: hc, key: os.Getenv(c.APIKeyEnv)}
	switch c.Kind {
	case "anthropic":
		return &anthropic{base}, nil
	case "openai", "":
		return &openAI{base}, nil
	default:
		return nil, &UnknownKindError{Kind: c.Kind}
	}
}

// UnknownKindError reports an unsupported provider kind.
type UnknownKindError struct{ Kind string }

func (e *UnknownKindError) Error() string { return "unknown provider kind: " + e.Kind }

type base struct {
	cfg Config
	hc  *http.Client
	key string
}

func (b *base) Name() string { return b.cfg.Name }

// model maps the client's model name to this provider's. Failover across
// vendors only works if "gpt-4o-mini" can mean "claude-haiku" on the fallback.
func (b *base) model(requested string) string {
	if m, ok := b.cfg.ModelMap[requested]; ok {
		return m
	}
	if b.cfg.Default != "" {
		return b.cfg.Default
	}
	return requested
}

// NewHTTPClient returns the shared upstream client.
//
// There is deliberately no http.Client.Timeout: that timer covers the whole
// body, and a streamed completion legitimately runs for minutes. Deadlines are
// enforced per phase by the router instead (time to headers, idle time between
// chunks, total).
func NewHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		// Idle pool sized for peak concurrency against one host. If it is
		// smaller than the number of in-flight requests, the surplus
		// connections are closed after one use and re-dialled for the next
		// request: under load that is a TCP (and TLS) handshake per request
		// and, eventually, ephemeral-port exhaustion. HTTP/2 upstreams
		// multiplex and need far fewer; HTTP/1.1 upstreams need all of these.
		MaxIdleConns:          4096,
		MaxIdleConnsPerHost:   1024,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
		ExpectContinueTimeout: time.Second,
		// Compression would make the transport buffer SSE until a gzip block
		// fills, which turns a token stream into bursts.
		DisableCompression: true,
	}}
}
