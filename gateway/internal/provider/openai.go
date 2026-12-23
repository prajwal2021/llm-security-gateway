package provider

import (
	"bytes"
	"context"
	"net/http"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"

	"github.com/llm-security-gateway/gateway/internal/oai"
)

// openAI speaks to any OpenAI-compatible endpoint (OpenAI, Azure-style
// proxies, vLLM, Ollama, the bundled mock). The body is forwarded as is, with
// only the model name mapped.
type openAI struct{ base }

func (p *openAI) Chat(ctx context.Context, req *oai.ChatRequest) (*Response, error) {
	body, err := req.Marshal(p.model(req.Model))
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	if req.Stream {
		hreq.Header.Set("Accept", "text/event-stream")
	}
	if p.key != "" {
		hreq.Header.Set("Authorization", "Bearer "+p.key)
	}
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(hreq.Header))

	resp, err := p.hc.Do(hreq)
	if err != nil {
		return nil, err
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: resp.Body}, nil
}
