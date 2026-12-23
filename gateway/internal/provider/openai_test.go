package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAIProviderForwardsBodyMapsModelAndAuthenticates(t *testing.T) {
	var path, auth, accept, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth, accept = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Accept")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(418)
	}))
	defer srv.Close()
	t.Setenv("TEST_UPSTREAM_KEY", "sk-upstream")

	p, err := New(Config{Name: "o", Kind: "openai", BaseURL: srv.URL + "/v1", APIKeyEnv: "TEST_UPSTREAM_KEY",
		ModelMap: map[string]string{"gpt-4o-mini": "provider-small"}, Default: "provider-default"}, NewHTTPClient())
	if err != nil {
		t.Fatal(err)
	}
	req := mustParse(t, `{"model":"gpt-4o-mini","stream":true,"custom_param":{"a":1},"messages":[{"role":"user","content":"hi"}]}`)
	resp, err := p.Chat(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if path != "/v1/chat/completions" || auth != "Bearer sk-upstream" || accept != "text/event-stream" {
		t.Fatalf("path=%s auth=%s accept=%s", path, auth, accept)
	}
	if !strings.Contains(body, `"model":"provider-small"`) || !strings.Contains(body, `"custom_param":{"a":1}`) {
		t.Fatalf("body: %s", body)
	}
	if resp.Status != 418 {
		t.Fatalf("an upstream status is returned, not turned into an error: %d", resp.Status)
	}

	// A model with no mapping falls back to the provider's default; a
	// provider with neither passes the name through.
	req2 := mustParse(t, `{"model":"something-else","messages":[{"role":"user","content":"hi"}]}`)
	r2, _ := p.Chat(context.Background(), req2)
	r2.Body.Close()
	if !strings.Contains(body, `"model":"provider-default"`) {
		t.Fatalf("default model: %s", body)
	}
	if _, err := New(Config{Kind: "bedrock"}, nil); err == nil {
		t.Fatal("an unknown provider kind must be a start-up error")
	}
}
