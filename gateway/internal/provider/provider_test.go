package provider

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/llm-security-gateway/gateway/internal/breaker"
	"github.com/llm-security-gateway/gateway/internal/oai"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

func mustParse(t *testing.T, body string) *oai.ChatRequest {
	t.Helper()
	r, err := oai.ParseChatRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// --- Anthropic adapter -------------------------------------------------------

func TestAnthropicRequestTranslation(t *testing.T) {
	p := &anthropic{base{cfg: Config{ModelMap: map[string]string{"gpt-4o": "claude-x"}}}}
	req := mustParse(t, `{"model":"gpt-4o","stream":true,"max_tokens":77,"temperature":0.3,"stop":["END"],
		"messages":[
			{"role":"system","content":"S1"},
			{"role":"user","content":"u1"},
			{"role":"user","content":[{"type":"text","text":"u2"}]},
			{"role":"assistant","content":"a1"},
			{"role":"tool","content":"t1","tool_call_id":"c"},
			{"role":"developer","content":"S2"}]}`)
	got := p.translate(req)

	if got.Model != "claude-x" || got.System != "S1\n\nS2" || got.MaxTokens != 77 || !got.Stream ||
		got.Temperature == nil || *got.Temperature != 0.3 || len(got.StopSequences) != 1 {
		t.Fatalf("translated request: %+v", got)
	}
	// Roles must strictly alternate for the Messages API.
	var roles []string
	for _, m := range got.Messages {
		roles = append(roles, m.Role)
	}
	if strings.Join(roles, ",") != "user,assistant,user" || got.Messages[0].Content != "u1\n\nu2" {
		t.Fatalf("messages: %+v", got.Messages)
	}
}

const anthropicSSE = `event: message_start
data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":11,"output_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: ping
data: {"type":"ping"}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hel"}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"lo"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":5}}

event: message_stop
data: {"type":"message_stop"}

`

func TestAnthropicStreamTranslation(t *testing.T) {
	var gotPath, gotKey, gotVersion string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotKey, gotVersion = r.URL.Path, r.Header.Get("x-api-key"), r.Header.Get("anthropic-version")
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, anthropicSSE)
	}))
	defer srv.Close()
	t.Setenv("TEST_ANTHROPIC_KEY", "k-123")
	p, err := New(Config{Name: "a", Kind: "anthropic", BaseURL: srv.URL, APIKeyEnv: "TEST_ANTHROPIC_KEY"}, NewHTTPClient())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.Chat(context.Background(), mustParse(t, `{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if gotPath != "/v1/messages" || gotKey != "k-123" || gotVersion != anthropicVersion {
		t.Fatalf("request: path=%s key=%s version=%s", gotPath, gotKey, gotVersion)
	}

	var content, finish string
	var usage oai.Usage
	done := false
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok {
			continue
		}
		if data == "[DONE]" {
			done = true
			continue
		}
		var c struct {
			Object  string `json:"object"`
			Model   string `json:"model"`
			Choices []struct {
				Delta        struct{ Content string } `json:"delta"`
				FinishReason *string                  `json:"finish_reason"`
			} `json:"choices"`
			Usage *oai.Usage `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			t.Fatalf("not an OpenAI chunk: %s", data)
		}
		if c.Object != "chat.completion.chunk" || c.Model != "m" {
			t.Fatalf("chunk envelope: %s", data)
		}
		content += c.Choices[0].Delta.Content
		if c.Choices[0].FinishReason != nil {
			finish = *c.Choices[0].FinishReason
		}
		if c.Usage != nil {
			usage = *c.Usage
		}
	}
	if content != "Hello" || finish != "length" || !done || usage.PromptTokens != 11 || usage.CompletionTokens != 5 {
		t.Fatalf("content=%q finish=%q done=%v usage=%+v", content, finish, done, usage)
	}
}

func TestAnthropicTruncatedStreamIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, strings.SplitN(anthropicSSE, "event: message_delta", 2)[0])
	}))
	defer srv.Close()
	p, _ := New(Config{Kind: "anthropic", BaseURL: srv.URL}, NewHTTPClient())
	resp, err := p.Chat(context.Background(), mustParse(t, `{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("a stream that ends without message_stop must surface as a read error, so the gateway reports an interrupted stream")
	}
}

func TestAnthropicNonStreamAndErrorTranslation(t *testing.T) {
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		if status != 200 {
			fmt.Fprint(w, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)
			return
		}
		fmt.Fprint(w, `{"content":[{"type":"text","text":"Hi "},{"type":"text","text":"there"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":2}}`)
	}))
	defer srv.Close()
	p, _ := New(Config{Kind: "anthropic", BaseURL: srv.URL}, NewHTTPClient())
	req := mustParse(t, `{"model":"m","messages":[{"role":"user","content":"hi"}]}`)

	resp, err := p.Chat(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(raw), `"content":"Hi there"`) || !strings.Contains(string(raw), `"finish_reason":"stop"`) {
		t.Fatalf("completion: %s", raw)
	}

	status = 529
	resp, err = p.Chat(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	if resp.Status != 529 || !strings.Contains(string(raw), `"type":"overloaded_error"`) || !retryable(resp.Status) {
		t.Fatalf("error translation: %d %s", resp.Status, raw)
	}
}

// --- router ------------------------------------------------------------------

type stubProvider struct {
	name  string
	fn    func(ctx context.Context) (*Response, error)
	calls int
}

func (s *stubProvider) Name() string { return s.name }
func (s *stubProvider) Chat(ctx context.Context, _ *oai.ChatRequest) (*Response, error) {
	s.calls++
	return s.fn(ctx)
}

func status(code int) func(context.Context) (*Response, error) {
	return func(context.Context) (*Response, error) {
		return &Response{Status: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
}

func testTenant(providers ...string) *tenant.Tenant {
	t := &tenant.Tenant{ID: "t"}
	t.Providers = providers
	return t
}

func TestRouterHeaderTimeoutFailsOver(t *testing.T) {
	slow := &stubProvider{name: "slow", fn: func(ctx context.Context) (*Response, error) {
		<-ctx.Done() // never answers; unblocks only when the attempt is cancelled
		return nil, ctx.Err()
	}}
	fast := &stubProvider{name: "fast", fn: status(200)}
	r := NewRouter([]Provider{slow, fast}, breaker.Config{}, 30*time.Millisecond)

	start := time.Now()
	res, err := r.Chat(context.Background(), testTenant("slow", "fast"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.Provider != "fast" || res.Attempts[0].Outcome != OutcomeTimeout || res.Attempts[1].Outcome != OutcomeOK {
		t.Fatalf("attempts %+v", res.Attempts)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("failover took %s; the header timeout was 30ms", d)
	}
}

func TestRouterClassifiesStatuses(t *testing.T) {
	for code, wantFailover := range map[int]bool{200: false, 400: false, 401: false, 404: false, 422: false,
		408: true, 429: true, 500: true, 502: true, 503: true, 504: true, 529: true} {
		first := &stubProvider{name: "first", fn: status(code)}
		second := &stubProvider{name: "second", fn: status(200)}
		r := NewRouter([]Provider{first, second}, breaker.Config{}, time.Second)
		res, err := r.Chat(context.Background(), testTenant("first", "second"), nil)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if failedOver := res.Provider == "second"; failedOver != wantFailover {
			t.Errorf("status %d: failed over = %v, want %v", code, failedOver, wantFailover)
		}
	}
}

func TestRouterCallerCancellationDoesNotChargeBreaker(t *testing.T) {
	p := &stubProvider{name: "p", fn: func(ctx context.Context) (*Response, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	r := NewRouter([]Provider{p}, breaker.Config{MinRequests: 1, FailureRate: 0.1}, time.Minute)
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		if _, err := r.Chat(ctx, testTenant("p"), nil); err == nil {
			t.Fatal("want an error")
		}
		cancel()
	}
	if s := r.breakers.Get("t", "p").State(); s != breaker.Closed {
		t.Fatalf("clients hanging up opened the breaker (state %s): that would let impatient callers take a healthy provider out of rotation", s)
	}
}

func TestRouterAllFailedReportsLastStatus(t *testing.T) {
	a := &stubProvider{name: "a", fn: status(503)}
	b := &stubProvider{name: "b", fn: func(context.Context) (*Response, error) {
		return &Response{Status: 429, Header: http.Header{"Retry-After": {"7"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	}}
	r := NewRouter([]Provider{a, b}, breaker.Config{}, time.Second)
	_, err := r.Chat(context.Background(), testTenant("a", "b", "missing"), nil)
	af, ok := IsAllFailed(err)
	if !ok || af.LastStatus != 429 || af.RetryAfter != "7" || len(af.Attempts) != 3 || af.Attempts[1].Outcome != OutcomeRateLimited {
		t.Fatalf("err=%v detail=%+v", err, af)
	}
}
