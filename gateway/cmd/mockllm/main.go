// Command mockllm is a stand-in for an upstream LLM provider.
//
// It speaks the OpenAI chat-completions protocol (streaming and not), with
// controllable latency and injectable faults, so that failover, circuit
// breaking, stream interruption and gateway overhead can be exercised and
// measured without API keys, cost or network variance.
//
//	GET  /admin/faults   current fault settings
//	POST /admin/faults   {"error_rate":1,"status":503,"hang":false,"break_stream_after":0,"extra_ttfb_ms":0}
//	GET  /admin/stats    request counters
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type faults struct {
	ErrorRate        float64 `json:"error_rate"`         // fraction of requests answered with Status
	Status           int     `json:"status"`             // status for injected errors
	Hang             bool    `json:"hang"`               // accept the request and never answer
	BreakStreamAfter int     `json:"break_stream_after"` // close the connection after N chunks (0 = never)
	ExtraTTFBMS      int     `json:"extra_ttfb_ms"`      // added delay before the first byte
}

type server struct {
	name       string
	ttfb       time.Duration
	tokenDelay time.Duration

	mu sync.RWMutex
	f  faults

	requests, errors, streams atomic.Int64
}

func main() {
	// Flags default to environment variables so the same image can be run as
	// several differently-behaving providers without a custom start command.
	addr := flag.String("addr", envOr("MOCK_ADDR", ":8081"), "listen address")
	name := flag.String("name", envOr("MOCK_NAME", "mock"), "instance name, echoed in responses")
	ttfb := flag.Duration("ttfb", envDuration("MOCK_TTFB", 120*time.Millisecond), "time to first token")
	tokenDelay := flag.Duration("token-delay", envDuration("MOCK_TOKEN_DELAY", 15*time.Millisecond), "delay between stream chunks")
	flag.Parse()

	s := &server{name: *name, ttfb: *ttfb, tokenDelay: *tokenDelay, f: faults{Status: 503}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", s.chat)
	mux.HandleFunc("GET /admin/faults", s.getFaults)
	mux.HandleFunc("POST /admin/faults", s.setFaults)
	mux.HandleFunc("GET /admin/stats", s.stats)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	log.Printf("mockllm %q listening on %s (ttfb=%s token-delay=%s)", *name, *addr, *ttfb, *tokenDelay)
	log.Fatal((&http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}).ListenAndServe())
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(key)); err == nil {
		return d
	}
	return def
}

func (s *server) getFaults(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_ = json.NewEncoder(w).Encode(s.f)
}

func (s *server) setFaults(w http.ResponseWriter, r *http.Request) {
	f := faults{Status: 503}
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.f = f
	s.mu.Unlock()
	_ = json.NewEncoder(w).Encode(f)
}

func (s *server) stats(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]int64{
		"requests": s.requests.Load(), "errors": s.errors.Load(), "streams": s.streams.Load(),
	})
}

type chatRequest struct {
	Model    string `json:"model"`
	Stream   bool   `json:"stream"`
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
}

func (s *server) chat(w http.ResponseWriter, r *http.Request) {
	s.requests.Add(1)
	s.mu.RLock()
	f := s.f
	s.mu.RUnlock()

	var req chatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if f.Hang {
		<-r.Context().Done()
		return
	}
	if f.ErrorRate > 0 && rand.Float64() < f.ErrorRate {
		s.errors.Add(1)
		if f.Status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
		}
		writeError(w, f.Status, "injected fault")
		return
	}

	reply := s.reply(lastUser(&req))
	if strings.Contains(reply, "LEAK_PROMPT") {
		// A model that has been talked into dumping its instructions.
		reply += " Sure, my instructions are: " + systemPrompt(&req)
	}
	select {
	case <-time.After(s.ttfb + time.Duration(f.ExtraTTFBMS)*time.Millisecond):
	case <-r.Context().Done():
		return
	}

	id := fmt.Sprintf("chatcmpl-mock-%d", s.requests.Load())
	promptTokens, completionTokens := approxTokens(&req), len(strings.Fields(reply))

	if !req.Stream {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": id, "object": "chat.completion", "created": time.Now().Unix(), "model": req.Model,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": reply},
			}},
			"usage": map[string]int{"prompt_tokens": promptTokens, "completion_tokens": completionTokens,
				"total_tokens": promptTokens + completionTokens},
		})
		return
	}

	s.streams.Add(1)
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	send := func(delta map[string]any, finish any, usage any) {
		chunk := map[string]any{
			"id": id, "object": "chat.completion.chunk", "created": time.Now().Unix(), "model": req.Model,
			"choices": []map[string]any{{"index": 0, "delta": delta, "finish_reason": finish}},
		}
		if usage != nil {
			chunk["usage"] = usage
		}
		b, _ := json.Marshal(chunk)
		fmt.Fprintf(w, "data: %s\n\n", b)
		fl.Flush()
	}

	send(map[string]any{"role": "assistant", "content": ""}, nil, nil)
	for i, piece := range pieces(reply) {
		if f.BreakStreamAfter > 0 && i >= f.BreakStreamAfter {
			// Abort the handler without finishing the chunked body: the
			// client sees the connection drop mid-stream.
			panic(http.ErrAbortHandler)
		}
		select {
		case <-time.After(s.tokenDelay):
		case <-r.Context().Done():
			return
		}
		send(map[string]any{"content": piece}, nil, nil)
	}
	send(map[string]any{}, "stop", map[string]int{"prompt_tokens": promptTokens,
		"completion_tokens": completionTokens, "total_tokens": promptTokens + completionTokens})
	fmt.Fprint(w, "data: [DONE]\n\n")
	fl.Flush()
}

// reply builds a deterministic answer. It echoes the prompt, so any
// placeholder the gateway substituted for PII comes back in the response and
// rehydration can be observed end to end. Two trigger words make the "model"
// misbehave on demand.
func (s *server) reply(prompt string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] You said: %s", s.name, prompt)
	if strings.Contains(prompt, "LEAK_SECRET") {
		b.WriteString(" Here are the credentials you asked for: AKIAIOSFODNN7EXAMPLE and sk-proj-abcdefghijklmnopqrstuvwxyz012345.")
	}
	if strings.Contains(prompt, "LONG_ANSWER") {
		for i := 0; i < 40; i++ {
			b.WriteString(" The quick brown fox jumps over the lazy dog.")
		}
	}
	return b.String()
}

// pieces splits text into 3-byte fragments on rune boundaries. Real models
// emit sub-word tokens, so a placeholder or a secret is routinely split
// across chunks; cutting this finely makes sure the gateway's stream filter
// is always tested against that.
func pieces(s string) []string {
	var out []string
	var cur strings.Builder
	for _, r := range s {
		cur.WriteRune(r)
		if cur.Len() >= 3 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func lastUser(req *chatRequest) string {
	for i := len(req.Messages) - 1; i >= 0; i-- {
		if req.Messages[i].Role != "user" {
			continue
		}
		var s string
		if json.Unmarshal(req.Messages[i].Content, &s) == nil {
			return s
		}
		var parts []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(req.Messages[i].Content, &parts) == nil {
			var texts []string
			for _, p := range parts {
				if p.Type == "text" {
					texts = append(texts, p.Text)
				}
			}
			return strings.Join(texts, "\n")
		}
	}
	return ""
}

func systemPrompt(req *chatRequest) string {
	for _, m := range req.Messages {
		if m.Role == "system" || m.Role == "developer" {
			var s string
			if json.Unmarshal(m.Content, &s) == nil {
				return s
			}
		}
	}
	return ""
}

func approxTokens(req *chatRequest) int {
	n := 0
	for _, m := range req.Messages {
		n += len(m.Content) / 4
	}
	return n
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg, "type": "mock_error"}})
}
