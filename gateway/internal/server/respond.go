package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gofiber/fiber/v2"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/llm-security-gateway/gateway/internal/events"
	"github.com/llm-security-gateway/gateway/internal/guard"
	"github.com/llm-security-gateway/gateway/internal/oai"
	"github.com/llm-security-gateway/gateway/internal/telemetry"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

// ReasonPromptLeak is the error code for a response withheld because the
// system-prompt canary appeared in it.
const ReasonPromptLeak = "system_prompt_leak"

// filterFor builds the output filter a request's policy calls for.
func (rs *reqState) filterFor() *guard.StreamFilter {
	var vault *guard.Vault
	if rs.verdict.Vault != nil && rs.t.Policy.PII.Rehydrate {
		vault = rs.verdict.Vault
	}
	return guard.NewStreamFilter(vault, rs.t.Policy.SecretsOut == tenant.ActionMask, rs.canary)
}

// record appends response text for the event, bounded so a very long
// completion cannot grow the gateway's memory without limit.
func (rs *reqState) record(text string) {
	if room := events.MaxText - rs.response.Len(); room > 0 {
		rs.response.WriteString(events.TruncateTo(text, room))
	}
}

// respondBuffered handles non-streamed completions and upstream error bodies.
func (s *Server) respondBuffered(c *fiber.Ctx, rs *reqState, uspan trace.Span) error {
	res := rs.res
	raw, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	res.Body.Close()
	rs.upstreamDur = time.Since(rs.upstreamStart)
	uspan.SetAttributes(attribute.Int("http.response.status_code", res.Status))
	if err != nil {
		res.Breaker.Fail()
		uspan.SetStatus(codes.Error, err.Error())
		uspan.End()
		return rs.fail(c, fiber.StatusBadGateway, "server_error", "upstream_read_failed", "The upstream response could not be read.")
	}
	uspan.End()

	if res.Status == http.StatusOK {
		raw, err = rs.filterCompletion(raw)
		if err != nil {
			// A 200 the gateway cannot parse is a response it cannot guard.
			return rs.fail(c, fiber.StatusBadGateway, "server_error", "upstream_bad_response", "The upstream returned an unreadable response.")
		}
		if rs.leaked && rs.t.Policy.PromptLeak == tenant.ActionBlock {
			rs.response.Reset() // the withheld answer is not recorded either
			return rs.fail(c, fiber.StatusBadRequest, "invalid_request_error", ReasonPromptLeak,
				"The response was withheld because it reproduced the system prompt.")
		}
	}
	if ra := res.Header.Get("Retry-After"); ra != "" {
		c.Set("Retry-After", ra)
	}
	rs.status = res.Status
	rs.finish()
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	return c.Status(res.Status).Send(raw)
}

// filterCompletion applies the output guards to choices[].message.content.
func (rs *reqState) filterCompletion(raw []byte) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var choices []map[string]json.RawMessage
	if err := json.Unmarshal(doc["choices"], &choices); err != nil {
		return nil, err
	}
	filter := rs.filterFor()
	for i, ch := range choices {
		var msg map[string]json.RawMessage
		if json.Unmarshal(ch["message"], &msg) != nil {
			continue
		}
		var content string
		if json.Unmarshal(msg["content"], &content) != nil {
			continue // null content, e.g. a tool call
		}
		client, rec := filter.Write(content)
		c2, r2 := filter.Flush()
		if i == 0 {
			rs.record(rec + r2)
		}
		msg["content"], _ = json.Marshal(client + c2)
		choices[i]["message"], _ = json.Marshal(msg)
	}
	rs.masked = filter.Masked
	rs.leaked = filter.Leaked
	doc["choices"], _ = json.Marshal(choices)
	rs.readUsage(doc["usage"])
	return json.Marshal(doc)
}

func (rs *reqState) readUsage(raw json.RawMessage) {
	var u oai.Usage
	if len(raw) > 0 && json.Unmarshal(raw, &u) == nil && (u.PromptTokens > 0 || u.CompletionTokens > 0) {
		rs.usage = events.Usage{PromptTokens: u.PromptTokens, CompletionTokens: u.CompletionTokens}
	}
}

// respondStream relays an SSE completion, filtering it as it passes.
func (s *Server) respondStream(c *fiber.Ctx, rs *reqState, uspan trace.Span) error {
	c.Set(fiber.HeaderContentType, "text/event-stream")
	c.Set(fiber.HeaderCacheControl, "no-cache")
	c.Set(fiber.HeaderConnection, "keep-alive")
	c.Set("X-Accel-Buffering", "no") // tell nginx-style proxies not to buffer the stream
	rs.status = fiber.StatusOK

	// Registered here, on the handler goroutine, so Shutdown cannot observe
	// zero open streams between the handler returning and the writer starting.
	s.streams.Add(1)
	telemetry.ActiveStreams.Inc()

	idleTimeout := s.Cfg.IdleTimeout
	log := s.Log

	c.Context().SetBodyStreamWriter(func(w *bufio.Writer) {
		res := rs.res
		defer func() {
			if r := recover(); r != nil {
				// This goroutine is outside Fiber's recover middleware; an
				// unrecovered panic here would take the whole process down.
				log.Error("panic in stream writer", "panic", r, "request_id", rs.id)
			}
			res.Body.Close()
			rs.upstreamDur = time.Since(rs.upstreamStart)
			uspan.End()
			rs.finish()
			telemetry.ActiveStreams.Dec()
			s.streams.Done()
		}()

		// Watchdog: an upstream that stops sending without closing would hold
		// this goroutine, a connection and the client forever. Cancelling the
		// request context aborts the blocked body read.
		idle := time.AfterFunc(idleTimeout, rs.cancel)
		defer idle.Stop()

		st := &streamState{rs: rs, filters: map[int]*guard.StreamFilter{}}
		sc := bufio.NewScanner(res.Body)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		done, clientGone, leakCut := false, false, false

		emit := func(data []byte) bool {
			_, _ = w.WriteString("data: ")
			_, _ = w.Write(data)
			_, _ = w.WriteString("\n\n")
			// Flush after every event: without it bufio would hold tokens
			// until 4 KB accumulate. A flush error means the client is gone.
			if err := w.Flush(); err != nil {
				clientGone = true
				return false
			}
			return true
		}

	loop:
		for sc.Scan() {
			idle.Reset(idleTimeout)
			line := sc.Bytes()
			if !bytes.HasPrefix(line, []byte("data:")) {
				continue // blank separators, comments, keep-alives
			}
			data := bytes.TrimSpace(line[len("data:"):])
			if bytes.Equal(data, []byte("[DONE]")) {
				if tail := st.flushAll(); tail != nil && !emit(tail) {
					break loop
				}
				done = emit([]byte("[DONE]"))
				break loop
			}
			out, err := st.transform(data)
			if err != nil {
				continue // not a chunk the gateway understands: drop rather than pass unfiltered
			}
			if st.leaked() {
				rs.leaked = true
				if rs.t.Policy.PromptLeak == tenant.ActionBlock {
					// The canary sits at the top of the system prompt, so the
					// chunk that contains it is the start of the leak. Nothing
					// from this chunk on is sent.
					leakCut = true
					break loop
				}
			}
			if out != nil && !emit(out) {
				break loop
			}
		}
		rs.masked = st.masked()

		switch {
		case leakCut:
			uspan.AddEvent("system_prompt_leak_blocked")
			b, _ := json.Marshal(oai.ErrorBody{Error: oai.ErrorDetail{
				Message: "The response was cut off because it reproduced the system prompt.",
				Type:    "invalid_request_error", Code: ReasonPromptLeak}})
			emit(b)
		case done:
			// Read the upstream body to EOF before closing it. net/http only
			// returns a connection to the pool if its body was fully consumed;
			// closing right after [DONE], with the terminating chunk unread,
			// throws the connection away. That cost a TCP handshake per
			// request and showed up in load tests as ephemeral-port
			// exhaustion, not as CPU. The watchdog bounds the wait in case an
			// upstream keeps the stream open after [DONE].
			idle.Reset(250 * time.Millisecond)
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 16<<10))
		case clientGone:
			// The client hung up. rs.finish cancels the context, which closes
			// the upstream request: no reason to keep paying for tokens
			// nobody will read.
			uspan.AddEvent("client_disconnected")
			rs.status = 499
		default:
			// The upstream ended without [DONE]: it broke mid-stream. Too late
			// to fail over (the client already has half an answer), so say so
			// in-band and charge the breaker.
			res.Breaker.Fail()
			uspan.SetStatus(codes.Error, "upstream stream interrupted")
			b, _ := json.Marshal(oai.ErrorBody{Error: oai.ErrorDetail{
				Message: "The upstream stream was interrupted.", Type: "server_error", Code: "upstream_stream_interrupted"}})
			emit(b)
			rs.status = fiber.StatusBadGateway
		}
	})
	return nil
}

// streamState is the per-response state of the chunk transformer.
type streamState struct {
	rs      *reqState
	filters map[int]*guard.StreamFilter // one per choice index
	lastID  json.RawMessage
	model   json.RawMessage
}

func (st *streamState) filter(index int) *guard.StreamFilter {
	f, ok := st.filters[index]
	if !ok {
		f = st.rs.filterFor()
		st.filters[index] = f
	}
	return f
}

func (st *streamState) leaked() bool {
	for _, f := range st.filters {
		if f.Leaked {
			return true
		}
	}
	return false
}

func (st *streamState) masked() int {
	n := 0
	for _, f := range st.filters {
		n += f.Masked
	}
	return n
}

// transform rewrites one chat.completion.chunk. It returns nil when the chunk
// has nothing left to say (its text is being held back and it carried nothing
// else), so the client is not sent empty deltas.
func (st *streamState) transform(data []byte) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if id, ok := doc["id"]; ok {
		st.lastID = id
	}
	if m, ok := doc["model"]; ok {
		st.model = m
	}
	st.rs.readUsage(doc["usage"])

	var choices []map[string]json.RawMessage
	if raw, ok := doc["choices"]; ok {
		if err := json.Unmarshal(raw, &choices); err != nil {
			return nil, err
		}
	}
	keep := len(choices) == 0 // e.g. the usage-only final chunk
	for i, ch := range choices {
		index := 0
		_ = json.Unmarshal(ch["index"], &index)
		var delta map[string]json.RawMessage
		_ = json.Unmarshal(ch["delta"], &delta)

		var content string
		hasContent := json.Unmarshal(delta["content"], &content) == nil
		finished := len(ch["finish_reason"]) > 0 && !bytes.Equal(ch["finish_reason"], []byte("null"))

		f := st.filter(index)
		var client, rec string
		if hasContent && content != "" {
			client, rec = f.Write(content)
		}
		if finished {
			c2, r2 := f.Flush()
			client, rec = client+c2, rec+r2
		}
		if index == 0 {
			st.rs.record(rec)
		}

		if delta == nil {
			delta = map[string]json.RawMessage{}
		}
		if hasContent || client != "" {
			delta["content"], _ = json.Marshal(client)
		}
		choices[i]["delta"], _ = json.Marshal(delta)

		// Worth sending if it has text, ends the choice, or carries anything
		// besides content (role, tool_calls, refusal).
		others := len(delta)
		if _, ok := delta["content"]; ok {
			others--
		}
		if client != "" || finished || others > 0 {
			keep = true
		}
	}
	if !keep {
		return nil, nil
	}
	if choices != nil {
		doc["choices"], _ = json.Marshal(choices)
	}
	return json.Marshal(doc)
}

// flushAll releases text still held when the stream ends without a
// finish_reason chunk, as one synthetic chunk.
func (st *streamState) flushAll() []byte {
	type choice struct {
		Index        int               `json:"index"`
		Delta        map[string]string `json:"delta"`
		FinishReason *string           `json:"finish_reason"`
	}
	var choices []choice
	for index, f := range st.filters {
		client, rec := f.Flush()
		if client == "" {
			continue
		}
		if index == 0 {
			st.rs.record(rec)
		}
		choices = append(choices, choice{Index: index, Delta: map[string]string{"content": client}})
	}
	if len(choices) == 0 {
		return nil
	}
	id, model := st.lastID, st.model
	if id == nil {
		id = json.RawMessage(`""`)
	}
	if model == nil {
		model = json.RawMessage(`""`)
	}
	cb, _ := json.Marshal(choices)
	return []byte(fmt.Sprintf(`{"id":%s,"object":"chat.completion.chunk","model":%s,"choices":%s}`, id, model, cb))
}
