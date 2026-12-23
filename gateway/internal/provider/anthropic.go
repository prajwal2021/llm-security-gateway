package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/llm-security-gateway/gateway/internal/oai"
)

// anthropic adapts the Anthropic Messages API to the OpenAI chat format in
// both directions, including the streaming event protocol.
//
// Scope: text conversations. Tool-call translation is not implemented; a
// `tool` message is forwarded as user-role text so its content is still
// visible to the model, and that limitation is documented in the README.
type anthropic struct{ base }

const anthropicVersion = "2023-06-01"

type anthMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthRequest struct {
	Model         string        `json:"model"`
	System        string        `json:"system,omitempty"`
	Messages      []anthMessage `json:"messages"`
	MaxTokens     int           `json:"max_tokens"`
	Stream        bool          `json:"stream,omitempty"`
	Temperature   *float64      `json:"temperature,omitempty"`
	TopP          *float64      `json:"top_p,omitempty"`
	StopSequences []string      `json:"stop_sequences,omitempty"`
}

func (p *anthropic) translate(req *oai.ChatRequest) *anthRequest {
	out := &anthRequest{Model: p.model(req.Model), Stream: req.Stream, MaxTokens: 1024}
	var system []string
	for i := range req.Messages {
		m := &req.Messages[i]
		text := m.Text()
		switch m.Role {
		case "system", "developer":
			system = append(system, text)
			continue
		case "assistant":
			out.Messages = appendMerged(out.Messages, "assistant", text)
		default: // user, tool
			out.Messages = appendMerged(out.Messages, "user", text)
		}
	}
	out.System = strings.Join(system, "\n\n")

	for _, name := range []string{"max_completion_tokens", "max_tokens"} {
		if raw, ok := req.Field(name); ok {
			var n int
			if json.Unmarshal(raw, &n) == nil && n > 0 {
				out.MaxTokens = n
				break
			}
		}
	}
	if raw, ok := req.Field("temperature"); ok {
		var f float64
		if json.Unmarshal(raw, &f) == nil {
			out.Temperature = &f
		}
	}
	if raw, ok := req.Field("top_p"); ok {
		var f float64
		if json.Unmarshal(raw, &f) == nil {
			out.TopP = &f
		}
	}
	if raw, ok := req.Field("stop"); ok {
		var one string
		if json.Unmarshal(raw, &one) == nil && one != "" {
			out.StopSequences = []string{one}
		} else {
			_ = json.Unmarshal(raw, &out.StopSequences)
		}
	}
	return out
}

// appendMerged adds a turn, merging into the previous one when the role
// repeats: the Messages API requires strictly alternating roles, while OpenAI
// clients routinely send user+tool or two user messages in a row.
func appendMerged(msgs []anthMessage, role, text string) []anthMessage {
	if text == "" {
		return msgs
	}
	if n := len(msgs); n > 0 && msgs[n-1].Role == role {
		msgs[n-1].Content += "\n\n" + text
		return msgs
	}
	return append(msgs, anthMessage{Role: role, Content: text})
}

func (p *anthropic) Chat(ctx context.Context, req *oai.ChatRequest) (*Response, error) {
	body, err := json.Marshal(p.translate(req))
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.BaseURL+"/v1/messages", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("anthropic-version", anthropicVersion)
	hreq.Header.Set("x-api-key", p.key)

	resp, err := p.hc.Do(hreq)
	if err != nil {
		return nil, err
	}
	out := &Response{Status: resp.StatusCode, Header: http.Header{}}
	if resp.StatusCode != http.StatusOK {
		out.Body = translateAnthropicError(resp)
		out.Header.Set("Content-Type", "application/json")
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			out.Header.Set("Retry-After", ra)
		}
		return out, nil
	}
	id := "chatcmpl-" + resp.Header.Get("request-id")
	if req.Stream {
		out.Header.Set("Content-Type", "text/event-stream")
		pr, pw := io.Pipe()
		go func() {
			defer resp.Body.Close()
			pw.CloseWithError(translateAnthropicStream(resp.Body, pw, id, req.Model))
		}()
		out.Body = pr
		return out, nil
	}
	defer resp.Body.Close()
	translated, err := translateAnthropicMessage(resp.Body, id, req.Model)
	if err != nil {
		return nil, fmt.Errorf("anthropic: %w", err)
	}
	out.Header.Set("Content-Type", "application/json")
	out.Body = io.NopCloser(bytes.NewReader(translated))
	return out, nil
}

func translateAnthropicError(resp *http.Response) io.ReadCloser {
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var ae struct {
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	msg, typ := string(raw), "upstream_error"
	if json.Unmarshal(raw, &ae) == nil && ae.Error.Message != "" {
		msg, typ = ae.Error.Message, ae.Error.Type
	}
	b, _ := json.Marshal(oai.ErrorBody{Error: oai.ErrorDetail{Message: msg, Type: typ}})
	return io.NopCloser(bytes.NewReader(b))
}

func finishReason(stop string) string {
	switch stop {
	case "max_tokens":
		return "length"
	case "tool_use":
		return "tool_calls"
	default: // end_turn, stop_sequence
		return "stop"
	}
}

type chunkChoice struct {
	Index        int            `json:"index"`
	Delta        map[string]any `json:"delta"`
	FinishReason *string        `json:"finish_reason"`
}

type chunk struct {
	ID      string        `json:"id"`
	Object  string        `json:"object"`
	Created int64         `json:"created"`
	Model   string        `json:"model"`
	Choices []chunkChoice `json:"choices"`
	Usage   *oai.Usage    `json:"usage,omitempty"`
}

// translateAnthropicStream converts Anthropic SSE events into OpenAI chunks.
//
//	message_start        -> first chunk with delta.role (and remembers input tokens)
//	content_block_delta  -> chunk with delta.content
//	message_delta        -> final chunk with finish_reason and usage
//	message_stop         -> data: [DONE]
//	error                -> returned as an error, which aborts the pipe
func translateAnthropicStream(in io.Reader, out io.Writer, id, model string) error {
	created := time.Now().Unix()
	emit := func(c chunk) error {
		c.ID, c.Object, c.Created, c.Model = id, "chat.completion.chunk", created, model
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "data: %s\n\n", b)
		return err
	}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var inputTokens int
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue // `event:` lines repeat the type that is also in the JSON
		}
		var ev struct {
			Type    string `json:"type"`
			Message struct {
				Usage struct {
					InputTokens int `json:"input_tokens"`
				} `json:"usage"`
			} `json:"message"`
			Delta struct {
				Type       string `json:"type"`
				Text       string `json:"text"`
				StopReason string `json:"stop_reason"`
			} `json:"delta"`
			Usage struct {
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(line[len("data:"):]), &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "message_start":
			inputTokens = ev.Message.Usage.InputTokens
			if err := emit(chunk{Choices: []chunkChoice{{Delta: map[string]any{"role": "assistant", "content": ""}}}}); err != nil {
				return err
			}
		case "content_block_delta":
			if ev.Delta.Type != "text_delta" || ev.Delta.Text == "" {
				continue
			}
			if err := emit(chunk{Choices: []chunkChoice{{Delta: map[string]any{"content": ev.Delta.Text}}}}); err != nil {
				return err
			}
		case "message_delta":
			fr := finishReason(ev.Delta.StopReason)
			c := chunk{
				Choices: []chunkChoice{{Delta: map[string]any{}, FinishReason: &fr}},
				Usage: &oai.Usage{
					PromptTokens:     inputTokens,
					CompletionTokens: ev.Usage.OutputTokens,
					TotalTokens:      inputTokens + ev.Usage.OutputTokens,
				},
			}
			if err := emit(c); err != nil {
				return err
			}
		case "message_stop":
			_, err := io.WriteString(out, "data: [DONE]\n\n")
			return err
		case "error":
			return fmt.Errorf("anthropic stream error: %s: %s", ev.Error.Type, ev.Error.Message)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF // the stream ended without message_stop
}

func translateAnthropicMessage(in io.Reader, id, model string) ([]byte, error) {
	var msg struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(io.LimitReader(in, 16<<20)).Decode(&msg); err != nil {
		return nil, err
	}
	var text strings.Builder
	for _, c := range msg.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}
	return json.Marshal(map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   model,
		"choices": []map[string]any{{
			"index":         0,
			"message":       map[string]any{"role": "assistant", "content": text.String()},
			"finish_reason": finishReason(msg.StopReason),
		}},
		"usage": oai.Usage{
			PromptTokens:     msg.Usage.InputTokens,
			CompletionTokens: msg.Usage.OutputTokens,
			TotalTokens:      msg.Usage.InputTokens + msg.Usage.OutputTokens,
		},
	})
}
