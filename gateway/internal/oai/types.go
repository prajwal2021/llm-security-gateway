// Package oai models the subset of the OpenAI chat-completions wire format the
// gateway has to understand.
//
// The gateway is a proxy, so the rule is: touch only what you must. Requests
// are decoded into raw field maps and re-encoded with just `model` and message
// text replaced. A field the gateway has never heard of (a new sampling
// parameter, a vendor extension) passes through untouched instead of being
// silently dropped by a struct that does not list it.
package oai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ChatRequest is a parsed chat-completions request.
type ChatRequest struct {
	fields   map[string]json.RawMessage
	Model    string
	Stream   bool
	User     string
	Messages []Message
}

// Message is one chat message. Content may be a plain string or an array of
// typed parts; only text parts are visible to the guards.
type Message struct {
	fields map[string]json.RawMessage
	Role   string

	isString bool
	str      string
	parts    []map[string]json.RawMessage // set when content is an array
	textIdx  []int                        // indexes into parts that are text parts
}

// ParseChatRequest decodes and validates a request body.
func ParseChatRequest(body []byte) (*ChatRequest, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, fmt.Errorf("body is not a JSON object: %w", err)
	}
	r := &ChatRequest{fields: fields}
	if raw, ok := fields["model"]; ok {
		if err := json.Unmarshal(raw, &r.Model); err != nil {
			return nil, errors.New("`model` must be a string")
		}
	}
	if r.Model == "" {
		return nil, errors.New("`model` is required")
	}
	if raw, ok := fields["stream"]; ok {
		if err := json.Unmarshal(raw, &r.Stream); err != nil {
			return nil, errors.New("`stream` must be a boolean")
		}
	}
	if raw, ok := fields["user"]; ok {
		_ = json.Unmarshal(raw, &r.User) // optional; a non-string is ignored
	}
	rawMsgs, ok := fields["messages"]
	if !ok {
		return nil, errors.New("`messages` is required")
	}
	var msgs []json.RawMessage
	if err := json.Unmarshal(rawMsgs, &msgs); err != nil {
		return nil, errors.New("`messages` must be an array")
	}
	if len(msgs) == 0 {
		return nil, errors.New("`messages` must not be empty")
	}
	r.Messages = make([]Message, len(msgs))
	for i, raw := range msgs {
		if err := r.Messages[i].unmarshal(raw); err != nil {
			return nil, fmt.Errorf("messages[%d]: %w", i, err)
		}
	}
	return r, nil
}

func (m *Message) unmarshal(raw json.RawMessage) error {
	if err := json.Unmarshal(raw, &m.fields); err != nil {
		return errors.New("must be an object")
	}
	if err := json.Unmarshal(m.fields["role"], &m.Role); err != nil || m.Role == "" {
		return errors.New("`role` is required")
	}
	content, ok := m.fields["content"]
	if !ok || bytes.Equal(bytes.TrimSpace(content), []byte("null")) {
		return nil // e.g. an assistant message that only carries tool_calls
	}
	if err := json.Unmarshal(content, &m.str); err == nil {
		m.isString = true
		return nil
	}
	if err := json.Unmarshal(content, &m.parts); err != nil {
		return errors.New("`content` must be a string or an array of parts")
	}
	for i, p := range m.parts {
		// Any part that carries a string under "text" is treated as text,
		// whatever its declared type. Keying on type == "text" alone would
		// leave a hole: a part labelled "input_text" (the Responses API
		// spelling) or any type the gateway has not heard of would skip the
		// guards and still be read by an upstream that understands it. The
		// rule for a security proxy is to inspect what could be text, not
		// only what announces itself as text.
		raw, ok := p["text"]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			var typ string
			_ = json.Unmarshal(p["type"], &typ)
			if typ == "text" {
				return fmt.Errorf("content[%d].text must be a string", i)
			}
			continue // a non-string "text" on some other part type is not prose
		}
		m.textIdx = append(m.textIdx, i)
	}
	return nil
}

// Texts returns the text pieces of the message in order. Non-text parts
// (images, audio) are not represented.
func (m *Message) Texts() []string {
	if m.isString {
		return []string{m.str}
	}
	out := make([]string, 0, len(m.textIdx))
	for _, i := range m.textIdx {
		var s string
		_ = json.Unmarshal(m.parts[i]["text"], &s)
		out = append(out, s)
	}
	return out
}

// Text returns all text pieces joined by newlines.
func (m *Message) Text() string { return strings.Join(m.Texts(), "\n") }

// SetTexts replaces the text pieces. len(texts) must equal len(m.Texts()).
func (m *Message) SetTexts(texts []string) {
	if m.isString {
		if len(texts) == 1 {
			m.str = texts[0]
		}
		return
	}
	if len(texts) != len(m.textIdx) {
		return
	}
	for n, i := range m.textIdx {
		b, _ := json.Marshal(texts[n])
		m.parts[i]["text"] = b
	}
}

// MarshalJSON re-encodes the message with the current text and every other
// field exactly as it was received.
func (m Message) MarshalJSON() ([]byte, error) {
	out := make(map[string]json.RawMessage, len(m.fields))
	for k, v := range m.fields {
		out[k] = v
	}
	switch {
	case m.isString:
		b, err := marshalNoEscape(m.str)
		if err != nil {
			return nil, err
		}
		out["content"] = b
	case m.parts != nil:
		b, err := marshalNoEscape(m.parts)
		if err != nil {
			return nil, err
		}
		out["content"] = b
	}
	return marshalNoEscape(out)
}

// Marshal re-encodes the request for an upstream, substituting the model name.
func (r *ChatRequest) Marshal(model string) ([]byte, error) {
	out := make(map[string]json.RawMessage, len(r.fields))
	for k, v := range r.fields {
		out[k] = v
	}
	mb, _ := json.Marshal(model)
	out["model"] = mb
	msgs, err := marshalNoEscape(r.Messages)
	if err != nil {
		return nil, err
	}
	out["messages"] = msgs
	return marshalNoEscape(out)
}

// Field returns a raw top-level field, for adapters that translate the request
// into another vendor's format.
func (r *ChatRequest) Field(name string) (json.RawMessage, bool) {
	v, ok := r.fields[name]
	return v, ok
}

// LastUserText returns the text of the most recent user message.
func (r *ChatRequest) LastUserText() string {
	for i := len(r.Messages) - 1; i >= 0; i-- {
		if r.Messages[i].Role == "user" {
			return r.Messages[i].Text()
		}
	}
	return ""
}

// marshalNoEscape is json.Marshal without HTML escaping. The default encoder
// rewrites <, > and & as \u003c etc., which is valid JSON but would change the
// bytes of every prompt that contains code or markup.
func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// ErrorBody is the OpenAI error envelope. Clients built on OpenAI SDKs parse
// this shape, so gateway-generated errors use it too.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the inner error object.
type ErrorDetail struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code,omitempty"`
	Param   string `json:"param,omitempty"`
}

// Usage is the token accounting block.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens,omitempty"`
}
