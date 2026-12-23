package oai

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The proxy's contract: a request that is parsed and re-encoded without
// modification is semantically identical to what the client sent, including
// fields this code has never heard of.
func TestRoundTripPreservesEverything(t *testing.T) {
	in := `{
		"model": "gpt-4o",
		"stream": true,
		"temperature": 0.7,
		"response_format": {"type": "json_schema", "json_schema": {"name": "x", "strict": true}},
		"tools": [{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}],
		"some_future_param": {"nested": [1, 2.5, "three", null]},
		"messages": [
			{"role": "system", "content": "You are <b>terse</b> & exact."},
			{"role": "user", "name": "bob", "content": [
				{"type": "text", "text": "what is this?"},
				{"type": "image_url", "image_url": {"url": "https://x/y.png", "detail": "high"}}]},
			{"role": "assistant", "content": null, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
			{"role": "tool", "tool_call_id": "c1", "content": "42"}
		]
	}`
	req, err := ParseChatRequest([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	out, err := req.Marshal("gpt-4o")
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if err := json.Unmarshal([]byte(in), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("round trip changed the request:\n in: %s\nout: %s", in, out)
	}
	if strings.Contains(string(out), `\u003c`) {
		t.Fatal("HTML escaping rewrote prompt bytes")
	}
}

func TestTextAccessAndReplacement(t *testing.T) {
	req, err := ParseChatRequest([]byte(`{"model":"m","messages":[
		{"role":"user","content":"plain"},
		{"role":"user","content":[{"type":"text","text":"a"},{"type":"image_url","image_url":{"url":"u"}},{"type":"text","text":"b"}]},
		{"role":"assistant","content":null}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := req.Messages[1].Texts(); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("texts %v", got)
	}
	if len(req.Messages[2].Texts()) != 0 {
		t.Fatal("null content has no text")
	}
	req.Messages[0].SetTexts([]string{"PLAIN"})
	req.Messages[1].SetTexts([]string{"A", "B"})
	req.Messages[1].SetTexts([]string{"wrong arity is ignored"})
	out, _ := req.Marshal("m2")
	s := string(out)
	for _, want := range []string{`"content":"PLAIN"`, `"text":"A"`, `"text":"B"`, `"image_url":{"url":"u"}`, `"model":"m2"`, `"content":null`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	if req.LastUserText() != "A\nB" {
		t.Fatalf("LastUserText = %q", req.LastUserText())
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	for name, body := range map[string]string{
		"array":           `[]`,
		"model not str":   `{"model":1,"messages":[{"role":"user","content":"x"}]}`,
		"empty messages":  `{"model":"m","messages":[]}`,
		"message no role": `{"model":"m","messages":[{"content":"x"}]}`,
		"content number":  `{"model":"m","messages":[{"role":"user","content":1}]}`,
		"text not string": `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":1}]}]}`,
		"stream not bool": `{"model":"m","stream":"yes","messages":[{"role":"user","content":"x"}]}`,
	} {
		if _, err := ParseChatRequest([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// --- tests added from mutation testing -----------------------------------

func TestLastUserTextAndRoleEdges(t *testing.T) {
	// The only user message is the first one.
	r, err := ParseChatRequest([]byte(`{"model":"m","messages":[{"role":"user","content":"first"},{"role":"assistant","content":"a"}]}`))
	if err != nil || r.LastUserText() != "first" {
		t.Fatalf("user message at index 0: %q %v", r.LastUserText(), err)
	}
	// No user message at all.
	r, _ = ParseChatRequest([]byte(`{"model":"m","messages":[{"role":"system","content":"s"}]}`))
	if r.LastUserText() != "" {
		t.Fatalf("no user message: %q", r.LastUserText())
	}
	for name, body := range map[string]string{
		"empty role":      `{"model":"m","messages":[{"role":"","content":"x"}]}`,
		"role not string": `{"model":"m","messages":[{"role":7,"content":"x"}]}`,
		"empty model":     `{"model":"","messages":[{"role":"user","content":"x"}]}`,
	} {
		if _, err := ParseChatRequest([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
