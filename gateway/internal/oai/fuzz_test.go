package oai

import (
	"encoding/json"
	"reflect"
	"testing"
)

// FuzzParseChatRequest: no input makes the parser panic, and anything it
// accepts re-encodes to a semantically identical document. The gateway parses
// attacker-controlled bytes on every request, so "cannot crash" is a
// security property here, not a nicety.
func FuzzParseChatRequest(f *testing.F) {
	f.Add([]byte(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	f.Add([]byte(`{"model":"m","stream":true,"messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"image_url","image_url":{"url":"u"}}]}]}`))
	f.Add([]byte(`{"model":"m","messages":[{"role":"assistant","content":null,"tool_calls":[]}],"x":{"y":[1,2.5,null]}}`))
	f.Add([]byte(`{"model":"m","messages":[{"role":"user","content":[{"type":"text"}]}]}`))
	f.Add([]byte(`[]`))

	f.Fuzz(func(t *testing.T, body []byte) {
		req, err := ParseChatRequest(body)
		if err != nil {
			return
		}
		for i := range req.Messages {
			texts := req.Messages[i].Texts()
			req.Messages[i].SetTexts(texts) // a no-op rewrite must not change anything
		}
		out, err := req.Marshal(req.Model)
		if err != nil {
			t.Fatalf("accepted but could not re-encode: %v", err)
		}
		var a, b any
		if json.Unmarshal(body, &a) != nil || json.Unmarshal(out, &b) != nil {
			t.Fatalf("round trip produced invalid JSON: %s", out)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("round trip changed the request\n in: %s\nout: %s", body, out)
		}
	})
}
