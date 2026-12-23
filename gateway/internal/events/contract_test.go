package events

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/llm-security-gateway/gateway/internal/provider"
)

// Contract test, producer side.
//
// The gateway (Go) produces interaction events; the workers (Python) consume
// them. The two never share a type definition, so nothing at compile time
// stops them drifting apart. This test pins the producer's exact wire format
// to a golden file; workers/tests/test_contract_golden.py parses the SAME
// file with the consumer's model. A change to the event on either side fails
// a test on that side until the golden file, and therefore the other side,
// is brought along.
//
// Regenerate deliberately with: UPDATE_GOLDEN=1 go test ./internal/events/
const goldenEvent = "../../../docs/contracts/interaction_event.golden.json"

func fullEvent() *Interaction {
	return &Interaction{
		SchemaVersion: 1,
		EventID:       "0193c3a2-7b1e-7c3a-9d2f-1a2b3c4d5e6f",
		RequestID:     "0193c3a2-7b1e-7c3a-9d2f-1a2b3c4d5e6f",
		TenantID:      "acme",
		SessionID:     "sess-42",
		Timestamp:     time.Date(2026, 12, 22, 18, 4, 5, 123456789, time.UTC),
		Model:         "gpt-4o-mini",
		Provider:      "mock-secondary",
		Stream:        true,
		Decision:      "redact",
		BlockReason:   "",
		StatusCode:    200,
		Detections: Detections{
			InjectionScore: 0.0123, JailbreakScore: 0.4567,
			PIIEntities: map[string]int{"EMAIL_ADDRESS": 1, "PERSON": 2},
			Heuristics:  []string{"role_override"}, SecretsMasked: 1,
			SessionState: "degraded", DetectorError: false, PromptLeak: true,
		},
		Prompt:    "mail [[EMAIL_ADDRESS_1]] about <b>launch</b> & café ☕",
		Context:   []string{"You are terse.", "tool output"},
		Response:  "Sent to [[EMAIL_ADDRESS_1]]. [[REDACTED:aws_access_key_id]]",
		Usage:     Usage{PromptTokens: 12, CompletionTokens: 40},
		LatencyMS: Latency{Total: 512.34, Guard: 14.2, UpstreamTTFB: 180.05, UpstreamTotal: 490.1},
		Attempts: []provider.Attempt{
			{Provider: "mock-primary", Outcome: provider.OutcomeBreakerOpen},
			{Provider: "mock-secondary", Outcome: provider.OutcomeOK, Status: 200},
		},
		Shadow: &Shadow{Decision: "block", Reason: "jailbreak", PolicyVersion: "9f2c1a7b3d4e"},
	}
}

func TestInteractionEventMatchesGolden(t *testing.T) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(fullEvent()); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(goldenEvent, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenEvent)
	if err != nil {
		t.Fatalf("%v (generate it with UPDATE_GOLDEN=1)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("the event wire format changed.\nIf intended: UPDATE_GOLDEN=1 go test ./internal/events/ and then run the workers' contract test.\n got: %s\nwant: %s", buf.Bytes(), want)
	}
}

// The golden file must also decode back into the same value: nothing the
// producer writes is ambiguous or lossy.
func TestGoldenEventRoundTrips(t *testing.T) {
	raw, err := os.ReadFile(goldenEvent)
	if err != nil {
		t.Skip("golden file not generated yet")
	}
	var got Interaction
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(fullEvent())
	if !bytes.Equal(a, b) {
		t.Fatalf("round trip differs:\n%s\n%s", a, b)
	}
}
