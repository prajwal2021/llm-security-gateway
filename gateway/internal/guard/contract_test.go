package guard

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

// Contract test, consumer side of the detector API.
//
// scan_request.golden.json is what this gateway sends; the detector's test
// suite validates it against its request schema. scan_response.golden.json is
// what the detector returns (written by the detector's tests from its real
// response model); here it is decoded with the gateway's types and every field
// the gateway relies on is asserted. See docs/contracts/README.md.
const (
	goldenScanRequest  = "../../../docs/contracts/scan_request.golden.json"
	goldenScanResponse = "../../../docs/contracts/scan_response.golden.json"
)

func TestScanRequestMatchesGolden(t *testing.T) {
	req := &ScanRequest{
		RequestID: "0193c3a2-7b1e-7c3a-9d2f-1a2b3c4d5e6f", TenantID: "acme", Direction: "input",
		Checks: []string{"injection", "jailbreak", "pii"},
		Segments: []Segment{
			{ID: "m1.0", Role: "user", Text: "naïve 😀 mail bob@example.com now"},
			{ID: "m2.0", Role: "tool", Text: "tool output"},
		},
		PII: PIIOptions{Entities: nil, Language: "en", MinScore: 0.5},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(goldenScanRequest, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenScanRequest)
	if err != nil {
		t.Fatalf("%v (generate it with UPDATE_GOLDEN=1)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("the scan request wire format changed.\n got: %s\nwant: %s", buf.Bytes(), want)
	}
}

func TestGoldenScanResponseDecodes(t *testing.T) {
	raw, err := os.ReadFile(goldenScanResponse)
	if err != nil {
		t.Skip("detector has not published scan_response.golden.json yet")
	}
	var resp ScanResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) == 0 {
		t.Fatal("no results")
	}
	r := resp.Results[0]
	if r.ID == "" || r.Injection == nil || r.Jailbreak == nil || r.PII == nil {
		t.Fatalf("a field the gateway depends on is missing or renamed: %+v", r)
	}
	if r.Injection.Score < 0 || r.Injection.Score > 1 || r.Jailbreak.Score < 0 || r.Jailbreak.Score > 1 {
		t.Fatalf("scores out of range: %+v %+v", r.Injection, r.Jailbreak)
	}
	for _, e := range r.PII.Entities {
		if e.Type == "" || e.End <= e.Start || e.Start < 0 {
			t.Fatalf("bad PII span: %+v", e)
		}
	}
}
