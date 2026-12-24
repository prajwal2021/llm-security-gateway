package guard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func scanReq(n int) *ScanRequest {
	r := &ScanRequest{RequestID: "r", TenantID: "t", Direction: "input", Checks: []string{"injection"}}
	for i := 0; i < n; i++ {
		r.Segments = append(r.Segments, Segment{ID: "m", Role: "user", Text: "x"})
	}
	return r
}

func TestClientSendsContractAndPropagatesTrace(t *testing.T) {
	otel.SetTextMapPropagator(propagation.TraceContext{})
	var got ScanRequest
	var traceparent, path, ctype string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ctype, traceparent = r.URL.Path, r.Header.Get("Content-Type"), r.Header.Get("traceparent")
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"request_id":"r","results":[{"id":"m","injection":{"score":0.91},"pii":{"entities":[{"type":"EMAIL_ADDRESS","start":1,"end":4,"score":1}]},"heuristics":["h"],"a_field_added_later":true}],"timings_ms":{"total":3.2}}`))
	}))
	defer srv.Close()

	tp := sdktrace.NewTracerProvider()
	ctx, span := tp.Tracer("t").Start(context.Background(), "parent")
	defer span.End()

	resp, err := NewClient(srv.URL, time.Second).Scan(ctx, scanReq(1))
	if err != nil {
		t.Fatal(err)
	}
	if path != "/v1/scan" || ctype != "application/json" || got.TenantID != "t" || len(got.Segments) != 1 {
		t.Fatalf("request: path=%s ctype=%s body=%+v", path, ctype, got)
	}
	if !strings.Contains(traceparent, span.SpanContext().TraceID().String()) {
		t.Fatalf("traceparent %q does not carry the caller's trace id", traceparent)
	}
	r := resp.Results[0]
	if r.Injection.Score != 0.91 || r.Jailbreak != nil || len(r.PII.Entities) != 1 || r.Heuristics[0] != "h" {
		t.Fatalf("response: %+v", r)
	}
}

// Anything other than a well-formed 200 is an error, so that the policy's
// fail-closed / fail-open rule decides, never a half-parsed response.
func TestClientTreatsEveryFailureAsAnError(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"503 not ready": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"error":{"type":"not_ready"}}`))
		},
		"422 validation":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(422) },
		"200 not json":    func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`<html>`)) },
		"result mismatch": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"results":[{"id":"m"}]}`)) },
		// The body is drained first: Go's server only notices that a client
		// has gone away once it is no longer waiting to read the request.
		"slow": func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		},
	}
	for name, h := range cases {
		srv := httptest.NewServer(h)
		start := time.Now()
		_, err := NewClient(srv.URL, 150*time.Millisecond).Scan(context.Background(), scanReq(2))
		srv.Close()
		if err == nil {
			t.Errorf("%s: no error", name)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: took %s, the deadline was 150ms", name, d)
		}
	}
	if _, err := NewClient("http://127.0.0.1:1", 200*time.Millisecond).Scan(context.Background(), scanReq(1)); err == nil {
		t.Error("connection refused: no error")
	}
}

func TestClientSendsItsRemainingBudget(t *testing.T) {
	var header string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Get(DeadlineHeader)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(`{"request_id":"r","results":[{"id":"m","injection":{"score":0.1}}]}`))
	}))
	defer srv.Close()

	// The client's own timeout is the budget when the caller has none.
	if _, err := NewClient(srv.URL, 800*time.Millisecond).Scan(context.Background(), scanReq(1)); err != nil {
		t.Fatal(err)
	}
	ms, err := strconv.Atoi(header)
	if err != nil || ms <= 0 || ms > 800 {
		t.Fatalf("deadline header = %q, want a value in (0, 800]", header)
	}

	// A caller with less time left wins: the detector must not work past it.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := NewClient(srv.URL, 800*time.Millisecond).Scan(ctx, scanReq(1)); err != nil {
		t.Fatal(err)
	}
	if ms, _ := strconv.Atoi(header); ms <= 0 || ms > 200 {
		t.Fatalf("deadline header = %q, want a value in (0, 200]", header)
	}
}
