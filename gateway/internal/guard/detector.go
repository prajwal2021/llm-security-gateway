// Package guard turns detector scores into policy decisions and applies the
// request- and response-side transformations (PII redaction, rehydration,
// secret masking).
package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
)

// Segment is one piece of text to scan.
type Segment struct {
	ID   string `json:"id"`
	Role string `json:"role"`
	Text string `json:"text"`
}

// PIIOptions narrows the PII check.
type PIIOptions struct {
	Entities []string `json:"entities"`
	Language string   `json:"language"`
	MinScore float64  `json:"min_score"`
}

// ScanRequest is the body of POST /v1/scan. See docs/CONTRACTS.md.
type ScanRequest struct {
	RequestID string     `json:"request_id"`
	TenantID  string     `json:"tenant_id"`
	Direction string     `json:"direction"`
	Checks    []string   `json:"checks"`
	Segments  []Segment  `json:"segments"`
	PII       PIIOptions `json:"pii"`
}

// ScoreResult is a score-based check result.
type ScoreResult struct {
	Score    float64 `json:"score"`
	TopLabel string  `json:"top_label,omitempty"`
	Skipped  bool    `json:"skipped,omitempty"`
}

// PIIResult lists detected spans.
type PIIResult struct {
	Entities []Entity `json:"entities"`
}

// SegmentResult is the detector's verdict on one segment. A nil pointer means
// the check was not requested.
type SegmentResult struct {
	ID         string       `json:"id"`
	Injection  *ScoreResult `json:"injection"`
	Jailbreak  *ScoreResult `json:"jailbreak"`
	PII        *PIIResult   `json:"pii"`
	Heuristics []string     `json:"heuristics"`
}

// ScanResponse is the detector's reply.
type ScanResponse struct {
	RequestID string             `json:"request_id"`
	Results   []SegmentResult    `json:"results"`
	TimingsMS map[string]float64 `json:"timings_ms"`
}

// Scanner is what the request path needs from a detector.
type Scanner interface {
	Scan(ctx context.Context, req *ScanRequest) (*ScanResponse, error)
}

// Client calls the detector service over HTTP/1.1 keep-alive.
type Client struct {
	url     string
	timeout time.Duration
	hc      *http.Client
}

// NewClient builds a detector client. timeout is the whole-call deadline: the
// detector sits in front of every request, so its worst case is the gateway's
// worst case and has to be bounded.
func NewClient(baseURL string, timeout time.Duration) *Client {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 256, // default is 2, which would open a new connection for almost every scan under load
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{url: baseURL + "/v1/scan", timeout: timeout, hc: &http.Client{Transport: tr}}
}

// Scan implements Scanner.
func (c *Client) Scan(ctx context.Context, req *ScanRequest) (*ScanResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(hreq.Header))

	resp, err := c.hc.Do(hreq)
	if err != nil {
		return nil, fmt.Errorf("detector: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("detector: status %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	}
	var out ScanResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("detector: decode: %w", err)
	}
	if len(out.Results) != len(req.Segments) {
		return nil, fmt.Errorf("detector: %d results for %d segments", len(out.Results), len(req.Segments))
	}
	return &out, nil
}
