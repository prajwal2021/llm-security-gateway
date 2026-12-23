// Package events publishes one interaction event per request to Kafka.
//
// Everything expensive (toxicity, groundedness, relevance, session drift)
// happens downstream of this topic. The gateway's only obligation is to hand
// the event off without ever making a request wait for it.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"go.opentelemetry.io/otel"

	"github.com/llm-security-gateway/gateway/internal/provider"
	"github.com/llm-security-gateway/gateway/internal/telemetry"
)

// MaxText is the per-field truncation limit, in bytes.
const MaxText = 16000

// Detections is the synchronous guard's findings.
type Detections struct {
	InjectionScore float64        `json:"injection_score"`
	JailbreakScore float64        `json:"jailbreak_score"`
	PIIEntities    map[string]int `json:"pii_entities"`
	Heuristics     []string       `json:"heuristics"`
	SecretsMasked  int            `json:"secrets_masked"`
	SessionState   string         `json:"session_state"`
	DetectorError  bool           `json:"detector_error"`
	PromptLeak     bool           `json:"prompt_leak"`
}

// Shadow is what the tenant's candidate policy would have decided.
type Shadow struct {
	Decision      string `json:"decision"`
	Reason        string `json:"reason,omitempty"`
	PolicyVersion string `json:"policy_version"`
}

// Usage is token accounting as reported by the upstream.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

// Latency is the request's timing breakdown in milliseconds.
type Latency struct {
	Total         float64 `json:"total"`
	Guard         float64 `json:"guard"`
	UpstreamTTFB  float64 `json:"upstream_ttfb"`
	UpstreamTotal float64 `json:"upstream_total"`
}

// Interaction is the event schema, version 1. See docs/CONTRACTS.md section 3.
type Interaction struct {
	SchemaVersion int                `json:"schema_version"`
	EventID       string             `json:"event_id"`
	RequestID     string             `json:"request_id"`
	TenantID      string             `json:"tenant_id"`
	SessionID     string             `json:"session_id"`
	Timestamp     time.Time          `json:"timestamp"`
	Model         string             `json:"model"`
	Provider      string             `json:"provider"`
	Stream        bool               `json:"stream"`
	Decision      string             `json:"decision"`
	BlockReason   string             `json:"block_reason"`
	StatusCode    int                `json:"status_code"`
	Detections    Detections         `json:"detections"`
	Prompt        string             `json:"prompt"`
	Context       []string           `json:"context"`
	Response      string             `json:"response"`
	Usage         Usage              `json:"usage"`
	LatencyMS     Latency            `json:"latency_ms"`
	Attempts      []provider.Attempt `json:"attempts"`
	Shadow        *Shadow            `json:"shadow,omitempty"`
}

// Publisher hands an event off. Publish must never block the caller.
type Publisher interface {
	Publish(ctx context.Context, ev *Interaction)
	Close(ctx context.Context) error
}

// Noop discards events (Kafka disabled).
type Noop struct{}

// Publish implements Publisher.
func (Noop) Publish(context.Context, *Interaction) {}

// Close implements Publisher.
func (Noop) Close(context.Context) error { return nil }

// Kafka publishes to a topic with the tenant id as the partition key.
type Kafka struct {
	client *kgo.Client
	topic  string
	log    *slog.Logger
}

// NewKafka builds the producer.
//
// Durability: the client is idempotent and waits for all in-sync replicas, so
// a broker failover neither loses nor duplicates an acknowledged record.
//
// Latency isolation: records are buffered in memory and sent by background
// goroutines in batches (5 ms linger). The buffer is bounded. When it is
// full, because Kafka is down or slow, new events are dropped and counted.
// Losing analytics for a while is recoverable; stalling every LLM request
// behind a message broker is not. The security decision itself is not lost in
// that case: it is recorded separately in the Postgres audit chain.
func NewKafka(brokers []string, topic string, log *slog.Logger) (*Kafka, error) {
	cl, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.DefaultProduceTopic(topic),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ProducerLinger(5*time.Millisecond),
		kgo.ProducerBatchCompression(kgo.ZstdCompression(), kgo.SnappyCompression()),
		kgo.MaxBufferedRecords(20000),
		kgo.RecordDeliveryTimeout(30*time.Second),
		// Keyed records use murmur2 like the Java client, so every producer in
		// any language sends a given tenant to the same partition.
		kgo.RecordPartitioner(kgo.StickyKeyPartitioner(nil)),
		kgo.ClientID("llmsec-gateway"),
	)
	if err != nil {
		return nil, err
	}
	return &Kafka{client: cl, topic: topic, log: log}, nil
}

// EnsureTopics creates the interaction topic and its dead-letter topic if they
// do not exist.
//
// The producer does not rely on broker-side auto-creation: an auto-created
// topic gets the broker's default partition count, so a typo or a
// misconfigured broker would quietly yield a one-partition topic and remove
// the per-tenant isolation the partitioning exists for. In a managed
// environment topics belong to infrastructure-as-code and this is switched
// off; it is for platforms with no init-job step.
func (k *Kafka) EnsureTopics(ctx context.Context, partitions int32) error {
	adm := kadm.NewClient(k.client)
	for topic, parts := range map[string]int32{k.topic: partitions, k.topic + ".dlq": 1} {
		// -1 replication factor: use the broker default.
		resp, err := adm.CreateTopic(ctx, parts, -1, nil, topic)
		if err != nil && !errors.Is(err, kerr.TopicAlreadyExists) {
			return fmt.Errorf("create topic %s: %w", topic, err)
		}
		if resp.Err != nil && !errors.Is(resp.Err, kerr.TopicAlreadyExists) {
			return fmt.Errorf("create topic %s: %w", topic, resp.Err)
		}
	}
	return nil
}

// Publish implements Publisher.
func (k *Kafka) Publish(ctx context.Context, ev *Interaction) {
	value, err := json.Marshal(ev)
	if err != nil {
		telemetry.Events.WithLabelValues("failed").Inc()
		return
	}
	rec := &kgo.Record{
		Key:   []byte(ev.TenantID),
		Value: value,
		Headers: []kgo.RecordHeader{
			{Key: "schema_version", Value: []byte("1")},
			{Key: "event_type", Value: []byte("interaction")},
		},
	}
	// The trace context rides in record headers so the asynchronous scorers
	// appear in the same trace as the HTTP request that caused them.
	otel.GetTextMapPropagator().Inject(ctx, headerCarrier{rec})

	// TryProduce fails immediately with ErrMaxBuffered instead of blocking.
	// The promise runs on a client goroutine, so it must not use ctx values
	// that die with the request; it only touches counters.
	k.client.TryProduce(context.WithoutCancel(ctx), rec, func(_ *kgo.Record, err error) {
		switch {
		case err == nil:
			telemetry.Events.WithLabelValues("published").Inc()
		case errors.Is(err, kgo.ErrMaxBuffered):
			telemetry.Events.WithLabelValues("dropped").Inc()
		default:
			telemetry.Events.WithLabelValues("failed").Inc()
			k.log.Warn("event publish failed", "error", err, "tenant", ev.TenantID)
		}
	})
	telemetry.EventQueueDepth.Set(float64(k.client.BufferedProduceRecords()))
}

// Ping checks broker reachability, for readiness.
func (k *Kafka) Ping(ctx context.Context) error { return k.client.Ping(ctx) }

// Close flushes buffered records, bounded by ctx, then closes the client.
func (k *Kafka) Close(ctx context.Context) error {
	err := k.client.Flush(ctx)
	k.client.Close()
	return err
}

// headerCarrier adapts Kafka record headers to the OTel propagation API.
type headerCarrier struct{ rec *kgo.Record }

func (c headerCarrier) Get(key string) string {
	for _, h := range c.rec.Headers {
		if h.Key == key {
			return string(h.Value)
		}
	}
	return ""
}

func (c headerCarrier) Set(key, value string) {
	c.rec.Headers = append(c.rec.Headers, kgo.RecordHeader{Key: key, Value: []byte(value)})
}

func (c headerCarrier) Keys() []string {
	keys := make([]string, len(c.rec.Headers))
	for i, h := range c.rec.Headers {
		keys[i] = h.Key
	}
	return keys
}

// Truncate cuts s to at most MaxText bytes without splitting a UTF-8 sequence.
func Truncate(s string) string { return TruncateTo(s, MaxText) }

// TruncateTo cuts s to at most n bytes without splitting a UTF-8 sequence.
func TruncateTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 { // step back over continuation bytes
		cut--
	}
	return s[:cut]
}
