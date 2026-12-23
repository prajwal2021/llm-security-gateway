package events

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/twmb/franz-go/pkg/kgo"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/llm-security-gateway/gateway/internal/telemetry"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// The property the whole design leans on: publishing never blocks a request,
// even when Kafka is gone. No broker is needed to prove it; one that does not
// exist is exactly the case under test.
func TestPublishNeverBlocksWhenKafkaIsUnreachable(t *testing.T) {
	k, err := NewKafka([]string{"127.0.0.1:1"}, "llm.interactions", quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer k.client.Close()
	dropped := testutil.ToFloat64(telemetry.Events.WithLabelValues("dropped"))

	const n = 21000 // the producer buffers at most 20000 records
	start := time.Now()
	for i := 0; i < n; i++ {
		k.Publish(context.Background(), &Interaction{TenantID: "acme", EventID: fmt.Sprint(i)})
	}
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Fatalf("publishing %d events with Kafka down took %s: the request path would have stalled", n, elapsed)
	}
	// The overflow is dropped and counted, not queued without bound.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && testutil.ToFloat64(telemetry.Events.WithLabelValues("dropped"))-dropped < 1000 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := testutil.ToFloat64(telemetry.Events.WithLabelValues("dropped")) - dropped; got != 1000 {
		t.Fatalf("dropped %v events, want exactly the 1000 over the buffer limit", got)
	}
	if testutil.ToFloat64(telemetry.EventQueueDepth) != 20000 {
		t.Fatalf("buffer depth gauge = %v, want 20000", testutil.ToFloat64(telemetry.EventQueueDepth))
	}
}

// Integration test against a real broker (LLMSEC_TEST_KAFKA_BROKERS):
// topics are created with the right partition count, records are keyed so a
// tenant's events stay in order on one partition, and the trace context
// travels in the record headers.
func TestKafkaPublishIntegration(t *testing.T) {
	brokers := os.Getenv("LLMSEC_TEST_KAFKA_BROKERS")
	if brokers == "" {
		t.Skip("LLMSEC_TEST_KAFKA_BROKERS not set")
	}
	otel.SetTextMapPropagator(propagation.TraceContext{})
	topic := fmt.Sprintf("llmsec.test.%d", time.Now().UnixNano())
	k, err := NewKafka(strings.Split(brokers, ","), topic, quiet)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := k.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // idempotent: the second call finds the topics
		if err := k.EnsureTopics(ctx, 6); err != nil {
			t.Fatalf("EnsureTopics call %d: %v", i+1, err)
		}
	}

	tp := sdktrace.NewTracerProvider()
	tctx, span := tp.Tracer("t").Start(ctx, "request")
	tenants := []string{"acme", "globex", "initech", "umbrella"}
	const perTenant = 25
	for i := 0; i < perTenant; i++ {
		for _, tenant := range tenants {
			k.Publish(tctx, &Interaction{SchemaVersion: 1, TenantID: tenant, EventID: fmt.Sprintf("%s-%03d", tenant, i), Decision: "allow"})
		}
	}
	span.End()
	if err := k.client.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	cl, err := kgo.NewClient(kgo.SeedBrokers(strings.Split(brokers, ",")...), kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	partitionOf := map[string]int32{}
	lastSeq := map[string]string{}
	partitions := map[int32]bool{}
	got := 0
	for got < perTenant*len(tenants) {
		fetches := cl.PollFetches(ctx)
		if err := ctx.Err(); err != nil {
			t.Fatalf("consumed %d of %d: %v", got, perTenant*len(tenants), err)
		}
		fetches.EachRecord(func(r *kgo.Record) {
			got++
			var ev Interaction
			if err := json.Unmarshal(r.Value, &ev); err != nil {
				t.Fatalf("value is not an interaction event: %v", err)
			}
			tenant := string(r.Key)
			if tenant != ev.TenantID {
				t.Fatalf("key %q != tenant %q", tenant, ev.TenantID)
			}
			if p, seen := partitionOf[tenant]; seen && p != r.Partition {
				t.Fatalf("tenant %s spread over partitions %d and %d: per-tenant ordering is gone", tenant, p, r.Partition)
			}
			partitionOf[tenant] = r.Partition
			partitions[r.Partition] = true
			if ev.EventID <= lastSeq[tenant] {
				t.Fatalf("tenant %s out of order: %s after %s", tenant, ev.EventID, lastSeq[tenant])
			}
			lastSeq[tenant] = ev.EventID
			headers := map[string]string{}
			for _, h := range r.Headers {
				headers[h.Key] = string(h.Value)
			}
			if headers["schema_version"] != "1" || headers["event_type"] != "interaction" ||
				!strings.Contains(headers["traceparent"], span.SpanContext().TraceID().String()) {
				t.Fatalf("headers %v", headers)
			}
		})
	}
	md, err := cl.Request(ctx, kgoMetadataRequest(topic))
	if err == nil {
		if n := partitionCount(md, topic); n != 6 {
			t.Fatalf("topic has %d partitions, want 6", n)
		}
	}
	if err := k.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
