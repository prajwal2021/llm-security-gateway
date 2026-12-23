package telemetry

import (
	"context"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

// TracerName is the instrumentation scope for gateway spans.
const TracerName = "github.com/llm-security-gateway/gateway"

// Tracer returns the gateway tracer.
func Tracer() trace.Tracer { return otel.Tracer(TracerName) }

// InitTracing installs the global tracer provider and W3C propagator.
//
// With an empty endpoint only the propagator is installed: incoming
// traceparent headers are still forwarded to the detector, the upstream and
// Kafka, so the gateway never breaks a trace it is not itself recording.
//
// sampleRatio applies to traces that start at the gateway. A request that
// arrives already sampled stays sampled (ParentBased), otherwise half of a
// distributed trace would go missing.
func InitTracing(ctx context.Context, service, endpoint string, sampleRatio float64) (shutdown func(context.Context) error, err error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{}))
	if endpoint == "" {
		return func(context.Context) error { return nil }, nil
	}
	exp, err := otlptracegrpc.New(ctx,
		otlptracegrpc.WithEndpoint(endpoint),
		otlptracegrpc.WithInsecure(), // collector is a cluster-local sidecar/service
	)
	if err != nil {
		return nil, err
	}
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(
		semconv.ServiceName(service),
	))
	if err != nil {
		return nil, err
	}
	tp := sdktrace.NewTracerProvider(
		// Batching keeps export off the request path: spans are queued in
		// memory and shipped by a background goroutine. A full queue drops
		// spans rather than blocking requests.
		sdktrace.WithBatcher(exp, sdktrace.WithBatchTimeout(2*time.Second), sdktrace.WithMaxQueueSize(8192)),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(sampleRatio))),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}
