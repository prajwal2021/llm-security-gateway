package telemetry

import (
	"context"
	"net/http"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
)

// With no collector configured the gateway must still forward an incoming
// trace context untouched, so it never breaks a trace it is not recording.
func TestNoEndpointStillPropagates(t *testing.T) {
	shutdown, err := InitTracing(context.Background(), "svc", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	in := http.Header{"Traceparent": {tp}}
	ctx := otel.GetTextMapPropagator().Extract(context.Background(), propagation.HeaderCarrier(in))
	out := http.Header{}
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(out))
	if out.Get("Traceparent") != tp {
		t.Fatalf("trace context not forwarded: %q", out.Get("Traceparent"))
	}
	if Tracer() == nil {
		t.Fatal("no tracer")
	}
}
