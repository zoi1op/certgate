package opentelemetry

import (
	"testing"

	"go.opentelemetry.io/otel/codes"
	sdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestChildSpan(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdk.NewTracerProvider(sdk.WithSpanProcessor(recorder))
	defer provider.Shutdown(t.Context())
	ctx, parent := provider.Tracer("test").Start(t.Context(), "request")
	defer parent.End()
	child, end := New(provider).Start(ctx, "login")
	if trace.SpanContextFromContext(child).SpanID() == parent.SpanContext().SpanID() {
		t.Fatal("missing child")
	}
	end("provider_unavailable")
	spans := recorder.Ended()
	if len(spans) != 1 || spans[0].Name() != "certgate.login" || spans[0].Parent().SpanID() != parent.SpanContext().SpanID() || spans[0].Status().Code != codes.Error {
		t.Fatal(spans)
	}
	attrs := spans[0].Attributes()
	if len(attrs) != 1 || attrs[0].Key != "certgate.result" || attrs[0].Value.AsString() != "provider_unavailable" {
		t.Fatal(attrs)
	}
}
