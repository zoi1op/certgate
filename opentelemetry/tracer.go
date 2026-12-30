// Пакет opentelemetry добавляет проверки Certgate в трассу запроса.
package opentelemetry

import (
	"context"

	"github.com/zoi1op/certgate"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

type Tracer struct{ tracer trace.Tracer }

var _ certgate.Tracer = (*Tracer)(nil)

// New использует провайдер и экспортёры приложения.
func New(provider trace.TracerProvider) *Tracer {
	return &Tracer{tracer: provider.Tracer("github.com/zoi1op/certgate")}
}

func (t *Tracer) Start(ctx context.Context, operation string) (context.Context, func(string)) {
	ctx, span := t.tracer.Start(ctx, "certgate."+operation)
	return ctx, func(result string) {
		span.SetAttributes(attribute.String("certgate.result", result))
		switch certgate.FailureKind(result) {
		case certgate.FailureInternal, certgate.FailureProviderUnavailable, certgate.FailurePresenceUnavailable:
			span.SetStatus(codes.Error, result)
		}
		span.End()
	}
}
