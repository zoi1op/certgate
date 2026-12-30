package opentelemetry_test

import (
	"context"
	"fmt"

	cgotel "github.com/zoi1op/certgate/opentelemetry"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func ExampleNew() {
	recorder := tracetest.NewSpanRecorder()
	provider := trace.NewTracerProvider(trace.WithSpanProcessor(recorder))
	defer provider.Shutdown(context.Background())

	// В приложении передай адаптер в Config.Tracer.
	tracer := cgotel.New(provider)
	_, finish := tracer.Start(context.Background(), "login")
	finish("ok")
	fmt.Println(recorder.Ended()[0].Name())
	// Output: certgate.login
}
