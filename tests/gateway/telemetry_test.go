package gateway_test

import (
	"fmt"
	"strings"
	"testing"

	"foresight/src/engine"
	"foresight/src/telemetry"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// A payment leaves one trace across the gateway, the executor and the bank call, with no values in it.
func TestTracesCarryNoValues(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	telemetry.SetTracer(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)).Tracer("t"))
	a := start(t)
	in := a.Invoice("o1")
	var x engine.Action
	a.Ok(a.as("bot").Call(ctx, "POST", "/v1/actions", a.body(in), &x))
	a.Ok(a.Ex.Dispatch(ctx, x.ID))
	seen := map[string]bool{}
	for _, s := range rec.Ended() {
		seen[s.Name()] = true
		for _, kv := range s.Attributes() {
			v := fmt.Sprint(kv.Value.AsInterface())
			for _, secret := range []string{"GB12ACME", "acme", "1000"} {
				if strings.Contains(v, secret) {
					t.Fatalf("span %s carries a value: %s=%s", s.Name(), kv.Key, v)
				}
			}
		}
	}
	for _, n := range []string{"gateway.propose", "executor.dispatch", "bank.send"} {
		if !seen[n] {
			t.Fatalf("no %s span (saw %v)", n, seen)
		}
	}
}
