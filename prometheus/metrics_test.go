package prometheus

import (
	"testing"
	"time"

	prom "github.com/prometheus/client_golang/prometheus"
)

func TestApplicationRegistry(t *testing.T) {
	reg := prom.NewPedanticRegistry()
	m, err := New(reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(reg); err == nil {
		t.Fatal("duplicate registration")
	}
	m.Observe("login", "ok", time.Millisecond)
	m.Observe("login", "ok", 2*time.Millisecond)
	families, err := reg.Gather()
	if err != nil || len(families) != 2 {
		t.Fatalf("gather: %v, %d families", err, len(families))
	}
	for _, f := range families {
		metric := f.Metric[0]
		switch f.GetName() {
		case "certgate_checks_total":
			if metric.GetCounter().GetValue() != 2 || len(metric.Label) != 2 {
				t.Fatal(metric)
			}
		case "certgate_check_duration_seconds":
			if metric.GetHistogram().GetSampleCount() != 2 || len(metric.Label) != 1 {
				t.Fatal(metric)
			}
		default:
			t.Fatal(f.GetName())
		}
	}
}
