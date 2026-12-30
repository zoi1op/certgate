package prometheus_test

import (
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	cgprom "github.com/zoi1op/certgate/prometheus"
)

func ExampleNew() {
	registry := prometheus.NewRegistry()
	metrics, err := cgprom.New(registry)
	if err != nil {
		panic(err)
	}
	// В приложении Observe вызывает Certgate через Config.Metrics.
	metrics.Observe("login", "ok", 5*time.Millisecond)
	families, err := registry.Gather()
	if err != nil {
		panic(err)
	}
	for _, family := range families {
		fmt.Println(family.GetName())
	}
	// Unordered output:
	// certgate_checks_total
	// certgate_check_duration_seconds
}
