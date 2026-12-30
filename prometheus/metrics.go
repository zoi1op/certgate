// Пакет prometheus собирает метрики Certgate в реестре приложения.
package prometheus

import (
	"errors"
	"time"

	prom "github.com/prometheus/client_golang/prometheus"
	"github.com/zoi1op/certgate"
)

type Metrics struct {
	checks   *prom.CounterVec
	duration *prom.HistogramVec
}

var _ certgate.Metrics = (*Metrics)(nil)

func New(reg prom.Registerer) (*Metrics, error) {
	if reg == nil {
		return nil, errors.New("certgate: Prometheus registerer required")
	}
	m := &Metrics{
		checks:   prom.NewCounterVec(prom.CounterOpts{Name: "certgate_checks_total", Help: "Authentication checks by operation and result."}, []string{"operation", "result"}),
		duration: prom.NewHistogramVec(prom.HistogramOpts{Name: "certgate_check_duration_seconds", Help: "Time spent in authentication checks.", Buckets: []float64{.0001, .0005, .001, .005, .01, .05, .1, .25, .5, 1, 2, 5}}, []string{"operation"}),
	}
	if err := reg.Register(m); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Metrics) Observe(operation, result string, elapsed time.Duration) {
	m.checks.WithLabelValues(operation, result).Inc()
	m.duration.WithLabelValues(operation).Observe(elapsed.Seconds())
}

func (m *Metrics) Describe(ch chan<- *prom.Desc) {
	m.checks.Describe(ch)
	m.duration.Describe(ch)
}

func (m *Metrics) Collect(ch chan<- prom.Metric) {
	m.checks.Collect(ch)
	m.duration.Collect(ch)
}
