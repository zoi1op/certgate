package certgate

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type testTraceKey struct{}
type testTelemetry struct {
	metrics, spans []string
}

func (o *testTelemetry) Observe(op, result string, d time.Duration) {
	o.metrics = append(o.metrics, op+":"+result)
}

func (o *testTelemetry) Start(ctx context.Context, op string) (context.Context, func(string)) {
	return context.WithValue(ctx, testTraceKey{}, op), func(result string) { o.spans = append(o.spans, op+":"+result) }
}

func TestGinTelemetry(t *testing.T) {
	p := newTestPKI(t, "alice")
	recorder := &testTelemetry{}
	a := newTestAuth(t, p, func(c *Config) {
		c.Tracer = recorder
		c.Metrics = recorder
		c.RateLimit = 2
		c.Identity = IdentityFunc(func(ctx context.Context, cert CertificateInfo) (Identity, error) {
			if ctx.Value(testTraceKey{}) == nil {
				t.Fatal("missing span in provider")
			}
			return Identity{ID: "private"}, nil
		})
	})
	r := newRouter(a)
	r.GET("/observed", a.RequireAPI(), a.RequireFreshAuth(time.Minute), func(c *gin.Context) {
		if c.Request.Context().Value(testTraceKey{}) != nil {
			t.Fatal("span leaked downstream")
		}
		if user, ok := IdentityFrom(c); !ok || user.ID != "private" {
			t.Fatal("lost identity")
		}
		if _, ok := SessionFrom(c); !ok {
			t.Fatal("lost session")
		}
		c.Status(500)
	})
	serveAuthRequest(t, r, "/auth/login", nil, nil, 401)
	ck := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303).Result().Cookies()[0]
	serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 429)
	serveAuthRequest(t, r, "/observed", nil, nil, 401)
	serveAuthRequest(t, r, "/observed", nil, ck, 500)
	want := []string{"login:no_certificate", "login:ok", "login:rate_limited", "session:no_session", "session:ok", "fresh_auth:ok"}
	if !reflect.DeepEqual(recorder.metrics, want) || !reflect.DeepEqual(recorder.spans, want) {
		t.Fatalf("metrics=%v spans=%v", recorder.metrics, recorder.spans)
	}
}
