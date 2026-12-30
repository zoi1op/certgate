package certgate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testLimiter struct{ calls int }

func (l *testLimiter) Allow(ctx context.Context, ip string, limit int, window time.Duration) (bool, error) {
	l.calls++
	if ip != "192.0.2.1" || limit != 3 || window != time.Minute {
		return false, errors.New("incorrect arguments")
	}
	switch l.calls {
	case 1:
		return true, nil
	case 2:
		return false, nil
	default:
		return false, errors.New("offline")
	}
}

func TestDistributedLimiter(t *testing.T) {
	p := newTestPKI(t, "alice")
	l := &testLimiter{}
	r := newRouter(newTestAuth(t, p, func(c *Config) { c.RateLimit = 3; c.RateLimiter = l }))
	for _, want := range []int{303, 429, 503} {
		w := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, want)
		if want != 303 && len(w.Result().Cookies()) != 0 {
			t.Fatal("unexpected cookie")
		}
	}
	r = newRouter(newTestAuth(t, p, func(c *Config) { c.RateLimit = -1; c.RateLimiter = l }))
	serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303)
	if l.calls != 3 {
		t.Fatal(l.calls)
	}
}

func TestSessionLimit(t *testing.T) {
	p, q := newTestPKI(t, "first"), newTestPKI(t, "second")
	a := newTestAuth(t, p, func(c *Config) {
		c.SessionLimit = 1
		c.Identity = IdentityFunc(func(context.Context, CertificateInfo) (Identity, error) { return Identity{ID: "employee"}, nil })
		c.CA = twoCertCA(t, p, q)
		c.Allowed = append(c.Allowed, PinnedCert{SHA256: q.fp})
	})
	r := newRouter(a)
	first := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303).Result().Cookies()[0]
	denied := serveAuthRequest(t, r, "/auth/login", q.leaf, nil, http.StatusConflict)
	if len(denied.Result().Cookies()) != 0 {
		t.Fatal("cookie issued over limit")
	}
	serveAuthRequest(t, r, "/api/me", nil, first, 200)
	if err := a.Sessions().RevokeAll(t.Context(), "employee"); err != nil {
		t.Fatal(err)
	}
	serveAuthRequest(t, r, "/auth/login", q.leaf, nil, 303)
	cfg := Config{SessionLimit: -1, CA: p.ca, Allowed: []PinnedCert{{SHA256: p.fp}}, SessionSecret: testSecret}
	if _, err := New(cfg); err == nil {
		t.Fatal("negative limit")
	}
	cfg.SessionLimit = 1
	cfg.Sessions = &brokenManager{SessionManager: NewMemorySessions()}
	if _, err := New(cfg); err == nil {
		t.Fatal("non-atomic manager")
	}
}

func TestConcurrentSessionLimit(t *testing.T) {
	m := NewMemorySessions()
	var wg sync.WaitGroup
	var count atomic.Int32
	for i := range 32 {
		wg.Go(func() {
			r := SessionRecord{ID: fmt.Sprint(i), UserID: "one", ExpiresAt: time.Now().Add(time.Minute).Unix()}
			err := m.RegisterLimited(t.Context(), r, 3)
			if err == nil {
				count.Add(1)
			} else if !errors.Is(err, ErrSessionLimit) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if count.Load() != 3 {
		t.Fatal(count.Load())
	}
}
