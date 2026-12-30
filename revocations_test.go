package certgate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type remoteRevocations struct {
	*MemoryRevocations
	readErr, writeErr error
}

func (s *remoteRevocations) IsRevokedContext(ctx context.Context, id string, now time.Time) (bool, error) {
	return s.IsRevoked(id, now), s.readErr
}
func (s *remoteRevocations) RevokeContext(ctx context.Context, id string, until time.Time) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	s.Revoke(id, until)
	return nil
}

func TestSharedLogout(t *testing.T) {
	p := newTestPKI(t, "alice")
	store := &remoteRevocations{MemoryRevocations: NewMemoryRevocations()}
	cfg := func(c *Config) { c.Revocations = store }
	a := newTestAuth(t, p, cfg)
	one, two := newRouter(a), newRouter(newTestAuth(t, p, cfg))
	login := httptest.NewRequest("GET", "/auth/login", nil)
	login.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	one.ServeHTTP(w, login)
	cookie := w.Result().Cookies()[0]
	session, ok := a.decodeSession(cookie.Value)
	if !ok {
		t.Fatal("missing session")
	}
	check := func(router http.Handler, path string, want int) {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		if path == "/auth/logout" {
			req.Method = "POST"
			req.Header.Set("X-CSRF-Token", a.CSRFToken(session))
		}
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != want || (want == 503 && len(w.Result().Cookies()) != 0) {
			t.Fatalf("%s: got %d, want %d, body %s", path, w.Code, want, w.Body.String())
		}
	}
	check(two, "/api/me", 200)
	store.readErr = errors.New("offline")
	check(one, "/api/me", 503)
	check(two, "/panel", 503)
	check(one, "/auth/logout", 503)
	store.readErr = nil
	store.writeErr = errors.New("read only")
	check(one, "/auth/logout", 503)
	check(two, "/api/me", 200)
	store.writeErr = nil
	check(one, "/auth/logout", 303)
	check(two, "/api/me", 401)
}
