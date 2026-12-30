package certgate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func serveAuthRequest(t *testing.T, h http.Handler, path string, leaf *x509.Certificate, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if leaf != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s: got %d, want %d: %s", path, w.Code, want, w.Body.String())
	}
	return w
}

func TestPresenceRemoval(t *testing.T) {
	p := newTestPKI(t, "alice")
	present := false
	var last Session
	var event Event
	calls := 0
	a := newTestAuth(t, p, func(c *Config) {
		c.OnEvent = func(e Event) { event = e }
		c.Presence = PresenceFunc(func(ctx context.Context, s Session) (bool, error) {
			calls++
			last = s
			if _, ok := ctx.Deadline(); !ok || s.ID == "" || s.Fingerprint != p.fp {
				t.Fatal("missing deadline or session identity")
			}
			return present, nil
		})
	})
	r := newRouter(a)
	serveAuthRequest(t, r, "/auth/login", nil, nil, 401)
	serveAuthRequest(t, r, "/api/me", nil, &http.Cookie{Name: a.cfg.CookieName, Value: "bad"}, 401)
	if calls != 0 {
		t.Fatal("checked presence before validating credentials")
	}
	w := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 401)
	if len(w.Result().Cookies()) != 0 || event.Reason != string(FailureTokenAbsent) {
		t.Fatal("expected login refusal without a cookie")
	}
	present = true
	cookie := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303).Result().Cookies()[0]
	id := last.ID
	serveAuthRequest(t, r, "/api/me", nil, cookie, 200)
	if calls != 3 || id != last.ID {
		t.Fatal("expected a fresh check for the same session")
	}
	present = false
	w = serveAuthRequest(t, r, "/api/me", nil, cookie, 401)
	cleared := w.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge >= 0 || event.Action != ActionSessionRevoked || event.Certificate.Fingerprint != p.fp {
		t.Fatal("missing cookie removal or audit event")
	}
	present = true
	serveAuthRequest(t, r, "/api/me", nil, cookie, 401)
	if calls != 4 {
		t.Fatal("revoked session reached the provider")
	}
	fresh := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303).Result().Cookies()[0]
	present = false
	w = serveAuthRequest(t, r, "/panel", nil, fresh, 303)
	if !strings.HasPrefix(w.Header().Get("Location"), "/auth/login?") || len(w.Result().Cookies()) != 1 {
		t.Fatal("expected browser redirect and cookie removal")
	}
}

func TestPresenceOutage(t *testing.T) {
	p := newTestPKI(t, "alice")
	offline := errors.New("private diagnostic")
	var problem error
	var session Session
	a := newTestAuth(t, p, func(c *Config) {
		c.Presence = PresenceFunc(func(_ context.Context, s Session) (bool, error) {
			session = s
			return problem == nil, problem
		})
	})
	r := newRouter(a)
	cookie := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303).Result().Cookies()[0]
	problem = offline
	for _, path := range []string{"/panel", "/api/me", "/auth/login"} {
		w := serveAuthRequest(t, r, path, p.leaf, cookie, 503)
		if len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), offline.Error()) || !strings.Contains(w.Body.String(), string(FailurePresenceUnavailable)) {
			t.Fatalf("unexpected response: %s", w.Body.String())
		}
	}
	problem = nil
	serveAuthRequest(t, r, "/api/me", nil, cookie, 200)
	problem = offline
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(cookie)
	req.Header.Set("X-CSRF-Token", a.CSRFToken(session))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 303 {
		t.Fatalf("logout: %d", w.Code)
	}
	problem = nil
	serveAuthRequest(t, r, "/api/me", nil, cookie, 401)
}

func TestPresenceWithVPN(t *testing.T) {
	p := newTestPKI(t, "alice")
	vpn := &testVPN{id: VPNIdentity{ClientIP: netip.MustParseAddr("192.0.2.1"), SessionID: "one", Certificate: p.leaf}}
	present := true
	checks := 0
	store := &remoteRevocations{MemoryRevocations: NewMemoryRevocations()}
	a := newTestAuth(t, p, func(c *Config) {
		c.Revocations = store
		c.VPN = &VPNConfig{Provider: vpn, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
		c.Presence = PresenceFunc(func(_ context.Context, s Session) (bool, error) {
			checks++
			if s.VPNBinding == "" || s.Fingerprint != p.fp {
				t.Fatal("missing VPN identity")
			}
			return present, nil
		})
	})
	r := newRouter(a)
	cookie := serveAuthRequest(t, r, "/auth/login", nil, nil, 303).Result().Cookies()[0]
	req := httptest.NewRequest("GET", "/panel", nil)
	req.AddCookie(cookie)
	vpn.id.SessionID = "two"
	if _, ok := a.SessionFromRequest(req); ok || checks != 1 {
		t.Fatal("VPN binding must be checked before presence")
	}
	vpn.id.SessionID = "one"
	present = false
	store.writeErr = errors.New("offline")
	serveAuthRequest(t, r, "/api/me", nil, cookie, 503)
	store.writeErr = nil
	if _, ok := a.SessionFromRequest(req); ok {
		t.Fatal("accepted absent token")
	}
	present = true
	if _, ok := a.SessionFromRequest(req); ok || checks != 3 {
		t.Fatal("accepted revoked session")
	}
}

func TestPresenceTimeout(t *testing.T) {
	p := newTestPKI(t, "alice")
	cfg := Config{CA: p.ca, Allowed: []PinnedCert{{SHA256: p.fp}}, SessionSecret: testSecret}
	cfg.Presence = PresenceFunc(nil)
	if _, err := New(cfg); err == nil {
		t.Fatal("nil presence function accepted")
	}
	cfg.Presence = PresenceFunc(func(ctx context.Context, s Session) (bool, error) {
		<-ctx.Done()
		return true, nil
	})
	cfg.PresenceTimeout = -time.Second
	if _, err := New(cfg); err == nil {
		t.Fatal("negative timeout accepted")
	}
	cfg.PresenceTimeout = 5 * time.Millisecond
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	serveAuthRequest(t, newRouter(a), "/auth/login", p.leaf, nil, 503)
}
