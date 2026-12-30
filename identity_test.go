package certgate

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestDynamicAccessAndIdentity(t *testing.T) {
	p := newTestPKI(t, "token")
	allowed := true
	user := Identity{ID: "staff-42", Username: "alice", DisplayName: "Alice", Email: "a@example.com"}
	var lookupErr, errorAccess error
	a := newTestAuth(t, p, func(c *Config) {
		c.Allowed = nil
		c.Access = AccessFunc(func(ctx context.Context, cert CertificateInfo) (bool, error) {
			return allowed && cert.Fingerprint == p.fp, errorAccess
		})
		c.Identity = IdentityFunc(func(ctx context.Context, cert CertificateInfo) (Identity, error) {
			if cert.Fingerprint != p.fp {
				t.Fatal("unexpected fingerprint")
			}
			return user, lookupErr
		})
		c.SuccessHandler = func(c *gin.Context, s Session) {
			got, ok := IdentityFrom(c)
			if !ok || got != user || s.UserID != user.ID {
				t.Fatal("missing login identity")
			}
			c.Status(204)
		}
	})
	if a.Sessions() != nil {
		t.Fatal("manager enabled by default")
	}
	r := newRouter(a)
	r.GET("/who", a.RequireAPI(), func(c *gin.Context) {
		got, ok := IdentityFrom(c)
		sess, _ := SessionFrom(c)
		if !ok || got != user || got.ID != sess.UserID {
			t.Fatal("missing user in Gin")
		}
		c.String(200, got.DisplayName)
	})
	login := func() *http.Cookie {
		return serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 204).Result().Cookies()[0]
	}
	cookie := login()
	payload, _, _ := strings.Cut(cookie.Value, ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || strings.Contains(string(raw), user.Email) || strings.Contains(string(raw), user.DisplayName) {
		t.Fatal("profile in cookie")
	}
	user.DisplayName = "Updated"
	if w := serveAuthRequest(t, r, "/who", nil, cookie, 200); w.Body.String() != user.DisplayName {
		t.Fatal("stale profile")
	}
	for _, problem := range []*error{&lookupErr, &errorAccess} {
		*problem = errors.New("private provider details")
		for _, w := range []*httptest.ResponseRecorder{
			serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 503),
			serveAuthRequest(t, r, "/who", nil, cookie, 503),
		} {
			if strings.Contains(w.Body.String(), "private") || len(w.Result().Cookies()) != 0 {
				t.Fatal(w.Body.String())
			}
		}
		*problem = nil
		serveAuthRequest(t, r, "/who", nil, cookie, 200)
	}
	user.ID = "staff-99"
	serveAuthRequest(t, r, "/who", nil, cookie, 403)
	user.ID = "staff-42"
	serveAuthRequest(t, r, "/who", nil, cookie, 401)
	cookie = login()
	allowed = false
	req := httptest.NewRequest(http.MethodGet, "/who", nil)
	req.AddCookie(cookie)
	if _, ok := a.SessionFromRequest(req); ok {
		t.Fatal("disabled user kept session")
	}
	serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 403)
	allowed = true
	serveAuthRequest(t, r, "/who", nil, cookie, 401)
	user.ID = ""
	serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 403)
}

func TestAccessRequiresStaticPinsWhenConfigured(t *testing.T) {
	p, q := newTestPKI(t, "a"), newTestPKI(t, "b")
	called := false
	a := newTestAuth(t, p, func(c *Config) {
		c.CA = twoCertCA(t, p, q)
		c.Access = AccessFunc(func(context.Context, CertificateInfo) (bool, error) { called = true; return true, nil })
	})
	serveAuthRequest(t, newRouter(a), "/auth/login", q.leaf, nil, 403)
	if called {
		t.Fatal("unlisted certificate reached provider")
	}
	cfg := Config{CA: p.ca, SessionSecret: testSecret, Access: AccessFunc(nil)}
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted nil AccessFunc")
	}
	cfg.Allowed = []PinnedCert{{SHA256: p.fp}}
	cfg.Access = nil
	cfg.Identity = IdentityFunc(nil)
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted nil IdentityFunc")
	}
}

func TestSessionManagement(t *testing.T) {
	p, q := newTestPKI(t, "token-1"), newTestPKI(t, "token-2")
	manager := NewMemorySessions()
	a := newTestAuth(t, p, func(c *Config) {
		c.CA = twoCertCA(t, p, q)
		c.Allowed = append(c.Allowed, PinnedCert{SHA256: q.fp})
		c.Identity = IdentityFunc(func(context.Context, CertificateInfo) (Identity, error) { return Identity{ID: "user"}, nil })
		c.Sessions = manager
	})
	r := newRouter(a)
	ctx := t.Context()
	login := func(p testPKI) *http.Cookie {
		return serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303).Result().Cookies()[0]
	}
	first, second, third := login(p), login(p), login(q)
	list := func(want int) {
		t.Helper()
		rows, err := a.Sessions().List(ctx, "user")
		if err != nil || len(rows) != want {
			t.Fatalf("session count=%d want %d err=%v", len(rows), want, err)
		}
	}
	list(3)
	s, ok := a.decodeSession(first.Value)
	if !ok {
		t.Fatal("session missing")
	}
	if err := a.Sessions().Revoke(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	serveAuthRequest(t, r, "/api/me", nil, first, 401)
	serveAuthRequest(t, r, "/api/me", nil, second, 200)
	list(2)
	if err := a.Sessions().RevokeByFingerprint(ctx, strings.ToUpper(p.fp)); err != nil {
		t.Fatal(err)
	}
	serveAuthRequest(t, r, "/api/me", nil, second, 401)
	serveAuthRequest(t, r, "/api/me", nil, third, 200)
	list(1)
	if err := a.Sessions().RevokeAll(ctx, "user"); err != nil {
		t.Fatal(err)
	}
	serveAuthRequest(t, r, "/api/me", nil, third, 401)
	list(0)
	fresh := login(q)
	s, _ = a.decodeSession(fresh.Value)
	req := httptest.NewRequest("POST", "/auth/logout", nil)
	req.AddCookie(fresh)
	req.Header.Set("X-CSRF-Token", a.CSRFToken(s))
	r.ServeHTTP(httptest.NewRecorder(), req)
	list(0)
}

type brokenManager struct {
	SessionManager
	registerErr, activeErr error
}

func (b *brokenManager) Register(ctx context.Context, rec SessionRecord) error {
	if b.registerErr != nil {
		return b.registerErr
	}
	return b.SessionManager.Register(ctx, rec)
}
func (b *brokenManager) Active(ctx context.Context, rec SessionRecord) (bool, error) {
	if b.activeErr != nil {
		return false, b.activeErr
	}
	return b.SessionManager.Active(ctx, rec)
}

func TestManagerErrors(t *testing.T) {
	p := newTestPKI(t, "alice")
	store := &brokenManager{SessionManager: NewMemorySessions(), registerErr: errors.New("offline")}
	a := newTestAuth(t, p, func(c *Config) { c.Sessions = store })
	r := newRouter(a)
	if w := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 503); len(w.Result().Cookies()) != 0 {
		t.Fatal("untracked cookie issued")
	}
	store.registerErr = nil
	cookie := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303).Result().Cookies()[0]
	if list, err := store.List(t.Context(), p.fp); err != nil || len(list) != 1 {
		t.Fatal("expected fingerprint as fallback ID")
	}
	store.activeErr = errors.New("offline")
	serveAuthRequest(t, r, "/panel", nil, cookie, 503)
	store.activeErr = nil
	serveAuthRequest(t, r, "/panel", nil, cookie, 200)
	direct := newTestAuth(t, p, nil)
	serveAuthRequest(t, newRouter(direct), "/api/me", nil, cookie, 401)
}
