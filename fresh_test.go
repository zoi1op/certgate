package certgate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestFreshAuth(t *testing.T) {
	p, other := newTestPKI(t, "alice"), newTestPKI(t, "bob")
	for _, vpn := range []bool{false, true} {
		mode := "tls"
		if vpn {
			mode = "vpn"
		}
		t.Run(mode, func(t *testing.T) {
			a := newTestAuth(t, p, func(c *Config) {
				c.SessionLimit = 1
				if vpn {
					c.VPN = &VPNConfig{Provider: &testVPN{id: VPNIdentity{ClientIP: netip.MustParseAddr("192.0.2.1"), SessionID: "connection", Certificate: p.leaf}}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
				}
			})
			now := time.Now().Truncate(time.Second)
			a.now = func() time.Time { return now }
			r := newRouter(a)
			r.GET("/sensitive", a.RequireAPI(), a.RequireFreshAuth(2*time.Minute), func(c *gin.Context) { c.Status(204) })
			r.Any("/auth/confirm", a.FreshAuthHandler())
			var leaf *x509.Certificate
			if !vpn {
				leaf = p.leaf
			}
			cookie := serveAuthRequest(t, r, "/auth/login", leaf, nil, 303).Result().Cookies()[0]
			before, ok := a.decodeSession(cookie.Value)
			if !ok {
				t.Fatal("session missing")
			}
			want := 204
			if vpn {
				want = 401
			}
			serveAuthRequest(t, r, "/sensitive", nil, cookie, want)
			now = now.Add(2 * time.Minute)
			serveAuthRequest(t, r, "/sensitive", nil, cookie, 401)
			serveAuthRequest(t, r, "/auth/confirm", nil, cookie, 405)
			confirm := func(client *x509.Certificate, csrf string, want int) *httptest.ResponseRecorder {
				t.Helper()
				req := httptest.NewRequest(http.MethodPost, "/auth/confirm", nil)
				req.AddCookie(cookie)
				req.Header.Set("X-CSRF-Token", csrf)
				if client != nil {
					req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{client}}
				}
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				if w.Code != want || (want != 204 && len(w.Result().Cookies()) != 0) {
					t.Fatalf("confirm=%d want %d %s", w.Code, want, w.Body.String())
				}
				return w
			}
			csrf := a.CSRFToken(before)
			confirm(p.leaf, "", 403)
			confirm(nil, csrf, 401)
			confirm(other.leaf, csrf, 403)
			renewed := confirm(p.leaf, csrf, 204).Result().Cookies()[0]
			after, ok := a.decodeSession(renewed.Value)
			if !ok || after.ID != before.ID || before.ExpiresAt != after.ExpiresAt || before.IssuedAt != after.IssuedAt || after.AuthenticatedAt != now.Unix() {
				t.Fatal("invalid confirmation")
			}
			serveAuthRequest(t, r, "/sensitive", nil, cookie, 401)
			serveAuthRequest(t, r, "/sensitive", nil, renewed, 204)
			if err := a.Sessions().Revoke(context.Background(), before.ID); err != nil {
				t.Fatal(err)
			}
			confirm(p.leaf, csrf, 401)
			serveAuthRequest(t, r, "/sensitive", nil, renewed, 401)
		})
	}
}
