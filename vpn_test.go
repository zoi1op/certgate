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

type testVPN struct {
	id    VPNIdentity
	err   error
	calls int
}

func (v *testVPN) Resolve(ctx context.Context, ip netip.Addr) (VPNIdentity, error) {
	v.calls++
	return v.id, v.err
}

func vpnConfigForTest(provider VPNProvider) *VPNConfig {
	return &VPNConfig{Provider: provider, Networks: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}}
}

func TestVPNLoginAndSession(t *testing.T) {
	p := newTestPKI(t, "alice")
	other := newTestPKI(t, "bob")
	orig := VPNIdentity{ClientIP: netip.MustParseAddr("10.8.0.12"), SessionID: "connection-one", Certificate: p.leaf}
	v := &testVPN{id: orig}
	a := newTestAuth(t, p, func(c *Config) {
		c.CA = twoCertCA(t, p, other)
		c.VPN = vpnConfigForTest(v)
	})
	r := newRouter(a)
	request := func(path string, cookie *http.Cookie) *http.Request {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "10.8.0.12:53001"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		return req
	}
	serve := func(req *http.Request, code int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("%s: got %d want %d: %s", req.URL, w.Code, code, w.Body.String())
		}
		return w
	}
	redirect := serve(request("/panel", nil), 303)
	login := serve(request(redirect.Header().Get("Location"), nil), 303)
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || login.Header().Get("Location") != "/panel" {
		t.Fatal("expected browser SSO and redirect")
	}
	cookie := cookies[0]
	if w := serve(request("/panel", cookie), 200); w.Body.String() != "panel:alice" {
		t.Fatal(w.Body.String())
	}
	s, ok := a.SessionFromRequest(request("/", cookie))
	if !ok || s.VPNBinding == "" || s.Fingerprint != p.fp {
		t.Fatal("missing VPN session")
	}
	direct := newTestAuth(t, p, nil)
	if _, ok := direct.SessionFromRequest(request("/", cookie)); ok {
		t.Fatal("VPN cookie accepted without VPN")
	}
	directToken, err := direct.encodeSession(s)
	if err != nil {
		t.Fatal(err)
	}
	serve(request("/api/me", &http.Cookie{Name: cookie.Name, Value: directToken}), 401)

	v.id.SessionID = "connection-two"
	serve(request("/api/me", cookie), 401)
	v.id = orig
	v.id.Certificate = other.leaf
	serve(request("/api/me", cookie), 401)
	if w := serve(request("/auth/login", nil), 403); !strings.Contains(w.Body.String(), string(FailureCertificateNotAllowed)) {
		t.Fatal(w.Body.String())
	}
	v.id.Certificate = newTestPKI(t, "untrusted").leaf
	if w := serve(request("/auth/login", nil), 403); !strings.Contains(w.Body.String(), string(FailureUntrustedCertificate)) {
		t.Fatal(w.Body.String())
	}
	v.id = orig
	changed := request("/api/me", cookie)
	changed.RemoteAddr = "10.8.0.13:1234"
	v.id.ClientIP = netip.MustParseAddr("10.8.0.13")
	serve(changed, 401)
	serve(request("/auth/login", nil), 401)
	v.id = orig
	v.err = errors.New("offline")
	serve(request("/api/me", cookie), 401)
	req := request("/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	serve(req, 401)
	v.err = nil
	logout := request("/auth/logout", cookie)
	logout.Method = http.MethodPost
	logout.Header.Set("X-CSRF-Token", a.CSRFToken(s))
	serve(logout, 303)
	serve(request("/api/me", cookie), 401)
}

func TestVPNSource(t *testing.T) {
	p := newTestPKI(t, "alice")
	ip := netip.MustParseAddr("10.8.0.12")
	v := &testVPN{id: VPNIdentity{SessionID: "one", ClientIP: ip, Certificate: p.leaf}}
	cfg := vpnConfigForTest(v)
	mod := func(c *Config) {
		c.VPN = cfg
		c.TrustedProxies = []string{"192.0.2.1"}
		c.ClientIP = func(*http.Request) string { return ip.String() }
	}
	direct := newTestAuth(t, p, mod)
	cfg.IPHeader = "X-Tunnel-IP"
	proxy := newTestAuth(t, p, mod)
	req := httptest.NewRequest("GET", "/auth/login", nil)
	req.Header.Set("X-Tunnel-IP", ip.String())
	if _, err := direct.resolveVPN(req); err == nil || v.calls != 0 {
		t.Fatal("trusted log callback or header in direct mode")
	}
	if _, err := proxy.resolveVPN(req); err != nil {
		t.Fatal(err)
	}
	req.Header.Add("X-Tunnel-IP", ip.String())
	if _, err := proxy.resolveVPN(req); err == nil {
		t.Fatal("duplicate header")
	}
	req.Header.Set("X-Tunnel-IP", ip.String())
	req.RemoteAddr = "192.0.2.2:1234"
	if _, err := proxy.resolveVPN(req); err == nil {
		t.Fatal("untrusted proxy")
	}
	req.RemoteAddr = "10.8.0.12:1234"
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	if _, err := direct.resolveVPN(req.WithContext(ctx)); !errors.Is(err, context.Canceled) || v.calls != 1 {
		t.Fatal("provider called for invalid request")
	}
}

func TestVPNConfig(t *testing.T) {
	p := newTestPKI(t, "alice")
	for _, modify := range []func(*VPNConfig){
		func(v *VPNConfig) { v.Provider = nil },
		func(v *VPNConfig) { v.Networks = nil },
		func(v *VPNConfig) { v.Networks[0] = netip.MustParsePrefix("0.0.0.0/0") },
		func(v *VPNConfig) { v.Timeout = -time.Second },
		func(v *VPNConfig) { v.IPHeader = "X-Real-IP" },
	} {
		v := vpnConfigForTest(&testVPN{})
		modify(v)
		if _, err := New(Config{CA: p.ca, Allowed: []PinnedCert{{SHA256: p.fp}}, SessionSecret: testSecret, VPN: v}); err == nil {
			t.Fatal("accepted invalid VPN config")
		}
	}
}
