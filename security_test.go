package certgate

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestNormalizeFingerprint(t *testing.T) {
	hexFP := strings.Repeat("ab", 32)
	good := []string{
		hexFP,
		strings.ToUpper(hexFP),
		"AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB",
		"ab-ab-ab " + hexFP[6:],
		"  " + hexFP + "\n",
	}
	for _, in := range good {
		got, ok := NormalizeFingerprint(in)
		if !ok || got != hexFP {
			t.Errorf("NormalizeFingerprint(%q) = %q, %v", in, got, ok)
		}
	}
	bad := []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("g", 64),
		hexFP + "zz",
		"0x" + hexFP,
		hexFP[:63] + "/",
	}
	for _, in := range bad {
		if got, ok := NormalizeFingerprint(in); ok {
			t.Errorf("NormalizeFingerprint(%q) accepted as %q", in, got)
		}
	}
	p := newTestPKI(t, "alice")
	cfg := Config{CA: p.ca, Allowed: []PinnedCert{{SHA256: p.fp + "zz"}}, SessionSecret: testSecret}
	if _, err := New(cfg); err == nil {
		t.Fatal("New accepted fingerprint with junk")
	}
	// Отпечаток с двоеточиями и в верхнем регистре - ок.
	var colon strings.Builder
	for i := 0; i < len(p.fp); i += 2 {
		if i > 0 {
			colon.WriteByte(':')
		}
		colon.WriteString(strings.ToUpper(p.fp[i : i+2]))
	}
	cfg.Allowed = []PinnedCert{{SHA256: colon.String()}}
	if _, err := New(cfg); err != nil {
		t.Fatalf("New rejected colon fingerprint: %v", err)
	}
}

func twoCertCA(t *testing.T, a, b testPKI) *CA {
	t.Helper()
	ca, err := ParseCA(append(append([]byte{}, a.caPEM...), b.caPEM...))
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestProxyHeadersDisabledByDefault(t *testing.T) {
	p := newTestPKI(t, "alice")
	for _, proxies := range [][]string{nil, {}, {" "}} {
		a := newTestAuth(t, p, func(c *Config) { c.TrustedProxies = proxies })
		for _, scheme := range []string{"http", "https"} {
			req := httptest.NewRequest(http.MethodGet, scheme+"://example.com/auth/login", nil)
			req.Header.Set("X-Certgate-Auth", "mtls")
			req.Header.Set("X-Client-Cert-Der-B64", base64.StdEncoding.EncodeToString(p.leaf.Raw))
			w := httptest.NewRecorder()
			newRouter(a).ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
				t.Fatalf("%s proxies=%q: expected 401 without session, got %d", scheme, proxies, w.Code)
			}
		}
	}
}

func TestTrustedProxies(t *testing.T) {
	p := newTestPKI(t, "alice")
	other := newTestPKI(t, "mallory")
	ca := twoCertCA(t, p, other)
	a := newTestAuth(t, p, func(c *Config) {
		c.CA = ca
		c.Allowed = []PinnedCert{{SHA256: p.fp}, {SHA256: other.fp}}
		c.TrustedProxies = []string{"10.0.0.0/8"}
	})
	r := newRouter(a)
	der := base64.StdEncoding.EncodeToString(other.leaf.Raw)

	login := func(remote string, setMarker bool, withTLS *x509.Certificate) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
		req.RemoteAddr = remote
		if setMarker {
			req.Header.Set("X-Certgate-Auth", "mtls")
			req.Header.Set("X-Client-Cert-Der-B64", der)
		}
		if withTLS != nil {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{withTLS}}
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		cn := ""
		if cs := w.Result().Cookies(); len(cs) > 0 {
			if s, ok := a.decodeSession(cs[0].Value); ok {
				cn = s.CommonName
			}
		}
		return w.Code, cn
	}

	// С доверенного прокси заголовок работает.
	if code, cn := login("10.1.2.3:5555", true, nil); code != http.StatusSeeOther || cn != "mallory" {
		t.Fatalf("trusted proxy: code=%d cn=%q", code, cn)
	}
	// С чужого IP заголовок игнорируется.
	if code, cn := login("203.0.113.9:5555", true, nil); code != http.StatusUnauthorized || cn != "" {
		t.Fatalf("untrusted proxy: code=%d cn=%q", code, cn)
	}
	// С чужого IP, но с прямым TLS - берётся TLS-сертификат, а не заголовок.
	if code, cn := login("203.0.113.9:5555", true, p.leaf); code != http.StatusSeeOther || cn != "alice" {
		t.Fatalf("direct tls vs spoofed header: code=%d cn=%q", code, cn)
	}

	// Одиночный IP тоже принимается.
	b := newTestAuth(t, p, func(c *Config) {
		c.CA = ca
		c.Allowed = []PinnedCert{{SHA256: p.fp}, {SHA256: other.fp}}
		c.TrustedProxies = []string{"10.1.2.3"}
	})
	wr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.RemoteAddr = "10.1.2.3:1000"
	req.Header.Set("X-Certgate-Auth", "mtls")
	req.Header.Set("X-Client-Cert-Der-B64", der)
	newRouter(b).ServeHTTP(wr, req)
	if wr.Code != http.StatusSeeOther {
		t.Fatalf("single trusted ip = %d", wr.Code)
	}

	// Кривой CIDR - ошибка конфига.
	bad := newTestPKI(t, "alice")
	cfg := Config{
		CA: bad.ca, Allowed: []PinnedCert{{SHA256: bad.fp}}, SessionSecret: testSecret,
		TrustedProxies: []string{"not-an-ip"},
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("New accepted invalid TrustedProxies")
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, nil)
	r := newRouter(a)

	doLogin := func() *http.Cookie {
		req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther {
			t.Fatalf("login = %d", w.Code)
		}
		return w.Result().Cookies()[0]
	}

	ck := doLogin()
	s, ok := a.decodeSession(ck.Value)
	if !ok {
		t.Fatal("session not decoded")
	}

	form := url.Values{"csrf": {a.CSRFToken(s)}}
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(ck)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("logout = %d", w.Code)
	}

	// Старая копия куки больше не пускает.
	req = httptest.NewRequest(http.MethodGet, "/panel", nil)
	req.AddCookie(ck)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("revoked cookie still accepted: %d %s", w.Code, w.Body.String())
	}
	if _, ok := a.decodeSession(ck.Value); ok {
		t.Fatal("decodeSession accepted revoked session")
	}

	// Новая сессия жива.
	ck2 := doLogin()
	req = httptest.NewRequest(http.MethodGet, "/panel", nil)
	req.AddCookie(ck2)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("new session rejected: %d", w.Code)
	}
}

type fakeRevocations struct {
	mu   sync.Mutex
	seen map[string]int64
}

func (f *fakeRevocations) Revoke(id string, until time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		f.seen = make(map[string]int64)
	}
	f.seen[id] = until.Unix()
}

func (f *fakeRevocations) IsRevoked(id string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	exp, ok := f.seen[id]
	return ok && now.Unix() < exp
}

func TestCustomRevocationStore(t *testing.T) {
	p := newTestPKI(t, "alice")
	store := &fakeRevocations{}
	a := newTestAuth(t, p, func(c *Config) { c.Revocations = store })
	r := newRouter(a)

	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	ck := w.Result().Cookies()[0]
	s, _ := a.decodeSession(ck.Value)

	form := url.Values{"csrf": {a.CSRFToken(s)}}
	req = httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(ck)
	newRouter(a).ServeHTTP(httptest.NewRecorder(), req)

	store.mu.Lock()
	_, ok := store.seen[s.ID]
	store.mu.Unlock()
	if !ok {
		t.Fatal("custom revocation store was not called")
	}
	if _, ok := a.decodeSession(ck.Value); ok {
		t.Fatal("revoked via custom store still accepted")
	}
}

func TestMemoryRevocations(t *testing.T) {
	m := NewMemoryRevocations()
	now := time.Now()
	m.Revoke("s1", now.Add(time.Hour))
	if !m.IsRevoked("s1", now) {
		t.Fatal("s1 should be revoked")
	}
	if m.IsRevoked("s2", now) || m.IsRevoked("s1", now.Add(2*time.Hour)) {
		t.Fatal("expired/unknown id counted as revoked")
	}
	// Лимит записей держится.
	m.max = 3
	for i := 0; i < 10; i++ {
		m.Revoke(fmt.Sprintf("x%d", i), now.Add(time.Hour))
	}
	m.mu.Lock()
	n := len(m.items)
	m.mu.Unlock()
	if n > 3 {
		t.Fatalf("store grew past cap: %d", n)
	}
}

func TestCookiePrefixesAndSameSite(t *testing.T) {
	p := newTestPKI(t, "alice")
	base := Config{CA: p.ca, Allowed: []PinnedCert{{SHA256: p.fp}}, SessionSecret: testSecret}
	cases := []struct {
		name string
		mod  func(*Config)
		ok   bool
	}{
		{"host with domain", func(c *Config) { c.CookieName = "__Host-certgate"; c.CookieDomain = "example.com" }, false},
		{"host with path", func(c *Config) { c.CookieName = "__Host-certgate"; c.CookiePath = "/app" }, false},
		{"host fine", func(c *Config) { c.CookieName = "__Host-certgate" }, true},
		{"host over http", func(c *Config) { c.CookieName = "__Host-certgate"; c.AllowInsecureHTTP = true }, false},
		{"secure over http", func(c *Config) { c.CookieName = "__Secure-certgate"; c.AllowInsecureHTTP = true }, false},
		{"none over http", func(c *Config) { c.SameSite = http.SameSiteNoneMode; c.AllowInsecureHTTP = true }, false},
		{"none over https", func(c *Config) { c.SameSite = http.SameSiteNoneMode }, true},
		{"strict", func(c *Config) { c.SameSite = http.SameSiteStrictMode }, true},
		{"bad samesite", func(c *Config) { c.SameSite = http.SameSite(99) }, false},
		{"bad domain", func(c *Config) { c.CookieDomain = "bad domain" }, false},
		{"double dot domain", func(c *Config) { c.CookieDomain = "a..b" }, false},
		{"dot prefix trimmed", func(c *Config) { c.CookieDomain = ".example.com" }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mod(&cfg)
			_, err := New(cfg)
			if tc.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestCookieMaxAgeUsesAuthClock(t *testing.T) {
	p := newTestPKI(t, "alice")
	// Часы auth сдвинуты на 5 минут вперёд относительно системных.
	fixed := time.Now().Add(5 * time.Minute)
	a := newTestAuth(t, p, nil)
	a.now = func() time.Time { return fixed }
	r := newRouter(a)
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	ck := w.Result().Cookies()[0]
	if ck.MaxAge != int(defaultSessionTTL.Seconds()) {
		t.Fatalf("MaxAge = %d, want %d", ck.MaxAge, int(defaultSessionTTL.Seconds()))
	}
}

func TestSameSiteStrictInCookie(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, func(c *Config) { c.SameSite = http.SameSiteStrictMode })
	gin.SetMode(gin.TestMode)
	r := newRouter(a)
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	ck := w.Result().Cookies()[0]
	if ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("SameSite = %v", ck.SameSite)
	}
}

func TestRateLimiterBounded(t *testing.T) {
	now := time.Now()
	l := newRateLimiter(1, time.Minute, func() time.Time { return now })
	for i := 0; i < maxRateLimitEntries+100; i++ {
		if !l.allow(fmt.Sprintf("10.0.%d.%d", i/256, i%256)) {
			t.Fatal("fresh key should be allowed")
		}
	}
	l.mu.Lock()
	n := len(l.entries)
	l.mu.Unlock()
	if n > maxRateLimitEntries {
		t.Fatalf("limiter map = %d, cap %d", n, maxRateLimitEntries)
	}
	// Длинный ключ не раздувает map.
	l2 := newRateLimiter(1, time.Minute, func() time.Time { return now })
	l2.allow(strings.Repeat("k", 10000))
	l2.mu.Lock()
	for k := range l2.entries {
		if len(k) > 128 {
			t.Fatalf("key len = %d", len(k))
		}
	}
	l2.mu.Unlock()
}
