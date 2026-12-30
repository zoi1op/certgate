package certgate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type testPKI struct {
	caPEM   []byte
	caDER   []byte
	ca      *CA
	leafPEM []byte
	leafKey []byte
	leaf    *x509.Certificate
	fp      string
}

func newTestPKI(t *testing.T, cn string) testPKI {
	t.Helper()
	now := time.Now()
	serial := func() *big.Int { n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62)); return n }

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}

	root, _ := x509.ParseCertificate(rootDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	keyDER, _ := x509.MarshalECPrivateKey(leafKey)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	ca, err := ParseCA(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leafDER)
	return testPKI{
		caPEM:   caPEM,
		caDER:   rootDER,
		ca:      ca,
		leafPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		leafKey: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		leaf:    leaf,
		fp:      hex.EncodeToString(sum[:]),
	}
}

var testSecret = []byte("0123456789abcdef0123456789abcdef")

func newTestAuth(t *testing.T, p testPKI, mod func(*Config)) *Authenticator {
	t.Helper()
	cfg := Config{
		CA:            p.ca,
		Allowed:       []PinnedCert{{SHA256: p.fp, Label: "test token"}},
		SessionSecret: testSecret,
	}
	if mod != nil {
		mod(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func newRouter(a *Authenticator) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	a.RegisterRoutes(r)
	r.GET("/panel", a.Require(), func(c *gin.Context) {
		s, _ := SessionFrom(c)
		c.String(http.StatusOK, "panel:"+s.CommonName)
	})
	r.GET("/api/me", a.RequireAPI(), func(c *gin.Context) {
		s, _ := SessionFrom(c)
		c.JSON(http.StatusOK, gin.H{"cn": s.CommonName})
	})
	r.POST("/api/act", a.RequireAPI(), a.CSRF(), func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})
	return r
}

func TestParseCA(t *testing.T) {
	p := newTestPKI(t, "alice")
	if p.ca.roots == nil || p.ca.intermediates == nil {
		t.Fatal("ca pools not initialised")
	}
	if _, err := ParseCA([]byte("not a pem")); err == nil {
		t.Fatal("expected error for empty bundle")
	}
	if _, err := ParseCA(p.leafPEM); err == nil {
		t.Fatal("expected error for non-CA cert")
	}
}

func TestConfigValidation(t *testing.T) {
	p := newTestPKI(t, "alice")
	cases := []struct {
		name string
		mod  func(*Config)
	}{
		{"no CA", func(c *Config) { c.CA = nil }},
		{"no allowed", func(c *Config) { c.Allowed = nil }},
		{"short secret", func(c *Config) { c.SessionSecret = []byte("short") }},
		{"bad fingerprint", func(c *Config) { c.Allowed = []PinnedCert{{SHA256: "xyz"}} }},
		{"same paths", func(c *Config) { c.LoginPath = "/x"; c.LogoutPath = "/x" }},
		{"bad next", func(c *Config) { c.DefaultNext = "https://evil.example" }},
		{"http login url", func(c *Config) { c.LoginBaseURL = "http://auth.example.com" }},
		{"bad cookie name", func(c *Config) { c.CookieName = "bad name" }},
		{"bad cert format", func(c *Config) { c.ClientCertFormat = "xml" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{CA: p.ca, Allowed: []PinnedCert{{SHA256: p.fp}}, SessionSecret: testSecret}
			tc.mod(&cfg)
			if _, err := New(cfg); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestLoginDirectTLS(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, nil)
	r := newRouter(a)

	req := httptest.NewRequest(http.MethodGet, "/auth/login?next=%2Fpanel", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/panel" {
		t.Fatalf("location = %q", loc)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "certgate_session" {
		t.Fatalf("unexpected cookies: %+v", cookies)
	}
	ck := cookies[0]
	if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode {
		t.Fatalf("weak cookie flags: %+v", ck)
	}
	s, ok := a.decodeSession(ck.Value)
	if !ok || s.CommonName != "alice" || s.Fingerprint != p.fp {
		t.Fatalf("bad session: %+v ok=%v", s, ok)
	}
	if len(a.CSRFToken(s)) != 32 {
		t.Fatal("csrf token should be 32 hex chars")
	}

	// С кукой панель пускает.
	req = httptest.NewRequest(http.MethodGet, "/panel", nil)
	req.AddCookie(ck)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "panel:alice" {
		t.Fatalf("panel = %d %q", w.Code, w.Body.String())
	}
}

func TestNoCertAndUntrustedAndUnpinned(t *testing.T) {
	p := newTestPKI(t, "alice")
	other := newTestPKI(t, "mallory")
	a := newTestAuth(t, p, nil)
	r := newRouter(a)

	// Без сертификата.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no cert = %d", w.Code)
	}

	// Чужой CA.
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{other.leaf}}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("untrusted = %d", w.Code)
	}

	// Свой CA, но отпечатка нет в Allowed.
	p2 := newTestPKI(t, "bob")
	a2 := newTestAuth(t, p2, func(c *Config) { c.CA = p.ca })
	req = httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p2.leaf}}
	w = httptest.NewRecorder()
	newRouter(a2).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unpinned = %d", w.Code)
	}
}

// В httptest адрес клиента по умолчанию 192.0.2.1.
func trustTestProxy(c *Config) {
	c.TrustedProxies = []string{"192.0.2.1"}
}

func TestLoginViaProxyHeaders(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, trustTestProxy)
	r := newRouter(a)
	derB64 := base64.StdEncoding.EncodeToString(p.leaf.Raw)

	// Маркер + base64 DER - пускает.
	req := httptest.NewRequest(http.MethodGet, "/auth/login?next=/panel", nil)
	req.Header.Set("X-Certgate-Auth", "mtls")
	req.Header.Set("X-Client-Cert-Der-B64", derB64)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("proxy login = %d body=%s", w.Code, w.Body.String())
	}

	// Без маркера заголовку не верим.
	req = httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.Header.Set("X-Client-Cert-Der-B64", derB64)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no marker = %d", w.Code)
	}

	// Неразвёрнутый плейсхолдер Caddy = сертификата нет.
	req = httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.Header.Set("X-Certgate-Auth", "mtls")
	req.Header.Set("X-Client-Cert-Der-B64", "{http.request.tls.client.certificate_der_base64}")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("placeholder = %d", w.Code)
	}

	// PEM из заголовка nginx после URL-кодирования.
	aPEM := newTestAuth(t, p, func(c *Config) {
		trustTestProxy(c)
		c.ClientCertFormat = CertFormatURLPEM
	})
	req = httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.Header.Set("X-Certgate-Auth", "mtls")
	req.Header.Set("X-Client-Cert-Der-B64", url.PathEscape(string(p.leafPEM)))
	w = httptest.NewRecorder()
	newRouter(aPEM).ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("url-pem login = %d", w.Code)
	}
}

func TestRequireAndAPIAndCSRF(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, func(c *Config) { c.LoginBaseURL = "https://auth.example.com:8443" })
	r := newRouter(a)

	// Без сессии - редирект на внешний логин с next.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/panel?tab=1", nil))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("require = %d", w.Code)
	}
	wantLoc := "https://auth.example.com:8443/auth/login?next=%2Fpanel%3Ftab%3D1"
	if loc := w.Header().Get("Location"); loc != wantLoc {
		t.Fatalf("location = %q, want %q", loc, wantLoc)
	}

	// Без сессии - API 401.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/me", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("api = %d", w.Code)
	}

	// Логинимся.
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	ck := w.Result().Cookies()[0]
	s, _ := a.decodeSession(ck.Value)
	csrf := a.CSRFToken(s)

	// API с сессией.
	req = httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.AddCookie(ck)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"cn":"alice"`) {
		t.Fatalf("api me = %d %s", w.Code, w.Body.String())
	}

	// POST без CSRF - 403.
	req = httptest.NewRequest(http.MethodPost, "/api/act", nil)
	req.AddCookie(ck)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("csrf missing = %d", w.Code)
	}

	// С заголовком - ок.
	req = httptest.NewRequest(http.MethodPost, "/api/act", nil)
	req.AddCookie(ck)
	req.Header.Set("X-CSRF-Token", csrf)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("csrf header = %d", w.Code)
	}

	// С формой - ок.
	form := url.Values{"csrf": {csrf}}
	req = httptest.NewRequest(http.MethodPost, "/api/act", strings.NewReader(form.Encode()))
	req.AddCookie(ck)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("csrf form = %d", w.Code)
	}
}

func TestLogout(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, func(c *Config) { c.CookieDomain = ".example.com" })
	r := newRouter(a)

	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	ck := w.Result().Cookies()[0]
	if ck.Domain != "example.com" {
		t.Fatalf("cookie domain = %q", ck.Domain)
	}
	s, _ := a.decodeSession(ck.Value)

	// Плохой CSRF.
	bad := url.Values{"csrf": {strings.Repeat("0", 32)}}
	req = httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(bad.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(ck)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("logout bad csrf = %d", w.Code)
	}

	// Хороший CSRF - кука стирается.
	good := url.Values{"csrf": {a.CSRFToken(s)}}
	req = httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(good.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(ck)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("logout = %d", w.Code)
	}
	cleared := w.Result().Cookies()[0]
	if cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("cookie not cleared: %+v", cleared)
	}
}

func TestSessionSecurity(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, nil)
	now := time.Now()
	a.now = func() time.Time { return now }

	sess, err := a.newSession(p.leaf, p.fp, "01")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := a.encodeSession(sess)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.decodeSession(tok); !ok {
		t.Fatal("valid session rejected")
	}
	// Подделанная подпись.
	if _, ok := a.decodeSession(tok + "x"); ok {
		t.Fatal("tampered signature accepted")
	}
	// Чужой секрет.
	b := newTestAuth(t, p, func(c *Config) { c.SessionSecret = []byte("another-secret-another-secret-32b") })
	if _, ok := b.decodeSession(tok); ok {
		t.Fatal("session accepted with wrong key")
	}
	// Протухла.
	a.now = func() time.Time { return now.Add(13 * time.Hour) }
	if _, ok := a.decodeSession(tok); ok {
		t.Fatal("expired session accepted")
	}
	a.now = func() time.Time { return now }

	// Сертификат убрали из Allowed - сессия мертва.
	a.allowed = []PinnedCert{{SHA256: strings.Repeat("0", 64)}}
	if _, ok := a.decodeSession(tok); ok {
		t.Fatal("revoked cert session accepted")
	}
}

func TestSessionNotLongerThanCert(t *testing.T) {
	p := newTestPKI(t, "alice")
	p.leaf.NotAfter = time.Now().Add(10 * time.Minute)
	a := newTestAuth(t, p, func(c *Config) { c.SessionTTL = 12 * time.Hour })
	s, err := a.newSession(p.leaf, p.fp, "01")
	if err != nil {
		t.Fatal(err)
	}
	if s.ExpiresAt > p.leaf.NotAfter.Unix()+1 {
		t.Fatalf("session outlives cert: %d > %d", s.ExpiresAt, p.leaf.NotAfter.Unix())
	}
}

func TestRateLimit(t *testing.T) {
	p := newTestPKI(t, "alice")
	now := time.Now()
	var mu sync.Mutex
	events := 0
	a := newTestAuth(t, p, func(c *Config) {
		c.RateLimit = 2
		c.RateLimitWindow = time.Minute
		c.OnEvent = func(Event) { mu.Lock(); events++; mu.Unlock() }
	})
	a.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	r := newRouter(a)

	send := func() int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
		return w.Code
	}
	if send() != http.StatusUnauthorized || send() != http.StatusUnauthorized {
		t.Fatal("first two attempts should reach the cert check")
	}
	if got := send(); got != http.StatusTooManyRequests {
		t.Fatalf("third attempt = %d, want 429", got)
	}
	now = now.Add(61 * time.Second)
	if got := send(); got != http.StatusUnauthorized {
		t.Fatalf("after window = %d, want 401", got)
	}
	if events != 4 {
		t.Fatalf("events = %d, want 4", events)
	}
}

func TestRateLimitDisabled(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, func(c *Config) { c.RateLimit = -1 })
	for i := 0; i < 100; i++ {
		if !a.limiter.allow("1.2.3.4") {
			t.Fatal("negative RateLimit should disable limiting")
		}
	}
}

func TestSafeNext(t *testing.T) {
	a := newTestAuth(t, newTestPKI(t, "alice"), func(c *Config) { c.DefaultNext = "/home" })
	ok := map[string]string{
		"/panel":           "/panel",
		"/panel?tab=1#top": "/panel?tab=1#top",
		"/a/b":             "/a/b",
		"":                 "/home",
		"https://evil.com": "/home",
		"//evil.com":       "/home",
		"/\\evil.com":      "/home",
		"javascript:alert": "/home",
		"/panel\r\nX: y":   "/home",
		"/auth/login":      "/home",
		"/auth/logout":     "/home",
		"/../etc/passwd":   "/../etc/passwd",
	}
	for in, want := range ok {
		if got := a.SafeNext(in); got != want {
			t.Errorf("SafeNext(%q) = %q, want %q", in, got, want)
		}
	}
	if got := a.LoginURL("https://evil.com"); got != "/auth/login?next=%2Fhome" {
		t.Errorf("LoginURL = %q", got)
	}
}

func TestClientIPFromHeaders(t *testing.T) {
	fn := ClientIPFromHeaders("CF-Connecting-IP", "X-Forwarded-For")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	if got := fn(req); got != "10.0.0.1" {
		t.Fatalf("fallback = %q", got)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
	if got := fn(req); got != "203.0.113.9" {
		t.Fatalf("xff = %q", got)
	}
	req.Header.Set("CF-Connecting-IP", "198.51.100.7")
	if got := fn(req); got != "198.51.100.7" {
		t.Fatalf("cf = %q", got)
	}
}

func TestEventAudit(t *testing.T) {
	p := newTestPKI(t, "alice")
	var got []Event
	a := newTestAuth(t, p, func(c *Config) { c.OnEvent = func(e Event) { got = append(got, e) } })
	r := newRouter(a)
	req := httptest.NewRequest(http.MethodGet, "/auth/login?next=/panel", nil)
	req.Header.Set("User-Agent", "test-agent")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if len(got) != 1 || got[0].Action != ActionLoginOK || got[0].Certificate == nil || got[0].Certificate.Label != "test token" {
		t.Fatalf("events = %+v", got)
	}
}

func TestUnknownAlgorithmFallback(t *testing.T) {
	// Имитируем ГОСТ: подменяем OID ключа корня на незнакомый Go.
	p := newTestPKI(t, "gost-user")
	ecOID := []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
	unknownOID := []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x02}
	patched := bytes.Replace(p.caDER, ecOID, unknownOID, 1)
	if bytes.Equal(patched, p.caDER) {
		t.Fatal("SPKI oid not found")
	}
	ca, err := ParseCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: patched}))
	if err != nil {
		t.Fatalf("parse CA with unknown key algorithm: %v", err)
	}
	a := newTestAuth(t, p, func(c *Config) { c.CA = ca })

	// Лист в Allowed и в сроке - пускаем, несмотря на неизвестный алгоритм цепочки.
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	if err := a.verifyChain(req, p.leaf); err != nil {
		t.Fatalf("verifyChain with unknown CA algorithm: %v", err)
	}
	w := httptest.NewRecorder()
	newRouter(a).ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("unknown alg pinned = %d body=%s", w.Code, w.Body.String())
	}

	// Без пина - всё равно 403.
	b := newTestAuth(t, p, func(c *Config) {
		c.CA = ca
		c.Allowed = []PinnedCert{{SHA256: strings.Repeat("1", 64)}}
	})
	w = httptest.NewRecorder()
	newRouter(b).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unknown alg unpinned = %d", w.Code)
	}
}

func TestVerifyChainHook(t *testing.T) {
	p := newTestPKI(t, "alice")
	var calls int
	var gotCAs int
	a := newTestAuth(t, p, func(c *Config) {
		c.VerifyChain = func(leaf *x509.Certificate, cas []*x509.Certificate) error {
			calls++
			gotCAs = len(cas)
			if leaf.Subject.CommonName != "alice" {
				return errors.New("nope")
			}
			return nil
		}
	})
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	newRouter(a).ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther || calls != 1 || gotCAs != 1 {
		t.Fatalf("hook: status=%d calls=%d cas=%d", w.Code, calls, gotCAs)
	}

	// Хук вернул ошибку - 403, даже если лист в Allowed.
	b := newTestAuth(t, p, func(c *Config) {
		c.VerifyChain = func(*x509.Certificate, []*x509.Certificate) error {
			return errors.New("bad gost signature")
		}
	})
	w = httptest.NewRecorder()
	newRouter(b).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("hook error = %d", w.Code)
	}

	// Срок действия проверяется и при своём хуке.
	p.leaf.NotAfter = time.Now().Add(-time.Minute)
	w = httptest.NewRecorder()
	newRouter(a).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expired with hook = %d", w.Code)
	}
}

func TestLoadCAFiles(t *testing.T) {
	p := newTestPKI(t, "alice")
	dir := t.TempDir()
	var paths []string
	for i := 0; i < 2; i++ {
		path := filepath.Join(dir, fmt.Sprintf("ca%d.pem", i))
		if err := os.WriteFile(path, p.caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	ca, err := LoadCAFiles(paths...)
	if err != nil || ca == nil {
		t.Fatalf("LoadCAFiles: %v", err)
	}
	if _, err := LoadCAFile(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestExpiredCertRejected(t *testing.T) {
	p := newTestPKI(t, "alice")
	p.leaf.NotAfter = time.Now().Add(-time.Minute)
	a := newTestAuth(t, p, nil)
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	newRouter(a).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expired cert = %d", w.Code)
	}
}

func TestSecureHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(SecureHeaders())
	r.GET("/", func(c *gin.Context) { c.String(http.StatusOK, "ok") })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, h := range []string{"Cache-Control", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if w.Header().Get(h) == "" {
			t.Errorf("missing header %s", h)
		}
	}
}

func TestFailureCustomHandler(t *testing.T) {
	p := newTestPKI(t, "alice")
	a := newTestAuth(t, p, func(c *Config) {
		c.FailureHandler = func(c *gin.Context, f Failure) {
			c.AbortWithStatusJSON(f.Status, gin.H{"kind": string(f.Kind)})
		}
	})
	w := httptest.NewRecorder()
	newRouter(a).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["kind"] != string(FailureNoCertificate) {
		t.Fatalf("body = %s", w.Body.String())
	}
}
