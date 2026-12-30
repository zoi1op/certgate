package certgate

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	defaultSessionTTL      = 12 * time.Hour
	defaultRateLimit       = 30
	defaultRateLimitWindow = time.Minute
	sessionContextKey      = "certgate.session"
	maxUserAgentLen        = 200
)

// Authenticator verifies client certificates and manages login sessions.
// Create it with New and register its handlers on a Gin engine.
type Authenticator struct {
	cfg            Config
	key            []byte
	allowed        []PinnedCert
	limiter        *rateLimiter
	trustedProxies []*net.IPNet
	revocations    RevocationStore
	sameSite       http.SameSite
	now            func() time.Time
}

// New validates cfg, applies defaults and returns an Authenticator.
func New(cfg Config) (*Authenticator, error) {
	if cfg.CA == nil || cfg.CA.roots == nil || cfg.CA.intermediates == nil {
		return nil, errors.New("certgate: Config.CA is required (use LoadCAFile or ParseCA)")
	}
	if len(cfg.Allowed) == 0 {
		return nil, errors.New("certgate: Config.Allowed must contain at least one pinned certificate")
	}
	if len(cfg.SessionSecret) < 32 {
		return nil, errors.New("certgate: Config.SessionSecret must be at least 32 bytes")
	}

	a := &Authenticator{cfg: cfg, now: time.Now}
	a.key = append([]byte(nil), cfg.SessionSecret...)
	a.allowed = make([]PinnedCert, 0, len(cfg.Allowed))
	for i, p := range cfg.Allowed {
		fp, ok := NormalizeFingerprint(p.SHA256)
		if !ok {
			return nil, fmt.Errorf("certgate: Allowed[%d] has invalid SHA-256 fingerprint %q", i, p.SHA256)
		}
		a.allowed = append(a.allowed, PinnedCert{SHA256: fp, Label: p.Label})
	}

	if a.cfg.SessionTTL == 0 {
		a.cfg.SessionTTL = defaultSessionTTL
	}
	if a.cfg.SessionTTL < time.Second {
		return nil, errors.New("certgate: Config.SessionTTL must be at least 1s")
	}
	if a.cfg.CookieName == "" {
		a.cfg.CookieName = "certgate_session"
	}
	if !validToken(a.cfg.CookieName) {
		return nil, fmt.Errorf("certgate: invalid Config.CookieName %q", a.cfg.CookieName)
	}
	a.cfg.CookieDomain = strings.TrimPrefix(strings.TrimSpace(a.cfg.CookieDomain), ".")
	if a.cfg.CookieDomain != "" && !validCookieDomain(a.cfg.CookieDomain) {
		return nil, fmt.Errorf("certgate: invalid Config.CookieDomain %q", a.cfg.CookieDomain)
	}
	if a.cfg.CookiePath == "" {
		a.cfg.CookiePath = "/"
	}
	if !strings.HasPrefix(a.cfg.CookiePath, "/") || strings.ContainsAny(a.cfg.CookiePath, "?#\r\n;") {
		return nil, fmt.Errorf("certgate: invalid Config.CookiePath %q", a.cfg.CookiePath)
	}
	// Префиксы куки накладывают свои требования, проверяем сразу.
	if strings.HasPrefix(a.cfg.CookieName, "__Host-") && (a.cfg.CookieDomain != "" || a.cfg.CookiePath != "/") {
		return nil, errors.New("certgate: __Host- cookie requires empty CookieDomain and CookiePath /")
	}
	if strings.HasPrefix(a.cfg.CookieName, "__Host-") && a.cfg.AllowInsecureHTTP {
		return nil, errors.New("certgate: __Host- cookie requires HTTPS (AllowInsecureHTTP is set)")
	}
	if strings.HasPrefix(a.cfg.CookieName, "__Secure-") && a.cfg.AllowInsecureHTTP {
		return nil, errors.New("certgate: __Secure- cookie requires HTTPS (AllowInsecureHTTP is set)")
	}

	switch a.cfg.SameSite {
	case 0, http.SameSiteDefaultMode, http.SameSiteLaxMode:
		a.sameSite = http.SameSiteLaxMode
	case http.SameSiteStrictMode:
		a.sameSite = http.SameSiteStrictMode
	case http.SameSiteNoneMode:
		if a.cfg.AllowInsecureHTTP {
			return nil, errors.New("certgate: SameSite=None requires HTTPS (AllowInsecureHTTP is set)")
		}
		a.sameSite = http.SameSiteNoneMode
	default:
		return nil, fmt.Errorf("certgate: unknown Config.SameSite %d", int(a.cfg.SameSite))
	}

	proxies, err := parseTrustedProxies(a.cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	a.trustedProxies = proxies
	a.revocations = a.cfg.Revocations
	if a.revocations == nil {
		a.revocations = NewMemoryRevocations()
	}

	if a.cfg.LoginPath == "" {
		a.cfg.LoginPath = "/auth/login"
	}
	if a.cfg.LogoutPath == "" {
		a.cfg.LogoutPath = "/auth/logout"
	}
	if err := validRoutePath("LoginPath", a.cfg.LoginPath); err != nil {
		return nil, err
	}
	if err := validRoutePath("LogoutPath", a.cfg.LogoutPath); err != nil {
		return nil, err
	}
	if a.cfg.LoginPath == a.cfg.LogoutPath {
		return nil, errors.New("certgate: Config.LoginPath and Config.LogoutPath must differ")
	}

	a.cfg.LoginBaseURL = strings.TrimRight(strings.TrimSpace(a.cfg.LoginBaseURL), "/")
	if a.cfg.LoginBaseURL != "" {
		u, err := url.Parse(a.cfg.LoginBaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("certgate: invalid Config.LoginBaseURL %q", a.cfg.LoginBaseURL)
		}
		if u.Scheme == "http" && !a.cfg.AllowInsecureHTTP {
			return nil, errors.New("certgate: Config.LoginBaseURL must use https unless Config.AllowInsecureHTTP is set")
		}
	}

	if a.cfg.NextParam == "" {
		a.cfg.NextParam = "next"
	}
	if !validToken(a.cfg.NextParam) {
		return nil, fmt.Errorf("certgate: invalid Config.NextParam %q", a.cfg.NextParam)
	}
	if a.cfg.DefaultNext == "" {
		a.cfg.DefaultNext = "/"
	}
	a.cfg.DefaultNext = strings.TrimSpace(a.cfg.DefaultNext)
	if got := safeNext(a.cfg.DefaultNext, "", a.cfg.LoginPath, a.cfg.LogoutPath); got != a.cfg.DefaultNext {
		return nil, fmt.Errorf("certgate: Config.DefaultNext must be a local absolute path, got %q", a.cfg.DefaultNext)
	}

	if a.cfg.MarkerHeader == "" {
		a.cfg.MarkerHeader = "X-Certgate-Auth"
	}
	if a.cfg.MarkerValue == "" {
		a.cfg.MarkerValue = "mtls"
	}
	if !validToken(a.cfg.MarkerHeader) {
		return nil, fmt.Errorf("certgate: invalid Config.MarkerHeader %q", a.cfg.MarkerHeader)
	}
	if a.cfg.ClientCertHeader == "" {
		a.cfg.ClientCertHeader = "X-Client-Cert-Der-B64"
	}
	if !validToken(a.cfg.ClientCertHeader) {
		return nil, fmt.Errorf("certgate: invalid Config.ClientCertHeader %q", a.cfg.ClientCertHeader)
	}
	if a.cfg.ClientCertFormat == "" {
		a.cfg.ClientCertFormat = CertFormatBase64DER
	}
	switch a.cfg.ClientCertFormat {
	case CertFormatBase64DER, CertFormatURLPEM:
	default:
		return nil, fmt.Errorf("certgate: unknown Config.ClientCertFormat %q", a.cfg.ClientCertFormat)
	}

	if a.cfg.RateLimit == 0 {
		a.cfg.RateLimit = defaultRateLimit
	}
	if a.cfg.RateLimitWindow == 0 {
		a.cfg.RateLimitWindow = defaultRateLimitWindow
	}
	if a.cfg.RateLimitWindow < 0 {
		return nil, errors.New("certgate: Config.RateLimitWindow must not be negative")
	}
	a.limiter = newRateLimiter(a.cfg.RateLimit, a.cfg.RateLimitWindow, func() time.Time { return a.now() })

	if a.cfg.FailureHandler == nil {
		a.cfg.FailureHandler = defaultFailureHandler
	}
	return a, nil
}

func defaultFailureHandler(c *gin.Context, f Failure) {
	c.AbortWithStatusJSON(f.Status, gin.H{"error": string(f.Kind), "message": f.Reason})
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r >= 0x7f {
			return false
		}
		switch r {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}

func validRoutePath(name, p string) error {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#\r\n\\") {
		return fmt.Errorf("certgate: Config.%s must be an absolute path without query or fragment", name)
	}
	return nil
}

func validCookieDomain(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

// parseTrustedProxies принимает IP ("10.0.0.5") и CIDR ("10.0.0.0/8").
func parseTrustedProxies(list []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				out = append(out, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
			} else {
				out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
			}
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("certgate: invalid Config.TrustedProxies entry %q", raw)
		}
		out = append(out, n)
	}
	return out, nil
}

// RegisterRoutes mounts the login and logout handlers on router.
func (a *Authenticator) RegisterRoutes(router gin.IRouter) {
	router.GET(a.cfg.LoginPath, a.LoginHandler())
	router.POST(a.cfg.LogoutPath, a.LogoutHandler())
}

// LoginHandler returns the Gin handler for the certificate login endpoint.
//
// It reads the client certificate, verifies its chain against the configured
// CA bundle, checks the pinned SHA-256 fingerprint, sets the session cookie and
// redirects (303) to a safe next path. Configure SuccessHandler to replace the
// redirect.
func (a *Authenticator) LoginHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		next := a.SafeNext(c.Query(a.cfg.NextParam))
		ip := a.clientIP(c.Request)
		ua := truncate(c.Request.UserAgent(), maxUserAgentLen)

		if !a.limiter.allow(ip) {
			f := Failure{
				Kind:     FailureRateLimited,
				Status:   http.StatusTooManyRequests,
				Reason:   "too many login attempts",
				Next:     next,
				ClientIP: ip,
			}
			a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Next: next, Reason: string(f.Kind)})
			a.fail(c, f)
			return
		}

		leaf := a.clientCertificate(c.Request)
		if leaf == nil {
			f := Failure{
				Kind:     FailureNoCertificate,
				Status:   http.StatusUnauthorized,
				Reason:   "client certificate is required",
				Next:     next,
				ClientIP: ip,
			}
			a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Next: next, Reason: string(f.Kind)})
			a.fail(c, f)
			return
		}

		info := a.certificateInfo(leaf)
		if err := a.verifyChain(c.Request, leaf); err != nil {
			f := Failure{
				Kind:        FailureUntrustedCertificate,
				Status:      http.StatusForbidden,
				Reason:      "client certificate is not trusted",
				Err:         err,
				Certificate: &info,
				Next:        next,
				ClientIP:    ip,
			}
			a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Certificate: &info, Next: next, Reason: string(f.Kind) + ": " + err.Error()})
			a.fail(c, f)
			return
		}

		if _, ok := a.allowedFor(info.Fingerprint); !ok {
			f := Failure{
				Kind:        FailureCertificateNotAllowed,
				Status:      http.StatusForbidden,
				Reason:      "client certificate is not allowed",
				Certificate: &info,
				Next:        next,
				ClientIP:    ip,
			}
			a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Certificate: &info, Next: next, Reason: string(f.Kind)})
			a.fail(c, f)
			return
		}

		sess, err := a.newSession(leaf, info.Fingerprint, info.SerialNumber)
		if err != nil {
			f := Failure{
				Kind:        FailureInternal,
				Status:      http.StatusInternalServerError,
				Reason:      "could not create session",
				Err:         err,
				Certificate: &info,
				Next:        next,
				ClientIP:    ip,
			}
			a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Certificate: &info, Next: next, Reason: string(f.Kind) + ": " + err.Error()})
			a.fail(c, f)
			return
		}

		a.setSessionCookie(c.Writer, sess)
		a.emit(Event{Action: ActionLoginOK, ClientIP: ip, UserAgent: ua, Certificate: &info, Next: next})
		if a.cfg.SuccessHandler != nil {
			a.cfg.SuccessHandler(c, sess)
			return
		}
		c.Redirect(http.StatusSeeOther, next)
	}
}

// LogoutHandler returns the Gin handler that clears the session. It requires
// POST and a valid CSRF token, supplied as the "csrf" form field or the
// X-CSRF-Token header. It responds with 303 to Config.DefaultNext.
func (a *Authenticator) LogoutHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodPost {
			c.AbortWithStatusJSON(http.StatusMethodNotAllowed, gin.H{"error": "method_not_allowed"})
			return
		}
		ip := a.clientIP(c.Request)
		ua := truncate(c.Request.UserAgent(), maxUserAgentLen)
		sess, ok := a.sessionFromRequest(c.Request)
		if !ok {
			a.clearSessionCookie(c.Writer)
			c.Redirect(http.StatusSeeOther, a.cfg.DefaultNext)
			return
		}
		info := a.certificateInfoFromSession(sess)
		if !a.ValidCSRF(sess, a.csrfFromRequest(c)) {
			f := Failure{
				Kind:        FailureInvalidCSRF,
				Status:      http.StatusForbidden,
				Reason:      "invalid CSRF token",
				Certificate: &info,
				Next:        a.cfg.DefaultNext,
				ClientIP:    ip,
			}
			a.emit(Event{Action: ActionLogoutFailed, ClientIP: ip, UserAgent: ua, Certificate: &info, Reason: string(f.Kind)})
			a.fail(c, f)
			return
		}
		a.revocations.Revoke(sess.ID, time.Unix(sess.ExpiresAt, 0))
		a.clearSessionCookie(c.Writer)
		a.emit(Event{Action: ActionLogout, ClientIP: ip, UserAgent: ua, Certificate: &info})
		c.Redirect(http.StatusSeeOther, a.cfg.DefaultNext)
	}
}

// Require is Gin middleware for browser routes. Without a valid session it
// redirects (303) to the login URL with next set to the current request URI.
// On success the session is stored in the context for SessionFrom.
func (a *Authenticator) Require() gin.HandlerFunc {
	return func(c *gin.Context) {
		sess, ok := a.sessionFromRequest(c.Request)
		if !ok {
			next := a.SafeNext(c.Request.URL.RequestURI())
			c.Redirect(http.StatusSeeOther, a.LoginURL(next))
			c.Abort()
			return
		}
		c.Set(sessionContextKey, sess)
		c.Next()
	}
}

// RequireAPI is Gin middleware for API routes. Without a valid session it
// responds with 401 JSON {"error":"unauthorized"}.
func (a *Authenticator) RequireAPI() gin.HandlerFunc {
	return func(c *gin.Context) {
		sess, ok := a.sessionFromRequest(c.Request)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Set(sessionContextKey, sess)
		c.Next()
	}
}

// CSRF is Gin middleware that requires a valid session (set by Require or
// RequireAPI) and a valid CSRF token in the X-CSRF-Token header or the "csrf"
// form field. Failures go through Config.FailureHandler.
func (a *Authenticator) CSRF() gin.HandlerFunc {
	return func(c *gin.Context) {
		sess, ok := SessionFrom(c)
		if !ok {
			f := Failure{
				Kind:     FailureNoSession,
				Status:   http.StatusUnauthorized,
				Reason:   "authentication required",
				Next:     a.SafeNext(c.Request.URL.RequestURI()),
				ClientIP: a.clientIP(c.Request),
			}
			a.fail(c, f)
			return
		}
		if !a.ValidCSRF(sess, a.csrfFromRequest(c)) {
			info := a.certificateInfoFromSession(sess)
			f := Failure{
				Kind:        FailureInvalidCSRF,
				Status:      http.StatusForbidden,
				Reason:      "invalid CSRF token",
				Certificate: &info,
				ClientIP:    a.clientIP(c.Request),
			}
			a.fail(c, f)
			return
		}
		c.Next()
	}
}

// SessionFrom returns the authenticated session stored by Require or
// RequireAPI.
func SessionFrom(c *gin.Context) (Session, bool) {
	v, ok := c.Get(sessionContextKey)
	if !ok {
		return Session{}, false
	}
	s, ok := v.(Session)
	return s, ok
}

func (a *Authenticator) csrfFromRequest(c *gin.Context) string {
	if token := c.GetHeader("X-CSRF-Token"); token != "" {
		return token
	}
	return c.PostForm("csrf")
}

func (a *Authenticator) fail(c *gin.Context, f Failure) {
	a.cfg.FailureHandler(c, f)
	c.Abort()
}

func (a *Authenticator) emit(e Event) {
	if e.Time.IsZero() {
		e.Time = a.now().UTC()
	}
	if a.cfg.OnEvent != nil {
		a.cfg.OnEvent(e)
	}
}

func (a *Authenticator) clientIP(r *http.Request) string {
	if a.cfg.ClientIP != nil {
		if ip := strings.TrimSpace(a.cfg.ClientIP(r)); ip != "" {
			return ip
		}
	}
	return remoteHost(r)
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ClientIPFromHeaders returns a Config.ClientIP function that reads the first
// valid IP from the given headers (in order) and falls back to RemoteAddr.
// Only use headers that your reverse proxy overwrites; otherwise clients can
// spoof them and bypass per-IP rate limiting.
func ClientIPFromHeaders(headers ...string) func(*http.Request) string {
	return func(r *http.Request) string {
		for _, h := range headers {
			v := r.Header.Get(h)
			if v == "" {
				continue
			}
			first := strings.TrimSpace(strings.Split(v, ",")[0])
			if ip := net.ParseIP(first); ip != nil {
				return first
			}
		}
		return remoteHost(r)
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// newSessionID exists so tests can replace randomness if ever needed.
var newSessionID = func() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", raw[:]), nil
}
