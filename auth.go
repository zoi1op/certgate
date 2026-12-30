package certgate

import (
	"crypto/rand"
	"crypto/x509"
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

// Authenticator проверяет сертификаты и ведёт сессии.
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

// New проверяет настройки и подставляет значения по умолчанию.
func New(cfg Config) (*Authenticator, error) {
	if cfg.CA == nil || cfg.CA.roots == nil || cfg.CA.intermediates == nil {
		return nil, errors.New("certgate: Config.CA is required (use LoadCAFile or ParseCA)")
	}
	if len(cfg.Allowed) == 0 && cfg.Access == nil {
		return nil, errors.New("certgate: Config.Allowed or Config.Access is required")
	}
	if f, ok := cfg.Access.(AccessFunc); ok && f == nil {
		return nil, errors.New("certgate: nil AccessFunc")
	}
	if f, ok := cfg.Identity.(IdentityFunc); ok && f == nil {
		return nil, errors.New("certgate: nil IdentityFunc")
	}
	if len(cfg.SessionSecret) < 32 {
		return nil, errors.New("certgate: Config.SessionSecret must be at least 32 bytes")
	}

	a := &Authenticator{cfg: cfg, now: time.Now}
	if cfg.SessionLimit < 0 {
		return nil, errors.New("certgate: negative Config.SessionLimit")
	}
	if cfg.SessionLimit > 0 {
		if cfg.Sessions == nil {
			a.cfg.Sessions = NewMemorySessions()
		} else if _, ok := cfg.Sessions.(LimitedSessionManager); !ok {
			return nil, errors.New("certgate: SessionLimit requires a LimitedSessionManager")
		}
	}
	if f, ok := cfg.Presence.(PresenceFunc); ok && f == nil {
		return nil, errors.New("certgate: nil PresenceFunc")
	}
	if cfg.PresenceTimeout < 0 {
		return nil, errors.New("certgate: negative Config.PresenceTimeout")
	}
	if cfg.PresenceTimeout == 0 {
		a.cfg.PresenceTimeout = 2 * time.Second
	}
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
	if err := a.configureVPN(); err != nil {
		return nil, err
	}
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

// RegisterRoutes добавляет маршруты входа и выхода.
func (a *Authenticator) RegisterRoutes(router gin.IRouter) {
	router.GET(a.cfg.LoginPath, a.LoginHandler())
	router.POST(a.cfg.LogoutPath, a.LogoutHandler())
}

// LoginHandler проверяет цепочку и отпечаток, выдаёт куку и отправляет на next.
func (a *Authenticator) LoginHandler() gin.HandlerFunc {
	return a.observe("login", func(c *gin.Context) {
		next := a.SafeNext(c.Query(a.cfg.NextParam))
		ip := a.clientIP(c.Request)
		ua := truncate(c.Request.UserAgent(), maxUserAgentLen)

		allowed, limitErr := a.allowLogin(c.Request.Context(), ip)
		if !allowed || limitErr != nil {
			f := Failure{
				Kind:     FailureRateLimited,
				Status:   http.StatusTooManyRequests,
				Reason:   "too many login attempts",
				Next:     next,
				ClientIP: ip,
			}
			if limitErr != nil {
				f.Kind, f.Status = FailureProviderUnavailable, http.StatusServiceUnavailable
				f.Reason, f.Err = "rate limiter unavailable", limitErr
			}
			a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Next: next, Reason: string(f.Kind)})
			a.fail(c, f)
			return
		}

		var leaf *x509.Certificate
		var vpnBinding string
		verifyRequest := c.Request
		if a.cfg.VPN == nil {
			leaf = a.clientCertificate(c.Request)
		} else {
			identity, err := a.resolveVPN(c.Request)
			if err != nil {
				f := Failure{
					Kind:     FailureNoVPN,
					Status:   http.StatusUnauthorized,
					Reason:   "active VPN connection required",
					Err:      err,
					Next:     next,
					ClientIP: ip,
				}
				a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Next: next, Reason: string(f.Kind)})
				a.fail(c, f)
				return
			}
			leaf = identity.Certificate
			vpnBinding = identity.binding()
			// Цепочка браузера к VPN не относится.
			verifyRequest = &http.Request{}
		}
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
		if err := a.verifyChain(verifyRequest, leaf); err != nil {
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

		if _, ok := a.allowedFor(info.Fingerprint); len(a.allowed) != 0 && !ok {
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

		user, err := a.resolveUser(c.Request.Context(), info)
		if err != nil {
			f := providerFailure(err, ip)
			f.Certificate, f.Next = &info, next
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

		sess.VPNBinding = vpnBinding
		if a.cfg.VPN == nil {
			sess.AuthenticatedAt = sess.IssuedAt
		}
		sess.UserID = user.ID
		if err := a.checkPresence(c.Request.Context(), sess); err != nil {
			f := presenceFailure(err, ip)
			f.Certificate, f.Next = &info, next
			a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Certificate: &info, Next: next, Reason: string(f.Kind)})
			a.fail(c, f)
			return
		}
		if a.Sessions() != nil {
			if err := a.registerSession(c.Request.Context(), sess); err != nil {
				if errors.Is(err, ErrSessionLimit) {
					a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Certificate: &info, Next: next, Reason: string(FailureSessionLimit)})
					a.fail(c, Failure{Kind: FailureSessionLimit, Status: http.StatusConflict, Reason: "session limit reached",
						ClientIP: ip, Certificate: &info, Next: next, Err: err})
					return
				}
				a.emit(Event{Action: ActionLoginFailed, ClientIP: ip, UserAgent: ua, Certificate: &info, Next: next, Reason: "session store unavailable"})
				a.storeFailure(c, err, false)
				return
			}
		}
		setAuthContext(c, sess, user)
		a.setSessionCookie(c.Writer, sess)
		a.emit(Event{Action: ActionLoginOK, ClientIP: ip, UserAgent: ua, Certificate: &info, Next: next})
		if a.cfg.SuccessHandler != nil {
			a.cfg.SuccessHandler(c, sess)
			return
		}
		c.Redirect(http.StatusSeeOther, next)
	})
}

// LogoutHandler отзывает сессию. Нужен POST с токеном в X-CSRF-Token или поле csrf.
func (a *Authenticator) LogoutHandler() gin.HandlerFunc {
	return a.observe("logout", func(c *gin.Context) {
		if c.Request.Method != http.MethodPost {
			markFailure(c, "method_not_allowed")
			c.AbortWithStatusJSON(http.StatusMethodNotAllowed, gin.H{"error": "method_not_allowed"})
			return
		}
		ip := a.clientIP(c.Request)
		ua := truncate(c.Request.UserAgent(), maxUserAgentLen)
		// Выйти можно и без токена или VPN.
		sess, ok, err := a.cookieSession(c.Request)
		if err != nil {
			a.storeFailure(c, err, true)
			return
		}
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
		if err := a.revoke(c.Request.Context(), sess); err != nil {
			a.storeFailure(c, err, true)
			return
		}
		a.clearSessionCookie(c.Writer)
		a.emit(Event{Action: ActionLogout, ClientIP: ip, UserAgent: ua, Certificate: &info})
		c.Redirect(http.StatusSeeOther, a.cfg.DefaultNext)
	})
}

// Require отправляет на вход, если сессии нет.
func (a *Authenticator) Require() gin.HandlerFunc {
	return a.require(false)
}

// RequireAPI возвращает 401, если сессии нет.
func (a *Authenticator) RequireAPI() gin.HandlerFunc {
	return a.require(true)
}

func (a *Authenticator) require(api bool) gin.HandlerFunc {
	return a.observe("session", func(c *gin.Context) {
		sess, user, ok, err := a.sessionFromRequest(c.Request)
		switch {
		case err == errAccessDenied:
			a.clearSessionCookie(c.Writer)
			a.fail(c, providerFailure(err, a.clientIP(c.Request)))
			return
		case errors.Is(err, errProviderUnavailable):
			a.fail(c, providerFailure(err, a.clientIP(c.Request)))
			return
		case err == errTokenAbsent:
			a.clearSessionCookie(c.Writer)
		case errors.Is(err, errPresenceUnavailable):
			a.fail(c, presenceFailure(err, a.clientIP(c.Request)))
			return
		case err != nil:
			a.storeFailure(c, err, false)
			return
		}
		if !ok {
			markFailure(c, FailureNoSession)
			if api {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			} else {
				next := a.SafeNext(c.Request.URL.RequestURI())
				c.Redirect(http.StatusSeeOther, a.LoginURL(next))
				c.Abort()
			}
			return
		}
		c.Set(sessionContextKey, sess)
		setAuthContext(c, sess, user)
	})
}

// CSRF проверяет X-CSRF-Token или поле csrf. Ставь после Require или RequireAPI.
func (a *Authenticator) CSRF() gin.HandlerFunc {
	return a.observe("csrf", func(c *gin.Context) {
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
	})
}

// SessionFrom достаёт сессию из контекста Gin.
func SessionFrom(c *gin.Context) (Session, bool) {
	if c.Request == nil {
		return Session{}, false
	}
	return SessionFromContext(c.Request.Context())
}

func (a *Authenticator) csrfFromRequest(c *gin.Context) string {
	if token := c.GetHeader("X-CSRF-Token"); token != "" {
		return token
	}
	return c.PostForm("csrf")
}

func presenceFailure(err error, ip string) Failure {
	if err == errTokenAbsent {
		return Failure{Kind: FailureTokenAbsent, Status: http.StatusUnauthorized, Reason: "token is not present", ClientIP: ip}
	}
	return Failure{Kind: FailurePresenceUnavailable, Status: http.StatusServiceUnavailable,
		Reason: "token presence check unavailable", ClientIP: ip, Err: err}
}

func (a *Authenticator) storeFailure(c *gin.Context, err error, logout bool) {
	ip := a.clientIP(c.Request)
	if logout {
		a.emit(Event{Action: ActionLogoutFailed, ClientIP: ip, Reason: "session store unavailable"})
	}
	a.fail(c, Failure{Kind: FailureInternal, Status: http.StatusServiceUnavailable,
		Reason: "session store unavailable", ClientIP: ip, Err: err})
}

func (a *Authenticator) fail(c *gin.Context, f Failure) {
	markFailure(c, f.Kind)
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

// ClientIPFromHeaders берёт первый корректный IP или RemoteAddr.
// Используй только заголовки, которые прокси перезаписывает.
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

var newSessionID = func() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", raw[:]), nil
}
