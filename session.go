package certgate

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const csrfDomain = "certgate-csrf|"

func (a *Authenticator) newSession(leaf *x509.Certificate, fp, serial string) (Session, error) {
	sid, err := newSessionID()
	if err != nil {
		return Session{}, err
	}
	now := a.now()
	ttl := a.cfg.SessionTTL
	// Сессия не должна пережить сам сертификат.
	if leaf.NotAfter.Before(now.Add(ttl)) {
		ttl = leaf.NotAfter.Sub(now)
	}
	if ttl < time.Second {
		return Session{}, errors.New("certgate: certificate expires too soon")
	}
	return Session{
		ID:            sid,
		Fingerprint:   fp,
		CommonName:    leaf.Subject.CommonName,
		Issuer:        leaf.Issuer.CommonName,
		SerialNumber:  serial,
		CertNotBefore: leaf.NotBefore.Unix(),
		CertNotAfter:  leaf.NotAfter.Unix(),
		IssuedAt:      now.Unix(),
		ExpiresAt:     now.Add(ttl).Unix(),
	}, nil
}

func (a *Authenticator) sign(payload []byte) string {
	mac := hmac.New(sha256.New, a.key)
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// encodeSession: base64url(json).base64url(hmac)
func (a *Authenticator) encodeSession(s Session) (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + a.sign([]byte(payload)), nil
}

// maxSessionToken - разумный предел длины куки.
const maxSessionToken = 8192

func (a *Authenticator) decodeSession(token string) (Session, bool) {
	if len(token) > maxSessionToken {
		return Session{}, false
	}
	payload, sig, ok := strings.Cut(token, ".")
	if !ok || payload == "" || sig == "" {
		return Session{}, false
	}
	want := a.sign([]byte(payload))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return Session{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Session{}, false
	}
	var s Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return Session{}, false
	}
	now := a.now().Unix()
	if s.ID == "" || s.Fingerprint == "" || s.ExpiresAt <= now || s.IssuedAt > now+60 {
		return Session{}, false
	}
	// Сессия не должна жить дольше сертификата, даже если конфиг поменяли.
	if s.CertNotAfter > 0 && now >= s.CertNotAfter {
		return Session{}, false
	}
	if s.CertNotBefore > 0 && now < s.CertNotBefore {
		return Session{}, false
	}
	// Отозвана логаутом.
	if a.revocations != nil && a.revocations.IsRevoked(s.ID, time.Unix(now, 0)) {
		return Session{}, false
	}
	// Сертификат убрали из Allowed - сессия сразу мертва.
	if _, ok := a.allowedFor(s.Fingerprint); !ok {
		return Session{}, false
	}
	return s, true
}

// SessionFromRequest читает сессию из куки запроса. Нет/битая/протухшая - false.
func (a *Authenticator) SessionFromRequest(r *http.Request) (Session, bool) {
	return a.sessionFromRequest(r)
}

func (a *Authenticator) sessionFromRequest(r *http.Request) (Session, bool) {
	c, err := r.Cookie(a.cfg.CookieName)
	if err != nil || c.Value == "" {
		return Session{}, false
	}
	return a.decodeSession(c.Value)
}

func (a *Authenticator) setSessionCookie(w http.ResponseWriter, s Session) {
	exp := time.Unix(s.ExpiresAt, 0)
	// Unix-время сессии округлено вниз, поэтому MaxAge округляем вверх.
	maxAge := int((exp.Sub(a.now()) + time.Second - 1) / time.Second)
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     a.cfg.CookieName,
		Value:    mustEncode(a.encodeSession(s)),
		Path:     a.cfg.CookiePath,
		Domain:   a.cfg.CookieDomain,
		MaxAge:   maxAge,
		Expires:  exp.UTC(),
		HttpOnly: true,
		Secure:   !a.cfg.AllowInsecureHTTP,
		SameSite: a.sameSite,
	})
}

func (a *Authenticator) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cfg.CookieName,
		Value:    "",
		Path:     a.cfg.CookiePath,
		Domain:   a.cfg.CookieDomain,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   !a.cfg.AllowInsecureHTTP,
		SameSite: a.sameSite,
	})
}

func mustEncode(token string, err error) string {
	if err != nil {
		return ""
	}
	return token
}

// CSRFToken - токен, привязанный к сессии: HMAC(secret, "certgate-csrf|"+sid), 32 hex.
func (a *Authenticator) CSRFToken(s Session) string {
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(csrfDomain + s.ID))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// ValidCSRF сверяет токен с сессией за константное время.
func (a *Authenticator) ValidCSRF(s Session, token string) bool {
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(a.CSRFToken(s))) == 1
}

// SafeNext возвращает raw, если это локальный путь (и не логин/логаут),
// иначе DefaultNext. Защита от open redirect.
func (a *Authenticator) SafeNext(raw string) string {
	return safeNext(raw, a.cfg.DefaultNext, a.cfg.LoginPath, a.cfg.LogoutPath)
}

func safeNext(raw, fallback, loginPath, logoutPath string) string {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 2048 {
		return fallback
	}
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.HasPrefix(v, "/\\") {
		return fallback
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == '\\' || r == ' ' {
			return fallback
		}
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return fallback
	}
	if u.Path == loginPath || u.Path == logoutPath {
		return fallback
	}
	return v
}

// LoginURL - ссылка на вход с next в query. Относительная, если LoginBaseURL пуст.
func (a *Authenticator) LoginURL(next string) string {
	next = a.SafeNext(next)
	q := url.Values{a.cfg.NextParam: {next}}.Encode()
	if a.cfg.LoginBaseURL != "" {
		return a.cfg.LoginBaseURL + a.cfg.LoginPath + "?" + q
	}
	return a.cfg.LoginPath + "?" + q
}
