package certgate

import (
	"context"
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

const (
	csrfDomain         = "certgate-csrf|"
	vpnCookieMACPrefix = "vpn-session:v1|"
)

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
	// Куки VPN и обычного входа подписываем по-разному.
	if a.cfg.VPN != nil {
		mac.Write([]byte(vpnCookieMACPrefix))
	}
	if a.cfg.Sessions != nil {
		mac.Write([]byte("managed-session:v1|"))
	}
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// encodeSession кодирует данные и подпись в base64url.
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
	s, ok, _ := a.checkSession(context.Background(), token)
	return s, ok
}

func (a *Authenticator) checkSession(ctx context.Context, token string) (Session, bool, error) {
	s, ok := a.parseSession(token)
	if !ok {
		return Session{}, false, nil
	}
	now := a.now()
	var revoked bool
	if store, ok := a.revocations.(ContextRevocationStore); ok {
		var err error
		revoked, err = store.IsRevokedContext(ctx, s.ID, now)
		if err != nil {
			return Session{}, false, err
		}
	} else {
		revoked = a.revocations.IsRevoked(s.ID, now)
	}
	if revoked {
		return Session{}, false, nil
	}
	if manager := a.Sessions(); manager != nil {
		active, err := manager.Active(ctx, sessionRecord(s))
		if err != nil || !active {
			return Session{}, false, err
		}
	}
	return s, true, nil
}

func (a *Authenticator) parseSession(token string) (Session, bool) {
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
	// Сертификат убрали из Allowed - сессия сразу мертва.
	if _, ok := a.allowedFor(s.Fingerprint); len(a.allowed) != 0 && !ok {
		return Session{}, false
	}
	return s, true
}

// SessionFromRequest проверяет куку, VPN и токен. Если токен снят, сессия отзывается.
func (a *Authenticator) SessionFromRequest(r *http.Request) (Session, bool) {
	s, _, ok, _ := a.sessionFromRequest(r)
	return s, ok
}

func (a *Authenticator) cookieSession(r *http.Request) (Session, bool, error) {
	c, err := r.Cookie(a.cfg.CookieName)
	if err != nil || c.Value == "" {
		return Session{}, false, nil
	}
	return a.checkSession(r.Context(), c.Value)
}

func (a *Authenticator) sessionFromRequest(r *http.Request) (Session, Identity, bool, error) {
	s, ok, err := a.cookieSession(r)
	if !ok {
		return Session{}, Identity{}, false, err
	}
	if a.cfg.VPN != nil {
		id, err := a.resolveVPN(r)
		if err != nil || id.binding() != s.VPNBinding || Fingerprint(id.Certificate) != s.Fingerprint {
			return Session{}, Identity{}, false, nil
		}
	}
	var user Identity
	if a.cfg.Access != nil || a.cfg.Identity != nil || s.UserID != "" {
		user, err = a.resolveUser(r.Context(), a.certificateInfoFromSession(s))
		// Старую сессию нельзя передать другому сотруднику.
		if err == nil && user.ID != s.UserID {
			err = errAccessDenied
		}
	}
	if err == nil {
		err = a.checkPresence(r.Context(), s)
	}
	if err != nil {
		if err == errTokenAbsent || err == errAccessDenied {
			if revokeErr := a.revoke(r.Context(), s); revokeErr != nil {
				return Session{}, Identity{}, false, revokeErr
			}
			reason := FailureTokenAbsent
			if err == errAccessDenied {
				reason = FailureAccessDenied
			}
			info := a.certificateInfoFromSession(s)
			a.emit(Event{Action: ActionSessionRevoked, ClientIP: a.clientIP(r),
				UserAgent: truncate(r.UserAgent(), maxUserAgentLen), Certificate: &info, Reason: string(reason)})
		}
		return Session{}, Identity{}, false, err
	}
	return s, user, true, nil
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
