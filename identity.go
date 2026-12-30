package certgate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

// AccessProvider проверяет допуск по отпечатку при входе и на каждом запросе.
type AccessProvider interface {
	Allowed(ctx context.Context, cert CertificateInfo) (bool, error)
}

// AccessFunc оборачивает функцию проверки доступа.
type AccessFunc func(context.Context, CertificateInfo) (bool, error)

// Allowed проверяет, разрешён ли вход с этим сертификатом.
func (f AccessFunc) Allowed(ctx context.Context, cert CertificateInfo) (bool, error) {
	return f(ctx, cert)
}

// IdentityProvider возвращает пустой ID, если сотрудник не найден.
type IdentityProvider interface {
	Resolve(ctx context.Context, cert CertificateInfo) (Identity, error)
}

// IdentityFunc оборачивает функцию поиска сотрудника.
type IdentityFunc func(context.Context, CertificateInfo) (Identity, error)

// Resolve ищет сотрудника по сертификату.
func (f IdentityFunc) Resolve(ctx context.Context, cert CertificateInfo) (Identity, error) {
	return f(ctx, cert)
}

// Identity содержит профиль сотрудника. В куку попадает только ID.
type Identity struct {
	ID          string `json:"id"`
	Username    string `json:"username,omitempty"`
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Department  string `json:"department,omitempty"`
}

type authContextKey struct{}

type authContext struct {
	session Session
	user    Identity
}

func setAuthContext(c *gin.Context, session Session, user Identity) {
	ctx := context.WithValue(c.Request.Context(), authContextKey{}, &authContext{session: session, user: user})
	c.Request = c.Request.WithContext(ctx)
}

// IdentityFromContext возвращает сотрудника в резолвере GraphQL или HTTP-обработчике.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	data, ok := ctx.Value(authContextKey{}).(*authContext)
	if !ok || data.user.ID == "" {
		return Identity{}, false
	}
	return data.user, true
}

// SessionFromContext возвращает сессию, проверенную в начале запроса.
func SessionFromContext(ctx context.Context) (Session, bool) {
	data, ok := ctx.Value(authContextKey{}).(*authContext)
	if !ok {
		return Session{}, false
	}
	return data.session, true
}

// IdentityFrom доступен после Require, RequireAPI и в SuccessHandler.
func IdentityFrom(c *gin.Context) (Identity, bool) {
	if c.Request == nil {
		return Identity{}, false
	}
	return IdentityFromContext(c.Request.Context())
}

var (
	errAccessDenied        = errors.New("certgate: access denied")
	errProviderUnavailable = errors.New("certgate: provider unavailable")
)

func (a *Authenticator) resolveUser(ctx context.Context, cert CertificateInfo) (Identity, error) {
	if a.cfg.Access != nil {
		allowed, err := a.cfg.Access.Allowed(ctx, cert)
		if err != nil {
			return Identity{}, fmt.Errorf("%w: access: %w", errProviderUnavailable, err)
		}
		if !allowed {
			return Identity{}, errAccessDenied
		}
	}
	if a.cfg.Identity == nil {
		return Identity{}, nil
	}
	user, err := a.cfg.Identity.Resolve(ctx, cert)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: identity: %w", errProviderUnavailable, err)
	}
	if user.ID == "" || len(user.ID) > 256 || !utf8.ValidString(user.ID) || strings.TrimSpace(user.ID) != user.ID {
		return Identity{}, errAccessDenied
	}
	return user, nil
}

func providerFailure(err error, ip string) Failure {
	if err == errAccessDenied {
		return Failure{Kind: FailureAccessDenied, Status: http.StatusForbidden, Reason: "access denied", ClientIP: ip}
	}
	return Failure{Kind: FailureProviderUnavailable, Status: http.StatusServiceUnavailable, Reason: "authentication provider unavailable", ClientIP: ip, Err: err}
}
