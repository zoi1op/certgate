package certgate

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// RequireFreshAuth проверяет, что с подтверждения сертификата прошло меньше maxAge.
// Ставь после Require или RequireAPI. maxAge должен быть положительным.
func (a *Authenticator) RequireFreshAuth(maxAge time.Duration) gin.HandlerFunc {
	if maxAge <= 0 {
		panic("certgate: RequireFreshAuth needs a positive duration")
	}
	return a.observe("fresh_auth", func(c *gin.Context) {
		s, ok := SessionFrom(c)
		if !ok {
			a.fail(c, Failure{Kind: FailureNoSession, Status: http.StatusUnauthorized, Reason: "authentication required", ClientIP: a.clientIP(c.Request)})
			return
		}
		age := a.now().Sub(time.Unix(s.AuthenticatedAt, 0))
		if s.AuthenticatedAt <= 0 || age < 0 || age >= maxAge {
			a.fail(c, Failure{Kind: FailureFreshAuthRequired, Status: http.StatusUnauthorized, Reason: "recent certificate authentication required", ClientIP: a.clientIP(c.Request)})
		}
	})
}

// FreshAuthHandler повторно проверяет сертификат без продления сессии.
func (a *Authenticator) FreshAuthHandler() gin.HandlerFunc {
	require, csrf := a.RequireAPI(), a.CSRF()
	refresh := a.observe("reauthenticate", func(c *gin.Context) {
		s, _ := SessionFrom(c)
		r := c.Request
		leaf := a.clientCertificate(r)
		if leaf == nil {
			a.fail(c, Failure{Kind: FailureNoCertificate, Status: http.StatusUnauthorized, Reason: "client certificate is required", ClientIP: a.clientIP(r)})
			return
		}
		if Fingerprint(leaf) != s.Fingerprint {
			a.fail(c, Failure{Kind: FailureCertificateNotAllowed, Status: http.StatusForbidden, Reason: "session certificate required", ClientIP: a.clientIP(r)})
			return
		}
		if err := a.verifyChain(r, leaf); err != nil {
			a.fail(c, Failure{Kind: FailureUntrustedCertificate, Status: http.StatusForbidden, Reason: "client certificate is not trusted", ClientIP: a.clientIP(r), Err: err})
			return
		}
		s.AuthenticatedAt = a.now().Unix()
		a.setSessionCookie(c.Writer, s)
		c.Status(http.StatusNoContent)
	})
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodPost {
			c.AbortWithStatus(http.StatusMethodNotAllowed)
			return
		}
		require(c)
		if c.IsAborted() {
			return
		}
		csrf(c)
		if c.IsAborted() {
			return
		}
		refresh(c)
	}
}
