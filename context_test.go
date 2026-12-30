package certgate

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestVerifiedRequestContext(t *testing.T) {
	p := newTestPKI(t, "token")
	a := newTestAuth(t, p, func(c *Config) {
		c.Identity = IdentityFunc(func(context.Context, CertificateInfo) (Identity, error) {
			return Identity{ID: "employee-42", Username: "alice"}, nil
		})
	})
	r := newRouter(a)
	cookie := serveAuthRequest(t, r, "/auth/login", p.leaf, nil, 303).Result().Cookies()[0]
	s, ok := a.decodeSession(cookie.Value)
	if !ok {
		t.Fatal("login failed")
	}
	r.GET("/who", a.RequireAPI(), func(c *gin.Context) {
		c.Set("certgate.identity", Identity{ID: "other"})
		c.Set("certgate.session", Session{ID: "other"})
		user, ok := IdentityFrom(c)
		sess, valid := SessionFrom(c)
		if !ok || !valid || sess.ID != s.ID || user.ID != sess.UserID {
			t.Fatal("unexpected Gin context")
		}
		c.String(200, user.ID)
	})
	calls := 0
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		user, ok := IdentityFromContext(ctx)
		sess, valid := SessionFromContext(ctx)
		if !ok || !valid || user.ID != s.UserID || sess.ID != s.ID {
			t.Fatal("unverified request context")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || !strings.Contains(string(body), "query") {
			t.Fatal("middleware consumed GraphQL body")
		}
		io.WriteString(w, user.ID)
	})
	r.POST("/graphql", a.RequireAPI(), a.CSRF(), gin.WrapH(endpoint))
	request := func(path string, ck *http.Cookie, csrf string, want int) {
		t.Helper()
		method := "GET"
		if path == "/graphql" {
			method = "POST"
		}
		req := httptest.NewRequest(method, path+"?user_id=other&role=admin", strings.NewReader(`{"query":"{ me { id } }","variables":{"user_id":"other","role":"admin"}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-User-ID", "other")
		req.Header.Set("X-Role", "admin")
		if ck != nil {
			req.AddCookie(ck)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want || (want == 200 && w.Body.String() != "employee-42") {
			t.Fatalf("%s status=%d body=%s", path, w.Code, w.Body.String())
		}
	}
	request("/who", nil, "", 401)
	request("/who", cookie, "", 200)
	request("/graphql", nil, "", 401)
	request("/graphql", cookie, "", 403)
	request("/graphql", cookie, "invalid", 403)
	request("/graphql", cookie, a.CSRFToken(s), 200)
	if calls != 1 {
		t.Fatalf("handler called %d times", calls)
	}
	if _, ok := IdentityFromContext(t.Context()); ok {
		t.Fatal("unexpected identity outside request")
	}
	if _, ok := SessionFromContext(t.Context()); ok {
		t.Fatal("unexpected session outside request")
	}
}
