package certgate_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/zoi1op/certgate"
)

func ExampleNew() {
	// Для примера берём тестовый УЦ и условный отпечаток.
	ca, err := certgate.LoadCAFile("testdata/gostcrypto/ca.crt")
	if err != nil {
		panic(err)
	}
	auth, err := certgate.New(certgate.Config{
		CA:            ca,
		Allowed:       []certgate.PinnedCert{{SHA256: strings.Repeat("ab", 32)}},
		SessionSecret: []byte(rand.Text() + rand.Text()),
	})
	if err != nil {
		panic(err)
	}

	defer gin.SetMode(gin.Mode())
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(certgate.SecureHeaders())
	auth.RegisterRoutes(r)
	r.GET("/api/me", auth.RequireAPI(), func(c *gin.Context) {
		s, _ := certgate.SessionFrom(c)
		c.JSON(http.StatusOK, gin.H{"user": s.CommonName})
	})

	// Без сессии API вернёт 401.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://example.org/api/me", nil))
	fmt.Println(w.Code)
	fmt.Println(auth.LoginURL("/panel"))
	// Output:
	// 401
	// /auth/login?next=%2Fpanel
}

func ExampleNormalizeFingerprint() {
	raw := strings.Repeat("AB:", 31) + "AB"
	fp, ok := certgate.NormalizeFingerprint(raw)
	fmt.Println(ok, len(fp), fp[:4])
	// Output: true 64 abab
}

func ExampleNewMemorySessions() {
	ctx := context.Background()
	sessions := certgate.NewMemorySessions()
	now := time.Now()
	record := certgate.SessionRecord{
		ID: "first", UserID: "alice",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
	}
	if err := sessions.RegisterLimited(ctx, record, 1); err != nil {
		panic(err)
	}
	next := record
	next.ID = "second"
	err := sessions.RegisterLimited(ctx, next, 1)
	fmt.Println(errors.Is(err, certgate.ErrSessionLimit))

	if err := sessions.RevokeAll(ctx, record.UserID); err != nil {
		panic(err)
	}
	active, err := sessions.Active(ctx, record)
	if err != nil {
		panic(err)
	}
	fmt.Println(active)
	// Output:
	// true
	// false
}
