// Пример: Gin-приложение, куда пускает только владелец сертификата.
// Запуск: CERTGATE_SECRET=<secret> CERTGATE_CA=ca.pem CERTGATE_FP=<sha256> go run example/main.go
package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/zoi1op/certgate"
)

func newServer() (*http.Server, error) {
	ca, err := certgate.LoadCAFile(env("CERTGATE_CA", "ca.pem"))
	if err != nil {
		return nil, err
	}
	secret := []byte(os.Getenv("CERTGATE_SECRET"))

	auth, err := certgate.New(certgate.Config{
		CA:            ca,
		Allowed:       []certgate.PinnedCert{{SHA256: env("CERTGATE_FP", ""), Label: "JaCarta"}},
		SessionSecret: secret,
		LoginPath:     "/auth/login",
		LogoutPath:    "/auth/logout",
		DefaultNext:   "/",
	})
	if err != nil {
		return nil, err
	}

	r := gin.Default()
	if err := r.SetTrustedProxies(nil); err != nil {
		return nil, err
	}
	r.Use(certgate.SecureHeaders())
	auth.RegisterRoutes(r)

	r.GET("/", func(c *gin.Context) { c.Redirect(http.StatusSeeOther, "/panel") })
	r.GET("/panel", auth.Require(), func(c *gin.Context) {
		s, _ := certgate.SessionFrom(c)
		c.JSON(http.StatusOK, gin.H{"hello": s.CommonName, "csrf": auth.CSRFToken(s)})
	})
	r.GET("/api/me", auth.RequireAPI(), func(c *gin.Context) {
		s, _ := certgate.SessionFrom(c)
		c.JSON(http.StatusOK, s)
	})

	// Для прямого TLS просим сертификат, но не проверяем его на уровне TLS -
	// цепочку и отпечаток проверяет сама библиотека.
	return &http.Server{
		Addr:              env("CERTGATE_ADDR", ":8443"),
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       time.Minute,
		TLSConfig:         &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12},
	}, nil
}

func main() {
	srv, err := newServer()
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(srv.ListenAndServeTLS("cert.pem", "key.pem"))
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
