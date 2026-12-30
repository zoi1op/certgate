// Пример входа в Gin по сертификату или через OpenVPN.
// Запуск из корня репозитория: go run ./example.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/zoi1op/certgate"
	"github.com/zoi1op/certgate/providers/openvpn"
)

func newServer() (*http.Server, error) {
	ca, err := certgate.LoadCAFile(env("CERTGATE_CA", "ca.pem"))
	if err != nil {
		return nil, err
	}
	cfg := certgate.Config{
		CA:            ca,
		Allowed:       []certgate.PinnedCert{{SHA256: os.Getenv("CERTGATE_FP")}},
		SessionSecret: []byte(os.Getenv("CERTGATE_SECRET")),
		Sessions:      certgate.NewMemorySessions(),
		SessionLimit:  3,
	}
	clientAuth := tls.RequestClientCert
	if dir, enabled := os.LookupEnv("CERTGATE_VPN_DIR"); enabled {
		cfg.VPN, err = vpnConfig(dir)
		if err != nil {
			return nil, err
		}
		clientAuth = tls.NoClientCert
	}
	auth, err := certgate.New(cfg)
	if err != nil {
		return nil, err
	}

	r := gin.Default()
	if err := r.SetTrustedProxies(nil); err != nil {
		return nil, err
	}
	r.Use(certgate.SecureHeaders())
	auth.RegisterRoutes(r)

	// После выхода ждём явного входа.
	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"login": auth.LoginURL("/panel")})
	})
	r.GET("/panel", auth.Require(), func(c *gin.Context) {
		s, _ := certgate.SessionFrom(c)
		c.JSON(http.StatusOK, gin.H{"hello": s.CommonName, "csrf": auth.CSRFToken(s)})
	})
	r.GET("/api/me", auth.RequireAPI(), func(c *gin.Context) {
		s, _ := certgate.SessionFrom(c)
		c.JSON(http.StatusOK, gin.H{"user": s.CommonName, "csrf": auth.CSRFToken(s)})
	})

	if cfg.VPN == nil {
		r.POST("/auth/confirm", auth.FreshAuthHandler())
		r.POST("/api/sessions/revoke-all", auth.RequireAPI(), auth.CSRF(),
			auth.RequireFreshAuth(2*time.Minute), func(c *gin.Context) {
				s, _ := certgate.SessionFrom(c)
				// Без Identity ключом пользователя служит отпечаток.
				if err := auth.Sessions().RevokeAll(c.Request.Context(), s.Fingerprint); err != nil {
					c.AbortWithStatus(http.StatusServiceUnavailable)
					return
				}
				c.Status(http.StatusNoContent)
			})
	}

	// В режиме VPN браузер не запрашивает сертификат у пользователя.
	return &http.Server{
		Addr:              env("CERTGATE_ADDR", "127.0.0.1:8443"),
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       time.Minute,
		TLSConfig:         &tls.Config{ClientAuth: clientAuth, MinVersion: tls.VersionTLS12},
	}, nil
}

func vpnConfig(dir string) (*certgate.VPNConfig, error) {
	pool, err := netip.ParsePrefix(os.Getenv("CERTGATE_VPN_POOL"))
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(os.Getenv("CERTGATE_VPN_CERT"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("CERTGATE_VPN_CERT must contain a PEM client certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	provider, err := openvpn.New(dir, leaf)
	if err != nil {
		return nil, err
	}
	return &certgate.VPNConfig{Provider: provider, Networks: []netip.Prefix{pool}}, nil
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
