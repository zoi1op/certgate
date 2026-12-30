package main

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func directMode(t *testing.T) {
	t.Helper()
	t.Setenv("CERTGATE_VPN_DIR", "")
	if err := os.Unsetenv("CERTGATE_VPN_DIR"); err != nil {
		t.Fatal(err)
	}
}

func TestDirectServer(t *testing.T) {
	directMode(t)
	t.Setenv("CERTGATE_CA", "../testdata/gostcrypto/ca.crt")
	t.Setenv("CERTGATE_FP", strings.Repeat("ab", 32))
	for _, secret := range []string{"", strings.Repeat("x", 31)} {
		t.Setenv("CERTGATE_SECRET", secret)
		if _, err := newServer(); err == nil || !strings.Contains(err.Error(), "SessionSecret") {
			t.Fatalf("expected secret validation error, got %v", err)
		}
	}
	t.Setenv("CERTGATE_SECRET", strings.Repeat("x", 32))
	srv, err := newServer()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/auth/login", "/panel", "/api/me"} {
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s missing secure headers", path)
		}
	}
}

func checkProfile(t *testing.T, res *http.Response) string {
	t.Helper()
	defer res.Body.Close()
	var profile map[string]string
	if err := json.NewDecoder(res.Body).Decode(&profile); err != nil {
		t.Fatal(err)
	}
	if len(profile) != 2 || profile["user"] != "alice" || profile["csrf"] == "" {
		t.Fatal("expected only user and csrf")
	}
	return profile["csrf"]
}

func TestDirectSessionFlow(t *testing.T) {
	directMode(t)
	cert := setupClient(t, t.TempDir())
	srv, err := newServer()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(srv.Handler)
	server.TLS = srv.TLSConfig.Clone()
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{cert}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	send := func(method, path string, cookie *http.Cookie, token string, want int) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if token != "" {
			req.Header.Set("X-CSRF-Token", token)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		if res.StatusCode != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, res.StatusCode, want)
		}
		return res
	}
	login := func() *http.Cookie {
		t.Helper()
		res := send("GET", "/auth/login?next=/panel", nil, "", 303)
		if res.Header.Get("Location") != "/panel" || len(res.Cookies()) != 1 {
			t.Fatal("missing redirect or session cookie")
		}
		return res.Cookies()[0]
	}

	send("GET", "/api/me", nil, "", 401)
	first, second, third := login(), login(), login()
	send("GET", "/auth/login", nil, "", 409)
	token := checkProfile(t, send("GET", "/api/me", first, "", 200))
	send("POST", "/auth/confirm", first, "", 403)
	send("POST", "/api/sessions/revoke-all", first, "", 403)
	send("POST", "/api/sessions/revoke-all", second, token, 403)
	confirmed := send("POST", "/auth/confirm", first, token, 204)
	if len(confirmed.Cookies()) != 1 {
		t.Fatal("missing refreshed cookie")
	}
	send("POST", "/api/sessions/revoke-all", confirmed.Cookies()[0], token, 204)
	for _, cookie := range []*http.Cookie{first, second, third} {
		send("GET", "/api/me", cookie, "", 401)
	}
	next := login()
	token = checkProfile(t, send("GET", "/api/me", next, "", 200))
	send("POST", "/auth/logout", next, token, 303)
	send("GET", "/", nil, "", 200)
	send("GET", "/api/me", next, "", 401)
}
