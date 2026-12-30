package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDirectServer(t *testing.T) {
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
