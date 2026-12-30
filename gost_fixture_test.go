package certgate

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Сертификаты из go-gostcrypto (openssl + gost-engine), лежат в testdata/gostcrypto.
func fixtureCert(t *testing.T, name string) (*x509.Certificate, []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "gostcrypto", name))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s: no PEM certificate", name)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return cert, data
}

func fixtureLogin(t *testing.T, a *Authenticator, leaf *x509.Certificate) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	w := httptest.NewRecorder()
	newRouter(a).ServeHTTP(w, req)
	cn := ""
	if cs := w.Result().Cookies(); len(cs) > 0 {
		if s, ok := a.decodeSession(cs[0].Value); ok {
			cn = s.CommonName
		}
	}
	return w.Code, cn
}

// RSA-подписанные сертификаты с ГОСТ-ключом (server_gost*.crt) должны
// приниматься как обычно, по пинy и цепочке.
func TestFixtureGOSTPubKeyRSAChain(t *testing.T) {
	_, caPEM := fixtureCert(t, "ca.crt")
	ca, err := ParseCA(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server_gost.crt", "server_gost2001.crt"} {
		t.Run(name, func(t *testing.T) {
			leaf, _ := fixtureCert(t, name)
			a := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(leaf)}, nil)
			if code, cn := fixtureLogin(t, a, leaf); code != http.StatusSeeOther || cn != "localhost" {
				t.Fatalf("code=%d cn=%q", code, cn)
			}
		})
	}
}

// Настоящий ГОСТ-лист 256-bit, подписанный 512-bit CA от gost-engine.
// У фикстуры EKU только serverAuth, значит для входа не подходит.
func TestFixtureGOST512ServerAuthRejected(t *testing.T) {
	_, caPEM := fixtureCert(t, "ca512.crt")
	ca, err := ParseCA(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := fixtureCert(t, "leaf256_signedby512.crt")
	a := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(leaf)}, nil)
	if code, _ := fixtureLogin(t, a, leaf); code != http.StatusForbidden {
		t.Fatalf("serverAuth-only GOST leaf accepted: code=%d", code)
	}
}

// RFC 4491: самоподписанный ГОСТ R 34.10-2001 (CryptoPro-XchA), срок 2005-2015.
// Заодно проверяет CA-бандл без BasicConstraints.
func TestFixtureRFC4491GOST2001(t *testing.T) {
	leaf, pemBytes := fixtureCert(t, "rfc4491_2001.crt")
	ca, err := ParseCA(pemBytes)
	if err != nil {
		t.Fatalf("ParseCA(RFC4491): %v", err)
	}
	a := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(leaf)}, nil)
	a.now = func() time.Time { return time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC) }
	if code, cn := fixtureLogin(t, a, leaf); code != http.StatusSeeOther || cn == "" {
		t.Fatalf("RFC4491 GOST 2001: code=%d cn=%q", code, cn)
	}
	// Вне срока действия - отказ.
	a.now = func() time.Time { return time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC) }
	if code, _ := fixtureLogin(t, a, leaf); code != http.StatusForbidden {
		t.Fatalf("expired RFC4491 accepted: code=%d", code)
	}
}
