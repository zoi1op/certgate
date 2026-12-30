//go:build gostengine

package certgate

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// genGOSTFixtures запускает scripts/gen-gost-fixtures.sh (OpenSSL 3 + gost-engine).
// Если движка нет, тест скипается, если только не задан CERTGATE_REQUIRE_GOSTENGINE.
func genGOSTFixtures(t *testing.T) string {
	t.Helper()
	out := t.TempDir()
	script := filepath.Join("scripts", "gen-gost-fixtures.sh")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("script: %v", err)
	}
	cmd := exec.Command("bash", filepath.ToSlash(script), out)
	cmd.Env = append(os.Environ(), "OPENSSL="+orDefault(os.Getenv("OPENSSL"), "openssl"))
	combined, err := cmd.CombinedOutput()
	if err != nil {
		if os.Getenv("CERTGATE_REQUIRE_GOSTENGINE") != "" {
			t.Fatalf("gen-gost-fixtures.sh: %v\n%s", err, combined)
		}
		t.Skipf("openssl 3 + gost-engine not available: %v\n%s", err, combined)
	}
	return out
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func loadPEMCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s: no PEM certificate", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return cert
}

func loadPEMFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Свежие ГОСТ-сертификаты от OpenSSL 3 + gost-engine: 512-битный корень ->
// 256-битный промежуточный -> листья 256/512, serverAuth и истёкший.
func TestOpenSSLGOST2012Chain(t *testing.T) {
	dir := filepath.Join(genGOSTFixtures(t), "2012")
	ca, err := ParseCA(loadPEMFile(t, filepath.Join(dir, "bundle.pem")))
	if err != nil {
		t.Fatalf("ParseCA: %v", err)
	}
	if len(ca.gostRoots) != 1 || len(ca.gostIntermediates) != 1 {
		t.Fatalf("gost pools: roots=%d inters=%d", len(ca.gostRoots), len(ca.gostIntermediates))
	}

	client := loadPEMCert(t, filepath.Join(dir, "leaf-client.pem"))
	a := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(client)}, trustTestProxy)
	r := newRouter(a)
	if code, cn := gostLogin(t, a, r, client, nil, false); code != http.StatusSeeOther || cn != "client-2012" {
		t.Fatalf("client 256 via TLS: code=%d cn=%q", code, cn)
	}
	if code, cn := gostLogin(t, a, r, client, nil, true); code != http.StatusSeeOther || cn != "client-2012" {
		t.Fatalf("client 256 via proxy: code=%d cn=%q", code, cn)
	}

	// 512-битный лист под 256-битным промежуточным.
	client512 := loadPEMCert(t, filepath.Join(dir, "leaf-client512.pem"))
	b := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(client512)}, nil)
	if code, cn := gostLogin(t, b, newRouter(b), client512, nil, false); code != http.StatusSeeOther || cn != "client-512" {
		t.Fatalf("client 512: code=%d cn=%q", code, cn)
	}

	// Только serverAuth EKU - не пускаем.
	server := loadPEMCert(t, filepath.Join(dir, "leaf-server.pem"))
	c := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(server)}, nil)
	if code, _ := gostLogin(t, c, newRouter(c), server, nil, false); code != http.StatusForbidden {
		t.Fatalf("serverAuth-only accepted: code=%d", code)
	}

	// Истёкший лист: срок листа проверяется раньше цепочки.
	expired := loadPEMCert(t, filepath.Join(dir, "leaf-expired.pem"))
	d := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(expired)}, nil)
	d.now = func() time.Time { return time.Now().Add(72 * time.Hour) }
	if code, _ := gostLogin(t, d, newRouter(d), expired, nil, false); code != http.StatusForbidden {
		t.Fatalf("expired leaf accepted: code=%d", code)
	}

	// Промежуточный только из TLS-цепочки, в бандле только корень.
	rootOnly, err := ParseCA(loadPEMFile(t, filepath.Join(dir, "root.pem")))
	if err != nil {
		t.Fatal(err)
	}
	inter := loadPEMCert(t, filepath.Join(dir, "inter.pem"))
	e := newTestAuth(t, testPKI{ca: rootOnly, fp: Fingerprint(client)}, nil)
	if code, cn := gostLogin(t, e, newRouter(e), client, []*x509.Certificate{client, inter}, false); code != http.StatusSeeOther || cn != "client-2012" {
		t.Fatalf("TLS intermediate: code=%d cn=%q", code, cn)
	}

	// Чужой корень из mixed-набора не подходит.
	mixedRoot, err := ParseCA(loadPEMFile(t, filepath.Join(genGOSTFixtures(t), "mixed", "root-rsa.pem")))
	if err != nil {
		t.Fatal(err)
	}
	f := newTestAuth(t, testPKI{ca: mixedRoot, fp: Fingerprint(client)}, nil)
	if code, _ := gostLogin(t, f, newRouter(f), client, []*x509.Certificate{client, inter}, false); code != http.StatusForbidden {
		t.Fatalf("wrong root accepted: code=%d", code)
	}
}

// Смешанная цепочка от OpenSSL: RSA-корень -> ГОСТ-промежуточный (подписан RSA) -> ГОСТ-лист.
func TestOpenSSLMixedChain(t *testing.T) {
	dir := filepath.Join(genGOSTFixtures(t), "mixed")
	ca, err := ParseCA(loadPEMFile(t, filepath.Join(dir, "bundle.pem")))
	if err != nil {
		t.Fatalf("ParseCA: %v", err)
	}
	// Промежуточный подписан RSA, поэтому x509gost не считает его ГОСТ-сертификатом.
	if len(ca.gostRoots) != 0 {
		t.Fatalf("gostRoots=%d, want 0", len(ca.gostRoots))
	}
	client := loadPEMCert(t, filepath.Join(dir, "leaf-client.pem"))
	a := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(client)}, trustTestProxy)
	r := newRouter(a)
	if code, cn := gostLogin(t, a, r, client, nil, false); code != http.StatusSeeOther || cn != "client-mixed" {
		t.Fatalf("mixed via TLS: code=%d cn=%q", code, cn)
	}
	if code, cn := gostLogin(t, a, r, client, nil, true); code != http.StatusSeeOther || cn != "client-mixed" {
		t.Fatalf("mixed via proxy: code=%d cn=%q", code, cn)
	}

	server := loadPEMCert(t, filepath.Join(dir, "leaf-server.pem"))
	b := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(server)}, nil)
	if code, _ := gostLogin(t, b, newRouter(b), server, nil, false); code != http.StatusForbidden {
		t.Fatalf("mixed serverAuth-only accepted: code=%d", code)
	}

	// Только RSA-корень в бандле, ГОСТ-промежуточный приходит по TLS.
	rootOnly, err := ParseCA(loadPEMFile(t, filepath.Join(dir, "root-rsa.pem")))
	if err != nil {
		t.Fatal(err)
	}
	inter := loadPEMCert(t, filepath.Join(dir, "inter-gost.pem"))
	c := newTestAuth(t, testPKI{ca: rootOnly, fp: Fingerprint(client)}, nil)
	if code, cn := gostLogin(t, c, newRouter(c), client, []*x509.Certificate{client, inter}, false); code != http.StatusSeeOther || cn != "client-mixed" {
		t.Fatalf("mixed TLS intermediate: code=%d cn=%q", code, cn)
	}
}
