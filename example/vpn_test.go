package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/zoi1op/certgate"
	"github.com/zoi1op/certgate/providers/openvpn"
)

func setupClient(t *testing.T, dir string) tls.Certificate {
	t.Helper()
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	user := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "alice"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore:   root.NotBefore, NotAfter: root.NotAfter,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	save := func(name string, cert *x509.Certificate, k *ecdsa.PrivateKey) {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, cert, root, &k.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".pem")
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		cert.Raw = der
		t.Setenv(name, path)
	}
	save("CERTGATE_CA", root, key)
	save("CERTGATE_VPN_CERT", user, client)
	t.Setenv("CERTGATE_FP", certgate.Fingerprint(user))
	t.Setenv("CERTGATE_SECRET", rand.Text()+rand.Text())
	return tls.Certificate{Certificate: [][]byte{user.Raw}, PrivateKey: client}
}

func TestVPNServer(t *testing.T) {
	dir := t.TempDir()
	setupClient(t, dir)
	fp := os.Getenv("CERTGATE_FP")
	t.Setenv("CERTGATE_VPN_DIR", dir)
	t.Setenv("CERTGATE_VPN_POOL", "10.8.0.0/24")
	srv, err := newServer()
	if err != nil {
		t.Fatal(err)
	}
	if srv.TLSConfig.ClientAuth != tls.NoClientCert {
		t.Fatal("unexpected browser client certificate request")
	}
	const ip = "10.8.0.12"
	since := time.Now().Unix() - 10
	env := map[string]string{"common_name": "alice", "time_unix": strconv.FormatInt(since, 10), "ifconfig_pool_remote_ip": ip, "tls_digest_sha256_0": fp}
	hook := func(event string) {
		t.Helper()
		env["script_type"] = event
		if err := openvpn.RunHook(dir, func(k string) string { return env[k] }); err != nil {
			t.Fatal(err)
		}
	}
	status := fmt.Sprintf("TITLE\tOpenVPN 2.6\nTIME\tdate\t%d\n"+
		"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher\n"+
		"CLIENT_LIST\talice\t203.0.113.1:1234\t%s\t\t5\t6\tdate\t%d\tUNDEF\t11\t2\tAES-256-GCM\nEND\n", time.Now().Unix(), ip, since)
	if err := os.WriteFile(filepath.Join(dir, "status.tsv"), []byte(status), 0600); err != nil {
		t.Fatal(err)
	}
	get := func(path string, cookie *http.Cookie, code int) *http.Response {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://corp.example"+path, nil)
		req.RemoteAddr = ip + ":1234"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("%s: got %d want %d %s", path, w.Code, code, w.Body.String())
		}
		return w.Result()
	}
	get("/auth/login", nil, 401)
	hook("client-connect")
	cookie := get("/auth/login", nil, 303).Cookies()[0]
	me := get("/api/me", cookie, 200)
	checkProfile(t, me)
	for _, path := range []string{"/auth/confirm", "/api/sessions/revoke-all"} {
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://corp.example"+path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("VPN mode exposed %s: %d", path, w.Code)
		}
	}
	hook("client-disconnect")
	get("/api/me", cookie, 401)
	hook("client-connect")
	get("/api/me", cookie, 401)
	get("/api/me", get("/auth/login", nil, 303).Cookies()[0], 200)
}
