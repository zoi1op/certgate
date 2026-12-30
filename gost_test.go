package certgate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	gost "github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

// Ниже минимальный сборщик ГОСТ-сертификатов для тестов: CA + промежуточный + лист.
// Формат DER повторяет то, что кладут openssl+gost-engine и КриптоПро.

type gostCertSpec struct {
	cn         string
	issuerCN   string
	serial     int64
	notBefore  time.Time
	notAfter   time.Time
	isCA       bool
	ekuOIDs    []asn1.ObjectIdentifier
	curveOID   asn1.ObjectIdentifier
	pubKeyOID  asn1.ObjectIdentifier
	sigAlgoOID asn1.ObjectIdentifier
	sigAlgo    x509gost.GOSTAlgorithm
	priv       []byte
	pub        []byte

	// подпись делает другой ключ (CA)
	signerPriv     []byte
	signerCurveOID asn1.ObjectIdentifier

	// непустой rsaKey - подпись RSA-SHA256 (для смешанных цепочек)
	rsaKey *rsa.PrivateKey
}

var oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}

type gostAlgID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type gostSPKI struct {
	Algorithm gostAlgID
	PublicKey asn1.BitString
}

func gostConcat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func gostRDN(cn string) ([]byte, error) {
	attr, err := asn1.Marshal(struct {
		Type  asn1.ObjectIdentifier
		Value string `asn1:"utf8"`
	}{asn1.ObjectIdentifier{2, 5, 4, 3}, cn})
	if err != nil {
		return nil, err
	}
	set, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attr})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: set})
}

func gostExt(oid asn1.ObjectIdentifier, critical bool, value []byte) ([]byte, error) {
	return asn1.Marshal(struct {
		ID       asn1.ObjectIdentifier
		Critical bool `asn1:"optional"`
		Value    []byte
	}{oid, critical, value})
}

func gostExtensions(spec gostCertSpec) ([]byte, error) {
	var exts [][]byte
	bcVal, err := asn1.Marshal(struct {
		CA bool `asn1:"optional"`
	}{spec.isCA})
	if err != nil {
		return nil, err
	}
	ext, err := gostExt(asn1.ObjectIdentifier{2, 5, 29, 19}, true, bcVal)
	if err != nil {
		return nil, err
	}
	exts = append(exts, ext)
	if spec.isCA {
		// keyCertSign (бит 5)
		kuVal, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x04}, BitLength: 6})
		if err != nil {
			return nil, err
		}
		ext, err := gostExt(asn1.ObjectIdentifier{2, 5, 29, 15}, true, kuVal)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ext)
	}
	if len(spec.ekuOIDs) > 0 {
		ekuVal, err := asn1.Marshal(spec.ekuOIDs)
		if err != nil {
			return nil, err
		}
		ext, err := gostExt(asn1.ObjectIdentifier{2, 5, 29, 37}, false, ekuVal)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ext)
	}
	seq, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: gostConcat(exts...)})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: seq})
}

func gostHashForSign(algo x509gost.GOSTAlgorithm, data []byte) ([]byte, error) {
	var h interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
	}
	switch algo {
	case x509gost.AlgoR341012_256:
		h = gost.NewStreebog256Hash()
	case x509gost.AlgoR341012_512:
		h = gost.NewStreebog512Hash()
	case x509gost.AlgoR341001:
		h = gost.NewGOSTR341194CryptoProHash()
	default:
		return nil, fmt.Errorf("unknown gost algo %d", algo)
	}
	_, _ = h.Write(data)
	d := h.Sum(nil)
	// Подпись ГОСТ ест хеш как little-endian целое.
	rev := make([]byte, len(d))
	for i := range d {
		rev[len(d)-1-i] = d[i]
	}
	return rev, nil
}

func buildGOSTCert(spec gostCertSpec) ([]byte, error) {
	pubOctet, err := asn1.Marshal(spec.pub)
	if err != nil {
		return nil, err
	}
	curveOIDRaw, err := asn1.Marshal(spec.curveOID)
	if err != nil {
		return nil, err
	}
	spki, err := asn1.Marshal(gostSPKI{
		Algorithm: gostAlgID{Algorithm: spec.pubKeyOID, Parameters: asn1.RawValue{FullBytes: curveOIDRaw}},
		PublicKey: asn1.BitString{Bytes: pubOctet, BitLength: len(pubOctet) * 8},
	})
	if err != nil {
		return nil, err
	}
	subject, err := gostRDN(spec.cn)
	if err != nil {
		return nil, err
	}
	issuerCN := spec.issuerCN
	if issuerCN == "" {
		issuerCN = spec.cn
	}
	issuer, err := gostRDN(issuerCN)
	if err != nil {
		return nil, err
	}
	validity, err := asn1.Marshal(struct {
		NotBefore time.Time
		NotAfter  time.Time
	}{spec.notBefore.UTC(), spec.notAfter.UTC()})
	if err != nil {
		return nil, err
	}
	sigAlgRaw, err := asn1.Marshal(gostAlgID{Algorithm: spec.sigAlgoOID})
	if spec.rsaKey != nil {
		// RSA AlgorithmIdentifier обычно с NULL-параметрами.
		sigAlgRaw, err = asn1.Marshal(gostAlgID{Algorithm: spec.sigAlgoOID, Parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}}})
	}
	if err != nil {
		return nil, err
	}
	serialRaw, err := asn1.Marshal(big.NewInt(spec.serial))
	if err != nil {
		return nil, err
	}
	version, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{0x02, 0x01, 0x02}})
	if err != nil {
		return nil, err
	}
	exts, err := gostExtensions(spec)
	if err != nil {
		return nil, err
	}
	tbsBody := gostConcat(version, serialRaw, sigAlgRaw, issuer, validity, subject, spki, exts)
	tbs, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: tbsBody})
	if err != nil {
		return nil, err
	}
	var sig []byte
	if spec.rsaKey != nil {
		sum := sha256.Sum256(tbs)
		sig, err = rsa.SignPKCS1v15(rand.Reader, spec.rsaKey, crypto.SHA256, sum[:])
		if err != nil {
			return nil, err
		}
	} else {
		digest, err := gostHashForSign(spec.sigAlgo, tbs)
		if err != nil {
			return nil, err
		}
		signPriv := spec.priv
		signCurveOID := spec.curveOID
		if spec.signerPriv != nil {
			signPriv = spec.signerPriv
			signCurveOID = spec.signerCurveOID
		}
		curve, err := gost.CurveByOID(signCurveOID)
		if err != nil {
			return nil, err
		}
		sig, err = gost.SignDigestOnCurve(curve, signPriv, digest, rand.Reader)
		if err != nil {
			return nil, err
		}
	}
	sigDER, err := asn1.Marshal(asn1.BitString{Bytes: sig, BitLength: len(sig) * 8})
	if err != nil {
		return nil, err
	}
	body := gostConcat(tbs, sigAlgRaw, sigDER)
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
}

var (
	oidClientAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	oidServerAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
)

type gostKey struct {
	curveOID   asn1.ObjectIdentifier
	pubKeyOID  asn1.ObjectIdentifier
	sigAlgoOID asn1.ObjectIdentifier
	algo       x509gost.GOSTAlgorithm
	priv       []byte
	pub        []byte
}

func newGOSTKey(t *testing.T, bits int) gostKey {
	t.Helper()
	k := gostKey{
		curveOID:   x509gost.OIDParamTC26_256A,
		pubKeyOID:  x509gost.OIDPublicKeyGOSTR341012_256,
		sigAlgoOID: x509gost.OIDSignatureGOSTR341012_256,
		algo:       x509gost.AlgoR341012_256,
	}
	if bits == 512 {
		k.curveOID = x509gost.OIDParamTC26_512A
		k.pubKeyOID = x509gost.OIDPublicKeyGOSTR341012_512
		k.sigAlgoOID = x509gost.OIDSignatureGOSTR341012_512
		k.algo = x509gost.AlgoR341012_512
	}
	curve, err := gost.CurveByOID(k.curveOID)
	if err != nil {
		t.Fatalf("CurveByOID: %v", err)
	}
	k.priv, k.pub, err = gost.GenerateEphemeralKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("GenerateEphemeralKey: %v", err)
	}
	return k
}

type gostPKI struct {
	rootPEM  []byte
	caPEM    []byte
	leafDER  []byte
	leaf     *x509.Certificate
	leafFP   string
	interDER []byte
}

// newGOSTPKI: ГОСТ-корень -> ГОСТ-промежуточный -> ГОСТ-лист с clientAuth.
func newGOSTPKI(t *testing.T, cn string) gostPKI {
	t.Helper()
	now := time.Now()
	rootKey := newGOSTKey(t, 256)
	interKey := newGOSTKey(t, 256)
	leafKey := newGOSTKey(t, 256)

	must := func(der []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatalf("build GOST cert: %v", err)
		}
		return der
	}

	rootDER := must(buildGOSTCert(gostCertSpec{
		cn: "GOST Test Root", serial: 1, notBefore: now.Add(-time.Hour), notAfter: now.Add(48 * time.Hour),
		isCA: true, curveOID: rootKey.curveOID, pubKeyOID: rootKey.pubKeyOID,
		sigAlgoOID: rootKey.sigAlgoOID, sigAlgo: rootKey.algo, priv: rootKey.priv, pub: rootKey.pub,
	}))
	interDER := must(buildGOSTCert(gostCertSpec{
		cn: "GOST Test Inter", issuerCN: "GOST Test Root", serial: 2,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(48 * time.Hour), isCA: true,
		curveOID: interKey.curveOID, pubKeyOID: interKey.pubKeyOID,
		sigAlgoOID: rootKey.sigAlgoOID, sigAlgo: rootKey.algo, priv: interKey.priv, pub: interKey.pub,
		signerPriv: rootKey.priv, signerCurveOID: rootKey.curveOID,
	}))
	leafDER := must(buildGOSTCert(gostCertSpec{
		cn: cn, issuerCN: "GOST Test Inter", serial: 3,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
		ekuOIDs:  []asn1.ObjectIdentifier{oidClientAuth},
		curveOID: leafKey.curveOID, pubKeyOID: leafKey.pubKeyOID,
		sigAlgoOID: interKey.sigAlgoOID, sigAlgo: interKey.algo, priv: leafKey.priv, pub: leafKey.pub,
		signerPriv: interKey.priv, signerCurveOID: interKey.curveOID,
	}))
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse GOST leaf: %v", err)
	}
	if leaf.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		t.Fatalf("expected stdlib not to know GOST key, got %v", leaf.PublicKeyAlgorithm)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	caPEM := append(append([]byte{}, rootPEM...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})...)
	return gostPKI{
		rootPEM:  rootPEM,
		caPEM:    caPEM,
		leafDER:  leafDER,
		leaf:     leaf,
		leafFP:   Fingerprint(leaf),
		interDER: interDER,
	}
}

func gostLogin(t *testing.T, a *Authenticator, r *gin.Engine, leaf *x509.Certificate, tlsChain []*x509.Certificate, viaProxy bool) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	if viaProxy {
		req.Header.Set("X-Certgate-Auth", "mtls")
		req.Header.Set("X-Client-Cert-Der-B64", base64.StdEncoding.EncodeToString(leaf.Raw))
	} else {
		chain := tlsChain
		if len(chain) == 0 {
			chain = []*x509.Certificate{leaf}
		}
		req.TLS = &tls.ConnectionState{PeerCertificates: chain}
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	cn := ""
	if cs := w.Result().Cookies(); len(cs) > 0 {
		if s, ok := a.decodeSession(cs[0].Value); ok {
			cn = s.CommonName
		}
	}
	return w.Code, cn
}

func TestGOSTChainVerified(t *testing.T) {
	p := newGOSTPKI(t, "gost-user")
	ca, err := ParseCA(p.caPEM)
	if err != nil {
		t.Fatalf("ParseCA: %v", err)
	}
	if len(ca.gostRoots) != 1 || len(ca.gostIntermediates) != 1 {
		t.Fatalf("gost CA pools: roots=%d inters=%d", len(ca.gostRoots), len(ca.gostIntermediates))
	}
	a := newTestAuth(t, testPKI{ca: ca, fp: p.leafFP}, trustTestProxy)
	r := newRouter(a)

	if code, cn := gostLogin(t, a, r, p.leaf, nil, false); code != http.StatusSeeOther || cn != "gost-user" {
		t.Fatalf("GOST direct TLS: code=%d cn=%q", code, cn)
	}
	if code, cn := gostLogin(t, a, r, p.leaf, nil, true); code != http.StatusSeeOther || cn != "gost-user" {
		t.Fatalf("GOST proxy: code=%d cn=%q", code, cn)
	}

	// Промежуточный только в TLS-цепочке, в бандле один корень.
	rootOnly, err := ParseCA(p.rootPEM)
	if err != nil {
		t.Fatal(err)
	}
	b := newTestAuth(t, testPKI{ca: rootOnly, fp: p.leafFP}, trustTestProxy)
	br := newRouter(b)
	if code, _ := gostLogin(t, b, br, p.leaf, []*x509.Certificate{p.leaf, p.leafFromDER(t, p.interDER)}, false); code != http.StatusSeeOther {
		t.Fatalf("GOST TLS intermediate: code=%d", code)
	}
	if code, _ := gostLogin(t, b, br, p.leaf, nil, true); code != http.StatusForbidden {
		t.Fatalf("GOST proxy without intermediate: code=%d", code)
	}
}

// leafFromDER - мелкий помощник, чтобы не тащить x509.ParseCertificate в тест.
func (p gostPKI) leafFromDER(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGOSTUntrustedAndTampered(t *testing.T) {
	p := newGOSTPKI(t, "gost-user")
	other := newGOSTPKI(t, "gost-other")
	ca, err := ParseCA(p.caPEM)
	if err != nil {
		t.Fatal(err)
	}

	// Чужой ГОСТ-корень.
	a := newTestAuth(t, testPKI{ca: ca, fp: p.leafFP}, func(c *Config) {
		// Подменяем бандл на корень другого УЦ, лист и пин оставляем.
		oc, err := ParseCA(other.rootPEM)
		if err != nil {
			t.Fatal(err)
		}
		c.CA = oc
		c.Allowed = []PinnedCert{{SHA256: p.leafFP}}
	})
	if code, _ := gostLogin(t, a, newRouter(a), p.leaf, nil, false); code != http.StatusForbidden {
		t.Fatalf("untrusted GOST chain: code=%d", code)
	}

	// Подписка листа битая, а пин совпадает с битым листом: фолбэк не должен прощать.
	tamperedDER := append([]byte(nil), p.leafDER...)
	tamperedDER[len(tamperedDER)-1] ^= 0x01
	tampered, err := x509.ParseCertificate(tamperedDER)
	if err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	if Fingerprint(tampered) == p.leafFP {
		t.Fatal("tampered cert kept the same fingerprint?")
	}
	b := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(tampered)}, nil)
	if code, _ := gostLogin(t, b, newRouter(b), tampered, nil, false); code != http.StatusForbidden {
		t.Fatalf("tampered GOST signature accepted: code=%d", code)
	}
}

func TestGOSTEKU(t *testing.T) {
	now := time.Now()
	rootKey := newGOSTKey(t, 256)
	leafKey := newGOSTKey(t, 256)
	rootDER, err := buildGOSTCert(gostCertSpec{
		cn: "GOST EKU Root", serial: 1, notBefore: now.Add(-time.Hour), notAfter: now.Add(48 * time.Hour),
		isCA: true, curveOID: rootKey.curveOID, pubKeyOID: rootKey.pubKeyOID, sigAlgoOID: rootKey.sigAlgoOID, sigAlgo: rootKey.algo,
		priv: rootKey.priv, pub: rootKey.pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := buildGOSTCert(gostCertSpec{
		cn: "server-only", issuerCN: "GOST EKU Root", serial: 2,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
		ekuOIDs:  []asn1.ObjectIdentifier{oidServerAuth},
		curveOID: leafKey.curveOID, pubKeyOID: leafKey.pubKeyOID, sigAlgoOID: rootKey.sigAlgoOID, sigAlgo: rootKey.algo,
		priv: leafKey.priv, pub: leafKey.pub, signerPriv: rootKey.priv, signerCurveOID: rootKey.curveOID,
	})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	a := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(leaf)}, nil)
	if code, _ := gostLogin(t, a, newRouter(a), leaf, nil, false); code != http.StatusForbidden {
		t.Fatalf("GOST serverAuth-only leaf accepted: code=%d", code)
	}
}

// Фолбэк без ГОСТ-корня (пин + сроки) всё равно обязан проверять EKU.
func TestGOSTEKUWithoutGOSTRoot(t *testing.T) {
	now := time.Now()
	rootKey := newGOSTKey(t, 256)
	makeLeaf := func(cn string, eku asn1.ObjectIdentifier) *x509.Certificate {
		t.Helper()
		leafKey := newGOSTKey(t, 256)
		der, err := buildGOSTCert(gostCertSpec{
			cn: cn, issuerCN: "Absent GOST Root", serial: 2,
			notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
			ekuOIDs:  []asn1.ObjectIdentifier{eku},
			curveOID: leafKey.curveOID, pubKeyOID: leafKey.pubKeyOID,
			sigAlgoOID: rootKey.sigAlgoOID, sigAlgo: rootKey.algo,
			priv: leafKey.priv, pub: leafKey.pub, signerPriv: rootKey.priv, signerCurveOID: rootKey.curveOID,
		})
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	other := newTestPKI(t, "alice")
	// В бандле только не-ГОСТ корень, выпускающего ГОСТ-листа там нет.
	serverOnly := makeLeaf("gost-server-only", oidServerAuth)
	a := newTestAuth(t, testPKI{ca: other.ca, fp: Fingerprint(serverOnly)}, nil)
	if code, _ := gostLogin(t, a, newRouter(a), serverOnly, nil, false); code != http.StatusForbidden {
		t.Fatalf("GOST serverAuth-only leaf accepted via fallback: code=%d", code)
	}
	clientAuth := makeLeaf("gost-client", oidClientAuth)
	b := newTestAuth(t, testPKI{ca: other.ca, fp: Fingerprint(clientAuth)}, nil)
	if code, cn := gostLogin(t, b, newRouter(b), clientAuth, nil, false); code != http.StatusSeeOther || cn != "gost-client" {
		t.Fatalf("GOST clientAuth leaf rejected via fallback: code=%d cn=%q", code, cn)
	}
}

// Перебор кандидатов ГОСТ-цепочки ограничен, длинный TLS-чейн не вешает CPU.
func TestGOSTChainAttemptCap(t *testing.T) {
	now := time.Now()
	rootKey := newGOSTKey(t, 256)
	leafKey := newGOSTKey(t, 256)
	der, err := buildGOSTCert(gostCertSpec{
		cn: "cap-leaf", issuerCN: "Cap Root", serial: 2,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
		ekuOIDs:  []asn1.ObjectIdentifier{oidClientAuth},
		curveOID: leafKey.curveOID, pubKeyOID: leafKey.pubKeyOID,
		sigAlgoOID: rootKey.sigAlgoOID, sigAlgo: rootKey.algo,
		priv: leafKey.priv, pub: leafKey.pub, signerPriv: rootKey.priv, signerCurveOID: rootKey.curveOID,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	// Много левых CA с тем же CN издателя: каждое звено не сходится.
	chain := []*x509.Certificate{leaf}
	for i := 0; i < maxChainAttempts+10; i++ {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(1000 + i)),
			Subject:               pkix.Name{CommonName: "Cap Root"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(48 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		cder, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(cder)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
	}
	other := newTestPKI(t, "alice")
	a := newTestAuth(t, testPKI{ca: other.ca, fp: Fingerprint(leaf)}, nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: chain}
	if err := a.verifyChain(req, leaf); !errors.Is(err, errGOSTTooManyAttempts) {
		t.Fatalf("verifyChain = %v, want %v", err, errGOSTTooManyAttempts)
	}
}

func TestGOST512MixedStrength(t *testing.T) {
	now := time.Now()
	rootKey := newGOSTKey(t, 512) // корень на 512-битном ключе
	leafKey := newGOSTKey(t, 256) // лист на 256-битном, подпись 512 (Streebog-512)
	rootDER, err := buildGOSTCert(gostCertSpec{
		cn: "GOST512 Root", serial: 1, notBefore: now.Add(-time.Hour), notAfter: now.Add(48 * time.Hour),
		isCA: true, curveOID: rootKey.curveOID, pubKeyOID: rootKey.pubKeyOID, sigAlgoOID: rootKey.sigAlgoOID, sigAlgo: rootKey.algo,
		priv: rootKey.priv, pub: rootKey.pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := buildGOSTCert(gostCertSpec{
		cn: "gost512-leaf", issuerCN: "GOST512 Root", serial: 2,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
		ekuOIDs:  []asn1.ObjectIdentifier{oidClientAuth},
		curveOID: leafKey.curveOID, pubKeyOID: leafKey.pubKeyOID,
		// важно: хеш берётся из OID подписи (512), а не из ключа листа (256)
		sigAlgoOID: rootKey.sigAlgoOID, sigAlgo: rootKey.algo,
		priv: leafKey.priv, pub: leafKey.pub, signerPriv: rootKey.priv, signerCurveOID: rootKey.curveOID,
	})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	a := newTestAuth(t, testPKI{ca: ca, fp: Fingerprint(leaf)}, nil)
	if code, cn := gostLogin(t, a, newRouter(a), leaf, nil, false); code != http.StatusSeeOther || cn != "gost512-leaf" {
		t.Fatalf("GOST 512 chain: code=%d cn=%q", code, cn)
	}
}

// Проверка, что обычный RSA/ECDSA-лист с ГОСТ-корнем в бандле не ломается.
func TestMixedBundleStillWorks(t *testing.T) {
	p := newTestPKI(t, "alice")
	g := newGOSTPKI(t, "gost-user")
	ca, err := ParseCA(append(append([]byte{}, p.caPEM...), g.caPEM...))
	if err != nil {
		t.Fatal(err)
	}
	a := newTestAuth(t, p, func(c *Config) {
		c.CA = ca
		c.Allowed = []PinnedCert{{SHA256: p.fp}, {SHA256: g.leafFP}}
	})
	r := newRouter(a)
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf}}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/") {
		t.Fatalf("ecdsa in mixed bundle: %d", w.Code)
	}
	if code, cn := gostLogin(t, a, r, g.leaf, nil, false); code != http.StatusSeeOther || cn != "gost-user" {
		t.Fatalf("gost in mixed bundle: code=%d cn=%q", code, cn)
	}
}

type mixedGOSTPKI struct {
	caPEM    []byte
	rootPEM  []byte
	interDER []byte
	leaf     *x509.Certificate
	leafFP   string
}

// newMixedGOSTPKI: RSA-корень -> ГОСТ-промежуточный (подписан RSA) -> ГОСТ-лист.
func newMixedGOSTPKI(t *testing.T, cn string, eku []asn1.ObjectIdentifier) mixedGOSTPKI {
	t.Helper()
	now := time.Now()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Mixed RSA Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	interKey := newGOSTKey(t, 256)
	interDER, err := buildGOSTCert(gostCertSpec{
		cn: "Mixed GOST Inter", issuerCN: "Mixed RSA Root", serial: 101,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(48 * time.Hour), isCA: true,
		curveOID: interKey.curveOID, pubKeyOID: interKey.pubKeyOID,
		sigAlgoOID: oidSHA256WithRSA, priv: interKey.priv, pub: interKey.pub,
		rsaKey: rootKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	leafKey := newGOSTKey(t, 256)
	leafDER, err := buildGOSTCert(gostCertSpec{
		cn: cn, issuerCN: "Mixed GOST Inter", serial: 102,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
		ekuOIDs: eku, curveOID: leafKey.curveOID, pubKeyOID: leafKey.pubKeyOID,
		sigAlgoOID: interKey.sigAlgoOID, sigAlgo: interKey.algo,
		priv: leafKey.priv, pub: leafKey.pub,
		signerPriv: interKey.priv, signerCurveOID: interKey.curveOID,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	interPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})
	caPEM := append(append([]byte{}, rootPEM...), interPEM...)
	return mixedGOSTPKI{
		caPEM: caPEM, rootPEM: rootPEM, interDER: interDER,
		leaf: leaf, leafFP: Fingerprint(leaf),
	}
}

func TestMixedGOSTChain(t *testing.T) {
	p := newMixedGOSTPKI(t, "mixed-user", []asn1.ObjectIdentifier{oidClientAuth})
	ca, err := ParseCA(p.caPEM)
	if err != nil {
		t.Fatalf("ParseCA: %v", err)
	}
	if len(ca.gostRoots) != 0 {
		t.Fatalf("expected no pure GOST roots, got %d", len(ca.gostRoots))
	}
	a := newTestAuth(t, testPKI{ca: ca, fp: p.leafFP}, trustTestProxy)
	if code, cn := gostLogin(t, a, newRouter(a), p.leaf, nil, false); code != http.StatusSeeOther || cn != "mixed-user" {
		t.Fatalf("mixed chain: code=%d cn=%q", code, cn)
	}
	if code, cn := gostLogin(t, a, newRouter(a), p.leaf, nil, true); code != http.StatusSeeOther || cn != "mixed-user" {
		t.Fatalf("mixed chain via proxy: code=%d cn=%q", code, cn)
	}

	// Промежуточный приходит только в TLS-цепочке.
	rootOnly, err := ParseCA(p.rootPEM)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := x509.ParseCertificate(p.interDER)
	if err != nil {
		t.Fatal(err)
	}
	b := newTestAuth(t, testPKI{ca: rootOnly, fp: p.leafFP}, nil)
	if code, _ := gostLogin(t, b, newRouter(b), p.leaf, []*x509.Certificate{p.leaf, inter}, false); code != http.StatusSeeOther {
		t.Fatalf("mixed chain with TLS intermediate: code=%d", code)
	}
	// Промежуточного нет ни в бандле, ни в TLS. ГОСТ-корня в бандле тоже нет,
	// поэтому остаётся старый фолбэк по пину.
	if code, _ := gostLogin(t, b, newRouter(b), p.leaf, nil, false); code != http.StatusSeeOther {
		t.Fatalf("mixed chain without intermediate: code=%d", code)
	}
	// Без пина тот же лист не пускаем.
	noPin := newTestAuth(t, testPKI{ca: rootOnly, fp: Fingerprint(rootOnly.rootCerts[0])}, nil)
	if code, _ := gostLogin(t, noPin, newRouter(noPin), p.leaf, nil, false); code != http.StatusForbidden {
		t.Fatalf("mixed chain without pin: code=%d", code)
	}

	// Битый промежуточный (подпись CA) - отказ, хотя лист по-прежнему в Allowed.
	badInterDER := append([]byte(nil), p.interDER...)
	badInterDER[len(badInterDER)-1] ^= 0x01
	badCA, err := ParseCA(append(append([]byte{}, p.rootPEM...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: badInterDER})...))
	if err != nil {
		t.Fatal(err)
	}
	c := newTestAuth(t, testPKI{ca: badCA, fp: p.leafFP}, nil)
	if code, _ := gostLogin(t, c, newRouter(c), p.leaf, nil, false); code != http.StatusForbidden {
		t.Fatalf("tampered intermediate accepted: code=%d", code)
	}

	// Чужой RSA-корень с тем же CN.
	other := newMixedGOSTPKI(t, "other-user", []asn1.ObjectIdentifier{oidClientAuth})
	otherRootCA, err := ParseCA(append(append([]byte{}, other.rootPEM...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.interDER})...))
	if err != nil {
		t.Fatal(err)
	}
	d := newTestAuth(t, testPKI{ca: otherRootCA, fp: p.leafFP}, nil)
	if code, _ := gostLogin(t, d, newRouter(d), p.leaf, nil, false); code != http.StatusForbidden {
		t.Fatalf("wrong RSA root accepted: code=%d", code)
	}

	// EKU только serverAuth - не пускаем.
	e := newMixedGOSTPKI(t, "server-only", []asn1.ObjectIdentifier{oidServerAuth})
	ec, err := ParseCA(e.caPEM)
	if err != nil {
		t.Fatal(err)
	}
	ea := newTestAuth(t, testPKI{ca: ec, fp: e.leafFP}, nil)
	if code, _ := gostLogin(t, ea, newRouter(ea), e.leaf, nil, false); code != http.StatusForbidden {
		t.Fatalf("mixed serverAuth-only accepted: code=%d", code)
	}
}
