package certgate

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// CA - разобранный бандл CA: самоподписанные корни + промежуточные.
type CA struct {
	roots         *x509.CertPool
	intermediates *x509.CertPool
	certs         []*x509.Certificate
}

// LoadCAFile читает PEM с корнем и промежуточными CA, которые выдают клиентские сертификаты.
func LoadCAFile(path string) (*CA, error) {
	return LoadCAFiles(path)
}

// LoadCAFiles склеивает несколько PEM-бандлов (например CA от OpenVPN и от УЦ токенов).
func LoadCAFiles(paths ...string) (*CA, error) {
	var all []byte
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("certgate: read CA file: %w", err)
		}
		all = append(all, data...)
		all = append(all, '\n')
	}
	return ParseCA(all)
}

// ParseCA разбирает PEM-бандл. Самоподписанные CA идут в корни, остальные - в промежуточные.
func ParseCA(pemBytes []byte) (*CA, error) {
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	var certs []*x509.Certificate
	rootCount := 0
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certgate: parse CA certificate: %w", err)
		}
		if !cert.IsCA {
			return nil, errors.New("certgate: CA bundle contains a non-CA certificate")
		}
		certs = append(certs, cert)
		// Корень - самовыпущенный сертификат с валидной (или не проверяемой Go
		// ГОСТ-) подписью. ГОСТ-промежуточные тоже не проверяются Go, но они
		// не самовыпущенные, поэтому уходят в промежуточные.
		selfIssued := bytes.Equal(cert.RawSubject, cert.RawIssuer)
		sigErr := cert.CheckSignatureFrom(cert)
		if selfIssued && (sigErr == nil || isUnsupportedAlg(sigErr)) {
			roots.AddCert(cert)
			rootCount++
		} else {
			intermediates.AddCert(cert)
		}
	}
	if rootCount == 0 {
		return nil, errors.New("certgate: CA bundle has no self-signed root certificate")
	}
	return &CA{roots: roots, intermediates: intermediates, certs: certs}, nil
}

// hasUnsupportedCA сообщает, что цепочку листа не проверить средствами Go:
// сам лист или его выпускающий CA на ГОСТ-ключе.
func (a *Authenticator) hasUnsupportedCA(leaf *x509.Certificate) bool {
	if leaf.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return true
	}
	for _, c := range a.cfg.CA.certs {
		if c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm && bytes.Equal(c.RawSubject, leaf.RawIssuer) {
			return true
		}
	}
	return false
}

// Fingerprint возвращает SHA-256 отпечаток DER сертификата в hex (нижний регистр).
func Fingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func fingerprint(cert *x509.Certificate) string { return Fingerprint(cert) }

// NormalizeFingerprint приводит SHA-256 отпечаток к 64 hex-символам нижнего
// регистра. Двоеточия, дефисы и пробелы допускаются, остальные символы - нет.
func NormalizeFingerprint(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	b.Grow(64)
	for _, r := range s {
		switch {
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'):
			b.WriteRune(r)
		case r == ':' || r == '-' || r == ' ' || r == '\t':
			// разделители, пропускаем
		default:
			return "", false
		}
	}
	if b.Len() != 64 {
		return "", false
	}
	return b.String(), true
}

func (a *Authenticator) allowedFor(fp string) (PinnedCert, bool) {
	norm, ok := NormalizeFingerprint(fp)
	if !ok {
		return PinnedCert{}, false
	}
	for _, p := range a.allowed {
		if subtle.ConstantTimeCompare([]byte(p.SHA256), []byte(norm)) == 1 {
			return p, true
		}
	}
	return PinnedCert{}, false
}

// trustProxyHeader решает, можно ли верить заголовку с сертификатом от этого
// запроса. Если TrustedProxies задан - только для адресов оттуда. Если не
// задан - для всех, но прямой TLS-сертификат всё равно в приоритете.
func (a *Authenticator) trustProxyHeader(r *http.Request) bool {
	if len(a.trustedProxies) == 0 {
		return r.TLS == nil || len(r.TLS.PeerCertificates) == 0
	}
	ip := net.ParseIP(remoteHost(r))
	if ip == nil {
		return false
	}
	for _, n := range a.trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientCertificate достаёт лист сертификата. Заголовку прокси верим только
// с маркером и (если задано) с доверенного адреса прокси, иначе берём
// сертификат из прямого TLS-соединения.
func (a *Authenticator) clientCertificate(r *http.Request) *x509.Certificate {
	if a.trustProxyHeader(r) && subtle.ConstantTimeCompare([]byte(r.Header.Get(a.cfg.MarkerHeader)), []byte(a.cfg.MarkerValue)) == 1 {
		raw := strings.TrimSpace(r.Header.Get(a.cfg.ClientCertHeader))
		if raw == "" || len(raw) > maxCertHeaderLen {
			return nil
		}
		var der []byte
		switch a.cfg.ClientCertFormat {
		case CertFormatURLPEM:
			decoded, err := url.PathUnescape(raw)
			if err != nil {
				return nil
			}
			block, _ := pem.Decode([]byte(decoded))
			if block == nil || block.Type != "CERTIFICATE" {
				return nil
			}
			der = block.Bytes
		default:
			// Неразвёрнутый плейсхолдер Caddy = сертификата не было.
			if strings.HasPrefix(raw, "{") {
				return nil
			}
			compact := strings.Join(strings.Fields(raw), "")
			b, err := base64.StdEncoding.DecodeString(compact)
			if err != nil {
				b, err = base64.RawStdEncoding.DecodeString(compact)
				if err != nil {
					return nil
				}
			}
			der = b
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil
		}
		return cert
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0]
	}
	return nil
}

// maxCertHeaderLen - сертификат в заголовке не должен быть больше 16 КБ.
const maxCertHeaderLen = 16 << 10

func (a *Authenticator) verifyChain(r *http.Request, leaf *x509.Certificate) error {
	now := a.now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("certgate: certificate is not valid at the current time")
	}
	if a.cfg.VerifyChain != nil {
		return a.cfg.VerifyChain(leaf, a.cfg.CA.certs)
	}
	inter := a.cfg.CA.intermediates.Clone()
	if r.TLS != nil {
		for _, c := range r.TLS.PeerCertificates {
			if c != nil && len(c.Raw) > 0 && !bytes.Equal(c.Raw, leaf.Raw) {
				inter.AddCert(c)
			}
		}
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         a.cfg.CA.roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	// ГОСТ-сертификаты (JaCarta-2 ГОСТ, PKI/ГОСТ, SE, 3 ГОСТ) Go проверить не умеет:
	// ошибка неизвестного алгоритма. Тогда хватает пина отпечатка и срока действия.
	// Verify заворачивает её в UnknownAuthorityError, поэтому смотрим и по тексту.
	if err != nil && (isUnsupportedAlg(err) || a.hasUnsupportedCA(leaf)) {
		return nil
	}
	return err
}

func isUnsupportedAlg(err error) bool {
	return err != nil && (errors.Is(err, x509.ErrUnsupportedAlgorithm) ||
		strings.Contains(err.Error(), x509.ErrUnsupportedAlgorithm.Error()))
}

func (a *Authenticator) certificateInfo(leaf *x509.Certificate) CertificateInfo {
	fp := fingerprint(leaf)
	info := CertificateInfo{
		CommonName:       leaf.Subject.CommonName,
		IssuerCommonName: leaf.Issuer.CommonName,
		SerialNumber:     strings.ToUpper(leaf.SerialNumber.Text(16)),
		Fingerprint:      fp,
		NotBefore:        leaf.NotBefore.UTC(),
		NotAfter:         leaf.NotAfter.UTC(),
	}
	if p, ok := a.allowedFor(fp); ok {
		info.Label = p.Label
	}
	return info
}

func (a *Authenticator) certificateInfoFromSession(s Session) CertificateInfo {
	info := CertificateInfo{
		CommonName:       s.CommonName,
		IssuerCommonName: s.Issuer,
		SerialNumber:     s.SerialNumber,
		Fingerprint:      s.Fingerprint,
	}
	if s.CertNotBefore > 0 {
		info.NotBefore = time.Unix(s.CertNotBefore, 0).UTC()
	}
	if s.CertNotAfter > 0 {
		info.NotAfter = time.Unix(s.CertNotAfter, 0).UTC()
	}
	if p, ok := a.allowedFor(s.Fingerprint); ok {
		info.Label = p.Label
	}
	return info
}
