# certgate

<img src="assets/certgate-logo.png" width="180" alt="Three JaCarta USB tokens and a smart card with Go gopher faces">

Client-certificate (mTLS) login for Gin - built for JaCarta tokens.

[English](README.md) | [Русский](README.ru.md)

[![ci](https://github.com/zoi1op/certgate/actions/workflows/ci.yml/badge.svg)](https://github.com/zoi1op/certgate/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zoi1op/certgate.svg)](https://pkg.go.dev/github.com/zoi1op/certgate)
[![Go Report Card](https://goreportcard.com/badge/github.com/zoi1op/certgate)](https://goreportcard.com/report/github.com/zoi1op/certgate)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

It checks the certificate chain against your CA bundle, pins the leaf certificate by SHA-256, and issues a stateless HMAC-signed session cookie. No database, no sessions to store.

## Install

```sh
go get github.com/zoi1op/certgate
```

Go 1.25+, CI runs on 1.25, 1.26 and 1.27.

## What you get

- `GET /auth/login` - reads the client cert, verifies chain + fingerprint, sets the cookie and redirects `303` to `next`
- `POST /auth/logout` - needs the CSRF token, clears the cookie and revokes the session ID
- `Require()` - redirects browsers to the login URL with `next`
- `RequireAPI()` - `401 {"error":"unauthorized"}` for APIs
- `CSRF()` - checks `X-CSRF-Token` header or `csrf` form field
- Per-IP rate limit on login (30/min by default)
- Audit events via `OnEvent`
- Open-redirect-safe `next`

Cookie: `HttpOnly`, `Secure`, `SameSite=Lax` (configurable), HMAC-SHA256, lives for 12h max and never longer than the cert itself. Removing a fingerprint from `Allowed` kills its sessions immediately, logout revokes the session ID.

## Usage

See [example/main.go](example/main.go) for a runnable direct-TLS server. Set `CERTGATE_CA`, `CERTGATE_FP` and `CERTGATE_SECRET` (a random secret of at least 32 bytes). Provide the server certificate and key in `cert.pem` and `key.pem`.

```go
ca, _ := certgate.LoadCAFile("jacarta-ca.pem")

auth, err := certgate.New(certgate.Config{
	CA: ca,
	Allowed: []certgate.PinnedCert{
		{SHA256: "f0b6...7fcb", Label: "my token"},
	},
	SessionSecret: []byte(os.Getenv("SESSION_SECRET")), // >= 32 bytes
})
if err != nil {
	log.Fatal(err)
}

r := gin.Default()
r.Use(certgate.SecureHeaders())
auth.RegisterRoutes(r)

r.GET("/panel", auth.Require(), func(c *gin.Context) {
	s, _ := certgate.SessionFrom(c)
	c.String(200, "hi %s", s.CommonName)
})

r.GET("/api/me", auth.RequireAPI(), func(c *gin.Context) {
	s, _ := certgate.SessionFrom(c)
	c.JSON(200, gin.H{"user": s.CommonName, "csrf": auth.CSRFToken(s)})
})
```

Get the fingerprint of a cert:

```sh
openssl x509 -in client.cer -inform DER -noout -fingerprint -sha256
```

## Behind a reverse proxy (recommended for JaCarta)

Browsers offer a client cert only on a host that explicitly asks for one. If your site sits behind Cloudflare or a CDN, the proxy never sees the token - so put login on a separate DNS-only host on another port, terminate mTLS there, and forward the cert to your app.

Any proxy that can pass the client cert works: send it as base64 DER (`X-Client-Cert-Der-B64`, e.g. Caddy's `{http.request.tls.client.certificate_der_base64}`) or URL-encoded PEM (`ClientCertFormat: certgate.CertFormatURLPEM`, nginx `$ssl_client_escaped_cert`).

```go
auth, _ := certgate.New(certgate.Config{
	CA:              ca,
	Allowed:         allowed,
	SessionSecret:   secret,
	LoginPath:       "/auth",
	LogoutPath:      "/logout",
	LoginBaseURL:    "https://auth.example.com:8443",
	DefaultNext:     "/panel",
	CookieDomain:    "example.com", // cookie set on auth.* must reach example.com
	ClientCertHeader: "X-Client-Cert-Der-B64",
	TrustedProxies:  []string{"10.0.0.5"},
	ClientIP:        certgate.ClientIPFromHeaders("X-Forwarded-For"),
})
```

**Upgrading** requires setting `TrustedProxies` to the addresses of the proxies connecting to the app when forwarding certificates. An empty list disables certificate headers. After mTLS verification, the proxy must overwrite the certificate and marker (`X-Certgate-Auth: mtls`) headers and strip both on other routes. Use `ClientIPFromHeaders` only if all traffic goes through a proxy that overwrites that header.

## Supported tokens

The library only cares about the X.509 certificate the browser sends, so the token model doesn't matter. Tested/expected to work with the whole JaCarta line:

- **JaCarta PKI, PKI/BIO, PKI/WebPass, PKI/Flash, PRO, LT, WebPass, U2F, SF, SF/ГОСТ, NFC**
- **JaCarta-2 ГОСТ, JaCarta-2 PKI/ГОСТ, JaCarta-2 SE, JaCarta-2 PKI/BIO/ГОСТ, JaCarta-2 SF, JaCarta-2 PRO/ГОСТ, JaCarta-2 ГОСТ NFC**
- **JaCarta-3 PKI, JaCarta-3 PKI/ГОСТ, JaCarta-3 ГОСТ, JaCarta-3 SE, JaCarta-3 NFC variants**
- **JaCarta SecurBIO / JaCarta PKI/SecurBIO** (biometric USB token with a built-in scanner), **Aladdin LiveOffice**, **JaCarta Virtual Token**

Biometrics (PKI/BIO, PKI/BIO/ГОСТ, SecurBIO) work transparently: fingerprint or PIN unlocks the token inside the device, and only then does the certificate appear in the browser. No app-side changes needed - the library just receives the cert and verifies it.

RSA and ECDSA certificates (JaCarta PKI, PKI/ГОСТ, SE, 3 PKI/ГОСТ…) are verified fully against the CA bundle with Go's `crypto/x509`. GOST 34.10-2001/2012-256/512 certificates (JaCarta-2 ГОСТ, JaCarta-3 ГОСТ…) are verified against the same CA bundle too: chain, signature, validity dates and `clientAuth` EKU (256-bit leaf signed by a 512-bit CA works). This uses [go-gostcrypto](https://github.com/tarantool/go-gostcrypto) (`x509gost`), pure Go, no cgo and no CryptoPro needed. Mixed chains also work (e.g. RSA root -> GOST intermediate -> GOST leaf): every link is checked by its own algorithm, with the issuer taken from the CA bundle or the TLS chain. If there is no GOST root in the bundle and no issuer can be found at all, the library falls back to the pinned SHA-256 fingerprint, the leaf dates and the `clientAuth` EKU check. `Config.VerifyChain` still replaces the built-in check (the leaf dates are checked first):

```go
auth, _ := certgate.New(certgate.Config{
	CA:            ca,
	Allowed:       allowed,
	SessionSecret: secret,
	VerifyChain: func(leaf *x509.Certificate, cas []*x509.Certificate) error {
		// e.g. verify with CryptoPro/openssl or your own logic
		return verifyGOST(leaf, cas)
	},
})
```

`LoadCAFiles` merges several CA files (e.g. OpenVPN CA + corporate CA).

Works in Chrome/Edge on Windows with JaCarta CSP or CryptoPro CSP, and on Linux/macOS through p11-kit/OpenSC (tokens are CCID, no driver needed). The cert needs `clientAuth` EKU.

**Yandex Browser:** on Windows it uses the same Windows certificate store (Schannel) as Chrome/Edge, so RSA/ECDSA certificates from JaCarta PKI, PKI/BIO, SecurBIO, PKI/ГОСТ and JaCarta-2/3 work with no extra code - just install JaCarta CSP or CryptoPro CSP. If Yandex Browser signs the handshake with a GOST cipher suite (CryptoPro GOST TLS), Go's `crypto/tls` can't terminate that connection: terminate mTLS on nginx with GOST support (or the CryptoPro stunnel/proxy) and pass the cert header to certgate with `CertFormatURLPEM`. The library then verifies the GOST leaf against your CA bundle (or falls back to fingerprint + dates + `clientAuth` EKU if there is no GOST root). On Linux/macOS Yandex Browser uses p11-kit/OpenSC the same way as Chromium.

Only the X.509 PKI applet matters here: a JaCarta token shows one or more certificates, the browser lets the user pick one, certgate verifies the chosen leaf. OTP/WebPass and U2F models only work if the token also has a PKI certificate.

## OpenVPN and corporate VPN

If your company already hands out JaCarta tokens for OpenVPN, the same certificate works for web login - no extra token setup. Either add the OpenVPN CA (e.g. `ca.crt`) to the CA bundle and pin the user's leaf fingerprint, or reuse the same corporate CA. Multiple roots/intermediates in one PEM bundle are fine. For OpenVPN certificates without an EKU, Go treats them as valid for `clientAuth`; if an EKU is present it must include `clientAuth`.

One thing to keep in mind: OpenVPN with GOST keys (CryptoPro/OpenSSL GOST engine) produces GOST certificates - see the note above. RSA/ECDSA OpenVPN certificates verify as usual. The certificate CN is available in `Session.CommonName` for mapping to a username.

## Security

- Session cookie is HMAC-SHA256 signed, `HttpOnly`, `Secure`, `SameSite=Lax`; TTL ≤ 12h and never longer than the cert. Supports `__Host-`/`__Secure-` cookie prefixes and `SameSite` setting.
- Removing a fingerprint from `Allowed` kills its sessions at once; changing `SessionSecret` kills all.
- Logout revokes the session ID (`MemoryRevocations` by default, or pass a shared `RevocationStore` for multiple instances), so a copied cookie dies right after logout.
- Fingerprints in `Allowed` are strictly validated (64 hex chars, optional `:`/`-`/spaces), junk is rejected at startup.
- CSRF token is tied to the session ID via HMAC and compared in constant time; required by `CSRF()` and logout.
- `next` is validated: only local absolute paths, no open redirects.
- Per-IP login rate limit on by default; use `ClientIPFromHeaders` only with headers your proxy overwrites.
- Proxy cert header is trusted only together with the marker header and only from `TrustedProxies`; header and cookie sizes are capped, maps are bounded.
- GOST chains are cryptographically verified (chain, signature, EKU, dates) against the CA bundle when a GOST root is present, including mixed chains (RSA/ECDSA link next to GOST links).
- Raw error details stay in `Failure.Err` / audit events, never in the client response.
- `SecureHeaders()` is an optional Gin middleware with `no-store`, `nosniff`, `DENY`, `no-referrer`.

Found a bug? See [SECURITY.md](SECURITY.md).

## Config

| Field | Default | |
|---|---|---|
| `CA` | - | trusted CA bundle (required) |
| `Allowed` | - | pinned leaf SHA-256 list (required) |
| `SessionSecret` | - | HMAC key, ≥ 32 bytes (required) |
| `SessionTTL` | 12h | session lifetime |
| `CookieName` | `certgate_session` | |
| `CookieDomain` | host-only | e.g. `example.com` |
| `CookiePath` | `/` | |
| `AllowInsecureHTTP` | false | drop `Secure` for local http |
| `SameSite` | `Lax` | `Strict` or `None` (None needs HTTPS) |
| `LoginPath` / `LogoutPath` | `/auth/login`, `/auth/logout` | |
| `LoginBaseURL` | same host | e.g. `https://auth.example.com:8443` |
| `NextParam` | `next` | |
| `DefaultNext` | `/` | local path |
| `MarkerHeader` / `MarkerValue` | `X-Certgate-Auth` / `mtls` | proxy trust marker |
| `TrustedProxies` | disabled | IPs/CIDRs allowed to send the cert header |
| `ClientCertHeader` | `X-Client-Cert-Der-B64` | |
| `ClientCertFormat` | `base64-der` | or `url-pem` |
| `RateLimit` / `RateLimitWindow` | 30 / 1m | negative disables |
| `ClientIP` | `RemoteAddr` | |
| `Revocations` | in-memory | shared `RevocationStore` for logout on several instances |
| `VerifyChain` | built-in | custom chain check (Go x509 + GOST by default) |
| `FailureHandler` | JSON | |
| `SuccessHandler` | `303` to `next` | |
| `OnEvent` | - | audit hook |

## Testing

```sh
go test ./...            # regular tests, no external tools
go test -race ./...
```

GOST tests on freshly generated certificates (OpenSSL 3 + [gost-engine](https://github.com/gost-engine/engine)) are behind the `gostengine` build tag:

```sh
GOST_ENGINE=/path/to/gost.so go test -tags gostengine ./...
CERTGATE_REQUIRE_GOSTENGINE=1 GOST_ENGINE=/path/to/gost.so go test -tags gostengine ./... # fail instead of skip
scripts/gen-gost-fixtures.sh /tmp/gost-fixtures                                   # just generate certs
```

Commit fixtures from `go-gostcrypto` and RFC 4491 live in `testdata/gostcrypto` and run in the normal test run. CI builds gost-engine v3.0.5 and runs the `gostengine` job.

## License

[MIT](LICENSE)
