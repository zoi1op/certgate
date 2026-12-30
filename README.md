# certgate

<img src="assets/certgate-logo.png" width="180" alt="Three JaCarta USB tokens and a smart card with Go gopher faces">

Client-certificate (mTLS) login for Gin - built for JaCarta tokens.

[English](README.md) | [Russian](README.ru.md)

[![ci](https://github.com/zoi1op/certgate/actions/workflows/ci.yml/badge.svg)](https://github.com/zoi1op/certgate/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zoi1op/certgate.svg)](https://pkg.go.dev/github.com/zoi1op/certgate)
[![Go Report Card](https://goreportcard.com/badge/github.com/zoi1op/certgate)](https://goreportcard.com/report/github.com/zoi1op/certgate)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Certgate checks the certificate chain against your CA bundle, checks access by SHA-256 fingerprint and issues an HMAC-signed session cookie. By default it needs no database.

## Install

```sh
go get github.com/zoi1op/certgate
```

Go 1.25+, CI runs on 1.25, 1.26 and 1.27.

## Quick start

### Run the Gin example

From a checkout of this repository, run the [HTTPS example tests](example/main_test.go) with temporary certificates. The [OpenVPN test](example/vpn_test.go) uses a local status file and simulated hook events. No hardware token, VPN server or Redis instance is needed.

```sh
go test -v ./example
```

To run [the server](example/main.go) with your own certificates, put the server certificate in `cert.pem` and its private key in `key.pem` in the working directory. Use a server certificate valid for the address you open. The client private key stays on the token or client.

```sh
export CERTGATE_CA=ca.pem
export CERTGATE_FP="$(openssl x509 -in client.pem -noout -fingerprint -sha256 | cut -d= -f2)"
export CERTGATE_SECRET="$(openssl rand -hex 32)"
go run ./example
```

`CERTGATE_CA` is the PEM bundle that issued the client certificate. For a DER file, use `-inform DER -in client.cer` in the fingerprint command. The shell command generates a fresh secret for local testing. Use a persistent random secret of at least 32 bytes across application instances.

Open `https://127.0.0.1:8443/panel` and select the client certificate. Override the listen address with `CERTGATE_ADDR`. The example keeps up to three active sessions per certificate in memory. A fourth login returns HTTP 409.

- `GET /api/me` returns the display name and CSRF token. Include the session cookie on each POST and pass the token in the `X-CSRF-Token` header.
- `POST /auth/logout` ends the current session. The redirect to `/` returns a login URL.
- With direct TLS, `POST /api/sessions/revoke-all` ends all sessions for this certificate. If the last certificate check is two minutes old or older, send `POST /auth/confirm` with the same certificate, keep the updated cookie and retry.

### Add Certgate to an existing Gin router

Import `github.com/zoi1op/certgate`. This snippet assumes an existing Gin router `r` and a TLS listener configured with `ClientAuth: tls.RequestClientCert`. The [full example](example/main.go) includes the TLS settings.

```go
ca, err := certgate.LoadCAFile(os.Getenv("CERTGATE_CA"))
if err != nil {
    log.Fatal(err)
}
cfg := certgate.Config{
    CA:            ca,
    Allowed:       []certgate.PinnedCert{{SHA256: os.Getenv("CERTGATE_FP")}},
    SessionSecret: []byte(os.Getenv("CERTGATE_SECRET")),
}
auth, err := certgate.New(cfg)
if err != nil {
    log.Fatal(err)
}

r.Use(certgate.SecureHeaders())
auth.RegisterRoutes(r)
r.GET("/api/me", auth.RequireAPI(), func(c *gin.Context) {
    s, _ := certgate.SessionFrom(c)
    c.JSON(http.StatusOK, gin.H{"user": s.CommonName, "csrf": auth.CSRFToken(s)})
})
```

## What you get

- `GET /auth/login` - reads the client cert, verifies chain + fingerprint, sets the cookie and redirects `303` to `next`
- `POST /auth/logout` - needs the CSRF token, clears the cookie and revokes the session ID
- `Require()` - redirects browsers to the login URL with `next`
- `RequireAPI()` - `401 {"error":"unauthorized"}` for APIs
- `CSRF()` - checks `X-CSRF-Token` header or `csrf` form field
- Per-IP rate limit on login (30/min by default)
- Audit events via `OnEvent`
- Open-redirect-safe `next`

Cookie: `HttpOnly`, `Secure`, `SameSite=Lax` (configurable), HMAC-SHA256, lasts 12 hours by default and never longer than the cert itself. Removing a fingerprint from `Allowed` kills its sessions immediately, logout revokes the session ID.

## Optional features

### Access, identity and session management

Enable the parts you need before calling `certgate.New`. In this example `directory` is your application's existing employee directory.

```go
cfg.Access = certgate.AccessFunc(func(ctx context.Context, cert certgate.CertificateInfo) (bool, error) {
    return directory.Allowed(ctx, cert.Fingerprint)
})
cfg.Identity = certgate.IdentityFunc(func(ctx context.Context, cert certgate.CertificateInfo) (certgate.Identity, error) {
    return directory.Resolve(ctx, cert.Fingerprint)
})
cfg.Sessions = certgate.NewMemorySessions()
auth, err := certgate.New(cfg)
if err != nil {
    return err
}
auth.RegisterRoutes(router)
router.GET("/me", auth.RequireAPI(), func(c *gin.Context) {
    user, ok := certgate.IdentityFrom(c)
    if !ok {
        c.AbortWithStatus(http.StatusForbidden)
        return
    }
    c.JSON(http.StatusOK, user)
})
```

- **AccessProvider** checks the fingerprint at login and on each authenticated request. Configure `Allowed`, `Access` or both. When both are set, both must allow the certificate. Without static pins, the built-in verifier requires a verified chain and disables the GOST pin fallback.
- **IdentityProvider** returns an employee with a stable, nonempty ID (up to 256 bytes). Only the ID goes into the cookie. The current profile is available through `IdentityFrom(c)` in `SuccessHandler`, `Require` and `RequireAPI`. Returning an empty ID, changing the ID or denying access revokes the current session and returns 403. Provider errors return 503 without revocation. Honor the request context and set timeouts on directory calls.
- **SessionManager** is optional. `auth.Sessions()` returns nil unless configured. Use `NewMemorySessions()` for one process or `store.Sessions()` with [Redis](redisstore/README.md) for shared state. Changing between managed and unmanaged sessions requires a new login. Without an identity provider, use the normalized fingerprint as the user ID.

After checking the caller's permissions, the application can call `List(ctx, userID)`, `Revoke(ctx, sessionID)`, `RevokeAll(ctx, userID)` or `RevokeByFingerprint(ctx, fingerprint)` on the manager. Listing shows registered, unexpired sessions without polling devices or directories. Revocation affects existing sessions only. To prevent future logins, change the access policy. Certgate does not register management routes.

### Recent certificate verification

```go
router.POST("/auth/confirm", auth.FreshAuthHandler())
router.POST("/approve", auth.RequireAPI(), auth.CSRF(), auth.RequireFreshAuth(2*time.Minute), approve)
```

Use a positive duration. A certificate login counts as verification. VPN SSO alone does not. When a protected action returns 401 with `fresh_auth_required`, POST to your confirmation route with the session cookie, CSRF token and the same client certificate. On 204, use the updated cookie and retry the action. The session ID, CSRF token and expiry stay unchanged.

Expose confirmation on an HTTPS listener that requests a client certificate or through a trusted mTLS proxy. The handler checks the existing session and CSRF itself. It cannot force a new TLS handshake or PIN prompt. It does not sign the transaction.

### Optional limits

```go
cfg.SessionLimit = 3
cfg.Sessions = store.Sessions()
cfg.RateLimiter = store
cfg.RateLimit = 10
cfg.RateLimitWindow = time.Minute
```

Here `store` is a [Redis store](redisstore/README.md). Each setting is independent. A positive session limit uses an in-memory manager if none is configured. For multiple processes use a shared `LimitedSessionManager`. At capacity, new logins return 409 without displacing existing sessions. Slots are counted per user ID or per certificate fingerprint without identity mapping. A disconnected client may occupy a slot until logout, revocation or expiry.

`DistributedRateLimiter` replaces the local per-IP login counter. A negative `RateLimit` disables either limiter. Excess attempts return 429. A backend failure returns 503. Set the same limits and window across instances.

### Prometheus and OpenTelemetry

Pass your existing Prometheus registerer and OpenTelemetry tracer provider before calling `certgate.New`. The two packages work independently. Your application controls the metrics endpoint, tracing SDK and exporters.

```go
import (
    cgprom "github.com/zoi1op/certgate/prometheus"
    cgotel "github.com/zoi1op/certgate/opentelemetry"
)
```

```go
metrics, err := cgprom.New(registry)
if err != nil {
    return err
}
cfg.Metrics = metrics
cfg.Tracer = cgotel.New(tracerProvider)
```

Reuse the collector for authenticators sharing a registry. The counter `certgate_checks_total` groups by `operation` and `result`. The histogram `certgate_check_duration_seconds` groups by operation. Spans are named `certgate.<operation>` with the attribute `certgate.result`. These adapters do not attach user IDs, addresses, fingerprints or error text.

To chart login attempts per second by result in Prometheus, use:

```promql
sum by (result) (rate(certgate_checks_total{operation="login"}[5m]))
```

Colors belong to the graph renderer. In Grafana, set the legend to `{{result}}`, then add [field overrides](https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/configure-overrides/) by name. Choose **Color scheme → Single color** for each series, for example `ok` green, `rate_limited` amber and `access_denied` red.

### GraphQL over HTTP

Mount your existing GraphQL HTTP handler on a protected Gin route. Pass the session cookie and `X-CSRF-Token` with every POST, including queries.

```go
router.POST("/graphql", certgate.SecureHeaders(), auth.RequireAPI(), auth.CSRF(), gin.WrapH(graphqlHandler))
```

In the resolver, read the authenticated caller from the request context. This example assumes `IdentityProvider` is enabled.

```go
user, ok := certgate.IdentityFromContext(ctx)
if !ok {
    return nil, errors.New("authentication required")
}
return documents.FindForUser(ctx, user.ID, documentID)
```

Use `certgate.SessionFromContext(ctx)` for session metadata. For `/who` or `me`, return only the profile fields the client needs. Ignore caller IDs or roles supplied in query parameters, headers or variables. The application must enforce permissions for each object and action, including nested fields and mutations. Set query cost and depth limits on the GraphQL server. Long-lived subscriptions need separate authorization and session rechecks.

### Optional VPN SSO

Set `Config.VPN` to require an active, certificate-authenticated VPN connection instead of requesting the client certificate in the browser. The [OpenVPN provider and setup guide](providers/openvpn/README.md) cover one server with a routed IPv4 pool. The [example](example/main.go) enables this mode with `CERTGATE_VPN_DIR`, `CERTGATE_VPN_POOL` and `CERTGATE_VPN_CERT` in addition to the usual settings. Set `CERTGATE_ADDR` to an address reachable from the VPN. The example disables the confirmation and bulk revocation routes in this mode. Server-side hooks are required. Shared NAT and multi-user clients are unsuitable.

### Optional token presence check

Set `Config.Presence` before calling `certgate.New`. No agent, Redis or VPN is required by the library. Your application must supply a trusted source that can confirm whether this token is present. A valid certificate or an active VPN connection alone cannot prove that a USB token is still plugged in.

```go
cfg.Presence = certgate.PresenceFunc(func(ctx context.Context, s certgate.Session) (bool, error) {
    return devices.Present(ctx, s.Fingerprint, s.VPNBinding)
})
cfg.PresenceTimeout = 2 * time.Second
```

Here `devices` is your own service. You can also implement `PresenceProvider` directly. Honor the context deadline and support concurrent calls. The session ID is new at login, and `VPNBinding` is empty outside VPN mode.

- Certgate checks presence before issuing a cookie and on each call to `Require`, `RequireAPI` or `SessionFromRequest` with a valid session.
- Return `false, nil` only for confirmed absence. Login returns 401. For an existing session Certgate revokes its ID and emits `ActionSessionRevoked`. Gin clears the cookie, then redirects browsers to login or returns 401 for APIs. Plugging the token back in requires a fresh session.
- Return an error for missing, stale or uncertain data. Gin responds with 503 and keeps the session available for retry. `SessionFromRequest` returns false on failure. Logout with a valid CSRF token still works without a presence check.

Checks run on requests. To detect removal and reinsertion between requests, the provider must retain removal history and compare it with the session. Use a shared revocation store across instances.

### Existing Redis deployments

Use [redisstore](redisstore/README.md) with an existing `go-redis/v9` client to share logout across instances. VPN is optional. Pass the result of `redisstore.New(rdb, "corp:portal:prod")` to `Config.Revocations` after checking the error. To share OpenVPN connections, use `store.OpenVPN(leaves...)` and the Redis server hooks. The default in-memory store and local OpenVPN provider need no Redis connection.

## Behind a reverse proxy (recommended for JaCarta)

Browsers offer a client cert only on a host that explicitly asks for one. If your site sits behind Cloudflare or a CDN, the proxy never sees the token - so put login on a separate DNS-only host on another port, terminate mTLS there, and forward the cert to your app.

Any proxy that can pass the client cert works: send it as base64 DER (`X-Client-Cert-Der-B64`, e.g. Caddy's `{http.request.tls.client.certificate_der_base64}`) or URL-encoded PEM (`ClientCertFormat: certgate.CertFormatURLPEM`, nginx `$ssl_client_escaped_cert`).

```go
auth, err := certgate.New(certgate.Config{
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
if err != nil {
    return err
}
auth.RegisterRoutes(router)
```

**Upgrading** requires setting `TrustedProxies` to the addresses of the proxies connecting to the app when forwarding certificates. An empty list disables certificate headers. After mTLS verification, the proxy must overwrite the certificate and marker (`X-Certgate-Auth: mtls`) headers and strip both on other routes. Use `ClientIPFromHeaders` only if all traffic goes through a proxy that overwrites that header.

## Supported tokens

The library only cares about the X.509 certificate the browser sends, so the token model doesn't matter. Tested/expected to work with the whole JaCarta line:

- **JaCarta PKI, PKI/BIO, PKI/WebPass, PKI/Flash, PRO, LT, WebPass, U2F, SF, SF/GOST, NFC**
- **JaCarta-2 GOST, JaCarta-2 PKI/GOST, JaCarta-2 SE, JaCarta-2 PKI/BIO/GOST, JaCarta-2 SF, JaCarta-2 PRO/GOST, JaCarta-2 GOST NFC**
- **JaCarta-3 PKI, JaCarta-3 PKI/GOST, JaCarta-3 GOST, JaCarta-3 SE, JaCarta-3 NFC variants**
- **JaCarta SecurBIO / JaCarta PKI/SecurBIO** (biometric USB token with a built-in scanner), **Aladdin LiveOffice**, **JaCarta Virtual Token**

Biometrics (PKI/BIO, PKI/BIO/GOST, SecurBIO) work transparently: fingerprint or PIN unlocks the token inside the device, and only then does the certificate appear in the browser. No app-side changes needed - the library just receives the cert and verifies it.

RSA and ECDSA certificates (JaCarta PKI, PKI/GOST, SE, 3 PKI/GOST…) are verified fully against the CA bundle with Go's `crypto/x509`. GOST 34.10-2001/2012-256/512 certificates (JaCarta-2 GOST, JaCarta-3 GOST…) are verified against the same CA bundle too: chain, signature, validity dates and `clientAuth` EKU (256-bit leaf signed by a 512-bit CA works). This uses [go-gostcrypto](https://github.com/tarantool/go-gostcrypto) (`x509gost`), pure Go, no cgo and no CryptoPro needed. Mixed chains also work (e.g. RSA root -> GOST intermediate -> GOST leaf): every link is checked by its own algorithm, with the issuer taken from the CA bundle or the TLS chain. If there is no GOST root in the bundle and no issuer can be found at all, the library falls back to the pinned SHA-256 fingerprint, the leaf dates and the `clientAuth` EKU check. `Config.VerifyChain` still replaces the built-in check (the leaf dates are checked first):

```go
auth, err := certgate.New(certgate.Config{
	CA:            ca,
	Allowed:       allowed,
	SessionSecret: secret,
	VerifyChain: func(leaf *x509.Certificate, cas []*x509.Certificate) error {
		// e.g. verify with CryptoPro/openssl or your own logic
		return verifyGOST(leaf, cas)
	},
})
if err != nil {
    return err
}
auth.RegisterRoutes(router)
```

`LoadCAFiles` merges several CA files (e.g. OpenVPN CA + corporate CA).

Works in Chrome/Edge on Windows with JaCarta CSP or CryptoPro CSP, and on Linux/macOS through p11-kit/OpenSC (tokens are CCID, no driver needed). The cert needs `clientAuth` EKU.

**Yandex Browser:** on Windows it uses the same Windows certificate store (Schannel) as Chrome/Edge, so RSA/ECDSA certificates from JaCarta PKI, PKI/BIO, SecurBIO, PKI/GOST and JaCarta-2/3 work with no extra code - just install JaCarta CSP or CryptoPro CSP. If Yandex Browser signs the handshake with a GOST cipher suite (CryptoPro GOST TLS), Go's `crypto/tls` can't terminate that connection: terminate mTLS on nginx with GOST support (or the CryptoPro stunnel/proxy) and pass the cert header to certgate with `CertFormatURLPEM`. The library then verifies the GOST leaf against your CA bundle (or falls back to fingerprint + dates + `clientAuth` EKU if there is no GOST root). On Linux/macOS Yandex Browser uses p11-kit/OpenSC the same way as Chromium.

Only the X.509 PKI applet matters here: a JaCarta token shows one or more certificates, the browser lets the user pick one, certgate verifies the chosen leaf. OTP/WebPass and U2F models only work if the token also has a PKI certificate.

## OpenVPN and corporate VPN

If your company already hands out JaCarta tokens for OpenVPN, the same certificate works for web login - no extra token setup. Either add the OpenVPN CA (e.g. `ca.crt`) to the CA bundle and pin the user's leaf fingerprint, or reuse the same corporate CA. Multiple roots/intermediates in one PEM bundle are fine. For OpenVPN certificates without an EKU, Go treats them as valid for `clientAuth`; if an EKU is present it must include `clientAuth`.

One thing to keep in mind: OpenVPN with GOST keys (CryptoPro/OpenSSL GOST engine) produces GOST certificates - see the note above. RSA/ECDSA OpenVPN certificates verify as usual. The certificate CN is available in `Session.CommonName` for mapping to a username.

## Security

- Session cookie is HMAC-SHA256 signed, `HttpOnly`, `Secure`, `SameSite=Lax`; default TTL of 12h and never longer than the cert. Supports `__Host-`/`__Secure-` cookie prefixes and `SameSite` setting.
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
| `Allowed` | - | pinned leaf SHA-256 list, required unless Access is set |
| `Access` | disabled | dynamic certificate access check |
| `Identity` | disabled | certificate to employee lookup |
| `Sessions` | disabled | active session manager |
| `SessionLimit` | 0 | maximum active sessions per user |
| `RateLimiter` | local | optional distributed login limiter |
| `Metrics` / `Tracer` | disabled | application metrics and tracing adapters |
| `SessionSecret` | - | HMAC key, ≥ 32 bytes (required) |
| `SessionTTL` | 12h | session lifetime |
| `VPN` | disabled | VPN provider and client networks |
| `Presence` | disabled | optional token presence provider |
| `PresenceTimeout` | 2s | context deadline for each check |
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
go test -run ^Example ./...  # GoDoc examples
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
