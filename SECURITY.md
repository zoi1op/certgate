# Security Policy

## Supported versions

The latest `v0.x` tag gets fixes. `develop` is the default/development branch, `main` tracks releases.

## Reporting a vulnerability

Open a private advisory on GitHub: **Security → Report a vulnerability** on https://github.com/zoi1op/certgate. Please don't open a public issue for exploitable bugs.

Include a minimal reproducer if you can (Go test or curl output is perfect). I'll confirm within a few days and credit you in the advisory unless you prefer not to.

## Scope

In scope:

- auth bypass without a pinned certificate
- session cookie forgery, tampering or replay after expiry/revocation
- CSRF token bypass on `CSRF()` or logout
- open redirect via `next`
- rate-limit bypass on the login endpoint
- trusting the proxy cert header without the marker header (or from outside `TrustedProxies`)
- anything else that lets an unauthenticated user into a protected route

Out of scope / known by design:

- someone with the physical token and its PIN/fingerprint can log in
- revocation is per-instance by default: with several app instances pass a shared `RevocationStore` (otherwise logout only kills the session on the node that handled it)
- GOST certificates are cryptographically verified against the CA bundle when a GOST root is present; mixed GOST/non-GOST chains or bundles without a GOST root fall back to fingerprint + validity dates + `clientAuth` EKU
- compromised `SessionSecret` or server filesystem

## Good to know when deploying

- Strip `X-Certgate-Auth` and the client-cert header on every public route that proxies to the same backend, and set `TrustedProxies` to your proxy addresses.
- Don't rely on the default `MarkerValue: mtls` if the backend is reachable directly: use a random shared secret or `TrustedProxies`.
- Use `ClientIPFromHeaders` only with headers your proxy overwrites, otherwise the per-IP limit is spoofable.
- Keep `SessionSecret` random (32+ bytes) and `CookieDomain` as narrow as possible.
- Serve everything over HTTPS; don't set `AllowInsecureHTTP` in production.
