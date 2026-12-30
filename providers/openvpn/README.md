# OpenVPN SSO

[English](README.md) | [Russian](README.ru.md)

This provider targets one OpenVPN Community 2.6 server with a routed IPv4 pool. It requires server access. The website authenticates the **connection**. Any process using that connection can sign in. Use direct mTLS or separate user authentication for shared machines, gateways and NAT.

## Server setup

Test on a separate VPN instance first. A failed synchronous `client-connect` hook can reject the VPN connection itself. Keep existing server hooks and access controls intact when integrating. The [OpenVPN manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) describes hook execution and status formats.

1. Build on the target platform with `go build -o certgate-openvpn ./cmd/certgate-openvpn` from the repository root. Install the executable at a fixed path protected from modification by the web service.
2. Create a private, local state directory for one VPN process. On Linux use a setgid directory (2750) owned by the VPN service with a dedicated read-only group for the app. The hook creates 0640 records. Ensure the status file is also group-readable and the app cannot write either file. Use a fresh directory on service startup.
3. Require a unique client certificate per user and an assigned IPv4 address. Configure the VPN server to enforce the assigned source address, and restrict traffic from the VPN pool to the VPN ingress. Prevent other routes from originating those addresses.
4. Adapt these directives to your existing server configuration. Keep hooks synchronous and the VPN address fixed throughout the connection.

```conf
verify-client-cert require
script-security 2
status /run/certgate/status.tsv 1
status-version 3
client-connect "/usr/local/bin/certgate-openvpn /run/certgate"
client-disconnect "/usr/local/bin/certgate-openvpn /run/certgate"
```

The hook requires `tls_digest_sha256_0`, `ifconfig_pool_remote_ip`, `common_name` and `time_unix` on connect. It records the actual fingerprint and a new random connection ID. Disconnect removes the matching record. Reconnect existing clients after installing the hooks. Confirm the hook environment and status format on your OpenVPN build before rollout.

## Gin application

Import `github.com/zoi1op/certgate/providers/openvpn` and `net/netip`. Supply the public client leaf certificates parsed with `x509.ParseCertificate`. Private keys stay on the tokens. Include intermediate CAs in the CA bundle. Maintain the fingerprint allowlist independently.

```go
provider, err := openvpn.New("/run/certgate", leaves...)
if err != nil {
    return err
}
cfg.VPN = &certgate.VPNConfig{
    Provider: provider,
    Networks: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")},
}
auth, err := certgate.New(cfg)
if err != nil {
    return err
}
auth.RegisterRoutes(router)
```

Use HTTPS with no client certificate request on the website. For the [single-user example](../../example/main.go), set these additional variables alongside `CERTGATE_CA`, `CERTGATE_FP`, `CERTGATE_SECRET` and your server TLS files.

```sh
export CERTGATE_VPN_DIR=/run/certgate
export CERTGATE_VPN_POOL=10.8.0.0/24
export CERTGATE_VPN_CERT=/etc/certgate/alice-public.pem
go run ./example
```

- By default the source is the HTTP peer. Behind a reverse proxy set `VPN.IPHeader` to a dedicated single-IP header and `TrustedProxies` to the direct proxy addresses. The proxy must overwrite that header using the actual tunnel IP. Configure `ClientIP` separately for logging and rate limits.
- Browser routes use `Require()` and redirect to login. API routes still require a cookie. Login checks the CA, certificate dates and pin. Every subsequent session lookup requires the same IP, connection ID and fingerprint. Missing, stale, malformed or conflicting state denies access. Logout revokes the website session only. A new login is possible while the tunnel is active.
- This implementation reads the local status snapshot (up to 8 MiB) on each lookup. Allow one status update after connect. Snapshots older than five seconds are rejected. Loss of connectivity may first require OpenVPN to detect the dead peer. A status refresh can briefly deny a request during a file rewrite.
- Give each app its own random session secret. Keep public certificates and the allowlist up to date. If the app runs on another host, see the [Redis provider](../../redisstore/README.md).
