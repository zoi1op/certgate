# Redis for Certgate

[English](README.md) | [Russian](README.ru.md)

## Share logout across application instances

Import `github.com/zoi1op/certgate/redisstore` and pass your existing `go-redis/v9` client to Certgate. You can use shared logout without a VPN.

```go
store, err := redisstore.New(rdb, "corp:portal:prod")
if err != nil {
    return err
}
cfg.Revocations = store
auth, err := certgate.New(cfg)
if err != nil {
    return err
}
auth.RegisterRoutes(router)
```

Use the same session secret, cookie name and Redis prefix on every instance of the site. Give each application and environment its own secret and prefix. Your application owns the client. Connect to the primary, enable `ContextTimeoutEnabled` and set network timeouts.

Logout writes a marker such as `corp:portal:prod:revoked:<sid>` until the cookie expires. The store uses `SET` and `EXISTS`. Session data stays in the signed cookie. Protected routes return 503 when the revocation lookup fails. Logout also returns 503 if the write fails so the caller can retry.

Keep these keys until they expire. Loss or eviction of revocation markers can make previously revoked cookies valid again. Use durable storage with a no-eviction policy. A prefix cannot protect keys from a database flush.

## Active sessions

Set `cfg.Sessions = store.Sessions()` before calling `certgate.New`. Use the same prefix on all instances. The manager stores the session ID, user ID, certificate fingerprint and timestamps under `<prefix>:{sessions}:*`. It indexes sessions by user and fingerprint. Records expire with their cookies. Missing records deny access. Keep the indexes and records on the primary under a no-eviction policy.

Allow `EVAL`, `SET`, `GET`, `MGET`, `DEL`, `EXPIREAT`, `MULTI`, `EXEC`, `ZADD`, `ZREM`, `ZREVRANGE`, `ZRANGEBYSCORE` and `ZREMRANGEBYSCORE` for these keys. A positive `cfg.SessionLimit` also needs `ZCARD` and `ZSCORE`. Checking the limit and registering the session run in one script.

For shared per-IP login limits set `cfg.RateLimiter = store`. Allow `EVAL`, `INCR` and `PEXPIRE` on `<prefix>:login:*`. The key expires one window after the first attempt.

## Connect to a remote OpenVPN server

Check the [OpenVPN prerequisites](../providers/openvpn/README.md). Use a routed IPv4 pool, verified client certificates, synchronous hooks and synchronized clocks. Choose a separate prefix for each VPN server, such as `corp:vpn:prod`.

The application only needs `HGETALL` on `corp:vpn:prod:openvpn:*`. Only the VPN server should have write access to these keys because they determine who can sign in. Use TLS with certificate verification and separate Redis ACLs.

```go
registry, err := redisstore.New(rdb, "corp:vpn:prod")
if err != nil {
    return err
}
provider, err := registry.OpenVPN(leaves...)
if err != nil {
    return err
}
cfg.VPN = &certgate.VPNConfig{
    Provider: provider,
    Networks: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")},
}
```

Pass the public client certificates as `leaves` of type `[]*x509.Certificate`. Set `cfg.CA`, `cfg.Allowed` and `cfg.SessionSecret` as usual. Call `certgate.New(cfg)` after setting the provider.

On the VPN server, build with `go build -o certgate-openvpn-redis ./cmd/certgate-openvpn-redis` and install the binary in `/usr/local/bin`. Store a URL such as `rediss://user:password@redis.example.org:6379/0` in `/etc/openvpn/redis.url`. Limit file access to the VPN services. The writer needs `EVAL`, `HGET`, `HMSET`, `HSET`, `EXPIRE` and `DEL` for the chosen prefix.

Replace the file hooks with the following directives. Preserve any other hook logic. Test on a separate server first. A failed connect hook can reject VPN connections during a Redis outage.

```conf
verify-client-cert require
script-security 2
status /run/certgate/status.tsv 1
status-version 3
client-connect "/usr/local/bin/certgate-openvpn-redis hook /etc/openvpn/redis.url corp:vpn:prod"
client-disconnect "/usr/local/bin/certgate-openvpn-redis hook /etc/openvpn/redis.url corp:vpn:prod"
```

Run one sync process alongside OpenVPN under a service manager.

```sh
/usr/local/bin/certgate-openvpn-redis sync /etc/openvpn/redis.url corp:vpn:prod /run/certgate/status.tsv
```

The connect hook assigns a new ID. Login becomes available once a fresh snapshot confirms the connection. Every second, `sync` checks the IP, name and connection start time. Snapshots older than five seconds are rejected. The disconnect hook deletes the record. Without updates, Redis removes it after one hour. Reconnect if the record is lost.

## Tests

`CERTGATE_REQUIRE_REDIS=1 go test -count=1 ./redisstore` launches isolated Redis processes on random loopback ports. It does not use your application database.
