package redisstore

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/zoi1op/certgate"
)

// Для каждого теста свой Redis, без записи на диск.
func testRedis(t *testing.T) (*redis.Client, *redis.Client) {
	t.Helper()
	bin, err := exec.LookPath("redis-server")
	if err != nil {
		if os.Getenv("CERTGATE_REQUIRE_REDIS") != "" {
			t.Fatal(err)
		}
		t.Skip("redis-server is not installed")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()
	password := rand.Text()
	cfg := fmt.Sprintf("bind 127.0.0.1\nport %d\nrequirepass %s\nsave \"\"\nappendonly no\nmaxmemory 64mb\n", port, password)
	if err := os.WriteFile(filepath.Join(dir, "redis.conf"), []byte(cfg), 0600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, "redis.conf")
	cmd.Dir = dir
	listener.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Wait() })
	opt := redis.Options{Addr: addr, Password: password, Protocol: 2, ContextTimeoutEnabled: true, MaxRetries: -1, DialTimeout: time.Second}
	a, b := redis.NewClient(&opt), redis.NewClient(&opt)
	t.Cleanup(func() { a.Close(); b.Close() })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		err = a.Ping(t.Context()).Err()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	return a, b
}

func TestUnavailable(t *testing.T) {
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:0"})
	c.Close()
	if _, err := New(c, " "); err == nil {
		t.Fatal("empty prefix")
	}
	if _, err := New(nil, "test"); err == nil {
		t.Fatal("missing client")
	}
	s, err := New(c, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !s.IsRevoked("sid", time.Now()) {
		t.Fatal("accepted session on Redis error")
	}
	if err := s.RevokeContext(t.Context(), "sid", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("lost write error")
	}
}

func TestSharedRevocations(t *testing.T) {
	a, b := testRedis(t)
	prefix := "test:" + rand.Text()
	one, _ := New(a, prefix)
	two, _ := New(b, prefix)
	other, _ := New(b, prefix+"-other")
	ctx := t.Context()
	key := prefix + ":revoked:sid"
	defer a.Del(ctx, key)
	if two.IsRevoked("sid", time.Now()) {
		t.Fatal("unexpected revocation")
	}
	if err := one.RevokeContext(ctx, "sid", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !two.IsRevoked("sid", time.Now()) || other.IsRevoked("sid", time.Now()) {
		t.Fatal("shared revocation or prefix isolation failed")
	}
	if ttl, err := a.TTL(ctx, key).Result(); err != nil || ttl <= 0 || ttl > 61*time.Second {
		t.Fatalf("ttl=%s err=%v", ttl, err)
	}
	if err := one.RevokeContext(ctx, "expired", time.Now().Add(-time.Minute)); err != nil || two.IsRevoked("expired", time.Now()) {
		t.Fatal("expired ID stored")
	}
}

func TestOpenVPNRedis(t *testing.T) {
	ctx := t.Context()
	prefix := "test:" + rand.Text()
	a, b := testRedis(t)
	writer, _ := New(a, prefix)
	reader, _ := New(b, prefix)
	ip := netip.MustParseAddr("10.8.0.12")
	key := writer.vpnKey(ip)
	defer a.Del(ctx, key)
	leaf := &x509.Certificate{Raw: []byte("client")}
	provider, err := reader.OpenVPN(leaf)
	if err != nil {
		t.Fatal(err)
	}
	since := time.Now().Unix() - 12
	env := map[string]string{"common_name": "alice", "time_unix": strconv.FormatInt(since, 10), "ifconfig_pool_remote_ip": ip.String(), "tls_digest_sha256_0": certgate.Fingerprint(leaf)}
	hook := func(event string) {
		t.Helper()
		env["script_type"] = event
		if err := writer.OpenVPNHook(ctx, func(k string) string { return env[k] }); err != nil {
			t.Fatal(err)
		}
	}
	status := filepath.Join(t.TempDir(), "status.tsv")
	refresh := func() {
		t.Helper()
		data := fmt.Sprintf("TITLE\tOpenVPN 2.6\nTIME\tdate\t%d\nHEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\nCLIENT_LIST\talice\taddr\t%s\t\t5\t6\tdate\t%d\nEND\n", time.Now().Unix(), ip, since)
		if err := os.WriteFile(status, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := writer.SyncOpenVPN(ctx, status); err != nil {
			t.Fatal(err)
		}
	}
	lookup := func(want bool) string {
		t.Helper()
		id, err := provider.Resolve(ctx, ip)
		if (err == nil) != want || (want && (id.Certificate != leaf || id.ClientIP != ip || id.SessionID == "")) {
			t.Fatalf("want active %t: %v", want, err)
		}
		return id.SessionID
	}
	refresh()
	lookup(false)
	hook("client-connect")
	lookup(false)
	refresh()
	first := lookup(true)
	if err := a.HSet(ctx, key, "seen", since).Err(); err != nil {
		t.Fatal(err)
	}
	lookup(false)
	hook("client-connect")
	lookup(false)
	refresh()
	if lookup(true) == first {
		t.Fatal("reused session ID")
	}
	env["time_unix"] = strconv.FormatInt(since-1, 10)
	hook("client-disconnect")
	lookup(true)
	env["time_unix"] = strconv.FormatInt(since, 10)
	hook("client-disconnect")
	refresh()
	lookup(false)
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := writer.SyncOpenVPN(ctx, status); err == nil {
		t.Fatal("canceled sync")
	}
}
