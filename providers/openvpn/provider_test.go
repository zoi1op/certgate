package openvpn

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zoi1op/certgate"
)

const row = "CLIENT_LIST\talice\t203.0.113.1:1234\t10.8.0.12\t\t5\t6\tdate\t1234\tUNDEF\t11\t2\tAES-256-GCM\n"

func status(ts int64, rows string) string {
	return fmt.Sprintf("TITLE\tOpenVPN 2.6\nTIME\tdate\t%d\n%s\tUsername\tClient ID\tPeer ID\tData Channel Cipher\n%sHEADER\tROUTING_TABLE\tVirtual Address\nGLOBAL_STATS\tdco_enabled\t0\nEND\n", ts, columns, rows)
}

func TestStatus(t *testing.T) {
	l := Lease{IP: netip.MustParseAddr("10.8.0.12"), Since: 1234, Name: "alice"}
	now := time.Unix(1250, 0)
	valid := status(1249, row)
	for _, data := range []string{valid, strings.ReplaceAll(valid, "\n", "\r\n")} {
		if err := checkStatus(t.Context(), data, l, now); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{
		"expired": status(1235, row), "future": status(1300, row), "missing": status(1249, ""),
		"duplicate": status(1249, row+row), "partial": strings.TrimSuffix(valid, "END\n"),
		"different name":    strings.Replace(valid, "alice", "bob", 1),
		"different address": strings.Replace(valid, "10.8.0.12", "10.8.0.15", 1),
		"other connection":  strings.Replace(valid, "\t1234\t", "\t1235\t", 1),
		"malformed":         status(1249, "CLIENT_LIST\talice\n"), "extra": valid + "END\n",
		"reordered": strings.Replace(valid, "Virtual Address", "Virtual IPv6 Address", 1),
	} {
		if checkStatus(t.Context(), data, l, now) == nil {
			t.Errorf("accepted %s snapshot", name)
		}
	}
}

func TestHooksAndLookup(t *testing.T) {
	dir := t.TempDir()
	ip := netip.MustParseAddr("10.8.0.12")
	leaf := &x509.Certificate{Raw: []byte("test client")}
	p, err := New(dir, leaf)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"common_name": "alice", "time_unix": "1234", "ifconfig_pool_remote_ip": ip.String(), "tls_digest_sha256_0": certgate.Fingerprint(leaf)}
	hook := func(event string) error {
		env["script_type"] = event
		return RunHook(dir, func(k string) string { return env[k] })
	}
	lookup := func(want bool) string {
		t.Helper()
		id, err := p.Resolve(t.Context(), ip)
		if (err == nil) != want {
			t.Fatalf("want active %t, got %v", want, err)
		}
		if want && (id.ClientIP != ip || id.Certificate != leaf || id.SessionID == "") {
			t.Fatal("incorrect identity")
		}
		return id.SessionID
	}
	if err := hook("client-connect"); err != nil {
		t.Fatal(err)
	}
	lookup(false)
	if err := os.WriteFile(filepath.Join(dir, "status.tsv"), []byte(status(time.Now().Unix(), row)), 0600); err != nil {
		t.Fatal(err)
	}
	first := lookup(true)
	if err := hook("client-connect"); err != nil {
		t.Fatal(err)
	}
	if lookup(true) == first {
		t.Fatal("reused session ID on reconnect")
	}
	env["time_unix"] = strconv.Itoa(1233)
	if err := hook("client-disconnect"); err != nil {
		t.Fatal(err)
	}
	lookup(true)
	env["time_unix"] = "1234"
	if err := hook("client-disconnect"); err != nil {
		t.Fatal(err)
	}
	lookup(false)
	env["tls_digest_sha256_0"] = strings.Repeat("ab", 32)
	if err := hook("client-connect"); err != nil {
		t.Fatal(err)
	}
	lookup(false)
	env["tls_digest_sha256_0"] = ""
	if err := hook("client-connect"); err == nil {
		t.Fatal("accepted missing fingerprint")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Resolve(ctx, ip); err != context.Canceled {
		t.Fatal(err)
	}
}
