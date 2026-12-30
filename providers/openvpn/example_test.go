package openvpn_test

import (
	"fmt"
	"strings"

	"github.com/zoi1op/certgate/providers/openvpn"
)

func ExampleParseHook() {
	// На сервере OpenVPN вместо карты передай os.Getenv.
	env := map[string]string{
		"script_type":             "client-connect",
		"common_name":             "alice",
		"ifconfig_pool_remote_ip": "10.8.0.12",
		"time_unix":               "1700000000",
		"tls_digest_sha256_0":     strings.Repeat("ab", 32),
	}
	lease, connected, err := openvpn.ParseHook(func(k string) string { return env[k] })
	if err != nil {
		panic(err)
	}
	fmt.Println(connected, lease.Name, lease.IP)
	// Output: true alice 10.8.0.12
}
