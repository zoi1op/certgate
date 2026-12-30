package openvpn

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zoi1op/certgate"
)

// RunHook вызывается при подключении и отключении клиента. Каталог у каждого сервера свой.
func RunHook(dir string, getenv func(string) string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("openvpn: absolute state directory required")
	}
	l, connect, err := ParseHook(getenv)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, l.IP.String()+".json")
	if !connect {
		active, err := readLease(dir, l.IP)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if active.Since != l.Since || active.Name != l.Name {
			return nil
		}
		return os.Remove(path)
	}
	f, err := os.CreateTemp(dir, ".connection-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	// Группе сайта достаточно чтения.
	if err = f.Chmod(0640); err == nil {
		err = json.NewEncoder(f).Encode(l)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// ParseHook читает данные подключения из окружения OpenVPN.
func ParseHook(getenv func(string) string) (Lease, bool, error) {
	ip, err := netip.ParseAddr(getenv("ifconfig_pool_remote_ip"))
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return Lease{}, false, errors.New("openvpn: missing or invalid tunnel IPv4")
	}
	name := getenv("common_name")
	since, err := strconv.ParseInt(getenv("time_unix"), 10, 64)
	if err != nil || since <= 0 || name == "" || len(name) > 256 || strings.ContainsAny(name, "\r\n\t") {
		return Lease{}, false, errors.New("openvpn: invalid connection metadata")
	}
	l := Lease{IP: ip, Name: name, Since: since}
	switch getenv("script_type") {
	case "client-disconnect":
		return l, false, nil
	case "client-connect":
		fp, ok := certgate.NormalizeFingerprint(getenv("tls_digest_sha256_0"))
		if !ok {
			return Lease{}, false, errors.New("openvpn: missing or invalid client certificate fingerprint")
		}
		l.ID, l.Fingerprint = rand.Text(), fp
		return l, true, nil
	default:
		return Lease{}, false, errors.New("openvpn: unexpected hook event")
	}
}
