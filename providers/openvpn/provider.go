// Пакет openvpn сверяет данные хуков со статусом OpenVPN 2.6.
package openvpn

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zoi1op/certgate"
)

// MaxAge задаёт допустимый возраст снимка OpenVPN.
const MaxAge = 5 * time.Second

var errInactive = errors.New("openvpn: no matching active connection")

// Provider работает с IPv4 одного сервера.
type Provider struct {
	dir   string
	certs map[string]*x509.Certificate
}

var _ certgate.VPNProvider = (*Provider)(nil)

// New собирает индекс сертификатов по отпечаткам.
func New(dir string, leaves ...*x509.Certificate) (*Provider, error) {
	if !filepath.IsAbs(dir) || len(leaves) == 0 {
		return nil, errors.New("openvpn: absolute state directory and client certificates required")
	}
	p := &Provider{dir: dir, certs: make(map[string]*x509.Certificate)}
	for _, leaf := range leaves {
		if leaf == nil || len(leaf.Raw) == 0 || leaf.IsCA {
			return nil, errors.New("openvpn: invalid client certificate")
		}
		p.certs[certgate.Fingerprint(leaf)] = leaf
	}
	return p, nil
}

// Lease связывает выданный IP с сертификатом на время подключения.
type Lease struct {
	ID          string
	IP          netip.Addr
	Name        string
	Since       int64
	Fingerprint string
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("openvpn: oversized state file")
	}
	return data, err
}

func readLease(dir string, ip netip.Addr) (Lease, error) {
	raw, err := readLimited(filepath.Join(dir, ip.String()+".json"), 4096)
	if err != nil {
		return Lease{}, err
	}
	var l Lease
	if err := json.Unmarshal(raw, &l); err != nil {
		return Lease{}, err
	}
	if l.IP != ip || l.ID == "" || l.Name == "" || l.Since <= 0 {
		return Lease{}, errInactive
	}
	return l, nil
}

// Resolve сверяет подключение с файлом status.tsv.
func (p *Provider) Resolve(ctx context.Context, ip netip.Addr) (certgate.VPNIdentity, error) {
	var zero certgate.VPNIdentity
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !ip.Is4() {
		return zero, errors.New("openvpn: IPv4 tunnel address required")
	}
	data, err := readLimited(filepath.Join(p.dir, "status.tsv"), 8<<20)
	if err != nil {
		return zero, err
	}
	l, err := readLease(p.dir, ip)
	if err != nil {
		return zero, err
	}
	cert := p.certs[l.Fingerprint]
	if cert == nil {
		return zero, errInactive
	}
	if err := checkStatus(ctx, string(data), l, time.Now()); err != nil {
		return zero, err
	}
	return certgate.VPNIdentity{SessionID: l.ID, ClientIP: ip, Certificate: cert}, nil
}

// OpenVPN может добавлять столбцы справа.
const columns = "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)"

func checkStatus(ctx context.Context, data string, l Lease, now time.Time) error {
	ts, clients, err := parseStatus(ctx, data, now)
	if err != nil {
		return err
	}
	c, ok := clients[l.IP]
	if !ok || c.Name != l.Name || c.Since != l.Since || ts < l.Since {
		return errInactive
	}
	return nil
}

// ReadStatus читает один снимок для всех IPv4-клиентов.
func ReadStatus(ctx context.Context, path string) (int64, map[netip.Addr]Connection, error) {
	data, err := readLimited(path, 8<<20)
	if err != nil {
		return 0, nil, err
	}
	return parseStatus(ctx, string(data), time.Now())
}

// Connection хранит имя клиента и время подключения в Unix-секундах.
type Connection struct {
	Name  string
	Since int64
}

func parseStatus(ctx context.Context, data string, now time.Time) (int64, map[netip.Addr]Connection, error) {
	clients := make(map[netip.Addr]Connection)
	lines := strings.SplitSeq(strings.TrimSuffix(data, "\n"), "\n")
	var timestamp int64
	var header, end bool
	for line := range lines {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		if end {
			return 0, nil, errInactive
		}
		line = strings.TrimSuffix(line, "\r")
		fields := strings.Split(line, "\t")
		switch fields[0] {
		case "TITLE", "GLOBAL_STATS", "ROUTING_TABLE":
		case "TIME":
			if timestamp != 0 || len(fields) != 3 {
				return 0, nil, errInactive
			}
			ts, err := strconv.ParseInt(fields[2], 10, 64)
			if err != nil || ts <= 0 || ts > now.Unix() || now.Sub(time.Unix(ts, 0)) > MaxAge {
				return 0, nil, errors.New("openvpn: invalid or stale status time")
			}
			timestamp = ts
		case "HEADER":
			if len(fields) < 2 {
				return 0, nil, errInactive
			}
			if fields[1] == "CLIENT_LIST" {
				if header || timestamp == 0 || !strings.HasPrefix(line+"\t", columns+"\t") {
					return 0, nil, errInactive
				}
				header = true
			}
		case "CLIENT_LIST":
			if !header || len(fields) < 9 {
				return 0, nil, errInactive
			}
			if fields[3] == "" {
				continue
			}
			ip, err := netip.ParseAddr(fields[3])
			if err != nil || !ip.Is4() {
				return 0, nil, errInactive
			}
			since, err := strconv.ParseInt(fields[8], 10, 64)
			if err != nil || since <= 0 || since > timestamp || fields[1] == "" {
				return 0, nil, errInactive
			}
			if _, exists := clients[ip]; exists {
				return 0, nil, errInactive
			}
			clients[ip] = Connection{Name: fields[1], Since: since}
		case "END":
			if len(fields) != 1 || !header {
				return 0, nil, errInactive
			}
			end = true
		default:
			return 0, nil, errors.New("openvpn: unsupported status row")
		}
	}
	if !end {
		return 0, nil, errInactive
	}
	return timestamp, clients, nil
}
