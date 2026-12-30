package redisstore

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/zoi1op/certgate"
	"github.com/zoi1op/certgate/providers/openvpn"
)

// Запоздалый хук не должен удалить новое подключение с тем же IP.
const updateConnection = `
local key = KEYS[1]
if ARGV[1] == "connect" then
 redis.call("HMSET",key,"name",ARGV[2],"since",ARGV[3],"id",ARGV[4],"fp",ARGV[5],"seen","0")
elseif redis.call("HGET",key,"name") ~= ARGV[2] or redis.call("HGET",key,"since") ~= ARGV[3] then
 return 0
elseif ARGV[1] == "disconnect" then
 return redis.call("DEL",key)
else
 redis.call("HSET",key,"seen",ARGV[4])
end
return redis.call("EXPIRE",key,3600)
`

func (s *Store) vpnKey(ip netip.Addr) string { return s.prefix + "openvpn:" + ip.String() }

// OpenVPNHook вызывается на VPN-сервере при входе и выходе клиента.
func (s *Store) OpenVPNHook(ctx context.Context, getenv func(string) string) error {
	l, connect, err := openvpn.ParseHook(getenv)
	if err != nil {
		return err
	}
	event := "disconnect"
	if connect {
		event = "connect"
	}
	return s.client.Eval(ctx, updateConnection, []string{s.vpnKey(l.IP)}, event, l.Name, l.Since, l.ID, l.Fingerprint).Err()
}

// SyncOpenVPN обновляет только подключения, подтверждённые сервером.
func (s *Store) SyncOpenVPN(ctx context.Context, path string) error {
	ts, clients, err := openvpn.ReadStatus(ctx, path)
	if err != nil {
		return err
	}
	_, err = s.client.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for ip, c := range clients {
			pipe.Eval(ctx, updateConnection, []string{s.vpnKey(ip)}, "refresh", c.Name, c.Since, ts)
		}
		return nil
	})
	return err
}

type vpnProvider struct {
	store *Store
	certs map[string]*x509.Certificate
}

// OpenVPN привязывает отпечатки из Redis к локальным сертификатам.
func (s *Store) OpenVPN(leaves ...*x509.Certificate) (certgate.VPNProvider, error) {
	if len(leaves) == 0 {
		return nil, errors.New("redisstore: client certificates required")
	}
	p := &vpnProvider{store: s, certs: make(map[string]*x509.Certificate)}
	for _, leaf := range leaves {
		if leaf == nil || len(leaf.Raw) == 0 || leaf.IsCA {
			return nil, errors.New("redisstore: invalid client certificate")
		}
		p.certs[certgate.Fingerprint(leaf)] = leaf
	}
	return p, nil
}

func (p *vpnProvider) Resolve(ctx context.Context, ip netip.Addr) (certgate.VPNIdentity, error) {
	var zero certgate.VPNIdentity
	if !ip.Is4() {
		return zero, errors.New("redisstore: IPv4 required")
	}
	h, err := p.store.client.HGetAll(ctx, p.store.vpnKey(ip)).Result()
	if err != nil {
		return zero, err
	}
	seen, err := strconv.ParseInt(h["seen"], 10, 64)
	// TTL убирает мусор. Для входа важен возраст самого снимка.
	age := time.Since(time.Unix(seen, 0))
	if err != nil || age < 0 || age > openvpn.MaxAge {
		return zero, errors.New("redisstore: missing or stale VPN status")
	}
	since, err := strconv.ParseInt(h["since"], 10, 64)
	cert := p.certs[h["fp"]]
	if err != nil || since <= 0 || since > seen || h["id"] == "" || h["name"] == "" || cert == nil {
		return zero, errors.New("redisstore: invalid VPN connection")
	}
	return certgate.VPNIdentity{SessionID: h["id"], ClientIP: ip, Certificate: cert}, nil
}
