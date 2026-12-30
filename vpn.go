package certgate

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"
)

// VPNProvider ищет активное подключение по IP. При сомнении возвращает ошибку.
type VPNProvider interface {
	Resolve(ctx context.Context, ip netip.Addr) (VPNIdentity, error)
}

// VPNIdentity хранит сертификат клиента и уникальный ID подключения.
type VPNIdentity struct {
	SessionID   string
	ClientIP    netip.Addr
	Certificate *x509.Certificate
}

// VPNConfig задаёт адреса клиентов VPN. Общий NAT не подходит.
type VPNConfig struct {
	Provider VPNProvider
	Networks []netip.Prefix
	// IPHeader принимает один IP от доверенного прокси. По умолчанию берём RemoteAddr.
	IPHeader string
	// По умолчанию две секунды.
	Timeout time.Duration
}

func (a *Authenticator) configureVPN() error {
	if a.cfg.VPN == nil {
		return nil
	}
	v := *a.cfg.VPN
	if v.Provider == nil || len(v.Networks) == 0 {
		return errors.New("certgate: VPN requires a provider and client networks")
	}
	v.Networks = append([]netip.Prefix(nil), v.Networks...)
	for _, n := range v.Networks {
		if !n.IsValid() || n.Bits() == 0 || n.Addr().Is4In6() || n != n.Masked() {
			return fmt.Errorf("certgate: invalid VPN client network %v", n)
		}
	}
	if v.IPHeader != "" && (!validToken(v.IPHeader) || len(a.trustedProxies) == 0) {
		return errors.New("certgate: VPN.IPHeader requires a valid header name and TrustedProxies")
	}
	if v.Timeout < 0 {
		return errors.New("certgate: invalid VPN timeout")
	}
	if v.Timeout == 0 {
		v.Timeout = 2 * time.Second
	}
	a.cfg.VPN = &v
	return nil
}

func (a *Authenticator) resolveVPN(r *http.Request) (VPNIdentity, error) {
	v := a.cfg.VPN
	raw := remoteHost(r)
	if v.IPHeader != "" {
		values := r.Header.Values(v.IPHeader)
		if !a.trustProxyHeader(r) || len(values) != 1 {
			return VPNIdentity{}, errors.New("certgate: missing or untrusted VPN source")
		}
		raw = values[0]
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
		return VPNIdentity{}, errors.New("certgate: invalid VPN source")
	}
	ip = ip.Unmap()
	for _, network := range v.Networks {
		if !network.Contains(ip) {
			continue
		}
		ctx, cancel := context.WithTimeout(r.Context(), v.Timeout)
		defer cancel()
		if err := ctx.Err(); err != nil {
			return VPNIdentity{}, err
		}
		id, err := v.Provider.Resolve(ctx, ip)
		if err != nil {
			return VPNIdentity{}, err
		}
		if err := ctx.Err(); err != nil {
			return VPNIdentity{}, err
		}
		if id.ClientIP != ip || id.SessionID == "" || id.Certificate == nil || len(id.Certificate.Raw) == 0 {
			return VPNIdentity{}, errors.New("certgate: invalid VPN identity")
		}
		return id, nil
	}
	return VPNIdentity{}, errors.New("certgate: source outside VPN networks")
}

func (id VPNIdentity) binding() string {
	sum := sha256.Sum256([]byte(id.ClientIP.String() + "\x00" + id.SessionID))
	return hex.EncodeToString(sum[:])
}
