package certgate

import (
	"net/http"
	"time"

	"crypto/x509"

	"github.com/gin-gonic/gin"
)

// PinnedCert - сертификат, которому разрешён вход.
// SHA256 - hex-отпечаток DER листа, пробелы/двоеточия/регистр не важны.
type PinnedCert struct {
	SHA256 string `json:"sha256"`
	Label  string `json:"label,omitempty"`
}

// CertificateInfo - что показать юзеру и записать в лог.
type CertificateInfo struct {
	CommonName       string    `json:"common_name"`
	IssuerCommonName string    `json:"issuer_common_name"`
	SerialNumber     string    `json:"serial_number"`
	Fingerprint      string    `json:"fingerprint"`
	NotBefore        time.Time `json:"not_before"`
	NotAfter         time.Time `json:"not_after"`
	Label            string    `json:"label,omitempty"`
}

// FailureKind - код причины отказа.
type FailureKind string

const (
	FailureRateLimited           FailureKind = "rate_limited"
	FailureSessionLimit          FailureKind = "session_limit"
	FailureFreshAuthRequired     FailureKind = "fresh_auth_required"
	FailureNoCertificate         FailureKind = "no_certificate"
	FailureNoVPN                 FailureKind = "no_vpn_session"
	FailureTokenAbsent           FailureKind = "token_absent"
	FailurePresenceUnavailable   FailureKind = "presence_unavailable"
	FailureAccessDenied          FailureKind = "access_denied"
	FailureProviderUnavailable   FailureKind = "provider_unavailable"
	FailureUntrustedCertificate  FailureKind = "untrusted_certificate"
	FailureCertificateNotAllowed FailureKind = "certificate_not_allowed"
	FailureNoSession             FailureKind = "no_session"
	FailureInvalidCSRF           FailureKind = "invalid_csrf"
	FailureInternal              FailureKind = "internal_error"
)

// Failure - отклонённый логин/логаут/CSRF. Status можно отдать клиенту, Reason - текст для юзера.
// Err - для логов, клиенту целиком не слать.
type Failure struct {
	Kind        FailureKind
	Status      int
	Reason      string
	Err         error
	Certificate *CertificateInfo
	Next        string
	ClientIP    string
}

// Action - тип события для аудита.
type Action string

const (
	ActionLoginOK        Action = "login_ok"
	ActionLoginFailed    Action = "login_fail"
	ActionLogout         Action = "logout"
	ActionLogoutFailed   Action = "logout_fail"
	ActionSessionRevoked Action = "session_revoked"
)

// Event приходит в Config.OnEvent при входе, выходе или отзыве сессии.
// Хендлер зовут из разных горутин, так что он должен быть потокобезопасным.
type Event struct {
	Time        time.Time        `json:"time"`
	Action      Action           `json:"action"`
	ClientIP    string           `json:"client_ip,omitempty"`
	UserAgent   string           `json:"user_agent,omitempty"`
	Certificate *CertificateInfo `json:"certificate,omitempty"`
	Next        string           `json:"next,omitempty"`
	Reason      string           `json:"reason,omitempty"`
}

// Session - то, что лежит в подписанной куке. Время в unix-секундах.
type Session struct {
	ID              string `json:"sid"`
	UserID          string `json:"uid,omitempty"`
	Fingerprint     string `json:"fp"`
	CommonName      string `json:"cn"`
	Issuer          string `json:"iss"`
	SerialNumber    string `json:"sn,omitempty"`
	CertNotBefore   int64  `json:"nb,omitempty"`
	CertNotAfter    int64  `json:"na"`
	IssuedAt        int64  `json:"iat"`
	AuthenticatedAt int64  `json:"auth_time,omitempty"`
	ExpiresAt       int64  `json:"exp"`
	VPNBinding      string `json:"vpn,omitempty"`
}

// Config - настройки Authenticator. Нулевые поля берут дефолт.
type Config struct {
	// VPN требует активное подключение. Если nil, вход по сертификату браузера.
	VPN *VPNConfig

	// Presence проверяет наличие токена. По умолчанию отключено.
	Presence PresenceProvider

	// PresenceTimeout ограничивает одну проверку. По умолчанию 2 секунды.
	PresenceTimeout time.Duration

	// CA - доверенные CA для проверки цепочки. Обязательно, см. LoadCAFile/ParseCA.
	CA *CA

	// Allowed и Access проверяются вместе. Нужен хотя бы один из них.
	Allowed []PinnedCert
	Access  AccessProvider

	// Identity связывает сертификат с сотрудником.
	Identity IdentityProvider

	// Sessions включает учёт активных сессий.
	Sessions SessionManager

	// SessionLimit ограничивает число сессий сотрудника. Ноль отключает лимит.
	SessionLimit int

	// SessionSecret подписывает куку и CSRF. Минимум 32 байта, лучше рандом.
	SessionSecret []byte

	// SessionTTL - сколько живёт сессия. По умолчанию 12 часов.
	SessionTTL time.Duration

	// CookieName - имя куки. По умолчанию "certgate_session".
	CookieName string

	// CookieDomain - например "example.com", чтобы кука с auth.example.com
	// уходила и на example.com. Пусто - только текущий хост.
	CookieDomain string

	// CookiePath - путь куки. По умолчанию "/".
	CookiePath string

	// AllowInsecureHTTP убирает Secure у куки. Только для локалки по http.
	AllowInsecureHTTP bool

	// SameSite для куки сессии. Ноль - http.SameSiteLaxMode.
	// None требует HTTPS (нельзя вместе с AllowInsecureHTTP).
	SameSite http.SameSite

	// LoginPath - роут входа. По умолчанию "/auth/login".
	LoginPath string

	// LogoutPath - POST-роут выхода. По умолчанию "/auth/logout".
	LogoutPath string

	// LoginBaseURL - если логин на другом хосте, например "https://auth.example.com:8443".
	// Тогда LoginURL и Require редиректят туда. Пусто - свой хост.
	LoginBaseURL string

	// NextParam - параметр с куда вернуть после входа. По умолчанию "next".
	NextParam string

	// DefaultNext - куда идти без next. Локальный путь от "/". По умолчанию "/".
	DefaultNext string

	// MarkerHeader/MarkerValue помечают запрос, пришедший с mTLS-порта прокси.
	// Заголовок с сертификатом верим только при совпадении. На публичном
	// роутере эти заголовки надо сносить, а MarkerValue лучше сделать
	// случайным секретом прокси. Дефолт: "X-Certgate-Auth"/"mtls".
	MarkerHeader string
	MarkerValue  string

	// TrustedProxies - IP или CIDR прокси, которым доверяем сертификат
	// из заголовка при совпадении маркера. Пустой список отключает
	// приём сертификатов из заголовков.
	TrustedProxies []string

	// ClientCertHeader - заголовок с сертификатом. По умолчанию "X-Client-Cert-Der-B64".
	ClientCertHeader string

	// ClientCertFormat - "base64-der" (плейсхолдер Caddy
	// {http.request.tls.client.certificate_der_base64}) или "url-pem" (nginx
	// $ssl_client_escaped_cert). По умолчанию base64-der.
	ClientCertFormat string

	// RateLimit - попыток входа с одного IP за RateLimitWindow.
	// 0 - дефолт (30), минус - выключить.
	RateLimit int

	// RateLimitWindow - окно лимита. По умолчанию минута.
	RateLimitWindow time.Duration

	// RateLimiter заменяет локальный счётчик попыток входа.
	RateLimiter DistributedRateLimiter

	// ClientIP - IP клиента для лимита и логов. По умолчанию берётся из RemoteAddr.
	// За прокси, который перезаписывает заголовки, - ClientIPFromHeaders.
	ClientIP func(*http.Request) string

	// Revocations помнит разлогиненные сессии. nil - встроенная память процесса.
	// Для нескольких инстансов передай общий стор (Redis и т.п.).
	Revocations RevocationStore

	// VerifyChain заменяет встроенную проверку цепочки (Go x509 + ГОСТ).
	// Получает лист и все CA из бандла. Срок действия листа проверяется до вызова
	// в любом случае. Пригодится, если нужно проверить ГОСТ-подпись через
	// КриптоПро/openssl или pure-Go библиотеку.
	VerifyChain func(leaf *x509.Certificate, cas []*x509.Certificate) error

	// FailureHandler рисует ответ на отказ. Дефолт - JSON {"error":..., "message":...}.
	FailureHandler func(c *gin.Context, f Failure)

	// SuccessHandler заменяет редирект 303 после входа. Кука уже выставлена.
	SuccessHandler func(c *gin.Context, s Session)

	// OnEvent - аудит входов/выходов.
	OnEvent func(Event)

	// Metrics получает результат и длительность каждой проверки.
	Metrics Metrics

	// Tracer добавляет проверки в трассу запроса.
	Tracer Tracer
}

// Форматы заголовка с сертификатом.
const (
	CertFormatBase64DER = "base64-der"
	CertFormatURLPEM    = "url-pem"
)
