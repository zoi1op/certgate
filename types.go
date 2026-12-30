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
	FailureNoCertificate         FailureKind = "no_certificate"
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
	ActionLoginOK      Action = "login_ok"
	ActionLoginFailed  Action = "login_fail"
	ActionLogout       Action = "logout"
	ActionLogoutFailed Action = "logout_fail"
)

// Event улетает в Config.OnEvent после попытки входа/выхода.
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
	ID            string `json:"sid"`
	Fingerprint   string `json:"fp"`
	CommonName    string `json:"cn"`
	Issuer        string `json:"iss"`
	SerialNumber  string `json:"sn,omitempty"`
	CertNotBefore int64  `json:"nb,omitempty"`
	CertNotAfter  int64  `json:"na"`
	IssuedAt      int64  `json:"iat"`
	ExpiresAt     int64  `json:"exp"`
}

// Config - настройки Authenticator. Нулевые поля берут дефолт.
type Config struct {
	// CA - доверенные CA для проверки цепочки. Обязательно, см. LoadCAFile/ParseCA.
	CA *CA

	// Allowed - белый список листов по SHA-256. Хотя бы один.
	Allowed []PinnedCert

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

	// TrustedProxies - IP или CIDR прокси, которым верим заголовок с
	// сертификатом (вместе с маркером). Если задано, запрос с левого IP
	// заголовок игнорирует - иначе любой, кто достучится до бэкенда мимо
	// прокси, сможет прислать сертификат другого юзера. Пусто - как раньше:
	// верим маркеру с любого адреса (но прямой TLS-сертификат в приоритете).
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
}

// Форматы заголовка с сертификатом.
const (
	CertFormatBase64DER = "base64-der"
	CertFormatURLPEM    = "url-pem"
)
