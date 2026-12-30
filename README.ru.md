# certgate

<img src="assets/certgate-logo.png" width="180" alt="Три USB-токена и смарт-карта JaCarta с мордочками Go-суслика">

Вход по клиентскому сертификату (mTLS) для Gin - сделано под токены JaCarta.

[English](README.md) | [Русский](README.ru.md)

[![ci](https://github.com/zoi1op/certgate/actions/workflows/ci.yml/badge.svg)](https://github.com/zoi1op/certgate/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zoi1op/certgate.svg)](https://pkg.go.dev/github.com/zoi1op/certgate)
[![Go Report Card](https://goreportcard.com/badge/github.com/zoi1op/certgate)](https://goreportcard.com/report/github.com/zoi1op/certgate)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Проверяет цепочку сертификата до твоего CA, сверяет SHA-256 отпечаток листа с белым списком и выдаёт куку-сессию, подписанную HMAC. Без БД и без хранилища сессий.

## Установка

```sh
go get github.com/zoi1op/certgate
```

Нужен Go 1.25+, CI гоняет 1.25, 1.26 и 1.27.

## Что умеет

- `GET /auth/login` - берёт клиентский сертификат, проверяет цепочку и отпечаток, ставит куку и редиректит `303` на `next`
- `POST /auth/logout` - только с CSRF-токеном, чистит куку и отзывает ID сессии
- `Require()` - для страниц: без сессии редирект на логин с `next`
- `RequireAPI()` - для API: `401 {"error":"unauthorized"}`
- `CSRF()` - проверяет заголовок `X-CSRF-Token` или поле `csrf`
- Лимит попыток входа с одного IP (30/мин по умолчанию)
- Аудит через `OnEvent`
- `next` защищён от open redirect

Кука: `HttpOnly`, `Secure`, `SameSite=Lax` (настраивается), HMAC-SHA256, живёт максимум 12ч и никогда дольше самого сертификата. Убрал отпечаток из `Allowed` - его сессии сразу мертвы, логаут отзывает ID сессии.

## Использование

Рабочий пример с прямым TLS - в [example/main.go](example/main.go). Задай `CERTGATE_CA`, `CERTGATE_FP` и `CERTGATE_SECRET` (случайный секрет длиной от 32 байт). Положи серверный сертификат и ключ в `cert.pem` и `key.pem`.

```go
ca, _ := certgate.LoadCAFile("jacarta-ca.pem")

auth, err := certgate.New(certgate.Config{
	CA: ca,
	Allowed: []certgate.PinnedCert{
		{SHA256: "f0b6...7fcb", Label: "мой токен"},
	},
	SessionSecret: []byte(os.Getenv("SESSION_SECRET")), // >= 32 байт
})
if err != nil {
	log.Fatal(err)
}

r := gin.Default()
r.Use(certgate.SecureHeaders())
auth.RegisterRoutes(r)

r.GET("/panel", auth.Require(), func(c *gin.Context) {
	s, _ := certgate.SessionFrom(c)
	c.String(200, "привет %s", s.CommonName)
})

r.GET("/api/me", auth.RequireAPI(), func(c *gin.Context) {
	s, _ := certgate.SessionFrom(c)
	c.JSON(200, gin.H{"user": s.CommonName, "csrf": auth.CSRFToken(s)})
})
```

Отпечаток сертификата:

```sh
openssl x509 -in client.cer -inform DER -noout -fingerprint -sha256
```

## За реверс-прокси (для JaCarta так и надо)

Браузер предлагает сертификат только на хосте, который его явно просит. Если сайт за Cloudflare или CDN, токен до прокси не доходит - поэтому логин вешают на отдельный DNS-only хост на другом порту, mTLS-terminate там, а сертификат прокидывают в приложение.

Подойдёт любой прокси, который умеет передать клиентский сертификат: base64 DER в `X-Client-Cert-Der-B64` (у Caddy это `{http.request.tls.client.certificate_der_base64}`) или URL-encoded PEM (`ClientCertFormat: certgate.CertFormatURLPEM`, у nginx `$ssl_client_escaped_cert`).

```go
auth, _ := certgate.New(certgate.Config{
	CA:               ca,
	Allowed:          allowed,
	SessionSecret:    secret,
	LoginPath:        "/auth",
	LogoutPath:       "/logout",
	LoginBaseURL:     "https://auth.example.com:8443",
	DefaultNext:      "/panel",
	CookieDomain:     "example.com", // кука с auth.* должна доходить до example.com
	ClientCertHeader: "X-Client-Cert-Der-B64",
	TrustedProxies:   []string{"10.0.0.5"},
	ClientIP:         certgate.ClientIPFromHeaders("X-Forwarded-For"),
})
```

**При обновлении** укажи в `TrustedProxies` адреса прокси, которые подключаются к приложению. Пустой список отключает приём сертификатов из заголовков. После проверки mTLS прокси должен сам выставлять сертификат и маркер `X-Certgate-Auth: mtls`, а на остальных маршрутах удалять оба заголовка. Используй `ClientIPFromHeaders` только если весь трафик идёт через прокси, который перезаписывает этот заголовок.

## Поддерживаемые токены

Библиотеке всё равно, какой у человека токен - она работает с X.509 сертификатом, который присылает браузер. По всей линейке JaCarta:

- **JaCarta PKI, PKI/BIO, PKI/WebPass, PKI/Flash, PRO, LT, WebPass, U2F, SF, SF/ГОСТ, NFC**
- **JaCarta-2 ГОСТ, JaCarta-2 PKI/ГОСТ, JaCarta-2 SE, JaCarta-2 PKI/BIO/ГОСТ, JaCarta-2 SF, JaCarta-2 PRO/ГОСТ, JaCarta-2 ГОСТ NFC**
- **JaCarta-3 PKI, JaCarta-3 PKI/ГОСТ, JaCarta-3 ГОСТ, JaCarta-3 SE, JaCarta-3 NFC**
- **JaCarta SecurBIO / JaCarta PKI/SecurBIO** (USB с встроенным сканером отпечатка), **Aladdin LiveOffice**, **JaCarta Virtual Token**

Биометрия (PKI/BIO, PKI/BIO/ГОСТ, SecurBIO) работает прозрачно: отпечаток или PIN разблокируют токен внутри устройства, и только потом сертификат появляется в браузере. В приложении ничего менять не надо - библиотека просто получает сертификат и проверяет его.

RSA и ECDSA сертификаты (JaCarta PKI, PKI/ГОСТ, SE, 3 PKI/ГОСТ…) проверяются полностью по CA-бандлу через `crypto/x509`. ГОСТ 34.10-2001/2012-256/512 (JaCarta-2 ГОСТ, JaCarta-3 ГОСТ…) тоже проверяются по тому же CA-бандлу: цепочка, подпись, сроки и EKU `clientAuth` (лист на 256-битном ключе, подписанный 512-битным CA, тоже работает). Это [go-gostcrypto](https://github.com/tarantool/go-gostcrypto) (`x509gost`), чистый Go, без cgo и КриптоПро. Смешанные цепочки тоже работают (например RSA-корень -> ГОСТ-промежуточный -> ГОСТ-лист): каждое звено проверяется своим алгоритмом, выпускающий берётся из CA-бандла или TLS-цепочки. Если ГОСТ-корня в бандле нет и выпускающего вообще не нашли, библиотека откатывается на пин SHA-256, сроки листа и проверку EKU `clientAuth`. `Config.VerifyChain` по-прежнему заменяет встроенную проверку (срок листа проверяется до вызова):

```go
auth, _ := certgate.New(certgate.Config{
	CA:            ca,
	Allowed:       allowed,
	SessionSecret: secret,
	VerifyChain: func(leaf *x509.Certificate, cas []*x509.Certificate) error {
		// например, через КриптоПро/openssl или свою логику
		return verifyGOST(leaf, cas)
	},
})
```

`LoadCAFiles` склеивает несколько CA-файлов (например CA от OpenVPN + корпоративный CA).

Работает в Chrome/Edge на Windows с JaCarta CSP или КриптоПро CSP, на Linux/macOS - через p11-kit/OpenSC (токены CCID, драйвер не нужен). Сертификату нужен EKU `clientAuth`.

**Яндекс Браузер:** на Windows он, как Chrome/Edge, берёт сертификаты из хранилища Windows (Schannel), поэтому RSA/ECDSA сертификаты с JaCarta PKI, PKI/BIO, SecurBIO, PKI/ГОСТ и JaCarta-2/3 работают без доработок - нужен только JaCarta CSP или КриптоПро CSP. Если Яндекс Браузер подписывает handshake ГОСТ-шифрами (КриптоПро GOST TLS), `crypto/tls` в Go так не умеет: терминируй mTLS на nginx с ГОСТ (или прокси КриптоПро) и передавай сертификат в certgate заголовком с `CertFormatURLPEM`. Тогда ГОСТ-лист проверяется по твоему CA-бандлу (или откат на отпечаток, сроки и EKU `clientAuth`, если ГОСТ-корня нет). На Linux/macOS Яндекс Браузер ходит через p11-kit/OpenSC, как Chromium.

Для входа важен только X.509 PKI-апплет: на токене может быть несколько сертификатов, браузер даёт выбрать нужный, certgate проверяет выбранный лист. Модели только с OTP/WebPass или U2F подойдут, если на них есть PKI-сертификат.

## OpenVPN и корпоративный VPN

Если в компании уже выдают JaCarta под OpenVPN, тот же сертификат подходит и для входа на сайт - токен перенастраивать не надо. Либо добавь CA от OpenVPN (например `ca.crt`) в бандл и отпечаток листа юзера в `Allowed`, либо используй тот же корпоративный CA. Несколько корней/промежуточных в одном PEM - норм. Если у OpenVPN-сертификата нет EKU, Go считает его валидным для `clientAuth`; если EKU есть, там должен быть `clientAuth`.

Нюанс: OpenVPN с ГОСТ-ключами (КриптоПро/OpenSSL GOST engine) даёт ГОСТ-сертификаты - см. выше. RSA/ECDSA сертификаты OpenVPN проверяются как обычно. CN сертификата доступен в `Session.CommonName` - удобно для привязки к логину.

## Безопасность

- Кука сессии подписана HMAC-SHA256, `HttpOnly`, `Secure`, `SameSite=Lax`; живёт ≤ 12ч и никогда дольше сертификата. Поддерживает префиксы `__Host-`/`__Secure-` и настройку `SameSite`.
- Убрал отпечаток из `Allowed` - его сессии сразу мертвы; сменил `SessionSecret` - мертвы все.
- Логаут отзывает ID сессии (`MemoryRevocations` по умолчанию, для нескольких инстансов передай общий `RevocationStore`) - украденная копия куки умирает сразу после выхода.
- Отпечатки в `Allowed` проверяются строго (64 hex-символа, допустимы `:`/`-`/пробелы), мусор отсекается на старте.
- CSRF-токен привязан к ID сессии через HMAC и сравнивается за константное время; нужен в `CSRF()` и на логауте.
- `next` проверяется: только локальные пути, open redirect исключён.
- Лимит попыток входа с IP включён по умолчанию; `ClientIPFromHeaders` - только с заголовками, которые перезаписывает твой прокси.
- Заголовку с сертификатом от прокси верим только вместе с маркерным заголовком и только от прокси из `TrustedProxies`; размер заголовка и куки ограничен, map'ы ограничены.
- ГОСТ-цепочки криптографически проверяются (цепочка, подпись, EKU, сроки) по CA-бандлу, если в нём есть ГОСТ-корень, включая смешанные цепочки (RSA/ECDSA-звено рядом с ГОСТ-звеньями).
- Детали ошибок остаются в `Failure.Err` и аудите, клиенту не уходят.
- `SecureHeaders()` - необязательная Gin-мидлварь с `no-store`, `nosniff`, `DENY`, `no-referrer`.

Нашёл уязвимость? См. [SECURITY.md](SECURITY.md).

## Конфиг

| Поле | Дефолт | |
|---|---|---|
| `CA` | - | доверенные CA (обязательно) |
| `Allowed` | - | белый список SHA-256 листьев (обязательно) |
| `SessionSecret` | - | ключ HMAC, ≥ 32 байт (обязательно) |
| `SessionTTL` | 12ч | время жизни сессии |
| `CookieName` | `certgate_session` | |
| `CookieDomain` | только хост | например `example.com` |
| `CookiePath` | `/` | |
| `AllowInsecureHTTP` | false | убрать `Secure` для локалки |
| `SameSite` | `Lax` | `Strict` или `None` (None нужен HTTPS) |
| `LoginPath` / `LogoutPath` | `/auth/login`, `/auth/logout` | |
| `LoginBaseURL` | свой хост | например `https://auth.example.com:8443` |
| `NextParam` | `next` | |
| `DefaultNext` | `/` | локальный путь |
| `MarkerHeader` / `MarkerValue` | `X-Certgate-Auth` / `mtls` | маркер доверия от прокси |
| `TrustedProxies` | отключено | IP/CIDR, которым можно слать заголовок с сертификатом |
| `ClientCertHeader` | `X-Client-Cert-Der-B64` | |
| `ClientCertFormat` | `base64-der` | или `url-pem` |
| `RateLimit` / `RateLimitWindow` | 30 / 1м | минус - выключить |
| `ClientIP` | `RemoteAddr` | |
| `Revocations` | память процесса | общий `RevocationStore` для логаута на нескольких инстансах |
| `VerifyChain` | встроенная | своя проверка цепочки (по умолчанию Go x509 + ГОСТ) |
| `FailureHandler` | JSON | |
| `SuccessHandler` | `303` на `next` | |
| `OnEvent` | - | аудит |

## Тесты

```sh
go test ./...            # обычные тесты, внешние тулзы не нужны
go test -race ./...
```

ГОСТ-тесты на свежесгенерированных сертификатах (OpenSSL 3 + [gost-engine](https://github.com/gost-engine/engine)) - под тегом `gostengine`:

```sh
GOST_ENGINE=/path/to/gost.so go test -tags gostengine ./...
CERTGATE_REQUIRE_GOSTENGINE=1 GOST_ENGINE=/path/to/gost.so go test -tags gostengine ./... # падать вместо скипа
scripts/gen-gost-fixtures.sh /tmp/gost-fixtures                                          # просто сгенерить серты
```

Готовые фикстуры из `go-gostcrypto` и RFC 4491 лежат в `testdata/gostcrypto` и гоняются в обычном прогоне. В CI собирается gost-engine v3.0.5 и запускается job `gostengine`.

## Лицензия

[MIT](LICENSE)
