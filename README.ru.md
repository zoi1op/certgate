# certgate

<img src="assets/certgate-logo.png" width="180" alt="Три USB-токена и смарт-карта JaCarta с мордочками Go-суслика">

Вход по клиентскому сертификату (mTLS) для Gin - сделано под токены JaCarta.

[English](README.md) | [Русский](README.ru.md)

[![ci](https://github.com/zoi1op/certgate/actions/workflows/ci.yml/badge.svg)](https://github.com/zoi1op/certgate/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zoi1op/certgate.svg)](https://pkg.go.dev/github.com/zoi1op/certgate)
[![Go Report Card](https://goreportcard.com/badge/github.com/zoi1op/certgate)](https://goreportcard.com/report/github.com/zoi1op/certgate)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Certgate проверяет цепочку до твоего CA, сверяет доступ по SHA-256 отпечатку и выдаёт подписанную HMAC куку. По умолчанию база не нужна.

## Установка

```sh
go get github.com/zoi1op/certgate
```

Нужен Go 1.25+, CI гоняет 1.25, 1.26 и 1.27.

## Быстрый старт

### Запуск примера на Gin

Из корня репозитория запусти [тесты HTTPS-сервера](example/main_test.go). Они создают временные сертификаты. [Тест OpenVPN](example/vpn_test.go) имитирует события подключения и отключения с локальным файлом статуса. Токен, VPN-сервер и Redis для этого не нужны.

```sh
go test -v ./example
```

Чтобы запустить [сервер](example/main.go) со своими сертификатами, положи в рабочий каталог серверный сертификат `cert.pem` и его ключ `key.pem`. Сертификат должен подходить для адреса, который ты откроешь в браузере. Закрытый ключ клиента остаётся на токене или клиентском устройстве.

```sh
export CERTGATE_CA=ca.pem
export CERTGATE_FP="$(openssl x509 -in client.pem -noout -fingerprint -sha256 | cut -d= -f2)"
export CERTGATE_SECRET="$(openssl rand -hex 32)"
go run ./example
```

В `CERTGATE_CA` укажи путь к PEM-файлу с цепочкой УЦ, выдавшего клиентский сертификат. Для сертификата в DER замени `-in client.pem` на `-inform DER -in client.cer`. Для локального запуска команда создаёт новый секрет. На всех экземплярах приложения используй один постоянный случайный секрет длиной от 32 байт.

Открой `https://127.0.0.1:8443/panel` и выбери клиентский сертификат. Адрес сервера можно изменить через `CERTGATE_ADDR`. Пример хранит в памяти до трёх активных сессий на сертификат. Четвёртая попытка входа вернёт HTTP 409.

- `GET /api/me` возвращает имя и CSRF-токен. При каждом POST отправляй куку сессии и токен в заголовке `X-CSRF-Token`.
- `POST /auth/logout` завершает текущую сессию. После редиректа на `/` сервер вернёт ссылку для входа.
- При прямом TLS запрос `POST /api/sessions/revoke-all` завершает все сессии этого сертификата. Если с проверки сертификата прошло две минуты или больше, вызови `POST /auth/confirm` с тем же сертификатом, сохрани обновлённую куку и повтори запрос.

### Подключение к существующему роутеру Gin

Импортируй `github.com/zoi1op/certgate`. В этом примере уже есть роутер Gin `r`, а в настройках TLS задано `ClientAuth: tls.RequestClientCert`. Настройки сервера есть в [полном примере](example/main.go).

```go
ca, err := certgate.LoadCAFile(os.Getenv("CERTGATE_CA"))
if err != nil {
    log.Fatal(err)
}
cfg := certgate.Config{
    CA:            ca,
    Allowed:       []certgate.PinnedCert{{SHA256: os.Getenv("CERTGATE_FP")}},
    SessionSecret: []byte(os.Getenv("CERTGATE_SECRET")),
}
auth, err := certgate.New(cfg)
if err != nil {
    log.Fatal(err)
}

r.Use(certgate.SecureHeaders())
auth.RegisterRoutes(r)
r.GET("/api/me", auth.RequireAPI(), func(c *gin.Context) {
    s, _ := certgate.SessionFrom(c)
    c.JSON(http.StatusOK, gin.H{"user": s.CommonName, "csrf": auth.CSRFToken(s)})
})
```

## Что умеет

- `GET /auth/login` - берёт клиентский сертификат, проверяет цепочку и отпечаток, ставит куку и редиректит `303` на `next`
- `POST /auth/logout` - только с CSRF-токеном, чистит куку и отзывает ID сессии
- `Require()` - для страниц: без сессии редирект на логин с `next`
- `RequireAPI()` - для API: `401 {"error":"unauthorized"}`
- `CSRF()` - проверяет заголовок `X-CSRF-Token` или поле `csrf`
- Лимит попыток входа с одного IP (30/мин по умолчанию)
- Аудит через `OnEvent`
- `next` защищён от open redirect

Кука: `HttpOnly`, `Secure`, `SameSite=Lax` (настраивается), HMAC-SHA256, по умолчанию живёт 12 часов и никогда дольше самого сертификата. Убрал отпечаток из `Allowed` - его сессии сразу мертвы, логаут отзывает ID сессии.

## Дополнительные возможности

### Доступ, сотрудники и управление сессиями

Подключай нужные механизмы до вызова `certgate.New`. В примере `directory` — справочник сотрудников из твоего приложения.

```go
cfg.Access = certgate.AccessFunc(func(ctx context.Context, cert certgate.CertificateInfo) (bool, error) {
    return directory.Allowed(ctx, cert.Fingerprint)
})
cfg.Identity = certgate.IdentityFunc(func(ctx context.Context, cert certgate.CertificateInfo) (certgate.Identity, error) {
    return directory.Resolve(ctx, cert.Fingerprint)
})
cfg.Sessions = certgate.NewMemorySessions()
auth, err := certgate.New(cfg)
if err != nil {
    return err
}
auth.RegisterRoutes(router)
router.GET("/me", auth.RequireAPI(), func(c *gin.Context) {
    user, ok := certgate.IdentityFrom(c)
    if !ok {
        c.AbortWithStatus(http.StatusForbidden)
        return
    }
    c.JSON(http.StatusOK, user)
})
```

- **AccessProvider** проверяет отпечаток при входе и на каждом защищённом запросе. Можно задать `Allowed`, `Access` или оба сразу. В последнем случае сертификат должен пройти обе проверки. Без статического списка встроенная проверка требует подтверждённую цепочку, в том числе для ГОСТ.
- **IdentityProvider** возвращает сотрудника с постоянным непустым ID до 256 байт. Из профиля в куку попадает только ID. Свежие данные доступны через `IdentityFrom(c)` в `SuccessHandler` и после `Require` или `RequireAPI`. При пустом ID, смене владельца или запрете доступа библиотека отзывает текущую сессию и отвечает 403. При ошибке провайдера возвращает 503 без отзыва. Учитывай контекст запроса и задай таймауты для вызовов справочника.
- **SessionManager** включается отдельно. Без него `auth.Sessions()` вернёт nil. Для одного процесса подойдёт `NewMemorySessions()`, для нескольких — `store.Sessions()` из [redisstore](redisstore/README.ru.md). При включении или отключении учёта сессий потребуется войти заново. Без провайдера профилей ID пользователя в реестре совпадает с нормализованным отпечатком.

Проверив права вызывающего, приложение может вызвать у менеджера `List(ctx, userID)`, `Revoke(ctx, sessionID)`, `RevokeAll(ctx, userID)` или `RevokeByFingerprint(ctx, fingerprint)`. Список содержит зарегистрированные сессии с неистёкшим сроком, без опроса устройств и справочника. Отзыв завершает текущие сессии. Чтобы запретить повторный вход, измени правила доступа. Библиотека не добавляет маршруты управления.

### Повторная проверка сертификата

```go
router.POST("/auth/confirm", auth.FreshAuthHandler())
router.POST("/approve", auth.RequireAPI(), auth.CSRF(), auth.RequireFreshAuth(2*time.Minute), approve)
```

Задай положительный интервал. Вход по сертификату засчитывается как подтверждение. Автоматический вход через VPN сам по себе его не даёт. Если операция вернула 401 с кодом `fresh_auth_required`, отправь POST на маршрут подтверждения с кукой, CSRF-токеном и тем же сертификатом. После ответа 204 повтори операцию с обновлённой кукой. ID сессии, CSRF-токен и срок действия не меняются.

Для подтверждения нужен HTTPS с запросом сертификата или доверенный mTLS-прокси. Обработчик сам проверяет сессию и CSRF. Он не может принудительно начать новое TLS-соединение или запросить PIN. Подпись самой операции он не выполняет.

### Лимиты

```go
cfg.SessionLimit = 3
cfg.Sessions = store.Sessions()
cfg.RateLimiter = store
cfg.RateLimit = 10
cfg.RateLimitWindow = time.Minute
```

Здесь `store` — [хранилище Redis](redisstore/README.ru.md). Лимиты включаются независимо. Если задать только положительный `SessionLimit`, сессии хранятся в памяти процесса. Для нескольких серверов нужен общий `LimitedSessionManager`. При достижении лимита новый вход получит 409, действующие сессии сохранятся. Считаем по ID сотрудника, без профиля — по отпечатку. При обрыве связи сессия может занимать место до выхода, отзыва или истечения срока.

`DistributedRateLimiter` заменяет локальный счётчик попыток входа по IP. Отрицательный `RateLimit` отключает любой из них. При превышении лимита вернётся 429, при сбое хранилища — 503. На всех серверах задай одинаковые лимиты и длительность окна.

### Prometheus и OpenTelemetry

Передай реестр Prometheus и провайдер трассировки до вызова `certgate.New`. Пакеты подключаются независимо. Маршрут метрик, SDK и экспорт данных настраивает приложение.

```go
import (
    cgprom "github.com/zoi1op/certgate/prometheus"
    cgotel "github.com/zoi1op/certgate/opentelemetry"
)
```

```go
metrics, err := cgprom.New(registry)
if err != nil {
    return err
}
cfg.Metrics = metrics
cfg.Tracer = cgotel.New(tracerProvider)
```

Для одного реестра создай сборщик один раз. Счётчик `certgate_checks_total` разбит по операции и результату, гистограмма `certgate_check_duration_seconds` — по операции. Спаны называются `certgate.<operation>`, результат записывается в `certgate.result`. Адаптеры не добавляют ID пользователей, IP, отпечатки или текст ошибок.

Запрос PromQL для графика попыток входа в секунду с разбивкой по результату

```promql
sum by (result) (rate(certgate_checks_total{operation="login"}[5m]))
```

Цвета задаются на графике. В Grafana установи легенду `{{result}}` и добавь [правила для отдельных рядов](https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/configure-overrides/) по имени. В **Color scheme → Single color** можно выбрать, например, зелёный для `ok`, жёлтый для `rate_limited` и красный для `access_denied`.

### GraphQL через HTTP

Подключи свой GraphQL-обработчик к защищённому маршруту Gin. Для каждого POST, в том числе для чтения, передавай куку сессии и `X-CSRF-Token`.

```go
router.POST("/graphql", certgate.SecureHeaders(), auth.RequireAPI(), auth.CSRF(), gin.WrapH(graphqlHandler))
```

В резолвере бери сотрудника из контекста запроса. Для этого примера нужен `IdentityProvider`.

```go
user, ok := certgate.IdentityFromContext(ctx)
if !ok {
    return nil, errors.New("authentication required")
}
return documents.FindForUser(ctx, user.ID, documentID)
```

Данные сессии доступны через `certgate.SessionFromContext(ctx)`. Для `/who` или `me` возвращай только нужные клиенту поля профиля. Не бери ID текущего сотрудника и его роль из параметров, заголовков или переменных GraphQL. Права на конкретные объекты и действия проверяет приложение, в том числе для вложенных полей и мутаций. Ограничения глубины и стоимости запросов задай в GraphQL-сервере. Для долгих подписок отдельно проверяй права и актуальность сессии.

### Вход через VPN

Если задать `Config.VPN`, Certgate потребует активное VPN-подключение с клиентским сертификатом. Браузеру запрашивать сертификат не придётся. [Инструкция для OpenVPN](providers/openvpn/README.ru.md) рассчитана на один сервер с маршрутизируемым пулом IPv4. В [примере](example/main.go) дополнительно задай `CERTGATE_VPN_DIR`, `CERTGATE_VPN_POOL` и `CERTGATE_VPN_CERT`. В `CERTGATE_ADDR` укажи адрес, доступный из VPN. В этом режиме пример отключает маршруты подтверждения и массового отзыва сессий. Нужен доступ к настройкам VPN-сервера. Общий NAT и компьютеры с несколькими пользователями для такого входа не подходят.

### Проверка наличия токена

Задай `Config.Presence` перед вызовом `certgate.New`. Библиотека не требует установки агента, Redis или VPN. Нужен доверенный источник, который знает, подключён ли токен. По одному сертификату или активному VPN это определить нельзя.

```go
cfg.Presence = certgate.PresenceFunc(func(ctx context.Context, s certgate.Session) (bool, error) {
    return devices.Present(ctx, s.Fingerprint, s.VPNBinding)
})
cfg.PresenceTimeout = 2 * time.Second
```

Здесь `devices` — твой сервис. Можно также реализовать интерфейс `PresenceProvider` напрямую. Учитывай отмену контекста и параллельные вызовы. При входе ID сессии новый, а без VPN поле `VPNBinding` пустое.

- Certgate проверяет токен перед выдачей куки и при каждом вызове `Require`, `RequireAPI` или `SessionFromRequest` с действующей сессией.
- Возвращай `false, nil`, только когда точно знаешь, что токена нет. При входе клиент получит 401. Если сессия уже есть, Certgate отзовёт её и отправит событие `ActionSessionRevoked`. Gin удалит куку, браузер перенаправит на вход, а API вернёт 401. Когда токен вставят обратно, понадобится новая сессия.
- Если данные отсутствуют, устарели или сервис недоступен, верни ошибку. Gin ответит 503 без отзыва сессии. `SessionFromRequest` вернёт false. Выйти с действующим CSRF-токеном можно и без проверки устройства.

Проверка идёт по запросу. Чтобы заметить извлечение и повторное подключение между запросами, провайдер должен хранить историю извлечений и сверять её с сессией. Для нескольких серверов используй общее хранилище отзывов.

### Если на сайте уже есть Redis

Передай существующий клиент `go-redis/v9` в [redisstore](redisstore/README.ru.md). Тогда выход на одном сервере отзовёт куку на всех серверах сайта. VPN для этого не нужен.

```go
store, err := redisstore.New(rdb, "corp:portal:prod")
if err != nil {
    return err
}
cfg.Revocations = store
```

Для входа через OpenVPN можно отдельно подключить `store.OpenVPN(leaves...)`. Без Redis по-прежнему работают отзыв в памяти и файловый провайдер.

## За реверс-прокси (для JaCarta так и надо)

Браузер предлагает сертификат только на хосте, который его явно просит. Если сайт за Cloudflare или CDN, токен до прокси не доходит - поэтому логин вешают на отдельный DNS-only хост на другом порту, mTLS-terminate там, а сертификат прокидывают в приложение.

Подойдёт любой прокси, который умеет передать клиентский сертификат: base64 DER в `X-Client-Cert-Der-B64` (у Caddy это `{http.request.tls.client.certificate_der_base64}`) или URL-encoded PEM (`ClientCertFormat: certgate.CertFormatURLPEM`, у nginx `$ssl_client_escaped_cert`).

```go
auth, err := certgate.New(certgate.Config{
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
if err != nil {
    return err
}
auth.RegisterRoutes(router)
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
auth, err := certgate.New(certgate.Config{
	CA:            ca,
	Allowed:       allowed,
	SessionSecret: secret,
	VerifyChain: func(leaf *x509.Certificate, cas []*x509.Certificate) error {
		// например, через КриптоПро/openssl или свою логику
		return verifyGOST(leaf, cas)
	},
})
if err != nil {
    return err
}
auth.RegisterRoutes(router)
```

`LoadCAFiles` склеивает несколько CA-файлов (например CA от OpenVPN + корпоративный CA).

Работает в Chrome/Edge на Windows с JaCarta CSP или КриптоПро CSP, на Linux/macOS - через p11-kit/OpenSC (токены CCID, драйвер не нужен). Сертификату нужен EKU `clientAuth`.

**Яндекс Браузер:** на Windows он, как Chrome/Edge, берёт сертификаты из хранилища Windows (Schannel), поэтому RSA/ECDSA сертификаты с JaCarta PKI, PKI/BIO, SecurBIO, PKI/ГОСТ и JaCarta-2/3 работают без доработок - нужен только JaCarta CSP или КриптоПро CSP. Если Яндекс Браузер подписывает handshake ГОСТ-шифрами (КриптоПро GOST TLS), `crypto/tls` в Go так не умеет: терминируй mTLS на nginx с ГОСТ (или прокси КриптоПро) и передавай сертификат в certgate заголовком с `CertFormatURLPEM`. Тогда ГОСТ-лист проверяется по твоему CA-бандлу (или откат на отпечаток, сроки и EKU `clientAuth`, если ГОСТ-корня нет). На Linux/macOS Яндекс Браузер ходит через p11-kit/OpenSC, как Chromium.

Для входа важен только X.509 PKI-апплет: на токене может быть несколько сертификатов, браузер даёт выбрать нужный, certgate проверяет выбранный лист. Модели только с OTP/WebPass или U2F подойдут, если на них есть PKI-сертификат.

## OpenVPN и корпоративный VPN

Если в компании уже выдают JaCarta под OpenVPN, тот же сертификат подходит и для входа на сайт - токен перенастраивать не надо. Либо добавь CA от OpenVPN (например `ca.crt`) в бандл и отпечаток листа юзера в `Allowed`, либо используй тот же корпоративный CA. Несколько корней/промежуточных в одном PEM - норм. Если у OpenVPN-сертификата нет EKU, Go считает его валидным для `clientAuth`; если EKU есть, там должен быть `clientAuth`.

Нюанс: OpenVPN с ГОСТ-ключами (КриптоПро/OpenSSL GOST engine) даёт ГОСТ-сертификаты - см. выше. RSA/ECDSA сертификаты OpenVPN проверяются как обычно. CN сертификата доступен в `Session.CommonName` - удобно для привязки к логину.

## Безопасность

- Кука сессии подписана HMAC-SHA256, `HttpOnly`, `Secure`, `SameSite=Lax`; по умолчанию живёт 12 часов и никогда дольше сертификата. Поддерживает префиксы `__Host-`/`__Secure-` и настройку `SameSite`.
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
| `Allowed` | - | отпечатки SHA-256, обязательны без Access |
| `Access` | отключено | проверка доступа по сертификату |
| `Identity` | отключено | поиск сотрудника по сертификату |
| `Sessions` | отключено | учёт и отзыв активных сессий |
| `SessionLimit` | 0 | максимум активных сессий сотрудника |
| `RateLimiter` | локальный | общий счётчик попыток входа |
| `Metrics` / `Tracer` | отключено | адаптеры метрик и трассировки |
| `SessionSecret` | - | ключ HMAC, ≥ 32 байт (обязательно) |
| `SessionTTL` | 12ч | время жизни сессии |
| `VPN` | отключено | провайдер и сети клиентов VPN |
| `Presence` | отключено | проверка наличия токена |
| `PresenceTimeout` | 2с | срок действия контекста одной проверки |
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
go test -run ^Example ./...  # примеры из GoDoc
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
