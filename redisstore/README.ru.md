# Redis в Certgate

[English](README.md) | [Русский](README.ru.md)

## Общий выход на всех серверах сайта

Если клиент `go-redis/v9` уже есть, отдельное подключение создавать не нужно. Импортируй `github.com/zoi1op/certgate/redisstore` и передай клиент при настройке Certgate.

```go
store, err := redisstore.New(rdb, "corp:portal:prod")
if err != nil {
    return err
}
cfg.Revocations = store
auth, err := certgate.New(cfg)
if err != nil {
    return err
}
auth.RegisterRoutes(router)
```

Все экземпляры одного сайта должны использовать одинаковые секрет сессии, имя куки и префикс Redis. Разным приложениям и окружениям дай свои секреты и префиксы. Закрывай клиент при остановке приложения. Используй основной узел Redis, включи `ContextTimeoutEnabled` и настрой сетевые таймауты.

При выходе Certgate записывает ключ `corp:portal:prod:revoked:<sid>` до истечения куки. Для этого нужны команды `SET` и `EXISTS`. Данные сессии остаются в подписанной куке. При ошибке чтения защищённые маршруты возвращают 503. Если не удалось записать отзыв, выход тоже вернёт 503, чтобы его можно было повторить.

Важно сохранить ключи до истечения срока. Если Redis вытеснит или потеряет их, ранее отозванные куки могут снова пройти проверку. Используй устойчивое хранилище без вытеснения этих ключей. Префикс не защищает от очистки общей базы.

## Активные сессии

До вызова `certgate.New` задай `cfg.Sessions = store.Sessions()`. На всех серверах используй одинаковый префикс. Под ключами `<prefix>:{sessions}:*` хранятся ID сессии и сотрудника, отпечаток и время начала и окончания сессии. Менеджер ведёт индексы по сотруднику и отпечатку. Запись истекает вместе с кукой. Если записи нет, доступ закрыт. Читай с основного узла и отключи вытеснение записей и индексов.

Для этих ключей нужны `EVAL`, `SET`, `GET`, `MGET`, `DEL`, `EXPIREAT`, `MULTI`, `EXEC`, `ZADD`, `ZREM`, `ZREVRANGE`, `ZRANGEBYSCORE` и `ZREMRANGEBYSCORE`. При положительном `cfg.SessionLimit` также нужны `ZCARD` и `ZSCORE`. Один скрипт проверяет лимит и регистрирует сессию.

Для общего лимита попыток входа по IP задай `cfg.RateLimiter = store`. Разреши `EVAL`, `INCR` и `PEXPIRE` для `<prefix>:login:*`. Срок действия ключа отсчитывается от первой попытки.

## Когда сервер OpenVPN стоит отдельно

Сначала проверь [условия для OpenVPN](../providers/openvpn/README.ru.md). Нужны маршрутизируемые IPv4, проверка клиентских сертификатов, синхронные хуки и синхронизированные часы. Для каждого VPN-сервера выбери отдельный префикс. Пример ниже использует `corp:vpn:prod`.

На стороне сайта нужен только доступ на чтение к ключам `corp:vpn:prod:openvpn:*` через `HGETALL`. Право записи в них даёт возможность менять данные входа. Выдай его только серверу VPN. Для подключения по сети используй TLS, проверку сертификата Redis и ACL.

```go
registry, err := redisstore.New(rdb, "corp:vpn:prod")
if err != nil {
    return err
}
provider, err := registry.OpenVPN(leaves...)
if err != nil {
    return err
}
cfg.VPN = &certgate.VPNConfig{
    Provider: provider,
    Networks: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")},
}
```

Здесь `leaves` — открытые клиентские сертификаты `[]*x509.Certificate`. Настрой `cfg.CA`, `cfg.Allowed` и `cfg.SessionSecret` как обычно. Вызывай `certgate.New(cfg)` после настройки провайдера.

На сервере VPN собери `go build -o certgate-openvpn-redis ./cmd/certgate-openvpn-redis` и установи бинарник в `/usr/local/bin`. Сохрани URL вида `rediss://user:password@redis.example.org:6379/0` в файле `/etc/openvpn/redis.url`, доступном только службам VPN. Для записи нужны `EVAL`, `HGET`, `HMSET`, `HSET`, `EXPIRE` и `DEL` в пределах выбранного префикса.

Используй эти хуки вместо файловых. Если на сервере есть другие хуки, сохрани их логику. Сначала проверь на тестовом сервере. Ошибка хука подключения, в том числе при недоступности Redis, может прервать сам вход в VPN.

```conf
verify-client-cert require
script-security 2
status /run/certgate/status.tsv 1
status-version 3
client-connect "/usr/local/bin/certgate-openvpn-redis hook /etc/openvpn/redis.url corp:vpn:prod"
client-disconnect "/usr/local/bin/certgate-openvpn-redis hook /etc/openvpn/redis.url corp:vpn:prod"
```

Запусти рядом с OpenVPN один постоянный процесс под контролем менеджера служб.

```sh
/usr/local/bin/certgate-openvpn-redis sync /etc/openvpn/redis.url corp:vpn:prod /run/certgate/status.tsv
```

При подключении хук меняет ID сессии. Вход доступен после первого подтверждения из свежего статуса. Процесс `sync` раз в секунду сверяет IP, имя и время подключения. Снимки старше пяти секунд не принимаются. При отключении хук удаляет запись. Без обновлений Redis удалит её через час. Если данные потеряны, клиенту нужно переподключиться.

## Тесты

`CERTGATE_REQUIRE_REDIS=1 go test -count=1 ./redisstore` запускает отдельные процессы `redis-server` на случайных локальных портах. Рабочая база не используется.
