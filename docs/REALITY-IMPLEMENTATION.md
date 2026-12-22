# REALITY Implementation (PROTO-01, этап 5)

## Статус: крипто-ядро готово, TLS-интеграция заблокирована

### Реализовано (PR #35, merge `02760d6`)

Крейт `aeris-reality` — криптографические примитивы REALITY-рукопожатия:

| Модуль | Функция |
|---|---|
| `auth.rs` | ECDH X25519 + HKDF-SHA256 → auth_key (32 байта, info="REALITY") |
| `session.rs` | AES-256-GCM seal/open 16-байтного session plaintext |
| `verify.rs` | HMAC-SHA512 верификация сертификата сервера |
| `config.rs` | Парсинг ключей (hex/base64url), redacted Debug |

23 юнит-теста PASS. Инварианты: `#![forbid(unsafe_code)]`, aws-lc-rs (D-30), без утечек секретов.

### Блокировка: TLS 1.3 интеграция

**Проблема**: REALITY AuthKey = ECDH(клиентский эфемерный ключ, серверный **статический** ключ из конфига). 

Кандидаты проанализированы:

| Библиотека | Лицензия | Проблема |
|---|---|---|
| `rustls` 0.23 | Apache-2.0/MIT | Не экспонирует ECDH-ключи и байты ClientHello |
| `torajs-tls` 0.1.0 | MIT/Apache | `agree()` вычисляет ECDH с серверным *эфемерным* ключом из ServerHello, а не со статическим из конфига; нет доступа к клиентскому приватному ключу |
| `yip-utls` 0.2.1 | AGPL-3.0 | **Запрещена** (не в allowlist) |
| `xray-rs` 3.5.1 | MIT/Apache | Монолитный крейт (весь Xray), нельзя взять только REALITY |

**Требуется**: свой TLS 1.3 стек (sans-I/O) с контролем над ClientHello и ECDH-ключами, ИЛИ модификация `torajs-tls` (форк).

**Смещение Session ID в ClientHello** (сверено с Xray `reality.go`): байты 39:71 handshake-сообщения (без record header): `1(type) + 3(len) + 2(version) + 32(random) + 1(sid_len) = 39`.

### D-29 baseline

Xray-core `f964526` (дельта `900fb48..f964526` не затронула REALITY/XHTTP/VLESS).

### Следующие шаги

1. Исследовать форк `torajs-tls` с поддержкой внешнего ECDH-ключа (или свой TLS 1.3).
2. Альтернатива: дождаться появления uTLS-библиотеки с MIT/BSD лицензией и контролем над ClientHello.
3. Пока REALITY отложен — этап 5 продолжается с XUDP/Vision.
