# TLS implementation status / Статус TLS-фундамента

Этап 4 (CORE-04): foundational TLS crate. Не-running VPN; не протокольный слой VLESS/REALITY.

## Выбор крипто-стека (D-30, по D-26)

- **Бэкенд**: `aws-lc-rs` (`=1.20.0`, `aws-lc-sys =0.48.0`) поверх `rustls =0.23.49`. Единственная закреплённая опция с ML-KEM (post-quantum key encapsulation), необходимым REALITY. `ring 0.17.14` не содержит ML-KEM и находится в затишье с 2025-03-11; cargo-deny его не флажит, но это не компенсирует отсутствие примитива.
- **Явный выбор бэкенда в коде**: `ClientConfig::builder_with_provider(aws_lc_rs::default_provider())` вместо deprecated `builder()`. Выбор аудитируем в исходниках, а не только в фичах Cargo.toml.
- **Trust model**: `rustls-native-certs =0.8.5` — системный стор сертификатов Windows (паритет с эталоном Mihomo). Fail-closed: пустой/недоступный стор → ошибка `trust-store`, а не отключение проверки. `webpki-roots` отклонён (CDLA-Permissive-2.0 вне allowlist `deny.toml`).
- **Post-quantum**: фича `prefer-post-quantum` rustls активна; ML-KEM доступен через `aws_lc_rs::kem`. Consuming it (REALITY handshake) — этап 5.

## Реализовано (этот крейт)

- `aeris_tls::system_client_config()` — `ClientConfig` с проверкой сертификатов против системного стора Windows.
- `aeris_tls::Error` — typed error без секретов (категории `trust-store`/`io`; содержимое сертификатов, ключи и handshake-секреты не форматируются в сообщения — AGENTS §2, SPECIFICATION §7).
- `#![forbid(unsafe_code)]` — как у `aeris-transport` и `aeris-config`.
- Async TLS plumbing (tokio-rustls) — только dev-dependency для interop-теста; runtime-крейт не тянет socket-слой.
- **TLS-trust шов (срез 12-40b, C6):** тип `Trust` (опциональный верификатор + `Arc<CertifiedKey>` mTLS-пары) + конструкторы `system_client_config_with_trust`/`system_client_config_tls12_with_trust` — шов в `ClientConfig` (паритет mihomo `component/ca::GetTLSConfig`); старые конструкторы делегируют с `None` — инертный путь сохранён. Механика полей (шейп/загрузка пары/приоритеты верификаторов) — домен `aeris-connect::tls_trust` (модуль-док; D-66 п.8).

## Проверено (эмпирически, этот прогон)

- **cargo-deny** (workspace, с новым крейтом): advisories ok, bans ok, licenses ok, sources ok. `ring` отсутствует в runtime-дереве `aeris-tls` (`cargo tree -e normal --invert ring` → "nothing to print"); присутствует лишь транзитивно через `rcgen` в dev-дереве (генерация тестовых сертификатов).
- **MSRV 1.89.0**: `cargo +1.89.0 build -p aeris-tls` — success.
- **fmt/clippy**: `cargo fmt --check` exit 0; `cargo clippy --all-targets -- -D warnings` exit 0.
- **Runtime crypto (probe, до пина)**: SHA-256, X25519 ECDH и ML-KEM-512 round-trip — 3/3 PASS на локальном тулчейне (cmake 4.4.4 + nasm 3.02 + MSVC 14.44).
- **Interop-тест handshake** (`tests/interop.rs`, 2 теста PASS):
  1. `handshake_succeeds_when_server_cert_is_trusted` — полный TLS handshake + обмен данными (client trusts self-signed server cert).
  2. `system_store_rejects_self_signed_server` — fail-closed: клиент с системным стором ОТКЛОНЯЕТ самоподписанный сервер (verification cannot be silently bypassed).
- **workspace test**: все тесты прошли, кроме двух известных IPv6 `::1` ограничений в aeris-transport loopback (WinError 10013 — локальное ограничение среды, не регрессия, в CI проходят).

## Не проверено / ограничения

- **Полный TLS-handshake против реального внешнего endpoint** — не гонялся (нет тестового сервера в этом прогоне; interop-тест локальный на duplex-стримах).
- **REALITY-протокол и uTLS-fingerprints** — не реализованы (этап 5, PROTO-01). COMPATIBILITY VLESS/REALITY остаётся «Цель».
- **Interop с реальным Xray-сервером** — этап 5, где есть слой VLESS и настоящий Xray для межоперационности.
- **ML-KEM в реальном TLS-handshake** — примитив доступен и проверен isolated, но использование его в handshake (post-quantum key exchange в реальном соединении) не проверено в этом прогоне.
- **Интеграция с `aeris-transport`** — не выполнена: `TcpConnection` не реализует `AsyncRead/AsyncWrite` (у него собственные read/write с таймаутами). Интеграция TLS поверх транспорта — этап 5.

## Источники

- rustls: https://github.com/rustls/rustls (baseline `b99155a`, crates.io `=0.23.49`)
- aws-lc-rs: https://github.com/aws/aws-lc-rs (crates.io `=1.20.0`)
- rustls-native-certs: https://github.com/rustls/rustls-native-certs (crates.io `=0.8.5`)
- tokio-rustls: https://github.com/rustls/tokio-rustls (crates.io `=0.26.6`, dev-only)

D-26 допускает сравнение текущей реализации и runtime на этапе 4. Для замены требуются сопоставимые результаты и сохранение контрактов cert verification, fail-closed trust model и absence of custom cryptography. Сведения о выполненных прогонах остаются привязаны к указанным ревизиям.