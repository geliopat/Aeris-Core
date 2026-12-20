# VLESS implementation status / Статус VLESS

Этап 5 (PROTO-01): foundational VLESS wire codec. Не полный протокол; не REALITY/Vision body transforms.

## Выбор и provenance

- **Эталон wire-формата**: Xray-core baseline `0176bef69ce41e55d60c943dc6e3e4c0269a69a2` (обновлён по D-29 до текущего HEAD; дельта от `fccb346` зафиксирована в [UPSTREAM.md](UPSTREAM.md#журнал-обновлений-baseline)). Чистая комната: wire-формат — документированное поведение, реализация — оригинальный Rust (D-29, AGENTS §2).
- **Зависимости**: `prost =0.14.6` (Apache-2.0, MSRV 1.85) для addons protobuf `{ Flow: string, Seed: bytes }` — точная protobuf wire-совместимость с эталоном, necessária для interop. `uuid` — только dev-dependency (тестовые векторы). Пины по [DEPENDENCY-POLICY](DEPENDENCY-POLICY.md) после cargo-deny/MSRV.
- **`#![forbid(unsafe_code)]`** — как у aeris-transport/config/tls.
- **Секреты**: 16-байтовый account ID — секретный материал; записывается в wire, но никогда не логируется и не включается в сообщения об ошибках (AGENTS §2, SPECIFICATION §7).

## Реализовано (этот крейт `aeris-vless`)

- **VLESS request/response header codec** (version 0):
  - Version (1 байт) + Account ID (16 байт) + Addons (length-prefixed protobuf) + Command (1 байт: 1=TCP, 2=UDP, 3=Mux, 4=Rvs).
  - Адрес (только TCP/UDP): **Port (2 байта BE) ПЕРВЫЙ**, затем typed address (1=IPv4[4], 2=Domain[1-byte len + domain], 3=IPv6[16]).
  - Addons эмитятся только при `Flow == "xtls-rprx-vision"` (Vision) или непустом seed; иначе один нулевой байт длины (паритет с `EncodeHeaderAddons` эталона).
- **UDP packet framing**: каждый датagram с 2-байтовым BE length-префиксом (`frame_udp_datagram`/`parse_udp_datagram`), паритет с `MultiLengthPacketWriter`.
- **Domain validation**: набор символов `[0-9A-Za-z-_.]` (паритет с `isValidDomain` эталона); reject пустых/слишком длинных (>255) доменов.
- **Typed `Error`** без секретов (категории `unexpected-eof`/`protocol`/`io`).

## Проверено (эмпирически, этот прогон)

- **Cross-validation против реального Xray-core** (`tests/xray_vectors.rs`, 2 теста PASS): Rust codec производит байты, **побайтово совпадающие** с эталонным `encoding.EncodeRequestHeader` из Xray-core `0176bef`. Векторы сгенерированы Go-ораклом, собранным из исходников Xray-core на pinned baseline (синтетические account ID, не реальные секреты). Подтверждены: header framing, port-first ordering, domain encoding, TCP/UDP commands.
- **12 unit-тестов codec**: roundtrip (TCP/IPv4, UDP/domain, Mux без адреса), Vision addons protobuf, non-Vision → zero addons, response header, UDP datagram framing, empty datagram reject, unknown command reject, invalid domain reject, truncated input → unexpected-eof, error kind stable.
- **cargo-deny** (workspace): advisories/bans/licenses/sources ok.
- **MSRV 1.89.0**: build success.
- **fmt/clippy**: clean (clippy `--all-targets -D warnings` exit 0).

## Не проверено / ограничения

- **Полный VLESS handshake поверх TLS** — не реализован (следующие подпункты этапа 5).
- **REALITY** (uTLS fingerprint + ML-KEM/ML-DSA handshake) — не реализован (следующие подпункты; фундамент aws-lc-rs/ML-KEM готов в aeris-tls, D-30).
- **Vision body transforms** (`VisionWriter`/splice copy, `xtls-rprx-vision` flow body) — не реализованы (codec только заголовков + UDP framing).
- **XHTTP (splithttp)** 4 режима, **XMUX**, **XUDP** — не реализованы (следующие подпункты этапа 5).
- **IPv4/IPv6 address vectors** — cross-validation пока покрыт domain-случаем; IPv4/IPv6 тип-байты задокументированы и реализованы, но побайтовая сверка с ораилом для IP-адресов — отдельный подпункт.
- **Интеграция с `aeris-transport`/`aeris-tls`** — не выполнена (codec standalone; wiring — позже этапа 5).
- Реальный Xray-сервер для end-to-end interop (полный handshake + данные) — отдельный подпункт с поднятым эталонным сервером.

## Источник

- Xray-core: https://github.com/XTLS/Xray-core (baseline `0176bef`, MPL-2.0). Код эталона не переносится (чистая комната); использован только как oracle для побайтовой сверки wire-формата заголовков.

D-26 допускает сравнение текущей реализации и эталона. Для замены requireются сопоставимые результаты и сохранение контрактов wire-формата, port-first ordering, addons semantics и absence of custom cryptography / secret leakage.