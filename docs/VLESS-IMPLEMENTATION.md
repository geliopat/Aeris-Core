# VLESS implementation status / Статус VLESS

Этап 5 (PROTO-01): VLESS wire-кодек, клиент поверх TLS (TCP + UDP), и interop-стенд против реального Xray-сервера. Не полный протокол; не REALITY/Vision body transforms. XHTTP — отдельный крейт `aeris-xhttp-transport`; REALITY — `aeris-reality`.

## Выбор и provenance

- **Эталон wire-формата**: Xray-core (clean room: wire-формат — документированное поведение, реализация — оригинальный Rust; D-29, AGENTS §2). Cross-validation-векторы сгенерированы Go-ораклом из исходников на baseline `0176bef` (PR #23); interop-сервер собран с текущего baseline `7f6bd90` (D-29, PR #26). Дельта между baseline'ами не затрагивает `proxy/vless/encoding/` (зафиксировано в UPSTREAM.md по PR #26).
- **Зависимости**: `prost =0.14.6` (Apache-2.0, MSRV 1.85) для addons protobuf `{ Flow: string, Seed: bytes }` — точная protobuf wire-совместимость с эталоном, необходимая для interop. `uuid` и `rcgen` — только dev-dependency (тестовые векторы и сертификаты). Пины по [DEPENDENCY-POLICY](DEPENDENCY-POLICY.md) после cargo-deny/MSRV.
- **`#![forbid(unsafe_code)]`** — как у aeris-transport/config/tls.
- **Секреты**: 16-байтовый account ID — секретный материал; записывается в wire, но никогда не логируется и не включается в сообщения об ошибках (AGENTS §2, SPECIFICATION §7).

## Реализовано (этот крейт `aeris-vless`)

### Кодек wire-формата (подпункт 5.1, PR #23)

- **VLESS request/response header codec** (version 0):
  - Version (1 байт) + Account ID (16 байт) + Addons (length-prefixed protobuf) + Command (1 байт: 1=TCP, 2=UDP, 3=Mux, 4=Rvs).
  - Адрес (только TCP/UDP): **Port (2 байта BE) ПЕРВЫЙ**, затем typed address (1=IPv4[4], 2=Domain[1-byte len + domain], 3=IPv6[16]).
  - Addons эмитятся только при `Flow == "xtls-rprx-vision"` (Vision) или непустом seed; иначе один нулевой байт длины (паритет с `EncodeHeaderAddons` эталона).
- **UDP packet framing**: каждый датagram с 2-байтовым BE length-префиксом (`frame_udp_datagram`/`parse_udp_datagram`), паритет с `MultiLengthPacketWriter`.
- **Domain validation**: набор символов `[0-9A-Za-z-_.]` (паритет с `isValidDomain` эталона); reject пустых/слишком длинных (>255) доменов.
- **Typed `Error`** без секретов (категории `unexpected-eof`/`protocol`/`io`).

### Клиент поверх TLS (подпункт 5.2, PR #25)

- `aeris_vless::client`: stream-agnostic клиент — TLS-upgrade caller-supplied rustls-конфигом (в продакшене системный стор через `aeris-tls`, D-30), отправка VLESS request header, сессия для proxy-рования прикладных данных; generic над типом стрима; подключается к `aeris-transport::TcpStreamHandle` (`into_stream()`).

### XUDP — нативный VLESS UDP-транспорт (подпункт 5.x, этот PR)

- **Семантика (эталон Xray, `proxy/vless/encoding/addons.go`)**: когда `request.Command == UDP` (байт `0x02`), тело запроса фреймится `LengthPacketReader` (вход) / `MultiLengthPacketWriter` (выход) — каждый датаграмм `[2-байтный BE length][payload]` поверх стрим-транспорта (TCP+TLS). Request header несёт цель (адрес+порт, port-first) — как у TCP-команды. Это **нативный** VLESS-UDP, а не XMUX-XUDP (`common/xudp` `PacketWriter` с расширенным статус/опцион/сеть/адрес/GlobalID-фреймингом — это транспорт сырых UDP-соединений DNS/dokodemo, отдельная фича; scope этапа 5 её не требует).
- **`aeris_vless::client::connect_udp`** + `VlessUdpSession<S>`: TLS-handshake → отправка request header с `Command::Udp`; `send_datagram` (фрейминг через `frame_udp_datagram`) / `recv_datagram` (ленивый разбор response header при первом вызове, затем `[2-byte len][payload]`; reject нулевой длины и датаграмм больше буфера — fail-closed).
- **Паритет фрейминга**: `frame_udp_datagram`/`parse_udp_datagram` уже были в кодеке (подпункт 5.1) и сверены с `MultiLengthPacketWriter` (пропуск пустых/переполненных датаграмм); `recv_datagram` повторяет `LengthPacketReader` (строго `length` байт после префикса).
- **Ленивый response header** (как у TCP): сервер буферизует его и сбрасывает вместе с первым датаграммом-эхом — первый `recv_datagram` потребляет его перед возвращением данных.
- **Интероп против реального Xray** (`tests/xray_udp_server.rs`, PASS): VLESS inbound TCP+TLS → freedom outbound (firewall allow 127.0.0.1) → локальный UDP-эхо; запрос `Command::Udp` на порт эхо, датagramм побайтово совпал с эхом. Прогон через `tools/run-xray-interop.ps1` (шаг 4d), бинарь пересобран и ревизия сверена с бейзлайном `f964526`.
- **Мок-тест** (`tests/vless_client.rs`, `vless_udp_session_datagram_roundtrip`, PASS): сервер-фикстура Xray-формата батчит response header с эхо-датаграммом; клиент читает лениво. Покрытие в CI без Go.

### Ленивый разбор response header (этот PR)

- `connect()` выполняет TLS-handshake и отправку request header, но **не ждёт** response header. Первый `read()` сессии сначала считывает и валидирует response header (через доказанный codec), затем возвращает прикладные данные.
- **Основание (эталон Xray 26.11.9, baseline `7f6bd90`)**: сервер буферизует response header (`BufferedWriter` + `SetFlushNext` в `proxy/vless/inbound/inbound.go`) и сбрасывает его **только вместе с первыми данными тела** — при молчащей цели заголовок не приходит, пока клиент не отправит данные. Эталонный клиент Xray разбирает response header лениво точно так же (`responseReader` в `proxy/vless/multiplex/connection.go`). Жадный разбор в `connect()` взаимно блокируется с реальным сервером (подтверждено interop-прогонами: зависание до idle-таймаута ~300 с). Серверы, отправляющие response header сразу, обрабатываются идентично.
- Ошибка аутентификации (неверный account id) сервер не отвечает — соединение закрывается; клиент обнаруживает это при первом `read()` (fail-closed, данные не proxy-руются).

## Interop-стенд против реального Xray-сервера (этот PR)

- **Скрипт** `tools/run-xray-interop.ps1`: берёт baseline из `upstream/sources.json` (единственный источник истины), проверяет ревизию checkout (`git rev-parse HEAD` == baseline), собирает сервер (`go build ./main` → `target/interop/xray.exe`, git-ignored), запускает тест. Требуется локальный Go; в CI Go-тулчейна нет.
- **Тест** `crates/aeris-vless/tests/xray_server.rs`: env-гейт `AERIS_XRAY_BIN` (без бинарника — skip с сообщением; покрытие wire-формата в CI — закоммиченные оракульные векторы `xray_vectors.rs`). Цепочка: `aeris-transport` connect → `into_stream()` → TLS (доверие exactly test-сертификату rcgen, SNI `localhost`) → VLESS-клиент → реальный Xray (VLESS inbound TCP+TLS, freedom outbound) → локальный echo-сервер.
- **Результат 2026-12-21**: PASS — Xray 26.11.9 (`7f6bd90`, go1.27.1 windows/amd64), полный round-trip прикладных данных побайтово совпал, время прогона ~0.35 с.

### Находки interop (Xray 26.11.9, baseline `7f6bd90`)

1. **Firewall freedom по умолчанию блокирует private/loopback-цели** (SSRF-защита): outbound-конфигурация теста требует явного правила `firewall: [{ action: allow, ip: ["127.0.0.1"] }]` — настроенные правила вычисляются до правила по умолчанию (`proxy/freedom/freedom.go`).
2. **Response header батчится с первыми данными тела** (см. «Ленивый разбор» выше): `BufferedWriter` + `SetFlushNext`, flush только в `WriteMultiBuffer` (`common/buf/writer.go`). Регрессионный mock-тест: `vless_over_tls_response_batched_with_first_data` в `tests/vless_client.rs` (сервер-фикстура молчит до первого payload клиента; жадный клиент дедлокается — тесты обёрнуты в таймауты для честного падения вместо зависания CI).
3. **Request header и первый payload могут прийти в одном сегменте** (ленивый клиент пишет payload сразу после request): mock-фикстура `read_request_header` возвращает остаток байт после заголовка, чтобы не потерять payload.

## Проверено (эмпирически, 2026-12-21)

- **Interop с реальным Xray-сервером** (`tests/xray_server.rs`, 1 тест PASS): полная цепочка transport → TLS → VLESS → freedom → echo против Xray 26.11.9, собранного из pinned baseline `7f6bd90` с проверкой ревизии. Echo прикладных данных побайтово совпал.
- **Mock e2e** (`tests/vless_client.rs`, 2 теста PASS): ответ сразу (классический путь) + ответ, забатченный с первым payload (поведение реального Xray).
- **Cross-validation против реального Xray-core** (`tests/xray_vectors.rs`, 2 теста PASS, PR #23, в силе): Rust codec производит байты, побайтово совпадающие с эталонным `encoding.EncodeRequestHeader` на baseline `0176bef`. Векторы сгенерированы Go-ораклом из исходников (синтетические account ID, не реальные секреты).
- **12 unit-тестов codec**: roundtrip (TCP/IPv4, UDP/domain, Mux без адреса), Vision addons protobuf, non-Vision → zero addons, response header, UDP datagram framing, empty datagram reject, unknown command reject, invalid domain reject, truncated input → unexpected-eof, error kind stable.
- **Полный набор проверок**: fmt/clippy `--locked -D warnings` exit 0, MSRV 1.89.0 check exit 0, cargo-deny (advisories/bans/licenses/sources) ok, release build, CLI smoke, check_docs + monitor unittests exit 0; workspace-тесты зелёные, кроме двух известных локальных ограничений IPv6 `::1` aeris-transport (не регрессия, в CI проходят).

## Не проверено / ограничения

- **REALITY** (uTLS fingerprint + ML-KEM/ML-DSA handshake) — не реализован; rustls не эмулирует браузерный ClientHello, путь (чистый порт vs библиотека) требует исследования по D-26.
- **Vision body transforms** (`VisionWriter`/splice copy, `xtls-rprx-vision` flow body) — не реализованы (codec только заголовков + UDP framing).
- **XHTTP (splithttp)** 4 режима — реализован в `aeris-xhttp-transport` (PR #29–#34); **XUDP (нативный VLESS UDP)** — реализован этим PR (см. выше); **XMUX** как полноценный транспорт (включая XMUX-XUDP поверх мультиплексированного соединения) — не реализован (XMUX-wiring к hyper-пулу существует в XHTTP-контексте).
- **Интеграция в `aeris-core`** (продуктовый wiring клиента в network path) — не выполнена; клиент пока используется тестами.
- **IPv4/IPv6 address vectors** — cross-validation пока покрыт domain-случай; для IP-адресов — отдельный подпункт.
- **VLESS Encryption 0-RTT** (наблюдение D-29/PR #26) — ~~вне утверждённого набора протоколов; scope не расширяется~~. **Актуализация (M-10, 31.12):** решение владельца 31.12 — паритет-набор; P5 реализован (трек закрыт 12-49A/B/C, коммит `5b5d877`, `aeris-connect/src/lib.rs:1089-1107`); `tls:false` → Unsupported — задокументированное отклонение (12-49C); Plaintext+encryption — кандидат P-queue (решение владельца).
- Interop-стенд проверяет профили VLESS over raw TCP+TLS, over XHTTP h1, over XHTTP/3 (h3) и VLESS UDP (этот PR); REALITY-профиль — `aeris-reality` (см. REALITY-IMPLEMENTATION.md).

## Источник

- Xray-core: https://github.com/XTLS/Xray-core (codec-векторы: baseline `0176bef`; interop-сервер: актуальный бейзлайн `f964526` из `upstream/sources.json`, MPL-2.0). Код эталона не переносится (чистая комната); использован только как oracle для побайтовой сверки wire-формата заголовков и как black-box сервер для interop.

D-26 допускает сравнение текущей реализации и эталона. Для замены requireются сопоставимые результаты и сохранение контрактов wire-формата, port-first ordering, addons semantics и absence of custom cryptography / secret leakage.