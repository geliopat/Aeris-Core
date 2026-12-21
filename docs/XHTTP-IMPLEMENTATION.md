# Реализация XHTTP (splithttp) — ядро `aeris-xhttp`

Этап 5 (PROTO-01), подпункт «ядро wire-формата XHTTP h1/h2». Документ фиксирует
семантику, принятую в крейте `crates/aeris-xhttp`, расхождения между эталонами и
осознанные отложенные решения.

## Источники (чистая комната, D-26/D-29)

- **Серверный протокольный эталон**: Xray-core, `transport/internet/splithttp`
  (baseline `900fb48`, область splithttp не менялась с `7f6bd90`), MPL-2.0.
  Код не копируется; семантика выведена заново и подтверждается Go-ораклом.
- **Клиентский эталон поведения**: Mihomo v1.19.35 (`af0c8cd6`),
  `transport/xhttp`, GPL-3.0. Код не копируется.
- **Схема конфигурации**: `aeris-config` `xhttp-opts` (PR #27, 26 полей).
- **Таблица HPACK**: длины кодов из RFC 7541 Appendix B, сверены побайтово с
  `golang.org/x/net/http2/hpack/tables.go` (BSD-3, в allowlist) и
  экспериментально — через `hpack.HuffmanEncodeLength` (x/net v0.65.0):
  `www.example.com` = 12 байт, `XX` = 2 байта ('X' = 8 бит), `3456` = 3 байта.

Wire-peer Aeris — сервер Xray, поэтому при расхождении эталонов **wire-байты
определяет Xray**, а **толкование конфигурации — Mihomo** (пользовательские
конфиги описываются его полями). Все расхождения перечислены ниже.

## Расхождения эталонов и решения Aeris

1. **Query внутри `path`** (`path: "/base?ed=2048"`).
   Xray: split по первому `?`, path-часть нормализуется, query-часть — отдельный
   URL query. Mihomo: path берётся целиком, `?` экранируется в `%3F` внутри path.
   **Решение: семантика Xray** (wire-peer — Xray-сервер; его собственная
   нормализация сплитит query, и Xray-клиент делает то же).

2. **Дефолтный размер uplink-чанка** (placement header/cookie, `uplink-chunk-size`
   не задан). Xray: 3000–4000 «KB». Mihomo: 3072–4096 KiB.
   **Решение: Mihomo (3072–4096)** — клиентский эталон; разница ~2% не влияет на
   совместимость (сервер принимает любой размер). Cookie: 2048–3072 (совпадает).

3. **`sc-max-each-post-bytes` с нулевой границей**. Mihomo проверяет только
   `to == 0`; Xray паникует при `From <= 0`.
   **Решение: Aeris строже** — `from == 0 || to == 0` → ошибка конфигурации
   (fail-closed, без паники).

4. **Формат session ID по умолчанию**. Xray-сервер считает session ID
   непрозрачной строкой. Mihomo-клиент: `""` → 16 случайных байт в lowercase hex;
   `uuid` → UUIDv4; иначе predefined/custom таблица + `session-length` (default
   «16-32»), проверка пространства ID ≥ 2^31.
   **Решение: семантика Mihomo** (клиентский эталон). UUIDv4 строится из
   инъектированного RNG (байты CSPRNG + маркеры версии/варианта RFC 4122) —
   детерминирован под тестом и fail-closed при сбое энтропии.

5. **Порядок application**: headers → uplink-data placement → xpadding → meta
   (session/seq). Xray фиксирует `RawURL` **до** применения meta, поэтому
   псевдо-`Referer` не содержит session/seq. Aeris воспроизводит порядок точно.

6. **Кодирование URL**: паритет с Go `net/url` (`QueryEscape`, `encodePath`,
   `Values.Encode`, `ParseQuery`): safe-символы, `+` для пробела в query,
   `%XX` верхнего регистра, сортировка ключей побайтово, молчаливый отброс
   повреждённых %-пар.

7. **Дефолт `uplink-data-placement` при пустом значении**. Xray
   `GetNormalizedUplinkDataPlacement("")` возвращает `"body"`; Rust-реализация
   первоначально возвращала `Placement::Auto` (поведенчески эквивалентно — оба
   ветвятся как body в `prepare_packet_request` — но векторный тест поймал
   расхождение нормализованного значения). **Решение: выровнено с оракулом**
   (`""` → `Body`).

## Осознанно отложенное (не дефекты)

- **Browser-masquerade заголовки** (`TryDefaultHeadersWith` в обоих эталонах):
  отложены до этапа fingerprint/uTLS вместе с `client-fingerprint` (схема PR #27
  отложила поле; значения зависят от времени; серверы их не требуют). Ядро
  использует только явно сконфигурированные `headers`.
- **XMUX-пул и `downloadSettings`**: реализовано (PR #31 — чистая логика
  `xmux.rs`/`download.rs`; PR #33 — wiring исполнения через
  `DownloadOrchestrator::execute_uplink`/`execute_downlink` с acquire/release
  permit). Блоки конфигурации валидируются `aeris-config`.
- **HTTP/3 транспорт**: реализовано (PR #34 — `h3.rs`: quinn `=0.11.12`
  без дефолтных фичей — ring исключён из runtime-дерева, инвариант D-30;
  `h3 =0.0.9` + `h3-quinn =0.0.12`; ALPN форсируется в `["h3"]`).
  До реализации рантайм отклонял `alpn:[h3]` — fail-closed.
- **REALITY/uTLS**: этап 5, после XHTTP.

## Безопасность

- `#![forbid(unsafe_code)]`.
- Энтропия только через `Rng` trait: production — `SystemRng` (getrandom,
  fail-closed); тесты — детерминированный `TestRng`. Выбор из диапазонов —
  rejection sampling (без смещения).
- Ошибки содержат только пути полей, никогда значения (конфиг может содержать
  секреты) — конвенция `aeris-config`.
- Валидация fail-closed: неизвестные mode/placement/method отклоняются;
  `headers` без `host` (case-insensitive); cookie/header data-placement и
  GET-метод только при явном `packet-up`.

## Транспортный слой (`aeris-xhttp-transport`, PR #31)

Крейт-исполнитель для `aeris-xhttp` (транспорт-агонстичный wire-формат).
Три модуля:

1. **`client.rs`** — `HttpClient`: сборка HTTP-запросов из `PreparedRequest` +
   `RequestTarget`, исполнение поверх TLS через `aeris-tls` (rustls + aws-lc-rs,
   системный trust store, fail-closed). ALPN-согласование (h2/http1.1),
   опциональный SNI-override через `FixedServerNameResolver`. Агрегация тела
   ответа через frame loop (`hyper::body::Frame::data_ref()`; hyper 1.x не имеет
   `to_bytes`). Чистая функция `build_http_request` для юнит-тестов без сети.

2. **`xmux.rs`** — `XmuxManager`: пул соединений с ограниченной конкурентностью
   (`tokio::sync::Semaphore`), лимитами переиспользования на соединение
   (`cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`), idle-истечением.
   Зеркалирует Xray `splithttp/dialer.go` `NewXmuxManager` и Mihomo
   `transport/xhttp/reuse.go` `ReuseManager`. **Не фреймовый мультиплексор** —
   пулит целые соединения. Чистая логика, полностью покрыта юнит-тестами.

3. **`download.rs`** — `DownloadOrchestrator`: дуальная оркестрация клиентов для
   stream-up режима. Резолв режима делегируется `aeris_xhttp::effective_mode`
   (уже покрыт тестами в `aeris-xhttp`). Конструирует отдельный downlink-клиент
   + XMUX-пул при наличии `downloadSettings`.

**Зависимости** (пины, allowlist, MSRV-совместимы с 1.89):
hyper `=1.13.1`, hyper-util `=0.1.22`, hyper-rustls `=0.27.11`,
http-body-util `=0.1.3`, rustls `=0.23.49`.

**API верифицирован** по исходникам в cargo registry: `Frame` — структура с
`is_data()`/`data_ref()` (не enum); `Client::builder().build()` требует
`C: Connect + Clone`, `B: Body + Send`; `HttpsConnectorBuilder::new()` —
builder-паттерн с типизированными состояниями.

## HTTP/3 транспорт (`h3.rs`, PR #34)

`H3Client`: исполнение подготовленных `PreparedRequest` поверх QUIC.
Серверный триггер у Xray (`splithttp/hub.go` `ListenXH`):
`isH3 = len(tlsConfig.NextProtos) == 1 && NextProtos[0] == "h3"` — источник
значения `tlsSettings.alpn` (`infra/conf/transport_security.go`); при этом
Xray слушает QUIC на UDP вместо TCP. Wire-формат идентичен h1/h2 (тот же
`requestHandler.ServeHTTP`), поэтому переиспользуется `build_http_request`.

Особенности реализации:
- **ALPN форсируется в `["h3"]`** внутри `with_tls_config` (у Xray-детекции
  ровно одно значение); `QuicClientConfig::try_from(rustls::ClientConfig)`
  — TLS 1.3 обязателен для QUIC.
- **Тело** передаётся отдельными DATA-фреймами + `finish()` (END_STREAM):
  Xray читает до EOF при отсутствии Content-Length (h3-запрос его не несёт).
- **Ответ агрегируется инкрементально** (`recv_data` → `Buf`-чанки):
  downlink-поток packet-up двусторонний (VLESS-сессия) и сам не завершается —
  `execute_until_bytes(min_bytes)` останавливает чтение по достижении минимума.
- **Драйв соединения**: `h3::client::new()` завершает handshake сам; далее
  `driver.poll_close()` в отдельной задаче `tokio::spawn` (параллельно запросу),
  abort после завершения запроса.
- **Готовность сервера**: UDP-слушатель не имеет TCP-handshake для опроса —
  интероп-тест ретраит POST с коротким таймаутом до дедлайна.

**Зависимости** (пины, allowlist): quinn `=0.11.12` (`default-features = false`,
фичи `runtime-tokio` + `rustls-aws-lc-rs` — дефолт тянул бы `rustls-ring`, что
нарушило бы инвариант D-30 «только aws-lc-rs»; проверено `cargo tree -i ring`:
ring остался только через rcgen в dev-дереве), h3 `=0.0.9` (MIT, гипериевский
стек), h3-quinn `=0.0.12` (сам зависит от quinn с `default-features = false`),
bytes `=1.12.2` (уже в lock через hyper).

## Проверено

- 66 юнит-тестов `aeris-xhttp` (codec, range, placement, urlutil, session,
  xpadding, hpack, mode, request, config) — зелёные.
- **11 интеграционных векторных тестов** (`tests/xhttp_vectors.rs`, PR #30):
  паритет с Go-ораклом из исходников Xray-core на baseline `900fb48` +
  `golang.org/x/net/http2/hpack` + `net/url`. Покрытие: query/path escaping
  (62 вектора), query roundtrip (19), HPACK-длины (21), нормализация пути
  (225 комбинаций), meta apply/extract (23), padding extract/valid/generate
  (108), нормализованные дефолты (7). Векторы закоммичены как JSON
  (`tests/vectors/xhttp-vectors.json`, 76.5 КБ); CI гоняет без Go.
- **13 юнит-тестов `aeris-xhttp-transport`** (PR #31): client (URL/method/
  query/headers/cookies/body/stream-rejection/invalid-method), xmux (range-
  validation/pool-exhaustion/reuse-limit/request-limit/concurrency-bounded/
  unlimited).
- **2 юнит-теста h3** (PR #34): `host_only_strips_port` (включая `[v6]:port`,
  голый IPv6, нечисловой хвост), `with_tls_config_sets_h3_alpn`.
- **Interop против реального Xray 26.11.9** (baseline `900fb48`), все три
  теста PASS (`tools/run-xray-interop.ps1`, локально 2026-12-22):
  1. VLESS-over-TLS (TCP) — echo побайтово (PR #28);
  2. VLESS-over-XHTTP h1 packet-up (PR #32): POST 200 → GET downlink →
     `firstLen = 52` в логах Xray → echo побайтово;
  3. VLESS-over-XHTTP/3 (PR #34): QUIC-слушатель поднят (`listening QUIC for
     XHTTP/3`), POST → `firstLen = 55` → GET 31 байт → echo побайтово (~1.2 с).
- Таблица HPACK: 256 значений сверены с x/net + Go-оракл (экспериментально).
- Гейты: fmt, clippy `-D warnings`, cargo-deny (advisories/bans/licenses/sources
  ok), MSRV 1.89 `check --locked`, полный `cargo test --workspace`.

## Не проверено (и почему)

- Межоперационные тесты режимов **stream-up / stream-one** против реального
  Xray — текущий стенд покрывает packet-up; stream-up требует стримингового
  тела (`BodyKind::Stream`), транспорт пока не поддерживает (см. ниже).
- Streaming body (`BodyKind::Stream`) — отложен; `prepare_stream_request`
  готов на уровне ядра, исполнение — следующий подпункт.
- TLS-вариант XHTTP-интероп-тестов h1/h3 использует самоподписанный rcgen-
  сертификат (доверие ему же); полный путь `aeris-tls::system_client_config`
  с системным стором не покрывался в XHTTP-стенде (покрыт в PR #22 handshake-
  тестами `aeris-tls`).
- Реальный DPI-трафик / CDN-фронтинг — вне scope этапа 5 (этап 10, D-31).
