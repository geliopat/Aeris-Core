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
- **XMUX-пул и `downloadSettings`**: следующий подпункт этапа 5 (D-32, порядок:
  ядро → XMUX/downloadSettings → h3). Блоки конфигурации валидируются
  `aeris-config`, исполнение — wiring-слой.
- **HTTP/3 транспорт**: D-32 (quinn+h3 поверх rustls; до реализации рантайм
  обязан отклонять `alpn:[h3]` — fail-closed).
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
- Таблица HPACK: 256 значений сверены с x/net + Go-оракл (экспериментально).
- Гейты: fmt, clippy `-D warnings`, cargo-deny (advisories/bans/licenses/sources
  ok), MSRV 1.89 `check --locked`, полный `cargo test --workspace`.

## Не проверено (и почему)

- Межоперационные тесты против реального Xray-сервера (interop-стенд) —
  следующий подпункт: расширение `tools/run-xray-interop.ps1` под XHTTP-профиль
  (реальный Xray-сервер, режимы packet-up/stream-up/stream-one). Векторные
  тесты против Go-оракла (PR #30) покрывают wire-формат на уровне байтов, но
  не проверяют полный цикл запрос-ответ с живым сервером. Без interop-тестов
  поддержка варианта в COMPATIBILITY не заявляется (SPECIFICATION §3).
- Streaming body (`BodyKind::Stream`) — отложен до interop-подпункта.
- XMUX-wiring к реальному пулу hyper-util — `XmuxManager` является чистой
  логикой; интеграция с per-connection счётчиками hyper-пула отложена до
  interop.
