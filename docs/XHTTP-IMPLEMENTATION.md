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
- **XMUX-пул и `downloadSettings`**: примитивы реализованы (PR #31 — чистая
  логика `xmux.rs`/`download.rs`; PR #33 — wiring исполнения через
  `DownloadOrchestrator::execute_uplink`/`execute_downlink` с acquire/release
  permit). Блоки конфигурации валидируются `aeris-config`. Статус прод-
  проводки (обновлено — паритет-фоллоу-ауты 4а+4б+5а, 01.01):
  - **XMUX `reuse-settings`** — ПРОВОДКА 4а+4б (решение владельца
    01.01: «A — полный паритет»; владение — «владелец-вызывающий»;
    4б — узлы 1/2 — (а)+(а)):
    `aeris-connect::xhttp_pool` — разбор блока (корневой + вложенный
    `download-settings.reuse-settings`) + пул-ядро семантики mihomo
    `ReuseManager` (`transport/xhttp/reuse.go` @ `af0c8cd6`: лимиты/
    счётчики/TTL/аренда — ТОЧНО эталон). Прод-путь: `NodeSpec::xhttp_reuse`
    → `xhttp_pool_for_node` (материалы ноды — ОДИН раз) → TUN-мост
    (`aeris-core::tun_bridge` — пер-нодовый реестр) → аренда в
    `connect_xhttp_session` (дроп сессии = release записи). Rustls-нога:
    пулируемая единица — `HttpClient` (hyper мультиплексит h2-стримы по
    пулу соединений — механика переиспользования эталона).
    REALITY-нога (4б): пулируемая единица — `xhttp_pool::RealityLeg` —
    ПЕРСИСТЕНТНЫЙ рекорд-туннель + h2-сессия
    (`aeris-xhttp-transport::h2_persistent::H2PersistentSession`:
    хендшейк — один, обмены — НОВЫЕ стримы на том же соединении,
    `SendRequest: Clone`; дроп стрима = RST_STREAM стрима — соединение
    живо; смерть соединения — запись не разрушается, следующий
    консумент переустанавливает туннель — семантика Go-транспорта,
    бюджет/TTL записи продолжают действовать). Установка туннеля
    ЛЕНИВАЯ (при первом консументе, ВНЕ лока пула — `PoolMaker`
    синхронен, паритет `reuse.go:211`; установочный мутекс на запись —
    гонка «два первых консумента» → один туннель). Interop-доказательство
    сервера (Xray `splithttp` @ `cb0b20e`): несколько h2-стримов/сессий
    на одном h2-соединении — `xhttp_reality_pool_interop` (счётчик-
    релее: две последовательные сессии через пул → ОДИН TCP accept;
    конкурентные → ОДИН; TTL-запись → НОВЫЙ туннель).
    Сессии БЕЗ `reuse-settings` — дисциплина 3/4а (свежий туннель на
    операцию — строгий паритет: mihomo без блока создаёт НОВЫЙ транспорт
    на каждый `Dial*` @ `client.go:334-341`).
    `h-keep-alive-period` — ПРОВОДКА 5а (решение владельца 01.01:
    узлы 3/4 — строгий паритет): PING-луп долгоживущих h2-соединений —
    персистентные сессии записей пула (`H2PersistentSession::open` с
    периодом) + stream-one/fingerprint-ноги сессии
    (`h2_open_with_profile`/`h2_uplink_fire_and_forget_with_profile` —
    луп привязан к downlink-у/guard-у: дроп гасит луп — брошенное
    соединение не пингуется вечно). Семантика периода — паритет
    `client.go:197-201`: `<0` — выкл, `0` — дефолт 45s
    (`ChromeH2KeepAlivePeriod`), `>0` — значение; сессии БЕЗ блока —
    дефолт 45s (эталонный H2-транспорт пингует ВСЕГДА); download-
    сторона: вложенный `reuse-settings` перекрывает родительский
    (паритет `downloadHKeepAlivePeriod` @ `vless.go:816/:827-836`).
    Короткоживущие per-exchange соединения — PING не заводятся
    (время жизни < периода). Interop-верификация H-1 (Xray @ `cb0b20e`):
    короткий период (1s) против реального сервера — туннель НЕ
    разрушается PING-ами (обмен после PING-циклов — тот же туннель;
    `xhttp_reality_pool_keepalive_ping_short_period`).
    Границы (честные — док `xhttp_pool`): rustls-нога (hyper-util
    legacy `Client`) PING-поверхности не имеет — REPORT (замена hyper
    вне скоупа); H3 (`quinn` без `keep_alive_interval`) — P-queue п.4;
    не-TUN пути вызова пула (`smux`-фабрика, фетч, диагностика) —
    ПРОВОДКА 5б (решение владельца 01.01: узлы 5/6 — полный паритет,
    ОДИН пул на ноду-идентичность для всех потребителей): общий
    реестр `aeris_core::node_pools::NodePoolRegistry` (владелец —
    `RuntimeHost::snapshot`: одна генерация = один реестр для TUN- и
    провайдер-направлений; ключ — имя ноды; дисциплина гонки —
    `or_insert` сохраняет первый, сборка ВНЕ лока); шов
    `SmuxDialer::new`/`new_cascade` — пул параметром (aeris-connect
    пул-агностичен: underlying-фабрика едет пулом ноды, PLAIN-диал
    каскада — пулом ноды-несущего; внешняя нода каскада пул НЕ
    консумирует — её стек ложится на несущий поток); фетч — обе
    ветки (`connect_node`-путь + underlying-фабрика); диагностика —
    зонд консумирует реестр того же типа (пер-процессный — один
    процесс = одна генерация). Interop-верификация (Xray @
    `cb0b20e`): два последовательных фетч-диала через ОДИН общий
    реестр → ОДИН TCP accept
    (`node_pool_fetch_interop::fetch_dials_share_the_registry_pool`).
    Примитив `aeris-xhttp-transport::xmux::XmuxManager` (иной шов —
    Xray-сторона) НЕ консумируется и НЕ меняется.
  - **`download-settings`** — ВОТКНУТ в прод-путь сессии
    (`aeris-connect::xhttp_download` + `connect_xhttp_session`):
    нисходящий GET сессии уходит на download-адрес (свой таргет/
    настройки/TLS-конструкция с дефолтами от родителя; при REALITY
    — РОДИТЕЛЬСКАЯ конфигурация рекорда (паритет-фоллоу-аут 3), аплинк — на
    основной адрес ноды; session-id — ОДИН на диал (паритет mihomo
    `DialStreamUp`/`DialPacketUp` @ `transport/xhttp/client.go`).
    Вложенный `reuse-settings` разобран (4а — ВТОРОЕ ядро пула;
    отсутствие → download-сторона на upload-аренде —
    `onlyRoundTripper`-семантика @ `client.go:336`).
    Границы (честные, задокументированы в доке `xhttp_download`):
    security-аддоны — `Unsupported` на разборе; `tls: false` —
    `Unsupported` на конструкторе сессии (прод-путь TLS-only);
    `host` — дормантен (цель — резолв-адрес).
    `max-receive-buffer-per-stream` — ПРОВОЖЁН (AUD-T3B-06): окно
    приёма h2-стрима (`SETTINGS_INITIAL_WINDOW_SIZE`) проводится во
    все h2-ноги (rustls/reality/reality-pooled + download-сторона);
    переопределение download-блока ПЕРЕКРЫВАЕТ значение ноды
    (паритет `lo.FromPtrOr(ds.MaxReceiveBufferPerStream,
    h2ReceiveWindow)` @ `vless.go:817`); диапазон 0…2147483647 —
    гейт `XHttpSettings::try_new` (паритет `vless.go:629-632`);
    `0`/отсутствие = окно отпечатка (дефолт). `DownloadOrchestrator`
    (XMUX-оркестрация транспортно-крейтового шва) в этой проводке НЕ
    используется — семантика 4а — клиентская (mihomo `reuse.go`).
- **HTTP/3 транспорт**: реализовано (PR #34 — `h3.rs`: quinn `=0.11.12`
  без дефолтных фичей — ring исключён из runtime-дерева, инвариант D-30;
  `h3 =0.0.9` + `h3-quinn =0.0.12`; ALPN форсируется в `["h3"]`).
  До реализации рантайм отклонял `alpn:[h3]` — fail-closed.
  **Проводка в сессионный путь (T3B-05)**: сессия `aeris-connect::
  xhttp_session` консумирует нодный ALPN селектором `NewTransport`-
  паритета (`xhttp_transport_version`): `["h3"]` → стрим-сессии
  `H3Client::execute_stream_one_h3`/`execute_stream_up_h3` (живучесть
  `H3SessionKeepAlive`; каскад дропа: сессия → guard → QUIC-соединение);
  `["http/1.1"]` → честный `Unsupported` (путь не реализован — дисциплина
  D-32: не молча понижать версию); иначе → H2 с СТРОГИМ оффером `["h2"]`
  (паритет isH2-перекрытия `vless.go:328-330`). Границы h3 (честный
  `Unsupported` на конструкторе сессии — паритет `vless.go:699-704` и
  долги проводки): REALITY/ShadowTLS, `reuse-settings` (h3-ноги —
  QUIC-на-вызов, пул отложен), `download-settings` и packet-up
  (персистентный h3-downlink не проведён). Download-сторона — тот же
  селектор для эффективного ALPN `ds.alpn ?? spec.alpn` (паритет
  `vless.go:735`); h1/h3 на download-ветке — `Unsupported` ДО резолва
  download-таргета.
- **REALITY/uTLS**: этап 5, после XHTTP. Статус прод-проводки
  (обновлено — паритет-фоллоу-аут 3, 01.01): персистентная XHTTP-
  сессия (`aeris-connect::xhttp_session`) поверх REALITY —
  ВОТКНУТА. Каждая нога сессии — рекорд-памп `aeris-reality`
  (TCP → `reality_dial` → owned-туннель → те же h2-драйверы);
  сессионная композиция (транспортный крейт не тронут — паритет
  слоёв эталона: xhttp-клиент reality-агностичен, обёртка живёт
  на слое композиции `vless.go` `makeTransport`/`streamTLSConn`).
  Режимы — все три: явные насквозь + auto-ограничение через
  `effective_mode` (паритет `EffectiveMode` @
  `transport/xhttp/config.go:77-89`); download-сторона —
  РОДИТЕЛЬСКАЯ конфигурация рекорда (паритет
  `downloadRealityCfg := v.realityConfig` @ `vless.go:771`;
  `RealityOpts`-переопределение — `Unsupported` на разборе, долг
  2а). Доказано интеропом против реального Xray 26.12.22
  (базлайн `cb0b20e`): `tests/xhttp_reality_session_interop.rs`
  — stream-one (auto — прод-форма владельца), stream-up и
  packet-up (явные), полный прод-стек `connect_node` (VLESS-
  фрейминг СВЕРХУ сессии). Single-exchange формы —
  `connect_xhttp_reality*` (диагностика).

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
Четыре модуля:

1. **`client.rs`** — `HttpClient`: сборка HTTP-запросов из `PreparedRequest` +
   `RequestTarget`, исполнение поверх TLS через `aeris-tls` (rustls + aws-lc-rs,
   системный trust store, fail-closed). ALPN-согласование (h2/http1.1),
   опциональный SNI-override через `FixedServerNameResolver`. Агрегация тела
   ответа через frame loop (`hyper::body::Frame::data_ref()`; hyper 1.x не имеет
   `to_bytes`). Чистые функции `build_http_request` (буферный путь, отвергает
   `BodyKind::Stream`) и `build_stream_request` (стриминговый, тело от вызывающего)
   с общим `request_head` — для юнит-тестов без сети.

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

4. **`stream.rs`** — стриминг-тела и сессии для stream-up/stream-one
   (`BytesBody`, `StreamBody`, `StreamUpSession`, `UplinkGuard`, `BoxedBody`);
   см. отдельную секцию ниже.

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

## Стрим-режимы: stream-up / stream-one (`stream.rs`, этап 5, подпункт 4)

Транспорт-исполнение стриминговых режимов (PROTO-01 «все 4 XHTTP mode»):

- **stream-one** — один полнодуплексный запрос `/xhttp` (без session/seq): тело
  запроса несёт VLESS-uplink-поток, тело ответа — VLESS-downlink на том же обмене
  (Xray `dialer.go` `mode == "stream-one"`, `hub.go` ветка `sessionId == ""`).
- **stream-up** — downlink GET `/xhttp/<session>` привязывает сессию и стримит
  ответ, затем uplink POST `/xhttp/<session>` толкает VLESS-запрос в очередь
  загрузки сессии (Xray `hub.go` 203–245 + 355+, `dialer.go` 450–468).

`stream.rs`: `BytesBody` — фиксированное тело в памяти с унифицированным
`std::io::Error` (единый тип боксинга клиента); `StreamBody` — стриминг-тело из
канала `Result<Bytes, io::Error>` (`from_receiver`) либо мост `AsyncRead` через
релей-задачу (`from_reader`); `StreamUpSession` + `UplinkGuard` — отмена
фонового uplink-запроса при дропе сессии (зеркалит Xray `WaitReadCloser.cancel`).

`HttpClient::execute_stream_one` / `execute_stream_up` строят запрос через
`build_stream_request` (общий `request_head` с буферным путём) и боксят тело в
единый `BoxedBody` (`Pin<Box<dyn Body<Data = Bytes, Error = io::Error> + Send>>`)
— один клиент обслуживает все режимы.

**Ключевая находка интеропа**: в ветке stream-up сервер Xray (`hub.go`) после
`Push` в очередь загрузки пишет 200 и блокируется на
`select { request.Context().Done(), httpSC.Wait() }` до конца сессии — заголовки
200 на uplink POST не флашатся сразу. Синхронное ожидание заголовков POST
таймаутит (проверено экспериментально: GET 200 HTTP/2 пришёл, POST обработан
сервером `firstLen`/`received request`, но ответ не пришёл за 15 с). Поэтому
`execute_stream_up` делает POST **fire-and-forget** — зеркалит Xray
`OpenStream(uploadOnly=true)`, который не блокирует диалог на ответе и сливает
тело в фоне (`io.Copy(io.Discard, ...)`); ошибка аплинка всплывает через
downlink-поток. Downlink GET проверяется синхронно (200 приходит сразу).

**Ограничение**: буферизованный `execute` (`h3.rs`) отвергает
`BodyKind::Stream` (`StreamNotSupported`) — стрим-режимы доказаны поверх
h1/h2; для h3 есть отдельные стрим-сессии (`execute_stream_one_h3`/
`execute_stream_up_h3`), проведённые в сессионный путь T3B-05.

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
- **5 юнит-тестов `stream.rs`** (этап 5, подпункт 4): BytesBody roundtrip/empty,
  StreamBody roundtrip / error-propagates / from_reader EOF — зелёные.
- **Interop стрим-режимов против реального Xray 26.11.9** (baseline `f964526`,
  `tools/run-xray-interop.ps1`, локально 2026-12-22): stream-one (39 байт, echo
  побайтово) и stream-up (38 байт, echo побайтово) — оба PASS
  (`tests/xhttp_stream_server.rs`, TLS + rcgen-сертификат, доверие ему же).
- Таблица HPACK: 256 значений сверены с x/net + Go-оракл (экспериментально).
- Гейты: fmt, clippy `-D warnings`, cargo-deny (advisories/bans/licenses/sources
  ok), MSRV 1.89 `check --locked`, полный `cargo test --workspace`.

## Не проверено (и почему)

- Стрим-режимы **поверх h3 в сессионном пути** (проводка T3B-05
  реализована; живой интероп h3-сессии — отдельный прогон по согласованию
  владельца, вне этого среза): офлайн-покрыты селектор ALPN (строгое
  совпадение паритета `NewTransport`) и гейты границ (h1; h3 +
  REALITY/ShadowTLS/пул/download/packet-up; download-селектор h1/h3) —
  честные `Unsupported` ДО сети.
- TLS-вариант XHTTP-интероп-тестов h1/h3/stream использует самоподписанный rcgen-
  сертификат (доверие ему же); полный путь `aeris-tls::system_client_config`
  с системным стором не покрывался в XHTTP-стенде (покрыт в PR #22 handshake-
  тестами `aeris-tls`).
- Реальный DPI-трафик / CDN-фронтинг — вне scope этапа 5 (этап 10, D-31).
