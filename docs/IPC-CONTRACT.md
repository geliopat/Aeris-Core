# Aeris — контракт IPC/API v1 / IPC/API contract v1

Статус: утверждённый проектный контракт версии 1 (решение D-27, источник — указание владельца от 2026-12-20 и [ARCHITECTURE §7](ARCHITECTURE.md#7-api-и-хранение)). Контракт проектируется рано, чтобы GUI, CLI и служба развивались параллельно (ROADMAP: «Контракты API/IPC проектируются достаточно рано»). Реализация-скелет — crate `aeris-ipc`; полная реализация модулей — этапы 9–13 роадмапа. Ничто в этом документе не является подтверждением работающего кода.

Документ RU-primary; краткое английское изложение — в разделе [English summary](#english-summary).

## 1. Процессы и границы доверия

| Процесс | Имя | Привилегии | Роль |
|---|---|---|---|
| GUI | `Aeris.exe` (WinUI 3, `asInvoker`) | пользователь | отображение и команды через IPC; сетевое управление напрямую не выполняет |
| CLI | `aeris` (обёртка из PATH) | пользователь | команды и диагностика через IPC; не запускает второе ядро |
| Ядро | `aeris-core.exe` (Rust) | см. режимы | все сетевые модули: config/transport/TLS/protocol/DNS/routing/TUN/DPI |
| Служба | `AerisSvc` (Windows service; D-62 — имя переименовано с `AerisCore`, чтобы не путать с бинарём ядра `aeris-core.exe`) | LocalSystem | жизненный цикл ядра, привилегированные операции (драйверы, WFP/Kill Switch, маршруты), клиентский вход |

Режимы запуска ядра:

- **service** — служба `AerisSvc` создаёт клиентский endpoint и endpoint управления ядром, запускает `aeris-core.exe` дочерним процессом и контролирует его (watchdog, backoff, safe mode — SYS-01). GUI и CLI подключаются к службе. Служба — единственная точка входа: единый экземпляр ядра, сериализация операций, ACL в одном месте.
- **standalone** — служба не установлена/не запущена (portable, отладка). `aeris-core.exe` сам размещает клиентский endpoint с DACL текущего пользователя. Привилегированные функции (драйверы, WFP, kill switch) явно сообщаются как недоступные, без скрытого elevation и без молчаливой подмены поведения.
- **headless** — служба без консольной сессии: клиентский endpoint доступен только SYSTEM/Administrators; GUI в такой сессии не подключается (корректно: нет пользователя).

Границы доверия:

1. GUI/CLI считаются недоверенными клиентами: любой процесс консольного пользователя может подключиться к endpoint A. Поэтому каждое чувствительное действие проверяется на стороне сервера по capabilities и праву Windows-идентичности клиента (impersonation), а не по факту подключения.
2. Канал служба ↔ ядро (endpoint B) доступен только SYSTEM: компрометация пользовательского процесса не даёт прямого доступа к управлению ядром в обход службы.
3. Ядро не принимает произвольные команды: только явный список методов контракта (allowlist), без исполнения BAT/CMD/Lua OS-команд, без загрузки стороннего кода.
4. Служба не доверяет содержимому endpoint A больше, чем endpoint B: пересылка команд в ядро проходит через те же проверки capabilities.

Модель elevation: GUI и CLI не запрашивают elevation. Привилегированные операции (установка драйверов, изменение политики Kill Switch, управление службой) выполняются службой от LocalSystem только после проверки, что клиент-процесс запущен elevated и его токен содержит Administrators (проверка сервером через `ImpersonateNamedPipeClient` → `GetTokenInformation(TokenUser, TokenIntegrityLevel)`). Иначе — ошибка `CapabilityDenied` с понятным сообщением.

## 2. Каналы, имена и версионирование имён

| Endpoint | Имя pipe | Размещает | Клиенты | DACL |
|---|---|---|---|---|
| A — клиентский API | `\\.\pipe\aeris.api.v1` | служба (service) или ядро (standalone) | GUI, CLI, mock-клиенты | SYSTEM + Administrators + SID консольной сессии |
| B — управление ядром | `\\.\pipe\aeris.core.v1` | служба | только `aeris-core.exe` | SYSTEM |
| C — внешний API | loopback TCP, `127.0.0.1:<порт>` | ядро (этап 12) | внешние панели (Clash REST/WS-совместимый, JSON, token) | только localhost, token; remote по умолчанию off |

Правила:

- Версия контракта включена в имя pipe (`v1`). При переходе на v2 сервер размещает `v2` параллельно, старый endpoint поддерживает время миграции; клиенты выбирают наивысшую общую версию.
- Один экземпляр endpoint A на режим (служба ИЛИ standalone-ядро). Попытка второго ядра в service-режиме запрещена: служба уже владеет endpoint; standalone-ядро перед созданием endpoint проверяет mutex единственности и имя существующего endpoint, при занятости завершается с диагностикой (не молчаливый fallback).
- Имена фиксированы; изменения имени — смена контракта.

## 3. Транспорт: Named Pipes (обоснование)

Выбор — двусторонние message-mode Named Pipes (Windows 10 22H2+ supported). Сравнение с альтернативами:

| Вариант | Оценка |
|---|---|
| **Named Pipes** | Выбран. Нативный DACL-ACL (граница «pipe недоступен другим пользователям» выполняется ОС, а не кодом); без портов и конфликта с firewall/антивирусами; границы сообщений (один WriteFile = один фрейм) упрощают framing; duplex из коробки; работает без сети; версионируется именем |
| TCP loopback | порт занимает окно конфликтов и может блокироваться firewall/политиками; ACL только по токену на прикладном уровне; границы сообщений нужно строить вручную; remote-риск |
| gRPC/HTTP | лишний стек (HTTP/2, TLS для loopback), тяжёлые зависимости, не даёт Windows-ACL на канале |
| COM/RPC (DCOM/MSRPC) | сложнее версионирование и отладка, тот же DACL, но жёстче контракт |
| Shared memory (общая память) | только данные, не команды; в контракте ARCHITECTURE §7 — лишь возможная оптимизация при доказанной пользе, не канал управления |

Параметры канала A/B:

- Message mode, `PIPE_ACCESS_DUPLEX`, асинхронный серверный приём (tokio), один обработчик на соединение.
- Максимальный фрейм: 4 MiB (запрос/ответ/событие). Превышение — разрыв соединения с Diagnostic-записью (не attempt читать «сколько влезло»).
- Очередь ожидания соединения ограничена (по умолчанию 8); переполнение — отказ с `RateLimited`.
- Таймаут открытия клиентом: 5 с.

## 4. ACL и аутентификация

Endpoint A (сервер размещает через `CreateNamedPipeW` с `SECURITY_ATTRIBUTES`):

- разрешить: `SYSTEM` (full), `Administrators` (full), SID пользователя активной консольной сессии (получение: `WTSGetActiveConsoleSessionId` → `WTSQueryUserToken` → `OpenProcessToken` → `GetTokenInformation(TokenUser)` → SID; full control);
- всё остальное — запрет (явный deny-по-умолчанию через отсутствие allow-записей);
- при смене консольной сессии (логон/логаут) служба перевычисляет DACL и пересоздаёт pipe; открытые сессии клиентов закрываются с событием `session.reset` (клиент переподключается). Реализация (срез 12-3c-ii): наблюдатель службы поллит источник консольной сессии (тот же путь `WTSGetActiveConsoleSessionId` → `WTSQueryUserToken` → SID, что и при первом построении DACL) и пересчитывает только после стабилизации значения через несколько последовательных наблюдений (порог против транзиентных флапов перехода логон/логаут); простои pipe-инстансов принудительно пересоздаются, все handshake-сессии закрываются `session.reset` (control-полоса, пер-сессияный seq). Механизм применения (срез 12-3c-iii): у именованного канала ОДИН security descriptor на имя pipe — root-объект, рождённый SDDL первого инстанса и сохраняющийся, пока открыт последний хендл инстанса; создание инстанса при живом старом корне молча наследует СТАРЫЙ DACL, а создание под ограничивающим корнем может быть отклонено. Поэтому пересоздание координируется барьером покоя: инстанс с новым SDDL создаётся только после закрытия ВСЕХ старых хендлов (когда последний закрывается, корень уничтожается, и следующий инстанс пересоздаёт его с новым SDDL); занятое сессией клиентское окно ограничено сливом `session.reset` и `CLIENT_DISCONNECT_WAIT`, клиентский reconnect (раздел 6) покрывает промежуток до применения нового DACL;
- если консольная сессия недоступна — DACL только SYSTEM/Administrators (headless-поведение, раздел 1).

Endpoint B: DACL только `SYSTEM` (`D:(A;;GA;;;SY)` — ослабленных вариантов в продакшн-пути нет; тесты используют явный тест-DACL). Хостится ТОЛЬКО в SCM-режиме службы (foreground-режим B не хостит). Ядро подключается до получения каких-либо команд; handshake требует `kind=Core` (иная идентичность — отказ `policy`); первая команда канала — регистрация worker'а (`core.register`), несущая контрактную версию с перекрёстной сверкой против версии, согласованной на `Hello` (§7). Несовместимость → причина фиксируется каналом (`CoreChannelServer::version_mismatch_reason()`), сессия ядра завершается; служба не запускает ядро дальше safe-цикла (проводка в супервизор — 12-3c, ARCHITECTURE §8). Команды канала сериализуются (одна in-flight, ARCHITECTURE §1); команда без ответа по истечении дедлайна → `Timeout` без разрыва сессии (ограничение skeleton: `Cancel` по B пока не существует). Пуш снимка конфига воркеру (`core.config.sync`, срез 12-6a — решение владельца (а)) — команда, ИНИЦИИРУЕМАЯ службой: после регистрации воркера и на каждое изменение generation службы отправляет `{ generation, config }` (исходный текст документа — `ConfigSnapshot::original()`); воркер парсит и структурно гейтит документ (fail-closed standalone) и отвечает `{ applied_generation }` (ошибки формы/парсинга/гейта — `InvalidParams`; диагностика без значений профиля). Метод — ВНЕ allowlist `methods::ALL` (как `core.register`): endpoint A отвергает его как `unknown_method`.

Аутентификация на прикладном уровне:

- Локальные клиенты (A): аутентификация — идентичность Windows из ACL + impersonation-проверки для привилегированных методов. Токены в v1 не используются (не нужно хранить секрет, который и так читается тем же пользователем).
- Внешний API (C, этап 12): token из `external-controller`-настройки; хранение через DPAPI (SYS-03); remote off по умолчанию; token не логируется и не попадает в диагностику/экспорт.
- Capabilities: `read`, `operator`, `admin`, `custom:<name>` (IPC-01/IPC-02). Сервер выдаёт granted-множество в handshake по политике: локальный консольный клиент получает `read`+`operator`; `admin` — только elevated-клиент с проверенным Administrators-токеном; `custom` — только явно настроенные источники (в v1 не выдаются). Привилегированные действия авторизуются отдельно: повторная impersonation-проверка на вызов, а не на handshake.

## 5. Формат сообщений

Формат native-канала — **MessagePack** (ARCHITECTURE §7: «native Named Pipes с MessagePack, external JSON»). Обоснование против JSON на A/B: компактность и скорость на событийном потоке (traffic ~1 с, соединения, метрики), строгая типизация через serde-схемы, бинарный framing без парсинга текста; JSON остаётся на внешнем API C (совместимость Clash REST/WS, читаемость для панелей). Оба формата описывают одни и те же схемы сущностей, чтобы панели и GUI видели согласованные данные.

Фрейминг: один WriteFile = один MessagePack-фрейм = одно сообщение envelope. Ответы могут идти в любом порядке; порядок событий внутри потока гарантируется `seq`.

### 5.1 Envelope

```text
Client → Server:
  Hello   { hello: { contract_versions: [u8], client: { kind, version, name? }, capabilities_requested: [string] } }
  Invoke  { correlation_id: u64, method: string, params: Value }
  Cancel  { correlation_id: u64 }
  Subscribe   { correlation_id: u64, streams: [string] }
  Unsubscribe { correlation_id: u64, streams: [string] }
  Ping    { correlation_id: u64 }
  CommandResult { correlation_id: u64, ok: bool, result?: Value, error?: Error }  // только endpoint B

Server → Client:
  HelloOk     { contract_version: u8, server: { kind, version, core_version, mode, instance_id }, granted_capabilities: [string], streams: [string] }
  HelloReject { reason: string }            // version_mismatch | policy | busy
  Result      { correlation_id: u64, ok: bool, result?: Value, error?: Error }
  Event       { stream: string, seq: u64, payload: Value }
  Pong        { correlation_id: u64 }
  Command     { correlation_id: u64, method: string, params: Value }              // только endpoint B
```

Wire-форма кадра (AUD-T7-08): каждый кадр — объект с дискриминатором `"type"` (значение — имя варианта в snake_case: `"hello"`, `"invoke"`, `"cancel"`, `"subscribe"`, `"unsubscribe"`, `"ping"`, `"command_result"`; сервер→клиент — `"hello_ok"`, `"hello_reject"`, `"result"`, `"event"`, `"pong"`, `"command"`). Вариант `Hello` — единственный неплоский: параметры вложены в поле `"hello"` — кадр: `{"type": "hello", "hello": { … }}`; остальные варианты несут поля плоскими внутри кадра. Первоисточник формы — серде-типы `aeris-ipc` (`#[serde(tag = "type", rename_all = "snake_case")]`; см. правило типизации ниже).

Аддитивные варианты v1 для endpoint B (срез 12-3b; additive-эволюция внутри v1 разрешена §7): `Command` (служба → ядро) и `CommandResult` (ядро → служба) — протокол управления каналом служба↔ядро. Сессии endpoint A эти варианты не получают и не принимают: A-сервер считает `CommandResult` протокольным нарушением (сессия завершается), A-клиент считает `Command` протокольной ошибкой в `await_result`. Методы `core.register` и `core.config.sync` (срез 12-6a) — ВНЕ allowlist `methods::ALL` (существуют только на канале B; endpoint A отвергает их как `unknown_method`).

Правила строгости (версионирование схемы):

- Неизвестный вариант envelope или метод вне allowlist → ошибка `Protocol`/`UnknownMethod`, сессия может быть разорвана.
- Неизвестные **поля внутри структур** игнорируются при чтении (разрешает additive-эволюцию внутри v1); неизвестные поля в `params` метода, требующего строгой схемы, отклоняются.
- Все схемы типизируются в crate `aeris-ipc` (serde-типы) и являются единственным источником для GUI/CLI/службы; расхождение схем = ошибка компиляции/тестов, а не рантайм-surprise.

### 5.2 Ошибки (единый формат без секретов)

```text
Error {
  code: ErrorCode,      // enum, см. ниже
  message: string,      // человекочитаемо, sanitized
  retryable: bool
}
```

Коды: `Protocol`, `UnknownMethod`, `InvalidParams`, `NotFound`, `Conflict` (например, конфликт поколения снимка — aeris-config), `PermissionDenied` (ACL/идентичность), `CapabilityDenied` (недостаточно capabilities), `ModuleUnavailable` (модуль ещё не реализован или выключен пользователем — честная диагностика, не заглушка), `Timeout`, `Cancelled`, `RateLimited`, `Internal`, `Io`.

Правила redaction (OBS-01, согласованно с диагностикой aeris-config):

- ошибки и события никогда не содержат: токенов, приватных ключей, полных URL подписок, HWID, содержимого YAML/парсера, исходных значений неподтверждённых полей;
- сообщения ссылаются на пути/имя поля/ID, но не на значения;
- журнал IPC логирует method, correlation_id, код ошибки — без params.

## 6. Сессия, таймауты, отмена, backpressure, обрыв

- **Handshake** — первое сообщение соединения; любой другой фрейм до `HelloOk`/`HelloReject` — разрыв соединения.
- **Correlation id**: u64, генерирует клиент в рамках соединения; сервер возвращает его в `Result`/`Pong`. Дубликаты in-flight — ошибка `InvalidParams`.
- **Таймауты**: клиентский deadline запроса по умолчанию 15 с (для `profile.refresh`/`config.test` — 120 с, сеть/парсинг); серверный execution deadline на класс методов; превышение → `Timeout`, operación отменить. Клиент по timeout не рвёт соединение автоматически, кроме зависшего handshake (5 с).
- **Отмена**: `Cancel { correlation_id }` отменяет in-flight операцию через CancellationToken ядра; ответ — `Result` с `Cancelled`. Исключение (AUD-T6-04): если config-мутация уже зафиксирована (инкремент generation — факт, §8.2), отмена, замеченная после коммита, НЕ переписывает её исход — мутация сохраняет честный `Result` и публикует `config`-событие (§8.3); повтор с устаревшим `expected_generation` получает `Conflict`. После обрыва канала все in-flight запросы сессии отменяются.
- **Heartbeat**: клиент шлёт `Ping` каждые 15 с; два пропуска → сервер закрывает сессию (`Io`). Сервер не шлёт ping; живость ядра для GUI видна по `Event{stream:"status"}` и heartbeat-статусу в `status.get`.
- **Backpressure событий**: на клиента — две полосы:
  - control (сразу, не отбрасываются): `status`, `errors`, `config`, сессийные события; ограничена 64, при переполнении control — разрыв клиента (клиент обязан потреблять);
  - bulk (отбрасываются старшие): `traffic`, `aggregates`; очередь 256 на клиента, при переполнении drop-oldest + инкремент счётчика; счётчик периодически уходит событием `events.dropped` (control). Ядро никогда не блокируется медленным GUI. (Поток `connections` в v1-allowlist НЕ входит — появится на этапе, реализующем статистику соединений; AUD-T7-07.)
- **Обрыв**: клиент переподключается с exponential backoff 0.5–8 с + jitter, выполняет новый handshake и re-subscribe; серверная сторона освобождает состояние сессии. В v1 нет resume-сессии (документированное ограничение; resume — возможное additive-расширение v1.x). GUI в это время работает offline (UI-SPECIFICATION §5: не зависать, синхронизация после восстановления).
- **Отказ ядра в service-режиме**: служба детектит по endpoint B, закрывает сессии A событием `core.unavailable`, запускает recovery по SYS-01; GUI показывает статус ядра отдельно от своих ошибок.

**Статус skeleton**: в v1 skeleton форсируются handshake-правило, correlation id (дубликаты in-flight → `InvalidParams`), `Cancel` → `Cancelled`, backpressure двух полос с `events.dropped` и освобождение состояния сессии при обрыве. Не форсируются: клиентские request-deadlines (15/120 с) и серверные execution-deadlines (требуют overlapped I/O; появятся вместе с async-клиентом), heartbeat-проверки и авто-reconnect с backoff (skeleton-клиент синхронный и однопоточный, переподключение — ручное через `connect`). Это ограничения skeleton, не контракта.

**Гарантии сериализации (проверка, срез 12-3c-ii)**: структура skeleton сериализует все мутационные пути — endpoint B: одна сессия воркера, одна in-flight команда канала (вторая при ожидающей → `RateLimited`), запись под `write_lock` (§4); endpoint A: per-session in-flight ограничен (`max_inflight`, дубликаты correlation id → `InvalidParams`), мутации конфигурации/профилей/правил атомарны внутри `ProfileStore` (generation-конфликт — параллельные мутации не интерливируются); служба: владение дочерним процессом однопоточное (ран-луп супервизора — единственный владелец; параллельного пути управления ребёнком нет). Дополнительных механизмов сериализации skeleton не требует.

## 7. Версионирование, handshake, матрица совместимости

- Контракт v1 версионируется независимо от версий ядра/клиента/службы (SPECIFICATION §8). Поддержка: клиент предлагает СПИСОК версий в `Hello` (`hello.contract_versions: [u8]`); сервер отвечает ОДНОЙ выбранной наивысшей общей версией — `HelloOk.contract_version: u8` (одно поле, НЕ список; AUD-T7-08).
- Пересечение пустое → `HelloReject { version_mismatch }`; GUI деградирует: offline-режим + сообщение «требуется обновление» (не падение, не скрытый fallback).
- Additive-изменения внутри v1 разрешены только как новые поля/методы/события с документированием в этом документе и в `STATUS.md`; семантическое изменение существующего поля = v2.
- Служба ↔ ядро: ядро в `core.register` передаёт свою контрактную версию; несовместимость → служба не запускает ядро дальше safe-цикла, фиксирует причину (ARCHITECTURE §8), GUI получает диагностику.

Матрица (правила, а не конкретные сборки):

| Пара | Правило |
|---|---|
| GUI ↔ служба/ядро | общая контрактная версия; capabilities-разность → GUI отключает недоступные контролы и показывает статус, не падая |
| CLI ↔ служба/ядро | то же; CLI сообщает версию контракта в выводе `--json` |
| Служба ↔ ядро | ядро должно поддерживать заявленную службу версию; иначе safe mode + диагностика |
| Внешний API (C) ↔ панели | отдельная версия external-контракта (этап 12); native v1 на него не влияет |

## 8. Вертикальный срез команд и событий (v1 skeleton)

Методы v1, привязанные к существующему `aeris-config` (ProfileStore) и lifecycle-заготовкам. Методы несуществующих модулей возвращают `ModuleUnavailable` (честный статус), а не имитируют работу.

### 8.1 Lifecycle

| Метод | Params | Result | Cap |
|---|---|---|---|
| `core.ping` | — | `{ time_utc }` | read |
| `status.get` | — | `{ core: {...}, modules: { vpn, dns, dpi, tun: state }, service: {...} }` | read |
| `core.shutdown` | `{ reason }` | ok | admin |
| `wg.status` | — | `{ legs: [{ name, local_ipv4, allowed_ips, transport, endpoint, tx_frames, rx_frames }] }` (срез 12-17-iii; БЕЗ секретов — адресация/объявление/счётчики) | read |

Примечание service-режима (срез 12-3b, уточнение 12-6a): воркер ядра (`aeris-core.exe
service`, endpoint B) отвечает на `status.get` честным снимком своего
владения: все модули `unavailable` до подключения рантайм-лупов,
`service.hosted: true`; блок `config` воркер НЕ отдаёт — wire-форма
статуса не менялась ни в 12-3b-ii, ни в 12-6a (служба хостит
`ProfileStore` и остаётся авторитетом конфигурации/generation).
Граница композиции уточнена в 12-6a (решение владельца (а)): служба
пушит снимок конфига воркеру по B (`core.config.sync` — §4), воркер
владеет применённым снимком ВНУТРИ (`RuntimeHost` ядра) — но в форму
`status.get` это не выводится (наблюдаемость без изменения контракта).
`core.ping`/`core.shutdown` — та же wire-форма, что
на endpoint A (единый источник форматирования времени).

`wg.status` (срез 12-17-iii) — 15-й метод контракта: снимок
состояния WG-ног (транспорт/счётчики TX-RX/эндпоинт — БЕЗ
ключей; редация структурна, WG-SEC-1). Маршрутизируется
A→B наравне с lifecycle-методами (состояние ног — владение
ядра). Шов рантайма (`RuntimeStatus::wg_legs`) беззначенно
пуст до живой проводки (срез 12-17-iv): честный ответ —
пустой список ног, никогда — выдуманное состояние.

Маршрутизация A→B (12-3b-ii, реализовано): служба хостит endpoint A
(`RunMode::Service`, DACL по умолчанию §2) и маршрутизирует
lifecycle-методы (§8.1) в ядро через endpoint B (шов `CoreForward`;
команды сериализованы, дедлайн пересылки 10 с — меньше клиентского
дедлайна §6; таймаут → `Timeout` без разрыва сессии — skeleton-
ограничение: `Cancel` по B пока нет). config/profile/rules
обслуживаются ЛОКАЛЬНО (служба хостит `ProfileStore` — скелетный
начальный снимок; реальная загрузка конфигов из файлов — поздний
этап, CONFIGURATION). Шлюзы capabilities проверяются ДО диспетча —
путь пересылки их не обходит (§1 п.4: ядро не получает команды без
нужной capabilities; admin — только elevated-идентичность §4).
Недоступность ядра (нет регистрации/обрыв сессии) — честная ошибка
канала (`Internal`/`Io`/`Timeout`), без ложного локального ответа.
Семантика `core.shutdown` в service-режиме: воркер отвечает `{}` и
завершается, супервизор перезапускает ядро согласно политике
(служба держит ядро живым — SYS-01); остановка самой службы —
SCM-цикл (STOP/PRESHUTDOWN), а не клиентский метод.

### 8.2 Конфигурация (связь с aeris-config)

| Метод | Params | Result | Cap |
|---|---|---|---|
| `config.test` | `{ yaml }` (inline UTF-8 YAML-строка; файловые пути в skeleton не принимаются) | `{ ok, report }` — структурный отчёт (как `aeris config test`), без исходных значений в ошибках | operator |
| `config.snapshot.get` | `{ generation? }` | read-only сводка активного снимка (профили, правила, generation) | read |
| `profile.list` | — | `{ profiles: [{ id, name, kind: local\|subscription, generation, selected }] }` | read |
| `profile.select` | `{ profile_id, expected_generation }` | `{ generation }` или `Conflict` | operator |
| `profile.refresh` | `{ profile_id, expected_generation }` | `{ generation }` (обновление кандидата с сохранением пользовательских правил; конфликт/ошибка оставляют рабочий снимок — CFG-03) | operator |
| `profile.rollback` | `{ profile_id, expected_generation }` | `{ generation }` | operator |
| `rules.user.list` | — | `{ rules: [{ id, text, enabled, order }] }` | read |
| `rules.user.add` | `{ rule, expected_generation }` | `{ generation }` | operator |
| `rules.user.update` | `{ rule_id, text?, enabled?, expected_generation }` | `{ generation }` | operator |
| `rules.user.move` | `{ rule_id, before_id?, expected_generation }` | `{ generation }` | operator |
| `rules.user.remove` | `{ rule_id, expected_generation }` | `{ generation }` | operator |

Семантика generation/конфликта наследует `ProfileStore` (aeris-config): устаревший `expected_generation` → `Conflict` с текущим generation в sanitized-детали; пользовательские правила переживают refresh; откат восстанавливает предыдущий снимок под новым generation.

### 8.3 Событийный поток

| Поток | Полоса | Частота | Payload |
|---|---|---|---|
| `status` | control | сразу при изменении | состояние ядра/модулей |
| `errors` | control | сразу | sanitized-ошибки компонентов |
| `config` | control | сразу при изменении снимка | `{ generation, changed: [...] }` |
| `traffic` | bulk | ~1 с | `{ up, down }` |
| `aggregates` | bulk | ~2 с | `{ cpu, ram, dns, dpi }` (заготовки → `ModuleUnavailable`-флаги внутри payload) |
| `events.dropped` | control | по событию | `{ drops: { <поток>: счётчик } }` — карта «поток → число отброшенных» (AUD-T7-09) |
| `core.unavailable` | control | по событию (отказ ядра в service-режиме, §6) | `{ reason }` |
| `session.reset` | control | по событию (пересчёт DACL при смене консольной сессии, §4) | `{ reason }` |

Подписка: `Subscribe/Unsubscribe` c correlation_id; сервер валидирует имена потоков по allowlist; неизвестный поток → `Result{error: NotFound}` (сессия жива).

Граница продюсеров skeleton (AUD-T7-07): потоки `status`/`errors`/`traffic`/`aggregates` ОБЪЯВЛЕНЫ в allowlist и принимаются подпиской, но продюсеры появятся вместе с реализующими их этапами 4-11 (§10): skeleton эмиттит `config`-события (D-61 broadcast), сессионные (`core.unavailable`, `session.reset`) и `events.dropped` (механизм drop-oldest реализован и тестирован — `lanes`; фактические bulk-события появятся вместе с продюсерами). Anонсированные изменения UI не получит до соответствующих этапов — это граница skeleton, не сбой контракта.

Сесси-уровневые события (`events.dropped`, `core.unavailable`, `session.reset`) — вне allowlist подписки: доставка безусловная всем **прошедшим handshake** сессиям (пре-handshake сессия не получает ни одного кадра — §5.1). `core.unavailable` (срез 12-3c-i, §6): служба детектит потерю регистрации ядра по endpoint B, рассылает событие всем handshake-сессиям и закрывает их — клиенты переподключаются и видят статус ядра отдельно от своих ошибок. `session.reset` (срез 12-3c-ii, §4): служба перевычислила DACL endpoint A при смене консольной сессии — те же доставка+закрытие; клиенты переподключаются уже против пересчитанного DACL. Пер-сессияный `seq` сохраняется (§3).

Доставка `config`-событий — **broadcast** (решение владельца D-61, 29.12.2026): событие «изменение снимка» уходит **всем** сессиям, подписанным на поток `config`, включая сессию-инициатора мутации. Счётчик `seq` — пер-сессияльный: каждая сессия нумерует получаемые события своим монотонным счётчиком (порядок внутри потока, §3, сохраняется). Per-сессияная доставка (только сессии-мутатору) — отвергнутая альтернатива: GUI-клиент (отдельная сессия) обязан видеть изменения, сделанные из других клиентов.

### 8.4 Mock-клиент

`aeris-ipc` поставляет `mock` — CLI-демо-клиент (`cargo run -p aeris-ipc --bin aeris-ipc-mock`): подключается, проходит handshake, вызывает vertical-slice методы, подписывается на события и печатает поток. Назначение: параллельная разработка GUI (клиент пока не имеет собственного IPC-клиента) и проверка контракта без WinUI. Mock-клиент — часть skeletal-поставки, не заглушка релиза: в релизе он не включается в дистрибутив.

## 9. Безопасность — сводка

- Pipe-каналы недоступны другим пользователям (DACL, раздел 4); «pipe недоступен другим пользователям» выполняется ОС.
- Секреты не передаются по A/B в v1 (локальные клиенты аутентифицируются идентичностью Windows); external token — DPAPI, не логируется.
- Allowlist методов; никаких произвольных команд/путей исполнения; `config.test` в skeleton принимает только inline YAML — файловые пути не принимаются вовсе (surface path validation отсутствует; появится с загрузкой конфигов из файлов).
- Ограничения размера/очередей/скорости против DoS со стороны локального клиента.
- Impersonation-проверки для admin-операций; kill switch и драйверы — только через службу с подтверждением (этапы 9/11).

## 10. Что остаётся за пределами v1 skeleton

- Endpoint C (Clash REST/WS, external JSON, token) — этап 12 (IPC-01/IPC-02 полностью).
- Служба `AerisSvc` как Windows service, endpoint B, recovery/safe mode — этап 12 (SYS-01). В skeleton реализуются: контракты, сервер/клиент pipes с DACL, пересчёт DACL при смене консольной сессии (срез 12-3c-ii, §4), вертикальный срез на in-memory ProfileStore, mock-клиент, тесты (loopback, ACL-отказ, обрыв, отмена, конкурентность, handshake версий, backpressure, пересчёт DACL).
- Реальные модули VPN/DNS/DPI/TUN — этапы 4–11; их методы в контракте возвращают честный `ModuleUnavailable` до реализации.

## English summary

- Trust boundaries: untrusted GUI/CLI (console user), privileged service `AerisSvc` (LocalSystem) as the single trusted front door in service mode; core `aeris-core.exe` reachable only via SYSTEM-only pipe B; standalone core hosts the same client contract with explicit "privileged features unavailable" reporting.
- Transport: message-mode Named Pipes, versioned names (`aeris.api.v1`, `aeris.core.v1`), 4 MiB frame cap, bounded accept queue. ACL enforced by the OS DACL: SYSTEM + Administrators + console-session user SID; re-derived on session change.
- Wire format: MessagePack envelopes (Hello/Invoke/Cancel/Subscribe/Ping vs HelloOk/HelloReject/Result/Event/Pong) with correlation ids, typed errors without secrets (redaction rules), strict enum/method allowlist, additive-only field evolution within v1. The service↔core control channel B adds the additive `Command`/`CommandResult` pair (slice 12-3b); endpoint-A sessions neither receive nor accept them.
- Reliability: client deadlines (15 s default), server execution deadlines, cancellation via correlation id, heartbeat, two event lanes (control immediate, bulk drop-oldest with dropped-counter), exponential-backoff reconnect without session resume in v1, graceful GUI degradation. Deadlines, heartbeat and automatic reconnect are contract design not enforced in the skeleton (see the skeleton status note in §6); cancellation and the two-lane backpressure are enforced.
- Versioning: independent contract versions, handshake negotiation, empty intersection → `version_mismatch` + offline degradation; GUI↔core↔service compatibility rules table; external Clash REST/WS JSON surface (loopback, token, remote off) is a separate stage-12 contract.
- v1 vertical slice: lifecycle (`core.ping`, `status.get`, `core.shutdown`), configuration bound to `aeris-config` ProfileStore (generation-conflict semantics, user rules preserved, rollback), event streams (`status`, `errors`, `config`, `traffic`, `aggregates`), unified sanitized error codes. In service mode (slice 12-3b) the service hosts endpoint A and routes the lifecycle methods to the core through endpoint B (serialized commands, bounded deadline, capability gates applied before forwarding — no bypass), while config/profile/rules are served locally by the service's ProfileStore; an unreachable core reports honest channel errors, never fabricated answers. Slice 12-3c-i adds the session-level `core.unavailable` event: losing the worker registration on endpoint B makes the service close every handshaked client session with that event (contract §6 — clients reconnect and see the core status separately from their own errors); a deterministic §7 version incompatibility halts the supervisor's safe cycle immediately instead of spending the restart budget, and the service lifecycle events (start/stop, core exit, restart, safe mode, core unavailable, version mismatch) go to the Windows Event Log under the `AerisSvc` source. Slice 12-3c-ii lands the console-session DACL watcher (§4): a stabilized change of the console-session SID makes the service re-derive endpoint A's DACL, close every handshaked session with the session-level `session.reset` event and recreate the pipe instances; the watcher polls the same WTS source as the initial DACL construction and applies a change only after it stabilizes across consecutive observations (a threshold against transient logoff/logon flaps). Slice 12-3c-iii pins the mechanism that actually APPLIES the new DACL: a named pipe carries ONE security descriptor per pipe name (the root object born under the first instance's SDDL, kept until the last instance handle closes), so recreation is coordinated by a quiescence barrier — an instance with the new SDDL is created only after every old handle has closed (the root dies with the last handle and the next creation rebuilds it); the client reconnect loop (§6) covers the window until the new DACL takes effect. Slice 12-6a lands the service→core config flow (owner decision (a)): after the worker registers on endpoint B and on every config generation change, the service pushes its current snapshot (`core.config.sync` — `{ generation, config }` answered with `{ applied_generation }`; a B-only method outside the `methods::ALL` allowlist, the same placement as `core.register`); the worker parses and structurally gates the document (fail-closed standalone, value-free diagnostics) and owns the applied snapshot inside its runtime host, while the `status.get` wire shape stays unchanged. The serialization guarantees of the skeleton structure (endpoint B: one worker session, one in-flight command; endpoint A: bounded per-session in-flight, atomic ProfileStore mutations; service: single-threaded child ownership) were verified and documented in §6.
- Delivery: `aeris-ipc` crate (server + client + mock), tests for loopback, ACL denial, disconnect, cancellation, concurrency, version handshake, backpressure. Real modules report honest `ModuleUnavailable` until their roadmap stages land.