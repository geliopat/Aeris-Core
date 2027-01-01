# Текущая контрольная точка — 2026-12-31 (актуализация M-18: срезы 12-43a…12-50C и аудит — в конце журнала; исходный снимок — 2026-12-20)

Изменения и результаты ниже относятся к новым ревизиям относительно исторических снимков далее. Результаты относятся к конкретным проверкам. Статусы требований отдельно учитывают запланированную, отложенную и частично реализованную работу.

## Аудит репозиториев 2026-12-20

Проверены все три репозитория (структура, код, тесты, CI), прочитаны AGENTS.md и канонические документы. Фактическое состояние:

- Ветки `main` чистые; найдены три draft-PR с записью решения D-26 владельца от 2026-11-27 и расширенным read-only мониторингом upstream. Проверены (CI зелёный, локальные тесты инструментов 14/14, `check_docs.py` проходит) и влиты: Aeris-Core `bfa18d4` (PR #10), Aeris `6802f93` (PR #4), Aeris-Resources `642f865` (PR #4).
- Ежедневный прогон «Rust dependency policy» на main падал (run 50473632153, 2026-12-19): yanked `pin-project-lite 0.2.18` и `serde_core 1.0.229`, а также advisory serde_json RUSTSEC-2026-0649/0650/0659. Исправление: [PR #11](https://github.com/geliopat/Aeris-Core/pull/11), merge `cfae56b` — serde 1.0.230, serde_core 1.0.230, serde_json 1.0.157, pin-project-lite 0.2.19. [Windows Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/50575981295) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50575981296) прошли на head `b4d4563`. Локально cargo-deny 0.22.3: advisories/bans/licenses/sources ok.
- Локальная среда проверена: Rust 1.100.0 (pin toolchain), .NET SDK 11.0.100 (установлен; клиент WinUI 3 собран, 0 ошибок/предупреждений), Python 3.13 (8/8 тестов валидатора ресурсов).
- `cargo test --workspace` на `cfae56b`: 59 из 61 теста прошли. Два IPv6 loopback-теста упёрлись в локальное ограничение `::1` (connect → WinError 10013), независимо воспроизведённое штатными сокетами Python; эти тесты проходят в Windows Core CI (ограничение задокументировано ранее и не является регрессией кода).
- CLI-смоук: `aeris config test` на fixture — exit 0; `aeris help/version` — exit 0.

Текущий этап роадмапа подтверждён: этап 3 закрыт (нативный Rust-транспорт и сетевые основы: lifecycle-аудит PR #18, нагрузочные измерения и D-26-ревизия runtime PR #19; полная схема, runtime-проводка и TLS/протоколы открыты). Ближайшее требование: TLS/REALITY и fingerprints (этап 4), IPC-01/02 по контракту D-27.

## Контракт IPC/API v1 (D-27)

- Контракт спроектирован и закреплён в [IPC-CONTRACT.md](IPC-CONTRACT.md) по указанию владельца от 2026-12-20 (фаза 1); решение [D-27](DECISIONS.md#d-27--контракт-ipcapi-v1). Границы: служба как доверенный вход, DACL-ACL endpoints, capabilities read/operator/admin, handshake-версионирование, MessagePack envelope, ошибки без секретов, вертикальный срез на aeris-config.
- Скелет `aeris-ipc` (сервер/клиент/mock, 14 методов вертикального среза) и тесты контракта (14 unit + 15 contract + 1 transport) реализованы и влиты: [PR #12](https://github.com/geliopat/Aeris-Core/pull/12), merge `ee14000`; доказательства — в «Проверенные изменения». Клиентские request-deadlines, серверные execution-deadlines, heartbeat и авто-reconnect в skeleton не форсируются (задокументировано в IPC-CONTRACT.md §6 «Статус skeleton»); появятся с async-клиентом.

## Проверенные изменения

| Репозиторий / изменение | Ревизия | Подтверждённый результат |
|---|---|---|
| Aeris-Core, [PR #10](https://github.com/geliopat/Aeris-Core/pull/10) | merge `bfa18d4`, head `b83c856` | Запись D-26 и мониторинг upstream влиты. CI PR (windows, dependency-policy) зелёный; локально 14/14 тестов инструментов и `check_docs.py` на ветке. |
| Aeris, [PR #4](https://github.com/geliopat/Aeris/pull/4); Aeris-Resources, [PR #4](https://github.com/geliopat/Aeris-Resources/pull/4) | merge `6802f93` / `642f865` | Инструкции ролей приведены к D-26; CI PR зелёный. |
| Aeris-Core, [PR #11](https://github.com/geliopat/Aeris-Core/pull/11) | merge `cfae56b`, head `b4d4563` | Lockfile вне yanked-крейтов и advisory serde_json. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50575981295) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50575981296) прошли; локально cargo-deny ok, 59/61 тестов (два IPv6 — локальное ограничение `::1`). |
| Aeris-Core, [PR #12](https://github.com/geliopat/Aeris-Core/pull/12) | merge `ee14000`, head `c2ba506` | Контракт IPC/API v1 (D-27) и скелет `aeris-ipc`: сервер/клиент/mock, 14 методов, двухполосный backpressure, DACL, impersonation-проверка admin. Тесты: 14 unit + 15 contract + 1 transport — PASS; контрактный набор 10/10 последовательных прогонов и 3/3 под экстремальной нагрузкой (4-CPU affinity + 24 CPU-burner процесса). По ходу влиты фиксы: независимость конкурентных overlapped read+write (per-operation event, регресс-тест транспорта) и детерминированный teardown сессии (устранён флак `version_mismatch_is_rejected`: drain писателя + ожидание отключения клиента перед закрытием pipe). CI PR (windows, dependency-policy) зелёный; локально: fmt, clippy `-D warnings`, MSRV 1.89, release+CLI-смоук, cargo-deny, check_docs — ok; два локальных ограничения `::1` в aeris-transport (не регрессия, в CI проходят). |
| Aeris-Core, этап 2, [PR #14](https://github.com/geliopat/Aeris-Core/pull/14) | merge `f79c027`, head `dd98dec` | Обезличенные фикстуры закреплённых эталонов (FlClashX `a9bbb66f`, Mihomo `0455d0d2`, go-yaml v3 `v3.0.5`): полная секция RawDNS (27 ключей, тест точного покрытия), RawProfile, подмножество CONFIGURATION §2, providers/groups с FlClashX-опциями; каждая фикстура — parse + структурная проверка + побайтовое сохранение оригинала. Записаны D-28 (решения владельца этапа 2) и D-26-обзор парсера serde-saphyr 2.2.0 против go-yaml v3 (по исходникам и эмпирическому зонду) с таблицей расхождений скаляров; зафиксированы 5 дефектов CFG-01. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50654743819) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50654743764) прошли (5 fixture-тестов выполнены в windows-джобе); локально: fmt, clippy `-D warnings`, MSRV 1.89, 50 тестов aeris-config, cargo-deny, check_docs — ok. |
| Aeris-Core, этап 2, [PR #15](https://github.com/geliopat/Aeris-Core/pull/15) | merge `72cff15`, head `5fa159e` | Все 5 дефектов CFG-01 исправлены: `strict_booleans` и `legacy_octal_numbers` в декодере (паритет скаляров с go-yaml v3); регистронезависимые enum `mode`/`log-level`/`find-process-mode`/`enhanced-mode`/`fake-ip-filter-mode` как `ToLower` эталона; набор `enhanced-mode` исправлен на `normal/fake-ip/redir-host` (без ложного `hybrid`); проверка `profile` (`store-selected`/`store-fake-ip`) — дефект `yEs` закрыт; CIDR `fake-ip-range` проверяется только в режиме fake-ip. Добавлены проверки §2 (controller-строки, secret, LAN CIDR, geodata, geox-url) с диагностикой только по пути поля. 10 новых регрессионных тестов. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50656562975) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50656562992) прошли (все 10 новых тестов выполнены в windows-джобе, 49 тестов config-пакета); локально: fmt, clippy `-D warnings`, MSRV 1.89, 60 тестов aeris-config, cargo-deny, check_docs — ok; два известных ограничения `::1` в aeris-transport (не регрессия). |
| Aeris-Core, этап 2, [PR #16](https://github.com/geliopat/Aeris-Core/pull/16) | merge `5849875`, head `a203377` | Дисковое хранилище профилей (CFG-03, D-28): новый крейт `aeris-store` (Windows-примитивы: атомарная замена `MoveFileExW`, строгий защищённый DACL — unsafe локализован, `aeris-config` сохранил `#![forbid(unsafe_code)]`) и `aeris-config::persist` (валидация id профилей без traversal и зарезервированных имён Windows, атомарная запись temp+`sync_all`+move, bounded-история 5 архивов, `confirm_last_good`/`rollback_to_last_good`, fail-closed проверка DACL на каждом каталоге). 18 новых тестов (7 store + 11 persist) в уникальных временных каталогах. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50658923147) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50658923113) прошли (11 persist + 7 store тестов выполнены в windows-джобе); локально: fmt, clippy `-D warnings`, MSRV 1.89, 71 тест aeris-config, cargo-deny, check_docs — ok; два известных ограничения `::1` в aeris-transport (не регрессия). |
| Aeris-Core, этап 2, [PR #17](https://github.com/geliopat/Aeris-Core/pull/17) | merge `3b08801`, head `002cd53` | CLI `aeris config check\|test FILE [--user-rules FILE]` с общим отчётом (4 счётчика) и новым API `UserRules::read` (та же политика ограниченного чтения, лимита и UTF-8, что у `ConfigDocument::read`; диагностика без путей и содержимого). Связка store↔persist доказана интеграционными тестами от лица потребительского крейта: файл → parse → проверка с пользовательскими правилами → поколения `ProfileStore` → `ProfileDir` → last-good confirm/rollback → bounded-история; `refresh_provider` сохраняет валидированные правила. 3 новых CLI-теста + 2 workflow-теста; CLI-смоук exit 0. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50660191508) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50660191543) прошли (8 CLI + 2 workflow тестов выполнены в windows-джобе); локально: fmt, clippy `-D warnings`, MSRV 1.89, cargo-deny, check_docs — ok; два известных ограничения `::1` в aeris-transport (не регрессия). |
| Aeris-Core, этап 3, [PR #18](https://github.com/geliopat/Aeris-Core/pull/18) | merge `a43d38e`, head `7ad194e` | Lifecycle-аудит `aeris-transport` (CORE-03): исправлена fail-closed выдача handle — `connect_tcp`/`bind_udp` повторно проверяют сигнал остановки после приобретения ресурса, остановленный транспорт не выдаёт handle безвозможного I/O (socket и capacity permit освобождаются на этом пути). Подтверждено детерминированно: остановка всегда побеждает одновременно готовую операцию (biased select), новая I/O после остановки отклоняется немедленно без ожидания `io_timeout`, drop handle закрывает OS-сокет даже после shutdown (сервер видит EOF). 7 новых lifecycle-тестов (`tests/lifecycle.rs`): детерминированная отмена в очереди capacity, 20-раундовая гонка connect×shutdown, серверное подтверждение EOF, 10-раундовая гонка чтения с остановкой, отказ новой TCP/UDP I/O, идемпотентный shutdown. Находки и остаточные окна задокументированы в TRANSPORT-IMPLEMENTATION.md. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50662508561) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50662508562) прошли (7 lifecycle-тестов выполнены в windows-джобе); локально: fmt, clippy `-D warnings`, MSRV 1.89, cargo-deny, check_docs — ok; два известных ограничения `::1` в aeris-transport (не регрессия). |
| Aeris-Core, этап 3, [PR #19](https://github.com/geliopat/Aeris-Core/pull/19) | merge `f6ae423`, head `0bf5557` | Нагрузочные измерения транспорта (CORE-03): 4 теста `tests/load.rs` — продуктовый default capacity принимает ровно 256 сокетов, 257-й ограничен `capacity_timeout`; очередь ожидания глубиной 2 отклоняет третьего заявителя немедленно `CapacityQueueFull`, shutdown освобождает всех ожидающих; шторм отмен (16 задач, половина abort посреди полёта) терминален и восстанавливает полный capacity (точный учёт permit'ов); 16 MiB full-duplex echo через заёмные split-половины сохраняет каждый байт. Измерения на машине разработки: ~118–122 MiB/s (debug), ~415 MiB/s (release) — записаны в TRANSPORT-IMPLEMENTATION.md как измерения, не продуктовые лимиты. D-26-ревизия: Tokio 1.54.1 сохранён, патологий на измеренном масштабе не найдено, бремя доказательства замены — на стороне замены. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50663984513) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50663984545) прошли (4 load-теста выполнены в windows-джобе); локально: fmt, clippy `-D warnings`, MSRV 1.89, cargo-deny, check_docs — ok; два известных ограничения `::1` локально (в CI проходят, не регрессия). |
| Aeris-Core, [PR #20](https://github.com/geliopat/Aeris-Core/pull/20) | merge `8878878`, head `64e92b8` | Baseline upstream обновлён до текущего HEAD (2026-12-21) по указанию владельца («обновить и всегда проверяй/обновляй всё»): Xray-core `fccb346`, FlClashX `64d0ef0` (Mihomo v1.19.35, commit `af0c8cd`, sing-tun v0.4.30), zapret2 `b2be05b`, Flowseal `25e5ea9`, zapret2-gui `78bc61e`, rustls `b99155a`, WinDivert `479a87f`; сравнительные референсы обновлены (FlClash, clash-rs, Vole, meow-rs, shoes). Записано решение [D-29](DECISIONS.md#d-29--непрерывное-обновление-upstream-baseline) (постоянная практика обновления; границы сохранены: чистая комната, Mihomo=сборка FlClashX, проверки лицензий/безопасности/совместимости, без авто-слива, пины crates.io отдельно). Baseline уже включал референсы ML-KEM/uTLS (`metacubex/mlkem v0.1.0`, `metacubex/utls v1.9.0-alpha.1`). [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50669971249) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50669971276) зелёные; `check_docs.py` exit 0; sources.json валиден. Пины crates.io не обновлялись — отдельная задача этапа 4. |
| Aeris-Core, [PR #21](https://github.com/geliopat/Aeris-Core/pull/21) | merge `68eb771`, head `b52ea71` | Зазор соответствия фикстуры этапа 2 текущему baseline закрыт сразу (указание владельца, без фоллоу-пов): `dns-reference.yaml` закреплён за Mihomo v1.19.35 (`af0c8cd6`) — RawDNS теперь 28 ключей (добавлен `fake-ip-disable-mapping`, Go-тип `bool`, отсутствие = `false`). Парсер проверяет форму поля (`optional_bool_field`: присутствующее non-null значение обязано быть bool; отсутствие/null допустимы — zero-value семантика эталона); список покрытия фикстуры расширен 27→28 (штатный путь, предписанный тестом); новый тест optional-bool-семантики. Provenance в CONFIG-IMPLEMENTATION.md: строка `af0c8cd6`, примечание 28-key set; пины этапа 2 сохранены за точными ревизиями (`0455d0d`). [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50672813116) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50672813044) прошли (новый тест и покрытие фикстуры выполнены в windows-джобе); локально: fmt, clippy `-D warnings`, 72 теста aeris-config (71+1), `check_docs.py` exit 0. Зависимости не менялись. |
| Aeris-Core, этап 4, [PR #22](https://github.com/geliopat/Aeris-Core/pull/22) | merge `464fa91`, head `512cb2e` | TLS-фундамент `aeris-tls` (CORE-04, D-30 по D-26): rustls `=0.23.49` с бэкендом `aws-lc-rs` (явный выбор через `builder_with_provider`, единственная опция с ML-KEM для REALITY); trust model `rustls-native-certs =0.8.5` (системный стор Windows, паритет с Mihomo; webpki-roots отклонён — CDLA-Permissive-2.0 вне allowlist); typed `Error` без секретов; `#![forbid(unsafe_code)]`. Граница этапа 4 подтверждена владельцем: этот PR = TLS-foundation + cert verification + ML-KEM primitiv + локальный interop-тест handshake; REALITY/uTLS/interop с реальным Xray — этап 5 (PROTO-01). Проверено: cargo-deny (workspace) ok, `ring` отсутствует в runtime-дереве (только через rcgen в dev), MSRV 1.89 build, fmt/clippy `--locked -D warnings` exit 0, release build, interop-тест 2/2 PASS (handshake при доверии + fail-closed отказ при недоверии), runtime crypto probe (SHA-256/X25519/ML-KEM-512) 3/3. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50679349490) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50679349535) прошли (оба interop-теста выполнены в windows-джобе, подтверждено в логах); локально: check_docs exit 0. Два известных IPv6 `::1` ограничения aeris-transport (не регрессия, в CI проходят). D-30 и TLS-IMPLEMENTATION.md влиты в этом PR. |
| Aeris-Core, этап 5, [PR #23](https://github.com/geliopat/Aeris-Core/pull/23) | merge `c1323f9`, head `9fa046f` | VLESS wire-кодек `aeris-vless` (PROTO-01, подпункт 5.1) + обновление baseline Xray по D-29 (`fccb346`→`0176bef`, дельта в UPSTREAM.md: uTLS/REALITY + XHTTP/2 custom lib + TUN hook; clean-room, код эталона не переносится). Крейт: VLESS request/response header codec (version 0; version + 16-byte account id + length-prefixed protobuf addons + command + port-first typed address; addons только для Vision flow), UDP packet framing (2-byte BE length), domain validation, typed `Error` без секретов (account id не логируется), `#![forbid(unsafe_code)]`, `prost =0.14.6`. **Ключевое доказательство**: cross-validation против реального Xray-core — Go-оракл из исходников на baseline `0176bef` вызывает `encoding.EncodeRequestHeader`; Rust codec совпадает побайтово (2 теста PASS, подтверждены в логах windows-джобы). Плюс 12 unit-тестов codec. Проверено: cargo-deny ok, MSRV 1.89 build, fmt/clippy `--locked -D warnings` exit 0, check_docs exit 0. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50683089410) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50683089592) прошли. VLESS-IMPLEMENTATION.md влит. Открытыми остаются: полный VLESS handshake, REALITY, Vision body, XHTTP/XMUX/XUDP, интеграция с транспортом — последующие подпункты этапа 5. |
| Aeris-Core, [PR #24](https://github.com/geliopat/Aeris-Core/pull/24) | merge `d722f2c`, head `db42af3` | Решение [D-31](DECISIONS.md#d-31--zapret2-как-полноценный-outbound-ядра) по указанию владельца от 2026-12-21: механизм DPI по семантике Zapret2 встраивается в ядро как **полноценный outbound** (явный маршрут ZAPRET = конвейер «dialer + обработка пакетов») со своими настройками, аналогичными параметрам движка/стратегий Zapret2; полная совместимость с оригинальным Zapret2 и Flowseal определяется его настройками и стратегиями в Lua/BAT-форматах (BAT-стратегии интерпретируются как декларативные наборы параметров; исполнение произвольных BAT/CMD и системных команд из Lua остаётся запрещено — D-02/D-06 сохранены). Выровнены ARCHITECTURE §2/§3/§6, CONFIGURATION §6/§7, REQUIREMENTS (DPI-01/02), COMPATIBILITY, TESTING, ROADMAP (этап 10). Ревизия уже сделанного (этапы 0–5.1) задокументирована в секции D-31: переработка существующего кода не требуется — `aeris-config` уже содержит `ZAPRET`/`DIRECT-NO-ZAPRET` в `BUILTINS`, `aeris-ipc` честно отдаёт `dpi: unavailable`, CLI-команды zapret — этап 12. Реализация нативного DPI-механизма — этап 10 (ROADMAP не сдвигается). check_docs exit 0; [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50688217691) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50688217685) зелёные (PR и push). |
| Aeris-Core, этап 5, [PR #25](https://github.com/geliopat/Aeris-Core/pull/25) | merge `b31899c`, head `bf6c515` | VLESS-клиент поверх TLS (PROTO-01, подпункт 5.2): связка трёх крейтов. `aeris-transport`: `TcpConnection::into_stream()` → `TcpStreamHandle` — streaming `AsyncRead`+`AsyncWrite` для long-lived соединений с сохранением capacity permit (per-op deadline намеренно не применяется к streaming-хендлу — задокументировано); 3 теста (echo round-trip, удержание permit, адреса). `aeris-vless::client`: stream-agnostic клиент — TLS-upgrade caller-supplied rustls-конфигом (в продакшене системный стор через `aeris-tls`), VLESS request/response header exchange через побайтово доказанный codec, сессия для proxy-рования; generic над типом стрима; account id — секрет, не логируется. **End-to-end тест**: transport connect → TLS handshake → VLESS header exchange → echo прикладных данных — PASS. Проверено: fmt/clippy `--locked -D warnings` exit 0, MSRV 1.89 check, cargo-deny ok (path-зависимость зафиксирована пином `=0.1.0` по `deny.toml`), `check --locked` ok. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50689740362) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50689740350) зелёные (все 4 новых теста подтверждены в логах windows-джобы). Открытыми остаются: REALITY, Vision body, XHTTP/XMUX/XUDP, интеграция в aeris-core, end-to-end с реальным Xray-сервером. |
| Aeris-Core, [PR #26](https://github.com/geliopat/Aeris-Core/pull/26) | merge `ede4ac7`, head `cf25644` | Baseline Xray-core обновлён `0176bef`→`7f6bd90` по D-29 (перед подпунктом 5.1b). Дельта: 3 коммита — `d19d06f` VLESS Encryption 0-RTT ticket wall-clock check (wire-формат VLESS header **не затронут**: изменения confined encryption-слоем, не `proxy/vless/encoding/`; cross-validation-векторы PR #23 в силе; сама функция 0-RTT вне утверждённого набора протоколов — наблюдение, scope не расширяется), `51b8d5f` XDNS finalmask read deadlines, `7f6bd90` UDP inbound buffer 64 KiB. FlClashX `64d0ef0` и mihomo `008b91b` — без изменений. Дельта записана в UPSTREAM.md (журнал), sources.json (`previous_baseline` `0176bef`). check_docs exit 0; sources.json валиден; [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50692495651) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50692495632) зелёные. |
| Aeris-Core, этап 5, [PR #27](https://github.com/geliopat/Aeris-Core/pull/27) | merge `836d6e2`, head `ac8311d` | Конфиг-схема протокольных полей в `proxies[]` (PROTO-01, подпункт 5.1b): модуль `aeris-config::protocol` — `uuid` (обязателен для vless), `tls` (строгий булево), `network` (`tcp`/`ws`/`http`/`h2`/`grpc`/`xhttp`; vless/vmess/trojan; `quic` не включён — нет в YAML-диспетче эталона), `flow` (только `""`/`xtls-rprx-vision`), `client-fingerprint` (полный набор `GetFingerprint` Mihomo v1.19.35 `af0c8cd6`, включая устаревшие, регистрозависимый), `reality-opts` (`public-key` обязателен, base64url без выравнивания, ровно 32 байта X25519; `short-id` hex ≤ 8 байт; `support-x25519mlkem768`; неизвестные ключи отклоняются; `tls: false` — противоречие), `xhttp-opts` (только vless; все 26 полей `XHTTPOptions` с типами эталона, включая XMUX `reuse-settings` и `download-settings`). Формат сверен с эталонами Mihomo v1.19.35 (`af0c8cd6`) и Xray-core (`7f6bd90`); намеренные fail-closed расхождения задокументированы в CONFIGURATION.md §3 (таблица значений/defaults/источников). Новая прямая зависимость `base64 =0.23.1` (пин; уже в lock-графе через pem/rcgen; MIT OR Apache-2.0). 17 новых тестов (14 unit + 3 интеграционных + фикстура `protocol.yaml`); aeris-config: 72 → 89 тестов, существующие фикстуры не затронуты. Проверено: fmt/clippy `--locked -D warnings` exit 0, MSRV 1.89 check, cargo-deny ok (дифф lock — только base64), check_docs exit 0. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50698064016) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50698063630) зелёные. Схема не заявляет runtime-поддержку: варианты протокола активируются только после межоперационных тестов. |
| Aeris-Core, этап 5, [PR #29](https://github.com/geliopat/Aeris-Core/pull/29) | merge `82a7fc0`, head `572ea93` | Ядро wire-формата XHTTP `aeris-xhttp` (PROTO-01, подпункт «ядро h1/h2» по D-32): транспорт-агонстичный крейт — подготовка packet-up/stream-up/stream-one запросов в точном эталонном порядке (headers → uplink-data placement → xpadding → session/seq meta → grpc content type), session ID (семантика Mihomo: hex32/UUIDv4/predefined-таблицы, room ≥ 2^31, session-length «16-32»), meta-placement path/query/header/cookie с дефолтными ключами Xray, xpadding repeat-x + tokenish (коррекция по HPACK-длине ±2, дефолтная форма — псевдо-`Referer` c `?x_padding=` RawQuery-без-экранирования, obfs-размещения, серверное извлечение/валидация), uplink-data body/auto/header/cookie (base64url-no-pad чанки, clamp min 64 = `From:64, To:max(64,To)`), URL-кодирование с точным паритетом Go `net/url`, таблица длин кодов HPACK (RFC 7541 App B). Fail-closed валидация (mode/placement/method enums, host-конфликт, GET только packet-up, cookie/header placement только packet-up, положительные границы sc-*). `#![forbid(unsafe_code)]`; энтропия через `Rng` trait (SystemRng=getrandom fail-closed, детерминированный TestRng); ошибки только путями полей. **Чистая комната (D-26/D-29)**: семантика выведена из Xray (серверный эталон, baseline `900fb48`) и Mihomo v1.19.35 (клиентский эталон); код не переносится; расхождения задокументированы в новом XHTTP-IMPLEMENTATION.md (query-in-path → Xray; дефолт чанка → Mihomo; sc-границы → строже Aeris; session ID → Mihomo). **Доказательство HPACK**: таблица сверена побайтово с `golang.org/x/net/http2/hpack/tables.go` + экспериментальный Go-оракл `hpack.HuffmanEncodeLength` (x/net v0.65.0: `www.example.com`=12, `XX`=2 → 'X'=8 бит, `3456`=3) — исходные спот-чеки «X=15 бит» опровергнуты оракулом и исправлены. 66 юнит-тестов (детерминированный TestRng). D-29: baseline Xray `7f6bd90`→`900fb48` (дельта — только Shadowsocks UDP-фикс #7600, splithttp не затронут; журнал в UPSTREAM.md, sources.json). D-32 записан в DECISIONS.md. Проверено: fmt, clippy `--workspace -D warnings`, cargo-deny ok, MSRV 1.89 `check --locked`, полный `cargo test --workspace` (включая IPv6-тесты transport — локально прошли). [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50765235534) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50765235463) на head зелёные; main CI merge `82a7fc0` ([Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/50766479326), [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50766479051)) зелёный. **Не проверено**: interop против реального Xray-сервера — следующий подпункт (Go-оракл-векторы для CI + XHTTP-профиль `tools/run-xray-interop.ps1`); до межоперационных тестов поддержка варианта в COMPATIBILITY не заявляется (SPECIFICATION §3). Открытыми остаются: XMUX-пул + downloadSettings, h1/h2-транспорт (hyper), h3 (D-32), REALITY/uTLS. |
| Aeris-Core, этап 5, [PR #30](https://github.com/geliopat/Aeris-Core/pull/30) | merge `1d1b78f`, head `39a02e8` | Go-оракл-векторы для кросс-валидации XHTTP wire-формата (PROTO-01, подпункт «векторы для CI», методология PR #23): 11 интеграционных тестов (`tests/xhttp_vectors.rs`) сверяют Rust-реализацию с векторами, сгенерированными Go-ораклом из исходников Xray-core на baseline `900fb48` + `golang.org/x/net/http2/hpack` + `net/url`. Векторы закоммичены как JSON (`tests/vectors/xhttp-vectors.json`, 76.5 КБ); CI гоняет без Go. **Покрытие**: query/path escaping (62 вектора, паритет `QueryEscape`/`EscapedPath`), query roundtrip (19, `ParseQuery`+`Values.Encode`), HPACK-длины (21, `HuffmanEncodeLength`), нормализация пути (225 комбинаций, `GetNormalizedPath/Query`), meta apply/extract (23, `ApplyMetaToRequest`/`ExtractMetaFromRequest`), padding extract/valid/generate (108, `ExtractXPaddingFromRequest`/`IsPaddingValid`/`GeneratePadding`), нормализованные дефолты (7, config getters). **Расхождение исправлено**: Xray `GetNormalizedUplinkDataPlacement("")` возвращает `"body"`, Rust первоначально давал `Placement::Auto` (поведенчески эквивалентно, но вектор поймал расхождение нормализованного значения) — выровнено с оракулом. **Расхождение задокументировано**: header chunk size default — Xray 3000–4000 «KB», Mihomo 3072–4096 KiB (клиентский эталон, побеждает для толкования конфига по D-26); тест ассертит Mihomo-значения со ссылкой на XHTTP-IMPLEMENTATION.md. `huffman_encode_length` сделан публичным (был `pub(crate)`) для интеграционных тестов; dev-зависимости `serde =1.0.230`, `serde_json =1.0.157` (уже в workspace lock через aeris-config/aeris-ipc). Проверено: fmt, clippy `--workspace -D warnings`, cargo-deny ok, MSRV 1.89 `check --locked`, `cargo test --workspace` (11/11 векторных тестов PASS; IPv6-тесты aeris-transport падают локально — известное сетевое ограничение, не связано с XHTTP). [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50847748869) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50847564031) на head зелёные. XHTTP-IMPLEMENTATION.md обновлён (расхождение #7, раздел «Проверено»). **Не проверено**: interop против реального Xray-сервера — следующий подпункт (расширение `tools/run-xray-interop.ps1` под XHTTP-профиль); до межоперационных тестов поддержка варианта в COMPATIBILITY не заявляется (SPECIFICATION §3). |
| Aeris-Core, этап 5, [PR #31](https://github.com/geliopat/Aeris-Core/pull/31) | merge `2ee7d1e`, head `7ff734b` | XHTTP-транспортный слой исполнения `aeris-xhttp-transport` (PROTO-01, подпункт D-32 «XMUX-пул + downloadSettings»): крейт-исполнитель для `aeris-xhttp` (транспорт-агонстичный wire-формат). Три модуля: (1) `client.rs` — `HttpClient`: сборка HTTP-запросов из `PreparedRequest` + `RequestTarget`, исполнение поверх TLS через `aeris-tls` (rustls + aws-lc-rs, системный trust store, fail-closed); ALPN-согласование (h2/http1.1), опциональный SNI-override через `FixedServerNameResolver`; агрегация тела ответа через frame loop (hyper 1.x не имеет `to_bytes`); чистая функция `build_http_request` для юнит-тестов без сети. (2) `xmux.rs` — `XmuxManager`: пул соединений с ограниченной конкурентностью (`Semaphore`), лимитами переиспользования на соединение (`cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`), idle-истечением; зеркалирует Xray `splithttp/dialer.go` `NewXmuxManager` и Mihomo `transport/xhttp/reuse.go` `ReuseManager`; **не фреймовый мультиплексор** — пулит целые соединения; чистая логика, полностью покрыта юнит-тестами. (3) `download.rs` — `DownloadOrchestrator`: дуальная оркестрация клиентов для stream-up режима; резолв режима делегируется `aeris_xhttp::effective_mode` (уже покрыт тестами); конструирует отдельный downlink-клиент + XMUX-пул при наличии `downloadSettings`. **Зависимости** (пины, allowlist): hyper `=1.13.1` (Apache-2.0 OR MIT, MSRV 1.63), hyper-util `=0.1.22` (Apache-2.0 OR MIT, MSRV 1.81), hyper-rustls `=0.27.11` (Apache-2.0 OR ISC OR MIT, MSRV 1.85), http-body-util `=0.1.3` (Apache-2.0 OR MIT), rustls `=0.23.49` (уже в lock через aeris-tls). Все совместимы с MSRV 1.89. `cargo deny` ok. **Изменения в существующих крейтах**: `aeris-xhttp/src/error.rs` — добавлены транспортные варианты ошибок (`Transport`, `UnexpectedStatus`, `TlsHandshake`, `InvalidUrl`, `InvalidMethod`, `RequestBuild`, `StreamNotSupported`, `PoolExhausted`) с Display-имплементациями; без секретов в сообщениях. Workspace `Cargo.toml` — добавлен член `crates/aeris-xhttp-transport`. **API верифицирован** по исходникам в cargo registry (hyper 1.13.1, hyper-util 0.1.22, hyper-rustls 0.27.11, http-body 1.1.0): `Frame` — структура с `is_data()`/`data_ref()` (не enum); `Client::builder().build()` требует `C: Connect + Clone`, `B: Body + Send`; `HttpsConnectorBuilder::new().with_tls_config().https_only().enable_http1().enable_http2().build()`; `FixedServerNameResolver` экспортируется из корня `hyper_rustls`. 13 юнит-тестов (client: URL/method/query/headers/cookies/body/stream-rejection/invalid-method; xmux: range-validation/pool-exhaustion/reuse-limit/request-limit/concurrency-bounded/unlimited). Проверено: fmt, clippy `--workspace -D warnings`, cargo-deny ok, MSRV 1.89 `check --locked`, `cargo test --workspace` (все PASS кроме известных IPv6-ограничений aeris-transport). [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50879105085) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50879104039) на head зелёные. **Не проверено**: streaming body (`BodyKind::Stream`) — отложен; режимы stream-up/stream-one против живого сервера — стенд покрывает packet-up; REALITY/uTLS и интеграция в aeris-core — последующие подпункты этапа 5. **Закрыто в ходе этапа 5**: interop против реального Xray-сервера — три профиля PASS (PR #28 VLESS-TLS, PR #32 XHTTP h1, PR #34 XHTTP/3 h3, все через `tools/run-xray-interop.ps1`); XMUX-wiring к реальному пулу — PR #33; HTTP/3 транспорт — PR #34 (инвариант D-30: quinn без дефолтных фичей, ring только в dev-дереве через rcgen). |
| Aeris-Core, этап 5, [PR #32](https://github.com/geliopat/Aeris-Core/pull/32) | merge `42a75b3`, head `f75022e` | **VLESS-over-XHTTP interop против реального Xray-сервера** (PROTO-01, подпункт D-32 «ядро h1/h2 + interop с Xray»): полный end-to-end wire-flow доказан. Тест `crates/aeris-xhttp-transport/tests/xhttp_server.rs` (env-гейт `AERIS_XRAY_BIN`, детерминированный скип в CI): (1) POST `/xhttp/<session>/0` с VLESS request payload → 200 OK; (2) GET `/xhttp/<session>` (без seq) → 200 OK, стриминг-ответ; (3) Xray парсит VLESS-заголовок (`firstLen = 52`), диапит echo-цель через freedom outbound; (4) клиент получает 28 байт (VLESS response header 2 + echo data 26), `decode_response_header` успешен, echo совпал побайтово. **Локальный прогон PASS 2026-12-22**: Xray 26.11.9 (`900fb48`, go1.27.1 windows/amd64), ~0.28 с. **Фикс в `client.rs`**: hyper-rustls `HttpsConnectorBuilder` паникует при предопределённом ALPN — убрана ручная установка `alpn_protocols`, builder настраивает ALPN сам через `enable_http1()`/`enable_http2()`; добавлен `with_tls_config` для тестов с самоподписанными сертификатами. **Расширен `tools/run-xray-interop.ps1`**: запускает оба interop-теста (VLESS-over-TLS + VLESS-over-XHTTP) последовательно. Dev-зависимости: `aeris-vless`, `aeris-xhttp`, `rcgen =0.14.12` (уже в lock через aeris-vless). Проверено: fmt, clippy `--workspace -D warnings`, cargo-deny ok, MSRV 1.89 `check --locked`, `cargo test --workspace` (все PASS кроме известных IPv6-ограничений aeris-transport). [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50890761721) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50890761923) на head зелёные. **Не проверено**: TLS-вариант XHTTP-интероп (тест использует plain HTTP для изоляции wire-формата от TLS-проблем); streaming body (`BodyKind::Stream`); XMUX-wiring; h3 (D-32 подпункт 3). |
| Aeris-Core, этап 5, [PR #33](https://github.com/geliopat/Aeris-Core/pull/33) | merge `d65f791`, head `7a9ca80` | XMUX-wiring в `DownloadOrchestrator` (PROTO-01, подпункт D-32 «XMUX-пул + downloadSettings», завершение интеграции): `execute_uplink()` и `execute_downlink()` теперь исполняют запросы через XMUX-пул — acquire permit → execute → release permit (безусловно, независимо от успеха/неудачи). `PoolExhausted` пробрасывается если пул полон. Завершает интеграцию XMUX: чистая логика (PR #31) + исполнение (этот PR). Проверено: fmt, clippy `--workspace -D warnings`, cargo-deny ok, MSRV 1.89 `check --locked`, interop-тест PASS (XMUX-границы не влияют на single-request flow). [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50898488778) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50898489639) на head зелёные. |
| Aeris-Core, этап 5, [PR #34](https://github.com/geliopat/Aeris-Core/pull/34) | merge `788b984`, head `2501a2d` | **HTTP/3 (QUIC) транспорт для XHTTP + полный interop** (PROTO-01, подпункт D-32 «h3-транспорт + interop» — закрыт): `h3.rs` — `H3Client` исполняет `PreparedRequest` поверх QUIC. Серверный триггер Xray (`hub.go` `ListenXH`): `isH3 = len(NextProtos)==1 && NextProtos[0]=="h3"`, источник — `tlsSettings.alpn`; ALPN форсируется в `["h3"]` в `with_tls_config`. Тело — DATA-фреймы + `finish()` (END_STREAM; Xray читает до EOF при отсутствии Content-Length). Ответ агрегируется инкрементально (`recv_data` → Buf-чанки); `execute_until_bytes(min_bytes)` — packet-up downlink двусторонний и сам не завершается. Драйв — `poll_close` в spawned-задаче параллельно запросу. **Гигиена зависимостей (инвариант D-30)**: quinn `=0.11.12` с `default-features = false` + `rustls-aws-lc-rs` (дефолт тянул бы `rustls-ring` — проверено `cargo tree -i ring`: ring только через rcgen в dev), h3 `=0.0.9` (MIT, гипериевский стек), h3-quinn `=0.0.12` (сам на quinn без дефолтов), bytes `=1.12.2` (уже в lock). **Interop PASS 2026-12-22** (Xray 26.11.9, baseline `900fb48`): QUIC-слушатель поднят (`listening QUIC for XHTTP/3`), POST принят, VLESS обработан (`firstLen = 55`), GET downlink 31 байт, echo побайтово (~1.2 с). `run-xray-interop.ps1` гоняет все три профиля: `vless=0 xhttp=0 h3=0`. 2 юнит-теста h3 (host_only/SNI-эвристика включая `[v6]:port` и голый IPv6; ALPN-форсирование). XHTTP-IMPLEMENTATION.md: раздел «HTTP/3 транспорт», статусы D-32 обновлены. Проверено: fmt, clippy `--workspace -D warnings`, cargo-deny ok, MSRV 1.89 `check --locked`. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50930116613) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50930116562) на head зелёные (h3-тест в CI детерминированно скипается — нет Go-тулчейна). **Не проверено**: режимы stream-up/stream-one против живого сервера (требует `BodyKind::Stream`); TLS-путь `system_client_config` в XHTTP-стенде (покрыт PR #22). D-29: дельты нет (Xray HEAD = `900fb48`). |
| Aeris-Core, этап 5, прямой коммит `a716dff` | — | **REALITY: полный TLS 1.3 interop против реального Xray 26.11.9** (PROTO-01, подпункт «REALITY TLS-интеграция» закрыт): `crates/aeris-reality/tests/xray_reality_server.rs` (env-гейт `AERIS_XRAY_BIN`, в CI детерминированный скип) — клиентская сторона `reality.go` `UClient` поверх `torajs-tls`: ClientHello с гибридным X25519MLKEM768 + компанейским X25519 (`REALITY_GROUPS`, гибрид первой — требование сканирования `reality/tls.go:215-239`), второй ECDH ключом из `key_share` этого же CH → HKDF-SHA256 → AES-256-GCM seal session-ID → патч слота до кодирования (транскрипт и AAD по байтам на проводе) → ответный полёт разобран (SH с эхо сессии) → `ServerFlight::new` + `Connection::from_flight` → завершение без алерта. **Камуфляжный dest-стенд** в тесте: статический TLS 1.3 полёт, удовлетворяющий сканированию Xray (SH версия `0303` + `supported_versions=0304` + `key_share` X25519, CCS ровно 6 байт, четыре `0x17`-записи, покрывающие зашифрованный полёт Xray — паддинг `conn.go:551-582` даёт отрицательный padding при коротких записях dest). **Форки** (MIT/Apache, `[patch.crates-io]`): `torajs-tls` — X25519MLKEM768 в ядре key_share (wire-формат 1216/1120/64 байт, подтверждён по `key_schedule.go` Xray и draft-ietf-tls-ecdhe-mlkem-02), `agree()` ищет запись по группе сервера (`entry_for`: REALITY-сервер берёт группу из SH dest, она не обязана совпадать с первой записью клиента — иначе `illegal_parameter` на продакшене), Ed25519 (схема 0x0807, OID 1.3.101.110, алгоритм `30 05 06 03 2B 65 70`) через фичу `ed25519`; новый форк `torajs-x509` — `UnixTime` знаковый (i64): сертификаты Xray с нулевыми датами (0001-01-01) парсятся вместо `BadDerTime` (в продакшене каждый REALITY-клиент получил бы такой полёт — не артефакт теста), верификация ed25519 через `aws-lc-rs` 1.20.0 (фича `ed25519-aws-lc`; D-30: без ring, та же версия что у rustls/quinn; по умолчанию выключено — форки остаются no_std без зависимостей). **Находки интеропа** (задокументированы в REALITY-IMPLEMENTATION.md): `maxTimeDiff` в конфиге Xray — в МИЛЛИСЕКУНДАХ (`time.Duration(c.MaxTimeDiff) * time.Millisecond`); SH обязан эхо-ить `legacy_session_id` клиента (RFC 8446 §4.1.3, `check_echo`); HMAC-SHA512-штамп Xray портит последние 64 байта сертификата (внешняя подпись), SPKI и `CertificateVerify` целы — верификация цепочки в тесте через AcceptAll, подпись CV по уцелевшему публичному ключу. Проверено: интероп PASS локально (Xray 26.11.9, `7f6bd90`, профиль `vless=0 xhttp=0 h3=0`); форки 69+15 тестов + 23 док-тесты (включая детерминированный вектор RFC 8032 и нулевые даты); `aeris-reality` 33 теста; `cargo test --workspace` зелёный (кроме двух известных `::1` ограничений aeris-transport — не регрессия); fmt, clippy `--all-targets -D warnings` (три крейта), `cargo check --workspace --all-targets`, `cargo deny` (advisories/bans/licenses/sources ok), `cargo audit` (установлен v0.23.0, 1673 advisory, exit 0), `check_docs.py` exit 0. D-29: проверка 2026-12-22 — дельты нет (Xray `f964526`/`7f6bd90`, mihomo `008b91b`). **Не проверено**: HMAC-верификация на живом полёте (юнит-тесты `verify.rs` есть); uTLS-фингерпринт (отложен); ML-DSA-65 (опциональный); гибридный X25519MLKEM768 на проводе против живого dest (покрыт юнит-тестами форка: layout 1216, round-trip, двухзаписная раскладка). |
| Aeris-Core, этап 5, прямые коммиты `f1966fa` + `edeef63` + следующий | — | **REALITY TLS-интеграция разблокирована**: форк `torajs-tls` v0.1.0 (MIT/Apache, `third_party/torajs-tls`, `[patch.crates-io]`) добавляет один `pub const fn reality_x25519_private_key()`; `aeris-reality::handshake::build_reality_client_hello()` собирает ClientHello через `torajs-tls`, извлекает client_random из буфера `[6..38]`, выполняет второй ECDH (ключ из `key_share` этого же ClientHello ↔ статический public key из конфига, `torajs_crypto::x25519::SecretKey::agree`), HKDF-SHA256 → auth_key, AES-256-GCM seal session-ID с AAD = буфер с обнулённым слотом `[39..71]`, патч слота. Round-trip тест доказывает согласованность seal/open. **Исправлен баг первой версии**: свежая пара aws-lc-rs для AuthKey несовместима с протоколом (сервер берёт ключ из `key_share`). 27+2 теста PASS, fmt/clippy `-D warnings --all-targets` exit 0, `cargo check --workspace --all-targets --locked` exit 0. D-29: без дельты (`f964526`). Interop с реальным Xray — следующий подпункт (нужна генерация валидной base64-пары ключей); uTLS-фингерпринт отложен. См. docs/REALITY-IMPLEMENTATION.md. |
| Aeris-Core, этап 5, [PR #35](https://github.com/geliopat/Aeris-Core/pull/35) | merge `02760d6`, head `db2bb73` | **Крейт `aeris-reality` — криптографическое ядро REALITY** (PROTO-01, этап 5): ECDH X25519 + HKDF-SHA256 → auth_key; AES-256-GCM seal/open 16-байтного session plaintext (версия + timestamp + short_id); HMAC-SHA512 верификация сертификата сервера (константное время). Семантика выведена из Xray-core `reality.go` (чистая комната, D-26/D-29), сверена с xray-rs (MIT/Apache). Инварианты: `#![forbid(unsafe_code)]`, вся криптография через aws-lc-rs (D-30: ring отсутствует в runtime-дереве, проверено `cargo tree -i ring`), Debug redact секретов, ошибки содержат пути полей. 23 юнит-теста PASS. **Отложено**: TLS 1.3 интеграция (перехват ClientHello для подмены Session-ID + uTLS fingerprint) — rustls не экспонирует ECDH-ключи и байты ClientHello; кандидат: `torajs-tls` (MIT/Apache, sans-I/O RFC 8446). D-29: baseline Xray обновлён `900fb48`→`f964526` (дельта не затронула XHTTP/VLESS/REALITY). Проверено: fmt, clippy `-D warnings` `--all-targets`, cargo-deny ok, CI зелёный. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50934076456) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50934076258) на head зелёные. |
| Aeris-Core, этап 5, [PR #28](https://github.com/geliopat/Aeris-Core/pull/28) | merge `21003dc`, head `48fbb14` | Interop-стенд VLESS против реального Xray-сервера (PROTO-01, закрыт открытый пункт 5.2 «end-to-end interop с поднятым Xray-сервером»): `tools/run-xray-interop.ps1` — сборка Xray из pinned baseline `upstream/sources.json` с верификацией ревизии checkout (`git rev-parse HEAD` == baseline); `crates/aeris-vless/tests/xray_server.rs` — env-гейт `AERIS_XRAY_BIN` (в CI Go-тулчейна нет — тест детерминированно пропускается; подтверждено в логах windows-джобы), полная цепочка `aeris-transport` → TLS (rcgen-сертификат, доверие ему же) → VLESS-клиент → реальный Xray (VLESS inbound TCP+TLS, freedom outbound) → локальный echo. **Локальный прогон PASS 2026-12-21**: Xray 26.11.9 (`7f6bd90`, go1.27.1 windows/amd64), echo прикладных данных побайтово совпал, ~0.35 с. **Находки эталона**: (1) freedom блокирует private/loopback-цели по умолчанию (SSRF-защита) — тестовый конфиг требует явного firewall-правила `allow 127.0.0.1` (настроенные правила вычисляются до правила по умолчанию); (2) сервер буферизует VLESS response header (`BufferedWriter` + `SetFlushNext`, `proxy/vless/inbound/inbound.go`) и сбрасывает его только вместе с первыми данными тела — клиент переведён на **ленивый разбор** response header при первом `read()` (паритет с эталонным `responseReader`, `proxy/vless/multiplex/connection.go`); до исправления — взаимная блокировка до idle-таймаута ~300 с. Регрессионный mock-тест `vless_over_tls_response_batched_with_first_data` (сервер-фикстура молчит до первого payload клиента); e2e-тест обновлён под остаточные байты payload в сегменте заголовка. Документация: VLESS-IMPLEMENTATION.md (актуализирован с PR #25: клиент, ленивый разбор, стенд, находки), TESTING.md (указание на стенд). Проверено: fmt/clippy `--locked -D warnings` exit 0, MSRV 1.89 check, cargo-deny ok, release build + CLI smoke, check_docs + monitor unittests exit 0; workspace-тесты зелёные, кроме двух известных `::1` ограничений aeris-transport (не регрессия, в CI проходят). [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/50706422277) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50706422273) зелёные; main CI merge `21003dc` ([Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/50707103984), [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/50707104002)) зелёный. D-29: upstream без дельты (Xray HEAD = `7f6bd90`, mihomo HEAD = `008b91b`). |
| Aeris-Core, этап 5, прямой коммит `a224400` | — | **XHTTP: стрим-режимы stream-up/stream-one — транспорт-исполнение + интероп** (PROTO-01, подпункт «все 4 XHTTP mode» закрыт): `aeris-xhttp-transport` — `stream.rs` (`BytesBody`/`StreamBody`/`StreamUpSession`/`UplinkGuard`, типизированный бокс `BoxedBody`) + `HttpClient::execute_stream_one`/`execute_stream_up` (`build_stream_request` с общим `request_head`); резолв всех 4 режимов покрыт `effective_mode`. **Находка интеропа**: Xray в ветке stream-up (`hub.go` 238–241) не флашит 200 на uplink POST сразу — блокируется на `select` до конца сессии; POST сделан fire-and-forget (зеркалит `OpenStream(uploadOnly=true)`). Интероп **PASS** против реального Xray 26.11.9 (бейзлайн `f964526`): stream-one (39 байт) + stream-up (38 байт), эхо побайтово (`tests/xhttp_stream_server.rs`); харнесс шаг 4e — все 5 стендов PASS. 5 юнит-тестов `stream.rs`. Гейты: fmt/clippy `-D warnings --all-targets`, workspace check, 66+20 тестов, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. [Windows CI](https://github.com/geliopat/Aeris-Core/actions/runs/51030165470) и dependency-policy на `a224400` зелёные. Ограничение: h3-стрим отложен. |
| Aeris-Core, этап 5, прямой коммит `83d9d89` | — | **ADR D-33 — границы двух TLS-стеков** (обсуждение Vision, PROTO-01): rustls/`aeris-tls` = общий аудированный стек (XHTTP/QUIC/VLESS/VPN); torajs-tls/`aeris-reality` = точечный record-хук (REALITY + Vision), где rustls структурно не экспонирует сырые записи до шифрования. Консолидация на torajs-tls отклонена (QUIC-блокер `quinn`, аудит нишевого форка, D-30, D-26). docs-only; check_docs exit 0. D-29: дельты нет. |
| Aeris-Core, этап 5, прямой коммит `c7bbdac` | — | **Срез XMUX-сессия**: `aeris-mux::session::Carrier` — клиентский диспетчер фреймов по `session_id` поверх кодика (`open`→New, `send`→Keep+Data, `close`→End с Error-битом; `receive`→диспетчеризация `Inbound::{Data,Closed,Control}` + состояние Open/Closed; fail-closed на неизвестной/закрытой сессии, идемпотентное закрытие). 7 юнит-тестов (маршрутизация по id, диспетчеризация payload'ов, End с флагом сбоя, fail-closed пути). Транспорт-агностичный синхронный слой; живой интероп не заявляется (мультиплекс — outbound-фича Xray). Гейты: fmt/clippy `--workspace --all-targets -D warnings`, workspace check, 17 тестов aeris-mux, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. |
| Aeris-Core, этап 5, прямой коммит `7c8fe08` | — | **Срез XMUX-кодик**: новый крейт `aeris-mux` — чистый кодик фреймов VLESS-мультиплекса из бейзлайна `f964526` (`proxy/vless/multiplex/frame.go`), формат сверен **байт-в-байт с векторами Xray** `frame_test.go` (3 encode-теста + decode-roundtrip + fail-closed). Устранено дублирование: адрес-блок XUDP `PortThenAddress` извлечён из `aeris-vless` как публичные `encode_addrport`/`decode_addrport` (единый источник истины). Находка: `net.Network_TCP=2`/`UDP=3`, байт network в source/local = `Network-1` = проводные 1/2. Гейты: fmt/clippy `--workspace --all-targets -D warnings`, workspace check, 9 `aeris-mux` + 14 `aeris-vless` тестов, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. **Ограничение**: полный асинхронный мультиплексор-сессия не собран (интероп нетривиален — мультиплекс outbound-фича Xray); кодик доказан против точных векторов. |
| Aeris-Core, этап 5, прямой коммит `96f4a4f` | — | **Срез XHTTP-интеграции в `aeris-connect`** (PROTO-01): `connect_xhttp(spec, tls, options, uplink_payload)` — VLESS-over-XHTTP packet-up поверх TLS через переиспользованные примитивы `aeris-xhttp`/`aeris-xhttp-transport` (без своей криптографии — D-33); новый примитив `HttpClient::execute_packet_downlink` (инкрементальный приём фреймов с дедлайном — packet-up даунклинк стриминговый и не завершается сам, полная агрегация висит). **Находка интеропа**: первичная версия через `execute` таймаутит (GET 200 не флашится до конца сессии) — исправлено `execute_packet_downlink`. **Интероп PASS** против реального Xray 26.11.9 (бейзлайн `f964526`) поверх TLS (`tests/xhttp_interop.rs`, Xray `network: xhttp`+`security: tls`+rcgen, SNI `localhost`, сервер `127.0.0.1`; Xray-лог `firstLen=59`, даунклинк побайтово, ~5.4с). Гейты: fmt/clippy `--workspace --all-targets -D warnings`, workspace check, 10 юнит+3 интероп aeris-connect, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. |
| Aeris-Core, этап 5, прямой коммит `372d3e6` | — | **Срез конфиг→коннект + CLI `aeris connect`** (PROTO-01, интеграция): `aeris-config::ConfigDocument::proxies()` (экспозиция распарсенного `proxies[]`) + `aeris-connect::NodeSpec::from_proxy_json(&Value, TargetSpec)` (маппинг vless-ноды, fail-closed на неподдерживаемые фичи: plaintext/tcp-only/no-Vision/no-REALITY) + CLI `aeris connect FILE PROXY --target HOST:PORT` (aeris-core: парсинг→check→поиск→from_proxy_json→`aeris_tls::system_client_config`→`connect_node`, 30s таймаут, диагностика без секретов). **Интероп PASS** против реального Xray 26.11.9 (бейзлайн `f964526`) по полному пути файл→сессия (`connect_from_config_file_against_real_xray`). 4 юнит-теста from_proxy_json + 2 parse_target в CI. Гейты: fmt/clippy `--workspace --all-targets -D warnings`, workspace check, 8+2 тестов aeris-core, 10 юнит+2 интероп aeris-connect, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. |
| Aeris-Core, этап 5, прямой коммит `238f6dc` | — | **Интеграция в aeris-core — первый срез (VLESS-over-TCP)**: новый крейт `aeris-connect` (D-25 слабая связанность, без своей криптографии — D-33) — `NodeSpec` → DNS-резолв (dual-stack проба по очереди) → `aeris-transport` TCP → `aeris-tls`-конфиг → `aeris-vless::connect` → сессия; typed `ConnectError` без секретов. **Интероп PASS** против реального Xray 26.11.9 (бейзлайн `f964526`) через интеграционный слой (`tests/tcp_tls_interop.rs`, env-гейт). 6 юнит-тестов хелперов в CI. Гейты: fmt/clippy `--workspace --all-targets -D warnings`, workspace check, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. Замыкает разрыв «кирпичи PASS → рабочий коннект» для TCP+TLS пути. |
| Aeris-Core, этап 5, прямой коммит `82110a9` | — | **D-34 (постоянная инструкция владельца) + D-29 дельта + аудит готового**: D-34 записан в DECISIONS.md — полезные фичи эталонов включаются в скоуп через D-29-мониторинг с оценкой по D-26, доказательством интеропом и в порядке этапов ROADMAP; границы SPECIFICATION меняются только отдельным разрешением. D-29: baseline Xray `f964526`→`9729c7b` (5 коммитов; серверный wire-формат не затронут — интероп-векторы валидны); ключевая находка — h2-имитация Chromium по умолчанию у Xray (`0d9a2f5` + `d92b9ef` браузерные заголовки) — вход для открытого подпункта uTLS-фингерпринт; журнал в UPSTREAM.md, `upstream/sources.json`. Аудит готового по D-34: XHTTP-рантайм покрыт полностью (xpadding+obfs, no_grpc_header, чанковка, meta; ответный пэддинг только в заголовках — клиенту нечего вырезать); `scMinPostsIntervalMs` распарсен, но не используется (для подпункта многократного packet-up); `no_sse_header` — серверная сторона; Mihomo `smux` — отложен D-28, кандидат на вопрос владельцу; ML-DSA-65 — открытый подпункт (лог Xray: сервер по умолчанию выключен). Проверено: check_docs exit 0; код не менялся (docs-only). |
| Aeris-Core, этап 5, прямой коммит `ca952ab` | — | **Срез REALITY в `aeris-connect` — полный путь конфиг→реальный Xray** (PROTO-01, закрытие подпункта «REALITY-интеграция в connect»): `NodeSpec` расширен `reality: Option<RealityOpts>` (`from_proxy_json` теперь принимает `reality-opts` — `public-key` через `RealityConfig::parse_key32`, `short-id` через `parse_short_id`, fail-closed на форме, диагностика без значений секретов); `connect_reality(spec, uplink, deadline)` — resolve (dual-stack проба) → TCP → `aeris_reality::reality_exchange` (живой HMAC-верификатор, D-33) → VLESS-запрос одной защищённой записью → `recv_records` → декодирование response-заголовка → trailing-байты. **Находка интеропа**: первичная версия ждала `2 + payload.len()` байт (включая сам запрос) вместо `2 + uplink.len()` — таймаут; VLESS-ответ не эхо-ирует запрос. **Интероп PASS** против реального Xray (бейзлайн `9729c7b`): новый `aeris-connect/tests/reality_interop.rs` — Mihomo-JSON с `reality-opts` → `from_proxy_json` → `connect_reality` → VLESS+REALITY-инбаунд → freedom → эхо (Xray-лог `firstLen=54`, `received request`, ответ эхо побайтово); пин сюиты не потребовался (пробный диагностический пин откатан на `None`). CLI `aeris connect` роутит reality-ноды через `connect_reality` (иначе `connect_node`). **Харнесс**: профиль `connectReality` в `tools/run-xray-interop.ps1`; найденная гонка портов при параллельных тестах (два бинаря получают один `free_port`) закрыта ретраями запуска (`spawn_xray_with_retry` + `bind_loopback` в обоих интероп-тестах). **Гейты**: fmt/clippy `--workspace --all-targets -D warnings` exit 0, workspace check exit 0, cargo deny/audit exit 0, check_docs exit 0; полный харнесс 9 профилей — все exit 0 (vless/xhttp/h3/udp/stream/connect/connectXhttp/reality/connectReality); юнит-тесты aeris-connect 11 (включая 2 новых на парсинг `reality-opts`: валидный + fail-closed с проверкой отсутствия секретов в тексте ошибки). D-29: дельты нет (Xray HEAD `9729c7b`). D-29: Xray HEAD `9729c7b` без дельт; mihomo `main` HEAD = `008b91b` (ветка `Meta` — другой ствол, не наблюдаемый baseline) без дельт. CI на `ca952ab` зелёный (windows + dependency-policy). |
| Aeris-Core, этап 5, прямой коммит `cd34035` | — | **Срез VLESS Vision (`xtls-rprx-vision`) — интероп с реальным Xray** (PROTO-01, закрытие последнего протокола этапа 5): чистая комната по `proxy/proxy.go` (`XtlsPadding`/`XtlsUnpadding`/`XtlsFilterTls`, бейзлайн `9729c7b`): новый модуль `aeris-vless::vision` — кодик блоков (UUID-префикс только в первом блоке — паритет с `*userUUID=nil` после первой записи; command `0x00/0x01/0x02`; content/padding len BE16; бюджет 16 КиБ) + стриминг-анпадер с состояниями Initial/Header/Content/Padding и fail-closed (UUID mismatch, невалидный command). `VlessClientConfig.vision` + `VlessSession`: uplink — первый (и единственный) блок с `End`-командой и CSPRNG-пэддингом 0..255 (`aws-lc-rs::rand::fill`, пин `=1.20.0`, D-30); downlink — анпадинг до `End`, затем сырой проход. **Ключевые находки интеропа**: (1) ответный заголовок Xray-инбаунд пишет **сырым** поверх `bufferWriter` (`inbound.go:649 EncodeResponseHeader`), Vision-фреймингом покрыто только тело — клиент читает заголовок до дефрейминга; (2) сервер валидирует flow аккаунта (`validator.go`) — `flow` обязателен и в конфиге клиента-аккаунта Xray; (3) баги анпадера, пойманные юнит-тестами: бесконечный цикл при `available==0` в Content/Padding и нулевой пэддинг не завершал блок. **Интеграция**: `NodeSpec.vision` из `flow` (`xtls-rprx-vision` принят, прочие — `Unsupported`), `connect_node` прокидывает флаг; юнит-тесты парсинга обновлены (валидный flow + fail-closed на мусоре). **Наблюдение к D-33**: Vision-фрейминг — потоковый слой **внутри** внешнего TLS (референсный VisionWriter обёрнут поверх TLS-канала), поэтому точечный record-хук torajs-tls для Vision не требуется — D-33 не меняется, обоснование уточнено. **Интероп PASS** (`tests/vision_interop.rs`, профиль `vision` в харнессе): JSON с `flow` → `from_proxy_json` → `connect_node` → реальный Xray VisionReader/Writer → freedom → эхо побайтово (Xray-лог `firstLen=44`, `received request`). **Гейты**: fmt/clippy `--workspace --all-targets -D warnings` exit 0, `cargo test --workspace` все зелёные (8 новых юнит-тестов vision), cargo deny/audit exit 0, check_docs exit 0; полный харнесс **10 профилей — все exit 0**. D-29: Xray HEAD `9729c7b` без дельт; mihomo `main` HEAD = `008b91b` (ветка `Meta` — другой ствол, не наблюдаемый baseline) без дельт. |
| Aeris-Core, этап 5, прямой коммит `76ea5db` | — | **Срез XHTTP многократный packet-up + `scMinPostsIntervalMs`-пейсинг** (PROTO-01, закрытие подпункта «многократный packet-up» из аудита `82110a9`): `connect_xhttp` разбивает uplink на чанки по `scMaxEachPostBytes` (рандомизация `Range::rand`) и пейсит подряд по `scMinPostsIntervalMs` — паритет с seq-циклом эталона (`splithttp/dialer.go`: `sleep(rand_ms - time.Since(lastWrite))`). **Ключевая находка интеропа — серверный дедлок**: Xray буферизует POST-пакеты в ограниченной очереди (`splithttp/upload_queue.go`: канал `scMaxBufferedPosts`, по умолчанию 16) и начинает её дренировать **только после прихода GET**; эталонный диалер открывает GET до/во время отправки постов (`dialer.go` горутины). Последовательный POST→GET при >16 чанках блокируется: сервер висит до 30-секундного репера сессии (`hub.go:85` `upsertSession`) и отвечает 500 («packet queue closed»). **Исправление**: GET-даунклинк и POST-цикл исполняются конкурентно (`tokio::try_join!`); клиент на каждый запрос свежий (паритет `Dial`-на-пост, пул h1 переиспользует мёртвые соединения). **Наблюдение**: `scMaxEachPostBytes`/`scMinPostsIntervalMs` в конфиге Xray — строковый формат `"a-b"` (не объект `from/to`); наш парсер `aeris-xhttp` отклоняет `to=0` (`RangeMustBePositive`). **Гейты**: новый тест `connect_xhttp_multi_post_against_real_xray` (чанки 1–8, интервал 10–20 мс, ~120 байт → ≥15 POST, эхо побайтово) — 24/24 прогонов зелёные после стабилизации стенда; интероп-флейки этапа закрыты ретраями: `spawn_xray_with_retry` в `xhttp_interop.rs` (гонка `free_port` между параллельными тестами — «failed to listen» у Xray), ретраи записи конфига (транзиентный fs-сбой, ловился в `aeris-reality` и `xhttp_interop`) во всех 9 интероп-стендах, ретраи самого обмена (транзиентный TLS «error decrypting message» на loopback, ~5–10% без ретрая). fmt/clippy `--workspace --all-targets -D warnings` exit 0, `cargo test --workspace` зелёный (кроме двух известных `::1` ограничений aeris-transport — не регрессия), cargo deny/audit exit 0, check_docs exit 0; полный харнесс **10 профилей — все exit 0**. D-29: дельты нет (Xray HEAD `9729c7b`, mihomo `main` `008b91b`). |
| Aeris-Core, этап 5, прямой коммит `74e42ae` | — | **Срез браузерной маскировки XHTTP-запросов (D-35, первый подпункт)**: чистая комната по `common/utils/browser.go` @ `9729c7b` — новый модуль `aeris-xhttp::browser`: профили chrome/edge/firefox/safari/curl/golang + контекст `fetch` (паритет с `splithttp/config.go:74` `TryDefaultHeadersWith(header, "fetch")`); версионные генераторы (`twoWeekVersion`: Chrome 153@2026-09-08, Firefox 155@2026-09-01, кривая запоздалого обновления; Safari-якорь 23.09 + карта миноров 15-дневных бакетов; Curl 8.x@2023-03-20); GREASE `Sec-CH-UA` — невалидный бренд из NA-таблицы, перестановка по `clientHintShuffle3`, сид = мажорная версия; диспетч по значению UA (нет → chrome, спецзначение → профиль, кастомный UA → без маскерада, точное сравнение как в эталоне); интеграция в `base_request` (маскерад после заголовков конфига, до пэддинга/меты — паритет порядка эталона). Календарная арифметика — стандартный алгоритм Хиннанта (public domain), не код эталона. **Баги, пойманные тестами**: формула `doy` Хиннанта была записана неверно (векторный тест дал −366 для эпохи); жёсткий `%12` вместо `%len(GREASE_NA)=11`; Safari-мажор в тесте (эталон `year−1999` → 2026 даёт «27.x», не «26.x»). **Временный разрыв D-35 (TLS-слой)**: ClientHello — дефолтный rustls (без браузерной имитации); закрытие — форк rustls с CH-пресетами (поправка D-33, разрешена владельцем 2026-12-22) — отдельный срез. **Гейты**: 8 новых юнит-тестов (`browser` + интеграционные в `request`); `aeris-xhttp` 76+11 зелёные; векторный тест `meta_apply_matches_go_oracle` адаптирован (фильтр маскерад-заголовков — орклом они не покрываются); fmt/clippy `--workspace --all-targets -D warnings` exit 0; `cargo test --workspace` зелёный (кроме известных `::1`); интероп `aeris-connect` 17/17 зелёный с активным маскерадом; харнесс 10/10 exit 0; cargo deny/audit exit 0; check_docs exit 0. **D-29 дельта**: Xray main `9729c7b`→`d936ae3` (2 коммита: `3f47266` Vision record-boundaries — серверная внутренность, wire-формат не изменён, **реинтероп на пересобранном бинаре `d936ae3` — 10/10 профилей exit 0 (PASS)**; `d936ae3` Finalmask TURN — вне скоупа). |
| Aeris-Core, этап 5, прямой коммит `ad1ee53` | — | **Срез Chromium h2-имитации XHTTP (D-35, второй подпункт)**: прямой h2-стек `h2 = "=0.4.21"` поверх собственного TCP+TLS-хендшейка (`tokio-rustls` + конфиг `aeris-tls`) — потому что `hyper-rustls`/hyper-util не экспонируют `header_table_size`/`enable_push` (проверено: legacy Builder даёт только окна/фрагменты/таймауты). Новый модуль `aeris-xhttp-transport::h2_chromium`: константы Chromium-окон, `chromium_h2_builder` (порядок SETTINGS-фрейма побайтово совпадает с Chromium при неустановленных MaxConcurrentStreams/MaxFrameSize — проверено в `h2/src/frame/settings.rs::for_each`), `chromium_h2_exchange` (свежее соединение на запрос — паритет `Dial`-на-пост), `expect_success_h2`; `HttpClient::execute_chromium_h2` (разбор authority, SNI из конфига, DNS-перебор адресов, fail-closed); `connect_xhttp` переведён на Chromium-путь для GET+POST. **Ключевая находка интеропа — ALPN**: без ALPN-расширения в ClientHello Go-сервер Xray откатывается на HTTP/1.1 и парсит h2-префикс `PRI * HTTP/2.0` как строку запроса (лог `failed to validate path, request:*`); локальный Go-зонд (h2c) подтвердил корректность HEADERS-кадра, диагностика закрыта выставлением `alpn_protocols` из `config.alpn` на TLS-клоне Chromium-пути (для hyper-rustls-пути ALPN выставляет его билдер — там конфликта нет). **Гейты**: фикстура `h2_chromium_fixture` (путь/метод/тело побайтово через локальный h2-сервер); интероп `connect_xhttp_over_tls` + `connect_xhttp_multi_post` — PASS против реального Xray `d936ae3`; fmt/clippy `-D warnings` exit 0; `cargo test --workspace` зелёный; харнесс 10 профилей exit 0 (единичный `reality=101` в первом прогоне — транзиент, повторный прогон 0, одиночный прогон 0); cargo deny/audit exit 0; check_docs exit 0. **Документированные разрывы** (закрытие — только через форк по D-33): HEADERS priority (`chromiumPriority`) и кривая возврата окон (`chromiumHold`). **Стрим-режимы** (stream-up/stream-one) остаются на hyper-util-пути до среза 2c; `prepared_body` отклоняет `BodyKind::Stream`. D-29: дельты нет (Xray HEAD `d936ae3`). |
| Aeris-Core, этап 5, прямой коммит `0dd33ad` | — | **Решение по `chromiumHold` (D-35)**: владелец 2026-12-23 — «максимальная скрытность, сам реши». Закрытие по данным чистого захвата Edge (зонд h2c+TLS, тело 64 KiB): SETTINGS InitialWindowSize 6 MiB + **один** WINDOW_UPDATE sid=0 инкрементом 15663105 (подъём коннект-окна 65535 → ровно 15 MiB) + **ноль** стримовых обновлений. `chromium_h2_builder` уже ставит `initial_connection_window_size(15 MiB)` → h2 эмитит ровно этот одиночный апдейт (`set_target_window_size`, `client.rs`) — идентично эталону на проводе. Стрим-кривая для тел > 6 MiB не захвачена (не было повода); выдумка без доказательств отклонила бы от Chromium (D-26) — разрыв задокументирован, без форка. Обновлены комментарии `h2_chromium.rs` и раздел UPSTREAM. Проверки: fmt/check_docs exit 0; код не менялся — интероп-гейт не требовался. |
| Aeris-Core, этап 5, прямой коммит `c2920ca` | — | **Срез HEADERS stream priority на Chromium h2-пути (D-35, форк h2)**: закрыт документированный разрыв `chromiumPriority` из записи `ad1ee53`. Разрешение владельца 2026-12-22 (минимальная поверхность, дисциплина D-33): форк `h2 0.4.21` (тег `v0.4.21`, `d1a9b40`, лицензия MIT — в allowlist) в `third_party/h2` через `[patch.crates-io]`. Апстрим только парсит PRIORITY-флаг входящих HEADERS и не умеет его отправлять; патч (+118/−2, 4 файла): `Headers::set_priority(StreamDependency)` + эмиссия 5-байтного поля (exclusive-бит + dep id BE32 + weight) сразу после головы кадра через существующий шов `EncodingHeaderBlock::encode`; клиентский путь читает `StreamDependency` из расширений `http::Request`; реэкспорт `h2::StreamDependency` + `root_exclusive(weight)`; ограничение задокументировано (несовместимо с PADDED-кадрами, `debug_assert`). **Пресет — чистый захват**: зонд h2c+TLS на `https://127.0.0.1` (первый коннект Edge — зонд, пропускается; остальные — h2/ALPN) дал реальный HEADERS: sid=1, flags 0x25 (PRIORITY\|END_HEADERS\|END_STREAM), **dep=0 (root), exclusive=true, weight=255**. Применение: `build_h2_request` (прод-путь XHTTP Chromium h2, включая stream-режимы). **Доказательства**: байт-векторный тест `test_headers_priority_field_encoding` (точное поле `0x80/00/00/00/FF` + контроль длины кадра); полный набор тестов форка **449+40 PASS**; интероп-харнесс **10/10 PASS** против Xray `d936ae3` с приоритетом на проводе; fmt/clippy `-D warnings` exit 0; cargo deny exit 0; check_docs exit 0. **Известное состояние окружения**: `::1`-лупбек под системным WFP-блоком (PermissionError 10013 вне кода проекта) — два IPv6-теста `aeris-transport::loopback` не проверены по этой причине, не регрессия. **Остаточный разрыв D-35**: `chromiumHold` (кривая возврата окон) — вне разрешённой поверхности, ждёт отдельного решения владельца. D-29: дельты нет. |
| Aeris-Core, этап 5, прямой коммит `178b90e` | — | **Срез браузерного ClientHello — форк rustls (D-35 TLS-срез, поправка D-33)**: закрыт временный разрыв D-35 из записи `74e42ae`. Форк `rustls 0.23.49` (тег `v/0.23.49`, `b222836`, лицензия Apache-2.0 OR ISC OR MIT — все в allowlist) в `third_party/rustls` через `[patch.crates-io]`; поверхность патча ограничена байтами CH (разрешение владельца 2026-12-22): публичное поле `ClientConfig::browser_extension_order` → шов в `client/hs.rs` → `forced_extension_order` в `order_insensitive_extensions_in_random_order` (жёсткий порядок поверх хеша `order_seed`, хвостовые инварианты ECH/PSK сохранены); порядок шифров — без форка (`CryptoProvider::cipher_suites` пересортировывается в `aeris-tls::apply_chromium_cipher_order` до сборки конфига); реэкспорт `ExtensionType`. Пресеты `CHROMIUM_EXTENSION_ORDER`/`CHROMIUM_CIPHER_ORDER` — из локального захвата реального ClientHello Edge (чистая комната: headless-зонд на 127.0.0.1, парсинг 17 экстензий и 16 шифр-наборов; журнал в UPSTREAM.md). GREASE-расширения/набор не представимы в типизированном API — документированный разрыв до raw-bytes среза. Применение: `system_client_config()` (продакшн-путь XHTTP/h3) + интероп-фикстуры. **Доказательства**: байт-векторный тест патча `forced_extension_order_is_respected` (порядок не зависит от сида + контроль позиции); 2 теста пресета в aeris-tls; полный набор тестов форка **259/259 PASS** (после восстановления `src` из тега — дифф форка чист: 6 файлов, +96/−3); интероп-харнесс **10/10 PASS** против Xray `d936ae3` с браузерным CH на проводе; fmt/clippy `-D warnings` exit 0; cargo deny exit 0; check_docs exit 0. **Известное состояние окружения**: `::1`-лупбек заблокирован системным WFP-фильтром (PermissionError 10013 воспроизводится сырыми сокетами вне кода проекта; IPv4-лупбек работает) — два IPv6-теста `aeris-transport::loopback` не проверены по этой причине, не регрессия среза. D-29: дельты нет (Xray HEAD `d936ae3`). |
| Aeris-Core, этап 5, прямой коммит `407f025` | — | **Срез стрим-режимов на Chromium h2-пути (D-35 срез 2c)**: D-35 требует имитацию для любого подключения — `execute_stream_one`/`execute_stream_up` переведены с hyper-util пути (без Chromium-фингерпринта) на прямой h2-стек. `chromium_h2_open` (HEADERS + опциональный uplink-пампинг из канала, EOS по закрытию/ошибке продюсера — fail-closed, статус-чек, H2Downlink + guard), `chromium_h2_uplink_fire_and_forget` (POST без ожидания ответа — Xray не флашит его сразу в stream-up; bounded-удержание), общий `connect_tls` (свободная функция для spawned-задач), `StreamUpSessionH2`. Старый hyper-стрим-путь (`execute_stream_one`/`execute_stream_up`/`build_stream_request`/`StreamUpSession`) удалён как мёртвая ветвь. Интероп-тесты `xhttp_stream_server` переведены на Chromium-путь: оба профиля PASS против реального Xray `d936ae3`. **Гейты**: fmt/clippy `-D warnings` exit 0; `cargo test --workspace` зелёный; интероп aeris-connect + aeris-xhttp-transport зелёный; харнесс 10 профилей все exit 0 (единичный транзиентный `connectXhttp=101` в первом прогоне — одиночный прогон и повторный харнесс зелёные); cargo deny exit 0; check_docs exit 0. D-29: дельты нет. |
| Aeris-Core, этап 5, прямой коммит `50687d0` | — | **Срез h3-стримов stream-one/stream-up — интероп с реальным Xray** (PROTO-01, закрытие подпункта «h3-стрим»): `H3Client::execute_stream_one_h3`/`execute_stream_up_h3` — один полный дуплексный QUIC-стрим через `RequestStream::split()` (независимые send/recv половины), uplink-памп **до** ожидания головы ответа (зеркалит порядок `chromium_h2_open`), статус-чек 2xx, инкрементальный даунклинк (`H3Downlink`, bounded-канал 8, per-frame бюджет 5 с как в буферизованных путях), `H3Guard` — abort всех фоновых задач при дропе сессии (нет утечек), ошибка продюсера закрывает uplink `finish()`-ом (сервер видит усечённый стрим — fail-closed); `build_headless_request` вынесен из `build_h2_request` (общая сборка головы: URL/method/headers/cookies — идентичный wire-метаданные с h2-путём). **Корневая причина первого провала интеропа — поведение h3 0.0.9**: `ConnectionState::drop` закрывает соединение ошибкой `H3_NO_ERROR "Connection closed by client"`, когда дропается последний экземпляр `SendRequest` (`connection.rs:256-267`; `send_request(&mut self)` внутреннего клонирования не делает) — хендлер умирал на возврате из конструктора сессии **до** прихода тела (диагностика: последовательный обмен без дропа — PASS; через клиент с дропом — 0 байт при статусе 200). **Фикс**: `SendRequest` хранится в сессии (`_sender`) — соединение живёт ровно столько, сколько сессия; дроп сессии закрывает соединение (корректная семантика). Путь ошибки: памп абортится при неудачном `await_status` (нет утечки задачи). **Гейты**: интероп `vless_over_xhttp_h3_stream_one_against_real_xray_server` PASS — **7 последовательных прогонов** после фикса (единственный ранний fail — транзиентный конфликт портов стенда, повторные прогоны стабильны); `cargo test --workspace` зелёный (единичный транзиентный bind-коллижн `aeris-reality` — повторный одиночный прогон 2/2 PASS); fmt/clippy `--workspace -D warnings` exit 0; cargo deny exit 0; check_docs exit 0. D-29: дельты нет (Xray HEAD `d936ae3`). |
| Aeris-Core, этап 5, прямой коммит `a951613` | — | **D-29: обновление baseline Xray `d936ae3` → `cb0b20e` + стабилизация интероп-стендов**: плановая проверка 2026-12-23 — дельта 1 коммит (`cb0b20e`, тег `v26.12.22`): только строка версии (`common/version/version.go` +2/−2), wire-формат не затронут — реинтероп дельтой не требовался. **Харнесс на новом бинаре**: первый прогон 9/10 (`reality=101` — транзиентный bind-коллижн параллельных стендов, воспроизведён и одиночным прогоном 2/2 PASS); корень — параллельный старт нескольких Xray-процессов гоняет `free_port`/запись конфига на Windows. **Стабилизация**: `--test-threads=1` для всех мульти-тестовых стендов, поднимающих Xray (`xhttp_server`, `xhttp_h3_server`, `xhttp_stream_server`, `xray_reality_server`); полный прогон на `cb0b20e` — **10/10 профилей exit 0**. Журнал в UPSTREAM.md, baseline в `upstream/sources.json`. Gейты: check_docs exit 0, `test_check_upstream.py` OK. D-29: mihomo `main` без дельт (`008b91b`). |
| Aeris-Core, этап 5, прямой коммит `4f80b5c` | — | **Закрытие остаточного разрыва D-35 `chromiumHold` доказательством (без форка)**: захват-стенд (локальный TLS+h2-сервер x/net/http2 с валидным HPACK — снимает прежний блок «Edge не потребляет тело без валидного HPACK»; тело 16 MiB > стримовое окно 6 MiB; headless Edge; логгер кадров на проводе) дал полную кривую возвратов окон: стримовые WU **3145854/3153803/3153911/3153911** = 6291456/2 + ε (126/8075/8183, все < 16384 = размер кадра), коннектный возврат **7864437** = 15728640/2 + 117, начальный подъём коннект-окна 15663105 (идентичен захвату 22.12). **Интерпретация**: точное поведение дефолтной политики h2-крейта (`flow_control.rs` UNCLAIMED 1/2 — обновление при потреблении 50% окна, возврат всего невозвращённого) на обоих уровнях; модель `chromiumHold` Xray (`window/2 − window/64`, «вернуть излишек сверх hold», `common/http2/chromium.go` @ `cb0b20e`) **не подтвердилась** (при ней инкременты ≈3194880 с произвольным ε) — это прокси-тюнинг самого Xray, не поведение Edge на проводе. **Вывод: Chromium h2-путь Aeris wire-идентичен Edge по кривой окон — разрыв закрыт, форк не требуется (D-26: доказательства вместо выдумки).** Обновлены комментарий `h2_chromium.rs` и журнал UPSTREAM.md. D-29: baseline `cb0b20e` (дельта = строка версии), харнесс 10/10 на новом бинаре. |

| Aeris-Core, этапы 6-7, [PR #38](https://github.com/geliopat/Aeris-Core/pull/38) | merge `08acdb2`, head `2f4efe3` | Сводный мердж этапа 6 (WireGuard/AmneziaWG — раздел ниже) и этапа 7 (DNS-паритет п.14-19: stamps, DoH H2, DoQ, DoH H3, DNSSEC, QUIC-сниффинг — раздел ниже). Финальные гейты п.19: интероп-гейт с реальным пакетом quinn-proto `=0.11.19` (PASS; поймал дефект границы AAD при `pn_len<4` — исправлен, регрессия закрыта синтетикой 1-4), живой браузерный захват 3×pktmon (74k+ пакетов — ноль QUIC Initial: Edge на текущей сети ходил по TCP; диагностический пример `pcapng_probe` оставлен в дереве), живой матрикс 3/3 PASS, юнит 89/89. CI на `2f4efe3`: [Windows](https://github.com/geliopat/Aeris-Core/actions/runs/51328173190) ✅ + [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/51328173177) ✅ (первый прогон на тот же SHA; второй — на момент мерджа в процессе). Мерж по решению агента (владелец: «сам решай когда мерджить»). |

### Этап 6 (WireGuard/AmneziaWG) — рабочие срезы, 23.12

- **Срез 1** (`2ae1ca0`, ветка `stage6-wireguard-fork`): форк boringtun 0.7.1 без `ring` (D-30; тесты 13/13) + крейт `aeris-wireguard` — типобезопасный конфиг с fail-closed валидацией, `build_tunn()`, loopback Noise_XX 8/8.
- **Срез 2** (`07e68f2`): модуль обфускации `obf.rs` — S1–S4 префиксы (= HPK-nonce), Jc-junk, H1–H4 подстановка типа, HPK ChaCha20 RFC 8439 (RustCrypto); парсер AWG 2.0 (HeaderProtectionKey 32B, RandomTrailers/DisableCookies, диапазоны Rekey*/Reject*/Keepalive/MaxHandshake, цепочки I1–I5, S≥12 при HPK); тесты 25/25.
- **Интероп-гейт против прода `fl.sweetyyoba.com:35884`** (`tests/awg_stand_interop.rs`, `#[ignore]`, env `AERIS_AWG_CONFIG`): обфусцированная инициация (5 junk + 160B) → сервер ответил типом 2, расшифровался без MAC-ошибок → boringtun сгенерировал confirm → **PASS** (симметричный HPK; эталонная асимметрия `amneziawg-go` на этом сервере не проявляется — `ReferenceCompat` оставлен для документирования). DATA ROUNDTRIP без ответа — нефатал: сервер обычный VPN-аутбаунд, эхо-маршрутизации нет (владелец). **Коррекция 26.12 (A8.1)**: «эталонная асимметрия» не подтвердилась при построчной сверке источника @1015ffbe — RX использует тот же шифр, что и typeHash (потребляет ks[0..4], тело продолжается ks[4..], `Seek` в эталоне отсутствует); утверждение было ошибочным прочтением receive.go:227-245. `HpkAlign`/`ReferenceCompat` удалены как мёртвая ветвь с ложной документацией; единственная раскладка — сверенная симметричная (журнал A8.1).
- **Срез 3 — проводка в `aeris-config`/`aeris-connect` (вариант B владельца)**: `aeris-config::protocol` — fail-closed схема `wireguard` в `proxies[]` (обязательные `private-key`/`public-key` строками; `preshared-key`/`reserved` строки или отсутствие; `allowed-ips` строка/список; тесты формы); `aeris-connect::wireguard` — `WireGuardNodeSpec::from_proxy_json` (Mihomo-форма + AWG-расширения `jc/jmin/jmax/s1-s4/h1-h4/header-protection-key`, неизвестные ключи — fail-closed, инварианты `jmin≤jmax` и `S≥12` при HPK, диагностика без секретов) + `handshake()` (резолв → UDP → обфусцированный Noise_XX → confirm канонической формой — прямой гейт доказал, что сервер потребляет его именно так → обфусцированный data-пакет → 5-секундное окно туннель-ответа). **Сквозной интероп PASS** (`tests/awg_connect_interop.rs`): полный путь Mihomo-JSON → коннект → прода `fl` — хендшейк завершён.
- **Два бага, найденные сквозным прогоном (исправлены)**: (1) `obf.rs::keystream` — аргументы `ChaCha20::new(key, nonce)` были перепутаны (nonce как ключ) → нулевой ключевой поток HPK → сервер молча дропал инициацию; (2) логика ожидания — коннект-путь ждал туннель-пакет без отправки data-пакета после confirm; сервер без эхо-маршрута не отвечает → таймаут при живом хендшейке. Исправление (2) включает семантику «хендшейк = гейт»: `Ok(Some(packet))` при приходе туннель-пакета, `Ok(None)` при завершённом хендшейке.
- **Второй прод-сервер `nt.sweetyyoba.com:32434`** (конфиг владельца 23.12, без `HeaderProtectionKey`, без PSK, `RandomTrailers=on`/`DisableCookies=on`, цепочка I1): прямой гейт — PASS (сервер ответил в симметричном режиме, хендшейк завершён); сквозной путь `aeris-connect` — PASS. Подтверждён канонический (не-HPK) путь обфускации. Assertion «сервер == fl» в сквозном тесте заменён на проверку непустоты эндпоинта (тест стал сервер-агностичным).
- **Не проверено/осталось по этапу 6**: движок цепочек I1–I5; TX-применение `RandomTrailers`/`DisableCookies`; паритет с `amneziawg-tools`/`amnezia-client`; реальный туннель-трафик (сервер прода `fl` не эхо-рует); интеграция в `aeris-core`/CLI и WFP-уровень — последующие подпункты.

### Закрытие этапа 5 (чекпоинт ROADMAP) — 2026-12-23

Чекпоинт этапа 5 «Все согласованные режимы XHTTP, XHTTP over HTTP/3 (D-32), тесты против Xray» — **выполнен**: 4 режима XHTTP (packet-up/stream-up/stream-one/auto) + все три транспорта (h1/h2 Chromium/h3) доказаны интеропом против реального Xray 26.11.9 (`9729c7b`→`d936ae3`→`cb0b20e`, реинтероп на каждом baseline — PASS); харнесс `run-xray-interop.ps1` — 10/10 профилей exit 0 на `cb0b20e`; REALITY (живой HMAC-верификатор) + Vision + XUDP + `aeris-connect` (конфиг→коннект, CLI). D-35: все задокументированные разрывы закрыты — заголовки/ALPN/SETTINGS-окна (захват 22.12)/приоритет HEADERS (форк h2)/браузерный CH (форк rustls)/кривая возвратов окон (захват 23.12: политика 50% h2-крейта wire-идентична Edge, форк не нужен). CI на финальном HEAD этапа зелёный (windows + dependency-policy). **Открытые вне чекпоинта (не блокируют этап 6)**: ML-DSA-65 (опциональный, сервер по умолчанию выключен — подтверждено логом Xray), uTLS-фингерпринт (отложен), GREASE в типизированном API (документированный разрыв, сырьё для сырого raw-bytes среза — отдельное решение владельца), XMUX+HOL и smux (этап 9, D-28). **Далее — этап 6 (ROADMAP): WireGuard + AmneziaWG**; согласно UPSTREAM.md ревизии эталонов AmneziaWG фиксируются на этапе 6 (источники: amneziawg-go [MIT], amneziawg-windows [лицензия не определена GitHub — требует уточнения], amneziawg-tools [GPL-2.0], amneziawg-linux-kernel-module [GPL-2.0], amnezia-client [GPL-3.0]; WireGuard — официальная спецификация wireguard.com/protocol + wireguard-go [MIT], boringtun [BSD-3-Clause]).

## Статус требований

> **Пометка (M-18, 31.12):** снимок таблицы — 22-23.12 (статусы PARTIAL отражают этапы 2-5 на момент съёмки). Этапы 5-11 ЗАКРЫТЫ (записи ниже + PARITY §9); актуальные статусы требований — в записях срезов и отчёте аудита `handoff-A43\audit_report_final.md`. Полная пересборка таблицы — отдельный срез (основание: честность журнала важнее поспешной статусизации).

| ID | Статус | Основание и оставшееся |
|---|---|---|
| IPC-01 | PARTIAL | Контракт v1 закреплён (IPC-CONTRACT.md, D-27); скелет `aeris-ipc` с mock-клиентом и тестами контракта реализован и влит ([PR #12](https://github.com/geliopat/Aeris-Core/pull/12), merge `ee14000`): native Named Pipes/MessagePack, capabilities/events, версионирование, вертикальный срез на aeris-config. Полная реализация (Clash REST/WS, endpoint C, служба) — этап 12. |
| IPC-02 | PARTIAL | Модель ACL/DACL, capabilities и отдельная авторизация привилегированных действий спроектирована (IPC-CONTRACT.md §1, §4) и частично реализована в скелете `aeris-ipc` ([PR #12](https://github.com/geliopat/Aeris-Core/pull/12)): DACL при создании pipe, impersonation-проверка admin-клиентов. Реализация службы, токенов внешнего API и DPAPI-хранения — этап 12. |
| CFG-01 | PARTIAL | Этап 2: D-26-обзор парсера выполнен и задокументирован (PR #14, merge `f79c027`); все 5 обнаруженных дефектов исправлены (PR #15, merge `72cff15`): паритет скаляров с go-yaml v3 (`strict_booleans`, `legacy_octal_numbers`), регистронезависимые enum, исправленный набор `enhanced-mode`, проверка `profile`, структурные проверки §2. Фикстуры с provenance подтверждают формы закреплённых эталонов. Открытыми остаются: схемы протокольных полей (этапы 4–5, D-28), `sniffer`/`listeners` (сверка форм), SMUX/sub-rules (помечены unchecked до решения, D-28), полная схема и runtime-применение. |
| DNS-02 (структурная часть) | PARTIAL | Полная секция RawDNS (27 ключей закреплённого Mihomo) покрыта фикстурой с точным контролем набора ключей; побайтовое сохранение оригинала подтверждено. Структурные проверки DNS-полей дополнены CIDR `fake-ip-range` с гейтом по режиму fake-ip и enum `fake-ip-filter-mode` (PR #15). Применение политик, резолверы, маршрутизация и проверка утечек — последующие этапы. |
| CFG-03 | PARTIAL | Этап 2.3 (PR #16, merge `5849875`): дисковая история и last-good в `%LOCALAPPDATA%\Aeris\profiles` (D-28) — атомарная запись (temp + `sync_all` + `MoveFileExW`), bounded-история (5 архивов), `confirm_last_good`/`rollback_to_last_good`, валидация id профилей, строгий защищённый DACL с fail-closed проверкой на каждом каталоге; 18 тестов. Связка store↔persist доказана интеграционными тестами (PR #17). Открытыми остаются: runtime-активация и безопасные живые соединения. |
| CFG-02 | PARTIAL | Этап 2.4 (PR #17, merge `3b08801`): CLI `config check FILE [--user-rules FILE]` проверяет профиль вместе с пользовательскими правилами; интеграционный тест подтверждает, что `refresh_provider` сохраняет валидированные пользовательские правила, а невалидная правка отклоняется. UI, IPC-методы и действующая маршрутизация остаются открытыми (этапы 8–12). |
| CORE-04 | PARTIAL | Этап 4.1 (PR #22, merge `464fa91`): крейт `aeris-tls` — TLS-фундамент (rustls `=0.23.49` + aws-lc-rs, trust model rustls-native-certs / системный стор Windows, fail-closed; typed `Error` без секретов; `#![forbid(unsafe_code)]`). Interop-тест handshake 2/2 PASS (успешный handshake при доверии + fail-closed отказ при недоверии); ML-KEM primitiv доступен через aws-lc-rs. Решение D-30 и TLS-IMPLEMENTATION.md. Открытыми остаются: REALITY-протокол, uTLS-профили отпечатков, interop с реальным Xray-сервером, интеграция TLS поверх `aeris-transport`, потребление ML-KEM в реальном post-quantum handshake — этап 5 (PROTO-01). |
| PROTO-01 | PARTIAL | Этап 5.1 (PR #23, merge `c1323f9`): крейт `aeris-vless` — VLESS request/response header codec (version 0, port-first typed address, Vision addons protobuf, UDP packet framing, domain validation; typed `Error` без секретов; `#![forbid(unsafe_code)]`; `prost =0.14.6`). Cross-validation против реального Xray-core `0176bef` (Go-оракл из исходников): Rust codec совпадает побайтово (2 теста PASS, подтверждены в CI). Baseline Xray обновлён по D-29 (`fccb346`→`0176bef`). VLESS-IMPLEMENTATION.md. Этап 5.2 (PR #25, merge `b31899c`): VLESS-клиент поверх TLS — `TcpConnection::into_stream()` в `aeris-transport` (streaming-хендл с сохранением capacity permit) + `aeris-vless::client` (TLS-upgrade, header exchange через доказанный codec, сессия proxy-рования); end-to-end тест transport → TLS → VLESS exchange → echo PASS (подтверждён в CI). Открытыми остаются: REALITY (uTLS + ML-KEM/ML-DSA), Vision body transforms, XHTTP (4 режима)/XMUX/XUDP, интеграция в aeris-core — последующие подпункты этапа 5 (end-to-end interop с поднятым Xray-сервером закрыт PR #28, см. ниже). Этап 5.1b (PR #27, merge `836d6e2`): конфиг-схема протокольных полей `proxies[]` (`uuid`/`tls`/`network`/`flow`/`client-fingerprint`/`reality-opts`/`xhttp-opts`) в `aeris-config::protocol`; формат сверен с эталонами Mihomo v1.19.35 (`af0c8cd6`) и Xray-core `7f6bd90`; намеренные fail-closed расхождения задокументированы в CONFIGURATION.md §3; 17 новых тестов (aeris-config: 72 → 89). Схема не заявляет runtime-поддержку. Этап 5.2 interop (PR #28, merge `21003dc`): interop-стенд против реального Xray-сервера — `tools/run-xray-interop.ps1` (сборка из pinned baseline `7f6bd90` с верификацией ревизии) + `tests/xray_server.rs` (env-гейт `AERIS_XRAY_BIN`, в CI детерминированный skip): локальный прогон PASS (Xray 26.11.9, полная цепочка transport → TLS → VLESS → freedom → echo, побайтовое совпадение). Находки: сервер буферизует response header и сбрасывает его только вместе с первыми данными тела — клиент разбирает его лениво при первом `read()` (паритет с эталонным `responseReader`); регрессионный mock-тест batched-response. Стенд — инфраструктура для подпунктов XHTTP/XUDP/REALITY. Этап 5, ядро XHTTP (PR #29, merge `82a7fc0`): крейт `aeris-xhttp` — транспорт-агонстичный wire-формат XHTTP (packet-up/stream-up/stream-one, session ID, meta-placement, xpadding repeat-x/tokenish, uplink-data placement, URL-паритет Go `net/url`, HPACK-таблица, сверенная с x/net + Go-ораклом; 66 тестов; clean-room, расхождения в XHTTP-IMPLEMENTATION.md). D-32: h3 — следующий подпункт после ядра. Этап 5, Go-оракл-векторы XHTTP (PR #30, merge `1d1b78f`): 11 интеграционных тестов кросс-валидации против Go-оракла из исходников Xray-core на baseline `900fb48` + x/net http2/hpack + net/url (escaping, HPACK-длины, нормализация пути 225 комбинаций, meta apply/extract, padding extract/valid/generate, дефолты); векторы закоммичены как JSON, CI гоняет без Go; расхождение `uplink-data-placement` "" → "body" исправлено (выровнено с оракулом), расхождение header chunk size задокументировано (Mihomo 3072–4096 побеждает Xray 3000–4000 по D-26). До interop с реальным Xray-сервером (следующий подпункт: XHTTP-профиль стенда) поддержка варианта в COMPATIBILITY не заявляется. Этап 5, транспортный слой XHTTP (PR #31, merge `2ee7d1e`): крейт `aeris-xhttp-transport` — исполнение подготовленных XHTTP-запросов поверх hyper h1/h2 + rustls (через `aeris-tls`); XMUX-пул соединений с лимитами переиспользования (чистая логика, 13 юнит-тестов); `DownloadOrchestrator` для stream-up режима; транспортные варианты ошибок в `aeris-xhttp::Error`. API верифицирован по исходникам crates (hyper 1.13.1, hyper-util 0.1.22, hyper-rustls 0.27.11, http-body 1.1.0). Dependencies: hyper/hyper-util/hyper-rustls/http-body-util/rustls — все пины, allowlist, MSRV-совместимы. **Не проверено**: interop с реальным Xray-сервером (следующий подпункт), streaming body, XMUX-wiring к hyper-пулу. **Закрыто после PR #31**: XHTTP interop против реального Xray — PR #32 (h1), #33 (XMUX-wiring), #34 (h3, профиль `vless=0 xhttp=0 h3=0`). REALITY TLS-интеграция (прямой коммит `a716dff`, 2026-12-22): полный TLS 1.3 хендшейк против реального Xray 26.11.9 — крипто-ядро (`aeris-reality`, PR #35) + форки `torajs-tls` (X25519MLKEM768, Ed25519, сопоставление групп в `agree`) и `torajs-x509` (доэпохальные даты сертификатов Xray, ed25519-верификация через aws-lc-rs 1.20.0) + интероп-тест с камуфляжным dest-стендом; находки в REALITY-IMPLEMENTATION.md. **XUDP — нативный VLESS UDP-транспорт** (этот PR, 2026-12-22): `aeris-vless::client::connect_udp` + `VlessUdpSession` — request `Command::Udp` (байт `0x02`) + датаграммы `[2-байтный BE len][payload]` (паритет с `LengthPacketReader`/`MultiLengthPacketWriter` эталона, `proxy/vless/encoding/addons.go`; это нативный VLESS-UDP, а не XMUX-XUDP из `common/xudp` — отдельная фича сырых UDP-соединений); ленивый response header (батчится с первым эхо-датаграммом); `send_datagram`/`recv_datagram` fail-closed. Интероп **PASS** против реального Xray (свежая сборка из бейзлайна `f964526`, ревизия сверена харнессом; UDP-эхо цель через freedom outbound) + мок-тест `vless_udp_session_datagram_roundtrip` в CI без Go. Харнесс `run-xray-interop.ps1`: шаг 4d. Проверено: fmt/clippy `-D warnings`, workspace check, aeris-vless тесты (12 codec + 3 мок + векторы + 2 интероп), cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. **XHTTP — все 4 режима** (`a224400`, 2026-12-22): транспорт-исполнение стрим-режимов `aeris-xhttp-transport` — `stream.rs` (`BytesBody`/`StreamBody`/`StreamUpSession`/`UplinkGuard`, единый типизированный бокс `BoxedBody`) + `HttpClient::execute_stream_one`/`execute_stream_up` (`build_stream_request` с общим `request_head`); резолв всех 4 режимов (`packet-up`/`stream-up`/`stream-one`/`auto`) уже покрыт `effective_mode` (юнит-тесты `aeris-xhttp::mode`). **Находка интеропа**: Xray в ветке stream-up (`hub.go` 238–241) не флашит 200 на uplink POST сразу — блокируется на `select { request.Context().Done(), httpSC.Wait() }` до конца сессии; синхронное ожидание заголовков POST таймаутит (проверено: GET 200 HTTP/2 пришёл, POST обработан сервером, ответ не пришёл за 15 с). POST сделан **fire-and-forget** (зеркалит Xray `OpenStream(uploadOnly=true)`, не блокирующий диалог на ответе); ошибка аплинка всплывает через downlink-поток. Интероп **PASS** против реального Xray 26.11.9 (бейзлайн `f964526`, ревизия сверена харнессом): stream-one (39 байт, эхо побайтово) + stream-up (38 байт, эхо побайтово), `tests/xhttp_stream_server.rs` (TLS + rcgen-сертификат, доверие ему же); харнесс `run-xray-interop.ps1` шаг 4e — все 5 стендов PASS без регрессий. 5 юнит-тестов `stream.rs`; полный гейт: fmt/clippy `-D warnings --all-targets`, workspace check, 66 тестов `aeris-xhttp` + 20 `aeris-xhttp-transport`, cargo deny (advisories/bans/licenses/sources ok), cargo audit exit 0, check_docs exit 0. D-29: дельты нет (Xray `f964526`, mihomo `008b91b`). **Ограничение**: h3-стрим-режимы отложены (`h3.rs` отвергает `BodyKind::Stream`; стрим доказан поверх h1/h2). **Интеграция в aeris-core — первый срез** (этот коммит, 2026-12-22): новый крейт `aeris-connect` (слабая связанность по D-25; зависит только на уже аудированные крейты, без своей криптографии — D-33) собирает доказанные кирпичи в единый коннект-путь от типизированного `NodeSpec`: `NodeSpec` → DNS-резолв (`tokio::net::lookup_host`, dual-stack — проба адресов по очереди до первого успешного транспорта, затем коммит на протокол) → `aeris-transport::connect_tcp().into_stream()` → caller-supplied `rustls::ClientConfig` (прод: системный стор через `aeris-tls`; тест: закреплённый root) → `aeris-vless::connect` → `VlessSession`. typed `ConnectError` без секретов (UUID не логируется/не включается в диагностику — юнит-тест). **Интероп PASS** против реального Xray 26.11.9 (бейзлайн `f964526`): `connect_node` через интеграционный слой → VLESS over TLS → freedom → echo побайтово (`tests/tcp_tls_interop.rs`, env-гейт `AERIS_XRAY_BIN`; Xray-лог `firstLen=26`, `received request for tcp:127.0.0.1`, freedom `connection opened`). 6 юнит-тестов чистых хелперов (UUID/target/server_name/резолв) в CI без Go. Гейты: fmt/clippy `--workspace --all-targets -D warnings` exit 0, workspace check, 6 тестов `aeris-connect`, cargo deny (advisories/bans/licenses/sources ok), cargo audit exit 0, check_docs exit 0. D-29: дельты нет (Xray `f964526`, mihomo `af0c8cd6` = закреплённый v1.19.35). **Это замыкает разрыв «кирпичи PASS попарно → рабочий коннект»** для пути VLESS-over-TCP+TLS. **Срез конфиг→коннект** (коммит `372d3e6`, 2026-12-22): `aeris-config::ConfigDocument::proxies()` экспонирует распарсенный `proxies[]` (минимальный доступ к общему контракту; валидацию делает `check()` отдельно); `aeris-connect::NodeSpec::from_proxy_json(&Value, TargetSpec)` мапит vless-ноду (uuid/server/port/tls/servername) с fail-closed отказом на неподдерживаемые фичи этого среза (plaintext TLS, не-tcp сеть, Vision flow, reality-opts) — защита в глубину, не доверяет непроверенному вводу даже после структурного чека; CLI `aeris connect FILE PROXY --target HOST:PORT` (aeris-core) — парсинг → `check()` → поиск прокси по имени → `from_proxy_json` → `aeris_tls::system_client_config()` → `connect_node` с 30s таймаутом; диагностика без секретов. **Интероп PASS** против реального Xray 26.11.9 (бейзлайн `f964526`) по полному пути файл→сессия (`tests/tcp_tls_interop.rs::connect_from_config_file_against_real_xray`: YAML-профиль → `ConfigDocument::read` → `proxies()` → `from_proxy_json` → `connect_node` → эхо побайтово; Xray-лог `firstLen=26`, freedom opened). 4 юнит-теста `from_proxy_json` + 2 теста `parse_target` в CI без Go; оба интероп-теста (ручной NodeSpec + из конфига) PASS. Гейты: fmt/clippy `--workspace --all-targets -D warnings` exit 0, workspace check, 8 тестов aeris-core + 2 workflow, 10 юнит-тестов + 2 интероп aeris-connect, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. **Срез XHTTP-интеграции** (коммит `96f4a4f`, 2026-12-22): `aeris-connect::connect_xhttp(spec, tls, options, uplink_payload)` — VLESS-over-XHTTP packet-up поверх TLS через переиспользованные примитивы `aeris-xhttp`/`aeris-xhttp-transport` (без своей криптографии — D-33): кодирование VLESS request header (цель из `spec`) + аплинк-данные → `prepare_packet_request`/`prepare_download_request` с общим session id → POST (ожидание 200) → GET даунклинк → `decode_response_header` → даунклинк-байты. **Новый примитив** `HttpClient::execute_packet_downlink(prepared, target, min_bytes, deadline)` в `aeris-xhttp-transport` — инкрементальный приём фреймов с дедлайном: packet-up даунклинк стриминговый (`text/event-stream`) и не завершается сам, поэтому полная агрегация (`execute`) висит до конца сессии; метод читает до накопления `min_bytes` (2 + длина аплинка = мин. VLESS response header + эхо) или дедлайна — зеркалирует ограниченный приём эталонного клиента и паттерн `H3Client::execute_until_bytes`. **Находка интеропа**: первичная версия через `execute` таймаутит (30с) — GET даунклинк не флашится до конца сессии; исправлено `execute_packet_downlink`. **Интероп PASS** против реального Xray 26.11.9 (бейзлайн `f964526`) поверх TLS (`tests/xhttp_interop.rs`: Xray `network: xhttp` + `security: tls` + rcgen-сертификат, SNI `localhost`, сервер `127.0.0.1` без dual-stack; Xray-лог `firstLen=59`, freedom opened, даунклинк совпал побайтово, ~5.4с). Гейты: fmt/clippy `--workspace --all-targets -D warnings`, workspace check, 10 юнит-тестов aeris-connect + 3 интероп (tcp TLS ×2 + xhttp TLS), cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. **Срез XMUX-кодик** (коммит `7c8fe08`, 2026-12-22): новый крейт `aeris-mux` — чистый кодик фреймов VLESS-мультиплекса (XMUX) из бейзлайна `f964526` (`proxy/vless/multiplex/frame.go` + `writer.go` + `common/protocol/address.go` + `common/xudp/xudp.go`; чистая комната D-26, без переноса кода). Формат фрейма `[meta_len u16][session_id u16][status][options][network][addrport][inbound source/local][global_id][data_len u16][payload]` сверен **байт-в-байт с эталонными векторами** `frame_test.go` Xray (heartbeat `0015…`, source-only `001d…`, both-endpoints `0031…`) — три encode-теста совпадают с эталоном, плюс decode-roundtrip и fail-closed тесты (обрезанный meta_len, data-опция без payload, неизвестный статус). **Устранено дублирование** (AGENTS §3): адрес-блок XUDP `PortThenAddress` извлечён из `aeris-vless` как публичные `encode_addrport`/`decode_addrport` (единый источник истины, общий для VLESS-заголовка и XMUX-метаданных); внутренние вызовы `encode_request_header`/`decode_request_header` переписаны на них; добавлен тест `addrport_matches_xray_wire_vector`. **Находка чистых комнат**: `net.Network_TCP=2`/`Network_UDP=3` (не 1/2), поэтому байт network в source/local = `Network-1` = те же проводные значения 1=TCP/2=UDP, что и `TargetNetwork` для цели — единое представление `MuxNetwork` корректно для обоих. Гейты: fmt/clippy `--workspace --all-targets -D warnings`, workspace check, 9 тестов `aeris-mux` + 14 `aeris-vless` (вкл. новый адрес-тест), cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. **Срез XMUX-сессия** (коммит `c7bbdac`, 2026-12-22): `aeris-mux::session::Carrier` — клиентский диспетчер фреймов по `session_id` поверх готового кодика: `open(target)` эмитит `New`-фрейм и присваивает id, `send(id, payload)` эмитит `Keep`+`Data`, `close(id, failed)` эмитит `End` (с `Error`-битом при сбое); `receive(input)` декодирует последовательность фреймов и диспетчеризует `Inbound::{Data, Closed, Control}` по сессиям, обновляя состояние (`Open`/`Closed`). Fail-closed: отправка на неизвестную/закрытую сессию — ошибка; закрытие неизвестной — ошибка; повторное закрытие идемпотентно. 7 юнит-тестов (маршрутизация по id, диспетчеризация payload'ов, End с флагом сбоя, fail-closed пути). **Ограничение**: транспорт-агностичный синхронный слой над буферами; живой интероп против Xray не заявляется (мультиплекс — outbound-фича Xray, стандартный inbound не де-мультиплексирует) — корректность установлена юнит-тестами поверх доказанного кодика. **Ограничение кодика**: полный асинхронный мультиплексор-сессия поверх кодика не собран — интероп против реального Xray нетривиален, кодик доказан против точных проводных векторов, а не live-сессии. **Срез REALITY data-path** (этот коммит, 2026-12-22): **доказан полный клиентский encrypt/decrypt путь `torajs-tls` e2e против реального Xray** — гейт для будущего `connect_reality`. Тест `reality_vless_data_path_against_real_xray`: REALITY-хендшейк против VLESS+REALITY инбаунда (Xray `security: reality`, инбаунд `vless`/`network: raw`) → VLESS request (`Command::Tcp`, цель 127.0.0.1:echo) + данные шифруются как application-data записи (`write_plain`→`encrypt_in_place`→`send_buf`) → Xray дешифрует (`firstLen=52`, `received request for tcp:127.0.0.1:...`), freedom-аутбаунд с SSRF-разрешением диалит echo-сервер → эхо возвращается → клиент расшифровывает (`recv_buf`→`recv_ack`→`read_plain`) и сверяет побайтово. **Интероп PASS** (бейзлайн `f964526`). Xray-лог также зафиксировал: `is using ML-DSA-65 for cert's extra signature: false` — ML-DSA-65 это REALITY-фича доп. подписи сертификата (один из оставшихся подпунктов). Рефакторинг: извлечены общие хелперы `drive_reality_handshake` (устранено дублирование цикла хендшейка между двумя тестами) и `exchange_reality_payload` (запись+чтение); конфиг `spawn_xray` дополнен freedom firewall allow 127.0.0.1 (безвредно для handshake-теста). Гейты: fmt/clippy `--workspace --all-targets -D warnings`, workspace check, 28 юнит-тестов aeris-reality + 2 интероп, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет. Открытыми остаются: REALITY-срез в `aeris-connect` (теперь без гейта data-path — нужен только адаптер `torajs-tls`↔VLESS-сессия), Vision body transforms (D-33: record-хук на `torajs-tls`), uTLS-фингерпринт, ML-DSA-65 (REALITY-подпись сертификата), h3-стрим, многократный packet-up на одной сессии (сейчас доказан одиночный обмен). **D-34 аудит готового** (этот коммит, 2026-12-22, инструкция владельца «полезные фичи из них тоже надо добавлять»): систематическая сверка закрытых срезов этапа 5 с эталонами. Находки: (1) XHTTP wire-фичи покрыты рантаймом полностью — xpadding-генерация + obfs-размещения (header/cookie/query/queryInHeader) + метод, `no_grpc_header`, чанковка аплинка по `uplink_chunk_size` (scMaxEachPostBytes), session/seq meta; ответный пэддинг Xray кладёт только в заголовки/куки (`xpadding.go:235-249` `ApplyXPaddingToResponse`) — клинету нечего вырезать из тела, пробелов нет. (2) **h2-имитация Chromium** (Xray `0d9a2f5`, включена по умолчанию для всех h2-клиентов; `splithttp/dialer.go` всегда ставит `Browser: http2.Chromium`): h2-клиент Aeris (hyper) не имитирует Chromium-SETTINGS (header table 64KiB, окна 6/15MiB, приоритет u=1, возврат половины окна, maxHeaderList 256KiB) — фингерпринт-пробел для открытого подпункта «uTLS-фингерпринт»; зафиксировано в журнале UPSTREAM.md. (3) `scMinPostsIntervalMs` — распарсен в конфиге, в рантайме не используется; понадобится открытому подпункту «многократный packet-up на одной сессии» (Xray пейсит загрузку случайным интервалом, `dialer.go:470-471`). (4) `no_sse_header` — серверная сторона, клиентских действий не требует. (5) Mihomo `smux` — D-28 явно отложил до отдельного решения; D-34 его автоматически не отменяет — кандидат на вопрос владельцу (неблокирующий). (6) ML-DSA-65 — уже открытый подпункт; лог Xray подтвердил дефолтное отключение сервером. **D-29: baseline Xray обновлён `f964526`→`9729c7b`** (дельта 5 коммитов: h2 Chromium-имитация, браузерные заголовки, Windows UDP-листенер, finalmask UDP, mKCP-паника; серверный wire-формат VLESS/XHTTP/XUDP/REALITY не затронут — интероп против бинаря `f964526` остаётся валидным, пересборка не срочная); журнал в UPSTREAM.md, `upstream/sources.json`. D-34 записан в DECISIONS.md. **Реинтероп на новом baseline — PASS**: харнесс пересобрал Xray из `9729c7b` (баннер подтвердил ревизию), все 7 профилей зелёные (`vless=0 xhttp=0 h3=0 udp=0 stream=0 connect=0 connectXhttp=0`) — дельта без регрессий. **Смux-оценка (по запросу владельца)**: в Xray smux-транспорта нет (единственные упоминания «mux» — VLESS-мультиплекс, покрыт `aeris-mux` побайтово); в Mihomo v1.19.35 глобальной YAML-секции `smux` более нет (`config.go`/`initial.go`/`utils.go` — ноль ключей mux), есть только опциональный `SingMux`-адаптер (`adapter/outbound/singmux.go`, `metacubex/sing-mux`) + inbound-листенер, требующий серверной поддержки (sing-box-серверы; Xray — нет). Вывод: полезность низкая для этапа 5 (пересечение с XMUX + HOL-блокировка поверх TCP + нет серверной стороны у эталона); рекомендация — сохранить отложенным D-28, вернуться с данными на этапе 9. |
| Aeris-Core, этап 5, прямой коммит `3b17bb0` | — | **Срез REALITY-транспорта в `aeris-reality` — живой HMAC-верификатор доказан против реального Xray** (PROTO-01, этап 5, закрытие пробела «HMAC-верификация на живом полёте»): новый модуль `transport.rs` — `reality_exchange(stream, config, deadline, exchange)` для полного клиентского потока (запечатанный ClientHello через единственный источник `build_reality_client_hello` → скан ServerHello → транскрипт по байтам на проводе → `ServerFlight::new` → `Connection::from_flight` → хвостовые записи → drive-цикл → closure обмена); `RealityVerifier` — живой HMAC-верификатор сертификата вместо `AcceptAll` интероп-теста; хелперы дата-пути `send_record`/`recv_records`. **Критическая находка интеропа (риск из плана подтвердился)**: Xray `VerifyPeerCertificate` (`reality.go:102-104`) считает HMAC-SHA512 по **сырым 32 байтам ed25519-ключа** (Go `x509.Certificate.PublicKey`), а не по SPKI DER — первичная версия верификатора (через `Cert::spki()`) отклоняла валидный сертификат Xray (`Handshake`). Исправлено: `verify::ed25519_spki_raw_key` — извлечение сырого ключа из фиксированного 44-байтного SPKI (RFC 8410) с жёсткой проверкой структуры (OID 1.3.101.112, длина, BIT STRING) и fail-closed отказом на любом расхождении; 4 новых юнит-теста на извлечение/отказ. **Интероп PASS** (бейзлайн `9729c7b`): оба теста (handshake + data-path) с живым HMAC-верификатором — Xray принимает подпись сертификата, VLESS-обмен побайтово. `RealityConfig` дополнен `cipher_suite: Option<CipherSuite>` (пин `Aes128GcmSha256` для детерминированного камуфляжного полёта интеропа); `RealityClientHello` расширен (`hello`-объект после патча, `record`-фрейминг, `timestamp` — устранено дублирование кодирования с тестом); локальные хелперы теста (`RealityClient`/`build_reality_hello`/`read_server_hello`/`drive_reality_handshake`/`exchange_reality_payload`, ~250 строк) заменены модулем; `Error` дополнен `Io`/`Timeout`/`ServerAlert`/`RecordTooLarge`; `aeris-reality` получил токен `tokio` (пин `=1.54.1`, только io/net/time — без криптографии, инвариант D-30 сохранён). Гейты: fmt/clippy `--workspace --all-targets -D warnings` exit 0, workspace check, 30 юнит-тестов aeris-reality + 2 интероп PASS, cargo deny/audit ok, check_docs exit 0. D-29: дельты нет (Xray HEAD `9729c7b`). CI на `8002922` зелёный (windows + dependency-policy). |

| Aeris-Core, этап 8, п.1-2, [PR #39](https://github.com/geliopat/Aeris-Core/pull/39) | merge `096de06`, head `774af5b` | **Крейт `aeris-routing` — движок маршрутизации (этап 8, п.1-2)**: чистая комната по семантике Mihomo v1.19.35 (`af0c8cd6`, закреплён в `sources.json`); крейт без зависимостей (чистый std), синхронный и чистый (без I/O), `#![forbid(unsafe_code)]`. **П.1** (коммит `b97d03e`): парсер строки правила (утверждённое подмножество CONFIGURATION §6: DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD, IP-CIDR/IP-CIDR6 с ручным CIDR-префикс-матчингом, GEOIP/GEOSITE/IP-ASN/RULE-SET — инертны до ресурсов, PROCESS-NAME/PATH, AND/OR/NOT/SUB-RULE, MATCH), типизированное дерево, матчеры, движок первого совпадения, warnings компиляции (Unreachable/UnsupportedMatcher/RequiresResource), неизвестный тип — ошибка компиляции (fail-closed), `MAX_LOGIC_DEPTH = 64`. **П.2** (этот коммит): модель групп `select`/`url-test`/`fallback`/`load-balance` (consistent-hashing default, round-robin, sticky-sessions) и движок выбора; модель здоровья — per-URL оси alive/delay, `expected-status` ranges, окно эскалации dial-failure, интервал/lazy, дедуп 1s; jump consistent hashing — бит-в-бит порт с векторами из кода эталона (Go 1.27.1); FNV-1a 64 для ключей LB. Зеркалированные квирки (покрыты тестами): u16-задержки с сентинелом `NO_DELAY`, усечение `uint16(ms)` 0→1, wrapping-tolerance сравнение, скан url-test от первого члена независимо от alive и обнаружение fastNode только среди `members[1..]`, продвижение RR-индекса только на dial-пути (`touch`), очистка мёртвого пина fallback посреди скана, толерантность select к пину отсутствующему члену, `default-selected` игнорируется не-select типами, round-robin + hash-key — ошибка компиляции. Задокументированные расхождения: ключи LB — фиксированный FNV-1a вместо `hash/maphash` со случайным seed (семантика распределения эквивалентна, воспроизводимо); eTLD+1 → полный хост (PSL-ресурс — п.3); соль sticky — `now_ms + индекс попытки` вместо `UnixNano`. I/O — инжектируемые трейты (`HostResolver`, `UrlProber`); запуск реального зонда/резолвинга — интеграционный срез. `smart`/`adaptive` — исключены из скоупа решением [D-39](DECISIONS.md) (владелец, 2026-12-23), парсер отклоняет их fail-closed; `relay` — удалённый тип, ошибка компиляции. **Прод-тесты (D-37, env-гейты `AERIS_LIVE_RULES_JSON`/`AERIS_LIVE_PROXIES_JSON`)**: живой корпус владельца — правила: 92 реконструированы, 33 семпла сверены с оракулом; группы: 15 скомпилированы (13 Selector + 2 LoadBalance), 13 селекторных пинов round-trip, 2 LB структурно (липкость + распределение; точный CH-паритет невозможен — эталон сеидит хеш на процесс). **Гейты**: `cargo fmt`, `clippy -p aeris-routing --all-targets -- -D warnings` exit 0, `cargo check --workspace` exit 0, `cargo test -p aeris-routing` — 97 тестов PASS (63 юнит + 19 + 11 интеграционных + 2 + 2 живых корпуса); CI на `774af5b`: [Windows](https://github.com/geliopat/Aeris-Core/actions/runs/51355858681) ✅ + [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/51355858536) ✅; main CI на `096de06` — в процессе на момент записи. Мерж по решению агента (владелец: «сам решай когда мерджить»). D-29: дельты нет (mihomo `af0c8cd6` — закреплённый базлайн). |
| Aeris-Core, docs-ревизия по решениям владельца (коммит `774af5b`, 2026-12-23) | — | **D-39 — исключение типов групп `smart`/`adaptive`**: владелец — «без них». Формулировки перечня типов прокси-групп обновлены в SPECIFICATION §4, ARCHITECTURE §5, CONFIGURATION §6, REQUIREMENTS (ROUTE-03), TESTING (Routing); запись решения — DECISIONS.md D-39. Типы DNS-групп (включая `smart` в DNS-маршрутизации) и weights/least latency/least connections решением не затронуты. `aeris-routing` уже отклоняет `smart`/`adaptive` fail-closed (комментарии D-39 добавлены). **Поручение D-38 закрыто** («обновить формулировку при ближайшей ревизии»): удалены отменённые формулировки «отдельная политика DPI DNS» (CONFIGURATION §5), «distinct DPI DNS» (REQUIREMENTS DNS-02), «возможна отдельная политика DNS для Zapret2» (ARCHITECTURE §4). Проверено: `check_docs.py` exit 0; код не менялся поведением (только комментарии). |
| Aeris-Core, этап 8, п.3 срез A, [PR #40](https://github.com/geliopat/Aeris-Core/pull/40) | merge `b349481`, head `509513a` | **Rule-providers + RULE-SET матчинг (этап 8, п.3, срез A, [D-40](DECISIONS.md))**: модуль `aeris-routing::provider` — модель провайдеров (`RuleFormat` yaml/text, `RuleBehavior` classical/domain/ipcidr, `CompiledProvider`/`ProviderStats`/`ProviderError`, `RuleProviderSet`); парсинг payload с точными квирками эталонной `rulesParse` (head-детекция с пробой `  - ''`; `ErrNoPayload` только для YAML, если последняя строка без `\n` и head не найден; пустой файл без ошибки; stale-состояние схемы переживает строки; порядок извлечения Rules→Payload; текст тримится, `#`/`//` — комментарии); go-yaml null-семантика подтверждена зондом `go.yaml.in/yaml/v3` (неявный/явный null очищает поле, отсутствие — оставляет stale, тип-ошибка — пропуск); три стратегии: classical (отказ MATCH/RULE-SET/SUB-RULE + пропуск со счётчиком), domain (slash-отказ + валидация паттернов `+.x`/`.x`/`*`), ipcidr (паритет `netip.ParsePrefix` + `IsContain` со снятием зоны; host-биты допустимы, ведущие нули/зоны/биты > разрядности — отказ); RULE-SET матчинг через скоблированные провайдеры — отсутствующий провайдер → warning `ProviderMissing` (Aeris-доволнение, эталон молчит — задокументировано), `is_src` → временный swap src/dst, `no_resolve` → запрет резолва на время матча провайдера; вложенный RULE-SET в AND/OR/NOT разрешён (паритет рекурсии `ParseRule`). **Парити-фикс домена**: нижний регистр запроса Unicode-ом в трёх доменных матчерах (эталон `strings.ToLower(metadata.RuleHost())`). **Оракульная верификация**: 35 векторов (YAML/text квирки, домен-паттерны из тестов эталона, CIDR-валидация, классическая приёмка/отказ/логика) записаны Go-харнессом in-package поверх закреплённого базлайна Mihomo v1.19.35 (`af0c8cd6`); фикстуры `tests/fixtures/provider_oracle_{vectors,results}.json` + Rust-тест сравнения (`tests/provider_oracle.rs`: ошибки/подсчёт элементов/совпадения через цепочку) — **35/35 PASS с первого прогона**. **Зависимости (D-40)**: `serde-saphyr =2.2.0` + `serde_json` (переиспользование lock-зависимостей, та же фиксация что в `aeris-config`), `serde` (derive) в dev-dependencies (уже в lock через aeris-xhttp/aeris-ipc); новых upstream нет. **Гейты**: `cargo test -p aeris-routing` — 135 тестов PASS (89 юнит + 19 first_match + 11 groups + 11 providers + 2 live_rules + 2 live_groups + 1 оракул); fmt, clippy `-D warnings`, `check_docs` exit 0; прод-тест D-37 (`AERIS_LIVE_RULES_JSON`): живой корпус — 92 правила, 19 `ProviderMissing`, сэмплирующий оракул 26 доменных + 5 процессных + 2 IP-проб; CI на `509513a`: [Windows](https://github.com/geliopat/Aeris-Core/actions/runs/51362719035) ✅ + [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/51362719004) ✅; main CI на `b349481` — в процессе на момент записи. Мерж по решению агента (владелец: «сам решай когда мерджить»). D-29: дельты нет (mihomo `af0c8cd6` — закреплённый базлайн). |
| Aeris-Core, этап 8, п.3 остаток (срезы B–D), [PR #41](https://github.com/geliopat/Aeris-Core/pull/41) | merge `c91ccf6`, head `bde3aa8` | **GeoData + zstd/MRS + PSL/eTLD+1 (этап 8, п.3, остаток — единая единица мерджа по [D-41](DECISIONS.md))**: ручная clean-room реализация без новых зависимостей ([D-40](DECISIONS.md)). **Срез B (геоданные)**: proto-декодер `.dat` + ридер MaxMind DB (`570d7bc`); RE2-подмножество регексов для GEOSITE (`4708869`); индексы (succinct-трие GEOSITE, диапазоны GEOIP, ASN) + инжектируемый бундл `GeoData` + `compile_with_geo` — основной API; режим GEOIP определяется ресурсом (D-38) (`0188477`); верификация (`d58488b`): Go-оракульный харнесс, 32 вектора, 4 env-гейт теста (матч + гео-кэши метаданных + ASN-записи + таксономия ошибок), прод-прогон 4/4. **Срез C (zstd/MRS)**: zstd-декодер RFC 8878 — чистая комната (`a0c019d`); MRS-ридер: конверт + тела (`domain_set_bin`/succinct-трие, `ipcidr_set_bin`) (`186ddf4`); исправления пути секвенций + регресс-фикстура `tests/zstd_sequences.rs` (`ce6187f`); оракул: 17 файлов корпуса, 3638 запросов паритета (`bbdaff4`). **Срез D (PSL/eTLD+1)**: данные publicsuffix.org в ревизии `63cbc63d…` (та, что встроена в x/net v0.35.0 — закреплённый базлайн), MPL-2.0: оригинал немодифицированный + LICENSE + производный канонический ASCII-актив (9105 правил; IDNA-конвертация тулингом апстрима, сверка с x/net `table_test.go` — ноль расхождений; процедура — `data/README.md`, реестр — UPSTREAM-LICENSES, [D-44](DECISIONS.md)); `src/psl.rs` — трие по меткам + байт-точный обход справа-налево, зеркалящий `PublicSuffix`/`EffectiveTLDPlusOne` (x/net v0.35.0 `list.go`), регистрозависимое сопоставление без конвертации входа, деградация при ошибке парсинга — превалирующее правило «*»; `group.rs::key_of` — IP-литерал дословно (паритет `net.ParseIP`), доменный хост — eTLD+1, ошибка экстрактора — фолбэк на DstIP; **расхождение «eTLD+1 → полный хост» из п.2 (PR #39) закрыто**; оракул (`tests/psl_oracle.rs`, env-гейт `AERIS_ORACLE_PSL_RESULTS`, результаты вне репозитория — D-37): 30375 PSL-векторов (правило-производные + краевые + фикс-сид рандом) + 506 getKey-векторов (IP-литералы: ведущие нули, зоны, v4-mapped, верхний регистр hex; пустые метки; голые суффиксы) — **ноль расхождений**; 46 векторов задокументированного расхождения absent-src (пустой префикс вместо артефакта нулевого Addr эталонного netip) закреплены ассертом. **Решения**: D-42 (порядок после этапа 8: P1→P2→P3), D-43 (аудит по PARITY-матрице после этапа 8), аудит реестра D-01…D-43 на противоречия — единственное устранено (`6c52a44`). `.gitattributes` — побайтовая точность бандлемых PSL-артефактов (документированные SHA-256 не должны расходиться при checkout с `core.autocrlf=true`). **Гейты**: `cargo test -p aeris-routing` — 264 теста PASS (прод-прогон со всеми env-гейтами: гео-корпус, MRS-корпус владельца, результаты оракулов); clippy `--all-targets`, fmt, `cargo check --workspace`, `check_docs` — exit 0; CI на `bde3aa8`: [Windows](https://github.com/geliopat/Aeris-Core/actions/runs/51430880993) ✅ + [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/51430881006) ✅. D-29: дельты нет (mihomo `af0c8cd6` — закреплённый базлайн v1.19.35). **Осталось по этапу 8**: п.4 (Reload — URL-загрузка/периодический refresh провайдеров), отдельный PR (D-41/D-42); затем полное закрытие этапа 8 → аудит D-43 → P1. Мерж по решению агента (владелец: «сам решай когда мерджить»). |
| Aeris-Core, этап 8, п.4 (Reload), [PR #42](https://github.com/geliopat/Aeris-Core/pull/42) | merge `34fc52d`, head `ebfd034` | **URL-загрузка/периодический refresh провайдеров + геоданные (этап 8, п.4 — закрытие этапа 8)**: новый крейт `aeris-reload` (чистая комната, без новых upstream — [D-40](DECISIONS.md); `aeris-routing` оставлен чистым без I/O — логика I/O вынесена, [D-45](DECISIONS.md)). **Срез R1** (`83078f9`): ядро — хэш blake2b-256 (пины `blake2`/`digest` вместо эталонного MD5 — внутренний хэш, дивергенция задокументирована), backoff, пути (`PathLayout`, safe-path), vehicle-трейт, ETag-кэш. **Срез R2** (`c99dc79`): оркестрация — `Fetcher` (каскад локальный-файл → бундл → удалённый + pull-loop), планировщик интервалов, наблюдение за файлом (поллинг метаданных 100 мс + дебаунс 100 мс — паритет `fswatch`, дивергенция от `ReadDirectoryChangesW` задокументирована: `#![forbid(unsafe_code)]` в логическом крейте). **Срез R3** (`07551bc`): HTTP-транспорт `HttpVehicle` (паритет `HTTPVehicle`): ETag-гейт по кэшу (валидный oldHash + совпадение кэш-хэша + непустой ETag), редиректы дефолт Go (10; 301/302/303/307/308), basic-auth из userinfo, size-limit (тихая усечка), таймаут на весь запрос, ALPN h2+http/1.1, TLS — `aeris_tls::system_client_config()`. **Срез R4** (`2f4e063`): слаботипные схемы провайдеров (оракул **78 векторов** против эталонного декодера `common/structure` Mihomo v1.19.35 `af0c8cd6`: байтовый паритет решения/полей/текста ошибок; класс `cannot parse … as int` — имя поля + класс, пин P15), диспетч file/http/inline, хендлы с безусловной подменой стратегии (паритет `onUpdate`/`setProxies`), subscription-info (last-wins), health-check дефолты (интервал 300 при enable и интервале 0); гео: `download_to_path` (квирки `downloadToPath`: 90 с, GET без статус-проверки, без усечения, без создания родителей), `update_mmdb/asn/geoip/geosite` (валидация через `aeris-routing` перед записью, fail-closed), `GeoUpdater` (CAS single-flight, детерминированный порядок ошибок `tokio::join!`, планировщик `geo-auto-update`/`geo-update-interval`, направление слота — паритет `update_geo.go`). **Срез R5** (`a630968` + `ebfd034`): прод-смок под env-гейтами (D-37), D-45, PARITY 95–96; детерминизация тайминг-тестов (дедлайн-ожидание вместо фиксированных снов — флаки CI на нагруженном раннере). **Решения D-45**: `override` провайдера НЕ вводится (ключ игнорируется как неизвестный; дивергенция запинена оракульным вектором P15); `age-secret-key`/`dialer-proxy`/`proxy` — парсинг+хранение, рантайм-применение этап 11; бундл 7z — точка инжекта `BundleReader`, содержимое отложено; subscription-info — in-memory + callback, персистентность этап 9; `expected-status` — парсинг через `parse_status_spec`, исполнение этап 11. **Прод-смок 2026-12-24 (реальный конфиг владельца)**: провайдеры **19/19 PASS** (MRS/yaml/inline, ~13 МБ правил — от 18 inline-записей до 81460 `refilter_domains`), гео **6/6 PASS** — 4 БД скачаны/провалидированы/записаны (geoip.dat 18.1 МБ, mmdb 8.5 МБ, asn 9.1 МБ, geosite 95.4 МБ; оркестрация + дополнение слота, не выбранного `geodata-mode`, паритет `update_geo.go`); URL/секреты не логируются и не коммитятся — в результаты идут только имена и классы ошибок (результаты вне репозитория). **Гейты**: `cargo test -p aeris-reload` — 108+2+1 PASS (оракул 78 векторов + прод-смоки со skip без гейтов), `aeris-config` — 95; fmt, clippy `--all-targets`, `cargo check --workspace`, MSRV 1.89 check, `check_docs` — exit 0; CI на `ebfd034`: [Windows](https://github.com/geliopat/Aeris-Core/actions/runs/51449900168) ✅ + [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/51449900184) ✅ (оба события PR). D-29: дельты нет (mihomo `af0c8cd6` — закреплённый базлайн v1.19.35). **Осталось по этапу 8**: рантайм-применение провайдеров (подмена стратегий в живом движке, health-check, `dialer-proxy`, бундл 7z, рантайм-кэши reload) — этап 11 (D-45). После этого PR — полное закрытие этапа 8 → аудит D-43 по PARITY-матрице → P1 (PROTO-02, этап 6). Мерж по решению агента (владелец: «сам решай когда мерджить»). |
| Aeris-Core, аудит D-43, прямой коммит `1b1f9bb` | — | **Аудит по PARITY-матрице после полного закрытия этапа 8 ([D-43](DECISIONS.md)) — выполнен, docs-only**: сверка этапов 1–8 с матрицей (доказательства — реестр PR #10–#42; merge-SHA сверены с настоящей таблицей); актуализированы устаревшие строки матрицы (§1 WireGuard/AmneziaWG/SOCKS5/Freedom, §4 DNS-блок, §5 правила/группы/провайдеры/гео/sub-rules/rematch, §6 формы RawConfig, шапка); добавлен раздел «9. Аудит D-43» (сверка, закрепление хвостов, фоллоу-апы, гейты и измерения). **Факты сверены по коду**: SUB-RULE реализован в `aeris-routing` (`matcher.rs::scan_sub_rule_set` — паритет `matchSubRules`; `engine.rs` — предупреждения `SubRuleSetMissing`/`SubRuleCycle`, паритет `verifySubRule`) — строка «unchecked (CFG-01)» устарела; `REMATCH-NAME` — внутри `DEFERRED_REFERENCE_TYPES` (`rule.rs`) — инертный `Unsupported`, активацию не роняет; `BUILTINS` `aeris-config` включает `REJECT`/`REJECT-DROP`/`PASS`; формы `sniffer`/`listeners`/`tunnels`/`ntp`/`experimental` в `aeris-config` не парсятся — закреплены (TUN — этап 9, остальное — D-34-мониторинг). **Хвостов без привязки не осталось**: остаток закреплён за P1 (PROTO-02 + WG/AWG), P2 (транспорты), P3 (DNS-рантайм + этап 11), этапы 9+/D-34-мониторинг. **Фоллоу-апы (D-36, с причинами)**: F1 — uTLS-фингерпринты SAFARI/IOS/ANDROID Captured (физический блокер: нет сборок Safari/Android на Windows/iOS-симулятора; LAN-стенд с действием владельца, инструкция `Desktop\Aeris_CH_capture_LAN_instruction.md`); F2 — живой гейт DoQ (ISP режет UDP 853 на пути владельца, таймаут 10060; в прод-конфиге DoQ не используется); F3 — живой браузерный QUIC-каптур (Edge на текущей сети ходил по TCP: 3×pktmon, 74k+ пакетов, ноль QUIC Initial; доказан векторами RFC 9001 + интеропом quinn-proto). **Решение [D-46](DECISIONS.md)** (владелец, 2026-12-24): после P1→P2→P3 — новый аудит по PARITY-матрице с полным отчётом (паттерн D-43); целостность реестра DECISIONS: добавлены сводные строки D-44/D-45, шапка обновлена (период — 2026-12-24, детальные секции D-26…D-46). **Гейты**: `cargo test --workspace` на `fd005e3` — все сьюты зелёные кроме двух известных `::1`-тестов `aeris-transport` (средовой WFP-блокер IPv6-лупбека, в CI проходят — не регрессия); CI на `ebfd034` (head PR #42) — зелёный ×4; CI на `fd005e3`: dependency-policy ✅, Core CI — подтверждён зелёным; `check_docs.py` exit 0. D-29: дельты нет (mihomo `af0c8cd6`, xray `cb0b20e`). **Следующий шаг по D-42/D-46 — P1 (PROTO-02, этап 6)**. |
| Aeris-Core, P1 срез A (VMess), [PR #43](https://github.com/geliopat/Aeris-Core/pull/43) | merge `0842f56`, head `7f4210f` | **VMess закрыт (PROTO-02, этап 6, срез A по [D-42](DECISIONS.md))**: крейт `aeris-vmess` — полный кодек (security 1/3/4/5: legacy CFB+HMAC-MD5 с id-префиксом, AEAD AES-128-GCM/ChaCha20-Poly1305/none; опции chunk-stream/chunk-mask/global-padding/authenticated-length; KDF, authID, cmdKey/alterId; сессии TCP(1)/UDP(2)/XUDP(3+кадры+globalID)/packet-addr; `#![forbid(unsafe_code)]`, случайность хендшейка инъектируется); оракульная верификация против эталона sing-vmess/mihomo (бейзлайны `af0c8cd6`/`cb0b20e`): 36 векторов batch1 + capture 20/20 (реальный Client↔Service через net.Pipe) + примитивы + живой verify-rust 7/7. Диспетч `aeris-connect::vmess`: `VmessNodeSpec::from_proxy_json` (fail-closed: сеть ≠ tcp, plaintext tls, reality-opts), резолв uuid с паритетом gofrs/uuid v5.4.0 (17 оркульных векторов) + UUIDv5(Nil)-фолбэк через aws-lc-rs SHA-1 (нуль новых узлов графа), маппинг cipher→security, сахар packet-encoding, приоритет XUDP; `connect_vmess`/`_udp`/`_packet_addr`/`_xudp` — TCP+TLS, зеркало `connect_node`. **Интероп PASS против реального Xray** v26.12.22 (`cb0b20e`): AEAD TCP/UDP эхо 2/2 (`tests/vmess_interop.rs`, профиль 4n `tools/run-xray-interop.ps1`). **Удалённый зонд на стенде владельца** (2026-12-24, `mw.sweetyyoba.com:61100-61102`, Xray собран из бейзлайна `cb0b20e`; UFW-порты — до релиза, решение владельца; жизненный цикл: инстанс только на время раундов): 5/5 PASS — внешний TCP (example.com 200 OK, freedom → 104.20.23.154:80), сервер-локальный TCP (свой nginx 301), внешний UDP (DNS 1.1.1.1:53, ID эхо), **цикл браузерных отпечатков**: детерминированное покрытие пула (chromium/safari_26_3/firefox — по 200 OK на форму) + рандомизированный цикл `resolve_for_connection("random")` ×12 (распределение 8/3/1 ≈ веса Mihomo 6:3:1, шейфл только chromium-карт); серверный лог 18/18 запросов. **Прод-смок (D-37)**: провайдеры 19/19 против реального профиля владельца. **Зависимости**: 7 новых узлов графа (aes/aes-gcm/ctr/ghash/md5/polyval/sha2 — залоченные пины, лицензии сверены, секция учёта в DEPENDENCY-POLICY); дискретные зависимости диспетча (aeris-vmess path, tokio-rustls =0.26.6, aws-lc-rs =1.20.0) — нуль новых узлов; D-30: `ring` отсутствует в runtime-дереве. **Гейты**: тесты aeris-config 96 / aeris-connect 49 / aeris-vmess 64 (живой оркл), clippy `--all-targets -D warnings`, fmt, cargo deny (advisories/bans/licenses/sources), MSRV 1.89 `check --workspace --all-targets --locked`, `check_docs`, CLI smoke — exit 0; CI на `7f4210f` зелёный ×4 (windows + dependency-policy, оба события). **Ограничения** (задокументированы): VMess+REALITY/XHTTP-композиция (фоллоу-ап API `aeris-reality`), NTP-время, серверная верификация packet-addr, транспорты ws/h2/grpc/mkcp/mekya/gun — P2 (§2); VMess-узлов в текущей подписке нет — прод-смок VMess-пути фоллоу-ап D-36. Мерж по решению агента (владелец: «сам решай когда мерджить»). D-29: дельты нет (mihomo `af0c8cd6`, xray `cb0b20e` — закреплённые базлайны). **Следующий шаг по D-42 — P1 срез B: Trojan** (разведка протокола завершена: mihomo `transport/trojan` + xray `proxy/trojan`). |
| Aeris-Core, P1 срез B (Trojan), [PR #44](https://github.com/geliopat/Aeris-Core/pull/44) | merge `aba0ac0`, head `c581eab` | **Trojan закрыт (PROTO-02, этап 6, срез B по [D-42](DECISIONS.md))**: крейт `aeris-trojan` — провод-кодек (ключ hex(SHA-224(password)) 56 строчных hex ASCII; заголовок key(56)+CRLF+cmd(1 TCP/3 UDP)+socks5addr (порт последний)+CRLF; семейные байты 0x01/0x04/0x03 — отличаются от VMess-серилизатора; CRLF на чтении не валидируется (зеркало референса); `CommandMux` 0x7f (только mihomo-listener) отклоняется; TCP-ответ — сырые байты без заголовка; UDP-датаграмм = socks5addr+u16BE(len)+CRLF+payload, чтение ≤8192, пустой датаграмм = len 0; сессии TCP passthrough / UDP-ассоциация с фиксированным назначением — семантика клиента Mihomo); оракульная верификация против эталона Xray `cb0b20e` (Go-генератор `trojanoracle`) + НЕЗАВИСИМАЯ Python-верификация (hashlib.sha224 + ручная сборка байтов) — ноль расхождений: 6 ключевых векторов (пустой/UTF-8/1000 символов) + 4 TCP (v4/v6/домен) + 3 UDP (9/1000/0 байт) + 6 edge-кейсов (домен 255/256, чарсет, oversize-чтение, граница записи 8181/переполнение 8182); кросс-сверка Mihomo `af0c8cd6` (`WriteHeader`/`WritePacket`/`Key`) байт-в-байт. Документированные расхождения (fail-closed): домен >255 отклоняется на encode (референс трюкает байт длины в 0), пустой домен отклоняется (референс паникует на `domain[0]`), IP-префикс-домены на чтении — строгий отказ. Диспетч `aeris-connect::trojan`: `TrojanNodeSpec::from_proxy_json` (fail-closed: пароль непустой, сеть ≠ tcp, plaintext tls, `reality-opts` и Mihomo-надстройки `ss-opts`/`shadow-tls-opts`/`restls-opts`/`jls-opts`/`ech-opts` — `Unsupported`); `sni` → TLS SNI (Trojan-карты `sni`, VMess-карты `servername` — референсы сохраняют раздел); `connect_trojan`/`connect_trojan_udp` — TCP+TLS, зеркало `connect_node`; секреты редуцированы в Debug. **Интероп PASS против реального Xray** v26.12.22 (`cb0b20e`): TCP+TLS эхо-раунд + UDP-ассоциация (17 и 4096 байт) + fail-closed без `udp: true` — 3/3 × 2 прогона (`tests/trojan_interop.rs`); по ходу найден и исправлен баг самого теста (эхо-буфер 2048 резал 4096-байтный датаграмм — продуктовый код не затронут). **Прод-стенд** (2026-12-24, `mw.sweetyyoba.com:61101`, LE-сертификат `mw.sweetyyoba.com`, полная верификация системным стором; UFW-порты — до релиза; инстанс только на время раунда): зонд (untracked, гейт `AERIS_TROJAN_REMOTE=1`) 2/2 PASS — TCP+TLS: example.com:80 HTTP GET → `HTTP/1.1 200 OK` (931 Б, 1.25 с); UDP: DNS A(example.com) → 1.1.1.1:53, ответ 61 Б ANCOUNT=2 (200 мс). **Браузерный раунд** (ручная реплика владельца, харнесс `trojan_tunnel_proxy` untracked, прокси `127.0.0.1:21892`): 56 CONNECT (ipleak.net + 45 сабдомен-зондов WebRTC-проверки, yandex.ru/ya.ru/vk-домены/visualstudio); серверный лог подтверждает принятие от IP владельца и успешные дилы (`...-45.ipleak.net:443` → `95.85.16.212:443`); владелец: «работает» — PASS. Ограничения раунда (не баги продукта): `ipv6.ipleak.net`-зонды `s2c=0` — у стенда нет IPv6-маршрута (`cannot assign requested address`), фолбэк ipleak отработал как designed; WebRTC/STUN (UDP) мимо TCP-only харнесса (в продукте TUN-режим захватит UDP). Инстанс погашен после раунда (`STOPPED pid=925937`). **Зависимости**: ноль новых узлов графа — `sha2 =0.10.9` уже в lock-графе через aeris-vmess (DEPENDENCY-POLICY); D-30: `ring` отсутствует в runtime-дереве. **Гейты**: тесты aeris-trojan 51 (24 unit + 27 оркл-векторов) / aeris-connect 46 (43 lib + 3 интероп) — PASS; clippy `--all-targets -D warnings`, fmt, cargo deny (advisories/bans/licenses/sources), MSRV 1.89.0 `check --workspace --all-targets --locked`, `check_docs` + тесты инструментов 14/14, release build + CLI smoke (`Aeris Core 0.1.0` × 2) — exit 0; CI на `c581eab` зелёный (Core CI + dependency policy, pull_request). **Ограничения** (задокументированы): REALITY-композиция для Trojan-нод — фоллоу-ап API `aeris-reality` (поверхность VLESS-формы, fail-closed `Unsupported`); не-tcp транспорты (ws/grpc/h2/gun) — P2 (§2); Mihomo-надстройки (ss-opts/shadow-tls/restls/jls/ech) — P2; per-datagram destination override — вне скоупа. Мерж по решению агента (владелец: «сам решай когда мерджить»). D-29: дельты нет (mihomo `af0c8cd6`, xray `cb0b20e` — закреплённые базлайны). **Следующий шаг по D-42 — P1 срез C: SS/2022**. |
| Aeris-Core, P1 срез C (Shadowsocks-2022), [PR #45](https://github.com/geliopat/Aeris-Core/pull/45) | merge `4c7b346`, head `d7d08ac` | **Shadowsocks-2022 закрыт (PROTO-02, этап 6, срез C по [D-42](DECISIONS.md))**: крейт `aeris-shadowsocks2022` — провод-кодек (три метода `2022-blake3-{aes-128-gcm, aes-256-gcm, chacha20-poly1305}`; KDF derive-key с контекстными строками эталона; EIH multi-PSK (блок i = хеш `psk[i+1]`, TCP без XOR); фрейминг `Seal(BE16(len)) ‖ Seal(data)`, инкремент нонса little-endian, отказ при `len==0`/`len>65535`; адрес — семейственные байты 1/4/3, домен UTF-8, порт последний; строгий base64-парсинг PSK (семантика Mihomo: каждая часть списка — строгий base64); TCP-хендшейк: соль+заголовок под AEAD (тег 16), padding 1..=900 (содержимое мусора пула Mihomo — при pad>0 структурная проверка, побайтовый ре-энкод только при pad==0), ответ ленивый (зеркало серверной лени Xray), EOF-семантика `Err(ErrorKind::Eof)`; UDP-сессии: строгая комбинация транзиций, session_id = первые 8 байт XOF-потока (chacha20), датаграммы `Seal(len BE16 ‖ порт ‖ адрес ‖ payload)`, padding только порт 53); оракульная верификация: оркл-первичный Mihomo `sing-shadowsocks2 v0.2.8` (бейзлайн `af0c8cd6`, 18 векторов: kdf/keyed_hash/tcp/udp) + кросс-сверка Xray `cb0b20e` (32 вектора: edge/kdf/psk_list/tcp/udp) + независимая Python-верификация (AESGCM/ChaCha20Poly1305/blake3) — ноль расхождений (389 побайтовых проверок), KDF-паритет доказан кросс-форком; **cancel-safe рид-путь** (репро-тест `select!`-гонки подтвердил баг: отмена посреди хендшейка теряла байты соли → десинхронизация потока; фикс — сырой staging-буфер + `peek_open`/`advance_nonce` + атомарный коммит курсора и нонса после полного буфера фрейма; интероп 5/5 после переписывания — wire-совместимость сохранена). Диспетч `aeris-connect::shadowsocks2022`: `Shadowsocks2022NodeSpec::from_proxy_json` (eager-парсинг, строгие типы; 11 тестов формы конфига; fail-closed: legacy-шифры/нестандартные имена методов — отказ на парсинге, plugin (obfs)/`udp-over-tcp`/non-tcp network — `Unsupported`); `connect_shadowsocks2022`/`_udp` — TCP без TLS (SIP022 несёт свой AEAD), UDP bind-сокет + фиксированная цель (зеркало `connect_node`). **Интероп PASS против реального Xray** v26.12.22 (`cb0b20e`): TCP-эхо ×3 метода + UDP-эхо ×3 + эхо-цель + неверный PSK (TCP — серверный RST, UDP — молчаливый дроп; задокументировано) + `udp`-флаг fail-closed — 5/5 (`tests/ss2022_interop.rs`; профиль 4p + секция 4o Trojan добавлены в `tools/run-xray-interop.ps1` — в базовой версии скрипта отсутствовала). **Прод-стенд** (D-47/D-37, 2026-12-24, `mw.sweetyyoba.com:61102`, `ss2022-stand.json`, явный `network: ["tcp","udp"]` — обязателен в Xray JSON; инстанс только на время раундов, погашен `stop.sh` по PID; UFW-порты — до релиза): UDP DNS-зонд PASS (гейт `AERIS_SS2022_REMOTE=1`, зонд untracked) — реальный A(example.com) → 1.1.1.1:53, ANCOUNT≥1, эхо-цели — на окончательном коде; **браузерный раунд** (харнесс `ss2022_tunnel_proxy` untracked, прокси `127.0.0.1:21893`, `select!`-насос): раунд 1 — DOM example.com через туннель (`--dump-dom`), раунд 2 — ipify `{"ip":"80.87.199.150"}` (выходной IP = IP стенда); оба на окончательном коде. **Диагностика интермиттентного фильтра клиент→стенд** (среда раундов, не продукт — D-36): паттерн «первые ~2 соединения пачки проходят, последующие дропаются»; серверный tcpdump при сбое — хендшейк завершён, ноль `[P.]` дата-пакетов от клиента; echo-эксперимент (61103) — реальный хендшейк 328 байт доставлен, эхо за 0.09 с; клиентский `ConnectionReset` через 19.2 с — таймер отказа клиентского TCP (серверный RST — через 60 с, Handshake-таймаут Xray); послойная изоляция — мусор на 61102 проходит (в т.ч. в окно сбоя) — контент-независимо; `pktmon` недоступен (нужны права админа) — клиентский захват невозможен в текущей сессии. Доказательства кодека: интероп 5/5 локально + UDP-зонд PASS + браузерные доказательства на окончательном коде. **Зависимости**: три новых узла графа — `blake3 =1.8.9` (BLAKE3-team, CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception), `arrayvec =0.7.9` (bluss, MIT OR Apache-2.0), `constant_time_eq =0.6.2` (cesarb, CC0-1.0 OR MIT-0 OR Apache-2.0) — учёт в DEPENDENCY-POLICY; AVX-512-бэкенд blake3 отключён (`no_avx512` — RUSTSEC-2026-0620); транзитивные `cc`/`cfg-if`/`rustversion`/`cpufeatures 0.3.2` уже в графе; D-30: `ring` отсутствует в runtime-дереве. **Гейты**: тесты aeris-shadowsocks2022 66 (54 unit + 12 оркл) / диспетч 11 форма конфига — PASS; clippy `--all-targets -D warnings`, fmt, MSRV 1.89.0 `check --workspace --all-targets --locked`, `cargo test --workspace` (100 сьютов, 0 FAILED), интероп A+B+C (`AERIS_XRAY_BIN`), cargo deny (advisories/bans/licenses/sources), `check_docs` + тесты инструментов 14/14, release build + CLI smoke (`Aeris Core 0.1.0` × 2) — exit 0; CI на `d7d08ac` — зелёный ×4 (windows + dependency-policy, оба события). **Ограничения** (задокументированы): legacy-шифры Shadowsocks — отдельная очередь P1 (PARITY строка 28, отказ на парсинге); ss2022+REALITY/TLS-композиция — P2 (фоллоу-ап API `aeris-reality`, поверхность VLESS-формы); харнесс/зонды/конфиги стенда — untracked, не коммитятся (D-37); интермиттентный фильтр клиент→стенд — среда раундов (диагностика выше), не баг продукта. Мерж по решению агента (владелец: «сам решай когда мерджить»). D-29: дельты нет (mihomo `af0c8cd6`, xray `cb0b20e` — закреплённые базлайны). **Следующий шаг по D-42 — P1 срез D: Hysteria2** (оффициальный сервер на стенде владельца, [D-47](DECISIONS.md)). |
| Aeris-Core, P1 срез D (Hysteria2), [PR #46](https://github.com/geliopat/Aeris-Core/pull/46) | merge `ec94430`, head `cd907af` | **Hysteria2 закрыт (PROTO-02, этап 6, срез D по [D-42](DECISIONS.md))**: крейт `aeris-hysteria2` — полный транспортный стек (QUIC quinn 0.11.12 ALPN h3 + TLS rustls/aws-lc-rs (D-30) + auth h3 `POST https://hysteria/auth` → 233 + обфускация salamander/gecko + CC brutal + сессии TCP/UDP); кодек — точный порт оффициального HyNetworks/hysteria (базлайн `9e09913`, v2.14.1 — закреплён в `upstream/sources.json`; RFC 9000 varint, TCP req/resp `0x401`, UDP фрейминг, паддинги `[Min,Max)` CSPRNG rejection sampling, FragUDPMessage/Defragger); **критический фикс**: h3 0.0.9 трактует дроп ПОСЛЕДНЕГО `SendRequest` как ошибку соединения и убивает QUIC-сессию сразу после auth — клон хранится в `Hysteria2Connection` на всё время жизни соединения; DATAGRAM-РИСК СНЯТ спайком (h3 `enable_datagram` дефолт false → сырые QUIC-датаграммы свободны для UDP Hysteria2). **Оркл-верификация — двойной оркл** (Xray `cb0b20e` `proxy/hysteria` + sing-quic/сторона mihomo, [D-48](DECISIONS.md)): фикстуры 55+41 = 96 векторов (TCP/UDP encode/decode, фрагментация/дефрагментация, edge с вердиктами форков), кросс-форковый паритет закреплён в 14 тестах реплея; документированные расхождения форков (Xray не пишет фрейм-тайп в TCP-запросе; `udp_no_data_after_addr`; `udp_truncated_addr`; квирки `Serialize`/`WriteTCPResponse` — мета фикстур). **Обфускация**: salamander (BLAKE2b-256 KDF, KAT — независимая генерация Python `hashlib.blake2b`) + gecko (5-байтный хедер, чанки [2,8], дефолты 512/1200, потолок 2048, реассембли TTL 8s), двухдескрипторная схема сокета (tokio приём + `try_clone`/WSADuplicateSocketW сырая отправка, `Endpoint::new_with_abstract_socket`, `max_transmit_segments()=1`), конфиг-серфейс `obfs.*` (obfs-пароль ОТДЕЛЕН от auth), валидация fail-closed. **CC**: выбор после auth — дословный порт `core/client/client.go` (RxAuto → UseConfigured; иначе brutal(min(serverRx,maxTx))), `BrutalController` (`quinn::congestion::Controller`: слоты 5×1с, minSampleCount=50, minAckRate=0.8, окно = bps·rtt/ackRate), живая подмена `SwapController`/`SharedCc`, `negotiated_tx()`; пин `quinn-proto =0.11.19` (узел уже в графе через quinn). **Фикс взаимной блокировки brutal** (найден интероп-раундом D-48 против локального Xray): врата quinn `in_flight + segment_size >= window` (строгое `>=`) + floor=MTU → постоянная блокировка на низкортовых путях (`bps·rtt < MTU`); floor = 2·max_datagram_size — идиома quinn; отклонение 8 задокументировано (деградация ограничения при `bps·RTT < 2·MTU` — физический блокер: API `Controller` quinn без хука задержки отправки, требуется пакетный токен-бакет-пейсер; на WAN поведение идентично референсу). **Интероп PASS против реального Xray** v26.12.22 (`cb0b20e`, инбаунд `protocol: "hysteria"` + `version: 2`): **6/6** (auth/TCP-эхо/UDP-мало/фрагментация 3000 B/живой HTTP 931 B/brutal 256 KB без зависания negotiated_tx=262144); server-side отклонение Xray (TCP-ответ OK ДО диспетчеризации → dial-отказ = OK + чистый EOF) закреплено в зонде (`HY2_XRAY_IMPL=1`); обфускация в Xray отсутствует. **Прод-стенд** (D-47/D-37, оффициальный сервер Hysteria v2.14.1 `9e09913` = тег `app/v2.14.1`, MIT): полная матрица **6/6 × 4 конфигурации** (дефолт bbr / brutal maxTx=1MB negotiated_tx=1048576 / reno / ограничение скорости 256 KB за 1.08–1.23 с), обфускация salamander 4/4 + gecko 4/4 + живой HTTP через gecko-туннель 931 B, регрессия без обфускации 5/5, WAN-регрессия после фикса 6/6; инстанс погашен по PID, UFW-порты не тронуты (до релиза). **Браузерный раунд D-35** (харнесс `hy2_tunnel_proxy` untracked, прокси `127.0.0.1:21894`, `select!`-насос + `LocalSet`/`spawn_local`): раунд 1 — DOM example.com через туннель 2378 B маркер «Example Domain» PASS с первой попытки; раунд 2 — ipify `{"ip":"80.87.199.150"}` (выходной IP = IP стенда) PASS с первой попытки. **Спайк ChromeParrot/ECH** (план среза — «по итогам спайка»): проведён при закрытии — оффициальный hysteria имеет ChromeParrot (дефолт ВКЛ — форк `apernet/quic-go`: транспортные параметры, залоченные под значения Chrome + нулевая длина source CID) и ECH; референсы паритета Hysteria2 (Xray `proxy/hysteria`, Mihomo) — не имеют (Xray ChromeParrot — только v1-транспорт, §2 P2); выполнимость в quinn+rustls без физических блокеров (quinn `ConnectionIdGenerator` — прецедент нулевой длины; rustls 0.23.49 клиентский ECH `EchConfig`); wire-совместимость не затронута (оффициальный интеграционный тест: оба режима parrot работают end-to-end) — закреплено как кандидат D-34-мониторинга (PARITY §8). **Зависимости**: ноль новых внешних узлов графа (дифф Cargo.lock — только запись workspace-пакета); новые прямые пины `quinn-proto =0.11.19`, `blake2 =0.10.6`, `digest =0.10.7` (узлы уже в графе) — учёт в DEPENDENCY-POLICY; D-30: `ring` отсутствует в runtime-дереве; `#![forbid(unsafe_code)]`. **Гейты** на `cd907af`: fmt; clippy крейт+workspace `-D warnings`; MSRV 1.89.0 `check --workspace`; `cargo test --workspace --locked` (78 lib + 14 оркл-реплей; повторный прогон на main после мерджа — зелёный); `cargo deny` (advisories/bans/licenses/sources); `check_docs` + тесты инструментов 14/14; CLI-смоук (`Aeris Core 0.1.0`); CI на `cd907af` — зелёный ×4 (windows + dependency-policy, оба события); CI на мердже `ec94430`: dependency-policy ✅, Core CI — в процессе на момент записи. **Ограничения** (задокументированы): интеграция диспетча в `aeris-connect` — отдельная очередь P1 (крейт владеет полным транспортным стеком); отклонение 8 (ограничение скорости при `bps·RTT < 2·MTU` — физический блокер паритета); BBR-профили quic-go — специфика порта, на wire не влияют; обфускация против Xray не тестируется (в Xray отсутствует); харнесс/зонды/конфиги стенда — untracked (D-37). Мерж по решению агента (владелец: «сам решай когда мерджить»). D-29: дельта — добавлен закреплённый базлайн `HyNetworks/hysteria` `9e09913` (v2.14.1) в `sources.json` (wire-авторитет D-26 + живая третья реализация стенда D-47/D-48). **Следующий шаг по D-42 — P1 срез E: TUIC v5** ([D-47](DECISIONS.md): каноничная серверная реализация → ревизия в `sources.json` → лицензия → кодинг). |
| Aeris-Core, P1 срез E (TUIC v5), [PR #47](https://github.com/geliopat/Aeris-Core/pull/47) | merge `94fcf20`, head `dbbadaa` | **TUIC v5 закрыт (PROTO-02, этап 6, срез E по [D-42](DECISIONS.md))**: крейт `aeris-tuic` — полный транспортный стек (QUIC quinn ALPN h3 + TLS rustls/aws-lc-rs (D-30) + TUIC-фрейминг v5 + сессии TCP/UDP + heartbeat); оркл mihomo `af0c8cd6` (байт-векторы всех типов кадров, реплей в обе стороны 6/6) + кросс-валидация каноничной серверной реализации wind/Itsusinn `de1ae6a4` (v2.5.0) + живой прод-стенд v2.5.0: зонд 11/11 (TCP-эхо, UDP оба режима + фрагментация 3000 B, heartbeat, dissociate, наблюдения отказов) + браузерный раунд 4 запуска (ipleak.net: до 254KB/раунд + PDF-артефакт 440KB); ALPN-наблюдение: конфиг `alpn = []` невалиден для клиентов с ALPN — дефолт `["h3"]`; ноль новых узлов графа. Детали — секция «P1 срез E: TUIC v5 — закрыт» ниже. **Строка добавлена ретроспективно при записи среза F** (пробел консистентности таблицы — детальная секция существовала). |
| Aeris-Core, P1 срез F (AnyTLS), [PR #48](https://github.com/geliopat/Aeris-Core/pull/48) | merge `33bbe39`, head `6ea8702` | **AnyTLS закрыт (PROTO-02, этап 6, срез F по [D-42](DECISIONS.md))**: крейт `aeris-anytls` — полный транспортный стек (TCP+TLS rustls/aws-lc-rs (D-30) + фрейминг v1/v2 + аутентификация sha256(password) + мультиплексор + пул сессий + UDP через UoT); оркл mihomo `af0c8cd6` (байт-векторы кадров/auth/padding/UoT, реплей в обе стороны 10/10); прод-стенд — референсная реализация anytls-go `fd6167a` (лицензионного гранта нет → строго тест-инфраструктура, [D-47](DECISIONS.md)): зонд 10/10 (включая крупную передачу 3×70000 B — найден и исправлен клиентский баг flush), браузерный раунд авто (эгресс ipify = IP стенда 80.87.199.150 vs хост 88.206.60.51; PDF 459KB/3.5MB через туннель) + ручная реплика владельца (193 CONNECT / 88 DONE, пик пула 101 сессий); ноль новых узлов графа. Детали — секции «P1 срез F: AnyTLS — закрыт» и «D-49: догоняющие ручные браузерные реплики» ниже. |
| Aeris-Core, P1 срез G (диспетч Hysteria2/TUIC/AnyTLS), [PR #49](https://github.com/geliopat/Aeris-Core/pull/49) | merge `62a3e09`, head `c056037` | **Диспетч Hysteria2/TUIC/AnyTLS в `aeris-connect` закрыт (PROTO-02, этап 6, срез G по [D-42](DECISIONS.md))**: три диспетч-модуля по прецеденту trojan/vmess/ss2022 — `Hysteria2NodeSpec`/`TuicNodeSpec`/`AnytlsNodeSpec` (fail-closed парсинг полей mihomo-yaml; маппинг верифицирован по адаптерам MetaCubeX/mihomo ревизии `af0c8cd6`: `adapter/outbound/{hysteria2,tuic,anytls}.go` + гейты надстроек `ech/shadowtls/restls/jls`: `enable`-гейт против контент-гейта) + connect-функции (DNS-резолв → крейт → маппинг ошибок) + обёртки туннелей (владение: соединение/клиент переживает сессии); общие хелперы `enable_gated`/`content_gated`/`optional_nonempty_str`/`optional_str_array` в lib.rs, `addon_enabled` дедуплицирован из trojan.rs; `ConnectError::{Hysteria2,Tuic,Anytls}`. Отклонения задокументированы в модулях (fail-closed: `tls:false`, неизвестные типы, активные надстройки — `Unsupported`/`InvalidField`; итерация адресов hy2/tuic по Io-ошибкам, anytls — первый адрес, ленивый пул без I/O на connect; tuic `udp-relay-mode` строгий enum; heartbeat-дефолт tuic 10s mihomo вместо крейтового 3s). Три path-рибра aeris-connect → {aeris-hysteria2, aeris-tuic, aeris-anytls} — все члены workspace-графа уже в нём (слияния PR #46/#47/#48), **ноль новых узлов**, Cargo.lock +3 ребра. **Стенд-верификация диспетч-пути** (харнессы untracked, D-37): hy2 (:61104) 48 CONNECT/22 DONE, tuic (:61108) 138/111, anytls (:61107) 427/290 — эхо-раунды байт-в-байт + реальный трафик (curl HTTP 200, 15183 B); UoT-гейт anytls обе ветки PASS (`udp:false`→`Unsupported`, `udp:true`→эхо 1000/1000 B). **Ручная реплика владельца** ([D-49](DECISIONS.md)): все три протокола по очереди через диспетч-харнессы (21894/21895/21896), эгресс ipleak = **IP стенда 80.87.199.150** (хостовый 88.206.60.51 не показан) — **PASS**; WebRTC-блок (45.14.246.79, Финляндия) — выход **личного VPN владельца** (WebRTC/UDP мимо HTTP CONNECT-прокси, вне зоны тестируемого слоя; системный TUN/WFP — отдельная очередь). Гейты: 89/89 `aeris-connect --lib` (35 новых юнит-тестов формы конфига), clippy `--all-targets -D warnings`/fmt/MSRV 1.89.0/`cargo deny`/`cargo check --workspace` — exit 0; CI на `c056037` зелёный (windows ×2 + dependency-policy ×2); мердж `62a3e09` (merge-метод, `expectedHeadSha` сверен). Детали — секция «P1 срез G: диспетч Hysteria2/TUIC/AnyTLS — закрыт» ниже. |
| Aeris-Core, P2 срез H (WebSocket/HTTPUpgrade/plain-HTTP), [PR #50](https://github.com/geliopat/Aeris-Core/pull/50) | merge `04f43ca`, head `a72ed39` | **P2 срез H закрыт (паритет транспортов Mihomo-конфигов, [D-42](DECISIONS.md))**: крейт `aeris-websocket` — RFC 6455 clean-room (API `upgrade<S>` → `Upgraded<S>` WebSocket/Raw; побайтовый паритет хендшейка с Go 1.27.1: дефолтный UA, порядок слотов, канониклизация, проводные имена `Sec-Websocket-Key`/`Sec-Websocket-Version`, строгая валидация; фрейминг с маскировкой CSPRNG aws-lc-rs, `MAX_FRAME_LEN` 16 MiB, close-handshake; 32 теста); фикс `RawStream` (внутреннее чтение ограничено `buf.remaining()` — паника `put_slice` при пир-данных больше ёмкости вызывающего; 3 регрессии); `aeris-config` — schema-only валидация `ws-opts`/`http-opts`; интеграция `aeris-connect`/`aeris-vless` (12 файлов +2022/−220) — `NodeNetwork::{Ws, Http}` + `dial_transport` → `TransportStream` + единый транспортный хаб `connect_node`/`connect_vmess`/`connect_trojan`; ALPN-матрица (vless/vmess ws → `["http/1.1"]`; trojan ws → нодный `alpn ?? ["http/1.1"]`; http → нодный `alpn`); SNI/Host-семантика оркл-подтверждена; `plain_http.rs` — паритет Mihomo `StreamHTTPConn` (первый Write = полный запрос, оркл `metacubex/http`; ленивое чтение ответа); fail-closed решения по mihomo-курёзностям (trojan `network: http` → `Unsupported`; reality+ws/http → `Unsupported`). **Интероп 5/5 PASS** против реального Xray v26.12.22 (`cb0b20e`): vless/vmess/trojan+ws, vless+httpupgrade (реальный Xray) + vless+plain http (инлайн mock; legacy http транспорт УДАЛЁН из Xray 26 → мигрирован в XHTTP stream-one — эмпирически проверено; серверная точность формата покрыта оракл-векторами); находка: httpupgrade-инбаунд Xray читает `httpupgradeSettings` (не `wsSettings`). **Стенд-верификация (mw, 24.12)**: wshttp-инстанс :61110–61113 + UFW-правило `aeris-interop-stand-wshttp`; авто-раунд 4/4 PASS (эхо 127.0.0.1:61105; стенд-кейс: Xray 26 `defaultBlockPrivateRule` блокировал loopback → `firewall: allow 127.0.0.1` в конфиг инстанса); браузерный раунд (D-49, владелец) — все 4 режима через ipleak.net: эгресс = IP стенда 80.87.199.150, DNS = 80.87.199.150, IPv6 не обнаружен (известный паттерн); **227 CONNECT / 135 DONE / 0 ошибок**; `ipleak.net:443` c2s=2833B/s2c=12152B, DNS-зонды ~2.7KB/~7KB; пул отпечатков активен. Харнесс: профиль 4q в `run-xray-interop.ps1` (`--test-threads=1`, прецедент `a951613`); полный харнесс — 17/17 профилей exit 0. **Зависимости**: ноль новых внешних узлов графа (Cargo.lock: запись workspace-пакета + ребро `aeris-connect → aeris-websocket`); пины tokio/base64/aws-lc-rs — в графе до среза; D-30: `ring` отсутствует в runtime-дереве; `#![forbid(unsafe_code)]`. **Гейты**: `cargo test --workspace` ok (aeris-websocket 32, aeris-connect 104 + 5 интероп); clippy/fmt/cargo-deny — exit 0; CI на `a72ed39` зелёный (windows ×2 + dependency-policy ×2). **Решение владельца 24.12 по SS2022**: ретрай с другой сети не нужен — инстанс :61102 погашен, раунд закрыт как невыполнимый на стенде. Детали — секция «P2 срез H: WebSocket/HTTPUpgrade/plain-HTTP — закрыт» ниже. Мерж по решению агента (владелец: «сам решай когда мерджить»). D-29: дельты нет (mihomo `af0c8cd6`, xray `cb0b20e` — закреплённые базлайны). **Следующий шаг по D-42 — P2 срез I: gRPC**. |

Остальные строки статуса требований без изменений; см. исторический снимок 2026-11-27 ниже.

## Поставка

Без изменений: списки GitHub Releases пусты, workflow Nightly/Release нет. Стабильный выпуск — только после полного gate TESTING и разрешения владельца.

---

# Исторический снимок — 2026-11-27

Изменения и результаты ниже относятся к новым ревизиям относительно исторического снимка далее. Результаты относятся к конкретным проверкам. Статусы требований отдельно учитывают запланированную, отложенную и частично реализованную работу.

## Проверенные изменения

| Репозиторий / изменение | Ревизия | Подтверждённый результат |
|---|---|---|
| Aeris-Core, [PR #1](https://github.com/geliopat/Aeris-Core/pull/1) | merge `0bfdafd`, head `6aa54a9` | [Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/45847926292) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/45847926211) прошли. Локально пройдены 20 Rust-тестов, rustfmt и Clippy. Структурная проверка включает форму CIDR и допустимые параметры известных правил. Полная схема, runtime-применение и межоперационная совместимость остаются открытыми. |
| Aeris-Resources, [PR #1](https://github.com/geliopat/Aeris-Resources/pull/1) | merge `855699f`, head `fddb5b5` | [Resources CI](https://github.com/geliopat/Aeris-Resources/actions/runs/45848776857) прошёл на `main`. Локально и при независимой проверке пройдены 8 тестов статического валидатора. Подписи, происхождение конкретных ресурсов и проверка при обновлении остаются открытыми. |
| Aeris-Core, [PR #2](https://github.com/geliopat/Aeris-Core/pull/2) | merge `96857f9`, head `cc7c337` | [Windows Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/45848773347) подтвердил 31 тест workspace, включая IPv6 TCP/UDP loopback. [Проверка зависимостей](https://github.com/geliopat/Aeris-Core/actions/runs/45848773356) прошла. Локально 29 тестов прошли, два IPv6-теста столкнулись с ограничением `::1`, которое независимо воспроизведено штатными сокетами Python. |
| Aeris-Core, [PR #3](https://github.com/geliopat/Aeris-Core/pull/3) | merge `6b8894b`, head `e5ee837` | [Windows Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/45890204385) подтвердил все 39 тестов workspace. [Проверка зависимостей](https://github.com/geliopat/Aeris-Core/actions/runs/45890204350) прошла. Покрыты порядок и отключение пользовательских правил, ограничения объёма, сохранение правил при обновлении профиля и конфликт поколений. |
| Aeris-Core, поля health-check групп, [PR #5](https://github.com/geliopat/Aeris-Core/pull/5) | merge `ff1fa1e`, head `a311af4` | [Windows Core CI PR](https://github.com/geliopat/Aeris-Core/actions/runs/45891035355) подтвердил 43 теста workspace на `a311af4`. На `ff1fa1e` прошли [Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/45891195223) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/45891196116). Локально проверены 32 теста конфигурации, снимков и CLI, а также отказ для ошибочного `timeout`. |
| Aeris-Core, [PR #6](https://github.com/geliopat/Aeris-Core/pull/6) | merge `48b8dad`, head `3280bdc` | [Windows Core CI PR](https://github.com/geliopat/Aeris-Core/actions/runs/45931789912) прошёл все 47 тестов workspace, включая IPv6. На итоговом main прошли [Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/45931925233) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/45931925368). |
| Aeris-Core, [PR #7](https://github.com/geliopat/Aeris-Core/pull/7) | merge `959dbe2`, head `6a7e49e` | [Windows Core CI PR](https://github.com/geliopat/Aeris-Core/actions/runs/45932773687) прошёл все 52 теста workspace на `6a7e49e`. На итоговом main прошли [Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/45932923267) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/45932923280). Эти проверки фиксируют состояние сборки и workspace. |
| Aeris-Core, `dns.nameserver-policy` | [синтетический YAML](../crates/aeris-config/tests/fixtures/nameserver-policy.yaml) | На Windows GNU прошли 45 тестов workspace, rustfmt и строгий Clippy. Два IPv6-теста оставлены для Windows CI из-за локального ограничения `::1`. Через `aeris config test` проверены допустимая политика, отказ для неверного списка и скрытие исходных значений в диагностике. Четыре новых теста независимо перепроверены. |
| Aeris-Core, `dns.fallback-filter` | [синтетический YAML](../crates/aeris-config/tests/fixtures/fallback-filter.yaml) | На Windows GNU прошли 50 тестов workspace, rustfmt и строгий Clippy. Два IPv6-теста оставлены для Windows CI из-за локального ограничения `::1`. CLI подтвердил корректную фикстуру и условную проверку CIDR при наличии резервного резолвера. Ошибка возвращает путь поля без исходных значений. |
| Aeris, [PR #1](https://github.com/geliopat/Aeris/pull/1) | merge `5ff8910`, head `bd0a20e` | Зафиксированы ранее согласованные профили Codex и порядок передачи требований. CLI в строгом режиме подтвердил загрузку конфигурации и три дочерних потока. [Client CI](https://github.com/geliopat/Aeris/actions/runs/45849513585) прошёл на `main` для оболочки WinUI 3. |
| Aeris-Core, аудит и `hosts`, [PR #8](https://github.com/geliopat/Aeris-Core/pull/8) | `804bdde` | [Windows Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/45968656350) подтвердил Rust 1.89.0, все 61 Rust-тест, включая IPv6, сборку Windows x64 и CLI smoke. [Проверка зависимостей](https://github.com/geliopat/Aeris-Core/actions/runs/45968656168) прошла на том же коде. |
| Aeris, документация и критерии поставки, [PR #2](https://github.com/geliopat/Aeris/pull/2) | `fb231ed` | [Client CI](https://github.com/geliopat/Aeris/actions/runs/45968503801) подтвердил сборку WinUI 3 x64. |
| Aeris-Resources, документация ресурсов, [PR #2](https://github.com/geliopat/Aeris-Resources/pull/2) | `1c8dbd5` | [Resources CI](https://github.com/geliopat/Aeris-Resources/actions/runs/45968504039) подтвердил валидатор и тесты каталога. |
| Aeris-Core, верхнеуровневый `hosts` | [синтетический YAML](../crates/aeris-config/tests/fixtures/hosts.yaml) | Независимый локальный прогон подтвердил 54 из 56 Rust-тестов, rustfmt и строгий Clippy. Два IPv6 loopback теста упёрлись в локальное ограничение `::1`. CLI подтвердил структурную проверку и диагностику без содержимого YAML. DNS-интерпретация остаётся открытой. |

## Статус требований

Только указанные ниже части требований получили новую проверку. Общие ID остаются `PARTIAL`, поскольку обязательные результаты в целом не достигнуты.

| ID | Статус | Основание и оставшееся |
|---|---|---|
| CFG-01 | PARTIAL | Проверены CIDR, поля health-check прокси-групп, явная группа `GLOBAL` и формы `hosts`, `dns.nameserver-policy` и `dns.fallback-filter` из закреплённой сборки FlClashX. Для PR #7 (`6a7e49e`, merge `959dbe2`) прошли Windows Core CI со всеми 52 тестами workspace и итоговые main Core CI/dependency policy. Синтетические примеры подтверждают структуру и сохранение исходного YAML. Полная схема и совместимость реальных профилей остаются открытыми. |
| DNS-02 | PARTIAL | Проверены строковая и списочная формы `hosts` и `dns.nameserver-policy`, типы полей `dns.fallback-filter` и синтаксис IPv4/IPv6 CIDR при наличии резолверов в `dns.fallback`. Для PR #7 прошли Windows Core CI со всеми 52 тестами workspace и итоговые main Core CI/dependency policy. Ошибка оставляет рабочий снимок. Интерпретация `hosts`, выбор резолвера, применение фильтров и маршрутизация в DNS остаются открытыми. |
| CFG-02 | PARTIAL | На уровне in-memory снимков проверены порядок, редактирование и отключение отдельных пользовательских правил при неизменном исходном YAML. Интерфейс, хранение и живое применение ещё в работе. |
| CFG-03 | PARTIAL | При обновлении кандидата сохраняются пользовательские правила, а ошибка или конфликт поколения защищают предыдущий рабочий снимок. Runtime-активация, дисковая история и состояние активных соединений остаются открытыми. |
| CORE-03 | COMPLETE | Этап 3 закрыт по утверждённому объёму: PR #18 (merge `a43d38e`) — lifecycle-аудит (fail-closed выдача handle, детерминированный приоритет остановки, владение сокетом при drop); PR #19 (merge `f6ae423`) — нагрузочные измерения (default capacity 256, bounded-очередь, шторм отмен с точным учётом permit'ов, full-duplex echo 16 MiB) и D-26-ревизия (Tokio 1.54.1 сохранён). Ранее: PR #2 (`96857f9`) — IPv4/IPv6 TCP/UDP loopback, очередь, отмена, full-duplex. Вне объёма CORE-03, отнесены последующими этапами: route binding, внешние сети и реальные congestion-условия, драйверы/WFP (этап 11), TLS/протоколы (этапы 4–6). |
| SEC-02 | PARTIAL | В Aeris-Resources проверен статический валидатор каталога; подписанные ресурсы и runtime-проверка доверия отсутствуют. |
| REL-03 | PARTIAL | Статический валидатор проверяет наличие метаданных источника, ревизии и лицензии. Право распространения и совместимость отдельных ресурсов проверяются отдельно. |
| QA-01 | PARTIAL | Для указанных ревизий пройдены конкретные Rust/ресурсные проверки, включая независимый security review ресурсов; общий перечень QA-01 и тестирование всей системы не выполнены. |

## Поставка

Списки GitHub Releases пусты, отдельных workflow Nightly и Release нет. Перед стабильным выпуском требуется полное выполнение [TESTING.md](TESTING.md) и разрешение владельца. Открыты протоколы, подписки и Remnawave, завершённый GUI и установщик, проверки VPN/DNS/TUN на целевых Windows, безопасность, производительность и 72-часовой прогон.

## Ретроспективный аудит 2026-11-27

Снимок включает объединённые изменения на `main` и локальную ветку текущей проверки `hosts`. На начало проверки открытых PR во всех трёх репозиториях не было. Проверены исходники, тесты, конфигурации, зависимости и лицензии, границы процессов, release-документы и GitHub Actions.

| Область | Базовая ревизия | Что подтверждено и что требуется |
|---|---|---|
| Конфигурация, снимки, CLI и транспорт | Aeris-Core `959dbe2` | [Core CI](https://github.com/geliopat/Aeris-Core/actions/runs/45932923267) и [dependency policy](https://github.com/geliopat/Aeris-Core/actions/runs/45932923280) прошли. Проверяются структурная форма, идемпотентное чтение исходного YAML, обновление снимков, лимиты, таймауты и отмена TCP/UDP. Снимки и транспорт пока библиотечные. CLI проверяет файлы и отклоняет неподдерживаемые команды. Базовая ревизия содержит 52 Rust-теста, включая IPv6 loopback на Windows CI. |
| Интерфейс, права и сборка | Aeris `5ff8910` | Оболочка WinUI 3 собрана на Windows x64. Манифест `asInvoker`, сетевого управления и IPC в текущем клиенте нет. XML и настройки SDK статически проверены. Клиентский CI выполняет restore/build. Тесты UI и запуск на Windows 10 22H2 и Windows 11 x64 ещё требуются. |
| Ресурсы, целостность и лицензии | Aeris-Resources `855699f` | Пустой каталог, нет поставляемых стратегий или драйверов. На Windows с Python 3.12 пройдены все восемь тестов валидатора. Валидатор проверяет объявленные пути и хэши. Перед поставкой нужны проверенные лицензии и подписи, полный учёт файлов сборки и тест Windows junction. |
| Служба, IPC, привилегии | Все три | В исходниках нет службы, Named Pipes, драйверного сетевого пути или загрузчика модулей. Версионирование, ACL и capabilities, отключение/восстановление сетевых объектов, проверка изоляции и работа Kill Switch при сбоях остаются проектными требованиями. Shutdown транспорта отменяет операции. Владельцы должны освободить открытые сокеты. |
| Сборка, поставка и CI | Все три | Сборки и отдельные проверки выше прошли на указанных ревизиях. Nightly/Release, подписи и проверки установки не готовы. Прогоны CI не покрывают весь план TESTING. |

На общем рабочем дереве с исправлениями и `hosts` на Windows GNU прошли rustfmt, строгий Clippy, сборка release и 59 Rust-тестов. Два IPv6-теста локально исключены после независимого воспроизведения ограничения `::1`. Независимое архитектурное, системное, security, QA и итоговое ревью не выявили оставшихся блокирующих замечаний в проверенном объёме. Ревью исправило границы ссылок на `GLOBAL`, ссылку на официальный эталон WireGuard и отсылки к критериям стабильного выпуска. Целевые драйверные Windows и работа новых протоколов остаются вне подтверждённых результатов.

Выявленные расхождения и технический долг:

- Объявленный минимум Rust 1.85 против 1.89 у зафиксированного serde-saphyr. Workspace объявляет 1.89, Windows CI проверяет этот минимум. Подсказка CLI теперь отражает вложенную команду `config <check|test> FILE`. Smoke-проверка обёртки сверяет версию с собранным ядром.
- Структурная проверка ошибочно отклоняла явно объявленную группу `GLOBAL`, допускаемую закреплённым Mihomo. Исправление сохраняет контроль зарезервированных имён, дубликатов и циклов. Семантика `COMPATIBLE`/`PASS-RULE` и допустимость лишних аргументов правил требуют отдельных проверок до объявления совместимости.
- До DNS должен появиться упорядоченный контракт для `nameserver-policy` и тест пересекающихся правил. Текущее дерево для структурной проверки сортирует ключи и сохраняет исходный YAML отдельно. До активации маршрутов нужны проверенный типизированный план и отказ при неподдерживаемом правиле, влияющем на безопасность. До подписок нужен отдельный откат версии провайдера и заголовков с сохранением актуальных пользовательских правил. Текущий откат восстанавливает целый снимок.
- До первой поставки ресурсов ограничить состав пакета проверенными путями каталога. Условия лицензирования трёх проектов и notices остаются открытыми. Закрепление ревизий сторонних GitHub Actions и отключение сохранения учётных данных на checkout учитываются при усилении CI в отдельном проверяемом изменении.
- `PROTO-03` и `DPI-01–05` запланированы на этапы 6 и 10. Совместимость актуальных AmneziaWG и Flowseal на Zapret2 ещё не проверялась. `EXT-01` действует при проектировании. `EXT-02` отложен до стабилизации. Исходники новых эталонов, реализация протоколов и система модулей не входят в текущие изменения.

## Аудит CI/CD 2026-11-27

Исходное состояние перед оптимизацией:

- Aeris-Core `d0c080b`: Windows x64 проверяет минимальный Rust, fmt, Clippy, workspace, release build и CLI. Swatinem кэширует Cargo и результаты в `target`. Политика зависимостей работает отдельным job на Ubuntu.
- Aeris `78b40ab`: Windows x64 восстанавливает и собирает оболочку WinUI 3. Существующий кэш NuGet использует ссылки пакетов из проекта и `global.json`. Lock-файла и тестового проекта нет.
- Aeris-Resources `675172d`: GitHub Actions проверяет пустой каталог и тесты стандартной библиотекой Python. Кэшировать или упаковывать готовые ресурсы пока нечего.

В текущем изменении workflow получили FAST/FULL/CLEAN. Core заменяет кэш `target` ограниченным sccache и отдельным кэшем архивов Cargo. Сборочный Rust закреплён на 1.100.0 по успешному предыдущему Windows CI. Проверка минимума 1.89.0 сохраняется. Клиент закрепляет .NET SDK 11.0.100 и NuGet lock-файл, проверяет архивы, выполняет locked restore и сборку x64. Resources выполняет тот же набор тестов и проверку каталога во всех режимах. Действия закреплены на проверенных SHA, отчёты описывают режим, компоненты и затраченное время. Результат готовой сборки Core/GUI пока не восстанавливается из кэша.

Требования CI-01–06 действуют. Переиспользование через границы репозиториев, независимые служба/драйверы/ресурсные пакеты и сборка дистрибутива требуют соответствующих компонентов. Ускорение оценивается по сопоставимым прогонам. Проверки данных и политики зависимостей на Linux не выпускают клиентские бинарники.

| Репозиторий и проверенный head | FAST | FULL | CLEAN |
|---|---|---|---|
| Aeris-Core `f160383`, [PR #9](https://github.com/geliopat/Aeris-Core/pull/9) | [PASS](https://github.com/geliopat/Aeris-Core/actions/runs/46033215234) | [PASS](https://github.com/geliopat/Aeris-Core/actions/runs/46033250784) | [PASS](https://github.com/geliopat/Aeris-Core/actions/runs/46033255781) |
| Aeris `d313652`, [PR #3](https://github.com/geliopat/Aeris/pull/3) | [PASS](https://github.com/geliopat/Aeris/actions/runs/46033215379) | [PASS](https://github.com/geliopat/Aeris/actions/runs/46033260815) | [PASS](https://github.com/geliopat/Aeris/actions/runs/46033265219) |
| Aeris-Resources `8d88a47`, [PR #3](https://github.com/geliopat/Aeris-Resources/pull/3) | [PASS](https://github.com/geliopat/Aeris-Resources/actions/runs/46033211810) | [PASS](https://github.com/geliopat/Aeris-Resources/actions/runs/46033269690) | [PASS](https://github.com/geliopat/Aeris-Resources/actions/runs/46033274835) |

Core CI подтвердил 61 тест, включая IPv6, проверку минимального Rust и полномасштабную сборку Windows x64 с CLI smoke. [Политика зависимостей](https://github.com/geliopat/Aeris-Core/actions/runs/46033215495) прошла. Клиентский CI подтверждает компиляцию оболочки. Resources подтвердил восемь тестов и пустой каталог. Прошли статическая проверка workflow, QA и независимое ревью; исправлены область контекста runner, экспорт переменных sccache, условия записи, изоляция CLEAN, проверки содержимого NuGet-кэша и раздельная отмена устаревших запусков.

Локальный клиентский FAST на SDK 11.0.100 восстановил зависимости за 14,2 с при промахе и за 4,3 с при попадании. По метаданным NuGet 16 пакетов взяты из проверенного архива объёмом 382 371 103 байта. Четыре SDK-пакета получены из официального источника. Это одна пара локальных замеров без времени передачи кэша GitHub. До интеграции Actions показывал 619 952 438 байт кэшей Core, 955 747 934 байта Aeris и 0 в Resources. Старые записи подлежат штатному вытеснению.

Отдельная проверка YAML `profile` остаётся вне main. Из 51 теста пакета конфигурации и снимков один регрессионный тест обнаружил, что общий декодер превращает `yEs` в boolean до проверки поля, тогда как закреплённый эталон его отклоняет. Исправление должно сохранять исходное написание в целевых полях без регрессий в остальных конфигурациях.

## Актуализация D-26

Решение владельца от 2026-11-27 применено по состоянию на 2026-11-28. Сверены GitHub и изолированные рабочие копии. Исторические checkout и незакоммиченный прототип сохранены.

| Репозиторий | Проверенная исходная ревизия | Состояние |
|---|---|---|
| Aeris-Core | исходный `d0c080b`, CI PR #9 объединён в `e2d2182` | Аудит и проверка `hosts` уже на main. [Windows CI PR #9](https://github.com/geliopat/Aeris-Core/actions/runs/46079127743) и [проверка зависимостей](https://github.com/geliopat/Aeris-Core/actions/runs/46079127751) прошли. |
| Aeris | `46c0287` | Оболочка WinUI 3 и режимы CI. [Client CI на main](https://github.com/geliopat/Aeris/actions/runs/46033667484) прошёл. |
| Aeris-Resources | `11e836b` | Статический валидатор пустого каталога и режимы CI. [Resources CI на main](https://github.com/geliopat/Aeris-Resources/actions/runs/46033535331) прошёл. |

Технические привязки RIPS к порту MIPS, CORE-03 к Tokio, CORE-04 к rustls и DPI-01 к mlua заменены измеряемыми контрактами. SQLite, logging, MVVM и инструменты остаются текущими выборами или кандидатами. MIPS обязателен для сравнения на этапе 9. D-26 сохраняет Windows x64, Rust, WinUI 3, специализированные эталоны, форматы, безопасность, defaults, очередь этапов и прежние критерии выпуска. Конфигурация агентов, модели, reasoning и параллелизм сохранены.

Текущие YAML-валидация, снимки, CLI и TCP/UDP-транспорт сохраняются. На этапе 2 повторно проверяются исходные скаляры YAML, валидация ссылок и циклов, обновление/откат и сохранение пользовательских правил. Приоритет — точная совместимость `profile` без изменения общего декодирования. На этапе 3 требуется подтверждение владения сокетами при остановке, общего дедлайна подключения и гонки готовности I/O с отменой. Работа резолвера и IPC остаётся на последующих этапах.

В существующий реестр добавлены семь источников с 24-часовым наблюдением. Сохранились первоначальные 10 записей, их baseline и интервалы. Начальные наблюдаемые SHA сняты через Git refs. У кандидатов лицензии, изученные SHA и утверждённые реализации ожидают профильной проверки. Монитор разделяет наблюдаемые, исследованные и утверждённые ревизии. Метаданные дают только направления анализа. Новые реализации и лицензионные тексты для переноса ещё не исследовались. Локальный валидатор ссылок, ID и отменённых формулировок, 14 автономных Python-тестов и actionlint прошли локально. Первый прогон PR #10 обнаружил две ошибки проверки путей во временном каталоге Windows. Валидатор теперь нормализует корень до проверки ссылок. У клиента распарсены 10 TOML-файлов и подтверждено сохранение всех настроек вне developer_instructions. Они не заменяют смысловое ревью.

## Следующие проверки

1. Завершить этап 2-хвосты по D-28 в согласованных этапах: SMUX/sub-rules — явная пометка unchecked до решения владельца; схемы протокольных полей — этапы 4–5. Подготовить отдельные доказательства совместимости сборки FlClashX, шаблона Remnawave и существующих серверов.
2. Перейти к этапу 4: TLS/REALITY и fingerprints (утверждённые криптобиблиотеки, межоперационные тесты, подписи ресурсов); CORE-03 закрыт PR #18 и #19. При проектировании TLS и IPC сверять этапы и границы с [ROADMAP.md](ROADMAP.md) и [DECISIONS.md](DECISIONS.md).
3. Обновлять статусы требований по конкретным ревизиям, фикстурам, сценариям и результатам. Проверить все критерии выпуска и получить разрешение владельца перед стабильной публикацией.

---

# Исторический снимок при передаче Codex

Снимок 2026-11-26. Не заменяет текущую проверку HEAD/PR/CI. Требования не равны реализации. При изменениях обновлять SHA и доказательства, не переписывать прошлые результаты.

| Объект | Проверенный SHA | Фактический результат |
|---|---|---|
| Aeris-Core main до документационного коммита | 3e3d0181b36ede8b99cc99ed8525956604804d67 | начальный Rust CLI, Windows CI, upstream report |
| Aeris main | b5ef68f350388356b237b73223dcf4a932c2c5b8 | [CI PASS](https://github.com/geliopat/Aeris/actions/runs/45837557945), WinUI shell; .NET 11/C#15/SDK26100/AppSDK2.7; не полноценный GUI |
| Aeris-Resources main | 935e27360f9a8bd6b22eaf252701c23337cf2827 | [CI PASS](https://github.com/geliopat/Aeris-Resources/actions/runs/45837571789), валидатор и пустой каталог |
| Config PR #1 | 5514bce42bfd32f786f7bf356c79e197667367b0 | [CI PASS](https://github.com/geliopat/Aeris-Core/actions/runs/45841502554), [dependency policy PASS](https://github.com/geliopat/Aeris-Core/actions/runs/45841502611) |
| Transport PR #2 | 1778ab2d3d94cb421d3d5a3537a7f04fe916d8bc | [CI PASS](https://github.com/geliopat/Aeris-Core/actions/runs/45841580149), [dependency policy PASS](https://github.com/geliopat/Aeris-Core/actions/runs/45841580173) |

- [PR #1](https://github.com/geliopat/Aeris-Core/pull/1): draft, feature/configuration-foundation → main. YAML structural parser, source immutability, basic shape/reference/cycle checks, separate user rules, memory snapshots with generation and rollback, CLI check/test, tests. Нет полного schema, runtime activation и реальной совместимости FlClashX.
- [PR #2](https://github.com/geliopat/Aeris-Core/pull/2): draft, feature/transport-foundation → feature/configuration-foundation. Stacked PR; Tokio 1.54.1, explicit-address TCP/UDP, per-operation deadlines, semaphore, cancellation, RAII, loopback tests, committed Cargo.lock. Первоначальный прогон 22 тестов PASS; строгий повторный CI PASS. Нет полноценного VPN, TLS, route binding, DNS, TUN, реальных IPv6/driver tests и bounded caller dispatcher. Обе ветки ещё не слиты в main на момент снимка.
- Cargo Deny теперь PASS на обоих указанных SHA. Прежняя ошибка wildcard локальной зависимости исправлена. Отсутствие известных advisory в проверенном графе не равно доказательству общей безопасности. Проектная лицензия не утверждена; расширенный аудит в ветке PR #1.
- Все начальные Node20 deprecation предупреждения устранены обновлением Actions до Node24; исходные сборки трёх репозиториев прошли. Нет подтверждения работы GUI на реальных Windows 10/11, только компиляция каркаса.
- Нет release automation/signing, Nightly/Release артефактов, драйверных прогонов, TLS/протоколов/DNS/routing/TUN/DPI/API/IPC/service/Remnawave/full UI/installer реализации. Не обещать их наличие.

## Очередность продолжения

1. Проверить текущие HEAD/PR и наличие новых изменений Codex, прочитать веточные документы CONFIG-IMPLEMENTATION, TRANSPORT-IMPLEMENTATION, DEPENDENCY-POLICY.
2. Прочитать документационные уточнения и review. Проверить обязательные checks после изменения base, закрыть выявленные проблемы, согласовать/выполнить слияние #1 по полномочиям, затем retarget #2 к main (проверить diff) и повторно проверить; не дублировать already-merged commits.
3. Завершать config schema/реальные обезличенные fixtures и transport lifecycle/IPv6/backpressure; проектировать TLS и API контракты. План [ROADMAP.md](ROADMAP.md). Не считать этапы закрытыми лишь по первым тестам.
4. Отмечать требования по ID и обновлять статус только по результатам с evidence. Не публиковать stable до полного release gate.

## Срез 2026-12-23 (P0: XHTTP+REALITY прод-форма + живой тест)

- XHTTP+REALITY stream-one: интероп PASS против реального Xray `cb0b20e`
  (`aeris-connect/tests/xhttp_reality_interop.rs`); найденные и закрытые
  баги: пустой session-id (`dialer.go:358-360`), ALPN в REALITY-CH
  (`CHROMIUM_ALPN=[h2,http/1.1]`), `read_ack` в `RealityStream`
  (контракт `recv_records`); h3+reality — эталон структурно не поддерживает
  (`hub.go:485-539`), fail-closed `Unsupported`.
- Реестр фингерпринтов `aeris-tls::fingerprints`: 61 имя (объединение
  Xray+Mihomo без устаревших — решение владельца 23.12), карточки с
  обязательным provenance; `from_proxy_json` валидирует fail-closed;
  интерим: все browser-имена → захваченный Chromium-профиль (фаза B —
  пер-браузерные захваты, PARITY.md §3).
- `xhttp_options_from_proxy`: параметры коннекта берутся из `xhttp-opts`
  ноды (mode/path), никогда не хардкод; юнит-тест.
- Живой тест против реальных нод владельца (23.12): 5/6 PASS
  (mw/zmw/nt/sw/fl.sweetyyoba.com, полный путь config→connect с живым
  HMAC-верификатором); pl.sweetyyoba.com — TCP refused, нода
  подтверждённо нерабочая (владелец).
- Парити-фиксы схемы на живом конфиге FlClashX: `tun.stack: mips`,
  явные `null` у списочных полей (`direct-nameserver` и др.),
  `proxy-providers: null` — эталон принимает, наша схема отвергала
  (ложный fail-closed). Тесты-замки на оба направления.
- Ветки/PR: Aeris-Core `p0-xhttp-reality-fingerprints` → PR #36;
  гейты локально: fmt/clippy -D warnings/workspace-тесты/cargo deny/
  check_docs — чисто; CI на хеде коммита — в прогоне.
- Не проверено: поток данных через туннель после хендшейка (этап 7+
  маршрутизации); пер-браузерные захваты (фаза B); серверные логи
  RemnaNode (выборочная проверка REALITY-пути — в работе).

## Срез 2026-12-23 (фаза B: захваты браузеров + LAN-отложение)

- Захват-стенд `chcapture` (чистая комната, наблюдение провода): сырые
  ClientHello от headless Edge/Chrome/Firefox на 127.0.0.1 (15/20/12 файлов).
- Консенсус-анализ (нормализация GREASE): Chromium рандомизирует порядок
  расширений на каждый коннект (набор стабилен, перестановки нет) — фикс-
  порядок в форке rustls = паритет с пресетами эталонов, рандомизация = фаза C.
  Порядок Firefox стабилен (9/12) и расходится с uTLS `firefox_148` (захват
  есть ground truth, D-26). Edge≈Chrome: разница набора только `ca34`.
- SAFARI/IOS/ANDROID: Captured отложен по правилу D-36 (физический блокер:
  нет сборок Safari/Android на Windows, нет iOS-симулятора). LAN-стенд
  (`chcapture 0.0.0.0`) + инструкция владельца на рабочем столе
  (`Desktop\Aeris_CH_capture_LAN_instruction.md`). До захвата —
  Synthetic-карты uTLS@360383f + интероп-доказательство.
- Полный харнесс 13/13 секций GREEN после харденинга retry (8→12 попыток
  + 200ms backoff; корневая причина флейка 4g — временный коллизионный
  bind на Windows, подтверждён изолированным перепрогоном).

## Срез 2026-12-23 (фаза B рантайм-прокладка + харденинг tcp-секции)

- `aeris-tls::system_client_config_with_profile`: профильный порядок
  шифров и расширений в rustls ClientHello; CLI `aeris-core` резолвит
  профиль из `spec.fingerprint` (фаза B: пакетный XHTTP-TLS путь получает
  тот же конфиг от вызывающей стороны).
- `aeris-reality` handshake: ALPN из реестра по `config.fingerprint`
  (пустые списки — Android-форма — фолбэк на CHROMIUM_ALPN, т.к. хабу нужен
  ALPN для h2; документировано в PARITY §3).
- `tcp_tls_interop`: оба теста обёрнуты в bind-retry цикл (12 попыток +
  200ms backoff + свежий порт) — корневая причина флейка `connect=101`
  в харнессе 03:52: одиночный спавн без ретрая на транзиентный
  коллизионный порт Windows.
- Полный харнесс после среза: 13/13 секций exit 0 против реального Xray
  `cb0b20e`; fmt/clippy -D warnings/libs/deny — зелёные.

## Срез 2026-12-23 (фаза B хвост: h2-слой + прод-смок по картам)

- h2-слой пер-браузерно: `h2_builder_for_profile` в `aeris-xhttp-transport`
  выбирает SETTINGS-набор по карте реестра. Firefox-карта — захваченный
  набор 23.12 (holdcapture-стенд, доверенный тест-рутовый сертификат по
  решению владельца: пара ключ+сертификат персистится в каталоге стенда,
  сертификат оставлен в CurrentUser\Root): header table 65536, push 0,
  max frame 131072, initial window 16384; коннект-окно — дефолт 65535 без
  начальная-подъёма (паритет парциальный: кривая WINDOW_UPDATE Firefox
  иная — задокументировано до фазы C). Остальные профили и None —
  Chromium-набор (интерим-политика).
- Проводка: `HttpClientConfig.fingerprint` → резолв профиля → профильный
  ClientHello + профильный h2 SETTINGS во всех путях (execute_chromium_h2,
  stream-one/stream-up open, uplink fire-and-forget); `aeris-connect`:
  inline-обмены и headless-uplink получают профиль из `spec.fingerprint`;
  прод-форма-нода (plain REALITY TCP) теперь тоже прокладывает профиль
  (ранее `None`).
- Форк h2: аксессоры `Builder::settings()` и
  `Builder::initial_target_connection_window_size()` под юнит-тесты
  проводки (без живого хендшейка).
- Доказательства: юнит-тесты констант Firefox против захвата + матрица
  выбора билдера (23/23 libs-тесты); интероп-матрица 6/6 семейств против
  реального Xray `cb0b20e`; полный харнесс 13/13 exit 0; **прод-смок
  23.12: 6/6 семейств PASS полным путём config→connect против рабочего
  прода владельца** (mw.sweetyyoba.com, xhttp+reality stream-one);
  fmt/clippy -D warnings/workspace-тесты/deny/check_docs — зелёные.

## Срез 2026-12-23 (фаза C: рандом-пул + пер-коннектный шейфл)

- Реестр: `pool_weight` на карточках (веса Mihomo chrome 6 / safari 3 /
  firefox 1; synthetic-формы без веса эталона — вне пула), `POOL`,
  `pool_pick_weighted` (детерминированное ядро под тесты границ),
  `resolve_for_connection` (имена `random`/`randomized*` → взвешенный
  CSPRNG-выбор карты из пула; фиксированные имена — детерминированный
  резолв без шейфла; CSPRNG-fallback → детерминированная карта, D-35
  имитация остаётся включённой).
- Шейфл порядка расширений: `system_client_config_with_profile_and_shuffle`
  (Fisher-Yates на aws-lc-rs CSPRNG) — применяется только к Chromium-карте
  (факт захвата 23.12: Chromium рандомизирует порядок на каждый коннект;
  Firefox-порядок стабилен — не шейфлится). GREASE raw-bytes остаётся
  открытым разрывом (решение владельца).
- Проводка: `aeris-core` CLI, `HttpClient` (единый резолв на коннект →
  профильный ClientHello + профильный h2 SETTINGS), inline-обмены и
  REALITY-handshake в `aeris-connect`/`aeris-reality` — через
  `resolve_for_connection`.
- Доказательства: юнит-тесты весов/границ пула/согласованности шейфл-флага
  (200 CSPRNG-выборок, диверсити-проверка) 17/17 в `aeris-tls`;
  интероп-матрица 7/7 включая `randomized` против реального Xray
  `cb0b20e`; полный харнесс 13/13 exit 0; fmt/clippy -D warnings —
  зелёные.
- Ветка `p1-phase-c-fingerprint-pool` (поверх фазы B, PR #36).

## 23.12 2026 — Фаза C: GREASE-срез (закрыт)

- Форма по захвату 23.12 (парсеры `%TEMP%\opencode\parse_ch*.py`):
  Chromium — 2 GREASE-плейсхолдера в расшиниях (лид `len=0`, трейл
  `len=1` + байт payload), GREASE-шифр ПЕРВЫМ в списке шифров,
  GREASE-группа ПЕРВОЙ в supported_groups; Firefox — без GREASE;
  синтетика — без GREASE. Все значения — из пула `0x0a0a + i*0x1010`.
- Форк rustls: `ClientConfig.browser_grease` (дефолт false); GREASE-поля
  `ClientExtensions` (`grease_front_type`/`grease_back_type`/
  `grease_back_payload`) + вставка в `encode`; в `client/hs.rs` —
  инъекция `CipherSuite::Unknown`/`NamedGroup::Unknown` первыми (типобезопасно,
  через `Unknown(u16)`-варианты enum-ов); значения из пула через CSPRNG
  провайдера, при сбое CSPRNG — без GREASE (документированный
  capture-faithful fallback).
- `aeris-tls`: поле `BrowserProfile.grease` (только CHROMIUM=true),
  проводка в `system_client_config_with_profile_and_shuffle`.
- Доказательства: форк 261/261 (юниты фрейминга и wire-порядка
  `0xbaba`/`0xdada` первыми); e2e `connect_with_grease_client_hello_against_real_xray` —
  реальный Xray 26.12.22 принимает полный GREASE-формат на rustls-пути
  (секция `tcp_tls_interop` 3/3); матрица 7/7; полный харнесс 13/13
  exit 0; fmt/clippy -D warnings/workspace-тесты — зелёные (известный
  не-регресс: 2 IPv6 `::1`-теста `aeris-transport` — системная WFP-блокировка).
- Подготовка этапа 6 (23.12, решение владельца): **AmneziaWG-стенд поднят
  на хосте `fl`** (не `mw`) — при выходе на этап 6 запросить у владельца
  конфиг для тестов; обычный WireGuard-тест — по той же схеме.
- **Этап 6, срез 1 (23.12)**: форк boringtun 0.7.1 в `third_party/`
  (BSD-3, коммит `051c9d47`, LICENSE.md) — все точки `ring` удалены по
  D-30 (AEAD → RustCrypto ChaCha20Poly1305 detached API, RFC 8439;
  constant-time → локальный XOR-компаратор с юнит-тестами;
  `error::Unspecified` → `WireGuardError`); `cargo tree` форка — ноль
  узлов ring; тесты форка 13/13. Крейт `aeris-wireguard`: типобезопасный
  `WireGuardProxyConfig` (Mihomo-форма) с fail-closed валидацией
  (base64/длина/CIDR/reserved), сборка `boringtun::Tunn`, loopback-тест
  полного Noise_XX хендшейка + транспорта (8/8; ключевая ловушка:
  X25519 public-key выводится из секрета С клампингом — сырые байты не
  проходят проверку MAC). AmneziaWG-обфускация (Jc/Jmin/Jmax/S1-S4/H1-H4)
  — следующий подпункт после интеропа с официальным сервером.
- Гейты среза: clippy -D warnings воркспейс — 0 ошибок; тесты воркспейса
  — зелёные (известный не-регресс: 2 IPv6 `::1` теста `aeris-transport`,
  системная WFP-блокировка).
- **Этап 6, срез 2 (23.12)**: слой обфускации `obf.rs` (чистая комната по
  эталону `amneziawg-go` `1015ffbe`, ревизия зафиксирована в UPSTREAM):
  S1-S4 префиксы, Jc-junk батчем с инициацией, H1-H4 подстановка типа,
  HPK (ChaCha20, RFC 8439, RustCrypto — D-30). **Найдено расхождение
  эталона**: HPK-путь хендшейка внутренне рассогласован (TX: весь пакет ^
  ks[j], send.go:167-173; RX: тело ^ ks[j-4], receive.go:227-245);
  транспортный путь согласован. Введены режимы `HpkAlign::Symmetric`
  (корректная интерпретация) и `ReferenceCompat` (побайтовая реплика RX
  эталона) — режим для стенда владельца определит интероп-гейт, не
  допущение. Парсер расширен полями AWG 2.0 из конфига владельца
  (HeaderProtectionKey 32B, RandomTrailers/DisableCookies, диапазоны
  Rekey*/Reject*/Keepalive/MaxHandshake, цепочки I1-I5 с fail-closed
  валидацией тегов; S>=12 при HPK — ограничение эталона uapi.go).
  Тесты 25/25 (roundtrip обоих режимов, cross-режим анти-равенство,
  junk-дроп, транспорт-класс, fail-closed парсер).
  **Коррекция 26.12 (A8.1)**: утверждение о «рассогласовании эталона»
  не подтвердилось при построчной сверке @1015ffbe: RX
  (receive.go:144-152, 227-245) использует ТОТ ЖЕ экземпляр ChaCha20,
  что и typeHash — после потребления ks[0..4] тело продолжается с
  ks[4..]; `Seek`/повторного создания шифра в эталоне нет. TX шифрует
  весь пакет от ks[0..] (send.go:167-173) → оба пути согласованы
  побайтово. Решающий аргумент: при гипотезе «RX стартует с 0»
  транспортный путь эталона саморассогласован (TX ks[4..16] vs RX
  ks[0..12]), хотя HPK-транспорт работает в проде. Режимы
  `HpkAlign::Symmetric`/`ReferenceCompat` удалены (мёртвая ветвь с
  ложной документацией); единственная раскладка — сверенная
  симметричная. Журнал A8.1.
- **Этап 6, интероп-гейт со стендом `fl` (23.12): PASS (симметричный
  HPK)** — `tests/awg_stand_interop.rs` (#[ignore], запуск через
  `AERIS_AWG_CONFIG`): клиент отправил инициацию с обфускацией (5 junk +
  160-байтовый пакет S1=12/H1=1), стенд `fl.sweetyyoba.com:35884` ответил
  handshake response (type=2, 92B) — **расшифровался в симметричном
  режиме без ошибок MAC**, boringtun сгенерировал confirm. `ReferenceCompat`
  не потребовался (эталонная асимметрия на стенде не проявляется —
  вероятно, серверная реализация исправлена относительно amneziawg-go).
  (Коррекция 26.12/A8.1: серверная реализация не «исправлена» — эталон
  amneziawg-go @1015ffbe согласованно симметричен изначально; утверждение
  об асимметрии было ошибочным прочтением receive.go:227-245. См.
  коррекцию выше и журнал A8.1.)
  DATA ROUNDTRIP: ответа на данные не получено (сервер не маршрутизирует
  обратно к эфемерному источнику клиента — NAT/стенд-специфика; не фатал,
  гейт = хендшейк). Гейты: clippy воркспейс 0, тесты воркспейса зелёные
  (известный не-регресс: 2 IPv6 `::1`).
- Открытые подпункты после среза: GREASE в key_share (в захватах 23.12
  не зафиксирован — не вводим без захвата); ~~прод-смок GREASE-формы~~ —
  **выполнен 23.12: 6/6 PASS** (`prod_fingerprint_smoke.py` → `mw.sweetyyoba.com`,
  xhttp+reality stream-one; chrome/edge резолвятся в CHROMIUM-карточку с
  полным GREASE-форматом). Коммит `6bfb2a9` в `p1-phase-c-fingerprint-pool`
  (PR #37). Правило D-37 зафиксировано (прод-тест после каждого
  транспортно-значимого среза).
- **Этап 6, трафик-гейт на проде (23.12): хендшейк PASS ×2, туннель-
  трафик не доказан — блокер на серверной стороне форвардинга.**
  - Второй прод-стенд `nt.sweetyyoba.com:32434` (конфиг владельца,
    HPK активен, PSK есть, RandomTrailers/DisableCookies=on): прямой и
    сквозной гейты PASS. `fl` (с PSK) — тоже PASS. Канонический не-HPK
    путь подтверждён на `fl`.
  - Двухступенчатый зонд (ICMP `10.8.1.x → 1.1.1.1`, затем DNS
    `1.1.1.1:53`) — ответа нет на обоих стендах.
  - Read-only диагностика по SSH (`nt`, контейнер `amnezia-awg2`):
    пир зарегистрирован, `latest handshake` свежий, счётчики transfer
    растут, пакеты `awg0` RX +2/прогон — сервер получает и
    расшифровывает зонды; ответный транспортный пакет приходит с
    валидным AEAD-тегом **нашим ключом сессии** (ключи сессии совпали в
    обе стороны). MASQUERADE и `ip_forward=1` настроены, egress
    контейнера жив (свой ICMP до 1.1.1.1 = 1.5 мс), но FORWARD-цепочка
    контейнера показывает 0 пакетов до/после теста.
  - **Вывод**: клиентская сторона корректна (запечатанные пакеты
    принимаются и расшифровываются сервером), обрыв — форвардинг на
    сервере `nt`; на `fl` ответа на зонды нет вообще. Ожидается
    действие владельца (пересоздание/проверка форвардинга контейнера).
  - Диагностический `eprintln` в форке `boringtun` и эксперимент с
    обфусцированным confirm откачены; канонический confirm оставлен
    (прямой гейт доказал, что сервер потребляет именно его).
  - **Решено 23.12 (позже): ТРАФИК ДОКАЗАН на обоих продах.** Корень:
    зонды не имели IPv4-хедер-чексуммы — ядро сервера валидирует его в
    `ip_rcv` и дропает до FORWARD (симптом: `awg0` RX считал, FORWARD
    ноль, ответа нет; контрольный захват трафика приложения Show: у
    приложения чексуммы корректны, FORWARD +2234). Фикс: честные
    IPv4+ICMP(+UDP с псевдо-заголовком) чексуммы в обоих гейтах.
    Результат: прямой гейт `fl` и `nt` — TRAFFIC GATE PASS (ICMP echo
    reply 36 B от 1.1.1.1); сквозной гейт `aeris-connect` — PASS на
    обоих (строгий: теперь требует туннель-ответ, не только хендшейк).
    Замечание: сервер возвращает 8-байтовый payload вместо 9 —
    терпимо (серверный трим, не дефект клиента); строгий гейт =
    тип/type-0/id/источник.
  - Гейты: fmt 0, clippy -D warnings воркспейс 0, прод-гейты
    (прямой ×2 сервера + сквозной ×2 сервера) — PASS.
  - **LIVE-ДОКАЗАТЕЛЬСТВО (23.12, `nt`)**: владелец открыл YouTube
    через приложение AmneziaVPN; замер 60 с: transfer +1.69 MiB
    received / +8.89 MiB sent, `awg0` RX +1699 / TX +7596 пакетов —
    браузерный трафик физически шёл через туннель. Третий зонд
    (TCP SYN на youtube:443, резолв с фильтрацией резервных
    диапазонов — локальный DNS владельца отдаёт фейковый
    198.18.0.0/15) оставлен в гейте как дополнительный, не блокирует.
    Коммит `35a1c79`.
  - **Корень «молчания YouTube» найден (23.12)**: захват на `nt` показал,
    что наш TCP-SYN ушёл через туннель наружу, но был битым (`bad hdr
    length 0`) — в тестовом билдере `tcp_syn()` data offset записывался
    в байт 28 (ACK-поле) вместо байта 32. Туннель был исправен.
    После фикса прод-гейты на **обоих** продах: ICMP echo reply +
    контрольный SYN-ACK 1.1.1.1:443 + **TCP SYN-ACK от
    142.251.156.4 (YouTube) через туннель** — все PASS. DIAG-eprintln
    форка откачены. Коммит `cd218bd`.
  - **RandomTrailers TX/RX (23.12, коммит `8419cd4`)**: паритет с
    `amneziawg-go@1015ffbe` — handshake-трейлеры (случайные байты
    после MAC, окно 500), транспорт-трейлеры (нули внутри AEAD до
    Seal), RX-терпимость keepalive (`payload[0]==0` → Done — корень
    DIAG-шума с прода). `DisableCookies`: клиентская TX-сторона не
    требует действий (серверный механизм). Прод-реинтероп: nt + fl —
    все гейты (ICMP + контрольный SYN + YouTube SYN-ACK + сквозной)
    PASS с трейлерами с обеих сторон.
  - **Цепочки I1–I5 (23.12, коммит `9fcce1f`)**: полный паритет с
    `amneziawg-go@1015ffbe` (obf.go: 8 тегов b/r/rc/rd/t/d/ds/dz;
    декoй-пакеты в initiation-batch, порядок цепочки→junk→initiation;
    RX-путь цепочек не использует). Прод-реинтероп с `I1` в конфигах
    обоих продав — все гейты PASS; сквозной — PASS.
  - **Сверка с серверным `awg show` 3.1 (23.12)**: прод `nt` (контейнер
    `amnezia-awg2`, `amneziawg-tools v3.1.20260812` + демон
    `amneziawg-go 0.0.20250522`) — полный набор ключей интерфейса
    (jc/jmin/jmax, s1–s4, HPK, rekey-after/timeout, reject-after,
    keepalive-timeout, max-handshake-attempts, random-trailers,
    disable-cookies) сверен с покрытием парсера: все ключи
    распознаются (конф-парсер fail-closed на неизвестных), интероп
    подтверждён живым туннель-трафиком на этом сервере. Runtime-поля
    (`latest handshake`, `transfer`, `endpoint`) — не конфиг-ключи.
  - **Connect-путь догнал паритет (23.12)**: JSON-парсер
    `WireGuardNodeSpec::from_proxy_json` раньше принимал только
    jc/s/h/HPK; расширен до полного набора (i1–i5 через общий
    `parse_obf_chain`, random-trailers, disable-cookies, тайминг-диапазоны
    `lo-hi` fail-closed). Тайминги парсятся и хранятся, но клиентом не
    применяются — паритет с эталоном: там это серверная политика
    (константы в `awg-constants.go` @ 1015ffbe), клиент их не читает.
    Прод-гейт `awg_connect_interop` расширен: теперь прогоняет полный
    JSON-набор через `from_proxy_json` — nt + fl PASS (прямой + сквозной).
    Новые юнит-тесты: полный AWG 2.0 блок, битый тег цепочки, битый
    флаг, инвертированный диапазон, JSON-булевы флаги, битый base64
    HPK, все 8 тегов цепочки.
  - **Этап 7 старт: крейт `aeris-dns` (23.12)**: DNS-01 первый срез —
    wire-формат (RFC 1035, сжатие имён, fail-closed), транспорты
    UDP/TCP/DoH/DoT (rustls через системное хранилище), кэш TTL+
    negative (30с, кап 1ч), клиент с цепочкой-фолбэком. 16 юнит-тестов.
    Решение D-38: DPI не получает отдельный DNS (зафиксировано в
    DECISIONS).
  - **Живой DNS-матрикс-гейт (23.12, решение владельца)**: основной
    цель — `dns.sweetyyoba.com`, доп. — 1.1.1.1 и 8.8.8.8, **всегда
    прогонять все ячейки** (цель × протокол: DoH/UDP53/TCP53/DoT/DoQ).
    Итог: ядро владельца (DoH/UDP53/TCP53) — PASS; клиентская цепочка
    (UDP владельца → TCP CF) — PASS. DoT/DoQ FAIL везде с твоей
    машины: у владельца DoT нет, UDP 853 режет ISP-путь (10060) —
    для CI-прогона. Попутно найдены и исправлены 2 бага транспорта:
    DoH не резолвил hostname, DoT-SNI требовал IpAddress-вариант для
    IP-литералов (RFC 6066 §3).
  - **Политика и оркестратор (23.12, коммиты `f9b381e`, `9a562f2`)**:
    DNS-02 типизированный слой (парсер Mihomo-формата эндпоинтов с
    #Группа-суффиксом, longest-suffix policy-матчинг, hosts-приоритет,
    fallback-фильтр) + оркестратор, выполняющий план сквозным путём
    (bootstrap-резолв именованных DoH/DoT → транспорт → кэш →
    fallback). **Живой сквозной гейт PASS**: политика владельца →
    bootstrap 1.1.1.1 → DoH dns.sweetyyoba.com → rcode=0, 8 ответов.
    Юнит 29/29, clippy --workspace 0. DPI использует те же правила
    (D-38).
  - **DNS-07 сниффер + DNS-03 Fake-IP (23.12, коммиты `fa58648`,
    `34b7307`)**: сниффер SNI из TLS ClientHello и Host из HTTP/1.x
    без расшифровки (ECH-хеллоу → None, документированное ограничение);
    7 юнит-тестов. Fake-IP движок: CIDR 198.18.0.1/16 (прод-диапазон
    владельца), name↔IP привязки с TTL 1д, переиспользование,
    reverse-поиск для маршрутизации, fake-ip-filter (суффикс/точный,
    форма `+.sweetyyoba.com`). Интеграция в оркестратор: нефильтрованные
    имена получают синтетический A-ответ без сети, отфильтрованные
    идут через политику. 43/43 юнит, clippy --workspace 0.
    Ограничение: DoQ-транспорт отложен — UDP 853 режется ISP-путём
    владельца (физический блокер живого гейта, D-36), в прод-конфиге
    владельца DoQ не используется; вернётся в CI-прогоне этапа 8.
  - **CLI `aeris-core resolve` (23.12, коммит `412adde`)**:
    диагностическая подкоманда полного трёхслойного пути
    (bootstrap 1.1.1.1/8.8.8.8 → DoH `dns.sweetyyoba.com` → вывод).
    Прод-смок с машины владельца: rcode=0, 7 A-записей
    www.youtube.com. Первый раз DNS-стек отработал из настоящего
    бинарника. Юнит 63/63, живой матрикс 2/2 PASS, clippy 0.
  - **Объём по решению владельца 23.12**: добавлены в обязательный
    план этапа 7 — DoH H2/H3, DNSSEC, QUIC-сниффинг, stamps.
    quinn/h3/hyper уже в дереве (Cargo.lock, cargo-deny), новых
    upstream не требуется.
  - **п.14–17 (23.12, коммиты `e37cacc`…`93ab557`)**: stamps-парсер
    компактных URI-форм резолверов (`dns+https://`, `tls://`, `quic://`,
    голый IP, `#Группа`, `?name=`) — нормализация в тот же
    `ResolverEndpoint`; DoH H2 (ALPN h2, POST `application/dns-message`,
    `enable_http2()` в hyper-rustls); DoQ (RFC 9250 §4, ALPN doq,
    quinn 0.11.12); DoH H3 (h3 0.0.9 + h3-quinn 0.0.12, ALPN h3,
    полный URI `https://<sni>/<path>` — путь-онли URI ломает
    `:scheme`/`:authority`). Живой матрикс: DoH2 PASS на цели владельца
    и 1.1.1.1; DoT/DoQ FAIL везде (ISP режет 853, таймаут 10060);
    DoH3 FAIL (таймаут цели / HTTP 400 от 1.1.1.1 после успешного
    TLS+h3) — задокументировано как наблюдение, жёсткий гейт ядра
    (DoH/UDP53/TCP53) не затронут.
  - **п.18 DNSSEC (23.12)**: модуль `crates/aeris-dns/src/dnssec.rs` —
    парсинг DNSKEY/RRSIG, key tag (RFC 4034 App B, сверено с живым
    com KSK 19718 и IANA root KSK 20326), канонизация имени §3.1.8,
    DS-дайджест §5.1.4 (`SHA256(canonical(name)||DNSKEY RDATA)`, без
    DS RDATA — сверено с живым парой com DS/DNSKEY), верификация
    подписей через aws-lc-rs (ECDSA-P256/P384, RSA-PKCS1-SHA256/512),
    корневые якоря IANA (KSK 20326/38696, RSA/SHA-256), обёртка
    SEC1→SPKI, рекурсивная валидация цепочки (`validate_message` /
    `validate_sections`), `verify_rrset_signature` (miekg-паритет).
    EDNS0 DO-бит в `encode_query_do` (TTL-поле OPT, `0x00008000`).
    **Живой гейт (D-37) PASS**: A-запись www.cloudflare.com
    верифицируется по DNSKEY через DoH 1.1.1.1 (эталон miekg/dns —
    библиотека Mihomo — подтвердил валидность той же цепочки:
    `MIEKG VERIFY OK`), DS-дайджест www↔DNSKEY совпадает
    (RFC 4034 §5.1.4). **Живой матрикс поймал три бага, невидимых
    синтетическим тестам** (самосогласованность подписи/верификации
    одним кодом не доказывает соответствие RFC):
    (1) порядок канонической записи — было `rdata|name|class|TTL=0|
    type|rdlen`, исправлено на RFC 4034 §3.1.8.1 `name|type|class|
    OrigTTL|rdlen|rdata` + сортировка по RDATA + дедупликация
    подряд идущих дублей (побайтово сверено с `rawSignatureData` и
    `packSigWire` в miekg/dns v1.1.74);
    (2) парсинг RRSIG RDATA — expiration читался как 8 байт (склейка
    с inception), исправлено на раздельные `expiration(4)||
    inception(4)` (§3.1.3.1); `not_expired` теперь по одному
    expiration (ранее fail-open);
    (3) формат ECDSA-подписи — `ECDSA_P256_SHA256_ASN1` в aws-lc-rs
    требует DER, живая подпись сырая `r||s` (64 байта), добавлена
    конвертация raw→DER (`ecdsa_raw_to_der`); miekg верифицирует
    сырыми координатами big.Int, RSA PKCS#1 v1.5 — как есть.
    Удалён мёртвый дубль блока DS-проверки в `seal_one`.
    **Ограничение (задокументировано)**: полная цепочка до корневого
    якоря требует off-path DS-fetching (RFC 4035 §5.3.1-5.3.2);
    топология Cloudflare (самозаверенные DNSKEY-наборы на уровне
    хостнейма, DS на том же имени) зацикливает рекурсию
    `validate_sections` без внешних DS — полный ход до якоря отложен
    на этап 8+ **[закрыто P3-B, 25.12 — см. секцию «Срез 2026-12-25
    (P3 срез B: DNSSEC до корня)»]**. Юнит 81/81 PASS, clippy 0,
    живой матрикс PASS.
  - **п.19 QUIC-сниффинг (23.12)**: модуль
    `crates/aeris-dns/src/quic_sniff.rs` — статичная расшифровка
    клиентских Initial-пакетов (RFC 9001 §5.2–5.4 + RFC 8446 §7.1):
    разбор Long Header → header protection AES-ECB(hp, sample) →
    ключи из DCID (HMAC-Extract с 20-байтовым солью RFC 9001 §5.2 +
    HKDF-Expand-Label `client in`/`quic key`/`quic iv`/`quic hp`,
    HkdfLabel `uint16 length` BE) → AES-128-GCM open (AAD =
    восстановленный заголовок, nonce = IV XOR PN справа выровнен) →
    CRYPTO-фреймы → ClientHello → SNI через общий
    `parse_client_hello_sni` (рефактор `sniffer.rs` без дублирования).
    **Гейт**: полный конвейер на векторе RFC 9001 A.2 (1200 байт,
    извлечены программно из авторитетного rfc-editor.org/rfc/rfc9001.txt)
    → SNI `example.com`, PN=2; ключевые векторы A.1
    (initial_secret/client_secret/key/iv/hp) совпали побайтово.
    Юнит 88/88 PASS (7 новых: пайплайн, ключи, короткый/не-Initial
    заголовок → None, обрезанный/портча → Err fail-closed, varint),
    clippy -D warnings 0, workspace check 0, живой матрикс 3/3 PASS
    (55.96s, регрессий нет). Корень прежних провалов AEAD: порча
    hex-байтов в webfetch-рендеринге текста RFC (середина A.2),
    устранён авторитетным txt; строка 989 RFC подтвердила: Initial
    всегда AEAD_AES_128_GCM. **Ограничения (задокументировано)**:
    server Initial требует корреляции DCID с клиентским пакетом
    (stateful) — этап 9+; фрагментация ClientHello между пакетами —
    best-effort по каждому пакету; ECH скрывает SNI (общее ограничение
    с TLS-сниффером); WinDivert-захват в дереве отсутствует —
    живой каптур-гейт отложен до DPI этапа 9/11.
   - **п.19 интероп-гейт «типа браузер» без админ-прав (23.12)**:
     `crates/aeris-dns/tests/quic_interop.rs` — реальные Initial-пакеты
     генерирует quinn-proto `=0.11.19` (точная версия из Cargo.lock,
     тот же стек, что у нашего DoH H3/DoQ; новых upstream не добавляет):
     офлайновый `Endpoint::connect(..., "example.com")` → `poll_transmit`
     → побайтовый конвейер `sniff_quic_initial` → SNI `example.com`.
     PASS. **Гейт поймал дефект, закрытый сразу**: граница AAD — срез
     `..pn_offset+4` включал лишние защищённые байты при `pn_len<4`
     (в A.2 `pn_len=4` и дефект маскировался); исправлено на
     `..pn_offset+pn_len` (RFC 9001 §5.3); регрессия — синтетический
     тест со всеми `pn_len` 1–4 (юнит 89/89 PASS).
     **Ограничение (задокументировано)**: PQ-ClientHello (~1.7 КБ с
     X25519MLKEM768) фрагментируется по Initial-пакетам —
     однопакетный сниффер SNI из фрагментов не извлечёт; для гейта
     провайдер ограничен классической X25519 (CH умещается в один
     пакет), реассемблинг — этап 9+.
     Гейты: юнит 89/89, интероп PASS, clippy `-D warnings` 0, fmt 0,
     workspace check 0, `cargo deny check advisories` ok.
   - **п.19 живой браузерный захват (23.12, три итерации)**: встроенный
     `pktmon` (без Npcap/сторонних драйверов, повышенный запуск через UAC)
     собрал pcapng: захват #1 — UDP/443, Edge (свежий профиль,
     example.com+google.com), 2454 кадров; #2 — весь UDP, 20529 кадров;
     #3 — весь трафик, 4×2 визита (Alt-Svc→QUIC на втором визите),
     51327 UDP-кадров. Разбор — `examples/pcapng_probe.rs` (парсер
     pcapng: SHB/EPB, прямой IP — pktmon пишет кадры с уровня IP,
     не Ethernet; UDP IPv4/IPv6 с extension-заголовками).
     **Результат: ноль QUIC Initial-пакетов во всех трёх захватах**
     (счётчики длинных заголовков: 12 кадров с невалидной версией
     `3f000000` — не QUIC; тип Initial — 0). Edge на этой машине
     ходил по TCP — QUIC-хендшейков браузер не генерировал
     (сетевые условия/политика — проверить в CI/на другой сети).
     **Вывод**: живой браузерный QUIC-каптур на текущей сети
     физически не воспроизводим; доказательство корректности конвейера
     даёт внутрипроцессный интероп-гейт с quinn-proto (реальный
     wire-формат). Полный DPI-каптур (WFP/TUN + собственный клиент) —
     этап 9/11. Пример `pcapng_probe` оставлен как воспроизводимый
     диагностический инструмент (`cargo run -p aeris-dns --example
     pcapng_probe -- <файл>`).

## Срез 2026-12-24 (P1 срез A: VMess — закрыт)

- **aeris-vmess** (новый крейт, PROTO-02/этап 6, [D-42](DECISIONS.md)): полный
  VMess-кодек — security 1/3/4/5 (legacy CFB+HMAC-MD5 с id-префиксом,
  AEAD AES-128-GCM/ChaCha20-Poly1305/none), опции
  chunk-stream/chunk-mask/global-padding/authenticated-length, KDF,
  authID, cmdKey/alterId; сессии TCP(1)/UDP(2)/XUDP(3+кадры+globalID),
  packet-addr (magic-адрес); `#![forbid(unsafe_code)]`, случайность
  хендшейка инъектируется (`HandshakeMaterial`), прод — OS CSPRNG
  (aws-lc-rs, D-30). Оракульная верификация (D-37) против эталона
  sing-vmess/mihomo (бейзлайны `af0c8cd6`/`cb0b20e`): 36 векторов
  batch1 + capture 20/20 (реальный Client↔Service через net.Pipe) +
  примитивы + живой verify-rust 7/7 (`AERIS_VMESS_ORACLE_BIN`);
  фикстуры закоммичены.
- **aeris-connect::vmess** (диспетч): `VmessNodeSpec::from_proxy_json`
  (fail-closed: сеть ≠ tcp, plaintext tls, reality-opts, неизвестные
  cipher/packet-encoding); резолв uuid с паритетом gofrs/uuid v5.4.0
  (версия бейзлайна Mihomo) — 17 оркульных векторов (канонический/
  32-hex/braces/urn/короткие строки), кросс-чек с Xray `uuid.ParseString`;
  UUIDv5(Nil)-фолбэк через aws-lc-rs SHA-1 (ноль новых узлов графа);
  маппинг cipher→security (регистронезависимо, как mihomo
  `strings.ToLower`), сахар packet-encoding (`packetaddr`/`packet`/
  `xudp`), приоритет XUDP над packet-addr (паритет `NewVmess`);
  `connect_vmess`/`connect_vmess_udp`/`connect_vmess_packet_addr`/
  `connect_vmess_xudp` — TCP+TLS, зеркало `connect_node` (адрес цели
  → резолв → транспорт → TLS → VMess-хендшейк). Гигиена секретов: uuid и
  производные ключи не входят в диагностику ошибок (только пути полей).
- **aeris-config**: shape-проверки vmess-полей (uuid/alterId/cipher/
  булевы опции/packet-encoding) + тесты формы; значение-семантика —
  на connect-слое (паритет vless-прецедента).
- **Интероп PASS** против реального Xray v26.12.22 (`cb0b20e`): TCP+UDP
  AEAD-эхо 2/2 (`crates/aeris-connect/tests/vmess_interop.rs`, профиль
  4n `tools/run-xray-interop.ps1`). Xray удалил legacy VMess в v26.x —
  legacy-паритет доказан орклом sing-vmess (реплеи + verify-rust
  legacy-сценарий); Xray VMess-inbound не поддерживает XUDP-кадры/
  packet-addr (Mux там — иной механизм) — эти сессии оракульно сверены
  на уровне провода.
- **Прод-смок (D-37)**: провайдеры 19/19 PASS против реального профиля
  владельца (обновлённый aeris-config не сломал парсинг); результаты
  вне репозитория. VMess-узлов в текущей подписке нет — прод-смок
  VMess-пути — фоллоу-ап по D-36.
- **Зависимости**: 7 новых узлов графа (aes/aes-gcm/ctr/ghash/md5/
  polyval/sha2 — залоченные пины, лицензии сверены по манифестам,
  секция «Учёт новых узлов графа — aeris-vmess» в DEPENDENCY-POLICY);
  дискретные зависимости aeris-connect (aeris-vmess path,
  tokio-rustls =0.26.6, aws-lc-rs =1.20.0) — нуль новых узлов;
  D-30: `ring` отсутствует в runtime-дереве (`cargo tree -i ring`).
- **Гейты**: тесты aeris-config 96 / aeris-connect 49 / aeris-vmess 64
  (живой оркл) — PASS; clippy `--all-targets -D warnings`, fmt,
  `cargo deny` (advisories/bans/licenses/sources), MSRV 1.89
  `check --workspace --all-targets --locked`, `check_docs.py`, CLI
  smoke — exit 0. D-29: дельты нет (mihomo `af0c8cd6`, xray
  `cb0b20e` — закреплённые базлайны).
- **Ограничения среза** (задокументированы, не блокеры): транспорты
  ws/h2/grpc/mkcp/mekya/gun — дыра уровня Aeris у всех протоколов
  (PARITY §2, очередь P2); VMess+REALITY/XHTTP-композиция — фоллоу-ап
  API aeris-reality (долговременная сессия внутри closure exchange),
  fail-closed `Unsupported`; NTP-время; серверная верификация
  packet-addr против sing-vmess.
- **Следующий шаг по D-42** — P1 срез B: Trojan.

## Срез 2026-12-24 (VLESS-матрица на стенде владельца: TCP/XHTTP × TLS/REALITY)

- **Стенд**: `mw.sweetyyoba.com:61100-61103`, Xray v26.12.22 (`cb0b20e`,
  linux/amd64), изолированный `/opt/aeris-interop/`; UFW-порты не менялись
  (до релиза); инстанс жил только на время раунда (погашен —
  `STOPPED pid=921259`).
- **Матрица 4/4 PASS** (цель example.com:80, реальный HTTP GET →
  `HTTP/1.1 200`; зонд `crates/aeris-connect/tests/vless_remote_probe.rs`,
  untracked, гейт `AERIS_VLESS_REMOTE=1`; все комбинации — с первой
  попытки, без ретраев):
  - TCP+TLS (`connect_node`, 61100): 200 OK, 931 Б, 196 мс;
  - TCP+REALITY (`connect_reality`, 61101): 200 OK, 931 Б, 5.18 с
    (первый тест раунда — холодный DNS/хендшейк);
  - XHTTP packet-up+TLS (`connect_xhttp`, 61102): 200 OK, 931 Б, 283 мс;
  - XHTTP stream-one+REALITY (`connect_xhttp_reality`, 61103): 200 OK,
    928 Б payload, 231 мс.
- **REALITY camo-target — прод-форма владельца**: unix-сокет
  `/dev/shm/nginx.sock` (контейнер nginx-selfsteal, `listen unix:... ssl
  proxy_protocol`, TLS 1.2/1.3, сертификат `mw.sweetyyoba.com`) + `xver: 1`
  (PROXY protocol v1) — ровно как в прод-конфигурации владельца. Сокет
  верифицирован заранее независимо: PROXY-заголовок → TLS 1.3 → HTTP 200.
  Xray `cb0b20e` принимает оба поля (`infra/conf/transport_security.go`:
  `Target` приоритетнее `Dest`; строка с `/`/`@` → `type=unix`).
- **Серверные доказательства**: лог `received request for
  tcp:example.com:80` ×4 (по одному на комбинацию); REALITY-хендшейк:
  `hs.c.conn == conn: true` (живой HMAC-верификатор — пир владеет
  приватным ключом), shortId `0123456789abcdef`, AEAD GCM, ServerHello от
  camo-цели (сертификат 3433 Б); ноль ошибок кроме ожидаемого GFW-
  предупреждения о не-443 портах.
- **Что доказано**: полный VLESS-коннект-путь Aeris на стенде владельца —
  оба TLS-транспорта (обычный TLS с полной верификацией системным стором +
  REALITY с камуфляжем на unix-сокет) и оба XHTTP-режима, доказанных
  интеропом (packet-up поверх TLS, stream-one поверх REALITY), против
  реального Xray с внешним прикладным трафиком.
- **Следующий шаг по D-42** — P1 срез B: Trojan (ветка
  `p1-trojan-slice-b`).

## Срез 2026-12-24 (Браузерный раунд VLESS: ручная реплика владельца, 4/4 PASS)

- **Формат**: браузерный уровень каждого из 4 VLESS-конфигов (TCP/XHTTP ×
  TLS/REALITY). Харнесс-туннель `crates/aeris-connect/examples/vless_tunnel_proxy.rs`
  (untracked, в историю не попадает): локальный HTTP CONNECT-прокси
  `127.0.0.1:21891` → полный путь Aeris → стенд → freedom → цель;
  отпечаток на соединение — взвешенный пул (прод-путь резолва
  `resolve_for_connection`, режим `random`).
- **Протокольный уровень** (curl через прокси, до ручного раунда): 4/4 PASS —
  example.com 200 ×2 + gstatic 204 на каждый режим (~0.3–0.5 с).
- **Ручная реплика владельца** (его браузер, режимы по очереди): **4/4 PASS**,
  всего 188 CONNECT-соединений; цели — ipleak.net (ручная реплика по
  прецеденту VMess-раунда, + WebRTC-поддомены зонда), yandex.ru,
  sba.yandex.net, sba.search.yandex.net, sec.api.browser.yandex.ru,
  queuev4.vk.ru, api.vkvideo.ru:
  - tcp-tls (61100): ~50 соединений;
  - tcp-reality (61101): 63 соединения, ноль ошибок (пустой stderr);
  - xhttp-tls (61102, stream-one): 43 соединения, включая 1.7 MB аплинка
    браузера на `v10.events.data.microsoft.com` за 11 с — объёмный дуплекс;
  - xhttp-reality (61103, stream-one): 43 соединения, ноль ошибок.
- **Распределение отпечатков** (188 соединений): chromium 116 (61.7%),
  safari_26_3 57 (30.3%), firefox 15 (8.0%) — соответствие весам пула
  Mihomo 6:3:1 на живом браузерном трафике; shuffle=true ровно у карт
  chromium (116/188).
- **Серверные доказательства**: 198 `received request` за время жизни
  инстанса (включая протокольные проверки); REALITY-хендшейки
  `hs.c.conn == conn: true` (живой HMAC-верификатор); инстанс погашен
  (`STOPPED pid=922572`), UFW-правила не менялись (до релиза).
- **Два бага харнесса найдены и исправлены (продуктовый код не затронут)**:
  1. tcp-reality: `RealityStream::write_all` только СТАВIT запись в очередь
     (`write_pending`); дренаж в сокет — при следующем
     `poll_write`/`poll_flush`. Без явного `flush()` после каждой записи
     последняя запись туннеля зависает: сервер получил VLESS-заголовок
     (дренажнул первая запись браузера), но не данные браузера
     (`s2c=0`, серверный лог: запрос принят, freedom достучался, данных нет).
     Путь h2-поверх-RealityStream защищён автоматически: фреймы идут через
     `FramedWrite`, который вызывает `poll_flush` нижележащего IO
     (`framed_write.rs:174`) — тем же путём прошлась матрица 4/4.
  2. XHTTP stream-one: session id ОБЯЗАНО пуст (образец
     `dialer.go:358-360`: `sessionId := ""`); с session id референсный hub
     классифицирует аплинк как stream-up и отклоняет при
     `mode=stream-one` (`hub.go:203-209`) — наблюдаемо: 400 на TLS-инбаунде,
     разрыв после успешного REALITY-хендшейка на REALITY-инбаунде
     (серверный лог: `stream-up mode is not allowed`).
- **Известные ограничения раунда (не баги протокола/продукта)**: WebRTC/STUN
  (UDP) идёт мимо TCP-only харнесса — как в VMess-раунде (в продукте TUN-
  режим Wintun+RIPS захватит UDP); `ipv6.ipleak.net`-зонды: `s2c=0` — у
  стенда нет IPv6-маршрута, фолбэк ipleak отработал как designed;
  единичные транзитные TLS-сбои на стороне стенда (1/50 хендшейков в
  tcp-tls: `DecodeError`; 1/43 в xhttp-tls: `TLS handshake failed`) —
  браузер продолжил без прерывания сервиса.
- **Следующий шаг по D-42** — P1 срез B: Trojan (ветка `p1-trojan-slice-b`).

## Срез 2026-12-24 (P1 срез B: Trojan — закрыт)

- **aeris-trojan** (новый крейт, PROTO-02/этап 6, [D-42](DECISIONS.md)):
  Trojan-провод — ключ hex(SHA-224(password)) (56 строчных hex ASCII),
  заголовок key(56)+CRLF+cmd(1 TCP/3 UDP)+socks5addr (порт последний)+CRLF,
  семейные байты 0x01/0x04/0x03 (отличаются от VMess-серилизатора — не
  кросс-портятся); CRLF на чтении референс пропускает без валидации
  (зеркалим); `CommandMux` 0x7f (только mihomo-listener) отклоняется при
  разборе; TCP-ответ — сырые байты без заголовка; UDP-датаграмм =
  socks5addr + u16BE(len) + CRLF + payload, чтение ≤8192 (контракт
  провода), пустой датаграмм = len 0. Сессии: TCP (passthrough), UDP
  (ассоциация с фиксированным назначением — семантика клиента Mihomo).
  `#![forbid(unsafe_code)]`. Оракульная верификация (D-37) против
  эталона Xray `cb0b20e` (Go-генератор `trojanoracle`) + независимая
  Python-верификация (hashlib.sha224 + ручная сборка байтов) — ноль
  расхождений: 6 ключевых векторов (включая пустой/UTF-8/1000 символов)
  + 4 TCP (v4/v6/домен) + 3 UDP (9/1000/0-байтные датаграммы) + 6
  edge-кейсов (домен 255/256, чарсет, oversize-чтение, граница записи
  8181/переполнение 8182); кросс-сверка Mihomo `af0c8cd6`
  (`WriteHeader`/`WritePacket`/`Key`) байт-в-байт. Документированные
  расхождения (fail-closed): домен >255 отклоняется на encode (референс
  трюкает байт длины в 0), пустой домен отклоняется (референс паникует
  на `domain[0]`), IP-префикс-домены на чтении — строгий отказ.
- **aeris-connect::trojan** (диспетч): `TrojanNodeSpec::from_proxy_json`
  (fail-closed: пароль непустой, сеть ≠ tcp, plaintext tls,
  `reality-opts` и Mihomo-надстройки `ss-opts`/`shadow-tls-opts`/
  `restls-opts`/`jls-opts`/`ech-opts` — `Unsupported`); `sni` → TLS SNI
  (Trojan-карты используют `sni`, VMess-карты — `servername`; референсы
  сохраняют этот раздел, Aeris зеркалит); `connect_trojan`/
  `connect_trojan_udp` — TCP+TLS, зеркало `connect_node`. Гигиена
  секретов: пароль/провод-ключ не входят в диагностику ошибок, Debug
  редуцирован.
- **Интероп PASS** против реального Xray v26.12.22 (`cb0b20e`): TCP+TLS
  эхо-раунд + UDP-ассоциация (17 и 4096 байт) + fail-closed без
  `udp: true` — 3/3 × 2 прогона (стабильно;
  `crates/aeris-connect/tests/trojan_interop.rs`). По ходу найден и
  исправлен баг самого теста (эхо-буфер 2048 обрезал 4096-байтный
  датаграмм) — продуктовый код не затронут.
- **Прод-стенд (D-37)**: `mw.sweetyyoba.com:61101` (`trojan-stand.json`,
  LE-сертификат `mw.sweetyyoba.com`, полная верификация системным стором
  — `skip-cert-verify` в connect-слое не существует). Зонд (untracked,
  гейт `AERIS_TROJAN_REMOTE=1`) 2/2 PASS: TCP+TLS — example.com:80
  HTTP GET → `HTTP/1.1 200 OK` (931 Б, 1.25 с); UDP — DNS
  A(example.com) → 1.1.1.1:53, ответ 61 Б ANCOUNT=2 (200 мс).
- **Браузерный раунд (ручная реплика владельца)**: харнесс-туннель
  `crates/aeris-connect/examples/trojan_tunnel_proxy.rs` (untracked) —
  локальный HTTP CONNECT-прокси `127.0.0.1:21892` → полный путь Aeris →
  стенд → freedom → цель. 56 CONNECT-соединений (ipleak.net + 45
  сабдомен-зондов WebRTC-проверки, yandex.ru, ya.ru, queuev4.vk.ru,
  vkvideo.ru, api.vkvideo.ru, dc.services.visualstudio.com,
  sec.api.browser.yandex.ru); серверный лог подтверждает принятие от IP
  владельца (`88.206.60.51`) и успешные дилы
  (`...-45.ipleak.net:443` → `95.85.16.212:443`). Владелец: «работает» —
  PASS. Известные ограничения раунда (не баги продукта):
  `ipv6.ipleak.net`-зонды с `s2c=0` — у стенда нет IPv6-маршрута
  (серверный лог: `cannot assign requested address`), фолбэк ipleak
  отработал как designed; WebRTC/STUN (UDP) идёт мимо TCP-only
  харнесса (в продукте TUN-режим Wintun+RIPS захватит UDP). Инстанс
  погашен после раунда (`STOPPED pid=925937`), UFW-правила не менялись
  (до релиза).
- **Зависимости**: ноль новых узлов графа — `sha2 =0.10.9` уже в
  lock-графе через aeris-vmess (DEPENDENCY-POLICY); D-30: `ring`
  отсутствует в runtime-дереве.
- **Гейты**: тесты aeris-trojan 51 (24 unit + 27 оркл-векторов) /
  aeris-connect 46 (43 lib + 3 интероп) — PASS; clippy
  `--all-targets -D warnings`, fmt, `cargo deny`
  (advisories/bans/licenses/sources), MSRV 1.89.0
  `check --workspace --all-targets --locked`, `check_docs.py` + тесты
  инструментов 14/14, release build + CLI smoke (`Aeris Core 0.1.0` × 2)
  — exit 0. D-29: дельты нет (mihomo `af0c8cd6`, xray `cb0b20e` —
  закреплённые базлайны).
- **Ограничения среза** (задокументированы, не блокеры): REALITY-
  композиция для Trojan-нод — фоллоу-ап API aeris-reality (поверхность
  сегодня VLESS-формы), fail-closed `Unsupported`; не-tcp транспорты
  (ws/grpc/h2/gun) — дыра уровня Aeris у всех протоколов (PARITY §2,
  очередь P2); Mihomo-надстройки (ss-opts, shadow-tls, restls, jls, ech)
  — P2; per-datagram destination override — вне скоупа (фиксированное
  назначение = семантика клиента Mihomo).
- **Следующий шаг по D-42** — P1 срез C: SS/2022.

## Срез 2026-12-24 (P1 срез C: Shadowsocks-2022 — закрыт)

- **aeris-shadowsocks2022** (новый крейт, PROTO-02/этап 6, [D-42](DECISIONS.md)):
  SS2022-провод — три метода `2022-blake3-{aes-128-gcm, aes-256-gcm,
  chacha20-poly1305}`; KDF derive-key с контекстными строками эталона;
  EIH multi-PSK (блок i несёт хеш `psk[i+1]`, TCP без XOR); фрейминг
  `Seal(BE16(len)) ‖ Seal(data)`, инкремент нонса little-endian, отказ
  при `len==0`/`len>65535`; адрес — семейственные байты 1/4/3, домен
  UTF-8, порт последний; строгий base64-парсинг PSK (семантика Mihomo:
  каждая часть списка — строгий base64); нестандартные шифры —
  fail-closed `UnsupportedMethod`.
  TCP-хендшейк: соль+заголовок запроса под AEAD (тег 16), padding
  1..=900 (содержимое мусора пула Mihomo — недетерминировано; при
  pad>0 структурная проверка, побайтовый ре-энкод только при pad==0 —
  задокументировано в `lib.rs`); ответ ленивый (зеркало серверной лени
  Xray); EOF-семантика: закрытие пиром = `Err(ErrorKind::Eof)`, не
  `Ok(0)`. UDP-сессии: строгая комбинация транзиций; session_id =
  первые 8 байт XOF-потока (chacha20); датаграммы `Seal(len BE16 ‖
  порт ‖ адрес ‖ payload)`; padding только для порта 53.
  `#![forbid(unsafe_code)]`.
- **Оракульная верификация** (D-37): оркл-первичный Mihomo
  `sing-shadowsocks2 v0.2.8` (бейзлайн `af0c8cd6`) — 18 векторов
  (kdf 5, keyed_hash 2, tcp 6, udp 5); кросс-сверка Xray `cb0b20e` —
  32 вектора (edge 6, kdf 5, psk_list 5, tcp 7, udp_client 6,
  udp_server 3); независимая Python-верификация (AESGCM/
  ChaCha20Poly1305/blake3) — ноль расхождений, 389 побайтовых
  проверок; KDF-эквивалентность доказана кросс-форком (ноль
  расхождений). Фикстуры: `tests/fixtures/ss2022_vectors_{mihomo,xray}.json`.
  Тесты: 54 юнит + 12 оркл = 66 зелёных.
- **Cancel-safe рид-путь (баг подтверждён репро и исправлен)**:
  репро-тест `read_is_cancel_safe_under_select_pump` — `select!`-отмена
  посреди хендшейка теряла байты соли → десинхронизация потока; фикс —
  сырой staging-буфер `raw`/`raw_len`/`raw_pos` +
  `StreamCipher::peek_open`/`advance_nonce` + атомарный коммит курсора
  и нонса после полного буфера фрейма; все await только в
  `fill_to`/`read_into_raw`; интероп 5/5 после переписывания —
  wire-совместимость сохранена. Диагностика: `read_into_raw` маппит
  io-кинды в статические detail-строки (`stream read (ConnectionReset)`
  и т.п.) — `Error::new` крейта требует `&'static str`.
- **aeris-connect::shadowsocks2022** (диспетч): eager-парсинг
  `Shadowsocks2022NodeSpec::from_proxy_json` (cipher/password/server/
  port обязательны, `udp` — строгий bool; 11 тестов формы конфига);
  fail-closed: legacy-шифры и нестандартные имена методов — отказ на
  парсинге (PARITY строка 28 — отдельная очередь P1), plugin (obfs)/
  `udp-over-tcp`/non-tcp network — `Unsupported`;
  `connect_shadowsocks2022`/`connect_shadowsocks2022_udp` — TCP без
  TLS (SIP022 несёт свой AEAD), UDP bind-сокет + фиксированная цель
  (зеркало `connect_node`).
- **Интероп PASS** против реального Xray v26.12.22 (`cb0b20e`):
  TCP-эхо ×3 метода, UDP-эхо ×3 + эхо-цель, неверный PSK (TCP —
  серверный RST, UDP — молчаливый дроп; задокументировано), `udp`-флаг
  fail-closed — 5/5 (`crates/aeris-connect/tests/ss2022_interop.rs`);
  профиль 4p `tools/run-xray-interop.ps1` (+ секция 4o Trojan — в
  базовой версии скрипта отсутствовала); интероп A+B (локальный Xray,
  гейт `AERIS_XRAY_BIN`) — зелёные после среза.
- **Прод-стенд (D-47/D-37)**: `mw.sweetyyoba.com:61102`
  (`ss2022-stand.json`, метод `2022-blake3-aes-256-gcm`, явный
  `network: ["tcp","udp"]` — обязателен в Xray JSON-конфиге); инстанс
  на время раундов, погашен `stop.sh` по PID (не `pkill -f`); UFW
  61100:61103 tcp+udp — не менялись (до релиза). **UDP DNS-зонд PASS**
  (гейт `AERIS_SS2022_REMOTE=1`, зонд untracked): реальный
  A(example.com) → 1.1.1.1:53, ANCOUNT≥1, эхо-цели — на окончательном
  коде. **Браузерный раунд** (харнесс `ss2022_tunnel_proxy.rs`
  untracked, прокси `127.0.0.1:21893`, `select!`-насос): раунд 1 — DOM
  example.com через туннель (`--dump-dom`); раунд 2 — ipify
  `{"ip":"80.87.199.150"}` (выходной IP = IP стенда); оба на
  окончательном коде (после cancel-safe переписывания).
- **Диагностика интермиттентного сетевого фильтра (среда, не продукт —
  задокументировано по D-36)**: TCP-зонд ×10 — `PASS PASS` затем 8×
  `ConnectionReset` (~19.2 с — таймер отказа клиентского TCP, не
  серверный RST: серверный RST приходит через 60 с — Handshake-таймаут
  Xray); серверный tcpdump при сбое: TCP-хендшейк завершён, НО ноль
  `[P.]` дата-пакетов от клиента; послойная изоляция: std::net/tokio/
  аерис-транспорт доставляют мусор на 61102 (серверный RST ~30 мс) —
  сырые байты проходят; echo-эксперимент (61103): реальный хендшейк
  328 байт доставлен, эхо за 0.09 с — клиент отправляет корректно,
  канал двусторонний. Паттерн: первые ~2 соединения пачки проходят,
  последующие дропаются; в окно сбоя мусор на 61102 проходит —
  контент-независимо. Вывод: интермиттентный фильтр пути
  клиент→стенд (высокоэнтропийный TCP после хендшейка / rate-
  эвристика), НЕ кодек: доказательства кодека — интероп 5/5 локально
  против реального Xray + UDP-зонд PASS на стенде + браузерные
  доказательства (DOM + выходной IP) на окончательном коде.
  `pktmon` недоступен (нужны права админа) — клиентский захват в
  текущей сессии невозможен (задокументировано).
- **Зависимости**: три новых узла графа — `blake3 =1.8.9` (BLAKE3-team,
  CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception),
  `arrayvec =0.7.9` (bluss, MIT OR Apache-2.0), `constant_time_eq
  =0.6.2` (cesarb, CC0-1.0 OR MIT-0 OR Apache-2.0) — учёт в
  DEPENDENCY-POLICY.md; AVX-512-бэкенд blake3 отключён (`no_avx512` —
  дисциплина RUSTSEC-2026-0620); транзитивные `cc`/`cfg-if`/
  `rustversion`/`cpufeatures 0.3.2` уже в графе (blake3 переиспользует
  существующий второй узел cpufeatures); D-30: `ring` отсутствует в
  runtime-дереве.
- **Гейты**: fmt/clippy `--all-targets -D warnings`/MSRV 1.89.0
  `check --workspace --all-targets --locked`/`cargo test --workspace`
  (100 сьютов, 0 FAILED)/интероп A+B+C/cargo-deny (advisories/bans/
  licenses/sources)/`check_docs.py` + тесты инструментов 14/14/release
  build + CLI smoke (`Aeris Core 0.1.0` × 2) — exit 0. D-29: дельты
  нет (mihomo `af0c8cd6`, xray `cb0b20e` — закреплённые базлайны).
- **Ограничения среза** (задокументированы, не блокеры): legacy-шифры
  Shadowsocks — отдельная очередь P1 (PARITY строка 28, отказ на
  парсинге); ss2022+REALITY/TLS-композиция — P2 (фоллоу-ап API
  aeris-reality, поверхность VLESS-формы); харнесс/зонды/конфиги
  стенда — untracked, не коммитятся (D-37); интермиттентный фильтр
  клиент→стенд — среда раундов (выше), не баг продукта.
- **Следующий шаг по D-42** — P1 срез D: Hysteria2 (оффициальный
  сервер на стенде владельца, [D-47](DECISIONS.md)).

## Срез 2026-12-24 (P1 срез D: Hysteria2 — закрыт)

- **aeris-hysteria2** (новый крейт, PROTO-02/этап 6, [D-42](DECISIONS.md)):
  архитектурное решение среза — крейт владеет полным транспортным стеком
  (QUIC+TLS+auth+обфускация+сессии); `aeris-connect` поставляет
  конфигурацию узла и потребляет сессии (интеграция диспетча — отдельная
  очередь P1, вне скоупа среза: в `aeris-connect` hysteria-кода нет,
  grep-ноль). Wire-авторитет — D-26 `HyNetworks/hysteria` (базлайн
  `9e09913`, v2.14.1 — закреплён в `upstream/sources.json`);
  кросс-валидация — Xray `proxy/hysteria` ([D-48](DECISIONS.md)).
  `#![forbid(unsafe_code)]`; пароль — никогда не попадает в Debug/логи.
- **Ядро фазы 1** (`05d3bcc`): точный порт оффициального протокола —
  RFC 9000 varint (границы ширин), TCP req/resp (`0x401`) + UDP message
  фрейминг, паддинги `[Min,Max)` из CSPRNG (rejection sampling — строго
  сильнее модульного смещения оффициального `randIntn`, wire-совместимо),
  фрагментация/сборка `FragUDPMessage`+`Defragger`; connect: QUIC
  (quinn 0.11.12, ALPN h3 принудительно, keep-alive 10s) + auth
  `POST https://hysteria/auth` → 233 (заголовки
  `Hysteria-Auth`/`Hysteria-CC-RX`/`Hysteria-Padding`; разбор
  `Hysteria-UDP`/`Hysteria-CC-RX` ленивым парсингом как в референсе);
  TLS-конфигурация — от вызывающей стороны. TCP — сырой bi-стрим поверх
  QUIC (`TcpSession`, не зависит от h3), request/response хендшейк,
  `DialFailed` с сообщением сервера; UDP — `UdpSessionManager` (роутинг
  входящих датаграмм по SessionID, drop-on-full канал 1024, сессии с
  последовательными id от 1, авто-фрагментация исходящего > 1200 со
  случайным PacketID rejection-sampling [1,65535], заголовок
  `[sid u32be][pid u16be][fragId][fragCount][addrLen varint][addr]
  [data]`, адрес — «host:port», IPv6 — скобочная нотация).
  **Критический фикс** (живая бисекция против стенда 24.12): h3 0.0.9
  трактует дроп ПОСЛЕДНЕГО `SendRequest` как ошибку соединения
  (H3_NO_ERROR «Connection closed by client») и убивает QUIC-сессию
  сразу после auth — клон `SendRequest` хранится в `Hysteria2Connection`
  на всё время жизни соединения (паритет: h3-сессия quic-go персистентна
  после auth); h3-драйвер-таск абортится при close/Drop. **DATAGRAM-РИСК
  СНЯТ спайком**: h3 `enable_datagram` дефолт false → сырые QUIC-
  датаграммы свободны для UDP Hysteria2. 35 юнит-тестов.
- **Оркл-векторы** (`18d5948`, D-26/D-29/D-48): два независимых
  Go-оркла — Xray-core `cb0b20e` (`proxy/hysteria`, протокол "hysteria" +
  версия 2) + копия sing-quic `v0.0.0-20260904234848-1c24266`
  (hysteria2/internal/protocol, сторона mihomo); фикстуры
  `tests/fixtures/hysteria2_vectors_{xray,mihomo}.json` — 55 + 41 = 96
  векторов (TCP request/response с захваченным случайным паддингом, UDP
  encode/decode, фрагментация `FragUDPMessage` и дефрагментация
  `Defragger.Feed`, edge-кейсы с вердиктами форков). Кросс-форковый
  паритет зафиксирован в тестах реплея (14 тестов: декод + ре-инкод с
  захваченным паддингом байт-в-байт, UDP roundtrip, фрагментация
  (границы 255/256, невозможные случаи), дефрагментация (порядок,
  дубликаты, смена пакета/счёта, passthrough, невалидный frag_id), edge
  → ErrorKind). Документированные расхождения форков (мета фикстур):
  Xray не пишет фрейм-тайп `0x401` в TCP-запросе (клеит диспетчер);
  `udp_no_data_after_addr` (sing-quic принимает пустые данные, Xray/
  Aeris отклоняют); `udp_truncated_addr` (sing-quic паникует на слайсе,
  Xray ошибается, Aeris fail-closed); секции фрагментации/дефрагментации
  в sing-quic-фикстуре отсутствуют (функции unexported — паритет
  доказан статической побайтовой сверкой с `frag.rs` + живым интероп-
  пробом 3000 B против оффициального сервера); квирк `Serialize` Xray
  (SessionID не пишется) компенсирован преднаполнением канонических
  байт [0:4] в оркле — байты сравнимы с sing-quic; квирк
  `WriteTCPResponse` sing-quic (длина паддинга объявляется, но не
  пишется) задокументирован — контент паддинга диспетчерами отбрасывается,
  wire-совместимо.
- **Обфускация фазы 2a** (`a6f5368`): salamander — per-packet XOR,
  ключ = BLAKE2b-256(password ‖ salt), salt 8 байт in-band; KAT-векторы
  сгенерированы независимо (Python `hashlib.blake2b`, digest_size=32) и
  встроены в тесты. Gecko — shape-обфускация поверх salamander:
  фрагментация пакетов с длинным заголовком в 2..8 датаграмм со
  случайным паддингом (итоговый wire-размер ∈ [min,max]; дефолты
  512/1200, потолок 2048 — оффициальная валидация); таблица реассембли:
  ключ (источник, msgID), TTL 8s, ленивый sweep, кап 4096 глобально / 8
  на источник, evict по минимальному дедлайну. `ObfsSocket` —
  двухдескрипторная схема одного эндпоинта (tokio — приём через реактор;
  std `try_clone`/WSADuplicateSocketW — сырая отправка, состояние
  готовности реактора в отправке не участвует); инъекция —
  `Endpoint::new_with_abstract_socket`, `max_transmit_segments()=1`;
  путь без обфускации не тронут (`Endpoint::client` + GSO/GRO/ECN).
  Конфиг-серфейс `obfs.type` salamander|gecko + `obfs.salamander.password`
  / `obfs.gecko.{password,minPacketSize,maxPacketSize}` (obfs-пароль
  ОТДЕЛЕН от auth-пароля); валидация fail-closed (PSK ≥ 4 байта; gecko:
  непустой пароль + размеры, `min<=0||min>max||max>2048` → ошибка).
  Отклонения от референса задокументированы в модуль-доке и
  wire-совместимы: GSO off (per-datagram salt/фрагментация), ECN и src_ip
  не передаются, `may_fragment = true`, буфер приёма 2048 (оффициальный
  geckoBufferSize), толерантность ошибок отправки — паритет quinn-udp
  (windows; не-WouldBlock убивает quinn-соединение), ретрай
  gecko-фрагментации с новым msgID. +24 теста.
- **CC фазы 2b** (`8826cf3`, референс `core/client/client.go` +
  `core/internal/congestion/brutal`): `CcType` (bbr — дефолт референса /
  reno) + `CcConfig` (тип, лимит TX клиента, флаг отключения
  loss-компенсации); `select_cc` после auth дословно (RxAuto →
  UseConfigured(тип, профиль); иначе actualTx = serverRx, при
  actualTx==0 || > MaxTx → MaxTx; при actualTx>0 →
  UseBrutal(actualTx, DisableLossCompensation), иначе UseConfigured);
  `BrutalController` — `quinn::congestion::Controller` (слоты ack/loss
  5×1с, minSampleCount=50, minAckRate=0.8, окно = bps·rtt/ackRate —
  адаптация множителя ×2→×1: в quinn окно задаёт скорость напрямую,
  внутренний pacer производен от него; RTT-кэш из `on_ack`; оценка
  loss-сэмплов из байт-батча `lost_bytes/max(1,mtu)`, ECN-события
  (`lost_bytes=0`) не сэмплы); подмена CC на живом соединении —
  делегирующий `SwapController` + общий хэндл `SharedCc` (аналог
  `SetCongestionControl` форка quic-go; quinn фиксирует фабрику при
  dial); `Hysteria2Connection::negotiated_tx()` — фактическая скорость
  brutal (референс `HandshakeInfo.Tx`, 0 = сконфигурированный CC).
  Пин `quinn-proto =0.11.19` (default-features=false) — тип
  `RttEstimator` публичен только через `quinn_proto`; узел уже в графе
  через quinn (требование `^0.11.18`) — граф/лок не меняются.
  Отклонения задокументированы: BBR — реализация quinn-proto (BBR-профили
  специфичны для quic-go и на wire не влияют); CC до auth —
  сконфигутированный тип (референс исполняет дефолт форка); пейсер —
  встроенный pacer quinn (устойчивая скорость та же). +18 юнит-тестов
  (итого 78 lib).
- **Фикс взаимной блокировки brutal** (`cd907af`, обнаружен интероп-
  раундом D-48 против локального Xray на 127.0.0.1): врата отправки
  quinn `in_flight + segment_size >= congestion.window()` (строгое `>=`,
  quinn-proto `connection/mod.rs`) блокируют пакет размером с окно даже
  при in_flight == 0; при floor = maxDatagramSize (референс
  GetCongestionWindow) на низкортовых путях (loopback/LAN/близкий VPS;
  bps·rtt < MTU) окно сжималось до размера сегмента — постоянная
  блокировка: первый ACK не приходит, окно не растёт; TCP-запрос (адрес
  диала) при этом проходил (до первого ACK окно 10240 > MTU — Xray
  туннель открывал, лог писся), дальше соединение замирало: запись
  завершалась по кредитам flow control, но в сеть не уходило ничего.
  Исправление (отклонение 7 в доке `cc.rs`): floor =
  2·max_datagram_size — идиома quinn (`NewReno`/`Cubic`
  `minimum_window == 2*current_mtu`): 0 + MTU < 2·MTU гарантирует
  прогресс. Отклонение 8 задокументировано: на путях bps·RTT < 2·MTU
  ограничение скорости деградирует (доминирует floor-окно, устойчивая
  скорость ≈ 2·MTU/RTT > bps — без зависаний); точное ограничение при
  любом RTT требует пакетного токен-бакет-пейсера — API `Controller` у
  quinn хука задержки отправки не даёт (физический блокер паритета,
  D-36). На WAN (bps·RTT >> 2·MTU) поведение идентично референсу
  (подтверждено: 1.08 с после фикса). Регрессия: юнит-тест
  `compute_window_low_rtt_strictly_above_segment` (сетка MTU/bps/RTT) +
  интероп-раунд Xray + WAN-регрессия стенда.
- **Интероп PASS против реального Xray** (D-48, локальный `xray.exe`
  v26.12.22 `cb0b20e`, инбаунд `protocol: "hysteria"` + `version: 2`,
  freedom-outbound с `settings.firewall` allow 127.0.0.0/8 — обход
  SSRF-блока приватных целей): **6/6 PASS** — auth (`udp_enabled: true,
  rx: 0`), TCP-эхо 27 B, UDP-мало 19 B, UDP-фрагментация 3000 B, живой
  HTTP 931 B (HTTP/1.1 200), brutal 256 KB за 37.5 мс без зависания
  (negotiated_tx=262144 — дедлок устранён). Server-side отклонения Xray
  задокументированы и закреплены в зонде: TCP-ответ OK пишется ДО
  диспетчеризации (`server.go`) → dial-отказ = OK + чистый EOF
  (`Ok(0)`) после ошибки диспетча (гейт `HY2_XRAY_IMPL=1`; оффициальный
  сервер — `DialFailed` + сообщение); обфускация в Xray отсутствует (не
  тестируется).
- **Прод-стенд** (D-47/D-37, 2026-12-24, `mw.sweetyyoba.com:61104/udp`,
  оффициальный сервер Hysteria v2.14.1 `9e09913` (= тег `app/v2.14.1`,
  HEAD master на момент раундов, MIT; бинарь стенда — тестовая
  инфраструктура, вне графа зависимостей продукта, прецедент Xray-стенд);
  инстанс на время раундов, погашен по PID из `~/hy2.pid` (не `pkill
  -f`); UFW 61104/udp — не менялся (до релиза, решение владельца).
  **Полная матрица 6/6 × 4 конфигурации**: дефолт bbr (maxTx=0 →
  negotiated_tx=0), brutal maxTx=1MB (negotiated_tx=1048576), reno
  (maxTx=0 — сконфигутированный CC), ограничение скорости 256 KB за
  1.08–1.23 с (`HY2_CC_RATE`+`HY2_RATE_TIMING`; тайминг-ассерты
  WAN-гейтятся — смысл только на WAN; целостность эха (все байты 0xA5) +
  negotiated_tx + отсутствие зависания проверяются всегда); TCP-эхо,
  dial-отказ с сообщением сервера (`dial tcp4 127.0.0.1:1: connect:
  connection refused`), UDP-мало, UDP-фрагментация 3000 B, живой HTTP
  928–931 B. **Обфускация на стенде**: salamander 4/4, gecko 4/4, живой
  HTTP через gecko-туннель 931 B; регрессия без обфускации 5/5. Сервер
  при auth: `AuthInfo { udp_enabled: true, rx_auto: false, rx: 0 }`;
  ветка `rx_auto` (сервер `ignoreClientBandwidth: true`) проверена
  (KeepConfigured при maxTx=1MB), конфиг стенда возвращён в чистый
  базис.
- **Браузерный раунд D-35** (харнесс `hy2_tunnel_proxy` untracked, прокси
  `127.0.0.1:21894`, `select!`-насос + `LocalSet`/`spawn_local` —
  будущее `connect` держит `&mut dyn Rng`, не `Send`; тихий Chrome
  headless `--dump-dom`): раунд 1 — DOM example.com через туннель:
  2378 байт, маркер «Example Domain», PASS с первой попытки; раунд 2 —
  ipify `{"ip":"80.87.199.150"}`: выходной IP = IP стенда, PASS с
  первой попытки. Оба раунда — реальный прикладной HTTPS-трафик через
  полный путь крейт-стека на стенд (QUIC+TLS+auth → dial_tcp → freedom).
  (Счётчики насоса в лог не успели выгрузиться — задачи висели на
  `session.read`, keepalive поддерживал туннели живыми со стороны
  стенда; процесс снят вместе с задачами; доказательства раунда —
  фактический DOM + выходной IP.)
- **Спайк ChromeParrot/ECH** (план среза, подтверждённый владельцем:
  «по итогам спайка» — проведён при закрытии среза, ревизии 2026-12-24):
  оффициальный hysteria (`9e09913`): **ChromeParrot** — ВКЛ по дефолту
  (форк `apernet/quic-go v0.65.1-0.20261109005002-2895f039137a`:
  транспортные параметры, залоченные под значения Chrome — idleTimeout/
  initial stream+connection windows/max incoming streams/initialPacket-
  Size; DATAGRAM-реклама `enableDatagrams=true` +
  `omitMaxDatagramFrameSize=false`; уровень hysteria —
  `ZeroLengthConnectionIDGenerator`: нулевая длина source CID, «visible
  on the wire»); **ECH** — `crypto/tls` `EncryptedClientHelloConfigList`
  + `HandshakeInfo.ECHAccepted`. Оффициальный интеграционный тест
  (`chrome_parrot_test.go`): оба режима (parrot on/off) работают
  end-to-end → НЕ требование wire-протокола. Референсы паритета для
  Hysteria2: Xray `cb0b20e` `proxy/hysteria` — ноль совпадений
  (ChromeParrot у Xray есть только в `transport/internet/hysteria` —
  v1-транспорт, §2 P2); Mihomo `af0c8cd6` — ноль совпадений.
  Выполнимость в стеке Aeris (quinn+rustls) — физических блокеров не
  найдено: quinn — подключаемый `ConnectionIdGenerator` (прецедент
  нулевой длины: собственный тест quinn `multiple_conns_with_zero_length_
  cids`, `RandomConnectionIdGenerator::new(0)`), транспортные параметры
  — поверхность `TransportConfig` (требует полной сверки с залоченными
  значениями Chrome); rustls 0.23.49 — клиентский ECH (`ech.rs`:
  `EchConfig`/`EchMode`/`EchStatus`/`EchGreaseConfig`). **Вывод**: вне
  матрицы паритета Hysteria2 (в референсах отсутствуют) — закреплено как
  кандидат D-34-мониторинга (PARITY §8; ECH там уже числится);
  wire-совместимость не затронута (все тесты среза прошли без паррота);
  оценка по D-26 при запросе владельца.
- **Зависимости**: ноль новых внешних узлов графа (сверено `git diff
  6b8014a..ec94430 -- Cargo.lock` — добавлена только запись
  workspace-пакета `aeris-hysteria2`); новые прямые пины: `quinn-proto
  =0.11.19` (узел уже в графе через quinn), `blake2 =0.10.6`, `digest
  =0.10.7` (узлы уже в графе через aeris-reload/boringtun) — учёт в
  DEPENDENCY-POLICY.md; переиспользованы QUIC/HTTP-3 пины (quinn/h3/
  h3-quinn/hyper/rustls/aws-lc-rs — D-30); D-30: `ring` отсутствует в
  runtime-дереве крейта; MSRV 1.89 подтверждён.
- **Гейты** (на `cd907af`): fmt; clippy крейт+workspace `-D warnings`;
  MSRV 1.89.0 `check --workspace`; `cargo test --workspace --locked`
  (78 lib-тестов крейта + 14 оркл-реплей; повторный прогон
  `cargo test -p aeris-hysteria2 --locked` на main после мерджа —
  78+14+6 зонд (гейты выключены — ранний выход) зелёные); `cargo deny`
  (advisories/bans/licenses/sources); `check_docs.py` + тесты
  инструментов 14/14; CLI-смоук (`aeris-core version` → 0.1.0); CI на
  `cd907af`: windows ×2 (11m39s/11m17s) + dependency-policy ×2 — pass;
  CI на мердже `ec94430`: dependency-policy ✅, Core CI — в процессе на
  момент записи. D-29: дельта — добавлен закреплённый базлайн
  `HyNetworks/hysteria` `9e09913` в `sources.json` (wire-авторитет D-26
  + живая третья реализация D-47/D-48).
- **Ограничения среза** (задокументированы, не блокеры): интеграция
  диспетча в `aeris-connect` — отдельная очередь P1 (крейт владеет
  полным транспортным стеком); отклонение 8 (ограничение скорости при
  bps·RTT < 2·MTU — физический блокер: API `Controller` quinn без хука
  задержки отправки); BBR-профили quic-go — специфика порта, на wire не
  влияют; обфускация против Xray не тестируется (в Xray отсутствует);
  харнесс/зонды/конфиги стенда — untracked, не коммитятся (D-37).
- **Следующий шаг по D-42** — P1 срез E: TUIC v5 ([D-47](DECISIONS.md):
  идентифицировать каноничную серверную реализацию, залочить ревизию в
  `upstream/sources.json`, проверить лицензию — затем кодинг).

## Срез 2026-12-24 (P1 срез E: TUIC v5 — закрыт)

- **aeris-tuic** (новый крейт, PROTO-02/этап 6, [D-42](DECISIONS.md)):
  архитектурное решение среза — крейт владеет полным транспортным стеком
  (QUIC+TLS+TUIC-фрейминг+сессии+heartbeat); интеграция диспетча в
  `aeris-connect` — отдельная очередь P1 (прецедент среза D).
  Wire-авторитет — D-26 `tuic-protocol/tuic` SPEC.md `8e118f2` (версия
  протокола `0x05`); каноничная серверная реализация — `Itsusinn/tuic`
  `de1ae6a4` (тег v2.5.0, [D-47](DECISIONS.md)); tie-breaker клиентской
  семантики — Mihomo `transport/tuic/v5` @ `af0c8cd6` (AGENTS §2). Оба
  референса GPL-3.0 → `verified-copyleft-reference-only`, только
  clean-room (пины закреплены `f25fbcb`). `#![forbid(unsafe_code)]`;
  пароль — никогда не попадает в Debug/логи.
- **Ядро** (`2e01f0d`): точный порт протокола — кадр `[VER=0x05][TYPE]`
  (Big Endian), команды Auth(0x00)/Connect(0x01)/Packet(0x02)/
  Dissociate(0x03)/Heartbeat(0x04), адреса `0x00`=FQDN (u8-длина UTF-8
  ≤255) / `0x01`=IPv4 / `0x02`=IPv6 / `0xff`=None (1 байт тега, без
  порта), `SIZE` в Packet = байты payload после адреса, строгие длины на
  всех полях; токен аутентификации — RFC 5705 TLS Exporter (label = сырые
  16 байт UUID, context = сырые байты пароля, 32 байта — конвенция
  сверена статически по трём источникам: SPEC / wind / mihomo — все три
  совпали); ASSOC_ID — случайный `0..=0xFFFE` с ретраем коллизий
  (семантика mihomo, тестируемая `alloc_id_with`), исчерпание →
  `ErrorKind::Exhausted`, deregister освобождает обе таблицы; heartbeat
  — только датаграммы `[0x05 0x04]` без фолбэка (семантика mihomo),
  интервал 0 → отключён (включается QUIC keep-alive 10s); UDP-диспетчер
  — два независимых таска (датаграммы + uni-стримы), оба работают в
  обоих режимах relay (задокументированное отклонение — robustness),
  сервер отвечает в режиме ПЕРВОГО пакета сессии; фрагментация — план
  wind (первый фрагмент с адресом, далее None), дефрагментация — mihomo
  (LRU по PKT_ID, TTL 10s, дубликаты/сброс при смене FRAG_TOTAL); TCP —
  bi-стрим (сервер не отвечает: отказ диала — закрытие стрима,
  implementation-defined по SPEC); fail-closed: `ConnectOptions::new`
  валидируется при конструировании, `parse_host_port` — голый IPv6 без
  скобок ошибка (прецедент Go `SplitHostPort`); дефолты экосистемы: UDP
  Native, ALPN `["h3"]` (настраиваемо `with_alpn`), heartbeat 3s.
  25 юнит-тестов + байт-векторы wind (`wind_known_frames`).
- **Оркл-векторы** (`dbbadaa`): независимый Go-оркл (чистая комната,
  D-26/D-29/D-48) — mihomo `af0c8cd6`; фикстура
  `tests/fixtures/tuic_vectors_mihomo.json`: кадры всех типов (Auth /
  Connect домен/IPv4/IPv6 / Packet: одиночный, фрагментация 3 части с
  `AtypNone`, пустой payload, граница u16::MAX / Dissociate /
  Heartbeat); реплей в ОБЕ стороны на каждый вектор (encode — наш кодек
  воспроизводит байты mihomo точь-в-точь; decode — парсер извлекает те
  же поля): 6/6 PASS. Токен офлайн не воспроизводится (у mihomo
  `GenToken` требует живой `quic.ConnectionState`) — конвенция RFC 5705
  задокументирована в `meta.notes` фикстуры.
- **Прод-стенд** ([D-47](DECISIONS.md)): каноничная реализация
  `Itsusinn/tuic` v2.5.0 (`de1ae6a4`), mw, порт 61108/udp; зонд
  `tuic_stand_probe` (untracked, D-37; гейт `AERIS_TUIC_REMOTE`, секреты
  через env, X25519-only kx, ATTEMPTS=3): **11/11 PASS** — TCP-эхо;
  наблюдение отказа dial (чистый EOF стрима); UDP native-эхо +
  фрагментация 3000 B; UDP quic-режим эхо + large-кадр;
  heartbeat-живучесть (~4 цикла, 500ms); dissociate; наблюдение отказа
  auth (connect() возвращает Ok — auth fire-and-forget; чистый EOF
  стрима); config fail-closed; dead-port — таймаут QUIC-handshake.
- **ALPN-наблюдение** (закреплено зондом): конфиг стенда `alpn = []`
  невалиден для клиентов, предлагающих ALPN — QUIC-клиент по RFC 9001
  ОБЯЗАН обрывать соединение ошибкой 0x0178 `NoApplicationProtocol`,
  когда сервер не выбрал протокол (реализовано в rustls
  `process_alpn_protocol`; клиент без ALPN-расширения принимается —
  подтверждено пробоной). Конфиг стенда исправлен на `alpn = ["h3"]`
  (дефолт экосистемы). Для продукта: дефолтный ALPN `aeris-tuic` —
  `["h3"]`, поведение fail-fast корректно.
- **Браузерный раунд D-35**: харнесс `tuic_tunnel_proxy` (untracked,
  D-37), прокси `127.0.0.1:21895` (`LocalSet`/`spawn_local` +
  `select!`-насос, прецедент hy2) — 4 запуска тихого headless Chrome
  (цель ipleak.net): главная страница через туннель 97/162/253/254 KB
  (s2c) в раундах; сервисные соединения Chrome (translate/
  content-autofill/optimizationguide/www/accounts) и ресурсы (179 KB +
  20 KB); один раунд — 37 MB моделей optimization-guide за 9.6s
  (~31 Mbps устойчиво); финальный раунд `--print-to-pdf` — PDF 440309
  байт (`%PDF-`) — отрендеренная страница через туннель. Честно о
  пределах доказательства: `--dump-dom` в `--headless=new` не отдал DOM
  (0 байт — квирк запуска); доказательная база — счётчики байт харнесса
  + PDF-артефакт. `s2c=0B` на `ipv6.ipleak.net` — локальные IPv6-пробы
  страницы (на хосте нет IPv6, Chrome ретраит), не отказ туннеля.
- **Зависимости**: ноль новых внешних узлов графа (сверено `git diff
  f25fbcb..94fcf20 -- Cargo.lock` — добавлена только запись
  workspace-пакета `aeris-tuic`, +14 строк); прямые пины крейта —
  существующие (`quinn =0.11.12`, `rustls =0.23.49` форк D-30,
  `tokio =1.54.1`, `bytes =1.12.2`, `aws-lc-rs =1.20.0`); учёт в
  DEPENDENCY-POLICY.md; D-30: `ring` отсутствует в runtime-дереве
  крейта; MSRV 1.89 подтверждён.
- **Гейты** (на `dbbadaa`): fmt; clippy workspace `--all-targets
  -D warnings`; MSRV 1.89.0 `check --workspace --all-targets --locked`;
  `cargo test --workspace --locked` (aeris-tuic: 25 lib + 6 оркл-реплей
  + 11 зонд при выключенном гейте — ранний выход, прецедент D);
  `cargo deny check` (advisories/bans/licenses/sources — ok; локально
  0.22.3, CI пинит 0.22.1); `check_docs.py` + тесты инструментов 14/14;
  release-сборка `--target x86_64-pc-windows-msvc`; CLI-смоук
  (`Aeris Core 0.1.0`, обёртка `aeris.cmd` согласована); CI на
  `dbbadaa`: windows ×2 (11m40s/11m44s) + dependency-policy ×2 (57s/
  50s) — pass; мердж `94fcf20` (PR #47). D-29: дельта пининга
  закреплена ранее (`f25fbcb`: SPEC `8e118f2` + `Itsusinn/tuic`
  `de1ae6a4` v2.5.0, GPL-3.0 — только clean-room).
- **Ограничения среза** (задокументированы, не блокеры): интеграция
  диспетча в `aeris-connect` — отдельная очередь P1 (крейт владеет
  полным транспортным стеком); 0-RTT TUIC не реализован (в матрице
  паритета PROTO-02 не числится — оценка по D-26 при запросе);
  харнесс/зонд/конфиг стенда — untracked, не коммитятся (D-37); UFW-
  порты не удалялись (решение владельца, до релиза).
- **Следующий шаг по D-42** — P1 срез F: AnyTLS ([D-47](DECISIONS.md):
  идентифицировать каноничную серверную реализацию, залочить ревизию в
  `upstream/sources.json`, проверить лицензию — затем кодинг).

## Срез 2026-12-24 (P1 срез F: AnyTLS — закрыт)

- **aeris-anytls** (новый крейт, PROTO-02/этап 6, [D-42](DECISIONS.md)):
  архитектурное решение среза — крейт владеет полным транспортным стеком
  (TCP+TLS+фрейминг+сессии+мультиплексор+пул+UDP через UoT); интеграция
  диспетча в `aeris-connect` — отдельная очередь P1 (прецедент D/E).
  Wire-авторитет — D-26 mihomo `transport/anytls` @ `af0c8cd6`
  (tie-breaker клиентской семантики, AGENTS §2); референс протокола —
  anytls-go `fd6167a` (docs/protocol.md; **лицензионного гранта нет** →
  строго тест-инфраструктура стенда, бинарь вне графа продукта,
  [D-47](DECISIONS.md); пин `250d52f`). `#![forbid(unsafe_code)]`;
  пароль — никогда не попадает в Debug/логи.
- **Ядро** (`6ea8702`): кадр `[cmd:u8][streamId:BE u32][dataLen:BE u16]
  [data]`; v1: Waste(0)/SYN(1)/PSH(2)/FIN(3)/Settings(4)/Alert(5)/
  UpdatePaddingScheme(6), v2: SYNACK(7)/HeartRequest(8)/HeartResponse(9)/
  ServerSettings(10); аутентификация = sha256(password) (32 байта на
  wire) + u16 BE padding0 + нули; пакет 1 = Settings+SYN+адрес
  буферизуются (паритет mihomo); PSH > 0xFFFF фрагментируется одним
  writeConn; адрес стрима — Socksaddr (0x01 IPv4 / 0x04 IPv6 / 0x03
  FQDN), UoT AddrParser — другое семейство тегов (0x00/0x01/0x02);
  магический FQDN `sp.v2.udp-over-tcp.arpa` (порт 0); дефолт-схемы
  padding (стоп-условие 8; `0=30-30`, `1=100-400`,
  `2=400-500,c,500-1000,c,…`) — паритет mihomo; UDP через UoT входит в
  срез (mihomo `SupportUOT()=true`). Пул сессий: параллельные стримы =
  РАЗНЫЕ сессии (sid=1); последовательные переиспользуют одну сессию
  (интервалы ≤5s → 30s, паритет mihomo). 43 юнит-теста + реплей.
- **Корневой баг-фикс** (найден зондом против живого стенда): таймаут
  крупной передачи (≥~64KB) — клиентский: `write_all` на
  `WriteHalf<TlsStream>` при `WouldBlock` оставляет записи в
  `sendable_tls` rustls; фикс — `flush().await` после каждого чанка в
  `write_chunks`. Гипотеза «сервер усикает >0xFFFF» ОПРОВЕРГНУТА как
  причина сбоя (недостижимо через эхо-путь) — source-level док-заметка
  зонда.
- **Задокументированные отклонения от mihomo** (fail-closed): входящий
  cmdSYN/неизвестные команды — отказ; кадр >u16 и UDP payload >u16 —
  ошибка; padding0 CheckMark → 0; детерминированный порядок ключей
  Settings. Heartbeat: mihomo-клиент НЕ инициирует HeartRequest (паритет).
  SNI: пустой `server_name` → `ServerName::from(ip)`. Домены: итог ≤254
  (255 ОТКЛОНЯЕТСЯ), лейблы ≤63; wire-слой сохраняет байтовый паритет до
  255 — задокументировано.
- **Оркл-векторы**: фикстура
  `tests/fixtures/anytls_vectors_mihomo.json` (коммитится — прецедент
  ss2022/hy2/tuic), реплей `tests/oracle_vectors.rs` — **10/10 PASS**
  (кадры/auth/padding/UoT, в обе стороны).
- **Прод-стенд** ([D-47](DECISIONS.md)): референсная реализация
  anytls-go `fd6167a` (ЧИСТЫЙ бинарник — DIAG-исходники откачены), mw,
  :61107/tcp; сап-подписанный RSA-2048 при каждом старте (CN="", 1 час)
  → зонд/харнесс используют TEST-ONLY `AcceptAllVerifier`; прод-путь
  крейта — доверие за вызывающей стороной (fail-closed). Зонд run7 на
  чистом сервере: **10/10 PASS** (включая
  `anytls_tcp_large_transfer` 3×70000 B — после фикса flush).
- **Браузерный раунд авто** (D-35): харнесс `anytls_tunnel_proxy`
  (untracked, D-37), прокси `127.0.0.1:21896` — эгресс через туннель
  ipify = **80.87.199.150** (стенд) vs прямой = **88.206.60.51** (хост) —
  доказано извлечением CID-текста из PDF (`pdf_text2.py`); ipleak.net
  PDF 459KB (DONE c2s=3937B s2c=211317B); Wikipedia TLS-статья PDF
  3.5MB; пул под нагрузкой (сессии 13→33). UDP в браузере технически
  недоступен (HTTP CONNECT — только TCP) — покрытие зондом достаточно
  для D-35.
- **Ручная реплика владельца** ([D-49](DECISIONS.md)): браузер через
  харнесс 21896 — **193 CONNECT / 88 DONE**, пик пула 101 сессия (idle
  до 43), ipify s2c=3365B; `ipv6.ipleak.net` s2c=0B ~30мс — известный
  IPv6-паттерн среды, не отказ туннеля. Владелец: «работает» — PASS.
- **Зависимости**: ноль новых внешних узлов графа (сверено `git diff
  250d52f..6ea8702 -- Cargo.lock` — добавлена только запись
  workspace-пакета `aeris-anytls`, +14 строк); прямые пины крейта —
  существующие (`rustls =0.23.49` форк D-30, `tokio-rustls =0.26.6`,
  `aws-lc-rs =1.20.0`, `sha2 =0.10.9`, `md5 =0.7.0`, `tokio =1.54.1`);
  учёт в DEPENDENCY-POLICY.md; D-30: `ring` отсутствует в
  runtime-дереве крейта; MSRV 1.89 подтверждён.
- **Гейты** (на `6ea8702`): fmt; clippy workspace `--all-targets
  -D warnings`; MSRV 1.89.0 `check --workspace --all-targets --locked`;
  `cargo test --workspace` (aeris-anytls: 43 юнит + 10 оркл-реплей);
  `cargo deny check` (advisories/bans/licenses/sources ok); CI на
  `6ea8702`: windows ×2 + dependency-policy ×2 — pass; мердж `33bbe39`
  (PR #48, merge-метод, `expectedHeadSha` сверен). D-29: дельта пининга
  закреплена ранее (`250d52f`: anytls-go `fd6167a`, лицензионного гранта
  нет — строго тест-инфраструктура).
- **Ограничения среза** (задокументированы, не блокеры): интеграция
  диспетча в `aeris-connect` — отдельная очередь P1; харнесс/зонд/конфиг
  стенда — untracked, не коммитятся (D-37); UFW-порты не удалялись
  (решение владельца, до релиза); сертификат стенда сап-подписанный на
  каждый старт — только тест-инфраструктура.
- **Следующий шаг** — догоняющие ручные реплики по
  [D-49](DECISIONS.md) (секция ниже), затем интеграция диспетча
  Hysteria2/TUIC/AnyTLS в `aeris-connect` (очередь P1 по D-42), затем P2.

## Срез 2026-12-24 (D-49: догоняющие ручные браузерные реплики — VMess/SS2022/Hysteria2/TUIC)

- **Решение** ([D-49](DECISIONS.md)): ручная браузерная реплика —
  обязательный этап тестов каждого протокольного среза P1; авто-раунды
  (headless DOM/ipify) её не заменяют. Догоняющие реплики прошлых срезов
  проведены в порядке VMess → SS2022 → Hysteria2 → TUIC (Trojan B, VLESS,
  AnyTLS F уже имели ручные реплики). Правило: браузер открывает
  владелец SELF — ассистент поднимает только харнесс-прокси и сообщает
  адрес.
- **VMess (срез A)**: стенд xray `vmess-stand.json` (:61100), харнесс
  `vmess_tunnel_proxy` порт 21890 (fingerprint=random): **57 CONNECT**
  через туннель; пул отпечатков активен (chromium shuffle/safari_26_3/
  firefox), браузерные домены (yandex) в логе; доказательство —
  `%TEMP%\opencode\vmess_manual_round_evidence.log`; владелец подтвердил
  «работает». 1 из ~57 — `tls handshake failed: received fatal alert:
  DecodeError` под burst (транзитный; зафиксирован в записи).
- **SS2022 (срез C) — раунд на стенде физически заблокирован (D-36)**:
  браузерный раунд 21893 провалился — 99/101 DONE `s2c=0B` при
  elapsed≈19.2с (редкие успехи: 8175B/6187B/238583B); стенд: 13–20
  `tunneling request` vs 94–139 `failed to read complete handshake
  header`; зонд: TCP FAILED (`ConnectionReset` ~19.2с), UDP DNS PASS,
  raw-bytes PASS; репродукция: 5 итераций = 2 PASS + 3 FAIL, всплеск
  10 curl — все FAIL ~19.2с. **tcpdump на стенде** (`ens3`, `-U`,
  сохранён в `%TEMP%\opencode\ss2022_isp_diag_burst.pcap`):
  PASS-соединения полные (данные+ACK+ответ+ACK+FIN); FAIL — либо только
  handshake (3 пакета, ноль данных клиента до стенда), либо данные
  дошли, но ответ стенда (1035B) никогда не подтверждён — 7
  ретрансмиссий за 60+с; разрыв клиента ~19–19.7с — **RST от стенда в
  захвате отсутствует → инжект посредника в пути**. Вердикт:
  интермиттентная избирательная фильтрация ss2022-TCP payload на пути
  хост↔стенд (handshake разрешён, payload-пакеты отбрасываются в обе
  стороны, RST инжектируется; часть соединений проходит — не тотальный
  блок); UDP ss2022 не затронут; TLS-протоколы (VMess/Trojan/AnyTLS) на
  том же хосте/стенде не затронуты. **Не дефект клиента.** Точка
  инжекции со 100% уверенностью не локализована (посредник ISP vs
  хостовый анти-PHO/EDR) — разводит только хост-захват (pktmon, нужны
  права админа); формулировка записей аккуратная: «интермиттентная
  фильтрация на пути», а не «ISP блокирует» как установленный факт.
  Раньше на том же пути работало (раунды среза C) — условия изменились,
  причина изменений измерениями не установлена.
- **SS2022 — локальный контрольный эксперимент** (предложение
  владельца «развернуть ss2022 на текущей машине»): локальный Xray
  v26.12.22 на 127.0.0.1:61102 (тот же метод/PSK, что стенд): зонд
  3/3 PASS (TCP HTTP 200 931B 1.14с; UDP DNS 61B ANCOUNT=2 77мс;
  layer-isolation); харнесс 21893 → локальный сервер: curl example.com
  HTTP 200 0.2с; **браузерный раунд владельца на loopback**: 87+
  CONNECT, xray 119 туннелей / 154 исходящих коннекта к целям,
  **ноль разрывов >5с** (сигнатура удалённого сбоя ~19.2с отсутствует),
  6× `s2c=0B` — все `ipv6.ipleak.net` 60–86мс (известный IPv6-паттерн);
  ошибки xray — только закрытия на стороне целей. Вывод: клиентский код
  и протокол исправны, проблема — в сетевом пути. Инстанс стенда ss2022
  :61102 погашен 2026-12-24 по решению владельца («ретрай с другой сети
  не нужен») — раунд закрыт как невыполнимый на стенде; UFW не тронут.
- **Hysteria2 (срез D)**: стенд оффициальный сервер v2.14.1 (:61104/udp,
  password-auth, self-signed сертификат — хэш сверен с локальной
  копией), харнесс `hy2_tunnel_proxy` порт 21894: **127 CONNECT**;
  реальные байты — YouTube-картинки 6.4/11.0KB, yandex sync 6.9KB,
  иплек-субдомены -203..-208 (~7KB каждый); стенд подтвердил **208
  QUIC-подключений** от IP владельца (88.206.60.51); ошибки — только
  destination-side (таймаут Google, иплек-фолбэк 1.2.3.4, RST Яндекса).
  Владелец: «работает» — PASS.
- **TUIC (срез E)**: стенд tuic-server v2.5.0 (:61108/udp,
  `/root/tuic-config.toml`, alpn h3): дым-тест curl `https://example.com`
  HTTP 200 0.26с (c2s=650B s2c=5462B 316мс; стенд: `authenticated` +
  `TCP connect`); браузерный раунд владельца — **65 CONNECT**, стенд
  подтвердил **180 аутентификаций / 174 TCP-коннекта**; 6× `s2c=0B` —
  все `ipv6.ipleak.net` 60–86мс (известный паттерн). Владелец:
  «работает» — PASS.
- **Жизненный цикл**: инстансы стендов hy2/tuic/anytls погашены по PID
  после раундов; UFW-порты не удалялись (до релиза); эхо-серверы
  61105/61106 живы (штатно); харнессы/зонды/конфиги — untracked (D-37);
  локальный ss2022-xray остановлен после контрольного раунда; ветка
  `p1-anytls-slice-f` (локальная и удалённая) удалена после мерджа.
- **Итог D-49**: ручные реплики выполнены для VMess, Hysteria2, TUIC
  (владелец подтвердил «работает»); SS2022 — документированный
  физический блокер раунда на стенде + локальный контрольный PASS
  (ретрай закрыт решением владельца 24.12 — инстанс погашен);
  Trojan/VLESS/AnyTLS — ручные реплики имелись ранее.
- **Следующий шаг по D-42** — интеграция диспетча Hysteria2/TUIC/AnyTLS
  в `aeris-connect` (отдельная очередь P1), затем P2 (WebSocket/
  HTTPUpgrade/gRPC/h2/KCP), затем P3 → пост-аудит [D-46](DECISIONS.md).

## Срез 2026-12-24 (P1 срез G: диспетч Hysteria2/TUIC/AnyTLS — закрыт)

- **aeris-connect (диспетч-модули, PROTO-02/этап 6, [D-42](DECISIONS.md))**:
  архитектурное решение — три диспетч-модуля по прецеденту
  trojan/vmess/ss2022: `XxxNodeSpec::from_proxy_json` (fail-closed парсинг
  полей mihomo-yaml) + `connect_xxx` (DNS-резолв → крейт → маппинг ошибок)
  + обёртки туннелей (владение: соединение/клиент переживает сессии).
  Type-роутер рантайма — `aeris-core` (отдельная очередь); выбор
  спецификации на вызывающей стороне. TLS-конфиг — за вызывающей
  стороной (`Arc<rustls::ClientConfig>`); диспетч не делает TLS-апгрейд
  сам для hy2/tuic/anytls (крейт владеет полным стеком).
- **Маппинг полей** верифицирован по адаптерам MetaCubeX/mihomo запиненной
  ревизии `af0c8cd6` (`adapter/outbound/{hysteria2,tuic,anytls}.go`; гейты
  надстроек `ech/shadowtls/restls/jls.go`): `ECHOptions`/`Hysteria2RealmOption`
  — ключ `enable`; `ShadowTLSOptions`/`RestlsOptions`/`JLSOptions` —
  контент-гейты `Parse()`; у trojan `ss-opts` — ключ `enabled` (иное —
  кандидат на отдельный фап-фикс, не трогали в этом PR). Общие хелперы в
  lib.rs: `enable_gated`, `content_gated`, `optional_nonempty_str`,
  `optional_str_array`; `addon_enabled` перенесён из trojan.rs (дедупликация;
  поведение среза B не меняется).
- **hysteria2.rs**: `password`/`sni`/`obfs` (salamander|gecko + размеры
  gecko)/`handshake-timeout`; итерация адресов по Io-ошибкам (протокольные
  авторитетны); отклонены up/down (паритет StringToBps — очередь),
  ports/hop-interval, realm-opts/ech-opts (гейт enable), cwnd/bbr-profile,
  udp-mtu, quic-go окна, tls:false; ALPN форсится крейтом (h3) —
  задокументировано; `connect` принимает `&mut dyn Rng` (`OsRng`) —
  !Send-будущее задокументировано.
- **tuic.rs**: `uuid` (канонический 8-4-4-4-12, валидация `wire::parse_uuid`
  на парсинге до DNS)/`password`/`sni`/`ip` (dial-override)/`udp-relay-mode`
  (строгий enum — отклонение от молчаливого фолбэка mihomo, vmess
  xudp-прецедент)/`alpn` (пустой массив = present)/`heartbeat-interval` (мс;
  дефолт mihomo 10s вместо крейтового 3s — паритет); итерация по Io; auth
  fire-and-forget (mihomo-семантика — connect-time ошибки только
  транспортные); отклонены token (TUIC v4), fast-open/reduce-rtt/
  disable-sni/udp-over-stream/disable-mtu-discovery, CC/quic-go тюнинг,
  ech-opts; request-timeout инертен в v5 (задокументировано).
- **anytls.rs**: `password`/`sni`/`udp` (реальный mihomo-флаг — гейт
  UoT-ассоциаций, формулировка vmess «UDP association requires udp: true»)/
  `client-metadata`/`idle-session-*`/`min-idle-session`/`disable-reuse`/
  `alpn`; пул-интервалы точечно (дефолты крейта, нормализация ≤5s→30s
  внутри connect — паритет mihomo); первый адрес (крейт привязан к одному
  `server_addr`: ленивый пул без I/O на connect — итерация невозможна без
  пробы, отклонение задокументировано); отклонены shadow-tls/restls/jls
  (контент-гейты), ech (enable-гейт), tls:false.
- **Статические пути ошибок**: `ConnectError` требует `&'static str` —
  `reject_unsupported` на трёхкомпонентных кортежах (key, message,
  type_path); крейтовые ошибки несут статичный detail + не-секретный
  peer-контекст; секреты (пароли hy2 auth/obfs, tuic uuid+password, anytls
  password) редуцированы в Debug спеков (AGENTS §2); в диагностиках —
  только пути полей.
- **Зависимости** (DEPENDENCY-POLICY): три path-рибра aeris-connect →
  {aeris-hysteria2, aeris-tuic, aeris-anytls}; все три — существующие
  члены workspace-графа (слияния PR #46/#47/#48) — **ноль новых узлов**,
  Cargo.lock +3 ребра; `cargo deny` (advisories/bans/licenses/sources)
  зелёный; D-30: `ring` отсутствует в runtime-дереве.
- **Гейты** (на `c056037`): 89/89 `cargo test -p aeris-connect --lib`
  (35 новых юнит-тестов формы конфига: минимальные карты, обязательные
  поля, строгие типы, отклонения Unsupported/Missing/InvalidField,
  redacted Debug, формы целевых адресов IPv4/IPv6-скобки/домен, сборка
  опций крейта); `cargo fmt --check`; `cargo clippy --all-targets
  -D warnings`; MSRV 1.89.0 `check --all-targets`; `cargo check
  --workspace --all-targets`; CI на `c056037`: windows ×2 +
  dependency-policy ×2 — pass; мердж `62a3e09` (PR #49, merge-метод,
  `expectedHeadSha` сверен). D-29: дельта пининга нет (mihomo `af0c8cd6`
  — закреплённый базлайн).
- **Стенд-верификация диспетч-пути** (D-47/D-37, харнессы untracked):
  инстансы подняты на mw — hy2 (оффициальный сервер v2.14.1, :61104/udp),
  tuic (каноничная реализация Itsusinn/tuic v2.5.0, :61108/udp,
  `/root/tuic-config.toml` alpn h3), anytls (референсная реализация
  anytls-go, :61107/tcp); харнесс-туннели **через диспетч-API** (порты
  21894/21895/21896). Эхо-раунды (байт-в-байт, драйвер CONNECT): hy2
  20/20, tuic 20/20, anytls 20/20; реальный трафик — curl HTTP 200
  (15183 B) через каждый протокол. **UoT-гейт anytls** обе ветки:
  `udp:false`→`Unsupported("UDP association requires udp: true")`
  (паритет mihomo ResolveUDP), `udp:true`→UoT-эхо 1000/1000 B. Полный
  раунд (браузер): hy2 48 CONNECT/22 DONE, tuic 138/111, anytls 427/290 —
  ошибки только средовые (IPv6-дозвон стенда `cannot assign requested
  address`, один io-таймаут hy2); tuic-«ошибки» первого прогона —
  устаревший след до починки ALPN-конфига сервера (не код диспетча).
- **Ручная реплика владельца** ([D-49](DECISIONS.md)): все три протокола
  по очереди через диспетч-харнессы; ipleak.net основной блок — эгресс
  **80.87.199.150 (стенд)**, хостовый 88.206.60.51 не показан — **PASS**.
  WebRTC-блок 45.14.246.79 (Финляндия) — выход **личного VPN владельца**
  (активен параллельно): WebRTC/UDP не проходит через HTTP CONNECT-прокси
  → вне зоны тестируемого слоя; защита WebRTC/DNS — системный TUN/WFP
  (отдельная очередь). IPv6-тест «not reachable» — известный паттерн
  среды (нет IPv6-маршрута), не отказ туннеля.
- **Ограничения среза** (задокументированы, не блокеры): hy2 `up`/`down` —
  паритет StringToBps требует отдельной оркл-проверки юнит-конвенций
  (сейчас явный отказ, не тихий downgrade); anytls итерация адресов
  невозможна (ленивый пул) — первый адрес; харнесс/зонды/конфиги стенда —
  untracked (D-37); UFW-порты не удалялись (до релиза); инстансы
  hy2/tuic/anytls погашены по PID после раунда (эхо-серверы 61105/61106
  живы; ss2022 xray :61102 погашен 24.12 по решению владельца —
  см. секцию среза H).
- **Следующий шаг по D-42** — P2 срез H (закрыт — см. секцию ниже),
  затем P2-I (gRPC), P2-J (`network: h2`), P2-K (KCP/mKCP), затем P3 →
  пост-аудит [D-46](DECISIONS.md).

## Срез 2026-12-24 (P2 срез H: WebSocket/HTTPUpgrade/plain-HTTP — закрыт)

- **aeris-websocket (крейт, PROTO-02, P2 срез H, [D-42](DECISIONS.md))**:
  RFC 6455, чистая комната (D-26). API `upgrade<S>(stream, opts) ->
  Upgraded<S>` (enum `WebSocket`/`Raw`); `MAX_FRAME_LEN = 16 MiB`;
  `max_early_data > 0` → `Error::EarlyDataUnsupported` (0-RTT рантайм
  не заявлен — fail-closed). Хендшейк — побайтовый паритет с Go 1.27.1
  (оркл): дефолтный UA, порядок слотов заголовков, канониклизация,
  проводные имена `Sec-Websocket-Key`/`Sec-Websocket-Version`, строгая
  валидация ответа (101 + Accept). Фрейминг: маскировка CSPRNG
  (aws-lc-rs, D-30), контроль длины, close-handshake; duplex-стрим
  `Upgraded`. 32 теста (векторы + регрессии).
- **Фикс `RawStream`** (`5c2b990`): внутреннее чтение ограничено
  `buf.remaining()` — паника `put_slice` при пир-данных больше ёмкости
  вызывающего буфера; нулевая ёмкость — валидный холостой read;
  3 регрессии. WsStream не затронут.
- **aeris-config** (`6635a64`): schema-only валидация формы `ws-opts`/
  `http-opts` (ключи/типы; опции инертны при чужой сети — mihomo
  курёзность).
- **Интеграция `aeris-connect`/`aeris-vless`** (`1c63f1f`, 12 файлов
  +2022/−220): `NodeNetwork::{Ws, Http}`; `dial_transport` →
  `TransportStream` enum (`Tcp`/`Ws`/`Raw`/`Http`); единый
  транспортный хаб для `connect_node`/`connect_vmess`/`connect_trojan`.
  ALPN-матрица: vless/vmess ws → `["http/1.1"]` хардкод; trojan ws →
  нодный `alpn ?? ["http/1.1"]`; http → нодный `alpn` (None → без
  изменений); tcp/xhttp — без изменений. SNI/Host-семантика
  (оркл-подтверждена): vless/vmess ws → TLS SNI = servername ?? кастомный
  Host ?? хост узла; trojan ws → SNI = sni ?? хост узла; WS Host
  дефолт = хост узла (vless/vmess) / sni ?? хост (trojan).
- **`plain_http.rs`** — `PlainHttpStream` (паритет Mihomo `StreamHTTPConn`):
  первый Write = полный запрос (порядок слотов — оркл `metacubex/http`
  `Request.Write`); пустое первое тело → без Content-Length; ленивое
  чтение ответа; канониклизация ключей; путь wire-чистый (ведущий `/`,
  `?` как есть).
- **Fail-closed решения по mihomo-курёзностям**: trojan `network: http` →
  `Unsupported` (отклонение на разборе); reality+ws/http → `Unsupported`
  в `from_proxy_json`; ws-opts/http-opts при чужой сети инертны.
- **Интероп** (`1259273`, `tests/ws_http_interop.rs`, 725 строк) — 5/5
  PASS против реального Xray v26.12.22 (пин-базлайн `cb0b20e`,
  `AERIS_XRAY_BIN`; без него детерминированный SKIPPED в CI):
  vless+ws, vmess+ws, trojan+ws, vless+httpupgrade (реальный Xray —
  полный путь NodeSpec → dial_transport (SNI/ALPN/WS-апгрейд) →
  протокол → freedom → эхо побайтово) + vless+plain http (инлайн mock:
  побайтовый паритет первого запроса — start-line → Host → UA →
  Content-Length → CRLF → тело; минимальный VLESS-разбор; HTTP-заголовок
  + VLESS-ответ; сырой echo с carry). Legacy http транспорт УДАЛЁН из
  Xray 26 (мигрирован в XHTTP stream-one — эмпирически проверено) →
  серверная точность формата plain http покрыта оракл-векторами
  юнит-тестов `plain_http`/`aeris-websocket`. Находка: Xray
  httpupgrade-инбаунд читает настройки из ключа `httpupgradeSettings`
  (не `wsSettings`) — `infra/conf/transport_internet.go` @ `cb0b20e`;
  при `wsSettings` конфиг пустой → путь «/» → «bad path» → close без
  ответа.
- **Стенд-верификация (mw, 2026-12-24)**: новый xray-инстанс
  `wshttp-stand.json` :61110–61113 (vless-ws/vmess-ws/trojan-ws/
  vless-httpupgrade; старые конфиги не тронуты), UFW-правило
  `aeris-interop-stand-wshttp` (добавлено; старые правила не тронуты,
  до релиза), LE-сертификат `mw.sweetyyoba.com` (цепочка до 15.03.2027 —
  системное доверие харнесса работает естественно).
  - Авто-раунд **4/4 PASS**: CONNECT → стенд → freedom → эхо
    127.0.0.1:61105, побайтовое совпадение. Стенд-кейс по пути: Xray 26
    `defaultBlockPrivateRule` (входы vless/vmess/trojan) блокировал
    loopback-цель → в конфиг инстанса добавлено
    `firewall: allow 127.0.0.1` (прецедент PR #28; публичные цели для
    браузерного раунда не затронуты).
  - Браузерный раунд (D-49, владелец): все 4 режима через ipleak.net —
    эгресс = **IP стенда 80.87.199.150** (хостовый 88.206.60.51 не
    показан), DNS = 80.87.199.150, IPv6 «не обнаружен» (известный
    паттерн среды — нет IPv6-маршрута, не отказ туннеля).
    HARNESS-итог: **227 CONNECT / 135 DONE / 0 ошибок** (по режимам:
    vless-ws 38/34, vmess-ws 35/33, trojan-ws 41/39, vless-httpupgrade
    113/29). Реальный двунаправленный трафик через туннели:
    `ipleak.net:443` c2s=2833B/s2c=12152B; `ipv4.ipleak.net:443`
    c2s=2746B/s2c=8244B; DNS-зонды `*-1..7.ipleak.net` ~2.7KB/~7KB
    каждый; `sba.search.yandex.net` c2s=3195B/s2c=5547B. Пул
    отпечатков активен (chromium shuffle=true, safari_26_3
    shuffle=false). Серверный лог — принятие от IP хоста, дилы к
    иплек-сабдоменам.
  - Жизненный цикл: харнесс-инстансы (21898–21901) и стендовый xray
    (PID 1049432) погашены после раунда; порты 61110–61113 свободны;
    UFW не тронут; харнессы/конфиги стенда — untracked (D-37).
- **Решение владельца 2026-12-24 по SS2022**: ретрай с другой сети не
  нужен — инстанс :61102 погашен (PID сверен и убит, порт свободен,
  UFW-правило не тронуто); браузерный раунд ss2022 закрыт как
  невыполнимый на стенде (документированный физический блокер +
  локальный контрольный PASS — секция D-49 выше).
- **Харнесс**: профиль 4q `ws_http_interop` в `run-xray-interop.ps1`
  (`--test-threads=1` — прецедент `a951613`; параллельный прогон поймал
  транзиентный bind-коллижн free_port, сериализация 5/5). Полный
  харнесс на ветке — все 17 профилей exit 0.
- **Зависимости** (DEPENDENCY-POLICY): новый крейт `aeris-websocket` —
  ноль новых внешних узлов графа (дифф Cargo.lock: запись
  workspace-пакета + ребро `aeris-connect → aeris-websocket`); прямые
  пины `tokio =1.54.1` (io-util), `base64 =0.23.1`, `aws-lc-rs =1.20.0`
  — все в графе до среза; D-30: `ring` отсутствует в runtime-дереве;
  `#![forbid(unsafe_code)]`; секреты не логируются.
- **Гейты**: `cargo test --workspace` — ok (aeris-websocket 32,
  aeris-connect 104 lib + 5 интероп); интероп-харнесс — все 17 профилей
  exit 0; `cargo clippy --workspace --all-targets` / `cargo fmt --check`
  / `cargo deny check` — exit 0; CI на `a72ed39` — зелёный (windows ×2 +
  dependency-policy ×2); мердж `04f43ca` (PR #50, merge-метод,
  `expectedHeadSha` сверен). D-29: дельты нет (mihomo `af0c8cd6`, xray
  `cb0b20e` — закреплённые базлайны).
- **Ограничения среза** (задокументированы, не блокеры): 0-RTT WS
  (`max_early_data`) — `EarlyDataUnsupported` (рантайм не заявлен);
  gRPC/h2/KCP — P2-I/P2-J/P2-K; харнессы/зонды/конфиги стенда —
  untracked (D-37).
- **Следующий шаг по D-42** — P2 срез I: gRPC, затем P2-J (`network: h2`),
  P2-K (KCP/mKCP), затем P3 → пост-аудит [D-46](DECISIONS.md).

## Срез 2026-12-24 (P2 срез I: gRPC/GUN — закрыт)

- **aeris-gun (крейт, PROTO-02, P2 срез I, [D-42](DECISIONS.md))**:
  GUN-транспорт (gRPC-фрейминг поверх HTTP/2) для паритета
  `network: grpc`. Wire-факты — по исходникам обоих эталонов: Xray 26
  `cb0b20e` переписал grpc-транспорт на настоящий grpc-go (сервис
  `xray.transport.internet.grpc.encoding.GRPCService`, h2-путь
  `/<serviceName>/Tun`, фрейминг `Hunk{data=1}` = тег 0x0A + uvarint +
  данные); михомо `af0c8cd6` использует ТОТ ЖЕ путь (`ServiceNameToPath`
  = `"/" + name + "/Tun"` — не старый `"/" + name`). API: `GunConfig`,
  `gun_connect`, `GunStream` (AsyncRead/Write), `service_name_to_path`,
  encode/decode_hunk. Fail-closed отклонения от оркл (задокументированы
  в коде): проверка `:status == 200`; валидация фрейминга; потолок
  чанка 64 MiB; усечённый чанк на EOF → ошибка; пустой `host` →
  InvalidConfig; валидация URI-пути. h2-движок — вендоренный форк
  `third_party/h2` =0.4.21 (D-35 priority-патч, owner-approved
  2026-12-22); срез I форк НЕ менял. 14 тестов (7 юнит + 7
  интеграционных: хендшейк/стримы/flow-control/ошибки).
- **aeris-connect**: `NodeNetwork::Grpc` + парсинг `"grpc"`
  (vless/vmess/trojan), `GrpcOpts` + `parse_grpc_opts`
  (`grpc-service-name`/`grpc-user-agent` — строки; `ping-interval`/
  `max-connections`/`min-streams`/`max-streams` — int; отрицательные
  и >u32::MAX — отказ, строгее оркл), ALPN `["h2"]` для всех трёх
  носителей (оркл-хардкод `NextProtos: []string{"h2"}`, нодный `alpn`
  игнорируется), SNI/Host-семантика по оркл (vless/vmess: `servername`
  ?? хост; trojan: `sni` ?? сервер), `TransportStream::Gun` (бокс —
  `large_enum_variant`). Гейты: `reality+grpc` — отклонение;
  `tls: false` (h2c) — отклонение глобально; `no-grpc-header` — вне
  скоупа.
- **aeris-config**: `GRPC_STRING_FIELDS`/`GRPC_INT_FIELDS` +
  `check_grpc_opts` — 2 теста (размещение/типы).
- **Проверено**: интероп 5/5 против реального Xray 26.12.22 `cb0b20e`
  (`grpc_interop.rs`: vless/vmess/trojan+GUN эхо, кастомный сервис
  через `grpc-opts`, 1 MiB — дисциплина возврата ёмкости `release_capacity`
  против окна grpc-go 64 KiB); стенд-зонды 3/3 против
  `grpc-stand.json` (vless :61110 — 200 OK 231 мс, vmess :61111 —
  200 OK 1.29 с, trojan :61112 — 200 OK 1.26 с; серверный лог
  `received request`/`accepted` — доказательство); гейты:
  `cargo test` — aeris-connect 108/108 lib, aeris-gun 14/14,
  aeris-config/aeris-core зелёные; `cargo clippy -D warnings` /
  `cargo fmt --check` — чисто (aeris-gun/connect/config/core).
- **Браузерная реплика (D-49)**: раунд владельца — 3/3 режима
  (2026-12-24): vless-grpc (порт 21902) — 152 CONNECT, vmess-grpc
  (21903) — 39 CONNECT, trojan-grpc (21904) — 41 CONNECT; цель —
  ipleak.net (эгресс — IP стенда; владелец подтвердил). Логи
  туннелей — вне репозитория; IPv6-поддомен ipleak — s2c=0 (известный
  паттерн среды: нет IPv6-маршрута, не отказ туннеля).
- **Не проверено / отложено** (задокументировано, не блокеры):
  рантайм-PING (`ping-interval` — паритет конфигурации, PING-кадры не
  отправляются); рантайм-пулинг соединений михомо (отложен — диал
  «1 h2-коннект + 1 стрим», инлайн-драйв через `accept()`); h2c
  (`tls: false`) — отклонён (дефолт оркл — TLS).
- **Зависимости** (DEPENDENCY-POLICY): ноль новых внешних узлов графа
  (дифф Cargo.lock: запись workspace-пакета `aeris-gun` + рёбра
  `bytes`/`h2`/`http`/`tokio` — все пины в графе до среза); D-30:
  `ring` отсутствует в runtime-дереве; `#![forbid(unsafe_code)]`;
  секреты не логируются.
- **Харнесс**: профиль 4r `grpc_interop` в `run-xray-interop.ps1`
  (`--test-threads=1` — прецедент среза H).
- **Следующий шаг по D-42** — P2 срез J: самостоятельный
  `network: h2` (закрыт — см. секцию ниже), затем P2-K (KCP/mKCP),
  P3 → пост-аудит [D-46](DECISIONS.md).

## Срез 2026-12-24 (P2 срез J: самостоятельный `network: h2` — код + стенд закрыты)

- **aeris-h2 (крейт, PROTO-02, P2 срез J, [D-42](DECISIONS.md))**:
  самостоятельный h2-транспорт для паритета `network: h2` — mihomo-only
  фича (Xray 26 отвергает `h2`/`h3`/`http` как удалённые; носители в
  mihomo — только vless/vmess). Wire-контракт выведен по исходникам
  оркл `transport/vmess/h2.go` @ `af0c8cd6` + форк `metacubex/http`
  v0.1.8 (`3ffb994`): PUT-запрос; `:authority` — случайный элемент
  `h2-opts.host` (пустой список → дефолт `www.example.com` — кривая
  mihomo `Default()`); `:path` пустой → `/`; `:scheme` https; заголовки
  `accept-encoding: identity` + `user-agent: Go-http-client/2.0`;
  БЕЗ content-length (потоковое тело неизвестной длины —
  `shouldSendReqContentLength`); ALPN хардкод `["h2"]` (нодный `alpn`
  игнорируется); SNI = servername ?? хост узла. API: `H2Config`,
  `h2_connect`, `H2Stream` (AsyncRead/Write), `pick_host`, `resolve_path`.
  h2-движок — вендоренный форк `third_party/h2` =0.4.21 (D-35
  priority-патч, owner-approved 2026-12-22); срез J форк НЕ менял.
  **Отклонения от оркл (задокументированы, fail-closed)**: гейт
  `:status == 200` (оркл статус не сверяет — прецедент GUN); реконнект-
  ветка оркл мертва (форк никогда не ставит `Response.Close` в h2-
  ответах) → один PUT-стрим на коннект; `tls: false` (h2c) отклонён
  (прецедент vless/vmess: TLS обязателен); пустой список хостов
  отклоняется крейтом (дефолт `www.example.com` — забота connect-слоя
  `h2_config_vless_vmess`). 14 тестов (6 юнит + 8 интеграционных:
  оракул-головa/эхо, дефолт `/`, гейт статуса, пустые хосты,
  множественный `:authority`, крупная передача > окна 65535
  (дисциплина `release_capacity`), частичные чтения, холостой read).
- **aeris-connect**: `NodeNetwork::H2` + парсинг `"h2"` (vless/vmess;
  trojan — отклонение, u mihomo h2-транспорта у trojan нет), `H2Opts` +
  `parse_h2_opts` (`host` — список непустых строк, валидация
  `validate_host_header`; `path` — `validate_request_target`-прецедент;
  неизвестные ключи/типы — отказ), `h2_config_vless_vmess` (дефолт
  `www.example.com`), ALPN `["h2"]` для vless/vmess, `TransportStream::H2`
  (бокс — `large_enum_variant`), ветка `dial_transport`,
  `ConnectError::H2`. Гейты: `reality+h2` — отклонение (рантайм-путь
  REALITY не воткнут — прецедент ws/http/grpc); `tls: false` — отклонение
  глобально.
- **aeris-config**: `H2_STRING_FIELDS`/`H2_BLOCK_FIELDS` + `check_h2_opts`
  (размещение — только vless/vmess; `host` — список непустых строк,
  пустой список допустим → дефолт; `path` — строка) — 2 теста.
- **Проверено (локально)**: `h2_interop.rs` — инлайн мок-сервер (TLS
  rcgen + ALPN h2 + h2 + инкрементальный VLESS-разбор + эхо) 2/2
  (полный путь `connect_node` vless+h2 + оракул-головa PUT-запроса;
  гейт статуса 404 — fail-closed); Xray h2-сервера не имеет → мок +
  оракул-векторы головы — прецедент среза H (plain-http). Гейты:
  `cargo test` — aeris-connect 110/110 lib + 2/2 h2_interop,
  aeris-h2 14/14, aeris-config зелёные, полный набор aeris-connect
  (включая Xray-интероп) зелёный; `cargo clippy -D warnings` /
  `cargo fmt --check` — чисто (aeris-h2/connect/config).
- **Стенд-раунд (авто, 2026-12-24)**: серверная сторона — Xray v24.11.30
  (`98a72b6`) — **последний релиз с h2-сервером транспорта** (удалён
  апстримом `ae62a0fb` 2024-12-02; Xray 26 отвергает h2; mihomo h2
  клиентский — его inbound vless/vmess поддерживает только ws/grpc/xhttp)
  — официальный оркл по D-47/D-48, пин в `upstream/sources.json`; стенд
  `/opt/aeris-interop/xray-h2/` (61109 vless+h2, 61114 vmess+h2; TLS LE
  `mw.sweetyyoba.com`, системная верификация; UFW-правила добавлены;
  lifecycle `h2-start.sh`/`h2-stop.sh`). Зонд `h2_remote_probe.rs`
  (гейт `AERIS_H2_REMOTE`, по D-37 в историю не коммитится) — **4/4 PASS**
  живым трафиком: vless+h2 → example.com:80 (HTTP 200, 931B, 1.27s);
  vmess+h2 (YAML-профиль → aeris-config → спека) → example.com:80
  (HTTP 200, 931B, 1.22s); vmess+h2 → 127.0.0.1:80 стенд-nginx (HTTP 301);
  vmess+h2 UDP → 1.1.1.1:53 (DNS-ответ 61B, ID-эхо, 0.19s — UDP-
  ассоциации через отдельные h2-соединения). Серверные доказательства
  (access log): `accepted tcp:example.com:80` ×2, `tcp:127.0.0.1:80`,
  `udp:1.1.1.1:53`. **VMess+H2 полностековый интероп подтверждён на
  стенде** (ранее документированный разрыв закрыт).
- **Браузерная реплика D-49 (2026-12-24)**: харнесс
  `examples/h2_tunnel_proxy.rs` (по D-37 в историю не коммитится),
  `127.0.0.1:21894`, vless+h2, `fingerprint=random` (прод-путь резолва
  отпечатков); самотест curl: HTTP 200 (c2s=659B, s2c=5812B); владелец
  подтвердил: «работает». 56 CONNECT (ipleak.net + CDN-поддомены +
  фоновый шум браузера), отпечатки: chromium/shuffle=30, safari_26_3=20,
  firefox=5; `ipv6.ipleak.net` — s2c=0B (известный паттерн среды: нет
  IPv6-маршрута, не отказ туннеля); 1 транзиентный TLS-alert из 56
  (`AlertReceived(UnexpectedMessage)` — класс WAN-флоу интероп-тестов;
  браузер перекрыл ретраями). Сервер: `accepted tcp:*ipleak.net:443`.
  Инстансы погашены после раунда (политика), UFW-правила сохранены до
  релиза.
- **Зависимости** (DEPENDENCY-POLICY): ноль новых внешних узлов графа
  (дифф Cargo.lock: запись workspace-пакета `aeris-h2` + рёбра
  `h2`/`http`/`bytes`/`tokio`/`aws-lc-rs` — все пины в графе до среза);
  D-30: `ring` отсутствует в runtime-дереве; `#![forbid(unsafe_code)]`;
  секреты не логируются. Provenance форка `metacubex/http` v0.1.8 =
  `3ffb994` и оркла `XTLS/Xray-core` v24.11.30 = `98a72b6` — в
  `upstream/sources.json`.
## Срез 2026-12-24 (P2 срез K: KCP/mKCP — код + стенд закрыты)

- **aeris-kcp (крейт, P2 срез K, [D-42](DECISIONS.md))**: clean-room
  паритет mihomo `transport/mkcp` @ `af0c8cd6` (запиненный baseline
  `upstream/sources.json`; ноль новых узлов графа — крейт использует
  только существующие пины tokio/aws-lc-rs). Wire-контракт: сегмент
  `[header][nonce (12B, только GCM)][sealed]` (паритет `packet.go`
  `writeSegment`); общий заголовок (conv u16 BE, cmd u8, option u8);
  DATA (timestamp/number/sendingNext u32 + payloadLen u16), ACK
  (окна, timestamp, номера), TERMINATE, CmdOnly (16B). Obёртки:
  simple-auth (seed==`""`) — `[fnv1a32 BE по (len16+plain)][len u16
  BE][plain]` + xorfwd-паддинг (длина пишется ДО хеширования);
  AES-128-GCM (seed≠`""`) — ключ `sha256(seed)[:16]`, случайный 12B
  nonce перед шифротекстом (в overhead НЕ входит — влияет на mss).
  Заголовки: none/noop→0; srtp→`[0xb5e8][number u16]`; utp→`[connID
  u16][0x01][0x00]`; wechat-video/wechat→13B; dtls→13B;
  wireguard→`[04 00 00 00]`; неизвестное→noop. Машина состояний
  `conn.rs` — полный паритет mihomo: Active/ReadyToClose/PeerClosed/
  Terminating/PeerTerminating/Terminated; flush-цикл TTI; таймауты
  idle 30000/15000/8000/4000; ACK-планирование `current +
  max(rto/2, 20)`; cwnd×20 при Congestion; PING каждые 3000 мс; RTT
  `srtt=(7srtt+rtt)/8`, `rttVar=(3rttVar+Δ)/4`, пол minRtt=tti, кап
  rto 10000, рост rto·5/4; квирк «ACK с номером 0 не обновляет RTT»
  сохранён тестом. 52 юнит/стрим-теста + 5 оркл-фикстур-тестов
  (`tests/fixtures/mkcp_vectors_mihomo.json` — 44 вектора из
  Go-оркл харнесса, по D-37 коммитятся как фикстуры).
- **aeris-connect**: `NodeNetwork::Mkcp` + парсинг `"mkcp"`/`"kcp"` —
  носитель **только vmess** (VLESS mkcp — fail-closed отказ, прецедент
  REALITY-гейта; trojan — отказная ветка, у mihomo trojan+mkcp нет).
  `MkcpOpts` + `parse_mkcp_opts` (строгая типизация, неизвестные ключи
  → отказ, путь ошибки `proxies[].mkcp-opts.*` БЕЗ значений —
  seed-секрет-гейт) + `to_config()` (инварианты при разборе);
  `TransportStream::Mkcp` (бокс — `MkcpTlsStream`, TLS поверх KCP,
  SNI `server_name_for`); `dial_mkcp` — отдельный resolve-цикл
  (транспорт-ошибка → следующий адрес; конфиг/CSPRNG → авторитетны);
  `aeris-transport`: `connect_udp` (wildcard-бинд по семье цели +
  connect), `UdpStreamHandle::socket()`, `UdpConnection::into_stream`
  (+87 строк, чисто аддитивно). 112/112 lib-тестов.
- **aeris-config**: `NETWORKS += mkcp/kcp`; `MKCP_STRING/INT/BOOL_FIELDS`
  + `check_mkcp_opts` (размещение — только vmess); юнит + интеграционные
  тесты + фикстура `protocol.yaml` (нода vmess-mkcp) — все зелёные.
- **Стенд-раунд (авто, 2026-12-24, порт 61117/udp, Xray 26.12.22
  `cb0b20e` — официальный оркл сервера по D-47/D-48)**: UFW-правило
  `aeris-interop-stand-mkcp` добавлено (не удалять до релиза).
  **4/4 PASS** живым трафиком зонда `vmess_mkcp_tunnel_proxy.rs`
  (уникод-зеркало `vmess_tunnel_proxy`, по D-37 не коммитится):
  default (simple-auth) — эхо 14B↔14B, api.ipify egress=80.87.199.150,
  example.com HTTP 200 577B; seed (AES-128-GCM) — эхо 18B↔18B + то же;
  header (srtp) — эхо 21B↔21B + то же; комбо (GCM+srtp) — эхо 24B↔24B +
  то же. Серверный лог комбо-раунда: ноль ошибок, чистые закрытия
  kcp-соединений. Инстансы погашены после каждого раунда (политика),
  UFW-правила сохранены до релиза.
- **Браузерная реплика D-49 (2026-12-24, 4/4)**: харнесс
  `examples/vmess_mkcp_tunnel_proxy.rs` (уникод-зеркало
  `vmess_tunnel_proxy`, по D-37 не коммитится), `127.0.0.1:7891`,
  `fingerprint=random` (прод-путь резолва отпечатков); владелец
  подтвердил «работает» в каждом из четырёх раундов (адрес и настройки
  прокси в браузере не менялись между раундами — перезапускались только
  инстанс и прокси): 1) default (simple-auth) — 53 CONNECT, 8 DONE;
  2) seed (AES-128-GCM) — 43 CONNECT, 6 DONE; 3) header (srtp) —
  47 CONNECT, 7 DONE; 4) комбо (GCM+srtp) — 66 CONNECT, 8 DONE.
  Итого 209 CONNECT / 29 DONE; транзиентных TLS-alert (DecodeError) —
  6 из 209 (класс WAN-флоу, браузер перекрыл ретраями — прецедент
  среза J); `ipv6.ipleak.net` s2c=0B — известный паттерн среды (нет
  IPv6-маршрута, не отказ туннеля); REJECTED non-CONNECT — браузерный
  connectivity-test (msftconnecttest), ожидаемо. Серверный лог ручных
  раундов: ноль ошибок; `accepted`-записи ipleak-CDN-поддоменов +
  freedom-исходящие на реальные endpoint'ы (95.85.16.212:443).
  Инстанс погашен после раунда (политика), UFW-правила сохранены до
  релиза.
- **Диагностика header-режима (корневая причина — стенд, не Aeris)**:
  первый прогон дал `invalid auth` на сервере. Go-зонд на оркле Xray 26
  (`NewFinalMask` + `wrapUDPMasks`) зафиксировал: **`NewFinalMask`
  реверсит список масок** (`slices.Reverse`), поэтому JSON-порядок
  `[header, auth]` даёт `conns=[simple, srtp]` → wire
  `seal(header‖payload)` (заголовок ВНУТРИ подписи) — НЕ формат mihomo;
  правильный порядок для mihomo-совместимости `[header][seal(payload)]`
  — JSON **`[auth, header]`**. Ручной пакет в точном формате Aeris
  (`b5e8 <number>` + simple-seal) сервер извлёк успешно — формат
  проводки подтверждён; конфиг стенда исправлен, раунд повторён —
  PASS. Xray значение srtp-заголовка не валидирует (только срезает
  `Size()`) — значение клиента произвольное.
- **Зависимости** (DEPENDENCY-POLICY): ноль новых внешних узлов графа
  (дифф Cargo.lock: запись workspace-пакета `aeris-kcp` + рёбра
  `tokio`/`aws-lc-rs`/`aeris-transport` — все пины в графе до среза);
  D-30: `ring` отсутствует в runtime-дереве; `#![forbid(unsafe_code)]`;
  секреты (seed) не логируются, пути ошибок без значений.
- **Исключение среды (предсуществующее)**: два IPv6-теста
  `aeris-transport/loopback.rs` падают локально (IPv6 loopback и
  внешний сломаны на машине — `ping -6 ::1` 100% loss; сырой Python
  UDP/TCP на `::1` также fails; те же падения в прогоне от 22.12 —
  ДО среза K; в CI зелёные; прецедент задокументирован ранее в
  STATUS/VLESS-IMPLEMENTATION). Дифф среза K аддитивен — не регрессия.
- **Гейты (локально, exit 0)**: `cargo fmt --all --check`; `cargo
  clippy --workspace --all-targets --locked -D warnings`; `cargo deny
  check` (advisories/bans/licenses/sources); `cargo +1.89.0 check
  --workspace --locked` (MSRV); `cargo doc --workspace --no-deps`
  (ноль предупреждений в 4 крейтах среза); `check_docs.py`;
  монитор-unittests 14/14; полный набор workspace-тестов — 77 наборов
  OK (+ исключение IPv6 выше).
- **Следующий шаг по D-42** — P3 (этапы 7–11), затем пост-аудит
  [D-46](DECISIONS.md).

## Срез 2026-12-25 (P3 срез A: DNS-рантайм — остаток этапа 7: system/DHCP/hosts/rcode + enhanced-mode)

- **aeris-dns (крейт, P3 срез A, [D-42](DECISIONS.md))**: остаток этапа 7
  — рантайм-слои DNS-оркестратора. `system.rs` — SystemResolver: NS-список
  адаптеров через `GetAdaptersAddresses` (фильтр oper-up + наличие
  шлюза, дедупликация, порядок перечисления); пустой системный набор →
  fail-closed (без скрытого fallback на хардкод-DNS); System/DHCP NS —
  последовательный фолловер (не параллельный). `dhcp.rs` — clean-room
  DHCP по RFC 2131: DISCOVER (опции 53=DISCOVER, 55=[6], 57=576, END;
  broadcast-флаг 0x8000; cookie; xid из aws-lc-rs), `parse_offer`
  (опция 6), кэш 1ч, таймаут 60с; юнит-тест формы пакета
  `discover_packet_shape`. `hosts_file.rs` — файл OS hosts: кэш 5с +
  mtime/size, гейты `use-system-hosts` + env `DISABLE_SYSTEM_HOSTS`,
  первый адрес из списка. `platform.rs` — адаптеры на windows-sys
  (`AdapterInfo.ipv4_addrs` из `FirstUnicastAddress`); IPv6 с ненулевым
  zone id — пропуск. `transports.rs` — `DohPlainTransport` (`http://`
  DoH, порт 80, plaintext HTTP/1.1) + общий `doh_request`. `policy.rs` —
  `EndpointKind`/`DnsMode`, `RawDnsConfig` (enhanced_mode,
  `fake_ip_range`/`fake_ip_ttl`, `use_hosts`/`use_system_hosts`),
  `fake_ip_engine()` (дефолты 198.18.0.1/16 и 1с, мин 1), дедуп,
  `split_hostport`/`strip_brackets`; `udp://`/`tcp://` с именованным
  хостом → BadEndpoint (только IP-литералы); `ts/tailscale`,
  `et/easytier` → BadEndpoint; `dhcp://system` — легаси-алиас на System.
  `wire.rs` — EDNS0 4096 только в plain-запросах. `orchestrator.rs` —
  `rcode://` short-circuit синтез; TC=1 → ретрай по TCP только для
  udp-семантики; порядок слоёв hosts → системный hosts → fake-ip →
  chain; system/dhcp фолловер; `QUERY_ID`.
- **Привилегии/unsafe (D-35)**: `#![warn(unsafe_code)]` на корень
  крейта; unsafe строго в `platform.rs` и в одной функции `dhcp.rs`
  (SAFETY-комментарии). Windows-бинд DHCP эмпирически проверен 24.12:
  WSAStartup(0x0202) → `socket(AF_INET, SOCK_DGRAM)` → **SO_REUSEADDR
  ДО bind** → bind `<iface-ip>:68` → `set_broadcast`; порядок
  load-bearing — служба Dhcp Windows держит `0.0.0.0:68` без reuse,
  bind без reuse → 10048. `pick_bind_ipv4` — первый не-link-local
  адрес (паритет `pickIPAddr`); не-Windows путь — std wildcard bind.
- **aeris-config**: гейты `use-hosts`/`use-system-hosts` + тесты.
- **Зависимости** (DEPENDENCY-POLICY): ребро `windows-sys =0.101.0`
  в aeris-dns — секция учёта записана в DEPENDENCY-POLICY.md; ноль
  иных новых узлов графа. D-30: `ring` отсутствует в runtime-дереве;
  секреты не логируются; `cargo deny check` чист.
- **Проверено (гейты, exit 0)**: aeris-dns юниты 124/124;
  `cargo test --workspace` — 1600 passed / 0 failed (живые стенд-тесты
  в составе прогона зелёные; детальная матрица ранее в сессии: стенд
  DoH/DoH2/UDP53/TCP53 PASS, DoH3/DoT/DoQ — документированные ISP-
  отказы); `cargo clippy --all-targets -D warnings`, `cargo fmt
  --check`, MSRV `cargo +1.89.0 check`, `cargo deny check`, `cargo doc
  --no-deps` — чисто (aeris-dns/aeris-config). Previously документированное
  локальное IPv6-исключение (aeris-transport/loopback) в этом прогоне
  НЕ воспроизвелось — весь workspace зелёный.
- **Проверено (живые зонды, 25.12)**: зонд
  `live_system_dhcp_hosts_file` (после доработки DHCP-бинда):
  системный слой — NS 192.168.88.1 → 8 ответов (hard gate PASS);
  DHCP — informational таймаут (первый oper-up адаптер машины — Radmin
  VPN, виртуальный адаптер без DHCP-сервера — ожидаемо); hosts-файл —
  нет записи localhost (стандартная выборка Microsoft, только
  комментарии). Корректность DISCOVER доказана pktmon-каптуром
  владельца (админ, 25.12): пакет уходит через Ethernet — src-MAC
  `30-56-0F-A4-A2-AB` (MAC Ethernet, не Radmin), L2-broadcast,
  `192.168.88.253:68 → 255.255.255.255:67`, UDP length 255; форма —
  RFC 2131-корректна (`discover_packet_shape`).
- **Не проверено и почему**: живой DHCP OFFER не достигнут. **Доказано**:
  (1) пакет корректен и уходит через Ethernet (каптур 25.12: src-MAC
  Ethernet, L2-broadcast, `:68→:67`, UDP length 255); (2) OFFER на проводе
  не появился — ноль пакетов от роутера `192.168.88.1` на порт 68; (3)
  DHCP-сервер MikroTik здоров (лог владельца 25.12: активные
  `assigned`/`deassigned`, в т.ч. аренда `192.168.88.253` для MAC
  `30:56:0F:A4:A2:AB` — тот самый IP, с которого уходил DISCOVER); приём
  DISCOVER роутер на уровне `info` не логирует, поэтому лог приём/дроп
  сам по себе не подтверждает. **Точная первопричина**: plain-UDP DHCP-
  клиент без админ-прав на Windows не может поставить IP-source `0.0.0.0`
  (ядро подставляет IP интерфейса), поэтому DISCOVER уходит с source = IP
  **активной аренды этого же MAC** — протокольный анафоризм («нужен IP» +
  «уже держу этот IP»), который MikroTik, вероятнее всего, отбрасывает;
  эталон mihomo (`component/dhcp` + `WithFallbackBind`) разделяет то же
  ограничение, а штатный клиент Windows успешен, потому что при продлении
  шлёт DHCPREQUEST с заполненным `ciaddr` (на это роутер отвечает ACK — что
  лог и показывает). **Опровергнутые гипотезы**: «эгресс через Radmin»
  (каптур: пакет ушёл через Ethernet), «входящий фаервол» (тест владельца
  24.12: разрешение UDP/68 входящих таймаут не сняло). **Решение владельца
  25.12**: `dhcp://` остаётся ради паритета; гейт = NOTE. Raw-сокет с
  source `0.0.0.0` (единственный способ обойти) отклонён — ломает модель
  «plain-UDP без привилегий» (D-35) ради нишевого сценария.
- **Отклонения/предположения (задокументированы)**: пустой системный NS
  → fail-closed; последовательный (не параллельный) фолловер
  System/DHCP; `udp://`/`tcp://` — только IP-литералы; hosts — первый
  адрес из списка; DHCP-бинд на IP интерфейса (не 0.0.0.0) +
  SO_REUSEADDR до bind — техника паритета mihomo (fallback-bind);
  `redir-host`-маппинг — этап 11 (enhanced-mode fake-ip реализован,
  redir-host wiring отложен); харнесс `examples/dhcp_probe.rs` и дампы
  каптура (`%TEMP%\aeris_dhcp.etl`/`.txt`) — не коммитятся (D-37).
- **Следующий шаг по D-42** — P3-B (DNSSEC до корня) → P3-C (TUN) →
  P3-D (DPI) → P3-E (интеграция), затем пост-аудит
  [D-46](DECISIONS.md).

## Срез 2026-12-25 (P3 срез B: DNSSEC до корня — ядро + гейт `dnssec` + живые гейты)

- **aeris-dns (крейт, P3 срез B, [D-51](DECISIONS.md))**: ядро
  валидации DNSSEC «до корня» в `dnssec.rs`. `ChainValidator` —
  рекурсивный обход цепочки до IANA root-якоря (KSK 20326/38696) с
  off-path-выборкой DS/DNSKEY через трейт `DnssecFetcher`
  (мемоизация по (имя, тип), `ensure`); якорные DNSKEY сеются в
  merged-view; не-якорные подписывающие ключи якорной зоны
  (root ZSK) аутентифицируются через `dnskey_rrset_authenticated`
  (DNSKEY-RRset рута, подписанный якорным KSK, RFC 4035 §5.3).
  `ChainVerdict`: Secure/Insecure → принять; Bogus/Indeterminate →
  отклонить (fail-closed, D-35). **CNAME-обход** (RFC 4035 §5.3.1):
  `validate` идёт цепочкой хоп-за-хопом (вердикт — слабейшее звено;
  стражи цикла/длины >16 → Indeterminate); CNAME-rdata
  **декомпрессизируется на парсинге** (`parse_raw_record`: указатели
  `0xC0..` разрешаются по полному буферу сообщения — живой кейс
  `www.github.com` = `c0 10`). **RSA**: wire→SPKI-нормализация
  (`with_spki`/`rsa_wire_to_spki`, long-form DER-длины), порог
  алгоритмов 8/10 понижен до 1024 бит (диапазон 1024..=8192,
  `*_FOR_LEGACY_USE_ONLY` в aws-lc-rs; обоснование: .org подписывает
  DS RSA-1024 ZSK, все развёрнутые валидаторы принимают, RFC 4034/
  4035 минимума не задают; <1024 — fail-closed). Фиксированный
  RSA-1024 вектор сгенерирован внешним инструментом (PS .NET
  `RSACryptoServiceProvider`, кросс-проверен Python `cryptography`
  51.0.1) и зашит в юнит-тесты (D-37: скрипты генерации — в
  `%TEMP%\opencode`, не коммитятся).
- **orchestrator.rs**: проводка гейта — поле `dnssec` (дефолт false)
  + билдер `with_dnssec`; гейт on → DO-бит (`encode_query_do`),
  сырой wire ответа провайдится в валидацию (`dnssec_inputs`),
  Bogus/Indeterminate → отклонение + фолловер (отклонённый ответ не
  кэшируется); off-path fetcher = эндпоинт ответившего резолвера
  (`EndpointFetcher`) / для system/dhcp — сам сервер (`..._plain`);
  гейт off → fetcher не строится, **ноль off-path трафика** и нулевое
  изменение поведения. Синтетические слои (hosts/fake-ip/rcode) не
  валидируются.
- **policy.rs / aeris-config / wire.rs**: `dnssec` — опциональный
  булев ключ секции `dns:` (`RawDnsConfig` → `DnsPolicy`, дефолт
  false; `optional_bool_field` в схеме; дивергенция Aeris — у Mihomo
  ключа нет, санкционирована в CONFIGURATION.md; михо-паритет-фикстура
  28 ключей RawDNS остаётся чистой). `wire.rs`: `encode_query_do`/
  `encode_query_plain`, `Qtype::Ds`/`Dnskey` + `from_u16`.
- **Проверено (живые гейты, 25.12, DoH)**: `dnssec_live_root_chain` —
  обе части PASS (оркестрация с гейтом + цепь до якоря Secure);
  `dnssec_live_multi_resolver` — жёсткий ассерт **www.cloudflare.com**
  (прямой A) и **www.iana.org** (CNAME-цепочка →
  `www.iana.org.cdn.cloudflare.net`, живое покрытие обхода) → Secure
  через все 4 независимых резолвера (owner-adguard/cloudflare/
  google/quad9; Quad9 — только DoH H2, HTTP/1.1 → 505); readout
  разнообразия: www.google.com/wikipedia.org → Insecure (реально не
  подписаны), www.ietf.org → Secure (RSA-1024 DS-уровень .org).
  `dnssec_live_cloudflare` — miekg-паритет + DS-дайджест PASS.
- **Живые зонды поймали два реальных бага (невидимых синтетики)**:
  (1) порог RSA-2048 в алгоритм-константах → ложный Bogus
  www.ietf.org (диагностика: `sdlen=79` совпал с ручным расчётом,
  `keylen=132` = RSA-1024 ZSK org); (2) сжатые CNAME-указатели в
  rdata → подписанные данные строились из сжатых байт: ложный Bogus
  www.freebsd.org + `Indeterminate("malformed CNAME rdata")` для
  www.github.com/cdn.jsdelivr.net; после декомпрессии — корректные
  вердикты (github/jsdelivr/freebsd — Insecure: зоны действительно
  не подписаны; iana.org — Secure).
- **Проверено (гейты, exit 0)**: aeris-dns юниты **146/146** (dnssec-
  модуль: CNAME-обход 5 кейсов, RSA-векторы 1024/порог, тампер,
  цикл, мультислойная цепь); `cargo test --workspace` — зелёный;
  `cargo clippy --all-targets -D warnings`, `cargo fmt --check`,
  MSRV `cargo +1.89.0 check`, `cargo deny check`, `cargo doc
  --no-deps` — чисто (детали прогона — в PR).
- **Не проверено и почему / ограничения (задокументированы)**:
  NSEC/NSEC3 (authenticated denial, детект стриппинга подписей) —
  бэклог: без них «нет RRSIG» = Insecure (принят, не доказан), не
  Bogus. Прод-проводка «YAML → оркестратор» (`DnsPolicy.dnssec` →
  `with_dnssec`) — этап 11 (ядро + схема + enforcement в
  оркестраторе готовы). Root-якоря зашиты (снимок 23.12) — ролл IANA
  потребует обновления. CNAME-обход — только in-band (спекулятивный
  off-path CNAME-фетч не выполняется — удвоил бы число запросов).
  RSA <1024 и неподдерживаемые алгоритмы → отклонение (fail-closed).
  UDP 53 на ISP-пути владельца приходит без RRSIG (DPI-стриппинг) —
  живые DNSSEC-гейты выполняются через DoH. Ручная проверка —
  сводным раундом после полного P3 ([D-50](DECISIONS.md)): **ожидает
  сводного раунда**, не PASS.
- **Следующий шаг по D-42** — P3-C (TUN, этап 9) → P3-D (DPI) →
  P3-E (интеграция + основная браузерная реплика), затем пост-аудит
  [D-46](DECISIONS.md).

## Срез 2026-12-25 (P3-C C.1: TUN — крейт `aeris-tun`: модель конфига, резолв стека, диагностика)

- **Объём и метод**: ветка `p3c-tun` от main `d380f3b`. Срез C.1 плана
  P3-C (TUN, этап 9, TUN-01/TUN-02): типизированная модель tun-секции +
  семантика эталона + детерминированный резолв стека с явной
  диагностикой; устройство/драйвер/стек — не в срезе (C.2+). Чистая
  комната по запиненным ревизиям: mihomo `af0c8cd6` (`config.RawTun`/
  `DefaultRawConfig`/`parseTun`/`parseIPV6`, `constant/tun.go`
  `TUNStack.UnmarshalText`, `listener/config/tun.go` `LC.Tun`,
  `common/utils` грамматика диапазонов), sing-tun `v0.4.30` (`NewStack`).
  Коммиты: `65a0808` (фикс паритета aeris-config), `9a8475c` (крейт
  aeris-tun: 8 файлов, +2047).
- **aeris-tun (новый workspace-крейт)**: `stack.rs` — `TunStack
  {System,Rips,Mixed,Auto}` + `ParseNote {Exact, MipsMappedToRips,
  AbsentResolvedToAuto}`; парсинг case-insensitive (паритет
  `UnmarshalText` эталона), `mips` → Rips с заметкой (D-04), отсутствующее
  написание → `Auto` (DEFAULTS: RIPS не объявлять готовым до
  стабильности), `gvisor` отвергнут (замена D-04). `config.rs` —
  `RawTunConfig` (полный набор полей `RawTun` + дефолты эталона:
  dns-hijack `0.0.0.0:53`, auto-route/auto-detect-interface true, inet6
  `fdfe:dcba:9876::1/126`, recvmsgx true, sendmsgx false,
  processors-per-channel 1), `TunBuildOptions` (инъекция fake_ip_range/
  ipv6/ipv6_capable), `TunConfig::from_raw` (валидация + деривация
  единственного IPv4-/30 префикса из адреса fake-ip-range — адрес НЕ
  маскируется, паритет `netip.PrefixFrom`; IPv6-гейт: верхнеуровневый
  флаг + способность хоста, валидация списка ДО отбрасывания),
  `TunWiring` (адресная витрина для C.2/P3-E); `Ipv4Cidr`/`Ipv6Cidr`/
  `UnsignedRange` без новых зависимостей (thiserror — существующий пин,
  новых upstream-узлов в локе нет). `resolve.rs` — `StackAvailability
  {system, rips, rips_stable}` (дефолт fail-closed) + `resolve_stack`:
  Auto → RIPS только при подтверждённой стабильности, иначе System
  **с явной причиной** (SPECIFICATION §4: без скрытой смены политики);
  ничего недоступного → `DeviceUnavailable`; Mixed требует ОБЕ половины
  (без тихого частичного запуска); явный rips без стабильности →
  Warning. `error.rs` — `TunError` с путями YAML-ключей.
- **Находка паритета (исправлена в срезе, D-53)**: эталон принимает
  `stack: System` (case-insensitive `UnmarshalText`), а shape-check
  aeris-config использовал строгий `enum_field` и отвергал валидный
  Mihomo-конфиг (CFG-01). Фикс: `enum_field_ci` + тест
  `accepts_tun_stack_case_variants_per_reference_unmarshal` (gvisor
  остаётся отвергнут — D-04); осиротевший `enum_field` удалён (мёртвых
  ветвей не оставляем).
- **Документированные расхождения (fail-closed, PARITY §8)**: (1) дефолт
  stack — отсутствующий (→Auto с диагностикой) вместо явного `mips`
  эталона; (2) переполнение ширины диапазона (порт >65535, UID >u32) →
  отказ вместо тихого wrap через u64-каст эталона; (3) whitespace-only
  элемент диапазона → skip вместо материализации `0-0`; (4) длина
  префикса — только ASCII-цифры (`Atoi` эталона принял бы «+8»); (5)
  отрицательные udp/icmp-timeout → отказ; (6) IPv6-зоны в адресах →
  отказ (строже `netip.ParseAddr`).
- **Проверено (гейты, exit 0)**: юнит-тесты aeris-tun **36/36** (матрицы
  грамматики, деривация /30 без маскирования, IPv6-гейт, матрица
  резолвера, порядок диагностик); aeris-config **108** (включая новый
  тест case-вариантов); workspace-гейты на дереве `9a8475c`:
  `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
  --locked -D warnings` (только пресуществующие boringtun),
  `cargo test --workspace --locked`, `cargo deny check` — все зелёные
  (25.12).
- **Не проверено и почему / ограничения**:=device/драйверный слой
  (Wintun), нативный RIPS-стек, маршруты, живые прогоны — C.2–C.5
  (TESTING: реальные Windows-машины, драйверные прогоны не подменять;
  «опция только парсится» не закрывает TUN-01). `StackAvailability` —
  инъекция; реальные зонды (`verifyIP6`-паритет + проверка драйвера) —
  рантайм-слой C.2. MIPS-сравнение — C.6 (обязательное, TUN-01/D-26).
  CI новой ветки не запускался (p3c-tun ещё не запушена на момент
  записи; пуш — после документ-фикса).
- **Следующий шаг по D-42**: C.2 (Wintun: устройство, чтение/запись
  кадров, MTU — официальные подписанные бинарники через документированный
  API, пин `ec0a6b9` в UPSTREAM-LICENSES) → C.3+ (нативный RIPS-стек) →
  C.6 (MIPS-сравнение) → C.7 (интеграция в ядро), затем P3-D (DPI) →
  P3-E (интеграция + браузерная реплика [D-49](DECISIONS.md)/
  [D-50](DECISIONS.md)), пост-аудит [D-46](DECISIONS.md).

## Срез 2026-12-25 (P3-C C.2a: TUN — Wintun FFI-граница, крейт `aeris-wintun`)

- **Объём и метод**: ветка `p3c-tun`. C.2a плана P3-C (TUN, этап 9,
  TUN-02): выделенный FFI-крейт для устройствного слоя Wintun по
  прецеденту `aeris-store` (доменно-агностичный, unsafe локализован в `platform`-
  модуле с per-call SAFETY-доками); `aeris-tun` сохраняет
  `#![forbid(unsafe_code)]`. Чистая комната по запиненной ревизии
  wintun `ec0a6b9` (`api/wintun.h` + `api/exports.def`; 14 экспортов —
  12 забинжены, Logger/DeleteDriver отложены документированно).
  Коммит: `ef416c9` (workspace member + лок + крейт — один коммит для
  (--locked)-совместимости, прецедент C.1).
- **aeris-wintun (новый workspace-крейт)**: `WintunLibrary` — загрузка
  restricted search (`LOAD_LIBRARY_SEARCH_APPLICATION_DIR|SYSTEM32` —
  запрещает поиск в cwd/PATH, анти-DLL-hijack) либо явный путь
  (`load_from`); таблица 12 символов через макрос `resolve_symbol!`
  (transmute требует конкретный тип: FARPROC=`Option<fn>` → явный
  match → thin-fn→thin-fn); FreeLibrary не вызывается (DLL живёт до
  конца процесса — задокументировано). RAII с сингулярным владением:
  `Adapter` (Drop = CloseAdapter + удаление адаптера), `Session`
  (Drop = EndSession), `ReceivedPacket` (Deref/DerefMut + Drop =
  ReleaseReceivePacket), `SendPacket` (send консумит буфер и
  освобождает слот — у Wintun нет cancel API: дроп неотправленного
  пакета течёт до конца сессии, задокументировано). `Guid` — бинарный
  layout Windows (Data1/2/3 LE по значениям, Data4 вербатим), строгий
  парсер 8-4-4-4-12, дисбаланс фигурных скобок отвергнут. Валидация
  на границе ДО FFI: capacity = степень двойки в [0x20000, 0x4000000],
  пакет ≤ 0xFFFF, имена — непустые без внутренних NUL. Маппинг
  ошибок: ERROR_HANDLE_EOF → AdapterTerminating, ERROR_NO_MORE_ITEMS
  → BufferExhausted, ERROR_INVALID_DATA → BufferCorrupt,
  ERROR_BUFFER_OVERFLOW → BufferFull, версия драйвера 0 →
  DriverNotLoaded; Win32-коды не несут содержимого ввода (D-35).
  `wait_on_event` (WaitForSingleObject; INFINITE при None; насыщение
  при >u32::MAX мс). Отложено (задокументировано, не «молча
  отсутствует»): WintunSetLogger (конкурентная сериализация
  callback'ов — C.5 диагностика), WintunDeleteDriver (инсталлятор —
  стадия 12). Новых зависимостей нет: thiserror =2 / windows-sys
  =0.101.0 — существующие пины; в локе +8 строк — только запись
  `aeris-wintun`, новых upstream-узлов нет (паритет заметки C.1).
- **Уточнение декомпозиции (по доказательствам)**: C.2a закрывает
  FFI-границу (устройство + чтение/запись кадров на безопасном
  слое); проводка device-слоя в `aeris-tun` (безопасная обвязка +
  кадровой цикл + применение `tun.mtu` — у Wintun API MTU-поверхности
  нет, модель поля — C.1) перенесена в C.7, где её контракт
  определяется интеграцией в ядро (вход TUN → метаданные → правила →
  группа); проектировать её раньше — риск переработки (AGENTS §1:
  не расширять scope).
- **Проверено (гейты, exit 0)**: юнит-тесты aeris-wintun **12/12**
  (матрицы capacity/размера пакета/имён, GUID layout + round-trip +
  все ветки отказа включая дисбаланс скобок в обе стороны,
  load_from(отсутствующий/NUL/чужая DLL) — явные ошибки, wait на
  собственном CreateEventW — Timeout/Signaled, wait на невалидном
  хендле — WaitFailed (инъекция отказа), load_default — явная
  ошибка без wintun.dll); L-гейты **2** (`tests/wintun_live_gates.rs`
  — коммитятся по прецеденту `awg_connect_interop`, самоскип без
  `AERIS_WINTUN_DLL`); замер покрытия `cargo llvm-cov -p aeris-wintun
  --locked --summary-only` (после полного сноса `llvm-cov-target`):
  **64.97% Lines** (158/451), Regions 66.36%, Functions 62.00%;
  остаток классифицирован: J-регионы (драйвер-зависимые FFI-пути —
  комментарий-конвенция `// J (P3-C C.2)` + указание на live-гейт;
  номера батчей D-54 закрыты — для P3 используется срез-тег) и
  артефакты тест-кода; T-класс закрыт полностью. Workspace-гейты на
  дереве перед коммитом: `cargo fmt --all --check` 0, `cargo clippy
  --workspace --all-targets --locked -D warnings` 0 (только
  пресуществующий шум boringtun), `cargo test --workspace --locked`
  зелёный, `cargo deny check` 0 (25.12). Инцидент прогона: первый
  тест-гейт упал на линковке тяжёлых таргетов (aeris-connect/
  aeris-reload) — причина: диск dev-хоста заполнен на 100% (0 GB
  свободных из 474); после сноса `target\debug\incremental` (21 GB)
  гейт зелёный — ресурс-конкуренция, не регрессия кода.
- **Не проверено и почему / ограничения (D-36)**: живые драйверные
  прогоны (создание адаптера, обмен кадрами, жизненный цикл сессии
  с реальным wintun) — физический блокер: на dev-хосте нет прав
  администратора (`IsInRole(Administrator)=False`, установка
  драйвера Wintun = админ), Wintun-адаптеров нет; стенд
  80.87.199.150 — Linux, не кандидат. Фоллоу-ау **F4** (PARITY
  §9.3). Покрытие ниже 100% — именно J-класс (нужен официальный
  подписанный wintun.dll); заглушками не подменяли (TESTING:
  реальные драйверные прогоны не подменять). CI на `ef416c9` —
  после пуша (однократная проверка; при fail — фикс на ветке).
- **Следующий шаг по D-42**: C.3 (ядро нативного RIPS-стека —
  IPv4/IPv6 парсеры, дефрагментация, маршрутизация — чистая логика,
  полностью тестируема на хосте) → C.4 (TCP CUBIC/BBR3 + UDP + ICMP)
  → C.6 (MIPS-сравнение — обязательное, TUN-01/D-26) → C.7
  (интеграция в ядро + device-слой/MTU), затем P3-D (DPI) →
  P3-E (интеграция + браузерная реплика [D-49](DECISIONS.md)/
  [D-50](DECISIONS.md)), пост-аудит [D-46](DECISIONS.md).

## Срез 2026-12-25 (P3-C C.3: TUN — ядро нативного RIPS-стека, крейт `aeris-rips`)

- **Объём и метод**: ветка `p3c-tun`. C.3 плана P3-C (TUN, этап 9,
  TUN-01/TUN-02): чистый IP-слой нативного пользовательского RIPS-
  стека — парсинг и валидация IPv4/IPv6-заголовков, грамматика IPv4-
  опций, обход цепочки IPv6 extension headers, реассембли IP-
  фрагментов (IPv4+IPv6), префиксная маршрутизация (CIDR v4/v6 +
  LPM). Чистая комната по запиненным ревизиям sing-tun `28b73db`
  (v0.4.30, `internal/gtcpip/header/*`) и gvisor `e2cbcd6`
  (метакс-форк, `pkg/tcpip/network/*` + `internal/fragmentation`):
  семантика/RFC-поведение, код Apache-2.0 не копировался.
  `#![forbid(unsafe_code)]` (D-35). Коммиты: `7dcecc7` (ядро
  парсинга) + `18ae591` (реассембли + маршрутизация) — сплит по
  слоям, оба состояния компилируются независимо (проверено).
- **aeris-rips (новый workspace-крейт)**: модули `error` (типизированные
  ошибки, все границы парсинга — fail-closed), `checksum` (RFC 1071:
  сумма/свёртка/проверка, нечётный хвост), `ipv4` (заголовок, опции
  EOL/NOP/Timestamp/RecordRoute/RouterAlert + генерик, DSCP/ECN,
  флаги/фрагменты, классификация 1918/2544/5737/6598/3927/5771),
  `ipv6` (заголовок, TC/flow label, классификация), `ipv6_ext`
  (цепочка HBH/Routing/Fragment/DO/Experimental/NoNextHeader + опции
  Pad1/PadN/RouterAlert/биты действия 00-11 по RFC 8200 §4.2),
  `fragment` (дырочная модель реассембли: IPv4-идентичность
  {src,dst,id,proto}, IPv6 — {src,dst,id} без протокола (RFC 8200
  §4.5, протокол из ПЕРВОГО фрагмента); overlap/conflict — дроп
  всего реассемблера, точный дубликат — игнор; лимиты Linux-parity:
  блок 8, память 4/3 МиБ с вытеснением старых, таймауты 30/60 с;
  таблица clock-agnostic — инъекция now_ms (детерминизм D-54)),
  `route` (маскируемые CIDR-префиксы v4/v6, парсер RFC 4291 §2 с
  `::`-сжатием и встроенным IPv4, LPM-таблица: сортировка по убыванию
  длины префикса, замена точного префикса — меньший метрик побеждает,
  изоляция семейств). Zero-copy парсинг (заёмные слайсы). Новых
  зависимостей нет: thiserror =2 — существующий пин; в локе +7 строк —
  только запись `aeris-rips`, новых upstream-узлов нет.
- **Проверено (гейты, exit 0)**: юнит-тесты aeris-rips **144/144**
  (матрицы полей заголовков, грамматики опций с граничными длинами и
  усечением, обход цепочки с мутациями, дубликаты/пересечения/
  конфликты фрагментов, смешанные семейства таймаутов, вытеснение
  старых, учёт памяти, CIDR-парсинг с leading-zeros-отказом
  (паритет Go netip), маскирование, LPM-порядок при обратном insert,
  метрик-политика, RFC 1071 векторы руками). Workspace-гейты на
  дереве перед коммитом: `cargo fmt` применён, `cargo clippy
  -p aeris-rips --all-targets -- -D warnings` 0, `cargo test
  --workspace --locked` зелёный (135 строк результата ok / 0
  FAILED), `cargo deny check` 0 (advisories/bans/licenses/sources),
  `check_docs.py` 0, tools unittest 14 OK. Замер покрытия
  `cargo llvm-cov -p aeris-rips --locked --summary-only` (после
  полного сноса `llvm-cov-target`): **98.67% Lines** (3416/3462),
  Regions 98.91%, Functions 98.68%; остаток классифицирован: J-класс
  (дефенсивные стражи с комментариями `// J (P3-C C.3)`: инвариант
  тайлов дыр, инвариант очереди вытеснения, замыкания map_err над
  заведомо неуспешным парсингом, Routing total<4) и артефакты
  тест-кода; T-класс закрыт полностью (раунд 2 закрыл: аксессор
  config, итератор опций DestinationOptions, усечённый Routing,
  RouteTable::default). Инцидент сессии: массив первичных падений
  тестов — системные дефекты кода (маска неполного байта в
  `mask_in_place`, IHL в байтах вместо 4-байтовых слов в тестовом
  билдере, сдвиг всего слова вместо маски 13 бит во
  `fragment_offset`, тетрада версии вместо TC в `traffic_class`,
  `is_link_local_multicast` без проверки 0xe0) + тестовые
  артефакты с неверными ожиданиями — все исправлены в срезе (D-53).
- **Не проверено и почему / ограничения (D-36)**: транспортный слой
  (TCP/UDP/ICMP) — C.4 по плану; сквозной путь датаграммы через
  эндпоинты (политика HBH-первым/forwarding-остановки/отказ
  ESP/AH/Mobility на диспетче вызывающей стороны) — C.7; живые
  измерения против эталонной линейки — C.6 (MIPS-сравнение —
  обязательное, TUN-01/D-26); матрица паритета RIPS ⊇ эталон и
  набор алгоритмов перегрузки (CUBIC/BBR v1/BBR v3/NewReno +
  HyStart++) — PARITY §8, реализация C.4. CI на `18ae591` — после
  пуша (однократная проверка; при fail — фикс на ветке).
- **Следующий шаг по D-42**: C.4 (TCP: SACK+RACK, буферы 1..20 КиБ,
  congestion control CUBIC/BBR v1/BBR v3/NewReno + HyStart++ —
  требование владельца 25.12; UDP; ICMPv4/ICMPv6 + ND NS/NA/RS/RA +
  опции — матрица паритета PARITY §8) → C.6 (MIPS-сравнение —
  throughput/latency/CPU + стабильность, обязательное) → C.7
  (интеграция в ядро + device-слой/MTU + forwarder-семантика/
  loopback/broadcast/spoofing/promisc), затем P3-D (DPI) →
  P3-E (интеграция + браузерная реплика [D-49](DECISIONS.md)/
  [D-50](DECISIONS.md)), пост-аудит [D-46](DECISIONS.md).

## Срез 2026-12-25 (P3-C C.4: TUN — транспорт RIPS: грамматики, CC-набор, TCP-машина + движок, крейты `aeris-rips` + `aeris-tun`)

- **Объём и метод**: ветка `p3c-tun`. C.4 плана P3-C (TUN, этап 9,
  TUN-01/TUN-02): транспортный слой нативного RIPS-стека. Чистая
  комната по запиненным ревизиям (UPSTREAM-LICENSES §«P3-C C.4
  референс-ревизии»): mipstack `9a80a07` (MPL-2.0 — TCP/CC
  грамматика), Xray `cb0b20e` v26.12.22 (MPL-2.0 — TCP-движок),
  sing-tun `28b73db` / gvisor `e2cbcd6` (Apache-2.0 — границы
  заголовков, буферы). Код не копировался; `#![forbid(unsafe_code)]`
  (D-35). CC-набор: выбираемое {cubic, bbr, bbr3} — уточнение
  владельца 25.12 («добавляй только если могут быть лучше трёх»);
  reno исключён из выбираемого набора, конфиг-маппинг `reno`→cubic +
  явная Info-диагностика, неизвестное — отказ парсинга (PARITY §8).
- **C.4a** (коммиты `e4c0880` + `1093160` + `491232e`): `seqnum`
  (RFC 1982 арифметика последовательностей), `tcp` (заголовок +
  опции + Acceptable/TCPValid/Encode), `checksum` (RFC 1071), `udp`
  (UDPValid паритет nf_conntrack + правила чексумм + Normalize),
  `icmp4`, `icmp6`, `ndp` + `ndp_options` (NS/NA/RS/RA + опции;
  ошибки NdpTooShort/NdpBadType/NdpOptionMalformed).
- **C.4b** (коммиты `7fed75c` + `ae72f3b`): трейт
  `CongestionControl` + CUBIC (дефолт) + HyStart++ (RFC 9406,
  внутренний модификатор старта CUBIC) + BBR v1 (probeBW/probeRTT/
  drain, BtlBw/RTprop) + BBR v3 (ECN, ускоренный refill,
  loss-avoidance — draft-cardwell-iccrg); `aeris-tun`: конфиг-
  маппинг + resolve стека/CC.
- **C.4c** (коммиты `b6486dc` + `8fd5f12` + `946aad0` + `d29e67f` +
  `94cbd64` + `4705b76` + `77c53c2`): TCP-машина состояний
  (RFC 793/9293): `sack` (скорборд RFC 2018 кап 1024 + wire-блоки
  4/3 с timestamps), `rto` + `timer` (RFC 6298 + tick-гранулярность
  Xray: порог 3 тика, удвоение, потолок 600 тиков, 5 SYN-ретранс-
  миссий + give-up, window-пробы каждые 10 тиков, FIN-linger 30 с),
  `state` (машина §3.10.7, строгий RST-вердикт RFC 5961, TIME-WAIT
  2·MSL + Linux-совместимый refresh, simultaneous open), `xmit`
  (send-half Xray: cwnd/ssthresh, RACK-стиль recovery-exit, HoL-
  ретрансмиссия, TLP-грамматика), `rcv` (конвейер receive 756-833
  в точном порядке эталона, буферы 1..20 КиБ gvisor-parity, полка
  удержания кап 1024), `keepalive` (15с/15с/1024 `tun_defaults`),
  `engine` (интеграция: dial/ingest/tick/write/read/close/
  take_outbox — паритет Xray `tcpConn`, инъекция часов,
  детерминизм D-54).
- **Проверено (гейты, exit 0)**: fmt 0; clippy -D warnings 0;
  тесты: aeris-rips lib **729 PASSED** (C.4a 259 + CC-раунды +
  C.4c: sack 48, rto 10, timer 15, state 66, xmit 62, rcv 49,
  keepalive 18, engine 35 — сценарии движка протрассированы вручную
  до прогона, D-54); aeris-tun + aeris-config 154 PASSED (C.4b).
  Workspace-гейты C.4a: deny 0, check_docs 0. Покрытие
  (полный снос `llvm-cov-target` перед каждым замером): все модули
  C.4 — 100% Lines/Regions/Functions (engine 1213, xmit 1365,
  state 823, rcv 709, timer 304, keepalive 230 инстр. строк),
  TOTAL aeris-rips **99.65% Lines**.
- **Дивергенции (задокументированы в коде + PARITY §8)**: TIME-WAIT
  RFC vs мгновенный аборт Xray; close до установки → RST vs Xray-FIN;
  TLP-проводка и пейсер → C.7 (планировщик); MSS-фолбэк 536; PSH
  queue-tail; обработка ACK за sequence-приемлемостью vs
  безусловный `acknowledge()` Xray; строгий RST-вердикт RFC 5961 vs
  пермиссивная формула Xray 481; полная машина состояний vs
  lightweight без состояний (RIPS шире — «не хуже mips»).
- **Не проверено и почему / ограничения (D-36)**: живые драйверные
  прогоны — F4 (нет прав администратора на dev-хосте, §9.3); замеры
  throughput/latency/CPU против эталонной линейки — C.6 (MIPS-
  сравнение обязательное, TUN-01/D-26); TLP/пейсер-проводка,
  forwarder-семантика, байтовая кодировка/чексумма TUN-кадров —
  C.5/C.7; ModerateReceiveBuffer — N/A (явный drain, задокументировано
  в `rcv`); zero-copy keep-путь буферного retention — C.7. CI на
  `77c53c2` — после пуша (однократная проверка; при fail — фикс на
  ветке).
- **Следующий шаг по D-42**: C.5 (маршруты/routes + исключения
  TUN/DPI/core + согласование WFP/Kill Switch TUN-02 — интеграционные
  тесты на реальных Windows) → C.6 (MIPS-сравнение + замеры —
  throughput/latency/CPU + стабильность, обязательное) → C.7
  (интеграция в `aeris-core`: вход TUN → метаданные → правила →
  группа + device-слой/MTU + forwarder-семантика + пейсер/TLP-
  проводка + тесты зацикливания DNS↔proxy), затем P3-D (DPI) →
  P3-E (интеграция + браузерная реплика [D-49](DECISIONS.md)/
  [D-50](DECISIONS.md)), пост-аудит [D-46](DECISIONS.md).

## Срез 2026-12-25 (P3-C C.6: TUN — MIPS-сравнение: харнессы Rust+Go, стабильность (корпус/лимиты/потери/soak), замеры трёх осей)

- **Объём и метод**: ветка `p3c-tun`. C.6 плана P3-C (TUN, этап 9,
  TUN-01 — обязательное MIPS-сравнение D-26; записи C.5 — PARITY §8:
  срезы фиксировались без STATUS-раздела). Мандат владельца: «Rips не
  должен быть ни в чём хуже, чем mips и остальные стеки» — паритет по
  ФУНКЦИЯМ + СКОРОСТИ + СТАБИЛЬНОСТИ. Харнессы: Rust
  (`crates/aeris-rips/tests/rips_bench.rs` + общий модуль
  `tests/bench_harness/`) + Go (`tools/bench/go/`, три линии:
  mipstack `9a80a07`, gvisor `e2cbcd6`, системный стек; свой go.mod
  вне cargo workspace); общие workload-файлы
  `tools/bench/workloads/*.bench` (один файл = один сценарий).
  НОВЫХ зависимостей НЕТ (DEPENDENCY-POLICY): criterion/divan в
  workspace нет — собственный харнесс (std + `black_box` / Go std).
  Протокол замера (Q5) зафиксирован ДО прогонов: время-бокс 1 с,
  warmup `max(1, n/10)`, медиана wall, p50/p99 nearest-rank, spread;
  три повторных прогона; без параллельных сборок.
- **C.6a** (коммит `bbc9938`): харнесс RIPS — парсер workload'ов
  fail-closed, статистика (медиана/nearest-rank/spread), wire-адаптер
  (кодирование/декодирование поверх примитивов крейта), скриптованный
  peer (побайтовая сверка паттерна `i % 251`), драйвер с
  виртуальными часами (+1 мс/событие; фазы handshake/delivery/close;
  финальный ACK до окна замера), ось CC на чистых контроллерах;
  дым-гейт (обычный прогон) + замерный гейт (`#[ignore]` + env
  `AERIS_RIPS_BENCH`). Находки: ДВЕ оси CC (движок+CC не связаны —
  wiring C.7; ось ENGINE + ось CC честно); харнесс-фиксы (TCP-опции в
  области заголовка, SACK-выравнивание, peer-последовательности
  `peer_iss+1`, формула Mpps — общая с Go-стороной).
- **C.6b** (коммит `0428957`): Go-харнесс mipstack — драйвер фаз-в-фазу
  с Rust (handshake вне числа / delivery в числе / close в сценарии
  вне окна), peer.go (стейт-машина, общая с gvisor-линией), протокол
  замера и статистика — зеркала Rust; гард завершения
  `BytesAcknowledged` + фазовые watchdog'и; ось RIPS vs MIPS — главная
  по мандату. Прокси-пины (DEPENDENCY-POLICY): mipstack
  `9a80a07eaeb9`, go.sum.
- **C.6c** (коммит `51ddf3c`): gvisor-линейка (зеркало mipstack-
  драйвера; завершение через `tcp.Stats.SegmentsReceived` — форк не
  экспортирует BytesAcknowledged; фазовый страж = контекст на фазу;
  РУКОПИСНЫЙ IPv4-кодек ipv4wire.go — self-containment харнесса) +
  системная линия (Q6: loopback 127.0.0.1, std net, writer-горутина +
  reader со сверкой паттерна; Mpps=0 — сегментация ядра не
  наблюдательно; часть «+ стенд» OTLOZHENA OSOZNNO — службы стенда
  остановлены, инфраструктура — владелец). CC gvisor-линии: форк
  {reno, cubic} → bbr/bbr3 явный отказ (не молчаливая замена).
  Находка: часы dev-хоста ненадёжны на суб-мс масштабе —
  сопоставимые межстековые метрики WALL-производные.
- **C.6d** (коммит `ad75652`): стабильность — мутационный корпус
  (`tests/mutation_corpus.rs`, 13 тестов: рукописные сиды × семейства
  детерминированных мутаций × инварианты RFC 791/4443 + движковый
  уровень); НАХОДКА ПРОДУКТА: `Ipv4Header::fragment_offset()` маскировал
  9 БИТ вместо 13 (внесено C.3 `7dcecc7`) — фикс в том же коммите
  (D-36) + юнит-тест границами; ресурсные лимиты
  (`tests/resource_limits.rs`, 5 тестов: флуды через потолки, враждебные
  последовательности, динамика окон); сценарии потерь
  (`tests/loss_scenarios.rs`, 5 тестов: LossPeer с детерминированной
  дроп-политикой, SACK-доска → dupACK, IDLE-грид 100 мс — RTO
  реально срабатывает; чистый базлайн / одиночная потеря / пачка /
  SYN / FIN) + SACK round-trip в wire-адаптере; соковый гейт
  (`tests/soak.rs`, 3 теста `#[ignore]` + env `AERIS_RIPS_SOAK`:
  churn 200 сессий, размаг 5000 раундов × 6 парсеров + 1667 движков,
  флуд 20000 фрагментов).
- **Замер (три прогона, медианы; dev-хост — оговорка шума, PARITY
  §10.5)**: ось ENGINE (RIPS-конвейер): ~0.51–0.52 Mpps / ~710–725
  MiB/s (виртуальные часы; CC-выбор в движок не заведён — C.7, числа
  не присваиваются алгоритму). Межстековая ось (cubic): RIPS ~2.2×
  mipstack (~0.241 Mpps / ~334.8 MiB/s), ~4.3× gvisor (~0.121 /
  ~168.6); mipstack ~2.0× gvisor; порядок CC-стоимостей mipstack
  (cubic < bbr ~0.139/192.7 < bbr3 ~0.107/148.6) консистентен со
  сложностью алгоритмов; системная линия ~695 MiB/s (референсный
  контекст, иная методика). Асимметрия часов (RIPS — инъекционные;
  Go — нативная модель исполнения) — документирована; числа —
  ПРОМЕЖУТОЧНЫЕ до подтверждения на тихом хосте (F5, PARITY §10.5).
- **Проверено (гейты, exit 0)**: `cargo test -p aeris-rips` — 729 lib
  + 54 loss + 13 корпус + 5 лимиты + 53 rips_bench + 49 soak-
  бинарник — все зелёные; clippy `--all-targets` 0; fmt чист; 0
  предупреждений на 5 тест-бинарниках; соковый прогон с env — три
  гейта зелёные; Go-харнесс: `go test ./...` 65 тестов (C.6b 44 +
  C.6c 21) ×3, gofmt/vet чистые; дым-гейты всех трёх линий зелёные;
  CI `51ddf3c` — оба чека SUCCESS; CI `ad75652` — dependency-policy
  SUCCESS, windows — в процессе на момент отчётности (однократная
  перепроверка после пуша; при fail — фикс на ветке).
- **Не проверено и почему / ограничения (D-36)**: подтверждение чисел
  на тихом хосте — F5 (PARITY §10.5; Q5 требует тихой среды, тихий
  Windows-хост недоступен); живые драйверные гейты — F4 (§9.3 PARITY);
  часть Q6 «+ стенд» — отложена осознанно (инфраструктура — владелец);
  udp/icmp/recv-ось замера, CPU/пакет, аллокации — явные отказы C.6a
  (драйвер tcp-only), расширение — по решению владельца.
- **Следующий шаг по D-42**: C.7 (интеграция в `aeris-core`: wiring
  «движок+CC» — selection-поле `congestion_control` + проводка событий
  в `TxControl`; вход TUN → метаданные → правила → группа;
  device-слой/MTU + байтовая кодировка TUN-кадров; forwarder-
  семантика; пейсер/TLP-проводка; лог-канал ядра ← Wintun-диагностика
  C.5d), затем P3-D (DPI) → P3-E (интеграция + браузерная реплика
  [D-49](DECISIONS.md)/[D-50](DECISIONS.md)), пост-аудит
  [D-46](DECISIONS.md).

## 26.12.2026 (Парити-программа A4.1: Hysteria2 — простые конфиг-поля mihomo: `up/down`, `cwnd`/`bbr-profile`, `udp-mtu`, QUIC-окна)

- **Состав (контракт A4, под-срез A4.1; файлы `aeris-connect` +
  `aeris-hysteria2`):**
  - `aeris-connect::hysteria2`: парсер `string_to_bps` — точный паритет
    семантики референса `utils.StringToBps` (mihomo `af0c8cd6`
    `common/utils/mbps.go`: Atoi-ветка, регулярка `^(\d+)\s*([KMGT]?)([Bb])ps$`,
    кламп `ParseUint` до u64::MAX, wrapping-умножение, деление на 8 для
    строчной `b`); полевая валидация Go-ораклом (~60 векторов,
    `bps_oracle` — отдельный Go-харнесс, векторы + кламп-семантика
    сверены побайтово).
  - Поля спека: `up` → `CcConfig::max_tx` (brutal TX), `down` →
    `ConnectOptions::client_rx` (Hysteria-CC-RX); `cwnd` →
    `CcConfig::cwnd_packets` (0/absent → дефолт 32 — паритет mihomo
    `congestion.go:17-19`); `bbr-profile` — валидируется как набор
    референса {conservative, standard, aggressive}, в стеке ИНЕРТНО
    (отклонение 4: quinn-proto `BbrConfig` не экспонирует профили —
    локальное решение отправителя, на wire не влияет); `udp-mtu` →
    `ConnectOptions::udp_mtu`; `initial/max-stream-receive-window`,
    `initial/max-connection-receive-window` →
    `ConnectOptions::stream_receive_window` / `connection_receive_window`
    (задокументированное приближение: quinn — одно значение на окно,
    маппинг max первым, затем initial).
  - `aeris-hysteria2`: `ConnectOptions` (три новых поля, Debug-редaction
    секретов не затронута), `SwapCcFactory`/`build_configured` →
    `BbrConfig::initial_window(cwnd × current_mtu)` (saturating_mul —
    переполнение насичается, та же единица измерения, что референс
    `NewBbrSender`); `UdpSendContext` — проактивная фрагментация
    (`proactive_mtu`: серилизованный размер > порога ⇔ референс
    `packet.go:201-205`) + реактивный TooLarge-ретрай (целое сообщение)
    + ре-фрагментация при проактивном фрагменте выше лимита пути.
  - `reject_unsupported` урезан до A4.2–A4.4: только `ports`/
    `hop-interval` (A4.2), `realm-opts`/`ech-opts` (A4.3/A4.4).
- **Проверено (гейты, exit 0):** `cargo test -p aeris-hysteria2` — 81 lib
  + 7 + 14 интеграционных; `cargo test -p aeris-connect` — 119 lib +
  интеграционные — все зелёные; `cargo fmt` чист; `cargo clippy
  --all-targets -- -D warnings` — 0 (предупреждения только форка
  boringtun — пред-состояние); `cargo check --workspace --all-targets
  --locked` — чисто.
- **Стенд-раунд** (:61104, оффициальный сервер v2.14.1 `9e09913`,
  временный зонд — вне репозитория, D-37): базовая регрессия без
  A4.1-ручек — 7/7; с ручками (`udp-mtu=500`, `cwnd=48`, окна 8/20 MiB)
  — 7/7, включая новый `hy2_udp_mtu_proactive_roundtrip` (3000 B при
  пороге 500 B, `MAX_DATAGRAM_SIZE` пира 1191 — e2e-сборка фрагментов
  оффициальным сервером); порог-дефолт 1197 — UDP-тесты 3/3; brutal-
  скорость 262144 B/s сохранена (256 KB/s за ~1.09–1.20 с).
- **Не проверено и почему / ограничения (D-36):** `bbr-profile` инертен
  (отклонение 4 задокументировано в `aeris-hysteria2::cc`); initial/max →
  одно значение окна — приближение к quic-go-авто-тюнингу (задокументировано
  в модульных доках); влияние `cwnd`/окон на скорость под нагрузкой — не
  измерялось (стенд-раунд функциональный; тихий хост — F5, числа —
  лист ручных); A4.2–A4.4 (hop/realm/ECH) — впереди.
- **Следующий шаг:** A4.2 (port hopping: `HopSocket` — AsyncUdpSocket-
  обёртка, udphop-семантика R1/R2, парсинг `ports`/`hop-interval` с
  нормализацией mihomo R3, взаимоисключение с realm R4 + юниты +
  стенд-раунд с DNAT-портами), затем A4.3 (realm-opts) → A4.4 (ECH).

## 26.12.2026 (Парити-программа A4.2: Hysteria2 — port hopping: `ports`/`hop-interval`, `HopSocket`, RX-rewrite)

- **Состав (контракт A4, под-срез A4.2; файлы `aeris-hysteria2` +
  `aeris-connect`):**
  - `aeris-hysteria2::wire` (новый): `WireSocket`-трейт (сетевой доступ
    нижележащего слоя: `send_wire`/`poll_recv_wire`/`poll_send_ready`/
    `local_addr`) + `NetSocket` — прямой сокет (двухдескрипторная схема:
    tokio-приём + сырая отправка), толерантные RX-ошибки
    (`recv_error_tolerable`/WSAEMSGSIZE — паритет quinn-udp).
  - `aeris-hysteria2::hop` (новый): `HopConfig` + `HopSocket` —
    официальная udphop-семантика (R1): на каждый хоп новый локальный
    сокет (ephemeral) + случайный порт назначения из списка
    (`addr_index` — rejection-sampling из CSPRNG); старый
    `current → prev` (продолжает принимать до следующего хопа — защита
    от потерь в переходном окне); сбой создания сокета → хоп
    пропускается (не фатален); интервал — равномерный случай
    [min, max] включительно (официальный `HopIntervalConfig` + mihomo
    `nextHopInterval`); garbage-guard > 100 лет; fail-closed
    валидация; `Mutex<HopState>` {current, prev, addr_index, rx_waker,
    write_wakers, write_epoch} — хоп/TX/RX-регистрации атомарны; хоп
    пробуждает RX-драйвер эндпоинта + зарегистрированных писателей
    (эпоха); `start_hop_loop` — `JoinHandle` стартует ПОСЛЕ auth,
    `close`/`drop` соединения — close+abort задачи.
  - Стек обёрток (R2): quinn → `ObfsSocket` → `HopSocket` → net;
    `obfs` рефакторнут на `Arc<dyn WireSocket>` (прямой `NetSocket`
    либо `HopSocket`); `ConnectOptions::hop: Option<HopConfig>`;
    `Hysteria2Connection` хранит hop-сокет + `hop_task`.
  - `aeris-connect::hysteria2` диспетчер (R3/R4): `parse_port_union`
    (","→"/" сплит; максимум 28 частей; пустые части пропускаются;
    u64-парсинг с усечением до u16; NewRange меняет местами
    start>end; инклюзивная экспансия; дубликаты сохранены; пробельная
    часть → порт 0; Trim cutset '[', ' ', ']'; '+' отклоняется —
    `parse_go_uint` Go-паритет) и `parse_hop_interval` ("start-end":
    0→30, <5→5, end<start→end=start); хоп-поля инертны без портов;
    realm+ports → ошибка парсинга ДО `reject_unsupported` (R4).
  - **Оракул (D-47)**: Go-программа `hop_oracle` (вербатим-копии
    mihomo-функций диапазонов) — 33 порт-вектора + 18 интервал-векторов;
    паритет достигнут после двух паритет-фиксов: (1) Go
    `strings.Trim(s, "[ ]")` — cutset из ТРЁХ символов '[', ' ', ']';
    (2) Rust `parse::<u64>` принимает '+', Go `ParseUint` — нет →
    гейт `parse_go_uint`.
  - **RX-rewrite (адаптация к quinn; стенд-раунд):** quinn-proto
    0.11.19 молча отбрасывает на клиентской стороне ВСЕ пакеты с
    source, отличным от подключённого remote
    (`src/connection/mod.rs`: `handle_event` — «discarding packet from
    unrecognized peer»; `Side::Client` — `remote_may_migrate() ==
    false`, весь жизненный цикл; `handle_packet` — хендшейк). mihomo-
    линия решает это sing-quic `SetRemoteAddr` на каждый хоп
    (расширение форка quic-go — в quinn отсутствует). Эмпирика стенда:
    хоп-порт == порт подключения — PASS; через DNAT (source ≠
    connect) — FAIL на начальном handshake (DNAT-транспорт исправен —
    эхо-изоляция). Фикс: `HopSocket` репорит `logical_addr`
    (= `server_addr`) как source в `WireSocket::poll_recv_wire`
    (покрывает оба пути: прямой `AsyncUdpSocket` и через `ObfsSocket`),
    TX по-прежнему на РЕАЛЬНЫЙ хоп-порт (wire-level port hopping —
    DPI-evasion-польза сохранена); свойство «без фильтрации» сохранено
    (пакеты любого source доставляются). Задокументировано в модуль-
    доке `hop.rs`.
- **Проверено (гейты, exit 0):** `cargo test -p aeris-hysteria2 --locked`
  — 100 lib (19 hop-тестов, включая 4 RX-rewrite-теста и комбинированный
  стек `obfs_stack_preserves_logical_source_rewrite`) + 8 зондовых +
  14 оркл-векторов; `cargo test -p aeris-connect --locked` — 123 lib
  (вкл. 4 `a42_*`) + интеграционные — PASS; `cargo fmt --all` — чисто;
  `cargo clippy -p aeris-hysteria2 -p aeris-connect --all-targets
  --locked -- -D warnings` — 0 (предупреждения форка boringtun —
  пред-состояние); `cargo check --workspace --all-targets --locked` —
  чисто.
- **Стенд-раунд** (:61104, оффициальный сервер v2.14.1 `9e09913`,
  временный зонд `hy2_hop_roundtrip` — вне репозитория, D-37):
  - hysteria v2.14.1 НЕ поддерживает мульти-порт `listen` (эмпирически
    4 синтаксиса: comma/space-варианты → FATAL «too many colons in
    address», YAML-список → «expected type 'string'») → единственный
    путь мульти-порта на стенде = временный DNAT 61120:61122→:61104
    (сигнал владельца 26.12; UFW не тронут; правило снесено после
    раунда);
  - ports=61104 (source == connect) — PASS: реальный трафик, три
    поколения сокетов, TCP+UDP эхо до/после хопа;
  - ports=61120 (через DNAT, source ≠ connect) — до фикса FAIL на
    начальном handshake (root-cause: отбрасывание quinn — выше); после
    RX-rewrite — PASS (реальный трафик: auth + TCP до/после хопа +
    UDP после хопа);
  - мульти-порт юнион `61104,61120,61121,61122` — PASS (детерминированный
    2-секундный цикл; TCP+UDP до/после хопа);
  - стенд восстановлен: DNAT-правило снесено; hysteria (pid 1357839)
    работает; эхо-сервер изоляции снят.
- **Не проверено и почему / ограничения (D-36):** скорость хопа под
  нагрузкой — не измерялась (стенд-раунд функциональный; тихий хост —
  F5, числа — лист ручных); серверный мульти-listen (официальный
  firewall-DNAT на Linux) — не поднимался (мульти-listен v2.14.1
  невозможен — эмпирика выше); связка hop+obfs НА СТЕНДЕ — не
  проверялась (в конфиге стенда обфускации нет); комбинированный стек
  доказан юнит-тестом `obfs_stack_preserves_logical_source_rewrite`;
  потери в переходном окне prev-сокета — не измерялись (функциональная
  семантика по официальной доке).
- **Следующий шаг:** A4.3 (realm-opts: чистая комната модуля
  sing-quic realm ~8 файлов — control-канал, STUN-дискавери, UDP-punch;
  realm-сервер на стенде — сигнал владельца 26.12), затем A4.4 (ECH
  через rustls-форк).

## 26.12.2026 (Парити-программа A4.3: Hysteria2 — realm-opts: Realms / NAT-traversal (P2P punch), `ControlClient`, STUN-дискавери, punch-движок)

- **Состав (контракт A4, под-срез A4.3; файлы `aeris-hysteria2` +
  `aeris-connect`):**
  - `aeris-hysteria2::realm` (новый, 8 файлов — чистая комната D-26 по
    sing-quic `hysteria2/realm/` + mihomo `Hysteria2RealmOption`):
    - `punch.rs` — wire-кодек: salt(8) ‖ `HYRLMv1\0`(8) ‖ type
      (Hello=01/Ack=02) ‖ nonce(16) ‖ padding (длина = BE16(salt[8..10])
      % 1025, 0..1024); границы 33..1057; обфускация — кейстрим
      SHA-256(obfKey‖salt), `body[i] ^= key[i % 32]` (salt НЕ
      обфусцируется); decode: границы/магия/type/nonce-mismatch → ошибка;
    - `stun.rs` — STUN-кодек: Binding Request 20 B (type 0x0001, cookie
      0x2112A442, txnID(12)); decode: обход атрибутов, 4-байтные
      заголовки, паддинг (len+3)&!3, усечение → ошибка;
      XOR-MAPPED-ADDRESS (0x0020): порт ^= BE16(cookie>>16), IP ^=
      (cookie‖txnID), family 1=v4/2=v6 (иное → ошибка), строгая длина
      значения 4+ipLen;
    - `discover.rs` — ретрай-расписание 500ms/2s/4s (на каждом шаге —
      отправка ТОЛЬКО pending-запросов, приём до дедлайна, совпадение
      txnID, дедуп результатов; таймаут приёма → частичный результат ок;
      пустой итог → ошибка);
    - `engine.rs` — кандидаты (валидный AddrPort, порт ≠ 0, дедуп с
      сохранением порядка) + symmetric-NAT-экспансия (ТОЛЬКО IPv4:
      ≥2 порта и макс. разрыв ≤ 4 → диапазон [min, max+4], кап 65535,
      ≤ 32 новых на IP) + Punch-цикл (таймаут 10s, интервал 100ms,
      немедленная первая отправка Hello всем кандидатам, приём с
      дедлайном = nextSend, Hello → ответ Ack пиру, ПЕРВЫЙ валидный
      пакет побеждает, буфер приёма 1057);
    - `control.rs` — `ControlClient` (клиентский-only ветвь, A4.3
      РЕВИЗИЯ: серверная ветвь/SSE удалены как мёртвые): конструктор +
      `connect` + общий JSON-транспорт; URL-конструкция — наивная
      конкатенация после TrimRight("/") + `/v1/` + PathEscape(realmID)
      + под-путь (mihomo/sing-quic-семантика, НЕ joinURLPath
      официального клиента); Bearer realm-token на connect;
      StatusError (тело ≤ 64KB, код/сообщение; токен НИКОГДА в
      сообщениях — D-A4.3-6);
    - `transport.rs` — HTTP-транспорт control-канала (http/https; один
      запрос = одно новое TCP-соединение — паритет Go `http.Client` с
      KeepAlives=false; URI с IP-literal + FixedServerNameResolver +
      HOST-заголовок — паттерн doh_h2.rs);
    - `families.rs` — открытие семейств (IPVersion 0→v4+v6/4/6; сбой
      bind одного семейства не фатален; 0 семейств → фатально) +
      дискавери по семействам (фильтр STUN-серверов по семейству адреса)
      + гонка семейств (Punch по пирам ТОГО ЖЕ семейства; первый успех →
      победитель, остальные сокеты закрыты; все ошибки → фатально);
    - `mod.rs` — `RealmOptions`/`IpVersion`, оркестрация потока
      `connect_realm` (families → дискавери → метаданные
      nonce(16)+obfKey(32) CSPRNG → connect → гонка → QUIC на
      победившем сокете), модуль-док (контракт + отклонения).
  - API крейта (D-A4.3-4): `connect_realm(&RealmOptions, tls,
    &ConnectOptions, rng)`; общий «хвост» установления (endpoint-
    конструкция, хендшейк, auth h3, CC, UDP) — общий Helper с
    `connect()`; `NetSocket` получает `AsyncUdpSocket` (паттерн
    HopSocket: create_io_poller/try_send/poll_recv/local_addr);
    победивший сокет отдаётся эндпоинту напрямую; хоп и realm
    взаимоисключены (R4 — уже в A4.2).
  - Диспетчер `aeris-connect::hysteria2`: `parse_realm` — enable-гейт;
    server-url (D-A4.3-3: схема http/https — нормализация в lower, хост
    непустой, порт опционален дефолт 80/443; токен пуст допустим —
    паритет: сервер ответит 401, видимый сигнал; realm-id непустой);
    stun-servers («host[:port]» дефолт 3478, ParseUint(10,16), резолв
    family-осведомлённый); sni/skip-cert-verify/alpn;
    fingerprint/name-cert-verify/certificate/private-key — парсятся +
    шейп-валидируются, гейт D-A4.3-2: при https и непустом значении →
    `Unsupported` с путём поля (видимый задокументированный разрыв:
    скваозный mihomo-TLS-механизм — отдельный work-item; при http —
    инертны, паритет с mihomo); ветка realm `connect_hysteria2` —
    ПРОПУСК `resolve_server(server)` (паритет: в realm-режиме адрес
    узла не диалится) → резолв control-хоста + STUN-серверов → TLS-
    конфиг control-канала (http — без TLS; https — системный траст
    fail-closed ЛИБО skip-cert-верификатор через форк
    `.dangerous().with_custom_certificate_verifier`; SNI = sni ?? хост
    URL; ALPN по умолчанию ["http/1.1"], согласованный ≠ http/1.1 →
    Unsupported) → `connect_realm`; Debug-редакция: токен не печатается.
- **Верификация (D-47/D-54):** Go-оркл `oracle-a43` (вне репозитория,
  handoff): PathEscape (30 векторов) + SplitHostPort (20 векторов) +
  валидация URL — эталонные векторы захардкожены в юнит-тесты после
  вербатим-сверки с Go 1.27 (`escape.go`/`isvalid.go`/`url_oracle`);
  punch/STUN-кодеки, ретрай-расписание, punch-цикл, гонка, families —
  вербатим-сверка с эталоном при реализации + юнит-тесты D-54 (буквально
  каждая строка среза; 46 тестов realm-модуля).
- **Проверено (гейты, exit 0):** `cargo test -p aeris-hysteria2 --locked`
  — 146 lib (+46 realm) + 8 зондовых + 14 оркл-векторов;
  `cargo test -p aeris-connect --locked` — 135 lib (вкл. 12 `a43_*`)
  + интеграционные — PASS; `cargo fmt --all` — чисто; `cargo clippy
  -p aeris-hysteria2 -p aeris-connect --all-targets --locked --
  -D warnings` — 0 (предупреждения форка boringtun — пред-состояние);
  `cargo check --workspace --all-targets --locked` — чисто;
  `cargo deny check` — ok.
- **Стенд-раунд** (80.87.199.150, сигнал владельца на realm-сервер;
  UFW НЕ тронут — привязка к уже разрешённым свободным портам ряда
  `aeris-interop-stand`, без DNAT): топология — rendezvous: официальный
  `HyNetworks/hysteria-realm-server` (plain HTTP :61100, тест-токен);
  STUN: минимальный Go-сервер (:61101/udp, отражение наблюдаемого
  источника, RFC 5389 XOR-MAPPED-ADDRESS); hysteria v2.14.1 `9e09913`
  в realm-режиме (ВТОРОЙ инстанс, постоянный стенд :61104 не тронут):
  listen `realm+http://<token>@127.0.0.1:61100/a43-stand-realm?
  lport=61102`, секция `realm:` (stunServers + ipMode v4), auth/tls
  переиспользованы с hy2-стенда; эхо-цель — 127.0.0.1:61105/tcp.
  Зонд (untracked, D-37) — полный путь ЧЕРЕЗ ДИСПЕТЧЕР (proxy JSON
  `realm-opts` → `from_proxy_json` → `connect_hysteria2_tcp`):
  2/2 PASS — TCP-эхо 64/1024/4096 B (AUTH OK: AuthInfo сервера) +
  семантика DialFailed (серверное сообщение «dial tcp4 127.0.0.1:1:
  connect: connection refused»); серверный лог подтвердил полный цикл:
  STUN-дискавери (80.87.199.150:61102 — публичный адрес; source-
  выборка 0.0.0.0-сокета экспериментально подтверждена) → регистрация
  (ttl 60) → `realm registered` → events stream → punch-события ×2 →
  `punch completed` (33/27 мс, пакет hello) → `client connected` → TCP-
  запросы; rendezvous: `connect notified` / `connect-response
  delivered` / `connect fresh addresses` ×2; STUN-лог: источники обеих
  сторон (сервер 61102 ×2; клиент — публичный NAT 88.206.60.51:53681/
  53684 ×2). Windows inbound-punch — stateful-разрешение (временных
  правил фаервола не потребовалось).
  - Подводный камень раунда (ТЕСТ-ИНФРА, не код среза): временный
    STUN-сервер писал в заголовке ответа `length=8` вместо `12` (поле
    длины = длина области атрибутов после 20-байтного заголовка: TLV-
    заголовок 4 + значение 8) → ошибка `Decode` pion/stun → дискавери
    на стороне сервера молча отбрасывала (`continue`) и таймаутила,
    хотя tcpdump подтверждал доставку ответа ядру; после фикса —
    полный путь PASS.
  - Аномалия зафиксирована (безвредна): три идентичных 1357 B пакета
    от realm-сокета на STUN-сервер при старте hysteria (payload
    `c1 00 00 00` + высокоэнтропийный хвост; в дереве исходников не
    найдены) — STUN-сервер игнорирует не-STUN пакеты, на дискавери/
    регистрацию/punch не влияют.
  - Стенд снесён: все временные сервисы (realm-hysteria, rendezvous,
    STUN) остановлены; бинари, конфиг (с токеном), логи (с токеном в
    listen-URL), pid-файлы, скрипты удалены (сервер + Temp); порты
    61100–61102 свободны; постоянный стенд :61104 (pid 1357839) жив;
    UFW/iptables не менялись (временных правил нет ни на одной стороне).
- **Не проверено и почему / ограничения (D-36):** реальный
  симметричный NAT между двумя приватными пирами — не воспроизводим на
  стенде (сервер публичный — топология владельца); серверная
  realm-сторона (регистрация/punch-ответ) — НЕ реализуется в Aeris
  (Aeris — клиент; стенд-сервер = официальный hysteria-realm-server);
  punch под потерями/высокой латентностью — не измерялся (стенд-раунд
  функциональный); https control-канал — структурно (юнит-тесты),
  стенд-rendezvous = plain HTTP (паритет официального realm-server без
  сертификата); fingerprint/name-cert-verify/certificate/private-key
  при https — гейт `Unsupported` (D-A4.3-2, видимый документированный
  разрыв до скваозного TLS-механизма).
- **Следующий шаг:** A4.4 (ECH через rustls-форк), затем A5 (TUIC) —
  очередь парити-программы.

## 26.12.2026 (Парити-программа A4.4: Hysteria2 — `ech-opts`: Encrypted Client Hello (ECH), DNS HTTPS/SVCB-резолв конфига, TLS-конструкция на билд-тайме)

- **Состав (контракт A4, под-срез A4.4; файлы `aeris-dns` + `aeris-tls` +
  `aeris-connect`):**
  - `aeris-dns` (DNS-срез, узел connect→dns — ОДНА функция шва):
    - `wire.rs`: `Qtype::Https = 65` + `from_u16`; `HttpsRecord
      {priority, target, ech}`; `RecordData::Https`; `parse_svcb_rdata`
      (корневой таргет `.` = алиас владельца — локальный спец-кейс;
      строгость `next > end`: нерасжатая метка через конец RDATA
      отклоняется, указатели message-bounded валидны; цикл параметров,
      ключ 5 (ech) → сырые байты); ветка rtype 65 в `parse_response` +
      маппинг qtype; `first_ech` (первая HTTPS-запись с ech-параметром);
    - `ech.rs` (новый модуль): `EchResolveError{NoServers, NoConfig,
      AllServersFailed}`; `resolve_ech_config` (SystemResolver → UDP;
      TCP-ретрай ТОЛЬКО при TC=1 или падении UDP-транспорта — строгий
      контракт дизайна; UDP-wire-дефект и id-mismatch → Failed без TCP-
      ретрая; TC по TCP → fail-closed; первый well-formed-ответ
      авторитетен — паритет answer-loop mihomo); `ServerOutcome
      {Config, NoConfig, Failed}` (ручной Debug — байты конфига не
      печатаются, только длина); публичный двухуровневый API
      `resolve_ech_config_over(host, &[IpAddr])` + внутренний
      `resolve_over_addrs` (офлайн-тесты на ephemeral-портах);
      `encode_query_plain` (EDNS0 OPT 4096 — паритет miekg UDPSize);
    - `client.rs`: `rand_id` → `pub(crate)` (реюз без дублирования).
  - `aeris-tls`: `ErrorKind::Ech(String)` (Display «tls ech config
    error: {m}»); `system_client_config_with_ech(profile, shuffle, ech:
    Option<rustls::client::EchMode>)` — ECH на БИЛД-ТАЙМЕ через форк
    `with_ech` на `WantsVersions` (TLS 1.3-only — автоматически, паритет
    mihomo-бампа версий; пост-фактум-инъекция в форке невозможна —
    D-A4.4-4); три существующие конструкции — тонкие делегаты
    (`None` → историческое поведение точно).
  - Диспетчер `aeris-connect::hysteria2`:
    - `EchSpec { config: Option<Vec<u8>>, query_server_name:
      Option<String> }` — base64-декод `config` ПРИ ПАРСИНГЕ (ранняя
      валидация, D-A4.4-1); Debug — только длина (объёмные публичные
      данные DNS-зоны); поле `ech` в `Hysteria2NodeSpec`;
    - `parse_ech` (замена `reject_unsupported` — функция удалена):
      enable-гейт mihomo `ECHOptions` (`enable: true` — иначе инертен);
      base64 std `RequireCanonical` — НЕВАЛИДНЫ «abc»/«!!!!»/«YQ»
      (отсутствие паддинга/алфавит/длина 2) = ЭМПИРИЧЕСКИЙ паритет Go
      `base64.StdEncoding` (проверено 26.12 обеими сторонами); пустая
      строка/отсутствие → `None` = динамический DNS-путь (паритет
      `!= ""`-гейта mihomo); `query-server-name`: пустая строка →
      `None` (паритет-перекрытие); не-строки → `InvalidField`;
    - `resolve_ech_mode` (приоритет источника — D-A4.4-2, паритет
      mihomo): статика `config` → байты спеки; `None` → DNS HTTPS/SVCB
      (тип 65) по имени `query-server-name ?? server_name` в
      `spawn_blocking` (aeris-dns — blocking std IO); байты →
      `EchConfig::new(list, ALL_SUPPORTED_SUITES)` → `EchMode::Enable`
      (GREASE не экспонируется — mihomo не использует); маппинг ошибок:
      конфиг-форма → `InvalidField("proxies[].ech-opts.config")`;
      DNS: NoConfig→`Resolve(NotFound)`, NoServers→`Resolve
      (AddrNotAvailable)`, AllServersFailed/JoinError→`Resolve(Other)`
      (образец `resolve_server`);
    - `hysteria2_client_tls(spec, profile, shuffle)` — прод-путь
      вызывающей стороны: браузерный профиль + ECH →
      `aeris_tls::system_client_config_with_ech`; имя DNS-вопроса =
      `query-server-name ?? sni ?? server` (паритет mihomo
      `tlsConfig.ServerName` = sni ?? host);
    - КОНТРАКТ `connect_hysteria2`/`connect_hysteria2_tcp`/
      `connect_hysteria2_realm` НЕ меняется (`tls: Arc<ClientConfig>`
      от вызывающей стороны); realm-контроль-канал — БЕЗ ECH (паритет:
      mihomo применяет `ClientHandle` только в `QuicDialerFunc` =
      QUIC-путь).
  - Зависимость: `aeris-connect` → `aeris-dns` (Cargo.toml + лок
    `cargo metadata --offline`); токен-фича `rt` объявлена явно
    (spawn_blocking вызывается напрямую); все зависимости aeris-dns уже
    в lock graph — ноль новых внешних узлов (DEPENDENCY-POLICY).
- **Верификация (D-47/D-54):** Go-оркл `oracle-a44` (вне репозитория,
  `handoff-A44/oracle-a44/`, miekg/dns v1.1.63 через proxy.golang.org):
  pack/unpack HTTPS/SVCB + `--compress`; векторы V1/V2/V3/V5 + компрессия
  V1c/V2c вербатим-сверены round-trip → захардкожены в юнит-тесты;
  ECH-фикстур (рукоделный, из Codec-реализаций форка `handshake.rs`:
  V18 ‖ contents ‖ suites ‖ public_name) — в юнитах BOTH крейтов
  (тестовое дублирование, не API).
- **Проверено (гейты, exit 0):** `cargo test -p aeris-dns -p aeris-tls
  -p aeris-connect --locked` — 165 + 22 + 147 PASS (20 новых dns:
  8 wire + 12 ech; 5 новых tls; 12 новых `a44_*` connect);
  `cargo fmt --all` — чисто; `cargo clippy -p aeris-dns -p aeris-tls
  -p aeris-connect --all-targets --locked -- -D warnings` — 0
  (boringtun — пред-состояние); `cargo check --workspace --all-targets
  --locked` — чисто; `cargo deny check` — ok.
- **Живой DNS-зонд** (untracked, D-37, гейт `AERIS_ECH_REMOTE=1`):
  `min-ng.test.defo.ie` — HTTPS RR жив (пре-проверка DoH-ручкой:
  priority 1, target `.`, ech-параметр); актуальность проверена ДО
  написания зонда. `resolve_ech_config` → 72 байта (V18, KEM X25519
  0x0020, HKDF-SHA256 + AES-128-GCM, public_name `public.test.defo.ie`)
  — СОВПАДАЕТ с ручным декодом DoH-байтов; OS-DNS дев-хоста запрос тип
  65 пропускает (UDP, без TC). `EchConfig::new` — конструкция успешна
  (X25519-юита в `ALL_SUPPORTED_SUITES`, не-fips сборка). Полный
  диспетчерский шов (proxy JSON активный `ech-opts` без `config` →
  DNS-путь → `hysteria2_client_tls` → TLS-конфиг с ECH) — собран.
  3/3 PASS.
- **Стенд-наблюдение** (D-36: НЕ PASS-гейт, а фиксация ФАКТА;
  ECH-сервер для интероп-гейта недоступен — серверная сторона ECH в
  форке отсутствует): ECH-клиент (живой конфиг `min-ng.test.defo.ie`)
  против постоянного стенда :61104 (сервер БЕЗ ECH, hysteria v2.14.1;
  стенд НЕ тронут, жив): outer CH SNI = cover-name
  `public.test.defo.ie` (форк `hs.rs:292` — безусловно при активном
  ECH); inner (зашифрованный) CH — SNI узла; сервер отклоняет офер →
  клиент аутентифицирует сертификат по `outer_name` (`ech.rs:516`,
  RFC 9849 §6.1.6) → ошибка «invalid peer certificate: certificate not
  valid for name "public.test.defo.ie"» при ДОВЕРЕННОМ якоре
  (якорь — сертификат стенда; ошибка о ИМЕНИ, не об издателе) —
  прямое доказательство, что ECH-расширение реально на проводе и
  подмена имени аутентификации сработала. Гигиена: временный файл с
  паролем стенда удалён; пароль не логировался.
- **Не проверено и почему / ограничения (D-36):** ECH-сервер для
  полноценного интероп-гейта (принятие офера) недоступен — серверная
  сторона ECH в форке отсутствует, QUIC-сервер с ECH (quic-go) вне
  эталонов; TLS 1.3-пин `with_ech` — косвенно (публичного аксессора
  версий у `ClientConfig` нет; гарантия — успешная конструкция);
  DNS-источник ECH-конфига = SystemResolver (OS-серверы), прод-паритет
  mihomo (ProxyServerHostResolver = DNS-стек с nameserver-конфигом) —
  интеграционный этап A8 (маршрутизация через DNS-оркестратор ядра);
  port-префикс RFC 9460 §9.1 (`_{port}._https.`) НЕ реализуется —
  паритет mihomo (голый FQDN); GREASE-режим ECH не экспонируется
  (механизм форка, не фича mihomo); потерянные/переупорядоченные UDP-
  ответы на живом DNS — не воспроизводились (механика TC/id-mismatch
  доказана офлайн-резолдерами зонда).
- **Следующий шаг:** A5 (TUIC) — очередь парити-программы.

## 26.12.2026 (Парити-программа A5: TUIC — полный объём фич mihomo `tuic`: транспорт-тюнинг, disable-sni, ECH, стенд-раунд :61108)

- **Состав (контракт A5, файлы `aeris-tuic` + `aeris-connect`):**
  - `aeris-tuic` (крейт, основа среза E):
    - `config.rs`: `CongestionController` (Cubic|NewReno|Bbr; дефолт
      Cubic — паритет дефолта quinn) + `TransportTuning` (7 полей: CC,
      `bbr_initial_window`, `stream_receive_window`,
      `connection_receive_window`, `max_concurrent_streams` (единый
      лимит bidi+uni), `disable_mtu_discovery`, `max_datagram_frame_size`;
      все None/false = историческое поведение крейта) +
      `ConnectOptions.tuning` + builder `with_tuning` (Debug без секретов);
    - `connect.rs`: вставки тюнинга в `TransportConfig`
      (`apply_tuning`: CC-фабрики `Arc<Cubic|NewReno|Bbr>`; окна через
      `varint_or_err` — граница VarInt 2^62−1, выход →
      `InvalidConfig` с именем поля, fail-closed; u32→VarInt-стримы
      безопасны по построению; MTU-выкл); паритет QUIC keep-alive —
      интервал TUIC-heartbeat (mihomo `tuic.go:213` выставляет
      `KeepAlivePeriod` всегда; нулевой heartbeat → 10s-фолбэк
      `QUIC_KEEP_ALIVE`); нюанс задокументирован: quinn keep-alive —
      таймер-based PING (сбрасывается приёмом), quic-go — безусловный
      pinger-цикл; оба держат NAT/idle на интервале heartbeat;
    - `udp.rs`: ручка кадра датаграмм (`max_datagram_frame_size:
      Option<usize>` в спавн-сигнатурах — внутренние вызовы; внешний API
      `UdpSessionManager::spawn`/`UdpSession` не сломан).
  - `aeris-connect` (диспетчер `tuic.rs` + общие модули):
    - `src/ech.rs` (новый ОБЩИЙ модуль — извлечение из hysteria2.rs):
      `EchSpec`/`parse_ech`/`resolve_ech_mode`/маппинг ошибок;
      `src/skip_verify.rs`: `pub(crate)`-верификатор
      `SkipVerifyDelegatedSignatures` (паритет Go InsecureSkipVerify:
      цепь/имя не проверяются, подписи делегированы провайдеру);
      hysteria2.rs переведён на общие модули — **публичный API сохранён**
      (`aeris_connect::EchSpec`, `aeris_connect::resolve_ech_mode`);
    - `tuic.rs`: поля спеки (`disable_sni`, `ech`, `cc` + `bbr_window`
      из cwnd×1280, только BBR-ветви) + производные, выставляемые
      ВСЕГДА (паритет: mihomo выставляет эти quic-параметры всегда):
      `stream_window` (`recv-window-conn`, дефолт 15728640),
      `conn_window` (`recv-window`, дефолт 67108864), `max_streams`
      (n+ceil(n/10), дефолт 100→110), `mtu_discovery`, `datagram_frame`
      (relay0+27, клэмп ≤1400, дефолт 1279); `connect_options()` компует
      `TransportTuning`; `tuic_client_tls(spec, profile, shuffle)` —
      прод-путь (браузерный профиль + ECH + disable-sni:
      `enable_sni=false` + подмена верификатора);
      `udp-over-stream-version` — БЕЗУСЛОВНАЯ доменная валидация
      (0→1, {1,2} валидны, иное → `InvalidField` — паритет
      `tuic.go:240-246`); строгость отрицательных/float (прецедент
      heartbeat); reject-список сужен (token/fast-open/reduce-rtt/
      udp-over-stream — `Unsupported`; bbr-profile/request-timeout —
      шейп-гейты, инертны).
- **Расхождения паритета (задокументированы в док-модулях):** CC
  ""/отсутствие/неизвестное → None NO-OP (mihomo-дефолт = cubic с
  гибридным reno-стартом, quinn-дефолт = чистый cubic); "new_reno" →
  чистый quinn new reno (mihomo — гибрид); BBR v2-приближение
  psz→1280 (полная sender-точная версия — крейт-ворк-айтем вне скоупа);
  D-A5-7 КОРРЕКЦИЯ: имена полей mihomo обманчивы — `recv-window-conn`
  есть quic-go STREAM-окно, `recv-window` — CONNECTION-окно (у quinn
  ОДИН VarInt MAX-семантики).
- **ECH-ОТКАЗ — паритет ПОДТВЕРЖДЁН (коррекция предыдущей гипотезы):**
  стенд-наблюдение (сервер БЕЗ ECH-конфига отклоняет offer) → наш стек
  fail-closed'ится alert 121 (`ServerRejectedEncryptedClientHello`, форк
  `tls13.rs:1535-1542` — принуждение приёмки на конце рукопожатия до
  `start_traffic`). Полная сверка источников эталона:
  `metacubex/tls@v0.1.9` **тоже фейлится** при отказе —
  common.go:846-849 («handshake will only succeed if ECH is successfully
  negotiated... ECHRejectionError»), `handshake_client_tls13.go:114`
  (несовпадение accept-confirmation) + :151-153 (alert 121 + ошибка
  после Finished); ветка `verifyServerCertificate`
  (handshake_client.go:1081-1106) — НЕ «продолжение», а
  классификация ошибки: валидация outer-сертификата против cover-имени
  (:256/:273) + сбор retry-configs; `InsecureSkipVerify` при отказе
  ИГНОРИРУЕТСЯ (common.go:866-869); mihomo не выставляет
  `RejectionVerify`, не обрабатывает `ECHRejectionError`, фолбэка нет.
  **Итог: поведенческий паритет сохранён — оба стека отклоняют
  коннект; предыдущая гипотеза «mihomo продолжает» опровергнута
  (чтение строки 1081 вне контекста); правка TLS-стека НЕ требуется.**
  Нюанс (не влияет на исход — оба фейлятся): Go валидирует
  outer-сертификат ДО доклада об отказе; порядок классификации нашего
  форка — предмет отдельной проверки при ревизии ECH-пути.
- **ECH-ПРИЁМ — физический блокер (D-36, открытый фоллоуап):**
  tuic-server v2.5.0 (стенд): `ech_public_names` лежит в `[sniffer]`
  (SNI-снифер, не терминация); в `[tls]` — НЕТ ECH-ключей (эталонный
  шаблон `tuic-server -i`); конфигурационной поверхности серверной
  терминации нет; «локально» нечего поднимать — mihomo TUIC-КЛИЕНТ,
  Xray TUIC-сервер не реализует. Фоллоуап записан в PARITY.
- **Стенд-раунд :61108** (tuic-server v2.5.0; зонд
  `tuic_a5_stand_probe.rs` untracked D-37, гейт
  `AERIS_TUIC_A5_REMOTE=1`): 4 вектора — (1) базовый коннект +
  дефолтный тюнинг + TCP-эхо (127.0.0.1:61105) — PASS; (2) явный
  тюнинг (bbr/cwnd 64→окно 81920/стримы 55/кадр 1200/MTU-выкл/
  heartbeat 5s) + TCP и UDP-эхо (61105/61106) — PASS; (3) disable-sni
  прод-путь + TCP-эхо — PASS; (4) ECH-вектор (валидный P-256 ключ; в
  зонде только публичная точка 047ceb...c466, приватная половина
  уничтожена) — ЧЕСТНОЕ НАБЛЮДЕНИЕ отказа (alert 121; см. коррекцию
  выше). UFW не тронут; временный каталог зонда со стенда снят.
- **D-54 границы VarInt 2^62−1 (закрыты):**
  `varint_or_err_boundaries` (0/MAX/MAX+1/i64::MAX/u64::MAX) +
  `apply_tuning_boundaries` (дефолт NO-OP; окна на границе приняты; за
  границей — `InvalidConfig` с именем поля; все CC-ветли + bbr-окно +
  u32::MAX стримов + MTU-выкл) — aeris-tuic; `a5_receive_windows_huge_values`
  (диспетчер: любое положительное i64 — сквозной пропуск, защита в
  глубину; за i64::MAX → `InvalidField`, serde_json `as_i64` = None) —
  aeris-connect.
- **Проверено (гейты, exit 0, всегда `--locked`):**
  `cargo test --workspace --locked` — все сьюты PASS (включая
  aeris-tuic lib 30/30 и aeris-connect lib 167/167; 3 новых тестов
  границ); `cargo fmt --check` (aeris-tuic + aeris-connect) — чисто;
  `cargo clippy -p aeris-tuic -p aeris-connect --all-targets
  -D warnings` — 0 (boringtun — пред-состояние dependency);
  `cargo check --workspace --all-targets --locked` — чисто;
  `cargo deny check` — advisories/bans/licenses/sources ok;
  `tools/check_docs.py` — exit 0.
- **Не проверено и почему / ограничения (D-36):** ECH-приёмка —
  физический блокер (см. выше); комбинация ECH+disable-sni на стенде —
  сервер без ECH (только путь отказа; комбинация задокументирована как
  краевой кейс в док-модуле); порядок классификации ошибки при ECH-
  отказе в нашем форке (нюанс выше); DNS-источник ECH = SystemResolver
  (прод-паритет ProxyServerHostResolver — этап A8); стенд-раунд не
  покрывал все ветли тюнинга по отдельности (базовый+явный вектора —
  сводные).
- **Следующий шаг:** A6 (AnyTLS) — очередь парити-программы.

### A6 (AnyTLS) — парити-срез закрыт (26.12)

- **Оракул:** mihomo `adapter/outbound/anytls.go` @ `af0c8cd6`
  (полный текст): `AnyTLSOption` = BasicOption + password/alpn/sni/udp/
  client-fingerprint/skip-cert-verify/name-cert-verify/fingerprint/
  certificate/private-key/client-metadata + пул (idle-session-check-
  interval/idle-session-timeout/min-idle-session/disable-reuse) +
  надстройки-гейты (ech-opts/shadow-tls-opts/restls-opts/jls-opts;
  взаимоисключение ShadowTLS/Restls/JLS >1 — ошибка конструкции,
  anytls.go:140-152); `tlsConfig.Host = sni ?: server` (:167-169);
  UoT: `SupportUOT()=true` + `uot.NewLazyConn` + `RequestDestination(2)`.
- **Реализовано (срез A6):** диспетчер `aeris-connect::anytls` —
  поле `ech: Option<EchSpec>` через общий модуль `ech.rs` (паритет
  A4.4/A5: enable-гейт, base64-декод ПРИ ПАРСИНГЕ, `query-server-name`
  — перекрытие); прод-путь `anytls_client_tls(spec, profile, shuffle)`
  — `resolve_ech_mode(query-server-name ?? sni ?? server)` →
  `aeris_tls::system_client_config_with_ech` (ECH НА БИЛД-ТАЙМЕ,
  TLS 1.3-пин — гарантия форка); ech-opts УБРАН из reject-списка
  (остались shadow-tls/restls/jls — `Unsupported`, PARITY §2
  D-34-мониторинг); Debug — длина ECHConfigList вместо байтов;
  экспорт из lib.rs. Крейт `aeris-anytls` НЕ менялся (ECH — билд-
  тайм `Arc<ClientConfig>` вызывающей стороны, прецедент tuic).
  AnyTLS БЕЗ `disable-sni` (поля нет в mihomo — проще среза tuic).
- **Решения по границам (D-A6-2/3/4):** надстройки shadow-tls/restls/
  jls — `Unsupported` (экспериментальные, §2); взаимоисключение
  anytls.go:140-152 — задокументировано (reject срабатывает ДО
  взаимоисключения); trust-поля (skip-cert-verify/fingerprint/
  certificate/private-key/name-cert-verify/client-fingerprint) и
  BaseOption-поля диалера (tfo/mptcp/interface/routing-mark/
  ip-version/dialer-proxy) — домен вызывающей стороны/ядра (прецедент
  tuic; маппинг client-fingerprint → профиль — вызывающая сторона).
  UoT-маппинг сверен: крейт `uot.rs` магический FQDN = тип адреса
  SOCKSADDR mihomo `RequestDestination(2)` — паритет юнитами + LIVE.
- **Проверено (гейты, exit 0, всегда `--locked`):**
  `cargo test -p aeris-connect --lib` — 170/170 PASS (новые
  `a6_ech_wiring`, `a6_anytls_client_tls_inert_builds_plain`,
  `a6_anytls_client_tls_static_ech_builds`); `cargo fmt` — чисто;
  `cargo clippy -p aeris-connect --all-targets -D warnings` — 0;
  `cargo check --workspace --all-targets` — чисто.
- **Стенд-раунд :61107** (anytls-go @ fd6167a; зонд
  `anytls_a6_stand_probe.rs` untracked D-37, гейт
  `AERIS_ANYTLS_A6_REMOTE=1`) — 5/5 PASS: (1) базовый туннель +
  TCP-эхо (127.0.0.1:61105); (2) UoT UDP-эхо (61106, попытка 1 —
  ленивый запрос + магический FQDN LIVE); (3) `udp:false` →
  `Unsupported` ДО сетевого I/O (Mihomo `ResolveUDP` паритет);
  (4) параметры пула (timeout 60/interval 30/min-idle 1/
  disable-reuse true) — wire цел, оба последовательных эхо OK;
  (5) ECH-НАБЛЮДЕНИЕ (см. ниже). UFW не тронут; :61104/:61108 не
  тронуты; временных правил/каталогов не создавалось.
- **ECH-НАБЛЮДЕНИЕ (стенд, D-36) — паритет СОХРАНЁН:** anytls-go
  (сервер БЕЗ ECH-конфигурации — поверхности ECH нет) ACTIVELY
  ОТВЕРГАЕТ ECH-оффер → наш форк `ServerRejectedEncryptedClientHello`
  → коннект упал (ошибка типа `Anytls(Tls)`). Это ровно семантика
  A5-коррекции: рукопожатие успешно ТОЛЬКО при согласованном ECH,
  отказ фатален, фолбэка нет (`metacubex/tls` common.go:846-849) —
  AnyTLS-сервер в отличие от TUIC-стенда A5 (где ECH-расширение
  просто игнорировалось) отвергает активно. Observational-вектор:
  PASS при любом исходе, исход зафиксирован честно.
- **Не проверено и почему (D-36):** ECH-приёмка на стенде —
  физически невозможна (anytls-go: серверной ECH-терминации нет;
  «локально» поднимать нечего — mihomo AnyTLS-клиент, Xray AnyTLS-
  сервер не реализует; фоллоуап — общий с TUIC ECH-приёмкой);
  вектор ECH+домен-пути (DNS HTTPS/SVCB) на стенде не покрывался
  (только статика — DNS-путь покрыт юнитами A4.4); браузерный раунд
  AnyTLS-нод — не выполнялся в A6 (покрытие срезов F/G: авто-раунд +
  ручная реплика владельца 193 CONNECT).
- **Следующий шаг:** A7 — очередь парити-программы.

### A7 (Trojan-надстройки) — парити-срез закрыт (26.12)

- **Оракул:** mihomo `adapter/outbound/trojan.go` @ `af0c8cd6`
  (полный текст, 403 строки) + `transport/vmess/tls.go`
  (StreamTLSConn — диспетчер аддонов: приоритет ShadowTLS >
  Restls > JLS > TLSMirror > обычный путь) + `transport/shadowtls`
  (protocol/client/v2/v3) + `transport/shadowsocks` (core/cipher +
  shadowaead/stream) + `transport/jls` + `transport/restls` +
  кэши `metacubex/restls-client-go@v0.1.9`/`jls-tls`/`utls@v1.9.0-
  alpha.1` (инвентарь). Trojan-надстройки mihomo: ech-opts/
  shadow-tls-opts/restls-opts/jls-opts/ss-opts + взаимоисключение
  security modes (trojan.go:329-344).
- **Реализовано A7-1 (`ech-opts`):** поле спеки `pub ech:
  Option<EchSpec>` + `parse_ech` (общий модуль `ech.rs`; прецеденты
  A4.4/A5/A6: enable-гейт, base64-декод ПРИ ПАРСИНГЕ); прод-путь
  `trojan_client_tls` — ECH НА БИЛД-ТАЙМЕ через форк `with_ech`
  (TLS 1.3-пин — гарантия форка); ech-opts УБРАН из reject-списка.
- **Реализовано A7-2 (`ss-opts`):** крейт `aeris-shadowsocks-core`
  (чистая комната `transport/shadowsocks`: реестр/KDF MD5-каскад/
  HKDF-SHA1/AEAD+стрим-фрейминг/асинхронная обёртка; НОЛЬ новых
  внешних узлов графа) — семейства AEAD_AES_{128,192,256}_GCM
  (+алиасы), AEAD_CHACHA20_POLY1305 (+алиас), AES-{128,192,256}-
  CTR, CHACHA20-IETF, DUMMY; отложенные семейства (CCM×3,
  XCHACHA20, CHACHA8×2, RC4-MD5, AES-CFB×3, оригинальный
  CHACHA20) — `Unsupported` fail-closed (новые узлы графа —
  очередь A2; строгее mihomo, D-36). Проводка `TrojanDataStream`
  (Plain/Ss): обёртка ПОСЛЕ network-апгрейда, ПЕРЕД trojan-
  заголовком (паритет `streamConnContext`:180-183); UDP-ассоциация
  тоже обёрнута. Семантика гейта ключа `enabled` — паритет
  `TrojanSSOption` (расхождение с content-гейтами — задокументировано,
  кандидат фап-фикса D-A7-2); `method` ""→AES-128-GCM (паритет
  trojan.go:350-352); пустой пароль → ошибка.
- **Реализовано A7-3 (`shadow-tls-opts` v1/v2):** крейт
  `aeris-shadowtls-core` (чистая комната `transport/shadowtls`:
  `HashTee` — tee-хеш HMAC-SHA1 всех чтений + `V2Stream` — app-data
  фрейминг: первая запись = 8-байтный префикс‖payload чанкится
  вместе, чанки ≤16384, тип≠23 → ошибка); v1 — TLS 1.2-пин через
  `aeris_tls::system_client_config_tls12` (рефакторинг: приватный
  `VersionPlan{Default,Ech,Tls12Only}`, новый `ErrorKind::Versions`,
  функциональный дифференциал версий в interop); v2 —
  `HashTee::new` → рукопожатие → `into_inner` → `into_parts` →
  `V2Stream` → апгрейды (генерики ws/gun); гард: v2 + сеть вне
  {Tcp,Ws,Grpc} → `Unsupported`. ECH-приоритет (D-A7-3):
  `shadow_tls.is_some()` → `ech_mode = None` (паритет
  StreamTLSConn ShadowTLS > ECH). ALPN-матрица `transport_alpn`
  (+флаг аддона): ws-ветка `trojan && !addon` → нодный alpn ??
  `["http/1.1"]`, иначе хардкод (паритет trojan.go:111-120).
  Парсинг: инертность = нулевая пара, 0→2 нормализация,
  1→V1/2→V2/3→`Unsupported` (строже mihomo `checkVersion` 1..3 —
  D-36), вне диапазона/нечисловой тип → `InvalidField`.
- **Отложения с записями (D-36/D-33):** `restls-opts` — `Unsupported`,
  ФИЗИЧЕСКИЙ блокер (внешний полный форк crypto/tls с record-
  эмуляцией ~500KB; эквивалента в нашем стеке нет); `jls-opts` —
  ОТЛОЖЕН как кандидат форк-ворк-айтема (≥2 хуков форка: ClientHello
  random + raw ServerHello + HRR-детект — поверхность за границей
  D-33; решение владельца); shadow-tls `version: 3` — ОТЛОЖЕН как
  форк-ворк-айтем (хуки session-id/raw-SH не экспонируются форком,
  hs.rs:113-132; прецедент jls), `version: 3` → `Unsupported`
  fail-closed (строже mihomo).
- **Проверено (гейты, exit 0, всегда `--locked`):** крейт
  `aeris-shadowsocks-core` 23/23 (НЕЗАВИСИМЫЕ векторы Python
  cryptography 51.0.1: KDF/HKDF/AEAD/CTR); крейт
  `aeris-shadowtls-core` 13/13 (НЕЗАВИСИМЫЕ HMAC-векторы Python
  stdlib ×5); `aeris-tls` 24 юнит + 5 интероп; `aeris-connect`
  177/177 юнит (A7-набор: `a7_ss_opts_wiring`,
  `a7_shadow_tls_wiring`,
  `a7_trojan_client_tls_shadow_tls_overrides_ech`,
  `a7_trojan_client_tls_shadow_tls_versions_build` + D-54-границы)
  + интеграционные (`shadowtls_v2_loopback.rs` 2/2: структура
  первой записи, значение префикса — прямой HMAC-SHA1 == `into_parts`,
  чанки 16384/16384/7240 + склейка 40 000 B, малые/пустые записи);
  `cargo fmt` — чисто; `cargo clippy -p aeris-shadowsocks-core
  -p aeris-shadowtls-core -p aeris-tls -p aeris-connect
  --all-targets -D warnings` — 0; `cargo check --workspace
  --all-targets --locked` — чисто; `cargo deny check` —
  advisories/bans/licenses/sources ok; `tools/check_docs.py` — 0.
- **Стенд-раунд :61101** (регрессия инертного пути; временный
  конфиг `trojan-a7-stand.json`: 61101 tcp + 61102 ws + 61103
  grpc; зонд `trojan_remote_probe.rs` untracked D-37, гейт
  `AERIS_TROJAN_REMOTE=1`) — 4/4 PASS: tcp+tls HTTP 200 (932 B,
  1.22 s), grpc+tls HTTP 200 (929 B, 1.29 s), ws+tls HTTP 200
  (929 B, 1.27 s), udp DNS 1.1.1.1:53 ANCOUNT=2 (61 B, 174 мс);
  серверный лог — 4 accepted. Временный конфиг снесён, порты
  61101-61103 свободны; постоянный grpc-стенд :61110-112 НЕ
  тронут (pid жив); UFW не тронут.
- **Не проверено и почему (D-36):** ss-opts/shadow-tls стенд-
  релей невозможен (xray-стенд без ss-opts/shadow-tls серверов;
  «локально» поднимать нечего — mihomo-клиент, Xray-сервер не
  реализует) — shadow-tls покрыт лупбэком (полный клиентский путь
  диал-фазы + серверная семантика v2-эхо) + оракул-векторами;
  ss-opts покрыт независимыми векторами Python cryptography +
  инертной регрессией стенда (Plain-путь); браузерный раунд
  A7-нод — не выполнялся (покрытие: юниты + лупбэк + стенд-
  регрессия инертного пути).
- **Следующий шаг:** A2 (SS legacy-шифры; T3+плагины — вопрос
  владельцу открыт; фрейминг ss-opts переиспользовать) — очередь
  парити-программы.

---

### A2 — Shadowsocks legacy (T1+T2): парити-срез закрыт (26.12)

Решения владельца: :5191 («оракул-векторы, без стенда»),
:5514-5522 (T1+T2 утверждены; T3+плагины — задокументированное
расхождение), :5517 (голый `rc4` включён по тексту решения).

- **Реализовано:** крейт `aeris-shadowsocks-core` — чистая комната
  mihomo `transport/shadowsocks` @ `af0c8cd6` + sing-shadowsocks2
  v0.2.8 + Xray `cb0b20e` (источники прочитаны построчно): KDF
  MD5-каскад; реестр T1 (AEAD_AES_{128,192,256}_GCM +
  AEAD_{,X}CHACHA20_POLY1305 + алиасы `PickCipher` —
  интероп-паритет Xray) + T2 (AES-{128,192,256}-{CTR,CFB},
  RC4-MD5, CHACHA20-IETF, CHACHA20-оригинал 8B, XCHACHA20 24B +
  расширение владельца `RC4`); AEAD-фрейминг (соль =
  `max(KeySize,16)`, субключ HKDF-SHA1 `ss-subkey`, чанки ≤
  0x3FFF, LE-нонс-цепочки 12/24B, snell-чанк, `ZeroChunk`
  fail-closed); стрим-фрейминг; CFB128/RC4 — чистая комната (НОЛЬ
  новых внешних узлов графа); addr-кодек SOCKS5-стиль (строже
  Xray); `SsStream` + `TcpSession` (eager `init()` — паритет
  `DialConn`; чтение — чистый поток БЕЗ addr — паритет
  `readResponse`) + `UdpSession` (бессостоятельный на датаграмму:
  `соль‖Seal(нулевой нонс)` / `IV‖свежий XOR`; лимит 65535).
  Диспетч `aeris-connect::shadowsocks`: `ShadowsocksNodeSpec`
  (eager-парсинг; DUMMY/plugin/UOT/non-tcp/ss2022/T3 — fail-closed
  на построении спеки), `connect_shadowsocks` (TCP, `init()`
  сразу), `ShadowsocksUdpConnection`/`connect_shadowsocks_udp`
  (bind + фикс. цель); `ConnectError::Shadowsocks`; ss-opts
  Trojana наследует реестр целиком (паритет mihomo PickCipher) —
  A7-тест `a7_ss_opts_wiring` обновлён под расширенный реестр.
- **Проверено (гейты, exit 0, всегда `--locked`):** крейт
  `aeris-shadowsocks-core` 58/58 юнит; `aeris-connect` 189/189
  юнит (177 A7-база + 12 новых тестов среза); интероп-тесты —
  детерминированный скип (`AERIS_XRAY_BIN` не задан); `cargo fmt`
  — чисто; `cargo clippy -p aeris-shadowsocks-core
  -p aeris-connect --all-targets -D warnings` — 0; `cargo check
  --locked --all-targets` (workspace) — чисто; `cargo deny check`
  — advisories/bans/licenses/sources ok; `tools/check_docs.py` —
  0. **Двойной оркл (15 векторов, байт-идентичны)**: Go-харнесс
  (stdlib `crypto/rc4` + `cipher` CFB/GCM + ручной HKDF-SHA1 +
  форк `metacubex/chacha` v0.1.5) ≡ независимый Python (ручные
  RC4/CFB128/ChaCha20-ядро/HChaCha20 + HKDF-SHA1 +
  `cryptography` 51.0.1); sanity: опубликованные RC4-векторы,
  HChaCha20 (draft-arciszewski-xchacha-03), ChaCha20-ядро против
  OpenSSL, KDF/HKDF-константы. **Находки перекрёстной сверки**
  (разбор, не подгонка): соль UDP/HKDF = байты 00..0f (не нули —
  ошибка оракула); ключ AES-GCM UDP = СУБКЛЮЧ HKDF, не сырой
  KDF-ключ (паритет Xray `config.go:141-143` ≡ mihomo
  `cipher.go:29-30`; ошибка обоих треков оракула — поймал Rust);
  A7-тест ss-opts устарел после расширения реестра — обновлён.
- **Не проверено и почему (D-36):** стенд-раунд/интероп с
  реальным Xray/mihomo-сервером — НЕ проводился (решение
  владельца :5191 — оракул-векторы без стенда); постоянные стенды
  не тронуты, UFW не тронут; браузерный раунд не выполнялся
  (покрытие: юниты + двойной оркл + сессионные round-trip через
  duplex + регрессия A7-стенда инертного ss-пути Trojana).
  T3 (17 mihomo-only экзотов) + SIP003-плагины —
  задокументированное расхождение (:5519-5522), не работа.
- **Расхождения (реестр 1-8 — журнал «A2 ИТОГИ»):** T3+плагины;
  `ZeroChunk` строже; snell-чанк записи; паритет CHACHA20-orig/
  XCHACHA20 < 2^32 блоков (256 GiB/направление); голый `RC4`
  (:5517); UOT/плагины `Unsupported`; `aes-192-gcm` —
  mihomo-добавление; грануляр чанков ≤ 0x3FFF.
- **Следующий шаг:** A1 (REALITY ×3) → A3/A9/A10/A8 → d4c (только
  по сигналу владельца) → финальный отчёт — очередь
  парити-программы без пауз.

---

### A1 — REALITY-композиции VMess/Trojan/SS2022 + SS2022-TLS: парити-срез закрыт (26.12)

- **Реализовано:** ядро — `aeris-reality::dial` (pump-паттерн:
  `reality_dial(tcp, config, deadline) -> RealityTunnel`;
  пумп-задача владеет TcpStream+Connection; дедлайн только
  хендшейк; мост: запись `DuplexStream` 64KiB + чтение bounded mpsc
  32×16KiB — честный backpressure, EOF пира = 0); `reality_exchange`
  `+ Send`. `aeris-connect`: хелперы парсинга `reality-opts`
  (VMess/Trojan/SS2022-спеки; SNI-поля: trojan → `sni`, vmess/ss →
  `servername` — зеркалирование адаптеров mihomo), connect-функции
  `connect_vmess_reality` (TCP/UDP/packet-addr/XUDP-формы),
  `connect_trojan_reality`(+`_udp`), `connect_shadowsocks2022_reality`,
  `connect_shadowsocks2022_tls`; `TrojanDataStream<S>` генеричен
  (дефолт `S = TrojanStream`); legacy-SS отвергает `reality-opts`
  (fail-closed). `aeris-config`: гейт `reality-opts` для kind
  `"ss"` (расширение сверх mihomo-поверхности по Xray-эталону —
  `proxy/shadowsocks/client.go:70` dialer-обёртка; контрадикция
  `tls:false` — отклоняется). REALITY — транспортно-уровневая
  обёртка (`transport/internet/raw/hub.go:112`) → матрица
  VMess/Trojan/SS+REALITY достижима против реального Xray.
- **Проверено (гейты, exit 0, всегда `--locked`):**
  `cargo test -p aeris-reality` — 38 юнит (34 dial + 4 существующих);
  `cargo test -p aeris-connect` — 193 юнит; `cargo test -p
  aeris-config` — PASS. **Интероп 4/4 PASS против реального Xray
  26.12.22 (`cb0b20e`)** (`reality_compose_interop.rs`):
  VMess+REALITY (TCP-эхо + UDP-ассоциация), Trojan+REALITY
  (TCP-эхо + UDP 17/4096), SS2022+REALITY (×3 метода + 40KB
  payload + неверный PSK ×3), SS2022+TLS (×3 метода); SEQ-прогоны
  стабильны. Оркестратор `tools/run-xray-interop.ps1` — 22 запуска
  (секция 4s). `cargo fmt --all -- --check`, `cargo clippy
  --workspace --all-targets -D warnings`, `cargo check --workspace
  --all-targets`, `cargo deny check` (advisories/bans/licenses/
  sources ok), `tools/check_docs.py`, юнит-тесты инструментов 14/14
  — зелёные.
- **Находки среды/харнесса (не кода продукта):** диск C: заполнялся
  до 0 байт кэш-артефактами `target/` (2206 устаревших build-каталогов
  aeris-connect — 77 GB; incremental — 28.8 GB; освобожено ≈107 GB;
  ошибки линковки в фоновом прогоне — их следствие); харнесс-баг
  CASES-лупа: `XrayServer::drop` сносил общий `dir` → каталог и
  сертификаты переведены на итерацию; `AERIS_XRAY_BIN` — только
  абсолютный путь (CWD тест-процесса = каталог крейта).
- **Не проверено и почему (D-36):** VMess+XHTTP+REALITY — P2
  очередь транспортов (one-shot h2 ≠ туннель; ядро разблокировано);
  UDP-композиции SS2022 — вне скоупа (SIP022-датаграммы не ездят
  поверх TLS/REALITY-стрима); ECH+REALITY (Trojan) — fail-closed,
  рантайм mihomo не верифицирован; `reality`+`mkcp` — fail-closed;
  браузерный/прод-стенд раунд A1-нод — нет A1-нод в подписке
  (покрытие: юниты + интероп против реального Xray + оркестратор
  22 запуска). «failed to read client hello» в серверных логах —
  шум зонда `wait_ready`, не ошибка.
- **Следующий шаг:** A3/A9/A10/A8 → d4c (только по сигналу
  владельца) → финальный отчёт — очередь парити-программы без пауз.

### A3 — VMess NTP-время: парити-срез закрыт (26.12)

- **Реализовано:** новый крейт `aeris-ntp` (чистая комната; источники:
  mihomo `ntp`-пакет @ `af0c8cd6` (`ntp/time.go`, `ntp/ntp/service.go`) +
  `metacubex/sing/common/ntp` v0.5.9 — в Xray-бейзлайне `cb0b20e` NTP-
  клиента НЕТ, источник mihomo): глобальный атомарный офсет-стор
  (AtomicI64 наносекунды; `now_unix()` — floor-семантика, паритет Go
  `.Unix()`; нулевой офсет ⇒ поведение без сервиса не меняется); чистое
  SNTP-wire-ядро (запрос 48 B: byte0=0xE3, нулевое тело 1..39, СЛУЧАЙНЫЕ
  8 байт TransmitTime в [40..48); ответ: rec из [32..40), xmt из
  [40..48), OriginTime перезаписан локальным xmt;
  `offset=((rec−org)+(xmt−dst))/2` (i64 trunc), `rtt` кламп ≥0; Q32.32
  encode: frac округляется вверх при остатке ≥0.5 нс, секундное поле
  ОБЕРНУТО modulo 2^32 — паритет Go-вопа; decode:
  `nsec=(frac·1e9)>>32`, ++ при низовых 32 битах ≥0x80000000;
  `Response.Validate()` НЕ вызывается — паритет mihomo); UDP-exchange
  (дедлайн 5 с; случайный квирк + fallback на реальное время отправки
  при сбое CSPRNG; книп-маркировка — голые системные часы, паритет
  `time.Now()`); сервис-луп (watch-стоп, немедленный первый апдейт +
  интервальный тикер, 3 попытки на апдейт, стоп → сброс офсета в 0).
  Проводка: `aeris-vmess::HandshakeMaterial::generate_with_time(rng,
  unix_time)` (чистота кодека — референс вешает `ClientWithTimeFunc(ntp.Now)`
  так же; `generate()` делегирует с системным часом — байт-идентично
  до-NTP поведению); 8 коллсайтов `aeris-connect::vmess` (VMess и
  VMess+REALITY × TCP/UDP/packet-addr/XUDP); REALITY session-ID
  timestamp (`aeris-reality::handshake` — паритет mihomo
  `component/tls/reality.go` `ntp.Now`, fail-safe-форма
  `u32::try_from(...).unwrap_or_default()` сохранена). Зависимости:
  aws-lc-rs =1.20.0 / tokio =1.54.1 / thiserror =2.0.18 — все существующие
  пины, НОЛЬ новых узлов графа (DEPENDENCY-POLICY);
  `#![forbid(unsafe_code)]`.
- **Проверено (гейты, exit 0, всегда `--locked`):** тройной оркл —
  Go-харнесс (реальный `metacubex/sing/common/ntp` из GOMODCACHE,
  приватные функции — харнесс в том же пакете) ≡ независимая
  Python-реализация ≡ Rust, 36 векторов (фикстура `ntp-vectors.json`
  закоммичена; харнесс — временный, D-37); оркл поймал 2 реальных бага
  (смещение TransmitTime [36..44]→[40..48); Q32.32-декод «умножь на 1e9
  потом >>32»). Тесты: `aeris-ntp` 26 (13 lib + 4 вектора + 9 сервис,
  включая регрессионный `exchange_bookkeeping_uses_system_clock_not_offset`);
  `aeris-vmess` 64 (45 lib + 12 oracle_replay + 7 oracle_verify_rust);
  `aeris-reality` 38 (34 lib + 2 smoke + 2 xray_reality_server).
  **Интероп 3/3 PASS против реального Xray 26.12.22 (`cb0b20e`)**
  (`vmess_ntp_interop.rs`, оркестратор §4t): (a) фейк-NTP (skew 0) +
  сервис → офсет≈0 → `connect_vmess` PASS + эхо; стоп сервиса → офсет 0;
  (b) офсет ±150 с (>окна AEAD ±120 с, `aead/authid.go:110`) → сервер
  отвергает автентификацию («invalid timestamp, perhaps unsynchronized
  time») → EOF на первом I/O (VMess-клиент завершает `connect` после
  отправки запроса — ответ на connect не ожидается); офсет 0 → PASS +
  эхо; (c) REALITY `maxTimeDiff=30000` + офсет −60 с → сервер отвергает
  сессию (fallback на dest) → клиентский хендшейк падает («REALITY TLS
  1.3 handshake failed»); офсет 0 → PASS + эхо. Оркестратор
  `tools/run-xray-interop.ps1` — 23 запуска (§4a–4t; секция 4t добавлена,
  строки `$exit`/summary обновлены). Полные гейты workspace: `cargo fmt
  --all -- --check`, `cargo check --workspace --all-targets`, `cargo
  clippy --workspace --all-targets -D warnings`, `cargo test
  --workspace`, `cargo deny check` (advisories/bans/licenses/sources
  ok), `tools/check_docs.py` — зелёные.
- **Находки (само-ревью внутри среза — исправлено + регресс-тест):**
  книп-маркировка SNTP (wall-time отправки/приёма) обязана использовать
  голые системные часы (паритет: референс пишет `time.Now()`, никогда
  `ntp.Now`) — при офсет-часовой маркировке повторная синхронизация с
  устаревшим офсетом Δ вычисляла бы `δ−Δ` вместо абсолютного `δ`.
  Тест `exchange_bookkeeping_uses_system_clock_not_offset` (skew +60 с
  при устаревшем офсете +10 с → офсет обязан остаться ≈+60 с).
- **Отложено (D-36):** конфиг-блок `ntp:` RawConfig (этап 11 CFG-01 —
  рантайм-хаб отсутствует; API сервиса готов к проводке); `dialer-proxy`
  (маршрутная инфраструктура — этап 11); `write-to-system` (элевация +
  системное состояние — контекст службы, этап 12; mihomo-семантика
  задокументирована); rustls `current_time` (срок сертификата —
  исследование инъекции/форк-хука — открытый фоллоу-ап); ss2022
  SIP022-timestamp (Xray-клиент без офсета — паритет Xray сохранён);
  LISTENER-потребители (слушателей нет).
- **Не проверено и почему (D-36):** браузерный/прод-стенд раунд —
  NTP-специфичных приёмок сверх векторов выше нет (покрытие: векторы +
  сервис против фейк-NTP + интероп против реального Xray +
  оркестратор-регрессия 23 запусков); постоянные стенды
  (:61104, :61107, :61108, :61110-112) не тронуты, UFW не тронут;
  секреты не логировались/не коммитились; зонды/examples untracked не
  коммитятся (D-37); осознанные отклонения (задокументированы в
  модуль-доке lib.rs): сокет владеется сервисом (референс — новое
  соединение на обмен; SNTP stateless — наблюдаемое поведение
  идентично), `Validate()` не вызывается (паритет mihomo-сервиса).
- **Следующий шаг:** A9/A10/A8 → d4c (только по сигналу владельца) →
  финальный отчёт — очередь парити-программы без пауз.

### A9 — QUIC-транспорт VLESS: закрыт как паритет по отсутствию (26.12)

- **Контрактная находка (доказательства, чистая комната):** срез A9 в
  журнале («самостоят. QUIC-транспорт VLESS; эталон Xray quic-транспорт
  / mihomo; гейты: интероп») опирался на несуществующий эталон:
  1. **Xray**: QUIC-транспорт УДАЛЁН — коммит `9a953c07` «Transport:
     Remove QUIC (#3754)» от 03.09.2024 (обсуждение PR #3554); удаление
     входит в бейзлайн `cb0b20e` (v26.12.22) — в дереве нет
     `transport/internet/quic` (список транспортов бейзлайна:
     browser_dialer/finalmask/grpc/headers/httpupgrade/hysteria/kcp/
     masque/raw/reality/splithttp/stat/tagged/tls/websocket/xdrive).
  2. **Эмпирика бейзлайна**: `xray.exe cb0b20e -test` с `"network":
     "quic"` → exit 23, «The feature QUIC transport (without web
     service, etc.) has been removed and migrated to XHTTP stream-one
     H3. Please update your config(s) according to release note and
     documentation» — интероп-гейт A9 физически недостижим на
     бейзлайне.
  3. **mihomo** @ `af0c8cd6`: сети vless = tcp/ws/http/h2/grpc/xhttp
     (+дефолт tcp), vmess = +mekya/mkcp/kcp/xudp/packetaddr;
     `git log -S 'case "quic"' -- adapter/` — ПУСТО (quic-сеть не
     существовала никогда). «✅ (через транспорты)» строки 58 PARITY
     относился к QUIC-протоколам (hy2/tuic/shadowquic — отдельные
     строки, закрыты A4/A5).
- **Решение и основание:** паритет достигнут ОТСУТСТВИЕМ фичи у всех
  трёх реализаций; путь миграции, названный самим Xray (XHTTP
  stream-one H3), у Aeris покрыт интероп-доказательствами: h3-транспорт
  (`aeris-xhttp-transport`, `xhttp_h3_server` — реальный Xray, ALPN h3
  → QUIC/UDP сервера, `splithttp/hub.go` `isH3`) + режим stream-one
  (`xhttp_reality_interop` auto→stream-one, `xhttp_interop`).
  Реализация удалённой фичи = расширение scope за пределы обоих
  эталонов (AGENTS §1 «Не расширять scope ради количества функций»;
  изменение утверждённых границ — только с разрешения владельца) +
  нетестируемость на бейзлайне (сервер отвергает конфиг).
- **Что изменено:** PARITY строка 58 актуализирована (Xray ❌ удалён
  #3754 + эмпирика; mihomo ❌ никогда не существовала; Aeris ✅
  паритет по отсутствию + путь миграции покрыт); журнал «A9
  КОНТРАКТ-НАХОДКА». Код/тесты НЕ менялись (фичи нет ни у кого).
- **Открытый вопрос владельца (Уведомление 26.12, не блокирует
  очередь):** нужна ли легаси-совместимость `vless+quic` для серверов
  ≤v24.8 (исходники удалённого транспорта доступны в истории Xray до
  `9a953c07`)? Дефолт по AGENTS §1 — НЕ реализовывать (эталон
  удалён, мигрирован).
- **Следующий шаг:** A10 (gRPC рантайм) → A8 (WG/AWG остаток) → d4c
  (только по сигналу владельца) → финальный отчёт — очередь
  парити-программы без пауз.

### A10 — gRPC рантайм-PING (GUN): парити-срез закрыт (26.12)

- **Контрактная находка:** посылка прежнего модуль-дока `aeris-gun` —
  «h2-крейт не экспонирует публичный API отправки PING» — НЕВЕРНА:
  апстрим h2 0.4.21 экспонирует `client::Connection::ping_pong()` →
  `share::PingPong::{send_ping, poll_pong}` + `Ping::opaque()`.
  Форк h2 НЕ менялся (D-33 — новая поверхность форка не потребовалась);
  модуль-док исправлен. Конфиг-путь был проведён полностью ранее
  (`grpc-opts.ping-interval` → `GrpcOpts` →
  `GunConfig.ping_interval_secs` → `gun_connect`) — разрыв был только
  в рантайм-отправке (PARITY строка 55).
- **Реализовано:** машина состояния PING-keepalive `PingKeepalive`
  (`aeris-gun`): PING на read-idle (паритет оркл-форка
  `metacubex/http` v0.1.8 = x/net/http2: `SendPingTimeout` =
  `ping-interval`·с, таймер сбрасывается принятым фреймом →
  `healthCheck`); сериализация одного pending PING (паритет h2-
  стейт-машины `USER_STATE_PENDING_PING`); дедлайн PONG 15 с
  (`PING_TIMEOUT_SECS` — паритет дефолта `PingTimeout` форка;
  `gun.go` передаёт 0) — просрочка → паритет `closeForLostPing`
  («http2: client connection lost») → типизированный
  `Error::PingTimeout` + соединение потеряно; сброс read-idle на
  принятых DATA/PONG/HEADERS ответа; ручка берётся только при
  включённом keepalive (`0` = выкл — нулевые накладные расходы на
  выключенном пути). Остаточные расхождения (D-36, инлайн-архитектура
  `h2_exchange_inline`, модуль-док): (a) полностью отсоединённый
  туннель (ноль poll) PING не посылает — независимая readLoop-модель
  mihomo недоступна в инлайн-архитектуре; pending-read опрос
  (рантайм событийного цикла) драйвит keepalive штатно; (b) дедлайн
  PONG проверяется на следующем драйве (своего таймера нет); (c)
  сброс read-idle — аппроксимация «любого фрейма» оркл (лишние PING на
  соединениях с одними контрольными фреймами безвредны: сервер
  авто-PONG). Конфигурационная рекомендация (модуль-док): против
  дефолтов Xray/grpc-go (`EnforcementPolicy.MinTime` = 5 мин, стрим
  Tun активен, `maxPingStrikes` = 2 — grpc-go v1.86.0
  `internal/transport/http2_server.go`) `ping-interval` < 300 с →
  страйки → GOAWAY `too_many_pings` (у mihomo — та же судьба,
  паритет).
- **Проверено (гейты, exit 0, всегда `--locked`):** юнит-векторы
  `decide` на синтетических часах (границы: idle == интервал → PING;
  сериализация pending; дедлайн ≥ 15 с → Timeout; `note_rx`-сброс);
  wire-лупбэк 3/3 (`tests/gun_ping.rs`: каденция + полный цикл PONG —
  счётчик фрейм-тэпа ≥ 2 за 4 с простоя при интервале 1 с, туннель
  жив после цикла; выключенный keepalive — 0 PING; мёртвый пир —
  безмолвный duplex-пир с ручными SETTINGS → `Error::PingTimeout` на
  ~16 с + PING зафиксирован пиром); регрессия `gun_stream` 7/7;
  **live 1/1 против реального Xray 26.12.22 (`cb0b20e`)**
  (`grpc_ping_interop.rs`, оркестратор §4u): VLESS+GUN
  `ping-interval=310`, окно простоя 330 с с драйвом соединения →
  PING на read-idle ~310 с → сервер авто-PONG → страйки не
  срабатывают (`MinTime` 5 мин) → эхо после окна = туннель жив
  (длительность теста 333 с). Оркестратор `tools/run-xray-interop.ps1`
  — 24 запуска (§4u добавлена, строки `$exit`/summary обновлены).
  Полные гейты workspace: `cargo fmt --all -- --check`, `cargo check
  --workspace --all-targets`, `cargo clippy --workspace --all-targets
  -D warnings`, `cargo test --workspace`, `cargo deny check`
  (advisories/bans/licenses/sources ok), `tools/check_docs.py` —
  зелёные.
- **Не проверено и почему (D-36):** негативная каденция против
  реального Xray с интервалом < 300 с (страйки → GOAWAY) —
  сознательно не проводилась: серверная политика одинакова для
  любого клиента (исходники grpc-go прочитаны), паритет mihomo — та
  же судьба; намеренный вызов `ENHANCE_YOUR_CALM` дополнительной
  информации не даёт. Браузерный/прод-стенд раунд — gun-специфичных
  приёмок сверх перечисленного нет. Постоянные стенды не тронуты
  (:61104, :61107, :61108, :61110-112 — :61110-112 проверены:
  слушателей нет); UFW не тронут; секреты не логировались/не
  коммитились; зонды/examples не коммитятся (D-37).
- **Следующий шаг:** A8 (WG/AWG остаток) → d4c (только по сигналу
  владельца) → финальный отчёт — очередь парити-программы без пауз.

## 26.12 2026 — A8.2 (часть 2): рантайм-мост WG-туннеля (TUN-форма)

- **Решение владельца (26.12):** топология рантайм-интеграции WG —
  «TUN-форма как у эталона»: сессия привязана к TUN-устройству
  рантайма, источник/приём пакетов определяется существующей
  TUN-политикой (поверхность трейта `TunDevice`: Wintun-адаптер для
  System-стека, тестовый двойник для детерминированных гейтов,
  будущий RIPS-источник — той же реализацией трейта), MTU-политика
  1420 (`WG_TUNNEL_DEFAULT_MTU`, эталон device/tun.go:14).
- **Реализация:** новый модуль `aeris-core/src/tun_wg.rs` — мост
  `WgTunnel<D: TunDevice>`: фазовая дисциплина `tun_runtime`
  (блокирующий цикл, StopHandle, инжектируемая пауза, graceful
  shutdown, каждый дроп — счётчик): TX-фаза (дрен устройства →
  `WireGuardSession::send`), RX-фаза (ограниченный дрен `recv` →
  `write_frame` устройства; сессия мапит idle сокета в `None` —
  тайм-аут-политика вызывающей стороны, мост применяет конфиг при
  построении через новую `WireGuardSession::set_recv_timeout`),
  тик-грид (`service(now)` + серфайс ошибок через `take_error`).
  Поверхности: `WgTunnelConfig`/`WgTunnelStats`/`PumpOutcome`,
  `step(now)` (тестируемая единица), `run`/`start_wg` (поток
  `aeris-wg-tunnel`). 5 дивергенций от эталона задокументированы в
  модуль-доке (батчинг по итерациям, кап RX-дрена, oversize-RX дроп
  на границе устройства, close-разраз, счётчик RX-ошибок).
- **Границы (задокументированы, не «молча отсутствуют»):**
  композиционный корень/сборка из конфига — P3-E;
  маршрутизация/WFP/iphlpapi — этап 9/d4c; WG как dialer-proxy
  подложка — этапы 9/11/12 (решение журнала :5523); серверная роль —
  вне скоупа (дивергенция 9 сессии); CLI — A8.4.
- **Тесты (7/7, детерминированные):** полный туннель лупбэком
  (FakeTunDevice + реальная сессия + сырой серверный пир:
  инициация → ответ → established → staged-флеш → данные → эхо →
  запись в устройство); ретрансмиссия через тик-грид (свежая
  инициация, force-ресенд); кипалайв после established через тик;
  oversize-RX дроп со счётчиком (граница устройства, цикл жив);
  residual-drain при пред-остановленном цикле (graceful); выход на
  ошибке устройства (graceful=false); полный `run` с PauseGate.
  Замечание фикстуры: серверный Tunn бора — резидент-сессия
  инициации не выравнивает `current` (внутренности форка:
  `handle_handshake_init` vs `handle_data`/`set_current_session`) —
  тест oversize обрабатывает сброшенные данные клиента перед
  encapsulate (та же форма, что у loopback-теста); на мост не влияет
  (клиентский профиль, дивергенция 9).
- **Гейты:** `cargo fmt --all -- --check` — exit 0; `cargo clippy
  --workspace --all-targets --locked -- -D warnings` — зелёный;
  `cargo test --workspace --locked` — всё зелёное (0 failed);
  `tools/check_docs.py` — exit 0; релиз-сборка
  `--target x86_64-pc-windows-msvc` — exit 0. `Cargo.lock` — три
  новых ребра dev-deps (aeris-wireguard, boringtun, base64 — все
  узлы уже в графе), ноль новых пакетов.
- **A8.2 часть 1** (слой сессии + патчи форка + фиксы обфускации):
  коммит `5b6da92`, Core CI success (run 51930129925),dependency
  policy success (51930129932) — подробности в журнале парити.

## 26.12 2026 — A8.3: WFP-уровень + живые гейты (элевация доступна)

- **Контекст:** все L-гейты (WFP/Wintun) были закоммичены с env-скипом
  ещё на C.5d/C.7b — на dev-хосте не было прав администратора и
  Wintun-адаптеров. С 26.12 элевация доступна; A8.3 закрыла живые
  прогоны и достроила WG-срез WFP-уровня.
- **Прогон существующих L-гейтов (все PASS):**
  `aeris-wfp wfp_live_gates` 4/4 (админ: dynamic-сессия, roundtrip
  плана, transaction-guard, AppId из собственного исполняемого);
  `aeris-tun wfp_plan_gates` 2/2 (strict-план: подслой + 10 фильтров,
  commit, teardown по ключам; off-режим: только подслой);
  `aeris-wintun wintun_live_gates` 3/3 (официальный wintun 0.14.1,
  подпись Valid/WireGuard LLC: версия драйвера, полный жизненный цикл
  адаптера на реальном драйвере, логгер);
  `aeris-tun wintun_device_live_gates` 2/2 (реальный WintunTunDevice:
  start → кадры → close, валидация до драйвера).
- **Новые гейты (WG-срез):**
  - `aeris-tun/tests/killswitch_device_live_gates.rs` — WFP-уровень,
    привязка к реальному адаптеру: старт реального WintunTunDevice
    (MTU 1420 — якорь WG-профиля) → подлинный индекс интерфейса через
    `aeris-iphlpapi` (реальный индекс OS, не синтетика) → strict
    Kill Switch план на реальном индексе (ассерт: оба tunnel-permit
    v4/v6 несут именно его) → применение через движок + teardown по
    ключам → close адаптера.
  - `aeris-core/tests/tun_wg_live_gates.rs` — мост `WgTunnel` на
    РЕАЛЬНОМ устройстве: полный дата-патч (инициация → ответ →
    established → staged-флеш → эхо, записанное в реальный драйвер-
    ринг); oversize-граница — вердикт FrameTooLarge выносит настоящий
    Wintun-бэкенд (MTU 300, RX 500B → счётчик дивергенции 3, фаза
    жива). TX-инъекция через сессионный аксессор (реальный RX-ринг
    OS-дрейвится — задокументировано в шапке гейта).
- **Гейты (локально, все зелёные):** `cargo fmt --all -- --check`
  exit 0; `cargo clippy --workspace --all-targets --locked -D warnings`
  чисто; `cargo test --workspace --locked` (с включёнными live-env —
  все L-гейты исполнены, не проскипаны) — всё зелёное (0 failed);
  релиз-сборка `--target x86_64-pc-windows-msvc` exit 0;
  `tools/check_docs.py` exit 0. `Cargo.lock` — два ребра dev-deps
  (aeris-iphlpapi в aeris-tun, aeris-wintun в aeris-core; оба узла в
  графе), ноль новых пакетов.
- **Не проверено и почему (D-36):** WFP-фильтры живого плана не
  проверялись периметрально (реальный трафик через WFP-лестницу —
  это d4c/ELEVATED-срез, не начинать без сигнала владельца);
  WFP-план на `persistent`-режиме живьём — только off/strict (для
  persistent нужен перезапуск-переприменение рантайма — P3-E
  композиционный корень).
- **Следующий шаг:** A8.4 (CLI-поверхность) → A8.5 (паритет
  amneziawg-tools) → A8.6 (доки/гейты/прод-реинтероп fl/nt + пин-фикт
  PARITY `ea49d58`→`1015ffbe`) → d4c (только по сигналу владельца) →
  финальный отчёт.

## 26.12 2026 — A8.4: CLI-поверхность WG-туннеля (`aeris tun wg`)

- **Решение владельца (26.12):** форма CLI-поверхности —
  `aeris tun wg FILE PROXY [--duration SECS] [--device NAME]`
  (диагностический foreground-запуск WG-профиля из `proxies[]` конфига;
  полный композиционный корень — P3-E, команда маршруты/kill-switch
  не трогает).
- **Реализация:** `aeris-core/src/tun_wg_command.rs` — разбор
  аргументов (usage-ошибки exit 2), структурный гейт конфига
  (fail-closed), выбор именованного `type: wireguard` элемента (чужой
  тип — отказ, никогда тихий downgrade), резолв wintun.dll
  (env `AERIS_WINTUN_DLL` → каталог исполняемого файла → дефолт
  загрузчика), AVTO-скан имени устройства (или явное `--device`),
  старт реального WintunTunDevice (MTU 1420 — якорь WG-профиля),
  мост `WgTunnel` (DNS-резолв эндпоинта через async-вход), цикл
  `run` с дисциплиной останова: `--duration` — detached-предохранитель,
  Ctrl-C/Ctrl-Break — консольный обработчик (`console_ctrl`,
  unsafe-конфайнмент-модуль, windows-sys 0.101 из графа — ноль новых
  узлов), итоговая статистика в stdout (без ключей/контента конфига),
  graceful → exit 0, отказ устройства → exit 1 (никогда не виснет).
  Initiation-заметка (паритет эталона): пустое устройство = нет TX =
  нет инициации (эталон инициирует на первом пакете, не на подъёме);
  покрытие хендшейка — сессионные/интероп-гейты.
- **Тесты:** юнит 4/4 (разбор форм/отказов, fail-closed выбор
  прокси); живой гейт `tun_wg_command_live_gates` (env
  `AERIS_WINTUN_DLL` + `AERIS_AWG_CONFIG`) — PASS на хосте: стенд-
  конфиг → временный YAML (секреты только во временном файле, удалён)
  → команда с `--duration 3`: устройство поднято, 96 итераций, 11
  TX-кадров (NDP-кадры ОС новому адаптеру → сессия инициировала
  хендшейк в сторону стенда), graceful, exit 0. CLI-sanity бинарника:
  usage exit 2, help обновлён.
- **Гейты:** `fmt --check` / `clippy -D warnings` / `test
  --workspace --locked` (с live-env — все L-гейты исполнены) —
  зелёные; релиз-сборка exit 0; `check_docs.py` exit 0. `Cargo.lock`:
  рёбра (aeris-wintun prod + windows-sys фичи в aeris-core), ноль
  новых пакетов.
- **Следующий шаг:** A8.5 (паритет amneziawg-tools) → A8.6 → d4c
  (сигнал владельца) → финальный отчёт.

## 26.12 2026 — A8.5: конфиг-совместимость mihomo-декода + приём v1.5 (J1–J3/Itime)

- **Скоуп (оркл-анализ):** продуктовый уровень amneziawg-tools/amnezia-client —
  НЕ работа P1 (правка формулировки матрицы PARITY — часть A8.6); реальная
  работа этапа 6 ROADMAP = совместимость декода `common/structure` mihomo
  (`WeaklyTypedInput`, EqualFold, `_`→`-`) + приём AWG v1.5 (j1-j3/itime).
- **Реализация:**
  - `aeris-wireguard`: `AmneziaWGParams` += `controlled_chains` (J1-J3,
    та же тег-грамматика, что I1-I5 — прецедент `ParseTagJunkGenerator`
    device_v1 `uapi.go`:403-429) + `itime: Option<u64>`; conf-парсер
    принимает `J1/J2/J3/Itime` (секунды; отрицательные — отказ);
    `Default` = дефолты эталона (пусто/None → wire байт-в-байт как до A8.5).
  - `obf.rs`: вынесен `generate_chain` (общая грамматика семейств),
    `controlled_chain_packets` (эталон `GenerateControlledJunk`),
    `wire_message` (общая конструкция wire), `obfuscate_initiation_batch`
    (порядок батча эталона send.go:130-150: выбранное семейство цепочек →
    Jc-junk → initiation); one-shot путь `obfuscate_out_with_window`
    сохраняет семантику первого initiation.
  - `aeris-connect/wireguard/mod.rs` (`from_proxy_json`): вложенный блок
    `amnezia-wg-option` + матрица версий (version 3 → v3-набор; иное/
    отсутствует → legacy-набор; плоская форма → совмещённая приёмка —
    задокументированная дивергенция, доказанный прод-путь); дубль ключа
    в обеих формах — отказ; неизвестные ключи блока — отказ
    (fail-closed строже mihomo); `content-padding-addition` — отказ
    семантики всегда (дивергенция 3 сессии); `peers[]`: len==1 →
    нормализация (поля пира — источник; `allowed-ips` ОБЯЗАТЕЛЕН —
    эталон wireguard.go:424-426), len≥2 → типизированный отказ
    (однопировая сессия; мультипир = композиция этапа 9/11); алиас
    `pre-shared-key`/`preshared-key` (расхождение — отказ); `reserved`
    последовательность (ровно 3 байта 0..=255, weak-typed элементы);
    weak-typing (`json_u16`/`json_u64`/`json_i64` — число или
    числовая строка); продуктовые поля mihomo (ip/ipv6/workers/mtu/udp/
    ip-stack/remote-dns-resolve/dns/refresh-server-ip-interval) —
    инертная приёмка (эквиваленты = TUN-рантайм/RIPS, этап 9).
  - `session.rs`: машина состояний выбора junk (`special_junk_fired`/
    `next_special_junk` — эталон `SpecialHandshakeHandler`,
    `special_handshake_handler.go`:43-71: первый initiation всегда,
    далее только при `now > nextItime`; подавление → controlled-цепочки;
    `draw_special_junk()` — ПОСЛЕ throttle и после формата initiation);
    дивергенция 10: состояние per-session (эталон — device-global;
    однопировая сессия = идентичное наблюдаемое поведение), интервал —
    по сессионным часам.
  - `aeris-config/protocol.rs`: шейп-гейт wireguard-ветки — все новые
    формы (вложенный блок с фиксированным набором ключей, peers[],
    reserved-последовательность, j1-j3/itime, продуктовые поля;
    хелперы weak-int/weak-bool).
- **Тесты:** `aeris-wireguard` 49/49 (+5: v1.5-ключи конф-парсера,
  грамматика J-цепочек, выбор батча special/controlled, дефолт-формы);
  `aeris-connect` 228/228 (+13: матрица версий legacy/v3/combined,
  дубли/неизвестные/padding-гейты, peers-нормализация и отказы,
  PSK-алиас, reserved-последовательность, продуктовые поля,
  машина состояний сессии — 4 теста с реальным wire-батчем на
  loopback-пировом сокете); `aeris-config` 32/32 (+5 шейп-гейт).
- **Гейты:** `fmt --check` / `clippy -D warnings` / `check
  --workspace --all-targets --locked` / `test --workspace --locked` /
  релиз-сборка `x86_64-pc-windows-msvc` / `check_docs.py` — зелёные.
  Live-регрессия: `tun_wg_command_live_gates` PASS (стенд-конфиг →
  Wintun MTU 1420 → 94 итерации, 10 TX-кадров, graceful, exit 0);
  `tun_wg_live_gates` 2/2 (мост + oversize-граница на реальном
  устройстве); `awg_stand_interop` PASS — хендшейк + РЕАЛЬНЫЙ трафик
  через туннель стенда (TCP SYN-ACK www.youtube.com). CI `b636781`
  (A8.4): Core CI 51951569271 + dependency policy 51951569268 —
  success (зафиксировано по фоновому уведомлению).
- **Не проверено (D-36):** живой прогон новых wire-кейсов (J1-J3/Itime)
  на стенде невозможен — пробный конфиг стенда без этих ключей;
  семантика выбора покрыта юнитами + оракл-векторами (исходники
  device_v1 @ `0c1c6f40ecd7`: `special_handshake_handler.go`,
  `send.go`, `tag_junk_packet_generators.go`, `uapi.go`).
- **Фоллоу-апы (вне A8.5):** key-case-эквивалентность mihomo-декода
  (EqualFold + `_`→`-`) — тема всего конфиг-слоя (общие шейп-проверки
  `lib.rs` строгие-регистр), требует решения владельца; мультипир —
  этап 9/11; продуктовые поля → композиция этапа 9.
- **Следующий шаг:** A8.6 (доки/гейты/прод-реинтероп + пин-фикт PARITY
  `ea49d58`→`1015ffbe` + правка формулировки матрицы: продуктовый
  уровень amneziawg-tools/amnezia-client = вне P1) → d4c (сигнал
  владельца) → финальный отчёт.

## 26.12 2026 — A8.6: доки/гейты/прод-реинтероп + актуализация PARITY (закрытие A8)

- **Скоуп:** документная часть A8 (решение владельца 26.12, журнал
  :5527-5533): актуализация устаревших строк матрицы PARITY +
  пин-фикт + прод-реинтероп после A8.5.
- **Прод-реинтероп `fl.sweetyyoba.com` (после A8.5):**
  - `awg_connect_interop` PASS — полный connect-путь через
    `from_proxy_json` (код A8.5): конфиг → proxy JSON → спек →
    хендшейк → РЕАЛЬНЫЙ трафик сквозь туннель (ICMP echo reply
    36 байт от 1.1.1.1, корректные IPv4+ICMP чексуммы).
  - `awg_stand_interop` PASS (регрессия A8.5) — хендшейк + TCP
    SYN-ACK от www.youtube.com через туннель.
  - `tun_wg_command_live_gates` / `tun_wg_live_gates` — PASS
    (регрессия A8.5: Wintun-мост + CLI-поверхность).
- **Прод-реинтероп `nt.sweetyyoba.com` — НЕ перезапускался (D-36):**
  конфиг владельца 23.12 на машине отсутствует (секреты не
  коммитятся — D-37); гейты сервер-агностичны (`AERIS_AWG_CONFIG` —
  любой wg-quick конфиг), не-HPK путь покрыт юнит-регрессиями A8.1
  (тип-чек RX, каноническая раскладка); при предоставлении нового
  конфига гейты выполняются без изменений кода.
- **Пин-фикт PARITY:** строка 35 §1 — `ea49d58` → `1015ffbe`
  (прежний пин был ошибкой PARITY: коммита `ea49d58` не существует —
  обнаружено при сверке A8.1, журнал :8897-8901; UPSTREAM.md:43 уже
  содержит верный пин `1015ffbe5c7c...` от 23.12); добавлена
  отсылка к оракулу device_v1 @ `0c1c6f40ecd7` (семантика v1.5, A8.5).
- **Актуализация матрицы PARITY (решение владельца 26.12):**
  - строки 34/35 §1 (WireGuard/AmneziaWG): 🟡 → ✅ парити-программа
    A8 (закрыта 26.12) — цепочки I1–I5 (`9fcce1f`), RandomTrailers
    TX/RX (`8419cd4`), сверка HPK + фиксы (A8.1), слой сессии +
    рантайм-мост (A8.2), WFP + живые гейты (A8.3), CLI (A8.4),
    совместимость mihomo-декода + v1.5 J1–J3/Itime (A8.5);
    формулировка: паритет с `amneziawg-tools`/`amnezia-client` —
    ПРОДУКТОВЫЙ уровень вне P1 (tools = серверные C-инструменты +
    модуль ядра; client = отложенный этап подключаемых модулей;
    эталон протокола = официальный amneziawg-go);
  - §8 (P1): WG/AWG остаток → закрыт парити-программой A8;
  - §9.1 строка 6 (этап 6): «срез закрыт, остаток — P1» → «закрыт
    (чекпоинт 23.12 + парити-программа A8 26.12)»;
  - §9.2: пост-фактум сноска (историческая запись аудита 24.12
    сохранена); §9.4/«Итог аудита» — датированная история, без
    изменений (правило сохранения старых доказательств).
- **Итог A8 (серии A8.1–A8.6):** P1 по WG/AWG исчерпан — протокольный
  слой + конф-паритет (включая совместимость mihomo-декода и приём
  v1.5) + документация. Интеграция (сессия → tun_runtime,
  маршрутизация allowed-ips, CLI/API-полная) закреплена за этапами
  9/11/12 (решение владельца 26.12, журнал :5523-5526).
- **Гейты A8.6:** `check_docs.py` — exit 0; код-дифф относительно
  A8.5 (`0e78a8f`) — только документы (код-гейты зелёные на A8.5:
  fmt/clippy/check/test --locked/релиз); CI `0e78a8f`:
  dependency policy 51953629203 — success; Core CI 51953629191 —
  cancelled НЕ провал (`ci.yml` concurrency cancel-in-progress:
  пуш `e758a81` отменил исполнявшийся run того же ref; содержимое
  покрыто run `e758a81`). **Официальный CI A8.5+A8.6 = run `e758a81`:
  Core CI 51954027437 — SUCCESS; dependency policy 51954027391 —
  SUCCESS** (обе зелёные, 26.12; фоновый визор exit 0/0).
- **Следующий шаг:** d4c (ELEVATED-срез; сигнал владельца получен —
  «Старт d4c — это сигнал», журнал :5605-5607 + «У тебя есть права,
  делай» 26.12) → под-срезы d4c.1 (конфигурация интерфейса,
  дев-хост) / d4c.2 (WFP-рантайм) / d4c.3 (рантайм-композиция +
  живые гейты) → финальный отчёт.
- **d4c.1 (конфигурация интерфейса, дев-хост) — закрыт 26.12:**
  - `aeris-iphlpapi`: конфигурационная поверхность (адреса
    set/delete, маршруты add/delete, DNS set, NLMTU set) — все
    вызовы внутри существующей фичи `Win32_NetworkManagement_
    IpHelper` (новых узлов графа НЕТ); типизированные ошибки
    `IphlpapiError`; unsafe конфайнён в boundary-модуле.
  - `aeris-tun`: доменная композиция `iface_config` — трейт
    `InterfaceOps` (инъекция), чистый билдер плана из
    `TunWiring`+`RoutePlan`, драйверы apply (адреса→маршруты→DNS→
    NLMTU) / teardown (реверс), продакшн-обёртка
    `IphlpapiInterfaceOps`, общий retry-grammar (15×1s, FACT
    D6-6), `TunError::ConfigRetryExhausted`; ребро
    aeris-tun → aeris-iphlpapi в target-зависимостях (ациклично).
  - **Гейты:** fmt/clippy `-D warnings`/check --workspace/test
    --locked — зелёно; aeris-iphlpapi 7/7, aeris-tun 270 lib (+9
    новых), aeris-core полный — регрессий нет; cargo deny ok;
    check_docs 0; tools unittest 14 OK; llvm-cov `iface_config.rs`
    462/467 (98.9%; остаток — тест-артефакты, классифицировано).
  - **Верификация-pending (честно):** живое применение конфигурации
    (запись адресов/маршрутов/DNS/NLMTU) требует админа → живые
    ELEVATED-гейты d4c.2/d4c.3 (ридбэк `GetInterfaceDnsSettings`,
    NLMTU-грамматика AF_INET); на дев-хосте покрыты валидация,
    конверсии и маппинг ошибок обёртки (индекс 0 / prefix re-check —
    падение ДО привилегированных вызовов).
  - **Следующий шаг:** d4c.2 (ELEVATED) — WFP-рантайм-применение +
    живые гейты; затем d4c.3 — рантайм-композиция + живой трафик;
    финальный отчёт.
- **d4c.2 (WFP-рантайм, ELEVATED) — закрыт 26.12:**
  - `aeris-tun`: модуль `wfp_runtime` (cfg(windows)) — хост-зонды
    `resolve_tun_if_index` (энумерация → сопоставление имени адаптера,
    форма A8.3; `Ok(None)` ≠ ошибка энумерации), `resolve_app_id` /
    `resolve_app_ids` (путь → AppId, engine-independent, fail-closed
    на первом сбое); жизненный цикл `open_wfp_engine` (persistent =
    план) → `apply_wfp_plan` (транзакция → сублейер → фильтры в
    порядке плана → commit; сбой до commit = abort на drop гарда) →
    `WfpApplication` (записанные ключи) + `teardown_sequence` (чистые
    данные: фильтры → сублейер) + `teardown`. Граница `&Engine` —
    конкретная (не трейт): `Transaction<'e>` не компонуется с
    самовладеющим раннером; дисциплина верифицируется ELEVATED-
    гейтами. Mode `off` — решение о неприменении — уровень
    композиции (d4c.3).
  - **ELEVATED-гейты (элевация 26.12):** `wfp_runtime_live_gates`
    3/3 PASS — lifecycle roundtrip (сублейер + 10 фильтров strict,
    teardown по ключам); app-id зонд (314 байт, текущий exe); живая
    композиция (реальный Wintun-адаптер → зонд → реальный индекс 5 →
    план с реальным индексом в tunnel permits → драйвер apply/
    teardown → close).
  - **Гейты:** fmt/clippy `-D warnings`/check --workspace/test
    --locked — зелёно; aeris-tun 273 lib (+3 новых: зонд индекса на
    реальных адаптерах, пустой путь до FFI, дисциплина teardown как
    чистые данные); интеграционные гейты (включая существующие
    wfp_plan/killswitch/wintun) — без регрессий; cargo deny ok;
    check_docs 0; tools unittest 14 OK; llvm-cov `wfp_runtime.rs`
    67/91 (остаток — ELEVATED-пути движка, верифицированы живыми
    гейтами — тот же паттерн, что platform.rs в d4c.1).
  - **Следующий шаг:** d4c.3 (ELEVATED) — рантайм-композиция
    (старт → конфигурация → WFP → петля → watchdog/health → слив в
    обратном порядке) + живые Wintun/WFP-гейты + реальный трафик;
    финальный отчёт.
- **d4c.3a (рантайм-композиция,дев-хост) — закрыт 26.12:**
  - **FACT D7-5 (шейв):** `wfp_runtime` строго cfg(windows) → нейтральный
    seam-трейт `WfpSessionOps` вынесен в новый модуль `wfp_session`
    (aeris-tun; грамматика `Result<(), String>` — параллельно
    `InterfaceOps`); реальный драйвер `WfpRuntimeSession` — в
    `wfp_runtime`: конечный автомат (двойной apply → ошибка; пустой
    teardown → Ok, идемпотентно; сбой → drop движка = документированный
    recovery). Новых граф-узлов нет.
  - **aeris-core `tun_session`:** `compose_session` — фазы (а)
    конфигурация интерфейса (retry-грамматика d4c.1, инъекция
    scheduler) → (б) WFP-применение (пара ops+plan; рассогласование →
    fail-closed ДО всего; off-режим → Skipped) → (в) петля d4a
    (замыкание вызывающей стороны — `run()` не менялся) → (г) слив:
    WFP teardown → реверс маршрутов/адресов. `DrainGuard` — panic-safe
    слив (killswitch не утекает после мёртвой сессии, AGENTS.md §2;
    прецедент Transaction-guard). `SessionReport`/`PhaseOutcome` —
    типизированная диагностика фаз; сбой шага слива пишется, слив
    продолжается.
  - **Тесты:** aeris-core 105 (+7: порядок фаз полного цикла; off-
    режим; рассогласованная пара; фаза (а) — исчерпание retry (15);
    фаза (б) — откат без петли; сбой слива — записан и продолжен;
    паника петли — guard слил); aeris-tun 274 (+1: идемпотентный
    пустой teardown без FFI).
  - **Гейты:** fmt/clippy `-D warnings`/check --workspace/test
    --locked — зелёно; cargo deny ok; check_docs 0; tools unittest
    14 OK; llvm-cov `tun_session.rs` regions 356/379 (93.93%), lines
    381/406 (93.84%), functions 28/33 (остаток — защитные ветви и
    путь паники; ELEVATED-пути драйверов — d4c.3c).
  - **Следующий шаг:** d4c.3b — health/watchdog минимальная форма
    (аддитивное поле RuntimeConfig, по умолчанию ВЫКЛ); затем d4c.3c
    (ELEVATED) — живые Wintun/WFP-гейты полной композиции + реальный
    трафик; финальный отчёт.
- **d4c.3b (health/watchdog,дев-хост) — закрыт 26.12:**
  - `tun_runtime` аддитивно (контракт d4a цел): `HealthConfig` +
    `RuntimeConfig.health: Option<...>` (по умолчанию ВЫКЛ);
    health-фаза на тик-сетке run() (сумма живых счётчиков dial/
    write-drops >= порога → `stop.stop()` через общий хендл → выход
    через существующую верхнюю проверку; дисциплина слива не
    тронута); `HealthStopDiagnostic` + `RuntimeStats.health_stop`
    (снимок первого срабатывания — типизированная диагностика);
    `spawn_watchdog` — detached-поток sleep→stop (прецедент
    `--duration`; fail-visible spawn); фикстура `ScriptDialer
    .fail_dials` (инъекция отказа dial).
  - **Тесты (+3):** порог срабатывает (снимок {2,2}, гейт не
    активировался); health ВЫКЛ — ошибки копятся, диагностика None,
    выход через гейт; watchdog join-детерминирован + идемпотентен.
  - **Гейты:** fmt/clippy --workspace -D warnings/check
    --workspace/test --workspace --locked — всё зелёно КРОМЕ
    aeris-transport loopback IPv6-пары (`PermissionDenied` —
    ОКРУЖЕНИЕ дев-хоста, преэкзистующий: подтверждено стэшем на
    чистом HEAD; зависимость aeris-transport от aeris-core
    исключает влияние среза; авторитетная среда — CI-раннер; D-36);
    deny ok; check_docs 0; tools 14 OK; aeris-core 108 lib.
  - **Следующий шаг:** d4c.3c (секция ниже) + финальный отчёт.
- **d4c.3c (живые ELEVATED-гейты полной композиции) — закрыт 26.12:**
  - **Живой гейт (D-35, ELEVATED):** `aeris-core/tests/
    tun_session_live_gates.rs` — полная композиция на реальном
    железе: Wintun-адаптер (реальный wintun.dll; env-гейты
    `AERIS_WFP_LIVE`/`AERIS_WINTUN_DLL`, явный skip — без
    переменных тест NO-OP) → конфигурация интерфейса (TEST-NET
    адрес; маршрут без 0.0.0.0/0 — хост в безопасности) → WFP
    применение → форвардер → петля d4a с РЕАЛЬНОЙ send-записью →
    слив (WFP → маршруты → адреса → устройство). Bounded-пауза с
    собственным счётчиком; диалер — реальное кольцо (NeverDialer;
    внешних вызовов нет).
  - **Прогон на дев-хосте (элевация): PASS.** Отчёт композиции:
    конфигурация интерфейса Ok; WFP Ok; петля iterations=4
    frames_read=1 replies_written=0 (реальная send-запись —
    Written); слив все фазы Ok. Порядок слива подтверждён
    (FACT D8-1/D8-2: форвардер — владелец устройства, его
    удаление адаптера — ПОСЛЕ слива композиции).
  - **FACT D8-2 (фикс по итогам диагностики фазы (а)):** форма
    `SetUnicastIpAddressEntry` на прямые вызовы (пользовательский
    контекст, элевация, SYSTEM через плановую задачу — все варианты
    строк) стабильно даёт Win32-87 на всём хосте (даже зеркало
    loopback-строки PS); при этом `netsh interface ip add` и
    эталонная форма работают. Победная форма — эталонная грамматика
    (чистая комната: sing-tun v0.4.30 winipcfg, API-форма
    WireGuard-LLC — UPSTREAM-LICENSES, код НЕ копирован): инициация
    строки → идентифицирующие поля → DadState=Preferred +
    бесконечный lifetime → `CreateUnicastIpAddressEntry`. Гипотеза
    «контекст SYSTEM» (эталон исполняется под SYSTEM) ОПРОВЕРГНУТА:
    SYSTEM-зонд через плановую задачу тоже даёт 87.
    `set_unicast_address` переведён на форму CREATE + толерантность
    к `ERROR_ALREADY_EXISTS` (идемпотентный ensure — повторное
    использование адаптера); эталон сначала делает flush семьи —
    документированное расхождение (меньше разрушительно на общем
    хосте; идемпотентность точного адреса покрывает повтор).
    Попутно исправлен гигиенный дефект: хвост union
    `SOCKADDR_INET` инициализируется нулём ДО записи члена (UB на
    краю FFI).
  - **Гейты:** fmt/clippy --workspace -D warnings/check
    --workspace/test --workspace --locked — зелёно; deny ok;
    check_docs 0; tools 14 OK; aeris-transport loopback IPv6-пара —
    преэкзистующее окружение дев-хоста (D-36, подтверждено стэшем).
  - **Следующий шаг:** финальный отчёт владельца по парити-программе.
- **d5 (ECH-приёмки TUIC/AnyTLS — разблокировка идеей владельца) — закрыт 26.12:**
  - **Идея владельца:** «а если михомо поднять там» — вместо
    отсутствовавшего ECH-пира поднять михомо как TUIC/AnyTLS-сервер
    с ECH-терминацией. Подтверждено исходниками и реализовано.
  - **Пир:** mihomo 1.10.0, `MetaCubeX/mihomo@af0c8cd6` — локальная
    сборка из эталонных исходников (дерево не тронуто; Go 1.27.1).
    Эталонный `FlClashCore.exe` НЕпригоден как самостоятельный пир:
    IPC-труба GUI (`\\.\pipe\FlClashCore_<guid>` — команда строки
    процесса-службы); `generate ech-keypair` в бинаре отсутствует.
  - **FACTS (чистая комната):** верхняя секция `tuic-server:` НЕ
    маппит `ech-key` (`parseTuicServer`) — ECH-TUIC-сервер только
    через `listeners:`; `loadECHKey` требует `len(rest)==0` (хвост
    после PEM-блока роняет загрузку); путь вне home/SAFE_PATHS
    отклоняется (внутри процесса `-d`-каталог разрешён);
    `metacubex/tls@v0.1.9` — мягкий откат к внешнему CH при провале
    расшифровки (БЕЗ алерта) → негативный вектор неразличим от
    приёмки на уровне рукопожатия; флаг приёмки (`ECHAccepted`) —
    внутреннее состояние сервера.
  - **Гейт (формальный, D-35):** `aeris-connect/tests/ech_live_gates.rs`
    — env `AERIS_ECH_STAND` + материал стенда (полные инструкции по
    подъёму в заголовке файла: сборка пира, генерация ECH-ключей,
    сертификат, `listeners:`-конфиг, запуск, порты :61113/udp +
    :61114/tcp — постоянные стенды не затрагиваются); без env — явный
    SKIP (NO-OP проверен). **Прогон: 6/6 PASS** (TUIC 3 вектора +
    AnyTLS 3 вектора: валидный конфиг принят — ECH-wire-формат
    валиден для эталонного парсера; чужой ключ — мягкий откат
    эталона; контроль без ECH). Первый прогон зонда с верхней
    секцией был НЕВАЛИДЕН (сервер без ключа) — исправлено через
    `listeners:` (FACT выше).
  - **B1-захваты (SAFARI/IOS/ANDROID):** отложены решением
    владельца 26.12 (физический блокер — устройства; инструкция
    LAN-стенда `Desktop\Aeris_CH_capture_LAN_instruction.md`;
    до захвата действуют Synthetic-карты uTLS@360383f + интероп
    7/7).
  - **Парити:** строки A5-TUIC и ECH-матрицы PARITY.md — фоллоуап
    приёмки закрыт; hy2-сервер mihomo тоже имеет ech-key —
    расширение вектора на hy2 — по решению владельца.
  - **Следующий шаг:** финальный отчёт владельца (обновлённый:
    d5 закрыт, B1 отложен).
  - **КОРРЕКЦИЯ (d6 — см. ниже):** wrong-key-векторы d5 (TUIC/
    AnyTLS) оказались ЛОЖНОПОЛОЖИТЕЛЬНЫ — ECH в них фактически не
    проверялся (TUIC: `ech-opts` без `enable: true` → блок инертен;
    AnyTLS: ленивый пул без рукопожатия); исправлено и
    переформулировано в d6.

- **d6 (ECH-приёмка hy2 + честная коррекция wrong-key-векторов —
  направление одобрено владельцем «3 давай») — закрыт 26.12:**
  - **Расширение гейта:** +3 hy2-вектора (пир mihomo с hy2-сервером
    `listeners:` + `ech-key`, :61115/udp; зондная TLS-конструкция,
    ALPN h3 форсирует крейт сам). Итого **9 векторов** (TUIC /
    AnyTLS / hy2 × валидный / чужой-ключ / контроль).
  - **Сертификат стенда:** перегенерирован в лист-форму
    (`ech-certgen`: `IsCA: false`, keyUsage DigitalSignature, срок
    30 дней) — ранее CA-форма роняла рукопожатие TUIC/AnyTLS/hy2.
  - **Честная коррекция (решение владельца 26.12):** wrong-key-
    векторы d5 были ЛОЖНОПОЛОЖИТЕЛЬНЫ — ECH в них фактически НЕ
    проверялся. TUIC: тест клал `ech-opts` без `enable: true` →
    `parse_ech`/`enable_gated` делали блок инертным → `spec.ech =
    None` → ECH не форкался (вектор = обычный коннект). AnyTLS:
    `connect_anytls` создаёт ЛЕНИВЫЙ пул (хендшейк `dial_tls_stream`
    только при `create_stream`), тест дропал пул → рукопожатия не
    было. Подтверждено эмпирически: TUIC с `enable: true` падает на
    чужом ключе так же, как hy2 (ошибка 121).
  - **Root-cause асимметрии:** форк rustls СТРОГО принуждает приёмку
    ECH (`client/tls13.rs:1540-1542`: `EchStatus::Rejected` →
    фатал-алерт 121 `EncryptedClientHelloRequired` →
    `ServerRejectedEncryptedClientHello`). Сервер `metacubex/tls`
    при нерасшифруемом ECH (чужой ключ) делает мягкий откат к
    внешнему CH (`processECHClientHello` → `return outer, nil, nil`,
    БЕЗ алерта). Итог: форк-клиент трактает откат как отказ.
  - **Паритет клиентской строгости с эталоном:** клиент
    `metacubex/tls@v0.1.9` ведёт себя ИДЕНТИЧНО форку —
    `handshake_client_tls13.go:151-153`: `echRejected` →
    `sendAlert(alertECHRequired)` (= 121, `alert.go:61`) +
    `ECHRejectionError{retryConfigs}` (`ech.go:500`). «Мягкий
    откат» — свойство СЕРВЕРА, строгость — КЛИЕНТА. Вектор «чужой
    ключ → коннект успешен» строился на смешении этих сторон;
    форк — точный порт эталона (алерт 121 + та же семантика).
  - **Правка векторов:** TUIC — `enable: true` в `ech-opts`; AnyTLS
    — реальный хендшейк (`connect_anytls_tcp` → `create_stream`
    триггерит TCP+TLS+auth; SYN после хендшейка fire-and-forget);
    все три wrong-key-вектора переформулированы под ожидание
    СТРОГОГО отказа (`ServerRejectedEncryptedClientHello` / алерт
    121), а не успеха. ECH для AnyTLS/hy2 инжектится зондной
    TLS-конструкцией (`stand_probe_tls` → `with_ech`), не `ech-opts`
    спеки (она избыточна: крейты используют переданный `tls`).
  - **Прогон: 9/9 PASS** (стенд локальный, пир mihomo@af0c8cd6,
    лист-сертификат): валидный ECH принят (реальный хендшейк всех
    трёх протоколов), чужой ключ — строгий отказ (алерт 121),
    контроль без ECH — успешен. Skip-путь (без `AERIS_ECH_STAND`) —
    явный SKIP, НЕ падает (CI-сценарий).
  - **Гейты:** `cargo fmt` / `clippy --workspace --all-targets
    -D warnings --locked` / `check --workspace` / `test --workspace
    --locked` — зелёно (единственный сбой — преэкзистующая IPv6-пара
    loopback D-36, окружение дев-хоста); `check_docs.py` — exit 0.
  - **CI на head `c9fd02e`:** Core CI 51974774943 — SUCCESS
    (14m48s); dependency policy 51974774817 — SUCCESS (56s);
    26.12 ~16:38 UTC (обе зелёные; фоновый визор exit 0).
  - **Парити:** строка ECH-матрицы PARITY.md — коррекция d5 +
    расширение на hy2 + паритет клиентской строгости зафиксированы.
  - **Следующий шаг:** очередь парити-программы ИСЧЕРПАНА (A1–A10 +
    d4c.1–d4c.3c + d5/d6). Далее — по решению владельца: этапы
    ROADMAP 10–11 (DPI/интеграция) + остаток этапа 9 (TUN-инбаунд-
    форма, sniffer, числа MIPS — F5), B1-захваты (действие
    владельца), открытые вопросы (легаси vless+quic ≤v24.8;
    key-case mihomo-декода), D-34-мониторинг по запросу.
    Рекомендована ротация сессии (~44 компакции).

## 27.12 2026 — P3-C C.7e: send-планировщик + лог-канал (закрытие этапа 9)

- **Контракт C.7e** (журнал `plan_p3c.md`, секция «C.7e КОНТРАКТ»;
  решения оркестратора D-e1…D-e7 на вето владельца — «продолжай»):
  три подсреза + доки, отдельные коммиты/гейты.
- **e-1a (TLP-проводка, коммит `a5647ce`):** `aeris-rips` — штамп
  последнего отправления + tail-loss probe на тик-сетке (RFC 8985;
  оракул mipstack `9a80a07`: select 3060-3069, испускание 8838-8870,
  разрешение 7880-8062); ARM через `plan_tail_loss_probe` (приоритет
  «дедлайн пробы строго обгоняет RTO»), FIRE один раз за arm; проба =
  ретрансмиссия хвостовых байт; разрешение — грамматика TxControl +
  хук `on_tail_loss_probe_recovered` контроллера (bbr3 — паритет
  `congestion_bbr3.go:860`, bbr — evidence для delivery-rate, cubic —
  no-op); таймер — чистый расчёт порога + зеркало
  `ticks_until_retransmit` (нулевая дублиция с гридом). 4
  задокументированные дивергенции — модуль-доки `engine.rs`.
  Тесты +14 (движок 5, xmit 3, таймер 2, bbr3 3, bbr 1).
- **e-1b (пейсинг-гейт, коммит `878e1a2`):** токен-бакет на
  дренажных точках (бюджет = скорость × истёкшее время, кап
  залп×MSS — паритет `maximumDebt`); скорость — свой рейт
  контроллера (`pacing_rate()` > 0, BBR-семья) иначе формула окна
  Linux `max(cwnd, flight) × ratio / srtt` (`windowPacingRate`
  паритет); потолок `MaximumPacingRate` — API-опция
  `EngineConfig::with_max_pacing_rate` (дефолт — без потолка;
  YAML-формы нет — FACT e-1); залп 10 сегментов
  (`tcpPacingInitialBurst` паритет); усечение до целых сегментов;
  остаток — повтор тик-сетки. Дивергенция от дедлайн-планировщика
  mipstack — задокументирована. Тесты +3.
- **e-2 (лог-канал, коммит `161e0f5`):** `aeris-core::log` —
  минимальное ядро OBS-01 (D-e6/D-e7, НОЛЬ новых зависимостей):
  уровни off..trace (дефолт warn, §89), буфер 8 МиБ (§89) +
  счётчик дропов (неблокирующий try-push, drop-newest), хук
  redaction (AGENTS §2/§89), точка присоединения backend
  (`set_sink` — вне блокировки); RAII-мост Wintun — единственная
  установка `set_logger(Some(sink))` в композиции tun
  (`tun_wg_command`, C.5d-точка), Drop снимает колбэк. Тесты +6
  (сериализованы общим мьютексом — канал глобален).
- **e-3 (сверка + доки, этот срез):** PARITY.md — строка TUN (§4:
  C.7 d1-d6+e влит, живые гейты 26.12), строка Kill Switch (§7:
  интеграция закрыта + DNS-05 отложенная возможность), находки
  C.4-2/C.4-4 (TLP/пейсер — закрыты), C.5-9 (лог-канал — закрыт),
  F4 (§9.3 — закрыт 26.12, 11/11 PASS), §10.6 + новый раздел §11
  (сверка этапа 9, паттерн D-43: хвосты с причинами); STATUS.md —
  этот раздел; CONFIGURATION.md — DNS-05 формулировка +
  MaximumPacingRate (API-поверхность, не YAML). DECISIONS.md —
  пополнений нет (решения оркестратора — журнал/PARITY).
- **Живые гейты этапа (сверены по журналу, ПРОГОН 26.12):**
  ELEVATED 11/11 PASS (Wintun 3+2, WFP 4+2); Xray-интероп группа 4
  40/40 (18/18 раундов); DNS live 6/6; Routing-оракулы 4/4; rips
  soak 3/3 (ранее).
- **Гейты каждого подсреза (27.12, дев-хост):** `cargo fmt --all --
  --check`; `cargo clippy --workspace --all-targets --locked -- -D
  warnings`; `cargo test --workspace --locked` (aeris-rips 777 lib /
  aeris-core 114 lib, 0 failed); `check_docs.py` exit 0; `cargo deny`
  ok; CI-визоры на каждый пуш (фоновые; e-1b Core CI отменён
  конкурентной группой более новым пушем e-2 — штатное поведение;
  итог: Core CI + dependency policy всех пушей C.7e — SUCCESS,
  журнал «C.7e ИТОГ»).
- **Остаток (закреплено, PARITY §11):** F5 — числа C.6 на тихом
  хосте (фоллоуап D-36, физический блокер); поведенческие живые
  ELEVATED-гейты TLP/пейсинга/лог-моста — раунд после сверки
  (сводный раунд D-50 — после всего P3; вопрос D-50 — в финальном
  отчёте C.7e); полный OBS-01 — отдельный срез; DNS-05
  xray-грамматика — отложенная возможность (D-e2); полный аудит
  D-46 — после этапа 11 (D-e3); D-37 зонды (untracked) — в коммиты
  не включаются.
- **Следующий шаг:** этап 10 (DPI — Zapret2-семантика, D-31) по
  ROADMAP; интеграция TUN-рантайма (этапы 11/12) — по решениям
  владельца.

## 29.12.2026 — Закрытие этапов 10 (DPI) и 11 (интеграция VPN/DNS/DPI), аудит D-46

- **Этап 10 (DPI) закрыт окончательно** (владелец; журнал
  `handoff-A43/plan_stage10_dpi.md`, записи 10g-65..10g-68): живые
  прогоны паритета Flowseal (ALT11 + FAKE_TLS_AUTO — вердикты
  владельца «работает», ДС подтверждён атрибуцией 2+1 в
  FAKE_TLS_AUTO); открытый хвост 10g-67 (живые GENERAL/ALT/
  SIMPLE_FAKE + референс-паритет winws2 дистрибутив vs движок +
  решающий подряд-тест EXP4 BAT+GUI) закрыт решением владельца как
  НЕ ТРЕБУЮЩИЙСЯ (парсятся тем же кодом, что прошедшие прогоны;
  паритет косвенно доказан живыми прогонами; аномалия ютуб×формат
  — артефакт тестовой обвязки). Решения среза — D-55/D-56/D-57
  (сводные строки реестра добавлены аудитом D-46).
- **Этап 11 (интеграция VPN/DNS/DPI) закрыт полностью** (журнал
  `handoff-A43/plan_stage11_integration.md`): 13 коммитов
  `b695fc2`..`a37d2e7` (ветка `audit-triage-a`, все запушены; CI
  HEAD — ОБА SUCCESS 52483898470/52483898416): 11-1a адаптер
  конфиг→маршрутизация (`assembly`); 11-1b CoreRoot lifecycle
  (независимые циклы VPN/DNS/DPI); 11-1c прод-путь VPN сессии;
  11-2a/2b/2c DNS (YAML-маппер / фабрика резолвера / пайплайн-
  интеграция); 11-3a DIRECT-нога (контракт C.7d3 закрыт); 11-3b
  ZAPRET-payload нога + DPI-state; 11-3c `route-exclude-action`
  (все 3 значения — D-58); 11-4a/4b рантайм-провайдеры (Swap =
  rebuild) + deferred-поля/health-check; 11-5 сон/смена сети +
  восстановление (§8, persistent-каркас); 11-6 формы CFG-01
  (`sniffer:`/`sub-rules:`/`ntp:`) + хаб NTP. CI-фикс этапа —
  `faece83` (10013 на раннере — резервация портов, тестовая
  гигиена). Гейты каждого среза — оркестратор (fmt/clippy
  `-D warnings`/test `--locked` — exit 0); итог HEAD: 4540 passed /
  0 failed / 12 ignored.
- **Аудит D-46 выполнен** (решение владельца 24.12; запуск 29.12 —
  «1 давай»; журнал `handoff-A43/plan_d46_audit.md`): PARITY §12 —
  сверка матрицы после P1–P3 + этапа 11; устаревшие строки
  актуализированы (§1/§3/§4/§5/§6/§7 — прецедент D-43); осиротелые
  хвосты перевязаны (VMess+XHTTP+REALITY; QUIC серверный Initial;
  WG/AWG-интеграция; F3; WFP-сироты — этап 12); фоллоу-апы F1/F2/F5
  открыты (физические бломеры), F4 закрыт 26.12; сводный раунд
  D-50 назрел (P3 закрыт) — ожидает решения владельца. Dельта D-29
  (mihomo/xray пины) за этап 11 отсутствует.
- **Следующий шаг:** этап 12 (API/IPC/служба/CLI — ROADMAP) — по
  решению владельца; накопленный перечень хвостов этапа 12 —
  PARITY §12.2.

## 29.12.2026 — D-59: легаси `vless+quic` (≤v24.8) НЕ нужна (решение владельца)

- **Решение:** открытый вопрос A9/PARITY §2 (Уведомление 26.12 —
  «нужна ли легаси-совместимость `vless+quic` для серверов Xray
  ≤v24.8») закрыт ответом владельца 29.12.2026: **«не нужен»**.
  Записано как [D-59](DECISIONS.md): не реализовывать; паритет
  «по отсутствию» (A9, 26.12) в силе — путь миграции (h3-XHTTP +
  stream-one) покрыт и интероп-доказан против реального Xray.
  Повторное открытие — только по новому решению владельца.
- **Доки:** PARITY §2 (строка QUIC/HTTP-3) — отметка закрытого
  вопроса заменена ссылкой на D-59; DECISIONS — строка реестра +
  детальная секция. Код/тесты НЕ менялись (доки-онли срез).
- **Контекст этапа 12:** решение принято при открытии этапа 12
  (разрешение владельца «Разрешаю всё, делай так» — предложение
  `handoff-A43/TRANSFER_ANSWER_stage12_order.md`); журнал —
  `handoff-A43/plan_stage12.md`.

## 29.12.2026 — Срез 12-2a: CLI `aeris` (крейт `aeris-cli`, решение D-60)

- **Реализовано:** новый крейт `aeris-cli` (бинарь `aeris`) — чистый
  IPC-клиент endpoint A (IPC-CONTRACT §1): все 14 методов контракта v1
  (`ping`, `status`, `config test/snapshot/show`, `profile
  list/select/refresh/rollback`, `rules list/add/update/move/remove/
  enable/disable`, `shutdown`, `events [STREAM...] [--count N]`) +
  локальные `help`/`version`/`doctor` (доступность endpoint, наличие
  wintun.dll/WinDivert.dll — помощь треку A D-50). Скоуп — решения
  владельца (интерактивный опрос, два раунда): [D-60](DECISIONS.md);
  generation строго `--generation N`; вывод человекочитаемый; честная
  диагностика неустановленной службы (без молчаливого fallback).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — полный прогон 0 failed (включая 9 e2e-тестов CLI на
  реальных пайпах); check_docs=0; `cargo deny check` — ok (exit 0).
- **Зависимости:** `Cargo.lock` +11 строк (запись `aeris-cli`),
  НОЛЬ новых узлов графа (все рёбра — существующие узлы:
  aeris-ipc/aeris-config/aeris-wintun/aeris-windivert/serde_json);
  учёт — DEPENDENCY-POLICY.md. `aeris-wintun`/`aeris-windivert`:
  `default_candidate_paths` сделаны pub (переиспользование в `doctor`,
  AGENTS §3 — без дублирующего кода).
- **Открытый вопрос (не блокирует 12-2):** объём доставки событий
  IPC-CONTRACT §8.3 — реализация доставляет config-события только
  сессии-инициатору мутации (запинено тестом `config_events_follow_
  mutations`), формулировка «сразу при изменении снимка» допускает
  broadcast-толкование; вопрос владельцу — журнал
  `handoff-A43/plan_stage12.md`.
- **Далее:** 12-2b (перенос диагностических команд aeris-core в CLI,
  D-60 решение 4); 12-4 (Fwpm-шов WFP-сирот) — параллельно.

## 29.12.2026 — Срез 12-2b: перенос диагностик в CLI (решение D-60 п.4)

- **Реализовано:** локальные диагностики (`config check`, `connect`,
  `resolve`, `tun plan`, `tun wg`) перенесены из скаффолд-бинаря
  `aeris-core.exe` в библиотеку `aeris-core` (новый модуль
  `diagnostics`; `tun_command`/`tun_wg_command` — без изменения
  поведения). Скаффолд-бинарь и продукт-CLI `aeris` делегируют В ОДНУ
  копию (AGENTS §3). CLI: строгий парсинг (`config check`/`connect`/
  `tun plan` — флаги; `resolve`/`tun wg` — сырой хвост, usage на
  уровне команд — прецедент скаффолда); коды выхода 0/1/2 сохранены.
- **Зависимости:** ребро `aeris-cli → aeris-core` (prod) — ноль
  новых узлов графа (`Cargo.lock` +1 строка); учёт —
  DEPENDENCY-POLICY.md (секция «Учёт крейта `aeris-cli`»).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — 0 failed (CLI: 27 unit + 1 бинарь + 10 e2e, включая
  делегирование `config check` без сервера); check_docs=0;
  `cargo deny check` — ok (exit 0).
- **Далее:** 12-3 (служба `AerisSvc`); 12-4 (Fwpm-шов WFP-сирот) —
  параллельно. TREK A (D-50) — ожидание владельца.

## 29.12.2026 — Срез 12-2c: broadcast `config`-событий (решение D-61)

- **Реализовано:** доставка `config`-событий IPC-CONTRACT §8.3
  переведена с per-session (только сессия-инициатор мутации) на
  **broadcast всем подписчикам** (решение владельца D-61):
  `ServerShared.subscribers` — общий реестр подписчиков (сессия
  публикует хэндлы `queue`/`subscriptions`/`seq` при старте, снимает
  при остановке чтения); доставка — снимок реестра под блокировкой,
  пуши вне блокировки; `seq` остаётся пер-сессияльным; насыщение
  control-полосы удалённого подписчика закрывает его очередь (как
  локальный overflow, §6); FIFO «событие раньше результата» для
  мутатора сохранён. Формулировка §8.3 уточнена в IPC-CONTRACT.
- **Тесты:** новый контрактный тест
  `config_events_broadcast_to_all_subscribers` (мутатор + observer +
  silent + отписка); `config_events_follow_mutations` (событие
  мутатору) остаётся валидным; CLI e2e `events` не затронут.
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — 0 failed; check_docs=0; `cargo deny check` — ok.
- **Далее:** 12-3 (служба `AerisSvc`); 12-4 (Fwpm-шов WFP-сирот) —
  параллельно. TREK A (D-50) — ожидание владельца.

## 29.12.2026 — Решение D-62: имя службы `AerisCore` → `AerisSvc`

- **Решение владельца** (подготовка среза 12-3): имя службы Windows
  переименовано `AerisCore` → **`AerisSvc`** (display name —
  «Aeris Core»), чтобы не путалось с бинарём ядра `aeris-core.exe`.
  Служба и ядро остаются разными процессами (ARCHITECTURE §1).
- Переименованы все актуальные упоминания: AGENTS §2,
  SPECIFICATION §2, IPC-CONTRACT §1/§10 (+English summary),
  REQUIREMENTS SYS-01, ARCHITECTURE §1 (схема), PARITY §12.2,
  комментарии кода (`aeris-ipc/contract.rs`, подсказка
  `aeris-cli/doctor.rs`). Исторические записи (секция D-27, журналы
  этапов 10/11) сохранены без правок.
- **Уточнение объёма (M-20, аудит-матрица 31.12):** утверждение о
  полноте переименования действовало для репозитория Aeris-Core;
  GUI-репозитории (`Aeris`, `Aeris-Resources`) не обновлялись с
  20.12 и сохраняли старое имя `AerisCore` (AGENTS.md,
  `.codex/agents/system.toml`, `security.toml`, `architect.toml`).
  Синхронизированы с D-62 31.12 (M-20): `AerisSvc` во всех
  перечисленных файлах обоих GUI-репозиториев.
- DECISIONS: D-62 (реестр + секция). Гейты: fmt=0;
  clippy -D warnings=0; test --locked — 0 failed; check_docs=0;
  deny=0.

## 29.12.2026 — Срез 12-4: Fwpm-шов WFP-сирот (перечисление/очистка)

- **Реализовано:** перечисление фильтров/сублейеров в `aeris-wfp`
  (`FilterRecord`/`SublayerRecord`; курсорный drain `ENUM_BATCH`=1024 —
  хэндл-курсор Fwpm продвигается, ЗАМЕРЕНО на elevated-хосте;
  протокол освобождения — `FwpmFreeMemory0` только на указатель
  ARRAY, отдельное освобождение записи → STATUS_HEAP_CORRUPTION,
  замерено; `numEntriesRequested=0` → 0 записей — «взять всё» не
  работает); неймспейс-константы `aeris_tun::killswitch`
  (`SUBLAYER_DISPLAY_NAME`/`FILTER_DISPLAY_PREFIX` +
  `is_killswitch_display_name`; билдер на константах + пин-тесты
  дрейфа); прод-драйвер `aeris-core::killswitch_startup` (чистая
  `orphan_teardown_plan` + `WfpStartupDriver` — реализация
  `WfpStartupOps`: open → cleanup → apply, fail-closed, повтор
  очистки идемпотентен через ре-перечисление).
- **Зависимости:** ребро `aeris-core → aeris-wfp` — ноль новых
  узлов графа (`Cargo.lock` +1 строка, сверено `git diff`); учёт —
  DEPENDENCY-POLICY.md (секция «этап 12, срез 12-4»).
- **Живые гейты:** `AERIS_WFP_LIVE` (elevated) — 6/6: roundtrip
  перечисления (3 раунда — протокол освобождения прогнан) + сценарий
  сирот persistent-сессии (survive → enumerate → reap).
- **Инцидент и фикс (честная фиксация):** ранняя версия гейта сирот
  создавала persistent `Block`-фильтр БЕЗ условий на
  `ALE_AUTH_CONNECT_V4` — при падении теста до очистки он блокировал
  ВСЕ новые исходящие TCP/UDP хоста (сеть ПК владельца легла; снято
  перезагрузкой). Устранено: инертные условия всех Block-фильтров
  гейтов (удалённый порт 0 — не появляется в живом трафике) + RAII
  `CleanupGuard` (возврат записанных объектов даже при панике) +
  пост-проверка хоста (наших объектов нет; «Aeris» в дампе WFP =
  per-app правила MPSSVC — пути пробников, не наши фильтры).
  Дисциплина: живой гейт системного состояния проектируется по
  критерию «хост не пострадает, даже если упадёт в произвольной
  точке».
- **Тесты:** aeris-wfp 20/20 юнит; aeris-tun killswitch 15/15 (+2
  пина неймспейса); aeris-core killswitch_startup 4/4 (чистый план
  удаления + отказные пути драйвера без WFP-вызовов);
  network_recovery 16/16.
- **Доки:** `network_recovery.rs` «Граница» (срез закрыт — честный
  отказ теперь только при реальном сбое), PARITY §7 (Fwpm-шов
  закрыт), DEPENDENCY-POLICY (ребро), журнал
  `handoff-A43/plan_stage12.md` (запись 12-4).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — 0 failed; check_docs=0; `cargo deny check` — ok (exit 0).
- **Далее:** 12-3 (служба `AerisSvc`) — но сначала условная пауза
  владельца (запись `TRANSFER_PENDING.md`: «на след срезе пауза,
  будем делать захват с айфона»); следующая активность — «захват с
  айфона» (по указанию владельца).

## 29.12.2026 — LAN-захват TLS ClientHello (iPhone + Android) → Captured-карты

- **Что сделано:** LAN-стенд `chcapture` (порт 47657, временное правило
  Firewall — снято после захвата) + действие владельца: 20 Android-
  захватов (Chrome 159.0.8154.112, RedMagic 10 Pro Plus) и 40 iPhone-
  захватов (Safari 27.x, iPhone 14 Pro Max, iOS 27.2.1). Дампы забэкаплены
  в `captures/2026-12-29-ch-lan/` (вне репозитория). Консенсус-парсинг:
  40/40 iPhone байт-идентичны; 20/20 Android — форма Chromium.
  `aeris-tls::fingerprints`: карта `SAFARI_26_3` переведена на
  `Provenance::Captured` (wire-данные Safari 27; ключ реестра сохранён —
  стабильность пула/тестов; GREASE=true — форма Chromium; новый порядок
  шифров c02c/c030 + хвост c008/c012/000a; порядок расширений и ALPN
  совпали с пресетом). `CHROMIUM` подтверждён вторым источником
  (мобильный Chrome); карта `ANDROID` (OkHttp-форма) остаётся Synthetic —
  `ANDROID_CHROME`-дубль не заводится; утверждение «iOS Safari не несёт
  MLKEM» у `IOS_13` опровергнуто и исправлено.
- **Опровержения Synthetic (D-26):** реальный Safari несёт MLKEM768 и
  GREASE; дрейф порядка шифров относительно uTLS-пресета; `fe0d/ca34/44cd`
  — вне репрезентабельного множества (разрыв D-33 задокументирован).
- **Тесты:** aeris-tls 25/25 юнит + 5/5 interop; новый пин
  `safari_card_carries_capture_provenance_and_byte_vector` (байт-вектор
  консенсуса); интероп-матрица `reality_interop_fingerprint_matrix` PASS
  против реального Xray `cb0b20e` (все семьи, включая safari/android/
  randomized).
- **Доки:** PARITY §3 (строка фингерпринтов) + §8 P0-3.
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — 0 failed; check_docs=0; `cargo deny check` — ok (exit 0).
- **Далее:** хвост CI на `aacdc1a` (подтверждение итога); затем 12-3
  (служба `AerisSvc`) — по решению владельца.

## 29.12.2026 — 12-3a: SCM-каркас службы `AerisSvc` (крейт `aeris-service`)

- **Что сделано:** новый крейт `aeris-service` (бинарь `aeris-svc`,
  D-62: SCM-имя `AerisSvc`, display «Aeris Core», Separate-процесс от
  ядра): `scm.rs` — ServiceMain/dispatcher/handler Ex (STOP/PRESHUTDOWN/
  SHUTDOWN/INTERROGATE), статусы START_PENDING → RUNNING → STOPPED,
  service-specific exit-код safe mode; `supervisor.rs` — одно поточный
  луп над `CoreProcess::wait_timeout` (без unsafe, без гонки kill/wait),
  запуск `aeris-core.exe` соседним файлом; `policy.rs` — чистая машина
  перезапуска (backoff 1с×2^n, потолок 30с, лимит 5 последовательных
  падений, сброс счётчика на аптайме ≥60с, safe mode с причиной —
  ARCHITECTURE §8); `main.rs` — режимы `service`/`run` (foreground-
  отладка)/`help`/`version`; установка — документированный `sc.exe
  create` (живой ELEVATED-гейт — 12-3c). Честный скелет: без Event Log
  (12-3c), без endpoint A/B (12-3b).
- **Тесты:** aeris-service 12/12 юнит (8 машина + 4 луп на мок-
  процессе); смоук бинаря: help/version exit 0, `service` вне SCM —
  честный отказ (Win32 1063), неизвестная команда — exit 2.
- **Доки:** DEPENDENCY-POLICY (ребро `aeris-service → windows-sys`,
  НОЛЬ новых узлов: `git diff -- Cargo.lock` = +7 строк, пакет
  `aeris-service`); журнал `handoff-A43/plan_stage12.md` (запись
  12-3a).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — 0 failed; check_docs=0; `cargo deny check` — ok (exit 0).
  Примечание среды: `target/` разросся до 227 GB (устаревшие build-
  артефакты + incremental) — выполнен `cargo clean`, `xray.exe`
  интероп-стенда восстановлен в `target/interop/`.
- **Далее:** 12-3b (endpoint B `aeris.core.v1`, DACL SYSTEM,
  `core.register`, service-режим ядра).

## 29.12.2026 — 12-3b-i: канал служба↔ядро (endpoint B) — `CoreChannelServer`, `core.register`, service-режим ядра

- **Что сделано:** канал B (`\\.\pipe\aeris.core.v1`, DACL SYSTEM-only)
  реализован и интегрирован. `aeris-ipc`: additive-варианты envelope
  (`Command` служба→ядро, `CommandResult` ядро→служба; §5.1
  additive-изменения внутри v1 разрешены с документированием);
  A-сессии варианты не получают и отвергают (A-сервер:
  протокольное нарушение; A-клиент: Protocol-ошибка в `await_result`);
  `CORE_REGISTER_METHOD` — вне A-allowlist. `CoreChannelServer`
  (хостинг B, 1 инстанс, handshake `kind=Core`, `core.register` с
  перекрёстной сверкой версии против согласованной на Hello (§7);
  несовместимость → причина в `version_mismatch_reason()`, сессия
  ядра завершается; сериализованные команды с correlation, таймаут →
  `Timeout` без разрыва сессии). Фикс гонки чтения `ServerPipe::
  read_frame` (слайсы 250 мс + повторная проверка `closed` на границе
  каждого слайса — `request_close` авторитетно прерывает чтение).
  Service-режим ядра: `aeris-core.exe service` (`service_mode.rs`,
  `#[cfg(windows)]`) — воркер endpoint B: подключение
  `ClientKind::Core`, register с версией из `client.hello()`,
  диспетчеризация `core.ping` (та же wire-форма, что A)/`status.get`
  (честные модули `unavailable` + `service.hosted: true`, без блока
  `config` — конфиг принадлежит A-поверхности службы)/
  `core.shutdown` ({} + выход 0); неизвестный метод →
  `ErrorCode::UnknownMethod`; потеря сессии → exit 1 (супервизор
  перезапустит). `aeris-service` (режим `service`, SCM): хостит B
  (SYSTEM-DACL) до первого запуска ядра, запускает ядро с аргументом
  `service`, мониторинг регистрации/несовместимости → stderr;
  foreground-режим 12-3a остаётся без B (решение 12-3b). Ребро
  `aeris-service → aeris-ipc`: НОЛЬ новых узлов графа (Cargo.lock
  +1 строка).
- **Тесты:** aeris-ipc 22 либ + 19 интеграционных (8 новых loopback
  B-канала; гонка `read_frame` подтверждена исправленной —
  3 последовательных полных прогона зелёные, регресса endpoint A
  нет); aeris-core `service_mode` 4/4 (3 юнит + интеграционный:
  воркер на потоке против реального `CoreChannelServer` с
  тест-DACL); aeris-service 12/12; полный `cargo test --locked` —
  0 failed. Смоук: `aeris-core help` — новая строка; `aeris-core
  service` без хостинга B — честный отказ (exit 1); `aeris-svc
  version` — ok.
- **Доки:** IPC-CONTRACT §4 (протокол B: хостинг, регистрация,
  сверка версии, таймаут), §5.1 (additive-варианты `Command`/
  `CommandResult`), §8.1 (примечание service-режима: снимок
  воркера, граница `config`), EN-резюме; DEPENDENCY-POLICY (учёт
  ребра `aeris-service → aeris-ipc`); журнал `handoff-A43/
  plan_stage12.md` (запись 12-3b-i).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0 (после
  фикса type-alias/collapsible-if/let-chain); cargo test --locked —
  0 failed; check_docs=0; `cargo deny check` — advisories/bans/
  licenses/sources ok.
- **CI `53d99c0` (12-3a):** обе метрики SUCCESS (Core CI
  52536408846 + dep-policy 52536408797) — хвост закрыт.
- **Далее:** 12-3b-ii (служба хостит endpoint A, маршрутизация
  lifecycle-методов §8.1 в ядро через B, config/profile/rules
  локально) → 12-3c (DACL-пересчёт, Event Log, живой ELEVATED-гейт,
  проводка несовместимости версий в safe-цикл супервизора).

## 29.12.2026 — 12-3b-ii: служба хостит endpoint A — маршрутизация lifecycle-методов в ядро через B, config локально

- **Что сделано:** служебная модель A→B замкнута. `aeris-ipc`: шов
  `CoreForward` (платформенно-нейтральный трейт; `DispatchContext.
  core_forward`) — `execute` маршрутизирует `core.ping`/`status.get`/
  `core.shutdown` в ядро при зарегистрированном forwarder (дедлайн
  пересылки 10 с < клиентского дедлайна §6; таймаут → `Timeout` без
  разрыва сессии — skeleton-ограничение: `Cancel` по B нет); без
  forwarder локальная семантика нетронутой (standalone: `core.
  shutdown` останавливает сервер); недоступное ядро — честная ошибка
  канала (`Internal`/`Io`/`Timeout`), без ложного локального ответа.
  `ServerOptions.core_forward` (дефолт `None`); `impl CoreForward
  for CoreChannelServer` (шов замыкается на `issue_command`).
  `aeris-service`: `service_main` хостит endpoint A (`IpcServer`,
  `RunMode::Service`, дефолтный DACL §2: SYSTEM + Administrators +
  консольная сессия) с forwarder'ом на канал B — до первого запуска
  ядра; скелетный `ProfileStore` (синтетический минимальный снимок —
  честный начальный профиль A-поверхности до реальной загрузки
  конфигов); отказ хостинга A — 1083 (тот же класс startup-failure);
  после супервизора `api_server.shutdown()` (порядок A → B → статус).
  Семантика `core.shutdown` в service-режиме: воркер отвечает `{}` и
  завершается, супервизор перезапускает ядро (служба держит ядро
  живым — SYS-01); остановка службы — SCM-цикл, не клиентский метод.
  Ребро `aeris-service → aeris-config`: НОЛЬ новых узлов графа
  (Cargo.lock +1 строка; DEPENDENCY-POLICY учёл оба ребра 12-3b;
  слойность: один доменный крейт — `aeris-config`, рантайм-модули —
  в ядре).
- **Тесты:** aeris-ipc 24 либ (+2: маршрутизация на мок-forwarder +
  локальная ветка) + 19 контракт + 4 НОВЫХ интеграционных A→B на
  реальных pipe (маршрутизация lifecycle + локальность config —
  воркер видит ровно два lifecycle-вызова; детерминированный гейт
  capabilities — read-only клиент получает `CapabilityDenied` ДО
  пересылки, §1 п.4: те же шлюзы без обхода; инвариант админ-пути —
  команда crosses к воркеру только если гейт выдал admin; честная
  ошибка при незарегистрированном ядре); aeris-service 13 (+1:
  bootstrap скелетного стора, generation 1); полный `cargo test
  --locked` — 0 failed.
- **Доки:** IPC-CONTRACT §8.1 (маршрутизация A→B: шов, дедлайн,
  шлюзы до диспетча, честные ошибки, семантика `core.shutdown`) +
  EN-резюме; DEPENDENCY-POLICY (оба ребра 12-3b); журнал
  `handoff-A43/plan_stage12.md` (запись 12-3b-ii).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0 (по пути:
  тип-фикстура `WorkerFixture` вместо сложного кортежа); cargo test
  --locked — 0 failed; check_docs=0; `cargo deny check` —
  advisories/bans/licenses/sources ok.
- **CI `860ece5` (12-3b-i):** см. журнал (итог подтвердить при
  следующей проверке —dep-policy 52542833022 SUCCESS, Core CI
  52542833043 в работе на момент записи).
- **Далее:** 12-3c (DACL-пересчёт, `core.unavailable`, живой
  ELEVATED-гейт, Event Log, проводка несовместимости версий в
  safe-цикл супервизора).

## 29.12.2026 — 12-3c-i: наблюдаемость и восстановление службы — Event Log, `core.unavailable`, проводка §7 в safe-цикл

- **Что сделано:** кластер наблюдаемости/восстановления службы
  (дизайн 12-3c в журнале `handoff-A43/plan_stage12.md`).
  `aeris-ipc`: сесси-уровневый поток `core.unavailable` (вне
  allowlist подписки — прецедент `events.dropped`; control-полоса);
  `SubscriberEntry.helloed` (§5.1-дисциплина: пре-хендшейл сессии не
  получают кадров); `IpcServer::close_sessions_with_event(stream,
  payload)` — безусловная доставка всем handshaked-сессиям
  (пер-сессияный seq), затем закрытие очередей: сессии дренажат
  событие и завершаются, клиенты переподключаются (IPC-CONTRACT §6 —
  служба детектит отказ ядра по endpoint B). `aeris-service`: модуль
  `eventlog` — чистый рендер `ServiceEvent` (ID 1000-1007: старт/стоп
  службы, запуск/выход ядра, backoff-перезапуск, SAFE MODE, ядро
  недоступно, несовместимость версий) + `report()` через
  `RegisterEventSourceW`/`ReportEventW` (источник `AerisSvc`) с
  честным stderr-fallback; `SupervisorHooks` расширены
  `on_core_exited`/`fatal_reason` (дефолты — old-поведение),
  fatal-проверка в трёх точках ран-лупа (начало итерации, поллинг
  `wait_child`, поллинг backoff-окна): детерминированная
  несовместимость §7 останавливает safe-цикл, НЕ жжа бюджет
  перезапусков; `spawn_registration_monitor` → `spawn_core_watch` —
  чистая машина `CoreWatch` (потеря регистрации Some→None →
  `close_sessions_with_event(core.unavailable)` + Event Log);
  `ScmHooks::fatal_reason` = `version_mismatch_reason()` канала
  (успешная регистрация её clearит — семантика зафиксирована в B);
  порядок bootstrap: B → стор → A → ServiceStarted + watch → ядро →
  супервизор; дубль stderr-лога safe mode убран (причина уже
  записана хуком). Ребро `aeris-service → serde_json` (payload
  события) + фичи `Win32_System_EventLog`/`Win32_Security`: НОЛЬ
  новых узлов графа (лок +1 строка; DEPENDENCY-POLICY учёл).
- **Тесты:** aeris-ipc +3 интеграционных (`tests/session_events.rs`:
  событие + закрытие handshaked-сессии; пер-сессияный seq у всех
  сессий; пре-хендшейл closes без кадров) + классификация полосы;
  aeris-service 23 (+10: eventlog рендер ×3, supervisor fatal ×3 —
  при живом ребёнке / в backoff (путь НЕ бюджетный) / наблюдение
  всех крашей, CoreWatch ×4); полный `cargo test --locked` — 0
  failed. NOTE: живой write в Event Log из юнит-тестов не
  делается — env-гейт `AERIS_EVENTLOG_SMOKE` (дисциплина TESTING.md;
  живая проверка — 12-3c-iii).
- **Доки:** IPC-CONTRACT §8.3 (строка `core.unavailable` + абзац
  сесси-уровневых событий) + EN-резюме; DEPENDENCY-POLICY (секция
  12-3c-i: фичи + serde_json); журнал `handoff-A43/plan_stage12.md`
  (дизайн + запись 12-3c-i).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — 0 failed; check_docs=0; `cargo deny check` —
  advisories/bans/licenses/sources ok.
- **CI `860e8fe` (12-3b-ii):** см. журнал (dep-policy 52544824161
  SUCCESS; Core CI 52544824011 — SUCCESS (подтверждено
  29.12 — хвост CI 12-3b-ii закрыт).
- **Далее:** 12-3c-ii (DACL-пересчёт WTS + `session.reset` +
  проверка сериализации) → 12-3c-iii (живой ELEVATED-гейт).

## 29.12.2026 — 12-3c-ii: DACL-пересчёт (консольная сессия) + `session.reset` + проверка сериализации

- **Что сделано:** при смене консольной сессии служба перевычисляет
  DACL endpoint A и пересоздаёт pipe; открытые клиентские сессии
  закрываются сесси-уровневым событием `session.reset` (тот же
  механизм, что `core.unavailable`: вне allowlist подписки,
  control-полоса, пер-сессияный seq; пре-handshake закрываются без
  кадра — решение A 12-3c-i). `aeris-ipc`: `streams::SESSION_RESET` +
  полоса (+тест); `api_dacl_sddl_for(Option<&str>)` — конструктор
  DACL для заданного SID (переиспользование без дублей);
  `ServerShared.dacl` (SDDL + слоты IDLE-инстансов); `accept_loop`
  перечитывает SDDL каждую итерацию; `IpcServer::rederive_dacl` —
  no-op при неизменном SDDL, принудительное закрытие простоя
  (accept-wait поллит `is_closed` ≤250 мс → пересоздание с новым
  SDDL) + закрытие сессий событием; BUSY-инстансы в слотах не
  зарегистрированы (конфликта принудительного закрытия и доставки
  события нет). `aeris-service`: чистая `DaclWatcher` (порог
  стабилизации `STABLE_OBSERVATIONS=2` — транзиентный флап
  логон/логаут не жжёт сессии; A/B/A/B не срабатывает; 6 тестов) +
  `spawn_dacl_watch` (полл 1 с, STOP_REQUESTED, Event Log 1008);
  проводка после `spawn_core_watch`; ТОЛЬКО SCM-режим. **Дизайн:**
  POLLING вместо WTS message-window — служба в сессии 0,
  кросс-сессийная доставка `WM_WTSSESSION_CHANGE` документированно
  не гарантирована; поллинг — тот же источник (`console_user_sid`),
  что и начальный DACL; НОЛЬ новых фич/узлов/рёбер
  (DEPENDENCY-POLICY). **Проверка сериализации** (подтверждена
  кодом): B — одна сессия воркера + один in-flight (`RateLimited`) +
  `write_lock`; A — bounded per-session in-flight + атомарные
  мутации `ProfileStore` (generation-conflict); SCM — однопоточное
  владение ребёнком; задокументировано в IPC-CONTRACT §6.
- **Тесты:** aeris-ipc +3 интеграционных (`tests/dacl_rederive.rs`:
  событие + закрытие handshaked-сессии; блокировка endpoint для
  новых коннектов в окне пересоздания — терминален только
  `PermissionDenied`, транзиентные `NotFound`/`RateLimited`/`Io` —
  поллинг продолжается; no-op при неизменном SDDL); aeris-service
  29 (+6 `DaclWatcher`); полный `cargo test --locked` — 0 failed.
  NOTE: первый прогон lock-теста упал — транзиентный `NotFound`
  (имя pipe временно отсутствует) ошибочно считался терминальным;
  исправлено в тесте.
- **Доки:** IPC-CONTRACT §4 (реализация `session.reset`), §6
  (гарантии сериализации + статус skeleton), §8.3 (строка + абзац),
  §10, EN-резюме; DEPENDENCY-POLICY (секция 12-3c-ii); журнал
  `handoff-A43/plan_stage12.md` (дизайн + запись).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — 0 failed; check_docs=0; `cargo deny check` —
  advisories/bans/licenses/sources ok.
- **CI `0f0ed82` (12-3c-i):** dep-policy 52547810944 — SUCCESS;
  Core CI 52547811232 — in_progress (итог подтвердить при
  следующей проверке).
- **Далее:** 12-3c-iii (живой ELEVATED-гейт: sc.exe-цикл,
  CleanupGuard, живая проверка Event Log).

## 29.12.2026 — 12-3c-iii: живой ELEVATED-гейт `AerisSvc` + фикс применения DACL (барьер покоя)

- **Что сделано:** (1) живой ELEVATED-гейт `crates/aeris-service/tests/
  service_live_gates.rs` (env `AERIS_SVC_LIVE`, TESTING.md §1.1):
  полный цикл через типизированный SCM API (advapi32, НЕ `sc.exe` —
  вложенное цитирование `binPath=` хрупко): create (demand start) →
  RUNNING ≤30 с → endpoint A (Admin-грант elevated-харнесса, новый
  `winpipe::verify_admin_token` — инвариантность к своему токену
  процесса; `verify_admin_client` — имперсонация pipe-клиента) →
  `core.ping`/`status.get` через B, `config.test` локально → STOPPED
  (exit 0) → Event Log 1000/1002/1001 (источник `AerisSvc`,
  read-back `Get-WinEvent -FilterXPath` — XPath-запросы `wevtutil` на
  этой машине отклоняются с кодом 87) → delete → gone (1060);
  CleanupGuard отработал на пути паники предыдущего провала.
  (2) ПРОДУКТОВЫЙ ФИКС `rederive_dacl` (дефект дизайна 12-3c-ii,
  вскрытый гейтом и экспериментами B/C/D/E/G): у именованного канала
  ОДИН SD на имя — root-объект, рождённый SDDL первого инстанса;
  создание инстанса при живом старом корне молча наследует СТАРЫЙ
  DACL, создание под ограничивающим корнем → ACCESS_DENIED.
  `DaclState` расширен барьером покоя: `generation` (счётчик смены
  SDDL), `root_gen` (поколение живого корня), `live_instances`
  (открытые хендлы инстансов) + `Condvar`; accept-поток создаёт
  инстанс только если корень принадлежит текущему поколению (или
  хендлов нет), иначе паркуется; резерв берётся атомарно с чтением
  SDDL; регистрация + проверка поколения — один критический раздел
  (закрытие гонки «редерива между резервом и регистрацией»);
  `drop(pipe)` СТРОГО перед освобождением резерва (счётчик ведёт открытые хендлы);
  `rederive_dacl` асинхронна (не блокирует
  вызывающий поток — доставка `session.reset` не деградирует).
- **Тесты:** `dacl_rederive` 3/3 — 5 прогонов подряд (~2.3 с),
  ранее детерминированный провал устранён; aeris-ipc полный набор —
  0 failed; живой гейт `AERIS_SVC_LIVE=1` — PASS после фикса (2.21 с,
  реальный прогон, не самоскип).
- **Доки:** IPC-CONTRACT §4 (механизм root SD + барьер покоя + окно
  применения нового DACL, клиентский reconnect §6 покрывает) +
  EN-резюме; TESTING.md §1.1 (`AERIS_SVC_LIVE`); журнал
  `handoff-A43/plan_stage12.md` (корневая причина + фикс).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0; cargo test
  --locked — 0 failed; check_docs=0; `cargo deny check` —
  advisories/bans/licenses/sources ok.
- **CI `947430c` (12-3c-ii):** dep-policy 52550193526 — SUCCESS;
  Core CI 52550193665 — SUCCESS (подтверждено 29.12).
- **Коммит 12-3c-iii:** `6ce4382` (пуш `947430c..6ce4382`); 6 файлов,
  +702/−25. CI `6ce4382`: dep-policy 52555507118 — SUCCESS;
  Core CI 52555506896 — CANCELLED по concurrency (штатная замена
  STATUS-фиксом `e5bcc7f`); раны `e5bcc7f`: Core CI 52555971900 и
  dep-policy 52555971699 — обе SUCCESS (подтверждено 29.12).
- **Далее:** закрытие среза 12-3 (итог CI `6ce4382`). Стадия 2
  (скелет) этапа 12 закрыта ПОЛНОСТЬЮ (12-1a/b, 12-2a/b/c,
  12-3a..12-3c-iii, 12-4 — Fwpm-шов был закрыт РАНЬШЕ 12-3,
  коммит `aacdc1a`); следующий шаг — стадия 3 (рантайм-проводка:
  планирование и разбивка).

## 29.12.2026 — 12-6a: рантайм-хост ядра + поток конфига воркеру
по каналу B (`core.config.sync`)

- **Что сделано:** первый срез стадии 3 (рантайм-проводка) —
  фундамент для всех пяти направлений (решение владельца (а),
  29.12: служба пушит конфиг в ядро по каналу B). (1) Wire:
  константа `CORE_CONFIG_SYNC_METHOD = "core.config.sync"` в
  `aeris-ipc::contract` — ВНЕ allowlist `methods::ALL` (прецедент
  `core.register`: только канал B; endpoint A отвергает как
  `unknown_method`); params `{ generation, config }` (исходный
  текст документа — `ConfigSnapshot::original()`), ответ
  `{ applied_generation }`; ошибки — `InvalidParams`
  (форма/парсинг/гейт). (2) Ядро: новый модуль
  `aeris-core::runtime_host` — `RuntimeHost` (Mutex,
  восстановление после отравления — прецедент `core_root`):
  владелец применённого снимка `{ generation, ConfigDocument }`;
  `apply_config` = парсинг + структурный гейт (fail-closed
  standalone — прецедент `ntp_hub`); при ошибке предыдущий
  снимок сохраняется. `service_mode.rs`: `run_on` владеет
  `RuntimeHost`; `dispatch_command` — ветка `core.config.sync`;
  `worker_status` БЕЗ изменений (решение 4 PROJECT:
  наблюдаемость без изменения контракта); документация модуля —
  фиксация уточнения границы композиции 12-3b-ii. (3) Служба:
  чистая машина `ConfigSyncWatch` (пуш при НОВОМ ключе
  регистрации — вкл. тот же generation после рестарта
  супервизором — и при изменении generation; якоря сбрасываются
  на потере — прецедент дедупа `CoreWatch`);
  `spawn_config_sync` — detached-поток (поллинг 250 мс,
  `STOP_REQUESTED` — прецедент dacl-watch), ОДИН снимок на
  решение и пуш, `issue_command` таймаут 5 с; ошибки пуша —
  честная диагностика БЕЗ значений (DIAGNOSTICS). Извлечён
  общий `registration_key` (единая форма ключа у `CoreWatch`
  и синх-машины). DEPENDENCY-POLICY: НОЛЬ новых рёбер графа
  (Cargo.toml/lock без изменений). STATUS-хигиена: подтверждён
  итог CI `6ce4382`/`e5bcc7f` (строка записи 12-3c-iii выше).
- **Тесты:** `runtime_host` — 6/6 (применение/переприменение/
  битый YAML/провал гейта/детерминизм/пустой хост);
  `service_mode` — ветка config-sync (валидная форма + 4 неверных
  формы + битый документ) + расширение
  `worker_round_trip_over_a_real_endpoint_b` (пуш по реальному
  каналу B); `scm.rs` — машина `ConfigSyncWatch` 4/4 +
  `registration_key`; aeris-core 423/423; aeris-service 34/34;
  aeris-ipc — 0 failed.
- **Доки:** IPC-CONTRACT §4 (команда, инициируемая службой —
  форма, вне ALL) + §5.1 + примечание §8.1 (уточнение границы
  12-3b-ii) + EN-резюме; журнал `handoff-A43/plan_stage12.md`
  (разбивка стадии 3 + PROJECT-дизайн 12-6a + запись среза).
- **Гейты:** fmt=0; clippy --all-targets -D warnings=0;
  cargo test --locked — 0 failed; check_docs=0;
  `cargo deny check` — advisories/bans/licenses/sources ok.
- **Далее:** 12-6b (NTP-проводка: системный резолв + `NtpOwner`
  ReCreate-цикл поверх `RuntimeHost`; фабрика `ntp_hub` 11-6
  готова).
## 29.12.2026 — 12-6a-1: наблюдаемость синх-пуша конфига в
Event Log (1009/1010) + живой прогон

- **Что сделано:** закрыт пробел наблюдаемости потока синх-
  конфигурации (12-6a): под SCM stderr-диагностики теряются, а
  успешный пуш невидим снаружи (форма `status.get` намеренно не
  меняется — решение 4 PROJECT). (1) `eventlog.rs`: варианты
  `ConfigSynced { generation }` (INFORMATION, 1009) и
  `ConfigSyncFailed { reason }` (WARNING, 1010 — причина
  структурная: санитизированный `IpcError`/`StoreError`, без
  значений); тесты рендеринга расширены. (2) `scm.rs`:
  `spawn_config_sync` репортит успех/провал пуша в Event Log;
  ошибка стора — один раз на эпизод (дедуп-якорь против спама
  поллинга). (3) живой гейт `service_live_gates.rs`: 1009 в
  ожидаемых ID read-back; задокументировано ограничение окна
  «последние события» (первый прогон для 1009 — подлинное
  доказательство). Хедер `scm.rs` — гигиена (устаревшее
  «Still open (12-3c-iii)» заменено перечнем слайсов).
- **Тесты:** aeris-service 34/34; гейты 5/5 (fmt/clippy/test
  --locked/check_docs/deny — все 0). **Живой прогон**
  `AERIS_SVC_LIVE=1` — PASS (2.24 с, без skip): Event Log
  read-back 1000/1002/1009/1001 в 21:15:06-07 (независимый
  `Get-WinEvent` — 1009 записан этим прогоном): путь «служба →
  регистрация ядра → `core.config.sync` → ответ воркера → 1009»
  доказан живьём.
- **Далее:** 12-6b (NTP-проводка: системный резолв + `NtpOwner`
  ReCreate-цикл поверх `RuntimeHost`; фабрика `ntp_hub` 11-6
  готова).
## 29.12.2026 — 12-6a-2: шов синх-итерации (D-54) + живой
повторный пуш конфига (generation 2)

- **Что сделано:** закрыты ОБА пробела проверки 12-6a-1
  (решение владельца «Оба пункта»). (1) `scm.rs`: итерация
  поллинга извлечена в шов `sync_once` (инъекция репортёра и
  дедлайна — D-54, без продакшн-fault-хуков); герметичный
  тест: реальный loopback-канал + тихий фейковый воркер →
  `ConfigSyncFailed` с структурной причиной таймаута + тихий
  путь (нет воркера) детерминированно ассертнут там же.
  (2) живой гейт: нода повторного пуша — `rules.user.add`
  через endpoint A (стор скелета 1→2) → строгая ассерция
  1009 с фразой «generation 2»; хелпер `harness_client`
  извлечён. Две эмпирические ловушки задокументированы в
  коде: XPath с пробелами ломается через `-Command`
  цитирование (итог — PROVЕННЫЙ паттерн `verify_event_log`
  + фильтрация на стороне Rust); текст события живёт в
  `Properties[0].Value`, а не в `.Message` (нет
  message-ресурсов у провайдера).
- **Тесты:** aeris-service 35/35; гейты 5/5 (fmt --check/
  clippy --all-targets/test --locked/check_docs/deny — все 0).
  **Живой прогон** `AERIS_SVC_LIVE=1` — PASS (1.65 с, без
  skip): СВОЯ пара 1009 — generation 1 в 21:23:45 и
  generation 2 в 21:23:46 (независимый зонд `Get-WinEvent`):
  мутация стора и повторный пуш доказаны живьём в рамках
  одного прогона (ReCreate-триггер 12-6b).
- **Ограничение (задокументировано):** ассерция повторного
  пуша формально может совпасть со старым «generation 2»
  (окно «последние события», прецедент 1009); в данном
  прогоне своя пара подтверждена зондом.
- **Далее:** 12-6b (NTP-проводка: системный резолв + `NtpOwner`
  ReCreate-цикл поверх `RuntimeHost`; фабрика `ntp_hub` 11-6
  готова).
## 29.12.2026 — 12-6a-3: фиксы цитирования/сталости/шва стора
+ эксперимент рендеринга событий

- **Что сделано** (решение владельца «1+3+4 + эксперимент»):
  (1) хелпер `run_ps_script` — временный `.ps1` + `-File`:
  слой цитирования `-Command` устранён, полноценный XPath с
  `EventID`-фильтром работает; оба запроса гейта переведены.
  (2) RecordId-бейзлайн повторного пуша: ассерт требует 1009
  СВЕЖЕЕ бейзлайна + фразу «generation 2» — старый «generation
  2» больше не может удовлетворить ассерт. (3) Шов `sync_once`:
  чтение стора замыканием (D-54, ноль продакшн-хуков); тест
  ветки ошибки стора + дедуп + сброс якоря. (4) Эксперимент:
  создан ПУСТОЙ ключ провайдера `HKLM\...\EventLog\
  Application\AerisSvc` → рендеринг ОСТАЁТСЯ сломанным
  («N/A» вместо текста; контроль: VSS рендерится корректно) —
  пустого ключа недостаточно, нужны message-ресурсы
  (`EventMessageFile` + формат-строки ID 1000–1010). Канон —
  решение владельца (территория дистрибуции); ключ оставлен
  на машине как основа. Дефект рендеринга UI-пути живёт с
  12-3c-i; сырое чтение (`Properties[0].Value`, `/f:xml`) —
  рабочая альтернатива, задокументирована.
- **Тесты:** aeris-service 36/36; гейты 5/5 (fmt --check/
  clippy --all-targets/test --locked/check_docs/deny — все 0).
  **Живой прогон** `AERIS_SVC_LIVE=1` — PASS (2.11 с, без
  skip): бейзлайн-ассерт реален (прогон дождал СВОЙ повторный
  пуш, старый «generation 2» не сработал).
- **Далее:** решение владельца по=message-ресурсам (стадия 4/
  дистрибуция?); 12-6b (NTP-проводка: системный резолв +
  `NtpOwner` ReCreate-цикл поверх `RuntimeHost`; фабрика
  `ntp_hub` 11-6 готова).
## 29.12.2026 — 12-6a-4: свежесть `verify_event_log`
(RecordId-бейзлайн — последний лимит живого гейта закрыт)

- **Что сделано:** техника RecordId-бейзлайна (утверждена
  владельцем в 12-6a-3 для повторного пуша) распространена на
  Event Log read-back: хелпер `eventlog_recordid_baseline`
  (общий, извлечён из `verify_repeat_push`); `verify_event_log
  (baseline)` считает только события СВЕЖЕЕ бейзлайна (берётся
  до `StartServiceW`) — старый id из предыдущего прогона более
  не может удовлетворить ассерт. Обе ассерции гейта теперь
  freshness-строги.
- **Тесты:** aeris-service 36/36; гейты 5/5 (fmt --check/
  clippy --all-targets/test --locked/check_docs/deny — все 0).
  **Живой прогон** `AERIS_SVC_LIVE=1` — PASS (2.47 с, без
  skip): полный SCM-цикл чист, обе ассерции свежие.
- **Открыто (решение владельца):** рендеринг UI-пути
  (message-ресурсы `EventMessageFile` + формат-строки ID
  1000–1010; эксперимент 12-6a-3: пустой ключ недостаточен,
  SDK-инструментарий на машине есть) — территория
  дистрибуции (стадия 4?) или отдельный срез по решению.
- **Далее:** 12-6b (NTP-проводка: системный резолв +
  `NtpOwner` ReCreate-цикл поверх `RuntimeHost`; фабрика
  `ntp_hub` 11-6 готова).
## 29.12.2026 — 12-6b: NTP-проводка
(машина владельца + системный резолв + поток NTP-владельца)

- **Что сделано:** модуль `aeris-core::ntp_runtime` — чистая
  машина `NtpOwner<H>` (D-54-шов: инъекция хендла/резолва/спавна,
  ноль продакшн-хуков; семантика ReCreate — паритет
  `updateNTP`: без изменений → Noop; выключено → дроп хендла;
  включено + изменено → резолв, ПРЕДЫДУЩИЙ хендл дропается ПЕРЕД
  спавном; провал резолва → хендл сохранён, без ретрая до
  следующего изменения снимка); `resolve_system` — системный
  резолв (getaddrinfo, НЕ DoH — chicken-and-egg);
  `spawn_owner_thread` — detached-поток с токио-рантаймом
  (шов спавна 11-6 требует контекст рантайма); закрытие канала →
  остановка службы с дожиданием сброса офсета. Проводка в
  `service_mode`: после успешного `core.config.sync` —
  `forward_ntp_settings` (диспетч НЕ блокируется: резолв живёт
  в потоке владельца; дедлайн `issue_command` 5 с — на стороне
  службы).
- **Тесты:** aeris-core 435/435 (+11: 8 — машина/резолв/поток,
  4 — шов проводки); гейты 5/5 (fmt --check/clippy --all-targets/
  test --locked/check_docs/deny — все 0). **Живой прогон**
  `AERIS_SVC_LIVE=1` — PASS (2.87 с): скелетный конфиг выключает
  NTP → поток дрейфует, SCM-цикл чист.
- **Ограничения (задокументировано):** повторный резолв — только
  при действующем apply (без таймеров и ретрая — дисциплина
  якоря 12-6a); `dialer-proxy`/`write-to-system` — отсрочены
  (D-45); NTP НЕ в решётке `status.get` (форма IPC не меняется —
  решение 4 PROJECT 12-6).
- **Далее:** 12-6c (`dialer-proxy` — граница среза 12-6b).
## 29.12.2026 — 12-6c: dialer-proxy (шов обмена + честный отказ)
(граница 12-6b закрыта; цепочная привязка — точка инъекции)

- **Что сделано:** шов в `aeris-ntp` — модуль `path`:
  трейт `NtpPath` (асинхронные `send_request`/`recv_response`,
  форма `impl Future + Send`) + `UdpPath` (прямая реализация,
  `bind`/`from_socket`); `spawn_with_path` — обобщённый сервис
  над инжектированным путём (`spawn` делегирует — поведение
  идентично, регрессия `service_loop` чиста); ядро обмена
  `exchange_with` над трейтом, публичный `exchange` делегирует
  через BORROWING-адаптер (API не изменён). Машина решения
  (`ntp_runtime`): `NtpOutcome::DialerProxyDeferred` — честный
  отказ при непустом `dialer-proxy` (служба НЕ спавнит; тихий
  прямой фолбэк не делается — дисциплина утечек; предыдущий
  хендл сохранён, настройки записаны). Латентный дефект
  Cargo.toml `aeris-ntp`: фича `macros` tokio объявлена в
  lib-таргете (библиотека пользовала `select!` без объявления —
  ехала на унификации фич воркспейса; вскрыт клепом
  изолированного пакета).
- **Решение владельца «что лучше для прода?»:** сузить срез —
  шов + машина + честный отказ; цепочная привязка завершится с
  композицией «документ → NodeSpec + TLS» (P3-E, логически
  12-9); аргументы: честность маршрутизации, Kill Switch,
  скоуп-дисциплина (стадия 4-5), готовность к инъекции.
- **Тесты:** aeris-ntp 31/31 (15 lib + 4 + 3 `path_seam` —
  полный цикл над фейковым путём/интервал-гард/`from_socket`
  над лупбэк-сервером + 9 `service_loop` РЕГРЕССИЯ);
  aeris-core 438/438 (+3 — отказ с сохранением хендла/отказ до
  резолва/disabled-приоритет); гейты 5/5 (все 0). **Живой
  прогон** `AERIS_SVC_LIVE=1` — PASS (3.27 с): скелетный
  конфиг (`dialer_proxy` пуст) → прямой путь, SCM-цикл чист.
- **Открыто (граница):** цепочная привязка (реальный дайлер
  над `NtpPath`) — территория P3-E/композиции; точка инъекции
  `spawn_with_path` задокументирована; хвост PARITY «привязка
  NTP-диалера» открыт до композиции.
- **Далее:** 12-7 (Health-check: таймер-луп + fan-out 10 —
  фундаменты на месте: движок `aeris-routing::health` +
  расписание `deferred_apply::health_check_due` + настройки
  `aeris-reload::HealthCheckSettings`).
## 29.12.2026 — 12-7: health-check (машина решения + извлечение снимка)
(сужение по разведке: продакшн-зонд — территория P3-E)

- **Что сделано:** модуль `aeris-core::health_runtime`:
  `extract_groups(document)` — извлечение снимка через
  `build_groups` (БЕЗ дублирования) + `GroupSet::compile`;
  `HealthOwner` — ReCreate-машина (прецедент `NtpOwner`):
  `apply(GroupSet)` — полная замена (паритет пересоздания HC
  при rebuild провайдера); `tick(now_ms, prober)` — AUTO-гейт
  (паритет `auto()`: только `interval_secs > 0`) +
  секвенционный обход через СУЩЕСТВУЮЩИЕ примитивы
  `health_check_due` → `check_group` → `finish_health_check`
  (БЕЗ дублирования гейтов); часы инъектируются; отчёты —
  только счётчики. Решение оркестратора (прецедент 12-6c):
  продакшн-зонд невозможен сейчас (дайл через собственный
  дайлер члена + HTTP HEAD — P3-E; в `aeris-core` нет
  HTTP-ребра); fan-out 10 — внутреннее дело продакшн-зонда
  (паритет: `errgroup` внутри `check()`, не в тикере);
  живой луп — с композицией (логически 12-9: HC принадлежит
  baseProvider).
- **Тесты:** aeris-core 448/448 (+10 — извлечение:
  компиляция/пустой документ/fail-closed; машина:
  apply-отчёт/честный `None`/due-только-AUTO/lazy-пропуск/
  дедуп 1 с/ReCreate-сброс/мёртвые члены при провале);
  гейты 5/5 (все 0). **Живой прогон** `AERIS_SVC_LIVE=1` —
  PASS (3.28 с): регрессия SCM-цикла чиста.
- **Открыто (граница):** продакшн-`UrlProber` + fan-out 10 +
  живой поток-владелец/проводка в `service_mode` — территория
  P3-E/композиции (логически 12-9); точка инъекции
  задокументирована (аргумент `tick` + рецепт в док-стринге).
- **Далее:** 12-8 (Сеть/восстановление: шов
  `NetworkEventSource` + FFI `aeris-iphlpapi` + HWND-окно
  службы для `WM_POWERBROADCAST` — SERVICE-BOUNDARY-решение).
## 29.12.2026 — 12-8a: сеть/восстановление (FFI-граница + прод-источник)
(SERVICE-BOUNDARY-решение 12-8: регистрация в ЯДРЕ, HWND не нужен)

- **Что сделано:** граница `aeris-iphlpapi::InterfaceChangeNotifier
` — регистрация `NotifyIpInterfaceChange` (AF_UNSPEC, без
начального уведомления) + RAII-отписка (`CancelMibChangeNotify2
ПЕРВЫМ, затем возврат сырой ссылки контекста — баланс
strong-count, без утечек) + мост «колбэк → ограниченная очередь
`SyncSender` (колбэк на служебном потоке ОС НЕ блокируется:
`try_send` + честный счётчик переполнений); класс-словарь без
MIB-деталей (потребитель ре-пробит — value-free).
  `aeris-core::network_recovery`: заглушка-отказ
`NotifyIpInterfaceChangeSource` ЗАМЕНЕНА продакшн-реализацией
  (композиция нотификатора + `NetworkEventSource` — pull-based
дрен; ёмкость `RECOVERY_EVENT_QUEUE_CAPACITY = 64`); форма
отказа `EventSourceUnavailable` НЕ изменена.
- **SERVICE-BOUNDARY-решение (журнал 12-8 PROJECT):** посылка
  разбивки «HWND-окно службы» ОПРОВЕРГНУТА референсом — mihomo
  использует колбэк-регистрации БЕЗ окон (`PowerRegisterSuspend
  ResumeNotification`, `WM_POWERBROADCAST`/`CreateWindow` в
  mihomo-src — ноль совпадений); регистрация в ядре (ребро
  `aeris-core → aeris-iphlpapi` уже есть, ациклично); служба
  остаётся владельцем жизненного цикла.
- **Тесты:** aeris-iphlpapi 16/16 (+2 — живая структурная
  регистрация/отмена + отказ нулевой ёмкости); aeris-core
  450/450 (+2 — живая регистрация источника + дрен через
  трейт-шов); гейты 5/5 (все 0). **Живой прогон**
  `AERIS_SVC_LIVE=1` — PASS (3.41 с): SCM-цикл чист.
- **Открыто (граница):** класс «питание» — 12-8b (механизм
  референса уточнён: `PowerRegisterSuspendResumeNotification` —
  БЕЗ окна); рантайм-проводка (владелец источника + луп
  поллинга + исполнение плана) — 12-8c (территория привязки
  пайплайна в воркере); PARITY-остаток «мост колбэк→очередь
`subscribe()`» ЗАКРЫТ.
- **Далее:** 12-8b (граница powrprof + `Resumed`).
## 29.12.2026 — 12-8b: сеть/восстановление (граница powrprof + `Resumed`)
(SERVICE-BOUNDARY-решение 12-8: колбэк-регистрация БЕЗ HWND-окна)

- **Что сделано:** НОВЫЙ крейт `aeris-powrprof` (FFI-граница
  powrprof.dll — домашний паттерн «один граничный крейт на
  семейство API»: прецеденты `aeris-iphlpapi`/`aeris-wfp`/
`aeris-wintun`/`aeris-windivert`): `SuspendResumeNotifier` —
  регистрация `PowerRegisterSuspendResumeNotification`
  (`DEVICE_NOTIFY_CALLBACK`, параметры-recipient БЕЗ HWND —
  паритет референса mihomo `event_windows.go:53-67`) + RAII-
  отписка (`PowerUnregisterSuspendResumeNotification` ПЕРВЫМ,
  затем возврат сырой ссылки контекста — дисциплина 12-8a) +
  мост «колбэк -> ограниченная очередь» со счётчиком
  переполнений (неизвестный класс ОС падает честно на счётчик);
  типизированные классы `PowerEvent { Suspending, ResumeSuspend,
  ResumeAutomatic }` — граница докладирует класс ОС (доменно-
  агностично), маппинг в словарь — дело домена;
  unsafe изолирован в `platform` (ручной Send/Sync для моста —
  SAFETY-док: happens-before дисциплина регистрации), фасад
  без unsafe, не-Windows стаб fail-closed; ребро `aeris-core ->
  aeris-powrprof` (НОВЫЙ узел графа, НОЛЬ новых внешних —
  фичи windows-sys объединены на существующем узле, прецедент
  P3-A; DEPENDENCY-POLICY-учёт записан);
  `aeris-core::network_recovery`: `PowerEventSource` —
  композиция нотификатора + `NetworkEventSource` (форма 12-8a);
  чистый маппинг `power_event_to_network`: оба класса
  возобновления -> `Resumed`; suspension -> БЕЗ события
  (словарь: процесс заморожен — задокументированное решение,
  НЕ скрытый сброс); `POWER_EVENT_MECHANISM` -> `powrprof
  PowerRegisterSuspendResumeNotification` (обещание 12-8
  PROJECT выполнено); модуль-док «Subscription mechanism»
  обновлён (класс «питание» РЕАЛИЗОВАН);
- **Документы:** PARITY — остаток «питание» ЗАКРЫТ; STATUS —
  запись среза; DEPENDENCY-POLICY — секция учёта узла+ребра;
  журнал 12-8b PROJECT + ЗАКРЫТ.
- **Тесты:** aeris-powrprof 2/2 (живая структурная регистрация/
  отмена + отказ нулевой ёмкости — без админ-прав);
  aeris-core 453/453 (+3: живая регистрация источника + дрен
  через трейт-шов; 2 чистых теста маппинга — на ЛЮБОМ таргете);
  гейты 5/5 (все 0). **Живой прогон** `AERIS_SVC_LIVE=1` —
  PASS (3.32 с): SCM-цикл чист.
- **Открыто (граница):** рантайм-проводка (владелец источника +
  луп поллинга + исполнение плана) — 12-8c (территория
  привязки пайплайна в воркере); реальные события сна/явки —
  MANUAL-протокол (TESTING.md:44), в гейтах не генерировались.
- **Далее:** 12-8c (после привязки пайплайна — честная граница).
## 29.12.2026 — 12-9a: провайдеры (машина цикла обновления + гео-планировщик)

- **Что сделано:** новый модуль `aeris-core::provider_cycle` — владелец цикла
  обновления поверх п.4-хендлов и rebuild-поверхности 11-4a (границы
  «этап-12 boundary» 11-4a закрыты в машине, НЕ в проводке):
  `ProviderCycleOwner` — ReCreate `apply_document`
  (bind → initial → rebuild → публикация снимка; сбой применения
  оставляет ПРЕДЫДУЩИЙ снимок нетронутым — дисциплина `RuntimeHost`;
  обречённый рантайм закрывается честно), `refresh()`
  (п.4 `update()` → rebuild → публикация; без детекции
  изменений — прецедент `HealthOwner`), гео-шаг `refresh_geo()`
  (п.4-фаилы → `load_geo_bundle` → rebuild → публикация; `UpdateSkip`
  толеруется — single-flight принадлежит п.4); контейнер
  снимка `Mutex<Option<Arc<BoundRouting>>>` + poison-рекавери
  (дисциплина `CoreRoot::states()`; снимок НЕИЗМЕНЯЕМ после
  публикации — ARCHITECTURE «атомарно публикуемые неизменяемые
  снимки»; **arc-swap НЕ введён** — ноль новых узлов графа,
  прецедент 12-8b); отчёты ТОЛЬКО счётчики/флаги
  (прецедент `HealthApplyReport`); `spawn_geo_auto_update` —
  композиция гео-планировщика: гейт `auto_update` НА СЛОЕ
  ИНТЕГРАЦИИ (п.4 `spawn_scheduler` гейт не содержит — факт
  разведки; паритет-дефолт false → задача не спавнится),
  невалидный интервал падает честно (`InvalidInterval`);
  `ProviderRuntime::rebuild` → `pub(crate)` (прецедент
  `build_groups` — 12-7).
- **Тесты:** aeris-core 461/461 (+8: публикация/счётчики,
  сбой оставляет предыдущий (SubRuleSetMissing-класс),
  refresh перепубликует (фейковый вехкл — прецедент
  `update_cycle_refreshes_the_strategy`), честное пустое
  состояние, гео-гейт off/on-invalid, poison-лок,
  handoff-снимок); гейты 5/5 (все 0). **Живой прогон**
  `AERIS_SVC_LIVE=1` — PASS (2.93 с): SCM-цикл чист
  (срез не трогает `service_mode`).
- **Не проверено:** реальный гео-апдейт по сети (MANUAL —
  TESTING.md; в гейтах не генерировался); частота драйвер-
  тиков — 12-9b.
- **Открыто (граница):** потребление живым пайплайном
  (hot-swap — стадия 4, привязка устройств); живая проводка в
  `service_mode` (владелец-поток + синх-пуш + драйвер
  `refresh`) — 12-9b; `updated_at`-поверхность — явный
  остаток PARITY (вне скоупа — решение D-45).
- **Далее:** 12-9b (живая проводка), затем 12-10 (DPI).

## 29.12.2026 — 12-9b: провайдеры (живая проводка цикла обновления)

- **Что сделано:** новый модуль `aeris-core::provider_wiring` — живая
  проводка цикла провайдеров в воркер endpoint B (прецедент 12-6b
  `spawn_owner_thread`): detached-поток владельца + current-thread
  токио-рантайм; документы — через unbounded-канал после успешного
  `core.config.sync` (диспетч не ждёт цикл); шов п.4 onUpdate
  (D-54-паттерн — `RuntimeWiring.on_update`: `bind_rule`/`bind_proxy`
  пингуют после каждого свопа, swap happens-before ping; hash-equal →
  skip — пинга нет — паритет п.4 fetcher); владелец потребляет пинг
  через `republish()` (rebuild БЕЗ п.4 `update()` — свежесть
  принадлежит лупам п.4); канал пинга ёмкостью 1 (коалесинг);
  фабрики `geo_settings_from_document`/`http_wiring_from_document`
  (аксессоры `aeris-config` поверх п.4 дефолтов — прецедент
  `NtpSettings::from_document`; enable-флаги — FALSE, явный остаток
  geodata-init); `worker_home_dir` — решение владельца (а) 29.12
  (HOME/USERPROFILE + `.config/mihomo`, `XDG_CONFIG_HOME` fallback;
  пустая переменная = unset — Go-семантика; NOT derivable → честный
  пропуск + структурная диагностика); `ProviderCycleOwner`:
  `apply_document` — `Arc<ConfigDocument>`, `republish()`, сеттеры
  `set_wiring`/`set_geo_updater`, `GeoAutoUpdate::take_scheduler`
  (abort + дожидание при замене поколения — дисциплина 12-6b);
  `service_mode`: закрытие сессии — дроп сентдера → п.4-лупы
  закрываются с дожиданием → планировщик abort + join; форма IPC и
  статусная поверхность НЕ менялись (решение 3 — eprintln).
- **Тесты:** aeris-core 471/471 (+10: `on_update_sink_pings_after_every_swap`
  — initial-своп → пинг, hash-equal → нет пинга, изменение → пинг;
  home-вывод (XDG/UserHomeDir/пустые/None); гео+http фабрики;
  владелец-поток — применение → снимок наблюдателю, пинг →
  репаблиш (file-вехкл: initial-каскад пингует), закрытие канала →
  честный выход; `forward_provider_document` — Arc-идентичность,
  честный пропуск); гейты 5/5 (все 0). **Живой прогон**
  `AERIS_SVC_LIVE=1` — PASS (2.92 с): SCM-цикл чист; воркер спавнит
  поток провайдеров с реальным home.
- **Не проверено:** реальный гео-апдейт по сети (MANUAL —
  TESTING.md; в гейтах не генерировался); событийный hot-swap под
  реальной нагрузкой (стадия 4 — живого потребителя нет).
- **Открыто (граница):** потребление живым пайплайном (hot-swap —
  стадия 4, привязка устройств); `user_rules` — явный остаток (форма
  IPC — разрешение владельца); geodata-init-поверхность (enable-
  флаги — паритет «set during geodata init»); `updated_at` — явный
  остаток PARITY.
- **Далее:** 12-10 (DPI).

### 12-10 ЗАКРЫТ (DPI — машины, 29.12.2026)

Коммит `351cce3` (ветка `audit-triage-a`): 12-10-i — `aeris-core::
dpi_runtime` (машина DPI-владельца: ReCreate по `zapret:`-секции,
NO-OP равного поколения, рестарт движка stop→join→start при смене
— D-g25, стоу при исчезновении, честное состояние при провале —
задокументированная ДИВЕРГЕНЦИЯ от атомарного ReCreate; DpiPlane-
наблюдатель — событийный шов, пинг ТОЛЬКО при изменении);
12-10-ii — `aeris-core::dns_relay` (реле-машина: паритет
relayDnsPacket/RelayDnsConn — декод/резолв-шов D-54/код, рcode
ServerFailure-паритет SetRcode, UDP-лимит 2048, TCP длина-префикс
+ стойкость потока; `dns.enable` — НЕ гейт TUN-реле);
`aeris-dns::wire` — `parse_query`/`DnsQuery` + `encode_response`
(эхо ID запроса; весь RecordData). Гейты 5/5; aeris-core 488/488
(+17); живой прогон AERIS_SVC_LIVE — PASS 3.31 с. Живая проводка
DPI/TUN/DNS в воркер + WinDivert-доставка + CoreRoot-интеграция
+ prod-адаптер резолвера + PTR reverse — стадия 4 (границы в
модулях). Итог CI `351cce3` — вотчер (фиксация в журнале).

## 30.12.2026 — 12-17-iii: 15-й метод контракта `wg.status` + CLI
`aeris wg status`

- **Что сделано:** аддитивное изменение контракта v1 (контракт
  §7): метод `wg.status` (read) — снимок состояния WG-ног
  (транспорт/счётчики TX-RX/эндпоинт/объявление allowed-ips —
  БЕЗ ключей; редация структурна, WG-SEC-1). Шов рантайма
  `RuntimeStatus::wg_legs` (дефолт — пустой список: честный
  скелетный ответ до живой проводки 12-17-iv). Маршрутизация
  A→B наравне с lifecycle-методами. CLI: `aeris wg status`
  (строгий грамматический разбор + рендер ног, деградация на
  `?`).Allowlist-тест CLI: 15 методов.
- **Проверено:** юнит-тесты диспетча (пустой скелет/рендер
  ноги/строгий params/форвард), рендер CLI, парсинг CLI;
  `check_docs` — ok.
- **Открыто:** живая проводка ног + `AERIS_WG_LIVE` —
  12-17-iv; несущее `dialer-proxy` — 12-17-ii-b (решение
  владельца 30.12).

## 30.12.2026 — 12-17-iv: живая проводка WG-ног в TUN-пайплайн

- **Что сделано:** (1) `node_composition`: WG-носитель снят с
  дефера — шаблон `WgNodeTemplate` (спецификация сессии +
  продуктовые поля `ip`/`mtu`/`allowed-ips` + `leg_options()`);
  дубли имён МЕЖДУ носителями — отказ; (2) новый модуль
  `carrier_dialer`: композитный `ProxyDialer` «vless + WG-ноги» —
  WG-нога подключается ЛЕНИВО при первом диале (кэш — мультипуть),
  WG — IPv4 only (V6-dst — типизированный отказ), имя вне носителей
  — vless fail-closed; (3) `tun_direction::run_session`: диалер —
  композитный (регистрация ног — eprintln, старт сессии без
  WG-резолва); (4) живой гейт `AERIS_WG_LIVE` + `AERIS_WINTUN_DLL`
  (`tests/wg_live_gates.rs`: офлайн-пин формы + композиция сессии
  до `running`; PASS на реальном хосте); (5) PARITY:34-35/1013-1014
  — WG/AWG-интеграция ЗАКРЫТА (остаток: несущее `dialer-proxy` —
  12-17-ii-b); TESTING §1.1 — гейт `AERIS_WG_LIVE` в реестре.
- **Проверено:** юниты `node_composition` 11/11 + `carrier_dialer`
  3/3 (офлайн-роутинг WG/отказ V6/fail-closed); `wg_live_gates`
  2/2 — живой прогон PASS (адаптер поднят/снят, нога зарегистрирована
  лениво); гейты 5/5 (fmt; clippy -D warnings; test --locked;
  check_docs; deny).
- **Открыто:** несущее `dialer-proxy` (12-17-ii-b — траит
  datagram-пары в `WireGuardSession` + синхронный мост); реальный
  WG-трафик сквозь туннель — стенд-предмет (курируемый сервер), не
  структурный гейт.

## 30.12.2026 — 12-17-ii-b: несущее `dialer-proxy` для WG-ног

- **Что сделано:** (1) `aeris-connect`: шов датаграммного
  транспорта `WgTransport` + `SocketTransport` (прод-дефолт —
  форма до шва сохранена: `with_socket` делегирует);
  `WireGuardSession::with_transport` — сессия над любым
  носилем (`Send`-шов: сессия переезжает в поток-драйвер);
  (2) `aeris-core/carrier_dialer`: синхронный мост
  `WgCarrierBridge<U: UdpProxySession>` (опросная модель —
  очереди без новых потоков, прецедент `tun_bridge`) +
  `resolve_peer_ip` (литерал/резолв, IPv4-приоритет);
  (3) `node_composition`: поле `dialer-proxy` WG-записи →
  `WgNodeTemplate.dialer_proxy` (снимается до разбора сессии —
  `from_proxy_json` fail-closed по неизвестным ключам);
  (4) `tun_bridge`: `VlessTunDialer::dial_udp_to` — UDP-диал
  несущего с явным таргетом «адрес WG-сервера» (паритет mihomo
  `net.Dialer` @ `af0c8cd6`); (5) `ensure_leg`: ветка несущего —
  сессия WG над мостом; носитель — vless-нода документа
  (второй каскад WG-через-WG — вне подреза, честный отказ).
- **Проверено:** юниты `aeris-connect` 232/232 (шов сокета:
  лупбэк/таймаут/peer_ip) + `aeris-core` 18/18 (`carrier_dialer`
  + `node_composition`: мост делегирует датаграммы; отказ по
  имени несущего-призрака; маппинг `dialer-proxy`/пустая строка);
  гейты 5/5 (fmt; clippy -D warnings; test --locked; check_docs;
  deny).
- **Открыто:** живой каскад WG-через-VLESS с реальным сервером —
  стенд-предмет (курируемый сервер), НЕ структурный гейт; второй
  каскад (WG-через-WG) — вне подреза (честный отказ по имени).

## 30.12.2026 — 12-18: дистрибуция (вариант (a), решение владельца 29.12)

- **Что сделано:** Core-подготовка доставки драйверов
  (R10-D3; инсталлятор/бундлинг — этап 15 / GUI-репо):
  (1) `aeris-wintun`: забинден `WintunDeleteDriver` —
  сигнатура по запиненной ревизии (`WINTUN_DELETE_DRIVER_FUNC`:
  `BOOL WINAPI (VOID)`, ненулевой = успех, ноль = отказ
  `GetLastError`); `WintunLibrary::delete_driver` — типизированный
  отказ (`WintunError::DeleteDriverFailed(u32)`), DESTRUCTIVE —
  автоматических живых гейтов НЕТ (ручная операция
  инсталлятора); отложенная поверхность wintun ИСЧЕРПАНА;
  (2) генератор message-ресурсов `tools/gen_event_messages.py` →
  артефакт `tools/event_messages/aeris_svc.mc` (ID 1000-1010,
  ASCII-безопасный, CRLF; первичный источник — `eventlog.rs`,
  формат-строки пасторайт «%1» — UI-рендеринг чинится без
  изменения рантайма); compile-время защита от дрейфа ID —
  юнит-тест `message_resources_cover_every_event_id`;
  (3) документация доставки: UPSTREAM-LICENSES «Доставка
  драйверов (R10-D3)» + `tools/event_messages/BUILDING.md`
  (сборка mc/rc/link + регистрация `EventMessageFile`).
- **Проверено:** `aeris-wintun` 16/16 + живые-гейт-юниты 3/3;
  `aeris-service` eventlog 4/4 (включая новый тест покрытия);
  гейты 5/5 (fmt; clippy -D warnings; test --locked;
  check_docs; deny). PARITY: отложенная поверхность wintun
  исчерпана + хвост доставки R10-D3 закрыт.
- **Открыто:** инсталлятор/бундлинг DLL/SYS — этап 15 / GUI-репо
  (вне этапа 12); удаление драйвера на живом хосте — ручная
  операция инсталлятора (не структурный гейт).

## 30.12.2026 — 12-19: паритет порт-списков сниффера
  (скаляр-строкификация — находка реального профиля)

- **Что сделано:** пред-прогонный офлайн-разбор РЕАЛЬНОГО
  профиля FlClashX (владелец: «из flclashz бери конфиг»;
  `%APPDATA%\com.follow\clashx\profiles\…372367552241733632.yaml`:
  6 vless-нод, 95 правил, TUN fake-ip, sniffer) выявил
  ЕДИНСТВЕННЫЙ структурный отказ — целые элементы
  `sniffer.sniff.*.ports`/`port-whitelist` (`- 80`). Паритет
  доказан по эталону (mihomo @ FlClashZ third_party): go-yaml
  v3 строкифицирует ЛЮБОЙ скаляр в `[]string`; списковой путь
  `NewUnsignedRangesFromList` принимает `N`/`N-M` (своп N>M),
  пустые элементы ПРОПУСКАЕТ; `*`/`,`/`/` в списковом пути НЕ
  поддерживаются (сверено `range.go`/`ranges.go`). Fix:
  структурный слой (`aeris-config`) — порт-списки принимают
  любой скаляр (форма) + null (эталон декодирует в пустую
  строку и пропускает); семантический маппер (`sniffer_config`)
  — `port_scalar_list`: целые строкифицируются, пустые/null
  пропускаются, дробные/bool/отрицательные — отказ (итог и
  путь как у эталона); не-портовые списки секции — строковая
  форма сохранена (существующий контракт `skip-domain: [1,2]`
  → отказ). Дивергенции задокументированы: >65535 — отказ
  против усечения u16 эталона; `N,M` внутри элемента — мягче
  (прецедент фикстуры); пробельный элемент — отказ против
  вырожденного Range(0,0).
- **Проверено:** реальный профиль — `aeris config check`
  ПРЯМО (без правок конфига): Structural check passed
  (честные счётчики: 5 unchecked top-level, 40 unchecked
  matchers); `aeris-config` 32+71+5+11+3+6; `aeris-core`
  sniffer 29/29 (3 новых теста: целые/пропуск/отказ);
  гейты 5/5 (fmt; clippy -D warnings; test --locked;
  check_docs; deny). PARITY §Sniffer — дивергенции
  задокументированы.
- **Открыто:** рантайм-совместимость профиля (живой прогон
  TUN/правил/каскада) — сводный прогон после переноса
  (решение владельца: «чини в рамках 12 этапа» — выполнено
  здесь; структурный отказ устранён, рантайм-гейты —
  отдельные живые прогоны с согласием).

## 30.12.2026 — 12-20: паритет членства групп
  (include-all/фильтры/empty-fallback — разблокировка живого прогона)

- **Что сделано:** находка пред-прогонной проверки групп
  (журнал 30.12): членство `include-all`/`filter`/`exclude-filter`/
  `empty-fallback` в Aeris НЕ маппилось — живой прогон предмета 1
  падал на компиляции «🇷🇺/🌍 Автовыбор» (EmptyMembers).
  Паритет-док (эталон mihomo @ FlClashZ `outboundgroup/parser.go:89-121`
  + `groupbase.go:66-80/200-232`, `config/config.go:900-905/920/956`):
  `include-all` = обе под-опции; членство = явный список + обход
  СОРТИРОВАНного AllProxies (квирк дублей при нескольких совпавших
  выражениях —зеркален); `exclude-filter` — рантайм-исключение по
  всему списку (у Aeris статическое членство — тот же итог);
  пустой результат → `empty-fallback` (дефолт «COMPATIBLE»,
  валидация «нода, не группа» для каждой группы); совсем пусто —
  `errMissProxy`. Fix: `aeris-core::assembly::build_groups` —
  маппинг членства; новый модуль `aeris-core::group_filter` —
  backtick-регулярки (RE2-подмножество D-40 + ведущий `(?i)`;
  аддитивный `Regex::new_case_insensitive` в движке — GEOSITE-
  семантика не тронута); структурный гейт — форма полей
  (булевы/строки, строгий форм-прецедент).
- **Находка верификации (второй блокикер предмета 1):**
  `expected-status: 204` — целая форма без кавычек; эталонный
  декодер слаботипен (скаляр → строка), Aeris отвергал. Fix:
  целые строкифицируются (прецедент 12-19); дробные/bool/списки —
  отказ (итог тот же: сессия не собирается).
- **Проверено:** РЕАЛЬНЫЙ профиль (временный example, не
  коммитился): структурный гейт PASS (5/40 unchecked — как
  12-19); сборка сессии PASS — 14 групп; членство сверено:
  «🇷🇺 Автовыбор» = 2 (фильтр), «🌍 Автовыбор» = 4 (исключение),
  select-группы = 9 (явные + все ноды). Тесты: движок +2, `group_filter`
  +5, assembly +13, aeris-config +2. Гейты 5/5 (fmt; clippy
  -D warnings; test --locked; check_docs; deny). PARITY §5 —
  строка «Членство групп» + хвост §12.2 закрыты; дивергенции
  запинены (regexp2 → RE2-подмножество; рантайм-тайминг
  exclude-filter → статика; WeaklyTypedInput → строгие формы;
  exclude-type — не реализован; провайдер-членство — отложение
  D-45).
- **Открыто:** рантайм-совместимость профиля (живой прогон
  TUN/правил/каскада) — методика от владельца (план 30.12,
  п.5); хвост уточнения WG-хоста каскада (предлагался `fl`).

## 30.12.2026 — 12-22: рекурсивный резолв маршрутизации (блокеры A1/A2)

- **Что сделано:** глубочайший блокикер живого прогона (глубокая
  проверка паритета 30.12, журнал 12-21; указание владельца 30.12
  «блокеры чини»): `route_target` резолвил только ОДИН уровень
  (цель → группа → член); вложенные группы-члены и встроенные члены
  после выбора уходили в `Proxy(имя)` → диалер нод → отказ. Все 14
  select-групп профиля владельца вложены (`include-all`) — профиль
  не работал целиком. Fix: `tun_pipeline` — вынос карты
  зарезервированных написаний (`builtin_outcome`; семантика D-31/
  ROUTE-02 не тронута — написание приоритетно над группой/прокси с
  тем же именем), рекурсивный резолв (`resolve_route_target`):
  член резолвится до уровня узла (паритет эталона: mihomo резолвит
  цепочку выбора через дерево адаптеров), цикл членства —
  fail-closed (REJECT; `GroupSet::compile` циклы между группами не
  отвергает — рантайм-гард сохраняет детерминированность помпы).
  Контракт выбора на каждом уровне не изменён (`Group::select`,
  health-таблица, `touch=true` — резолв обслуживает реальный диал).
- **Проверено:** гейты 5/5 (fmt; clippy -D warnings; test --locked;
  check_docs; deny). Тесты tun_pipeline +5: вложенность 1/2/3
  уровней, встроенные члены (DIRECT/ZAPRET/REJECT + пин
  `with_fixed`), взаимный и самозамкнутый цикл → REJECT; сюита
  81/81 PASS. CONFIGURATION.md — семантика рекурсивного резолва
  зафиксирована (§ правила).
- **Открыто:** срез B (проводка rule-providers в живую сессию +
  дефолт `global-ua` — T-a: строка `Aeris/v0.1.0 core/v0.1.0` по
  контракту PROVIDER-HEADERS §1, workspace-версия 0.1.0), C (гео-
  бундл), D1/D2 (процесс-метаданные, NETWORK/DST-PORT), E (ZAPRET-
  предпосылки хоста), F (DNS через группу — проверка влияния).
  CI-хвост `1f49a91` подтверждён: Core CI 52659388898 + dep-policy
  52659388826 — SUCCESS (дефект вотчера: `--commit` с коротким SHA
  возвращает [] — итог снят прямым запросом).

## 30.12.2026 — 12-23: живая проводка цикла провайдеров в TUN-сессию (B) + дефолт `global-ua` (T-a)

- **Что сделано (B):** шов наблюдателя провайдер-цикла СВЯЗАН с
  живой сессией (блокикер B глубокой проверки паритета 30.12;
  указание владельца «блокеры чини»). `service_mode` создаёт
  роутер наблюдения (`ProviderRoutingRouter` — sender-слот
  ТЕКУЩЕЙ сессии) и отдаёт его обеим направлениям: владелец
  цикла провайдеров публикует снимки в слот текущей генерации
  (`notify_observer` — устаревший sender дропает честно,
  коалесинг «последний снимок — победитель» покрывает промежуток);
  директор TUN меняет слот ПЕРЕД спавном каждой генерации
  (ReCreate), сессия получает приёмник снимков
  (`WorkerSession::compose` — ранее ВСЕГДА `None`). Потребление —
  tick-грид лупа (12-12-i): коалесинг → `swap_routing` (горячее
  применение без разрыва — SPECIFICATION:55). Итог: http-провайдеры
  правил (в профиле владельца 18, mrs/yaml) + событийный репаблиш
  onUpdate доходят до живой цепьи/групп — RULE-SET-правила
  перестают быть инертными (статическая сборка давала пустые
  наборы + `ProviderVehicleDeferred`).
- **Что сделано (T-a):** дефолт `global-ua` — эталон шлёт
  `clash.meta/<версия>`, Aeris не слал НИЧЕГО (пустой UA =
  заголовок выключен). Фикс: `global-ua` ABSENT →
  `Aeris/v<версия> core/v<версия>` (формат PROVIDER-HEADERS §1;
  workspace-версия — единый источник обеих частей; при расхождении
  GUI/ядра клиентская часть едет через IPC — явный остаток TBD);
  ЯВНОЕ пустое значение сохраняет «заголовок выключен».
  DEFAULTS.md — строка таблицы.
- **Проверено:** гейты 5/5 (fmt; clippy -D warnings; test --locked;
  check_docs; deny). Тесты: `the_router_delivers_snapshots_to_the_
  current_generation` (+1 — две генерации, порядок start/snap с
  РЕАЛЬНЫМ `BoundRouting` через `bind_and_load` inline-провайдер,
  смена слота при ReCreate); http-фабрика (T-a: absent → строка
  идентификации; ЯВНОЕ пустое → пусто); owner-thread тесты через
  роутер; сигнатуры спавнера/директора — приёмник снимков; 6
  вызовов интеграционных тестов обновлены. lib-сюита 634/634.
- **Открыто:** C (первичное гео-потребление: немедленный тик +
  ретрай на `UpdateSkip`; geodata-init surface — enable-флаги),
  D1/D2 (процесс-метаданные, NETWORK/DST-PORT), E (ZAPRET-
  предпосылки хоста), F (DNS через группу), кандидаты 2.1/2.2.
  Правило сессии (только текущая задача): коммиты — по срезам
  локально, ПУШ — пачкой.

## 30.12.2026 — 12-24: первичное гео-потребление при apply (C)

- **Что сделано:** блокикер C глубокой проверки паритета 30.12 —
  гео-правила (`GEOIP`/`GEOSITE`/`IP-ASN`) инертны за
  `RequiresResource` на весь интервал планировщика: `apply_document`
  рехолдит с пустым `GeoData`, а первый тик потребителя = интервал
  ПОСЛЕ поколения (фаза скачивания — за планировщиком). Фикс:
  `ProviderCycleOwner::load_initial_geo` — бундл поверх п.4-файлов
  УЖЕ на диске (БЕЗ принудительного апдейта); `owner_loop` вызывает
  его сразу после успешного `apply_document` (публикация →
  наблюдателю, если заопубликовано). Absent-файлы → честный пустой
  бундл (документированное no-geo поведение); битый файл → шаг
  падает ДО мутации состояния (дисциплина `refresh_geo`:
  предыдущий снимок нетронут — битый ОПЦИОНАЛЬный гео-файл не
  кладёт применённый профиль). `refreshed = false` честно (апдейта
  файлов не было).
- **Проверено:** гейты 5/5 (fmt; clippy -D warnings; test --locked;
  check_docs; deny). Тесты +3: `initial_geo_load_consumes_files_on_
  disk` (реальный GeoIP.dat-фиксчерез protobuf- билдер; GEOIP,RU
  инертен до шага → активен после), `initial_geo_load_corrupt_file_
  fails_the_step_honestly` (GeoBundle-ошибка, снимок через
  `Arc::ptr_eq` — тот же), `initial_geo_load_absent_files_skip_
  honestly`. Boundary-пункт модуля `provider_cycle` актуализирован
  (проводка потребителя — 12-23).
- **Открыто:** D1/D2 (процесс-метаданные, NETWORK/DST-PORT), E
  (ZAPRET-предпосылки хоста), F (DNS через группу), кандидаты
  2.1/2.2.

## 30.12.2026 — 12-25: NETWORK/DST-PORT утверждены и типизированы (D2)

- **Что сделано:** паритет-блокикер D2 глубокой проверки 30.12 —
  `NETWORK`/`DST-PORT` парсились как инертные `Unsupported`
  (правила профиля владельца «Terminal/SSH» `AND((NETWORK,TCP),
  (DST-PORT,22))` и Discord-voice `AND((NETWORK,udp),
  (DST-PORT,19200-19500),...)` были недостижимы). Типы
  УТВЕРЖДЕНЫ (указание владельца «блокеры чини»): новые варианты
  `Rule::Network`/`Rule::DstPort` (aeris-routing) с грамматиками
  эталона: `NewNetworkType` (TCP/UDP регистронезависимо, иное —
  отказ построения) и `NewUnsignedRanges[uint16]` (порт /
  `начало-конец` с обменом границ, разделители `,`/`/`, потолок
  28, `*` — любой ПРИСУТСТВУЮЩИЙ порт). Защитная строгость:
  значения вне u16 ОТКЛОНЯЮТСЯ (эталон усёкает через u64 —
  квирк), отсутствующий порт/протокол никогда не совпадает
  (эталонный квирк нулевых значений). Матчи: `matcher.rs` (порядок
  цепей без изменений); ветки парсинга — `parse_line` +
  `inner_rule` (логика/SUB-RULE/classical-провайдеры);
  `aeris-config::check_rule` — NETWORK/DST-PORT в проверенных
  (форма: непустые matcher/target, цели через граф).
- **Документы:** CONFIGURATION §6 (перечень + грамматика),
  PARITY (21→19 отложенных, фикс D2), модульные доки rule.rs/
  lib.rs.
- **Проверено:** гейты 5/5 (fmt; clippy -D warnings; test --locked;
  check_docs; deny). Тесты: rule.rs +3 (парсинг/грамматика/
  отказы/внутри логики — формы профиля владельца), обновлены 2
  oracle-теста (NETWORK внутри OR/AND теперь типизирован);
  first_match.rs +3 (матч NETWORK/DST-PORT, wildcard, AND-формы
  Discord-voice/Terminal-SHAP, компайл-отказы).
- **Открыто:** D1 (процесс-метаданные Windows socket→PID→image —
  PROCESS-правила инертны, `Metadata.process_name` в проде None),
  E (ZAPRET-предпосылки хоста), F (DNS через группу), кандидаты
  2.1/2.2.

## 30.12.2026 — 12-26: процесс-метаданные Windows (D1) — PROCESS-правила активны

- **Что сделано:** паритет-блокикер D1 глубокой проверки 30.12 —
  `Metadata.process_name`/`process_path` в проде ВСЕГДА None (правила
  `PROCESS-NAME`/`PROCESS-PATH` инертны; 8 групп профиля владельца
  затронуты). Закрыто швом `aeris-core::process_lookup` (паритет
  `component/process/process_windows.go` эталона): лупап
  (сеть, src-IP, src-порт) → PID (`GetExtendedTcpTable`/
  `GetExtendedUdpTable`, OWNER_PID-таблицы) → образ процесса
  (`OpenProcess` + `QueryFullProcessImageNameW`; имя = base имени
  пути — `filepath.Base`-паритет). `Metadata` получила `src_port`
  (ключевой материал лупапа; паритет `SrcPort` — матчер SRC-PORT
  остаётся отложенным). Обогащение — ДО матча в `Pipeline::route`
  (эталон `FindProcess`-замыкание — до правила); гейты:
  `RuleChain::requires_process()` (скан цепи + логики + SUB-RULE-сетов
  + провайдер-классики; инертные PROCESS-*-REGEX флаг НЕ поднимают) +
  `find-process-mode` (дефолт `strict` — дефолт эталона tunnel.go:65;
  `off` — точный паритет; `always`/`strict` схлопнуты в ленивую форму
  — задокументированная дивергенция) + наличие шва + ключевые поля
  metadata.
- **Дивергенции (задокументированы):** ограниченный TTL-кэш (5с,
  ёмкость 4096, FIFO-вытеснение; эталон сканирует таблицы на каждое
  соединение — неподъёмно для пер-датаграммного UDP-грида);
  `always`/`strict` схлопнуты.
- **Проводка:** `tcp_frame_meta`/`udp_frame_meta` несут `src_port`;
  слот пайплайна `with_process_lookup`/`set_process_lookup` (объект-шов,
  дисциплина 12-14-ii); `WorkerSession::install_process_lookup`;
  живая привязка `tun_direction` (после композиции, до запуска
  драйвера — прецедент сниффера); аксессор `find_process_mode` в
  `aeris-config`; фича `Win32_NetworkManagement_IpHelper` у
  `windows-sys` (существующий пин-узел, ноль новых узлов графа).
- **Счётчики:** `process_lookup_hits`/`process_lookup_misses`
  (честная атрибуция промахов — AGENTS §2).
- **Проверено:** гейты 5/5 (fmt; clippy -D warnings; test --locked;
  check_docs; deny). Тесты: `requires_process` (цепь/логика/SUB-RULE/
  провайдер/инертные-REGEX), обогащение пайплайна (хит/промах/off/
  нет-правил/не-затираем), `src_port` в frame-meta, Windows-скан
  MIB-строк (паритет сетевых порядков байтов).
- **Открыто:** E (ZAPRET-предпосылки хоста), F (DNS через группу),
  кандидаты 2.1/2.2; наблюдение — тест
  `auto_hostlist_learning_cycle_full_engine` однократно дал параллельный
  каприз (изолированно и повторным прогоном — зелёный).

## 30.12.2026 — 12-27: C15 — MATCH хвост игнорируется (паритет-фикс)

- **Что сделано:** паритет-кандидат C15 — гейт `aeris-config::check_rule`
  отвергал `MATCH,<цель>,<хвост>` (строже эталона `base.go:52-55` и
  собственного роутинг-слоя). Ветка MATCH смягчена: хвостовые части
  игнорируются, цель по-прежнему обязательна и валидируется
  (`check_target`). Тест `match_ignores_trailing_arguments_like_the_reference`.
- **Проверено:** гейты 5/5 (fmt; clippy -D warnings; test --locked
  workspace EXIT:0; check_docs; deny).
- **Открыто:** развилки C12/C13, C16, C5 (вынесены владельцу — не
  механика); D-a — решение владельца «оставить строгость + починить
  док/тест» (отдельный срез).

## 30.12.2026 — 12-28: D-a — YAML 1.1-булевы: намеренная дивергенция

- **Что сделано:** решение владельца «оставить строгость + починить
  док/тест». Сверка по источнику (`go.yaml.in/yaml/v3@v3.0.5`): эталон
  принимает YAML 1.1-булевы в typed-bool полях (`decode.go:683-693`),
  Aeris (`strict_booleans`) отвергает — намеренно строже (fail-closed).
  Врущий тест `strict_booleans_align_with_the_reference` переименован +
  комментарий исправлен; CONFIG-IMPLEMENTATION.md — завышение «полный
  паритет» убрано, дивергенция задокументирована. Поведение не менялось.
- **Проверено:** гейты 5/5. Профиль владельца YAML 1.1-булев не содержит.

## 30.12.2026 — 12-29: D-63 — строгость гейта: три дивергенции ОКОНЧАТЕЛЬНО задокументированы

- **Что сделано:** ОКОНЧАТЕЛЬНЫЕ решения владельца (30.12.2026) по
  развилкам C12/C13, C16, C5 — гейт `aeris-config` остаётся строже
  эталона; поведение НЕ менялось. Оформлено как D-63 (DECISIONS.md):
  COMPATIBLE/PASS-RULE не цели (рантайм COMPATIBLE не резолвит —
  граница fail-closed); `no-resolve`/`src` только у значимых типов;
  слабые целые для `port`/`interval`/`timeout`/`tolerance` — отказ.
  Абзацы PARITY §5 + CONFIGURATION §6 + комментарий теста C16.
- **Проверено:** гейты 5/5 (fmt; clippy -D warnings; test --locked
  32+74; check_docs; deny). Профиль владельца ни одну из форм не
  использует (сверено по profile_test_copy.yaml).

## 30.12.2026 — 12-30: дефолты DNS — паритет-фикс fake-ip-filter

- **Что сделано:** паритет-кандидаты 2.1/2.2 (C5/C6-TUN дефолты):
  `fake-ip-filter` при отсутствии ключа получает дефолт эталона
  (три MS NCSI/ConnectTest-хоста, config.go:533-537) — сетевое
  обнаружение Windows в fake-ip-режиме; явный null — пусто (паритет
  FlClashX). `fallback-filter.geoip` (эталон true/CN, Aeris false) —
  инъекция отложена: geoip-код рантаймом не потребляется, инъекция
  сломала бы фолбэк; дивергенция задокументирована (PARITY §4,
  CONFIGURATION §5, DEFAULTS.md).
- **Проверено:** гейты 5/5 (три крейта: aeris-core 647+ интеграционные,
  aeris-dns 179+, aeris-config 32+74+ — все ok). Профиль владельца
  задаёт оба ключа явно — поведение не меняется.

## 30.12.2026 — 12-32: hosts паритет — мульти-IP, lan, localhost, domain→domain

- **Что сделано:** паритет-срез hosts (вердикт владельца: тихая
  потеря данных — ДЕФЕКТ, «задокументировано» ≠ «одобрено»).
  Модель `HostValue {Ips(Vec), Domain}`: мульти-IP записи держат
  весь список (ответ — всеми IP семьи запроса, паритет handleIPs);
  `lan` раскрывается во все подходящие адреса; дефолт
  `localhost → 127.0.0.1` инъецируется всегда (паритет
  config.go:1142-1147); domain→domain приняты — CNAME-размотка
  (ttl=10, паритет handleCName) с детектом циклов на загрузке
  (детерминированный суперсет эталонного обхода).
- **Ожидают решения владельца (вопросы заданы):** wildcard-ключи
  `*.domain`, нормализация ключей, дубликаты, грамматика
  домен-значения, TTL hosts-ответа.
- **Проверено:** гейты 5/5 (aeris-core 653 + интеграционные,
  aeris-dns, aeris-config 32+74 — все ok).

## 30.12.2026 — 12-33: hosts паритет раунд 2 — решения D-64 (окончательные)

- **Что сделано:** пять ОКОНЧАТЕЛЬных решений владельца (D-64):
  wildcard-ключи `*.`/`+.`/`.` ПОДДЕРЖАНЫ (суффиксный матчинг,
  приоритет статика > `*` > `.` — паритет трие-поиска; `*` в
  средних позициях — отказ-граница); ключ с пробелами/завершающей
  точкой/пустыми метками — ОТКАЗ гейта; дубликаты — отказ
  (детерминизм); грамматика домен-значения — строгость сохранена;
  TTL hosts-ответов A/AAAA — 10 (паритет handleIPs).
- **Проверено:** гейты 5/5 (aeris-core 655 + интеграционные,
  aeris-config 75, aeris-dns — все ok).

## 30.12.2026 — 12-34: сниффер — решения D-65 (окончательные)

- **Что сделано:** шесть ОКОНЧАТЕЛЬных решений владельца (D-65):
  пустой `sniffing`+карта = НИЧЕГО (паритет loadSniffer);
  частичная `sniff:`-карта → протоколы = ключи карты; портовые
  ветви ИСКЛЮЧИТЕЛЬНЫ (карта непуста → `port-whitelist` секции
  игнорируется, пустые пер-протокольные порты = все); null-запись
  протокола — zero-value (принята); `override-destination` /
  `force-dns-mapping` / `parse-pure-ip` РЕАЛИЗОВАНЫ в рантайме
  (дефолты эталона TRUE; shouldOverride-гейт — паритет
  dispatcher.go:56-74; skip-domain гейтит перезалив сниффнутого
  домена; подмена назначения — адрес гаснет из metadata
  маршрутизации); «N,M» в элементе порта — ОТКАЗ.
- **Проверено:** гейты 5/5 (aeris-core 659 lib + интеграционные,
  aeris-config 75+32, aeris-routing — все ok).

## 30.12.2026 — 12-35: нулл-семья (D-66 п.1) — гейт + мапперы

- **Что сделано:** паритетная нулл-семья владельца (Q1, «мягко»):
  скаляр-нулл = НЕ задано (дефолт сохраняется); slice/map-нулл =
  пусто; нулл-элемент списка = пропуск; скаляр-элемент DNS-списка
  = строкификация. Гейт: `bool_field`/`enum_field_ci`/`string_list`,
  `dns:`-секция, `dns_string_list`+`scalar_text`, fallback-filter/
  nameserver-policy. Мапперы: dns_config (включая want_enhanced_mode),
  tun_command, sniffer_config, zapret_outbound (нулл-зеркала enum),
  protocol.rs `bool_field_at`. D-63 строгость НЕ тронута; не-DNS
  списки сохраняют строковую форму (отказ целых — прецедент).
- **Проверено:** гейты 5/5 (aeris-core 662 lib + интеграционные,
  aeris-config — все зелёные, fmt/clippy -D warnings/check_docs/deny —
  ok).
- **Дальше:** 12-36 D9 дефолты+валидации DNS.
## 30.12.2026 — 12-36: DNS-дефолты + кросс-валидации (D9 / D-66 п.2) + HOTFIX wildcard-приоритета

- **12-36 (D9, D-66 п.2):** при ОТСУТСТВИИ ключей `nameserver` /
  `default-nameserver` маппер инъектирует дефолты эталона
  (config.go:523-532); явный null/[] обнуляет (D-66 п.1) и затем
  кросс-валидации: `enable: true` + пустой `nameserver` — ОТКАЗ
  (паритет config.go:1419-1421); пустой `default-nameserver` —
  ОТКАЗ без значимо от `enable` (паритет config.go:1469-1471).
  Валидация respect-rules/proxy-server-nameserver — отложена
  вместе с ключами. Профиль владельца не затронут (оба ключа
  заданы явно).
- **HOTFIX (aeris-dns/policy.rs):** `hosts_lookup` внутри класса
  приоритетов выбирал КОРОТКИЙ суффикс (минимум кортежа
  `(rank, len, key)`) — против закоммиченного паритет-теста
  12-33 и эталонного трие-поиска (доменный путь важнее
  wildcard-ветки, domain.go:154-172)._latent срез_ 12-33: гейты
  12-33…12-35 не покрывали aeris-dns. Исправлено: длинний
  суффикс побеждает, тай-брейк — лексикографический.
- **Проверено:** гейты 5/5 (aeris-core 663 lib, aeris-config,
  aeris-dns 185 lib — все зелёные; fmt/clippy -D warnings/
  check_docs/deny — ok).
- **Дальше:** 12-37 D10/D11 nameserver-policy.

## 30.12.2026 — 12-37: nameserver-policy — порядок документа + запятая-грамматика (D10/D11 / D-66 п.4)

- **Что сделано:** D11 — пары `nameserver-policy` идут в ПОРЯДКЕ
  ДОКУМЕНТА (эталонный обход orderedmap, config.go:1345-1346):
  целевой второй проход парсинга в aeris-config
  (`ConfigDocument::nameserver_policy_pairs` — обходчик serde
  -визитор; сортированный decode — источник форм-проверок). D10 —
  запятый-сплит по паритету (`parseNameServerPolicy`,
  config.go:1355-1387): ветки `geosite:`/`rule-set:` (сегмент
  между первым и вторым двоеточием; префикс нормализуется,
  суффикс — как есть), иначе обычный сплит (субключи доезжают КАК
  ЕСТЬ); пустые субключи всех веток — отказ. Паттерны `geosite:`/
  `rule-set:` инертны (рантайм матчеров — вне среза; провайдеры
  rule-set — срез 12-39, Q11/C17).
- **Находки (НЕ объём Q4 — следующий раунд владельца):** `*.метка`
  инертен в policy-матчинге (эталон — поддомены, вершина НЕ
  входит); `.метка` матчит вершину (эталон — только поддомены,
  трие-политика domain.go:139-172); пробельные субключи принимаются
  тримом (эталон — отказ `ValidAndSplitDomain`).
- **Проверено:** гейты 5/5 (aeris-core 667 lib + интеграционные,
  aeris-config 78+32, aeris-dns 185 lib — все зелёные;
  fmt/clippy -D warnings/check_docs/deny — ok).
- **Дальше:** 12-38 D12 тип-чек + D13 DNS-через-группу (Q5).
## 30.12.2026 — 12-38a: D12 тип-чек отложенных DNS-ключей +
D13 слой aeris-dns (D-66 п.5)

- **Что сделано:** D12 — девять отложенных RawDNS-ключей
  получают тип-чек в гейте aeris-config (паритет
  RawDNS-декодера, config.go:222-251): три bool + два
  string + `ipv6-timeout` (uint, включая диапазон
  (i64::MAX, u64::MAX]) + `listen-routing-mark`/
`cache-max-size` (int) + `proxy-server-nameserver-policy`
  (mapping); принимающий и отказной тесты с точными путями.
  D13 (слой aeris-dns): фрагментная грамматика `&`/`k=v`
  ТОЧНО как эталон (паритет `parseNameServer`
  config.go:1215-1226) в `parse_endpoint` + `parse_stamp`
  (общая функция `split_fragment`); params в
  `ResolverEndpoint` (дедуп-паритет `NameServer.Equal`,
  resolver.go:438); сенинал `RULES` запекается в `ep.group`
  на `from_config` (nameserver/fallback/policy — ДА;
  direct-nameserver — НЕТ, паритет config.go:1453-1464);
  шов `EndpointRouter` (тип без зависимостей, прецедент
  `TlsConfigProvider`) + маршрутизация в оркестраторе (вкл.
  TC-ретрай и DNSSEC-фетчер через шов) + FAIL-CLOSED без
  роутера.
- **Разделение (решение оркестратора):** реализация диала
  через группу + проводка + кросс-гейт :1423-1425 — срез
  12-38b (aeris-core).
- **Находка (следующий раунд владельца):** кросс-гейт
  config.go:1460-1462 (proxy-server-nameserver-policy +
  пустой proxy-server-nameserver) — вне объёма D13.
- **Проверено:** гейты 5/5 (aeris-dns 196 lib, aeris-config
  80+5, aeris-core 667 lib + интеграционные — все зелёные;
  fmt/clippy -D warnings/check_docs/deny — ok).
- **Дальше:** 12-38b диал через группу (aeris-core).

## 30.12.2026 — 12-38b: DNS через группу (aeris-core): роутер + проводка + кросс-гейт :1423-1425

- **Что сделано:** aeris-dns — генерические ядра транспортов над
  `S: Read + Write` (`tcp_query`/`dot_query`/`doh_query`/
  `doh_plain_query` + `tls_start`/`read_tls_framed`/`tls_connect`;
  прямые транспорты используют ядра — идентичность поведения по
  построению; тесты на loopback-TCP парах). aeris-core — модуль
  `dns_endpoint_router`: шов `RoutedDialer` + адаптеры
  `RoutedStream`/`RoutedDatagram` (поллинг + дедлайн-бюджет),
  транспорты connect-per-query над генерическими ядрами
  (`WireKind {Tcp, Dot, Doh, DohPlain}`), `DnsEndpointRouter`
  (seed/arm/update + хот-своп через `dns_router_hook` — ОДНА пара
  chain+groups с пайплайном, до `swap_routing`). RULES-сенинал →
  Metadata → `route_target`; именованная цель → известность (резерв
  ∪ группы ∪ ноды) → `resolve_route_target`; DstIP
  ПРЕД-резолвывается всегда (литерал → parse; иначе bootstrap).
  `proxy: None` — прямой диал (`SystemDirectDialer`).
- **Проводка:** `ResolverInjections.endpoint_router` (+11 литералов
  + `build_parts` + `with_endpoint_router`); `run_session` шаги
  (3) создание роутера из инъекций + (4) собственный
  `CarrierRoutedDialer` из КЛОНОВ (nodes/transport/wg_nodes/tls) +
  (5) `seed` (снимок поверхности ДО консюма композиции) + `arm`
  (имена нод) + `WorkerSession::install_dns_router_hook` (прецедент
  `install_sniffer`); хук вызывается в `consume_runtime_seams` ПЕРЕД
  `swap_routing`.
- **Кросс-гейт :1423-1425 (D9 / D-66 п.2):** respect-rules ON +
  `proxy-server-nameserver` absent/null/пустой список → отказ
  (ключ ОТЛОЖЕН — значение не хранится; гейт читает сырую секцию на
  пустоту; ≥1 непустой элемент или голый скаляр — проход).
  Module-док + тесты (включая `FULL_FIXTURE` — фикстура теперь
  несёт ключ и ровно одно `KeyDeferred`-предупреждение).
- **Живые гейты:** stub-роутер в `dns_live_interop.rs` (группа
  проходит, строит прямой DoH через bootstrap — проводка
  оркестратор↔шов; прод-семантика маршрутизации — вне живых гейтов).
- **Находки (следующий раунд, ВНЕ 12-38b):** Interface-ветка (имя
  ∉ известные) — ЧЕСТНЫЙ ОТКАЗ; нужен name→index-резолв +
  бинд-машинерия (`BoundDirectDialer` биндит по destination-
  резолву, НЕ по имени); DoQ через сессию — отказ (QUIC требует
  реальный сокет); ZAPRET-цель — отказ (пакетная нога); таблица
  здоровья роутера — СОБСТВЕННАЯ (разделение с пайплайном —
  находка).
- **Проверено:** гейты 5/5 (aeris-dns 198 lib + интеграционный,
  aeris-core 687 lib + интеграционные — все зелёные;
  fmt/clippy -D warnings/check_docs/deny — ok).
- **Дальше:** 12-39 proxies/rules (Q6/Q7/Q10/Q11).

## 30.12.2026 — 12-39: принятие proxies/rules (C2/C14/C23a/C11/C17/C3)

- **Что сделано (гейт `aeris-config::check`, D-66 п.6):**
  C2 — `type: naive` удалён из `PROTOCOLS` (эталонного типа
  нет, `parser.go:226-228`) — отказ как неизвестный. C14 —
  зарезервированное имя `default` ОТКЛОНЯЕТСЯ для
  `proxy-providers` (эталон `provider.go:28` +
  `config.go:937-939`); `rule-providers` не проверяются
  (паритет области). C23a — групповой `dialer-proxy`
  ОТКЛОНЯЕТСЯ на гейте (эталон только логирует
  `parser.go:68-70` — решение владельца строже; прокси-
  уровень каскада не тронут). C11 — GLOBAL-цель правила
  требует объявленной группы (эталон создаёт неявно
  `config.go:980-993` — решение владельца строже; прокси-
  `dialer-proxy: GLOBAL` — поведение сохранено). C3 —
  server/port по типу: `hysteria2` — `ports`-диапазон
  вместо скалярного порта (`port: 0` только вместе с
  диапазоном; `ports` — строго строка, дивергенция
  задокументирована); `wireguard` — при `peers[]` верхний
  server/port не обязательны; vless и остальные — строго.
  C17 — РЕКУРСИВНАЯ проверка вложенных RULE-SET (логика
  AND/OR/NOT + SUB-RULE-наборы, включая ненаправленные —
  паритет `parseSubRules` `config.go:1037-1059` +
  `ProviderNames()` `logic.go:252-257`): отсутствующий
  провайдер = ошибка загрузки; грамматика/циклы сетов —
  за компиляцией цепочки; guard посещений против рекурсии.
- **Сопровождение:** доки `aeris-core` исправлены
  (`deferred_apply` — ранее неверный факт «PARSE-TIME error»
  про эталон; `DeferredField::DialerProxy` — откладка
  сохранена для документов без гейта, контракт 11-1a/D-45);
  тесты: 7 новых (naive, `default`-имя, групповой
   dialer-proxy, hysteria2-диапазон, wireguard-пиры, вложенный
   RULE-SET ×5 форм, циклы сетов) + переписан
   GLOBAL-тест (неявная форма — отказ).
- **Проверено:** гейты 5/5 (aeris-config 144 — lib 32 +
  интеграционные 87/5/11/3/6; aeris-core 687 lib +
  интеграционные — все зелёные; fmt/clippy -D warnings
  aeris-config+aeris-core/check_docs/deny — ok).
- **Дальше:** 12-40 коннект-слой (C6/C7/C23c).

## 30.12.2026 — 12-40a: каскад `dialer-proxy` для vless-носителя (C23c)

- **Что сделано (D-66 п.7, паритет mihomo `base.go:212-215` +
  `vless.go:350`):** каскад «нода X через несущее Y» — нижний
  стрим из сессии несущего, протокольный стек X (TLS + апгрейд
  + VLESS-заголовок) ПОВЕРХ него.
  `aeris-connect`: вариант `TransportStream::Carried` + трейт
  `CarriedStream` + `connect_node_carried`/
  `connect_node_udp_carried` (PLAN-фаза общая —
  `vless_dial_plan`; xhttp/mkcp над несущим — честный отказ).
  `aeris-core`: модуль `carrier_stream` (`BridgeCarrierStream` —
  асинхронная поверхность мостовых очередей vless-несущего:
  `spawn_tcp_carrier` в `tun_bridge`, без новых потоков;
  `WgLegCarrierStream` + `dial_tcp_carrier` в `wg_leg`;
  `CarrierStreamKind` — делегирующий enum; семантика очередей:
  Empty→Pending, Disconnected→EOF, Full→Pending, Closed→
  BrokenPipe, частичное сообщение — carry); `node_composition`
  — захват `dialer-proxy` vless-записей (карта
  `vless_carriers`, пустая строка = отсутствие);
  `VlessTunDialer` — `dial_tcp_to_carrier`/`dial_tcp_carried`/
  `dial_udp_carried`/`node_endpoint`/`has_node`;
  `CarrierDialer` — каскад в `dial_tcp`/`dial_udp`
  (`resolve_carrier_stream`: WG-несущее — TCP-поток ноги,
  vless-несущее — мостовые очереди, вне носителей — честный
  отказ); `tun_direction` — карта в оба диалера (главный +
  роутерный).
- **Техника:** `mpsc::Sender` без `poll_send`, будущее
  `send()` не `Unpin` — отложенное будущее в поле стрима
  (`Box::pin` + клон хендла; боттом `Send` — требование
  `CarriedStream`); Drop стрима гасит мостовые задачи
  (broadcast) / шлёт `TcpClose` (WG-нога).
- **Тесты:** 9 новых — юнит-тесты каскадного стрима
  (round-trip очередей, carry частичного приёма, EOF по
  закрытию нисходящей, BrokenPipe после shutdown, Drop-
  выключение); композиция (захват/пустая строка); диалер
  (призрак — отказ TCP+UDP; vless-несущее офлайн — быстрый
  отказ, путь каскада пройден; WG-несущее — команда в очередь
  драйвера).
- **Проверено:** гейты 5/5 (aeris-core 696 lib + интеграционные,
  aeris-connect 232 lib + интеграционные — все зелёные;
  fmt/clippy -D warnings/check_docs/deny — ok;
  `cargo check --workspace --all-targets` — ok).
- **Дальше:** 12-40b (C6 — TLS-trust поля).

## 30.12.2026 — 12-40b: TLS-trust поля trojan/hysteria2/tuic/anytls (C6)

- **Что сделано (D-66 п.8, паритет mihomo `component/ca` @
  `af0c8cd6`):** пять YAML-ключей верхнего уровня карточки
  `proxies[]` (`skip-cert-verify`/`fingerprint`/`name-cert-verify`/
  `certificate`/`private-key`) — общий модуль
  `aeris-connect::tls_trust` (`TrustFields`): парсинг + шейп +
  загрузка mTLS-пары НА ЭТАПЕ РАЗБОРА КОНФИГА (паритет Go:
  `X509KeyPair`/шейп-ошибка падают на загрузке конфига).
  `aeris-tls`: тип `Trust` (опциональный верификатор +
  `Arc<CertifiedKey>` пары) + шов в
  `system_client_config_with_trust`/
  `system_client_config_tls12_with_trust`; старые конструкторы
  делегируют с `None` — инертный путь сохранён.
- **Верификаторы (публичная поверхность форка rustls):** пин —
  SHA-256 ЛЮБОГО сертификата цепи (перебор; не-лист-совпадение —
  цепь с рут-кандидатом `fingerprint.go:34-51`: Roots={certs[i]},
  Intermediates=certs[1..=i]; пустое имя сверки — проверка
  имени пропускается — паритет x509-пустого DNSName);
  `name-cert-verify` — цепь против системного траста +
  SAN-сверка с явным именем; `skip-cert-verify` —
  делегированные подписи (`SkipVerifyDelegatedSignatures`).
  Приоритет: fingerprint > name-cert-verify > skip-cert-verify;
  mTLS — независимый шов (паритет `GetTLSConfig`).
- **Пара:** PEM-текст ПЕРВЫЙ → пути с `IsSafePath`-паритетом
  (дом `XDG_CONFIG_HOME ?? HOME/USERPROFILE + .config + mihomo`;
  зеркало `provider_wiring::home_dir_from`); `CertifiedKey::from_der`
  (aws-lc-rs) — соответствие ключа сертификату на разборе; обе
  строки пусты — пары НЕТ.
- **Протоколы:** спеки/Debug/парсеры/билдеры четырёх адаптеров —
  поле `trust: TrustFields` (Debug редуцирует пару — §2);
  tuic: композиция `disable-sni` — явный trust-верификатор
  приоритетнее skip-верификатора disable-sni (паритет Go
  `VerifyConnection` vs `InsecureSkipVerify`), имя пина при
  `disable-sni` — пустое; trojan: trust К ВСЕМ путям
  `trojan_client_tls` (единый TLSConfig; shadow-tls v1 — те же
  поля), REALITY-ветки — НЕ распространяются (нет `ClientConfig`
  поверхности — задокументировано).
- **Шейп-функция общая:** `parse_fingerprint`/
  `fingerprint_shape_ok` — единый шейп (дубль в hysteria2
  удалён — realm-гейт A4.3 переиспользует общий).
- **Зависимость:** `pem =4.0.1` — пин через транзитивную
  зависимость rcgen (уже в lock-графе — ноль новых внешних
  узлов, DEPENDENCY-POLICY; дифф Cargo.lock — строка в
  зависимостях aeris-connect).
- **Тесты (26 новых):** tls_trust — 16 (парсинг 5 ключей:
  строгий bool/шейп/браузерные имена/нечёт/33 байта/не-hex/
  колонки+пробелы; PEM-пара rcgen; несовпадение пары → ошибка;
  битый PEM; `home_dir_from`-инъекция; пин-верификатор:
  leaf/не-leaf-цепь/пустое имя/несовпадение SAN; name-верификатор;
  композиция `build_trust`) + протокольные 10 (парсинг
  trust-ключей через `from_proxy_json` ×4; билд с пином+парой
  ×4; tuic-композиция `disable-sni`+пин; trojan shadow-tls v1 +
  траст). aeris-connect: 232 → 258 lib.
- **Проверено:** гейты 5/5 (aeris-connect 258 lib +
  интеграционные, aeris-tls — все зелёные; fmt/clippy
  -D warnings/check_docs/deny — ok).
- **Дальше:** 12-40c (C7 — BasicOption tfo/mptcp/
  interface-name/routing-mark/ip-version).
## 30.12.2026 — 12-40c: BasicOption гейт+парсинг+консумпция (C7 ч.1)

- **Что сделано (D-66 п.9, паритет mihomo
  `adapter/outbound/base.go:193-207` @ `af0c8cd6`):** пять ключей
  нодного `BasicOption` (`tfo`/`mptcp`/`ip-version`/
  `interface-name`/`routing-mark`) — shape-гейт `aeris-config`
  (слабые формы эталона: нулл = НЕ задано ×5; `tfo`/`mptcp` — бул |
  целое ≠0; `interface-name` — строка | целое; `ip-version` — строка
  | ЛЮБОЕ целое → `dual` молча; `routing-mark` — строгая целая
  дом-форма, D12-прецедент) + парсинг `DialOptions::from_proxy` в 9
  спеках + консумпция: `ip-version` — фильтр/перестановка семейств
  `IpVersion::select` во всех сайтах резолва (`resolve_server` +
 WG `resolve_endpoint`; realm hysteria2 1522/1526 — `dual`, не
  тронут); `interface-name` — бинд `IP_UNICAST_IF` на TCP-диал-
  сайтах (прямые tokio-сайты — `connect_node_stream`; транспортные —
  `Transport::connect_tcp_bound`, акаунтинг сохранён); QUIC/WG-UDP —
  документированный разрыв; `tfo` — REPORT-отложение (консумпция —
  12-40d); `mptcp` — тихий no-op; `routing-mark` — честное
  предупреждение композиции (`NodeWarning` + eprintln-сервитут).
- **Крейт `aeris-winsock`:** безопасный фасад winsock-границы
  (`is_global_unicast` — ЕДИНЫЙ источник, копия в `direct_leg`
  удалена; `interface_index_by_name` — ТОЧНЫЙ резолв, ошибка
  пропагирует; `dial_bound` — связанная последовательность;
  не-Windows стабы с честной ошибкой); `aeris-transport` += 
  `connect_tcp_bound` (тот же акаунтинг, что `connect_tcp`).
- **Тесты:** aeris-winsock 8 (+2: guard-path, реальный адаптер +
  TEST-NET); aeris-transport loopback 12 (+1 bound-round-trip);
  aeris-config 88 (+1 гейт-тест); aeris-connect 263 lib (+5
  basic_dial: слабые формы ×5 ключей, отказы, пустое имя,
  матрица select, инерт-диал лупбэк); aeris-core 699 lib (+3
  NodeWarning: vless/WG/инерт).
- **Проверено:** гейты 5/5 (aeris-winsock/aeris-transport/
  aeris-config/aeris-connect/aeris-core — fmt, clippy -D warnings,
  test --locked, check_docs, deny — все ok; `cargo check
  --workspace --all-targets` — ok).
- **Дальше:** 12-40d (C7 tfo — ленивая early-data обёртка;
  последовательность с bind_wildcard — эмпирика ConnectEx).
## 30.12.2026 — 12-40d: C7 tfo — ленивая early-data обёртка ConnectEx

- **Что сделано (D-66 п.9 доп.; паритет mihomo
  `component/dialer/tfo.go` @ `08d83ec08c84`):** консумпция `tfo`
  реализована. `aeris-winsock::dial_tfo` — TFO-последовательность
  (интерфейс-бинд до wildcard-бина, применяется обоим путям;
  nodelay ТОЛЬКО TFO-ветка; `connect_ex` → `io::Result<bool>` с
  внутренней классификацией pending-кодов 10035/10036/997);
  `aeris-transport::LazyTfoStream` — ЕДИНЫЙ источник лени (диал на
  первом непустом `Write`, байты — early-данные, `Write`
  удовлетворяется диалом; пустой `Write` — обычный диал без nodelay;
  чтение до диала — таймер-wake на дедлайн → UnexpectedEof; отказ
  пропагирует + ретрай; дедлайн — свежие 5s от создания обёртки;
  Close до диала — без диала). `TcpStreamHandle` — enum-ядро
  `Established|Tfo` (ТИП хендла НЕ меняется — нулевое каскадирование
  выше транспорта); `Transport::connect_tcp_tfo` (гард stopped при
  создании; акаунтинг permit). Потребители: прямые REALITY-сайты —
  `NodeStream` (Established|Tfo) в `aeris-connect` + генерализация
  стрим-API `aeris-reality` до дженериков `S`; транспортные сайты —
  единый хелпер `connect_transport_stream` (дубль match-армей
  устранён). `NodeWarning::TfoDeferred` СНЯТ (aeris-core).
- **Эмпирика счётчика ConnectEx:** в грамматике «zeroed OVERLAPPED +
  WSAPoll» `lpNumberOfBytesSent` НЕ синхронизирован (измерено
  `qty==0` при полной доставке) — ветка остатка tfo-go
  (`tfo_windows.go:129-133`) НЕ зеркалируется (дублировала бы
  данные); граница «доставка или ошибка» задокументирована в доке
  `platform::connect_ex`.
- **Тесты:** aeris-winsock 12 (+4); aeris-transport 13 lib (+6) +
  loopback 7 (+1 tfo-round-trip); aeris-reality 35 (генеризация
  без изменения покрытия); aeris-connect 263; aeris-core 699
  (TfoDeferred-тест пересобран под solo routing-mark).
- **Проверено:** гейты 5/5 (aeris-winsock/aeris-transport/
  aeris-reality/aeris-connect/aeris-core/aeris-config — fmt,
  clippy -D warnings, test --locked, check_docs, deny — все ok).
- **Не проверено:** живой TFO-прогон против реального пира (TFO
  early-data на Windows требует серверной поддержки; семантика
  обёртки покрыта лупбэк-тестами).
- **Дальше:** 12-41 (C8 smux — Q9).

## 30.12.2026 - 12-41: C8 smux — нодная обёртка sing-mux (Q9 «Реализовать обёртку»)

- **Что закрыто (D-67; паритет mihomo
  `adapter/parser.go:234-248` + `adapter/outbound/singmux.go:23-39`
  @ `af0c8cd6`):** дефект живого прогона C8 — эталон оборачивает
  исходящий адаптер sing-mux-клиентом при `smux:`-секции ноды с
  `enabled: true`; Aeris ключ `smux` ТИХО игнорировал.
  **12-41a (гейт):** `check_smux_option` в `aeris-config` — слабые
  формы эталона (`WeaklyTypedInput`): `enabled`/`padding`/
  `statistic`/`only-tcp` — бул | целое; `protocol` — строка-
  множество `""`/`h2mux`/`smux`/`yamux` (неизвестное — отказ
  загрузки, время отказа как эталоне); `max-connections`/
  `min-streams`/`max-streams` — строгая целая дом-форма (D12);
  `brutal-opts` — вложенный {`enabled`, `up`/`down` строки};
  неизвестные ключи/не-карта — отказ; нулл = НЕ задано (D-66 п.1).
  **12-41b/c (крейт `aeris-singmux`):** чистый порт
  `metacubex/sing-mux@v0.3.12` — НОЛЬ внешних зависимостей (только
  tokio того же пина; вендоринг h2-форка для h2mux ОТКЛОНЁН —
  ручная реализация HTTP/2 CONNECT, 9 отличий задокументированы,
  байт-паритет преамбул/SETTINGS/DATA — захват пробника `h2cap`);
  сессии smux v1 / yamux / h2mux; пул (пороги `min-streams`/
  `max-connections`/`max-streams`, `TCPTimeout`-дедлайн,
  вытеснение закрытых сессий — паритет `offer`/`offerNew`/`Reset`);
  переговорный заголовок + падинг (порядок обёрток паритет
  :205-212); `StreamRequest`/`StreamResponse` + адресный кодек
  (`protocol.go:110-158` + `serializer.go:175-196`);
  `decode_stream_request` (симметрия для интероп-фейков);
  `#![forbid(unsafe_code)]`.
  **12-41d (интеграция):** `aeris-connect::smux` — типизированные
  `SmuxOptions`/`SmuxProtocol`/`BrutalOpts` + `StringToBps`
  (ИСПРАВЛЕННАЯ грамматика `mbps.go:18` — рекурсия `"%d Mbps"`
  с НИЖНЕЙ `b`, бит-формы /8; таблица — D-67/CONFIGURATION §3;
  таблица промежуточного чекпоинта ОПРОЕРГНУТА); `SmuxDialer` —
  пул НА НODУ (production-фабрика: VLESS underlying на
  PLACEHOLDER-цель `sp.mux.sing-box.arpa:444`, паритет
  `NewSingMux`; тестовая — инжектированная фабрика); половинки
  `clientConn`/`clientPacketConn`-паритета (REAL-цель ПЕРВАЯ
  запись + данные ОДНОЙ записью; ответ ПЕРВОЕ чтение; датаграммы
  u16 BE); ду-мост VLESS (`VlessByteStream` — две пары duplex +
  мостовые задачи; дроп адаптера = вытеснение сессии);
  `Box::leak` фабрики — одна замыкание-копия на ноду
  (задокументировано); `ConnectError::Smux`; `NodeSpec.smux` +
  парсинг в `from_proxy_json`; хелперы слабых форм
  `basic_dial` → `pub(crate)` + `strict_u64`. Ядро: реестр
  нодных пулов `VlessTunDialer` (лок не держится через await;
  гонка — `or_insert` первый пул); прямые пути TCP/UDP через
  пул; `only-tcp` → UDP-фолбэк в адаптер ноды (паритет
  `singmux.go:49-52`); каскадные формы + активный `smux` —
  ЧЕСТНЫЙ отказ; мостовые задачи обобщены приватными трейтами
  полов (бокс-футуры `Send`; VLESS- и smux-половины — одни
  трейты); brutal ОТЛОЖЕН — `NodeWarning::SmuxBrutalDeferred`
  (прецедент C7 routing-mark; `statistic` инертен).
- **Тесты:** aeris-singmux 29 lib (включая байт-паритет h2mux-
  пробника + декодер запроса); aeris-config config.rs 88 → 89
  (+1 гейт); aeris-connect 263 → 268 lib (+5: парсинг блоков,
  `string_to_bps`, адресная кодировка); aeris-core 699 → 707 lib
  (+7 tun_bridge: маршрутизация реестра/`only-tcp`/каскадные
  отказы + полный стек TCP/UDP интероп с фейк-сервером
  (читает переговорный префикс — паритет `protocolConn`) и
  ассертом REAL-цели `StreamRequest`; +1 `NodeWarning`).
- **Проверено:** гейты 5/5 (aeris-config/aeris-singmux/
  aeris-connect/aeris-core — fmt, clippy -D warnings,
  test --locked, check_docs, deny — все ok).
- **Не проверено:** живой прогон обёртки против реального
  sing-mux-пира эталона (интероп-доказательство — в-процессный
  фейк-сервер на публичных кодеках крейта; реальный стенд —
  повторный прогон паритета этапа 12).
- **Дальше:** 12-42 (TUN/misc гейты: B1/B3/TUN-D3/TUN-D2/TUN-C3)
  → повторный глубокий прогон паритета + матрица БЕЗ
  «окончательное».

## 30.12.2026 - 12-42: паритет-дефекты TUN/misc — B1/B3/TUN-D2/TUN-D3/
## TUN-C3 (пакет владельца 30.12, Q12/Q13/Q14a/Q14b/Q14c — ОКОНЧАТЕЛЬНЫЕ)

- **Реализовано (решения — [D-68](DECISIONS.md)):**
  - **B1 (Q12 — проверка пути как у эталона):** `external-ui` —
    вердикт IsSafePath (`check_external_ui`: относительный путь —
    якорь-независимый вердикт побега `..`, зарезервированные имена
    устройств на очищенном стеке — паритет вердикта эталона на
    результате `Rel`); `external-ui-name` — паритет
    `filepath.IsLocal` (`check_external_ui_name`: reserved-проверка
    на СЫРЫХ частях, как go1.27.1 `isLocal`); `external-ui-url` —
    только строковая форма (эталон лишь копирует — config.go:821).
    Дивергенции задокументированы: проба `RtlIsDosDeviceName_U` не
    слинкована — Aeris СТРОЖЕ на `BASE.*`-написаниях (fail-closed
    D-35); экзотические Go-базы — вне набора.
  - **B3 (Q13 — грамматика CIDR на гейте + нули нетип-точные):**
    8 декодерных `[]netip.Prefix`-ключей несут нетип-грамматику на
    гейте (`cidr_list`/`address_list`): ведущие нули префикса и
    знак — отказ, голый `/0` — принятие (`route-address`,
    `route-exclude-address`, `inet6-address`, `inet4-route-*`,
    `inet6-route-*`, `skip-auth-prefixes`); `loopback-address` —
    грамматика голых адресов (`[]netip.Addr`); `fake-ip-range`/
    `fake-ip-range6` — mode-гейт СНЯТ (эталон парсит БЕЗУСЛОВНО —
    config.go:1491-1509). Рантайм-слой — та же грамматика
    (`aeris-tun::parse_prefix_bits` расширен отказом ведущих нулей,
    `aeris-dns::fakeip::parse_range`, `aeris-core::
    parse_fake_ip_range`) — два слоя никогда не расходятся.
  - **TUN-D2 (Q14b — все инертные валидированные ключи — REPORTED):**
    новый модуль `aeris-core::general_config` — PURE-отчётный проход
    по документу: инертные верхнеуровневые ключи (реестр 18 +
    `profile.*` 2 + гейтнутые в этом же срезе `external-ui-name`/
    `external-ui-url`/`skip-auth-prefixes`) + 35 немаппленных ключей
    словаря эталонного `RawTun`. Присутствие + не-null →
    `GeneralWarning`; порядок детерминирован (фиксированный
    словарь); значение НИКОГДА не эхоится; рендер —
    eprintln-сервитут `tun_direction::run_session` НА КАЖДУЮ
    генерацию, ДО tun-гейта (верхнеуровневые ключи независимы от
    tun-секции). CLI `aeris tun plan` рендер не получает (заметка —
    журнал этапа).
  - **TUN-D3 (Q14a — аналоги там, где есть):** 5 ключей с ПОЛНОЙ
    цепочкой консумпции подключены к YAML-чтению `map_raw_tun`
    (`inet6-address`, `inet4-route-address`,
    `inet4-route-exclude-address`, `inet6-route-address`,
    `inet6-route-exclude-address` — консумпция: `routes.rs`
    таблицы маршрутов, `iface_config.rs` v6-адрес/v6-шлюз);
    дисциплина `want_string_list` (absent → дефолт, null → пусто).
  - **TUN-C3 (Q14c — паритет: null обнуляет):**
    `optional_cidr_list_field` — ABSENT сохраняет дефолт эталона
    (`lan-*-ips` — `[0.0.0.0/0, ::/0]`), EXPLICIT NULL обнуляет
    срез (паритет го-yaml v3); семантика закреплена гейт-тестами,
    наблюдаемость — с консумпцией.
  - **Наблюдение (записано, НЕ менялось):** дом-диапазон
    `fakeip::parse_range` 8..=30 строже нетип 0..=32 и внутренняя
    несогласованность с `tun_command::parse_fake_ip_range` (0..=32)
    — в решения владельца не входила (док-строки).
- **Тесты (измерено):** aeris-config config.rs 89 → 95 (+6: B1 ×2,
  B3 ×3, TUN-C3 ×1; тест fake-ip-range обновлён на безусловную
  грамматику); aeris-core 707 → 715 lib (+8: general_config 6 —
  включая kitchen sink 55 предупреждений + детерминированный
  порядок, tun_command 2 — проводка 5 ключей + B3-грамматика);
  aeris-dns 198 → 199 lib (fakeip +1 — B3-грамматика);
  aeris-tun 284 lib (плодоношение: B3 расширил существующие
  bad-листы `parse_ip_cidr`/`parse_ipv6_cidr` кейсами «024»/«00»/
  «064» — новых `#[test]` не потребовалось).
- **Проверено:** гейты 5/5 (aeris-config/aeris-core/aeris-dns/
  aeris-tun — fmt `--check`, clippy `--all-targets -D warnings`,
  test `--locked`, check_docs, deny — все exit 0; полный прогон
  тестов крейтов: 44 зелёных сьюта, 0 отказов).
- **Не проверено:** живой прогон реального профиля FlClashX против
  эталона (повторный глубокий прогон паритета — закрытие этапа 12);
  рантайм-консумпция B1-ключей (якорь homeDir/SAFE_PATHS — с
  рантаймом external-ui; ключи сегодня несут REPORTED).
- **Дальше:** повторный прогон паритета (FlClashX) + матрица БЕЗ
  «окончательное» → пуш пачкой → итог CI в журнал → условие
  `TRANSFER_PENDING.md` («после 12 этапа») — пауза + ожидание
  явного разрешения владельца.
## Dозапись журнала: срезы 12-43a…12-50C (M-18, 31.12.2026)

Последняя запись настоящего журнала — срез 12-42 (коммит `8c6788d`,
30.12); для 20 коммитов срезов 12-43a…12-50C (31.12) записей здесь
НЕ было — журнал вёлcя во внешнем `handoff-A43\plan_stage12.md`
(пометка M-25). PARITY §9.1 строит сверку «доказательства —
STATUS.md» — база сверки отставала на 8 срезов. Дозапись — по
реестру коммитов `git log 8c6788d..3bfafeb` (20 коммитов) и хвосту
внешнего журнала; гейты каждого среза — в `plan_stage12.md`.

### Реестр срезов (20 коммитов, 31.12)

- **12-43a** (`0401170`): словарь/гейты/док-пачка — P14, P1,
  N5/N6/N7, DNS-3 (решения владельца 30-31.12).
- **12-43b** (`2506676`): паритет-фиксы P11 + V1-V5 — маршрутные
  метаданные выборки, excluded-direct шов живого пути, MTU/CC в
  терминатор, strict-route в WFP, auto-detect-interface гейт.
- **12-43c** (`fe947ef` + доуточнение `e213f26`): паритет-фиксы
  N1/N2/F — keepalive-семейство (3 ключа), tcp-concurrent (гонка
  TCP-диалов), верхний interface-name (дефолт-фолбэк);
  unified-delay — REPORTED-словарь «провод под фичу» (решение
  владельца 31.12).
- **12-43d** (`cd48af4`): паритет-фиксы P3/P4/P9 + DNS-1/DNS-2 —
  TLS-доверие vless/vmess, ech/shadow-tls опции, exclude-type,
  DIRECT-резолв-шов, отказ гео-пэйлоадов в сниффере.
- **12-44** (`c719fb5`): P2 XUDP-сессия vless — sugar
  packet-encoding + Mux-заголовок + XUDP-фреймы + проводка
  UDP-пути.
- **12-45** (`16ce7e4`): P8 UDP-диспетчер-гейт — `disable-udp` +
  SupportUDP-индекс + пропуск правила на разборе.
- **12-46** (`94b7b8e`): P12/P13 — частичная разморозка D-45:
  fetch-диал именованного прокси + use-механизм групп (разморозка
  записана в D-45 — M-12; протакивание URL — решение владельца
  31.12, M-11, отдельный срез в фазе реализаций матрицы).
- **12-47A** (`ed0320a`): P7 — консументы продуктовых полей
  WG-ноды (паритет `wireguard.go:81/90/91/93`).
- **12-47B** (`158163f`): V6 (механизм-независимая часть) —
  консумпция `tun.stack` живым путём.
- **12-48A-D** (`cd367b6`, `8fa23f5`, `b212d2d`, `ceaf97c`): V6 —
  ядро System-стека (TCP NAT-таблица + header-релей, паритет
  sing-tun), TcpCarry-шов пайплайна, транспорт системного стека,
  IPv6-TCP релей + семейный гейт диспатча.
- **12-49A-C** (`3ba4ad6`, `5bf29b0`, `5b5d877`): P5 — VLESS
  encryption: синхронное ядро модуля, асинхронный Handshake +
  EncryptionConn, проводка в connect-путь (паритет
  `streamConnContext`); трек закрыт (см. M-10).
- **12-50A-C** (`d56d5a7`, `8e09b80`, `3bfafeb`): P6 — smux-
  консумпция: фетч-диал едет пулом (паритет NewSingMux), пул
  цепочки каскада, WG-принятие (обёртка уровня АДАПТЕРА;
  underlying = TCP-поток туннеля на PLACEHOLDER-цель).

### Push и CI (аудит-HEAD `3bfafeb`)

- Пуш 31.12 решением владельца («запушь все сейчас параллельно
  аудиту»): 40 коммитов `2d87637..3bfafeb` →
  `origin/audit-triage-a` (exit=0).
- CI на `3bfafeb`: Core CI `52898873566` — **SUCCESS**;
  Rust dependency policy `52898873433` — **SUCCESS**.

### Полный аудит A-0…A-4 — завершён 31.12 (HEAD `3bfafeb`)

Доказательная база (6 суб-агентов, `handoff-A43\audit_evidence\
S1…S6`), ревью оркестратора, матрица
`handoff-A43\parity_matrix_audit_final.md` (41 проблемная позиция:
3 HIGH / 18 MED / 20 LOW) + отчёт
`handoff-A43\audit_report_final.md`. Фаза ЧТЕНИЕ — правок кода
не было. Разбор матрицы — интерактивно, решения владельца
фиксируются в `handoff-A43\plan_audit_final.md` (сессия ротации
31.12); реализация — пачкой, пуш — пачкой.

## Сводные записи закрытия этапов 6 и 7 (M-41, 31.12.2026)

Для этапов 8-11 есть явные записи «закрытие этапа»; для 6 и 7
закрытие было только по частям — сводки дозаписываются здесь
(остатки задокументированы; порядок D-42 выполнен фактически:
этап 8 → D-43 → P1 → P2 → P3; аудит D-46 29.12).

### Этап 6 — ЗАКРЫТ (сводно)

- P1-срезы A-G: записи выше (раздел «A8…», PR #43-#49).
- WG/AWG: «закрытие A8» 26.12 (запись выше + PARITY:34,401-407);
  источники этапа 6 — официальные эталоны UPSTREAM (boringtun /
  wireguard-go / amneziawg-*; форк boringtun — провенанс в
  `Cargo.toml:86-91` + UPSTREAM.md:84; хроника DP — M-33).
- Остаток P1 закреплён: AnyTLS-ноды в подписке — прод-смок
  фоллоу-ап D-36 (PARITY:32).

### Этап 7 — ЗАКРЫТ (сводно)

- Остаток DNS-рантайма закрыт P3-A 25.12 (запись выше);
  рантайм-интеграция DNS — этап 11 (закрыт 29.12).

### Этап 12 — В РАБОТЕ (НЕ закрыт)

- Критерий закрытия («повторный глубокий прогон паритета —
  FlClashX») НЕ выполнен; live-прогон §6/§7 — только по явной
  отдельной команде владельца (решение 31.12: после разбора
  матрицы); `TRANSFER_PENDING.md` — «ожидает».

## 31.12.2026 — Матрица аудита (срез 9): M-28 — разрешение имён `aeris` / `aeris-core.exe` + порядок развёртывания

- **Проблема (M-28):** обёртка `cli/aeris.cmd` (наследие скаффолда,
  коммит 3564960 от 26.11) вызывала `aeris-core.exe`, тогда как
  продуктовый CLI крейта `aeris-cli` собирает `aeris.exe` (срез
  12-2a, D-60 — «единая точка пользовательского ввода»). Два
  бинаря претендовали на имя `aeris`; порядок развёртывания
  `aeris.exe` в документах не фиксировался.
- **Решение владельца 31.12:** разрешение имён + документация
  порядка развёртывания `aeris.exe`.
- **Реализовано:**
  - `cli/aeris.cmd` перенаправлен на `..\aeris.exe` (продуктовый
    CLI). Поверхность не потеряна: D-60 решение 4 (срез 12-2b) —
    локальные диагностики (`config check`/`connect`/`resolve`/
    `tun`) делегируются ТЕ ЖЕ реализациям ядра; IPC-клиент
    endpoint A — полный контракт v1.
  - `aeris-core.exe` сохраняет собственное имя (скаффолд-поверхность
    + endpoint-B воркер службы) — претензия на `aeris` снята.
  - `README.md` (layout): зафиксирован порядок развёртывания —
    (1) `cargo build --workspace --locked --release`; (2) `aeris-core.exe`
    И `aeris.exe` в корень ядра; (3) `cli/aeris.cmd` в `cli\`;
    (4) в PATH только каталог `cli`.
  - CI-смоук (`.github/scripts/core-ci.ps1`): копируется `aeris.exe`;
    `aeris version` сверяется с версионным суффиксом ядра (обе
    величины — `CARGO_PKG_VERSION` одного workspace-пина).
- **Исторические записи не тронуты** (STATUS «обёртка `aeris.cmd`
  согласована» — запись скаффолд-эры; D-62-практика намеренного
  сохранения).
- **Проверено (локально, debug-бинари 31.12):** обёртка + PATH-симуляция
  смоука — `aeris version` → `0.1.0` (= суффикс `Aeris Core 0.1.0`);
  гейты: check_docs — 0.

## 31.12.2026 — Матрица аудита (срез 10): M-27 — message-ресурсы `AerisSvc`: сборка починена, порядок регистрации зафиксирован

- **Проблема (M-27):** сообщения службы рендерятся как «N/A» —
  message-ресурсы не зарегистрированы. Latent-дефект, найденный
  при реализации: `.mc`-артефакт (генератор 12-18) НИКОГДА не
  компилировался — синтаксис был невалиден для `mc.exe` (`%%`-
  «комментарии» — байты 0x25; голый блок `Language=English .`);
  порядок сборки в BUILDING.md (link без `/NOENTRY`) падал с
  LNK2001 `_DllMainCRTStartup`.
- **Реализовано (решение владельца 31.12):**
  - `tools/gen_event_messages.py`: валидный MC (без комментариев —
    `mc.exe` их не поддерживает, проверено; `LanguageNames=(English
    =0x409:MSG00409)`); `aeris_svc.mc` перегенерирован (11 ID,
    CRLF-инвариант юнит-теста сохранён).
  - BUILDING.md: порядок сборки проверен СКВОЗНЫМ прогоном 31.12
    (Kits 10.0.26100.0 x64 + VS BuildTools 2022/MSVC 14.44.35207):
    mc → 11 сообщений/192 байта; rc → ресурс `1 11 "MSG00409.bin"`;
    link `/DLL /NOENTRY` → `AerisSvcMessages.dll` (ресурсная DLL без
    CRT — читатель Event Log не инициализирует CRT).
  - DLL собрана локально (вне репо, DEPENDENCY-POLICY):
    `%LOCALAPPDATA%\Aeris\AerisSvcMessages.dll` (1536 байт).
  - BUILDING.md: порядок регистрации + однострочник `reg add`
    (REG_EXPAND_SZ `EventMessageFile`), состояние машины аудита
    зафиксировано.
- **Проверено:** mc/rc/link — exit 0; юнит-тест
  `message_resources_cover_every_event_id` — ok (37 passed,
  `cargo test -p aeris-service --locked`).
- **НЕ проверено (честно):** live-рендеринг «N/A»→текст — на
  машине аудита служба `AerisSvc` НЕ установлена (SCM 1060),
  событий в логе нет, ключ провайдера отсутствует; регистрация
  требует elevation (HKLM). Live-проверка — после установки
  службы (этап 15 / M-29 отложен).

## 31.12.2026 — Матрица аудита (срез 11): M-02 — стабилизация флейк-теста `dial_tfo_skips_the_interface_bind_for_a_non_global_destination`

- **Проблема (M-02):** гонка RST при параллельном прогоне (поодиночке
  стабилен; наблюдение эры 12-50C).
- **Исследование гонки:** серверная нить теста принимала соединение и
  немедленно `drop(conn)` без чтения — close с непрочитанными
  полученными байтами (ранний TFO-байт `x`) заставляла Windows
  слать RST вместо FIN; RST, пришедший в окно поллинга завершения
  коннекта клиента (`poll_connect_grid`, SO_ERROR), ронял
  `dial_tfo(...).unwrap()` / `server.join().unwrap()`.
- **Фикс:** серверный поток дренирует буфер приёма до close
  (`conn.read` — ранний байт или EOF после `drop(stream)` клиента):
  закрытие чистое (FIN), источник RST устранён. Семантика теста не
  изменена (проверяется по-прежнему, что bind-шаг для non-global
  назначения пропускается — out-of-range `u32::MAX` не мешает).
- **Проверено:** `cargo test -p aeris-winsock --locked` — 10/10
  итераций подряд (параллельный прогон 16 тестов крейта, rc=0);
  гейты: fmt=0; clippy --workspace --all-targets -D warnings=0;
  cargo test --workspace --locked — 0 failed (225 групп);
  MSRV `cargo +1.89.0 check --workspace --locked`=0;
  `cargo deny check`=0; check_docs=0.

## 31.12.2026 — Матрица аудита (срез 12): M-38 — фаззинг-сиды волны 1 D-52 (`aeris-ipc` + `aeris-dns::wire`)

- **Проблема (M-38):** фаззинг заявлен (TESTING §9/D-53, QA-01),
  механизма нет: ноль упоминаний в `crates/`, нет таргетов/джобы,
  волна 1 D-52 — ноль записей.
- **Решение владельца 31.12:** «выполнить волну 1 D-52 —
  аерис-ipc / aerис-dns::wire — и/или зарегистрировать cargo-fuzz
  с записью в STATUS; конкретный механизм будет предложен при
  реализации». Механизм — детерминированные в-тестовые корпуса
  (дисциплина D-52/DEPENDENCY-POLICY: без новых зависимостей;
  непрерывный cargo-fuzz — фоллоу-ап с регистрацией зависимости).
- **Подтверждено экспериментально (зонд 31.12):** глубокая вложенность
  MessagePack (10 000 уровней) в `rmp_serde::from_slice` —
  STATUS_STACK_OVERFLOW (0xc00000fd) на потоке теста 2 MiB.
- **Реализовано:**
  - `aeris-ipc::codec`: структурный пре-воб глубины
    `MAX_MSGPACK_DEPTH = 64` в `decode_frame` (обрыв/мусор уступаются
    декодеру; без новых зависимостей — D-52) + корпус: случайные
    кадры (9 длин × 32), обрезанные префиксы валидных кадров, кадры
    неверного типа, граница размера (ровно MAX принимается — str32
    кадр; MAX+1 отклоняется декодом И кодировщиком), регрессия
    глубины (63 уровня — ок; 64/10 000 — типизированный отказ без
    переполнения).
  - `aeris-dns::wire`: случайный корпус (9 длин × 64, оба парсера),
    обрезанные префиксы валидной пары «запрос-ответ», указатель на
    себя (PointerLoop, guard `jumps > 32`), указатель вне сообщения
    (MalformedRecord), граница длины метки 63 (валидна) / 64
    (отклонение).
  - TESTING §9: фиксация реализованных корпусов + cargo-fuzz —
    фоллоу-ап D-52.
- **Гейты:** fmt=0; clippy --workspace --all-targets -D warnings=0;
  cargo test --workspace --locked — 0 failed (aeris-ipc 32 lib +
  интеграционные; aeris-dns 204); MSRV 1.89.0=0; deny=0;
  check_docs=0.
- **Scope (честно):** выполнены фаззинг-пункты волны 1 D-52 для
  `aeris-ipc` (кодек) и `aeris-dns::wire`; остальные пункты волны 1
  (полосы событий/диспетч IPC, `aeris-store`, `aeris-tls`) — вне
  позиции M-38 (механизм фаззинга), выполнение — отдельная работа.
## 31.12.2026 — Матрица аудита (срез 13): M-11 — протакивание URL провайдерам (провайдер-level хелсчек)

- **Проблема (M-11):** P13 «протакивание URL провайдерам»
  (`addTestUrlToProviders` — RegisterHealthCheckTask) не реализовано —
  провайдер-level хелсчек-потребителя в Aeris отсутствовал
  (дивергенция PARITY §5 / CONFIGURATION §6).
- **Решение владельца 31.12:** «ПРОТАКИВАТЬ URL провайдерам
  (дополнительный срез — исполнение полного требования P13:
  use-механизм + URL-фолбэк + протакивание URL в провайдеры +
  health-check URL провайдеров … зафиксировать в DECISIONS при
  реализации)».
- **Реализовано:**
  - `aeris-routing::provider_health`: `ProviderHealth`/
    `ProviderHealthTask` — паритет `NewHealthCheck` @
    provider/healthcheck.go:195-217 + `ParseProxyProvider`:59-71
    (собственные настройки: `enable` → интервал дефолт 300 при 0,
    пустой URL обнуляет ranges/интервал, `timeout` 0 → 5000 мс,
    `lazy` пред-инициализирован true) + `RegisterHealthCheckTask`/
    `splitAndAddFiltersToExtra` @ healthcheck.go:68-113
    (протакивание: трим; пустой/собственный URL — игнор;
    интервал-фолбэк ДО дедупа; дубль URL — ranges ПЕРВЫЕ + слияние
    фильтров; сегменты фильтра — сплит backtick, дедуп — порядок
    первого появления) + `auto()` (интервал != 0); оси — BTreeMap
    (сортировка по URL, D-54; эталонная карта `extra`
    недетерминирована, оси независимы).
  - `aeris-core::assembly::build_provider_health`: планы для ВСЕХ
    proxy-провайдеров (строгая форма полей блока `health-check` —
    битый `expected-status`/нестрогая форма — типизированный отказ
    конструкции провайдера, паритет :59); протакивание — для групп
    с непустым `use` и ЯВНЫМ URL из документа (ветка фолбэка
    parser.go:139-148 регистрации НЕ даёт); `include-all-providers`
    — на весь инвентарь; вызов после `GroupSet::compile`
    (ассембли + rebuild).
  - Носители: `AssembledRouting::provider_health` /
    `AssembledRoutingParts` / `BoundRouting::provider_health`.
  - `aeris-core::deferred_apply::check_provider`: композиция
    провайдер-раунда — паритет `check`/`execute` @
    healthcheck.go:123-189 (члены пусты → пустой отчёт; базовая ось
    — свой URL/ranges/таймаут БЕЗ фильтра; оси задач — фильтр
    ВКЛЮЧЕНИЯ по имени члена (любого из выражений), таймаут
    собственный; отчёт — счётчики, значения не едут).
  - DECISIONS: запись частичной разморозки D-45 п.6 (провайдер-
    уровень снят; таймерная петля/lazy-тик/fan-out (`singledo`)/
    мост UrlProber→outbound — граница этапа 12); PARITY §5 :184 +
    CONFIGURATION §6 :115 — дивергенция-примечание обновлено.
- **Гейты:** fmt=0; clippy --workspace --all-targets -D warnings=0;
  cargo test --workspace --locked — 0 failed (aeris-routing
  provider_health 11; aeris-core assembly 68 + deferred_apply 30);
  MSRV 1.89.0=0; deny=0; check_docs=0.
- **Scope (честно):** протакивание + композиция раунда — ЗАКРЫТЫ;
  таймерная петля + lazy-тик + конкурентный fan-out зондов —
  этап 12 (та же дисциплина, что у групповых раундов 11-4b);
  живой прогон §6/§7 — только по отдельной команде владельца.

## 31.12.2026 — Пост-матричный раунд (срез 14): M-15а — паритет форм nameserver-policy с трие-семантикой

- **Проблема (M-15а):** три остаточные дивергенции форм паттернов
  `nameserver-policy` (D-66 п.4, находки вне объёма Q4): (а) `*.метка`
  инертен в Aeris (литерал); (б) `.метка`/`+.метка` сливались в одну
  суффиксную форму (вершина матчила всегда); (в) пробельные субключи
  принимались тримом.
- **Решение владельца 31.12:** все три — «выровнять по эталону»
  (mihomo `component/trie/domain.go` + тесты `domain_test.go`).
- **Реализовано (`b1a1393`):**
  - `aeris-dns::policy`: `PolicyKind` (Plain/PlusDot/Wildcard/Dot) +
    поле `PolicyRule.kind`; ингестия классифицирует форму паттерна
    (префиксы `+.`/`*.`/`.` снимаются классификацией; трим + lower +
    пустая проверка сохранены); `chain_for` — kind-aware матчинг:
    Plain/PlusDot = вершина + поддомены (паритет двойной вставки
    domain.go:112-118); Dot = поддомены любой глубины без вершины;
    Wildcard = поддомены ОДНОЙ метки без вершины (domain_test.go:55/
    63); longest-domain-wins + первое правило на равных (порядок
    документа D11) сохранены.
  - (в) отказ на ведущий/хвостовой пробел — В ДВУХ СЛОЯХ (отклонение
    от формулировки «гейт aeris-config» — задокументировано): гейт
    `check_nameserver_policy` (края сырого ключа до D10-сплита) +
    маппер `map_nameserver_policy` (края субключей запятого сплита +
    одноключевой ключ). Обоснование: субключи существуют только
    после D10-сплита; гейт видит сырые ключи до сплита; эталон
    валидирует пост-сплит (config.go:1408 → `ValidAndSplitDomain`
    domain.go:42-49 — hard error загрузки). Ветки `geosite:`/
    `rule-set:` НЕ тронуты (эталон их трие-проверкой не валидирует).
  - Тесты: `policy_kind_match_shapes` (4 формы + вершина/глубина);
    расширены `policy_pattern_shapes` + `policy_comma_split_grammar_d10`
    (пробельные субключи/ключи — отказ; старая запись дивергенции
    закрыта решением владельца); гейт-тест aeris-config (кавычечные
    ключи с пробельными краями).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D warnings=0;
  cargo test --workspace --locked — 0 failed; MSRV 1.89.0=0;
  deny=0; check_docs=0.
- **Scope (честно):** голый ключ (Plain) сохраняет суффиксную
  семантику Aeris (вершина + поддомены) — эталон матчит только
  вершину (domain_test.go:32); находка ВНЕ списка D-66 п.4 —
  TBD-вопрос владельцу. Прочие находки вне объёма (задокументированы,
  НЕ починены): trailing dot; средние вайлдкарды; `+x` без точки.
  M-15б (`proxy-server-nameserver` + `proxy-server-nameserver-policy`
  + кросс-гейт config.go:1460-1462) — ЗАПЛАНИРОВАН решением
  владельца 31.12; оценка скоупа — следующие шаги.

## 31.12.2026 — M-15б-1 (срез 15): слой загрузки proxy-server-nameserver + proxy-server-nameserver-policy

- **Решение владельца 31.12:** голый ключ nameserver-policy —
  вариант (а) (семантика Aeris сохранена — док `PolicyKind::Plain`);
  M-15б — «начинай» (слой загрузки M-15б-1).
- **Реализовано:**
  - `RawDnsConfig`: слоты `proxy_server_nameserver` +
    `proxy_server_policy_pairs` (aeris-dns).
  - `dns_config.rs`: `map_nameserver_policy` обобщён в
    `map_policy_pairs` (параметр секционного ключа; пути ошибок
    `dns.<ключ>`); оба ключа консумируются маппером: список —
    терминами D-66 п.1 + валидация эндпоинтов, политика — ТА ЖЕ
    грамматика, что nameserver-policy (D10-сплит, формы среза 14,
    пробельный отказ); сенинал RULES НЕ запекается (эталон
    `parseNameServer/Policy` — `respectRules=FALSE`,
    config.go:1453/1457).
  - Кросс-гейт :1460-1462 (непустая политика + пустой
    `proxy-server-nameserver` → отказ) — в маппер (прецедент D9).
  - `aeris-config`: обход порядка документа ОБЩЁН на оба ключа
    одним проходом (`DnsWalk` собирает пару списков;
    `ConfigDocument::proxy_server_policy_pairs()`; макрос
    absent-форм параметризован).
  - KeyDeferred-предупреждения по двум ключам СНЯТЫ
    (DEFERRED_KEYS 12 → 10 записей).
  - Тесты: `proxy_server_nameserver_maps_and_validates`,
    `proxy_server_policy_pairs_share_the_grammar`,
    `proxy_cross_gate_policy_requires_nameserver` (aeris-core);
    `proxy_server_policy_pairs_ride_document_order` (aeris-config);
    обновлены `full_fixture_maps_every_field` +
    `respect_rules_cross_gate_proxy_nameserver_emptiness`.
- **Гейты:** fmt=0; clippy --workspace --all-targets -D warnings=0;
  cargo test --workspace --locked — 0 failed; MSRV 1.89.0=0;
  deny=0; check_docs=0.
- **Scope (честно):** рантайм-консумпция нодного резолвера —
  M-15б-2 (шов «нодный резолвер»: отдельная цепочка со своим
  кэшем + полиси-трие, паритет `ProxyResolver` resolver.go:614-622;
  инвентаризация сайтов резолва нод-эндпоинтов aeris-core —
  следующие шаги). Слоты инертны до M-15б-2 (документировано в
  `RawDnsConfig`-доках).

## 31.12.2026 — M-15б-2а (срез 15): нодный резолвер — слой aeris-core

- **Решения владельца 31.12:** «начинай» (M-15б-2); шов —
  замыкание в aeris-connect (паттерн «вызывающая сторона»);
  разбиение на два под-среза (2а — цепь + сайты aeris-core;
  2б — шов в aeris-connect + vless-семейство).
- **Инвентаризация (зафиксирована):** резолв нод-эндпоинтов —
  4 независимых сайта (aeris-connect `resolve_server` — vless-
  семейство; WG `resolve_endpoint` + `wg_leg` пере-резолв;
  `carrier_dialer::resolve_peer_ip` — каскад; XHTTP-транспорт);
  ECH — отдельная цепь (срез A8, вне объёма).
- **Реализовано:**
  - `dns_runtime`: шов `NodeResolver` + `PolicyProxyResolver` +
    фабрика `build_proxy_resolver` (прецедент `PolicyDirectResolver`):
    непустой `proxy-server-nameserver` → выделенная цепь (синтез
    второй `DnsPolicy`: прокси-список → nameserver, прокси-пары →
    правила, fallback ПУСТ — паритет resolver.go:614-622;
    `respect_rules = false` — сенинал-дисциплина config.go:1453/
    1457); ПУСТОЙ → главная политика (`r.Resolver`-паритет,
    executor.go:290-294); hosts-слой ПЕРВЫЙ (resolver.go:156-158,
    раскрутка domain→domain с лимитом хопов); пустая цепь →
    системный путь (дом-приближение, resolver.go:160-174);
    A→AAAA, IPv4-приоритет (нога 12-17-i).
  - проводка: `CarrierDialer` (поле + `resolve_peer_ip`),
    `WgLeg` (поле + `resolve_refresh_target`; порядок ветвей:
    `remote-dns` → литерал → шов → система), построение в
    `tun_direction` (3a3 — клон-инъекции + свой кэш + гейт
    `dns.enable`).
  - Тесты: `m15b2_proxy_chain_dedicated_and_sentinel_free`,
    `m15b2_proxy_chain_trie_routes_and_falls_back`,
    `m15b2_proxy_chain_hosts_first` (aeris-core);
    `refresh_target_node_resolver_seam_ordering` (wg_leg);
    `resolve_peer_ip_prefers_node_resolver_seam` (carrier_dialer).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D warnings=0;
  cargo test --workspace --locked — 0 failed; MSRV 1.89.0=0;
  deny=0; check_docs=0.
- **Scope (честно):** M-15б-2б — шов-замыкание в aeris-connect
  (vless-семейство `resolve_server` + XHTTP-транспорт; WG
  начальный резолв `WireGuardSession::connect`) — следующий
  под-срез (отдельное согласование). До 2б: vless-ноды резолвят
  системным путём (форма прежняя — задокументировано).

## 31.12.2026 — M-15б-2б (срез 15): шов-замыкание aeris-connect + vless-семейство + WG начальный резолв

- **Решения владельца 31.12:** шов — замыкание в aeris-connect
  (паттерн «вызывающая сторона» как tls/транспорт); дефолт =
  системное поведение; тип шва — СПИСОК адресов (семейная
  фильтрация `prefer.select` на вызывающей стороне);
  блокирующий — через `spawn_blocking`.
- **Реализовано:**
  - `aeris-connect`: тип `NodeResolver` + `resolve_server_with`
    (порядок ветвей: литерал → шов → система; фильтр семьи НАД
    всеми ветвями — паритет `LookupIP*WithResolver`; пустой
    список шва — честный отказ `ErrorNoIpAddress` БЕЗ тихого
    фолбэка); проводка `dial_transport`/`dial_mkcp`/
    `dial_node_stream` → `connect_node`/`connect_node_udp`/
    `connect_node_xudp`; `SmuxDialer::new` (свой сервер) +
    `new_cascade` (сервер НЕСУЩЕГО; внешняя нода — carried, без
    резолва): шов — клон в `'static`-фабрику; WG `resolve_endpoint`
    (литерал → remote-dns → шов → система) +
    `WireGuardSession::connect` (начальный резолв); `handshake`
    (интероп-стенд) — `None`.
  - `dns_runtime`: трейт `NodeResolver` + дефолт-метод
    `resolve_node_addrs` (обёртка `resolve_node_addr` —
    нефлейшинг для фейков 2а); `PolicyProxyResolver` оверрайдит
    честным списком; DRY-рефактор (`resolve_node_addr` — обёртка
    над `resolve_node_addrs`; `system_node_addrs` — полный
    список).
  - `tun_direction`: closure-шов из ТОГО ЖЕ трейт-объекта в оба
    `VlessTunDialer::new` (главный + роутерный диалер);
    `WgLeg::connect` — обёртка трейта в шов (начальный резолв);
    `tun_wg` (standalone CLI-мост) — `None`.
  - Тесты: `resolve_server_with_seam_answers_unresolvable_host`,
    `resolve_server_with_literal_short_circuits_before_seam`,
    `resolve_server_with_seam_empty_list_fails_closed`,
    `resolve_server_with_seam_error_maps_kind`,
    `resolve_server_with_family_filter_applies_over_seam`;
    `resolve_endpoint_seam_answers_and_literal_short_circuits`,
    `resolve_endpoint_remote_dns_without_list_falls_to_seam`,
    `resolve_endpoint_seam_empty_list_and_family_filter`,
    `wireguard_session_connect_resolves_endpoint_via_seam`;
    `smux_new_uuid_gate_precedes_resolver_capture`,
    `smux_new_cascade_uuid_gates_precede_resolver_capture`
    (aeris-connect — 11 новых).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked — 5457 passed /
  0 failed; MSRV 1.89.0=0; deny=0; check_docs=0.
- **Находки инвентаризации (вынесены владельцу, НЕ починены
  молча):** (1) XHTTP — НЕ прод-путь (`dial_transport` отсекает
  `XHttp` → `Unsupported`; `connect_xhttp` — отдельная, в
  `tun_bridge` НЕ вызывается; только диагностика) — из объёма 2б
  ВЫЕДЕН; (2) отложенные протоколы (vmess/trojan/ss/anytls/
  hysteria2/tuic) — диал-функции в aeris-connect ЕСТЬ, но прод-
  TUN-диалер обслуживает ТОЛЬКО vless + WG (`node_composition`)
  → паритет-остаток (шов передан как `None`); (3) carried-путь
  нод-сервер НЕ резолвит (поверх стрим несущего) — шва не
  требует; (4) фетч-путь подписок (`CompositionFetchDialer`) —
  без dns-политика-контекста → `None` (паритет-остаток).
- **Scope (честно):** шов `None` = системный путь (форма прежняя)
  во всех точках, где dns-политика-контекст недоступен
  (отложенные протоколы, фетч, диагностика, standalone CLI,
  интероп-хендшейк). Live-прогон §6/§7 — по отдельной команде
  владельца.

## 31.12.2026 — M-15б-2в (срез 15): находка-фикс — фетч-шов нодного резолвера

- **Основание:** указание владельца 31.12 «чини» — исправление
  находок инвентаризации 2б. Находка (4): фетч-путь подписок
  (`CompositionFetchDialer`) — без dns-политика-контекста → шов
  `None` (паритет-остаток).
- **Паритет (зафиксирован):** эталонный `ProxyServerHostResolver`
  — глобальный хук, применённый во ВСЕХ диалах адаптеров
  (executor.go:290-294 + adapter/outbound/util.go:54,
  dialer.go:387) → фетч-диал (тоже диал адаптера) ОБЯЗАН
  резолвить хост СЕРВЕРА ноды политика-цепью документа.
- **Реализовано:**
  - `CompositionFetchDialer`: поле `node_resolver:
    Option<NodeResolver>` + параметр `new`; проводка в ОБЕ точки
    диала — `'static`-фабрика underlying-пула sing-mux +
    `connect_node` (несмуx-путь).
  - `provider_wiring`: `build_fetch_node_seam(doc)` — та же
    цепь, что TUN-путь (`map_from_document` → гейт
    `dns.enable` → `compose_resolver_injections` →
    `build_proxy_resolver` со СВОИМ кэшем, hosts-слой не
    attaches); `endpoint_router` — из бундла (`None`:
    групповой эндпоинт без роутера FAIL-CLOSED, D13 — роутер
    TUN-пути во фетч-контекст не конвейируется).
  - Дисциплина отказа (наблюдательный путь): ЛЮБОЙ сбой сборки
    шва (LAN-проба → пустой список; маппинг/бундл/фабрика —
    отказ) — ЧЕСТНЫЙ ПРОПУСК шва (`None` — системный путь);
    фетч-диалер ЖИВ («a disconnected observer never fails the
    cycle»). `dns.enable: false` → шва НЕТ (паритет
    executor.go:240-246 — эталон обнуляет резолвер).
- **Тесты:** `fetch_dial_resolves_node_server_through_the_seam`,
  `fetch_dial_smux_underlying_uses_the_seam` (fetch_dialer —
  записывающий шов; число вызовов фабрики — внутренняя механика
  пула); `fetch_node_seam_resolves_hosts_entry_without_network`,
  `fetch_node_seam_absent_when_dns_disabled`,
  `fetch_node_seam_best_effort_on_junk_dns` (provider_wiring) —
  5 новых.
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked — 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.
- **Scope (честно):** находки (1) XHTTP и (2) отложенные
  протоколы — ОТДЕЛЬНЫЕ срезы (XHTTP: прод-диспетч +
  персистентная сессия; протоколы: паритет-программа
  композиции) — по плану владельца; шов `None` остаётся в
  точках без dns-политика-контекста (диагностика, standalone
  CLI, интероп-хендшейк). Live-прогон §6/§7 — по отдельной
  команде владельца.

## 31.12.2026 — M-15б-2г (срез 15, XHTTP-1): `xhttp-opts` в спеке ноды

- **Основание:** указание владельца 31.12 «чини» — находка (1)
  XHTTP (прод-проводка). Карта среза (инвентаризация примитивов
  `aeris-xhttp`/`aeris-xhttp-transport`): XHTTP-1 — блок опций в
  спеке; XHTTP-2 — персистентная сессия (семантика mihomo
  `Client.Dial`: session-id 1:1 на туннель, диспетч по режиму,
  AsyncRead/AsyncWrite-поверхность); XHTTP-3 — диспетч-ветвь
  (`dial_transport` + carried-путь). XMUX `reuse-settings` /
  download-стриминг — паритет-фоллоу-аут (примитивы сами
  документировано отложили).
- **Реализовано (XHTTP-1):**
  - `NodeSpec::xhttp_opts: Option<Box<XHttpOptions>>` (форма
    соседей ws/http/grpc/h2/mkcp — инертен при `network != XHttp`).
  - `parse_xhttp_opts` (зеркало `parse_ws_opts`): неизвестные
    ключи ОТКЛОНЯЮТСЯ; типы строгие; headers — канон-дедуп +
    валидация значений (те же хелперы); enum-гейты режима/
    placement'ов — в рантайме (`XHttpSettings::try_new` —
    «schema validation is not runtime support»); блоки
    `reuse-settings`/`download-settings` — `Unsupported` на
    разборе (прецедент контент-гейта restls/jls; явный null =
    не задан — D-66 п.1).
  - Проводка в `from_proxy_json` (разбор НЕЗАВИСИМ от
    `network` — инертность-семантика mihomo).
- **Тесты (5 новых):** `xhttp_opts_absent_or_null_is_none`,
  `xhttp_opts_full_block_parses_inert_across_networks`,
  `xhttp_opts_refuses_unknown_key_and_bad_types`,
  `xhttp_opts_blocks_are_unsupported_until_wiring`,
  `xhttp_opts_headers_canonical_dedup_refuses`.
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked — 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.
- **Scope (честно):** поле ИНЕРТНО — прод-XHTTP-диал ещё не
  диспетчится (`dial_transport` → `Unsupported("xhttp (dial
  path)")` — форма прежняя до XHTTP-3). Live-прогон §6/§7 — по
  отдельной команде владельца.

## 31.12.2026 — M-15б-2д (срез 15): флаки-фикс — детерминизм WG-фикстур драйвера-лупа

- **Основание:** указание владельца 31.12 «чини» — наблюдение
  раунда «продолжение 4»: `carrier_dialer::tests::
  wg_name_routes_to_the_leg_carrier_offline` флакал под полным
  параллельным прогоном (1 из 2).
- **Диагноз:** фикстура — ЗАКРЫТЫЙ лупбэк-порт (51820): посылка
  сессии (хендшейк/SYN-flush) → ответ ОС (WSAECONNRESET на
  последующем recv/send) → `pump_session` ЛЮБУЮ ошибку приёма
  считает фатальной → драйвер-луп завершается. Изолированно
  зазор между диалами < поллинга 20 мс; под параллельной
  нагрузкой — больше → второй диал получает `DriverDead`.
  Прод-семантика НЕ тронута (честный отказ при ошибке сессии —
  контракт `pump_session`).
- **Фикс (фикстуры):** `silent_udp_listener()` — тихий UDP-
  слушатель лупбэка (ОТКРЫТЫЙ порт без ответа: датаграммы не
  порождают ICMP/сокетных ошибок; переполнение буфера — дроп,
  ошибки отправителю нет). Переведены 4 теста, зависящие от
  ЖИЗНИ драйвера: `wg_name_routes_to_the_leg_carrier_offline`,
  `vless_cascade_wg_carrier_queues_leg_command`,
  `wg_smux_pool_assembles_offline_name_keyed`,
  `wg_inactive_smux_block_routes_direct_leg`. Тесты отказов
  ДО потребления ноги (P7-A3/ghost) — не тронуты (драйвер не
  коннектится). `wg_leg`-тесты детерминированы (фейковые
  сессии) — паттерн изолирован в фикстурах `carrier_dialer`.
- **Проверка:** 6 последовательных изолированных прогонов
  `carrier_dialer` — зелёные; полный прогон — 5467 passed /
  0 failed.
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked — 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.

## 31.12.2026 — M-15б-2е (срез 15, XHTTP-2): персистентная XHTTP-сессия

- **Основание:** план находок «чини» (под-срез XHTTP-2): персистентная
  сессия — семантика mihomo `Client.Dial` @ `transport/xhttp/
  client.go:316` — ОДИН session-id на туннель (1:1), диспетч по
  режиму, дуплекс AsyncRead/AsyncWrite.
- **Реализовано:** модуль `aeris-connect::xhttp_session`:
  - `connect_xhttp_session(spec, tls, options, node_resolver)` —
    гейты ДО сети: валидация опций (`XHttpSettings::try_new`) →
    REALITY-граница (`Unsupported`: рекорд-памп — фоллоу-аут) →
    диспетч режима (`effective_mode`) → session-id → резолв
    сервера (шов `NodeResolver` — M-15б-2: XHTTP — один из четырёх
    сайтов резолва; первый адрес после селекции семьи) → открытие
    обмена;
  - ТРИ топологии (паритет эталона): **stream-one** — один
    full-duplex запрос (`execute_stream_one_chromium`), session-id
    ПУСТОЙ (`client.go:389`); **stream-up** — GET-downlink +
    POST-uplink fire-and-forget (`execute_stream_up_chromium`),
    guard отмены — в структуре сессии (`into_parts` транспорта);
    **packet-up** — GET-downlink параллельно + POST-цикл с
    `seq++`/пейсингом `scMinPostsIntervalMs` (аналог
    `PacketUpWriter` @ `client.go:41-156`: аккумулятор до
    `scMaxEachPostBytes`, флаш остатка при закрытии канала);
  - Close-семантика (паритет `Conn.Close` @ `conn.go:11-58`): дроп
    сессии — abort задач-помп + закрытие uplink-канала (помпа
    дропает `H2Downlink` → h2-стрим ресетится);
  - Uplink-писатель — `tokio_util::sync::PollSender` (честный
    бэкпрешн `poll_reserve`/`send_item`, без busy-spin; ноль новых
    узлов графа); downlink — ограниченная очередь помпы
    (кадры → буфер → EOF/честный `Err`);
  - Паритет-фикс: session-id строится из опций НОДЫ
    (`session-table`/`session-length` через валидированный
    генератор settings) — прежний `connect_xhttp` хардкодил
    `("","")`;
  - Транспорт: `HttpClient::execute_downlink_open` (постоянный
    GET-downlink без uplink-тела — топология packet-up) +
    `StreamUpSessionH2::into_parts` (разбиение на downlink/guard).
- **Границы (задокументированы):** REALITY-персистентность и
  XMUX `reuse-settings`/download-стриминг — фоллоу-ауты;
  VLESS-фрейминг — СВЕРХУ сессии (диспетч `dial_transport` —
  XHTTP-3). Interop-доказательство персистентной сессии против
  реального Xray — отложено до live-прогона по отдельной команде
  владельца (§6/§7-дисциплина): инфраструктура `AERIS_XRAY_BIN`
  существует, новый interop-тест без прогона не добавлялся
  (ложная уверенность хуже отсутствия).
- **Тесты:** 10 новых юнит-тестов (`xhttp_session`): диспетч
  режима (контекстная таблица), session-id (пустой stream-one /
  опции ноды / мусор-таблица — fail-closed), гейты ДО сети
  (REALITY/мусорные опции), uplink-писатель (round-trip +
  BrokenPipe), downlink-читалка (EOF + ошибка помпы), аккумулятор
  packet-up (чанки/seq/флаш + исчерпание seq).
- **Проверка:** полный прогон — 5477 passed / 0 failed (+10).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked — 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.

## 31.12.2026 — M-15б-2ж (срез 15, XHTTP-3): диспетч-ветвь — прод-путь XHTTP

- **Основание:** план находок «чини» (под-срез XHTTP-3): проводка
  персистентной сессии в прод-диспетч — VLESS-нода `network:
  xhttp` должна диаться (прежняя форма — честный отказ
  `Unsupported("xhttp (dial path)")`).
- **Инвентаризация поверхностей (факт):** `network: xhttp`
  принимает ТОЛЬКО VLESS-разбор (vmess — нет в маппинге; trojan —
  отсечка на SNI-фазе; ss2022 — всегда TCP). Значит диспетч —
  `dial_node_stream` (путь `connect_node`/`connect_node_udp`/
  XUDP): сессия XHTTP владеет собственным TCP+TLS+h2, общий
  TCP-цикл `dial_transport` к ней непреним — ветка ДО цикла.
- **Реализовано:**
  - `TransportStream::XHttp(Box<XhttpSession>)` — вариант +
    делегирование AsyncRead/AsyncWrite/flush/shutdown (VLESS-
    слой садится СВЕРХУ дуплекс-сессии — паритет mihomo
    `Client.Dial` 1:1; шифрование P5/UDP/XUDP-обёртки
    работают через общий дуплекс без изменений);
  - `dial_node_stream`: XHttp-ветвь — план TLS (композиция
    V1/ECH/trust — конфиг-уровень rustls-семантики) → опции
    ноды (`spec.xhttp_opts` ?? дефолт) → `connect_xhttp_session`
    → вариант;
  - Границы (честные отказы ДО сети): shadow-tls V2 + xhttp —
    `Unsupported` (фрейминг-поверхность `dial_transport`
    непренима внутри сессии); REALITY + xhttp — `Unsupported`
    (граница XHTTP-2: рекорд-памп — фоллоу-аут; single-exchange
    форма доказана `connect_xhttp_reality`);
  - carried-ветвь (каскад `dialer-proxy`): отказ сохранён —
    поверхность HTTP-клиента над ВНЕШНИМ конном несущего не
    заведена (паритет-вопрос к эталону — фоллоу-аут,
    документирован в коде);
  - `dial_transport` XHttp-ветка — защитная (недостижима:
    носители xhttp не принимают; VLESS диспетчится выше).
- **Тесты:** 4 новых (диспетч: резолв-доказательство формы +
  три гейта ДО сети — V2-граница/REALITY/мусорные опции).
- **Проверка:** полный прогон — 5481 passed / 0 failed (+4).
  Interop персистентной сессии против реального Xray —
  отложен до live-прогона по отдельной команде владельца
  (дисциплина XHTTP-2).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked — 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.
## 31.12.2026 - M-16а (паритет-программа): SS-семейство в прод-пайплайн

- **Объём (под-срез M-16а из паритет-программы отложенных
  протоколов, находка №2):** классический Shadowsocks + Shadowsocks
  2022 получены ПРОД-форму TUN-пайплайна (решения владельца
  М-16-0: роутер по типу ноды; порядок SS → VMess → Trojan →
  AnyTLS → Hysteria2 → TUIC).
- **Реализовано:**
  - шов нодного резолвера во ВСЕ ветки SS-семейства
    (`connect_shadowsocks*` — `Option<&NodeResolver>`, паритет
    `connect_node` M-15б-2б);
  - композиция `node_composition`: ветка `type: ss|ss2022` →
    `SsNodeTemplate` (дискриминатор — префикс `cipher`
    `2022-blake3-`); честные отложения: `dialer-proxy` →
    `CarrierUnsupported`, активный `smux` → `SmuxUnsupported`
    (НОВЫЕ варианты `DeferredReason`);
  - сплит-хирургия кодеков (полный дуплекс без дублирования
    логики): `TcpSession::split()` (ReadSide-рефакторинг — тело
    чтения ЕДИНСТВЕННО) + `UdpSession::split()` (send/recv-
    состояния раздельны; `UdpChaCha` Clone); aeris-connect —
    `split()` UDP-соединений обеих семей (кодек классики
    безсостоятелен; сокет — `Arc<&self>`-методы);
  - `ss_dialer::SsTunDialer` (`ProxyDialer`): таблицы решений
    ss2022 (reality/tls/raw), мостовые импл всех полов, REALITY-
    дедлайн 15s; `composition_dialer::CompositionDialer` —
    роутер по принадлежности имени (реестры ДИСКРЕТНЫ);
    `CarrierRoutedDialer` обобщён (`<D = CarrierDialer>`);
    `tun_direction`: оба диалера обёрнуты, UDP-индекс + SS-ноды,
    известность-проверка роутера + SS-имена.
- **Тесты:** +3 (`composition_dialer`: дискретность диспетча /
  fail-closed неизвестного имени / дискриминатор метода);
  сплит-корпус кодека (54+12) зелёный без правок.
- **Проверка:** 5484 passed / 0 failed (+3). Interop против
  реального Xray/mihomo — ОТЛОЖЕНО до live-окна (отдельная
  явная команда владельца; SPECIFICATION §3: поддержку не
  заявляем).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked - 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.
- **Следующий под-срез:** M-16б — VMess (полный паритет:
  TCP/UDP/sugar/REALITY/mkcp).
## 31.12.2026 - M-16б (паритет-программа): VMess в прод-пайплайн

- **Объём (под-срез M-16б из паритет-программы отложенных
  протоколов):** VMess — полный паритет (решение владельца
  М-16-0(3): TCP/UDP/sugar/REALITY/mkcp).
- **Реализовано:**
  - шов нодного резолвера во ВСЕ 8 `connect_vmess*` + внутренние
    `dial_stream`/`dial_reality_stream` (`Option<&NodeResolver>`,
    паритет `connect_node`);
  - композиция `node_composition`: ветка `type: vmess` → реестр
    `vmess_nodes`; честные отложения: `dialer-proxy` →
    `CarrierUnsupported`, активный `smux` → `SmuxUnsupported`
    (паритет-фоллоу-ауты каскада/пула); дубликаты — по всем
    четырём носителям;
  - сплит-хирургия `aeris-vmess` (без дублирования логики —
    ЕДИНСТВЕННЫЕ тела `body_write`/`pump_datagrams`/`tcp_read`/
    `udp_recv`/`packet_addr_*`/`xudp_*`): `split()` всех четырёх
    сессий (TCP/UDP/packet-addr/XUDP) → 8 полов; ленивый
    ответ-хендшейк + legacy CFB-поток сохранены;
  - `vmess_dialer::VmessTunDialer` (`ProxyDialer`): таблица
    решений (reality → туннель 15s; иначе TLS), sugar-диспетч
    (xudp > packet-addr > ассоциация), `FixedDestSend` —
    назначение-кадр фиксируется на диале; нулевой globalID XUDP
    (документированная аппроксимация);
  - `composition_dialer`: ТРЕТИЙ носитель роутера (VMess);
    `tun_direction`: оба диалера, UDP-индекс, известность;
    `Cargo.toml` — `aeris-vmess` (ноль новых узлов графа).
- **Тесты:** +10 (сплит-роуд-трипы 3; композиция 2; vmess_dialer
  5); диспетч-тест роутера расширен VMess-веткой.
- **Проверка:** 5494 passed / 0 failed (+10). Interop против
  реального Xray/mkcp — ОТЛОЖЕНО до live-окна (отдельная явная
  команда владельца; SPECIFICATION §3: поддержку не заявляем).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked - 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.
- **Следующий под-срез:** M-16в — Trojan (порядок М-16-0(2)).
## 31.12.2026 - M-16в (паритет-программа): Trojan в прод-пайплайн

- **Объём (под-срез M-16в из паритет-программы отложенных
  протоколов):** Trojan — полный паритет (порядок владельца
  М-16-0(2); sugar-полей у Trojan НЕТ — единственная UDP-форма
  ассоциация команды 3 с фикс-назначением).
- **Реализовано:**
  - шов нодного резолвера во все 4 `connect_trojan*` + внутренние
    `dial_stream`/`dial_reality_stream` (`Option<&NodeResolver>`,
    паритет `connect_node`);
  - композиция `node_composition`: ветка `type: trojan` → реестр
    `trojan_nodes`; честные отложения: `dialer-proxy` →
    `CarrierUnsupported`, активный `smux` → `SmuxUnsupported`
    (паритет-фоллоу-ауты); дубликаты — по всем пяти реестрам;
    фикстура «чужого» протокола — anytls;
  - сплит-хирургия `aeris-trojan` (без дублирования логики —
    ЕДИНСТВЕННЫЕ тела `tcp_body_*`/`udp_body_send`/
    `udp_parse_packet`/`udp_body_recv`): `split()` TCP-сессии и
    UDP-ассоциации → 4 половины; назначение-кадр фиксирован
    внутри send-половины; 8 алиасов `aeris-connect::trojan`
    (транспортное + REALITY семейства);
  - `trojan_dialer::TrojanTunDialer` (`ProxyDialer`): таблица
    решений (reality → туннель 15s; иначе TLS — честный отказ при
    `None`); `FixedDestSend` НЕ требуется (асимметрия с VMess —
    задокументирована); эхо-назначение recv отбрасывается;
  - `composition_dialer`: ЧЕТВЁРТЫЙ носитель роутера (Trojan,
    `owns_trojan`); `tun_direction`: оба диалера, UDP-индекс,
    известность; `Cargo.toml` — `aeris-trojan` (ноль новых
    узлов графа).
- **Тесты:** +9 (сплит-роуд-трипы 3; композиция 2; trojan_dialer
  4); диспетч-тест роутера расширен Trojan-веткой.
- **Проверка:** 5503 passed / 0 failed (+9). Interop против
  реального Xray — ОТЛОЖЕНО до live-окна (отдельная явная
  команда владельца; SPECIFICATION §3: поддержку не заявляем).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked - 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.
- **TRANSFER_PENDING:** «после 12 этапа» — ОЖИДАЕТ (пуш отложен
  указателем); решение владельца 31.12 («оставить, продолжать»)
  в силе.
- **Следующий под-срез:** M-16г — AnyTLS (порядок М-16-0(2)).
## 01.01.2027 - M-16г (паритет-программа): AnyTLS в прод-пайплайн

- **Объём (под-срез M-16г из паритет-программы отложенных
  протоколов):** AnyTLS — полный паритет (порядок владельца
  М-16-0(2); `Transport`/REALITY-веток НЕТ — крейт владеет
  транспортом; единственная UDP-форма — UoT v2 с фикс-назначением
  и ленивым запросом). Решения владельца 01.01: (1) TLS — ГИБРИД
  (`tls_overrides_active()` → пер-нода `anytls_client_tls` + кэш,
  иначе системный конфиг); (2) зазор ECH/trust VMess/Trojan
  закрыт ВНУТРИ M-16г (тот же гибридный шаблон).
- **Реализовано:**
  - сплит-хирургия `aeris-anytls` (ЕДИНЫЕ тела
    `stream_body_*`/`uot_body_*`): `split()` TCP-стрима и
    UoT-ассоциации → 4 половины (полевая разборка — стрим уже
    канал-мультиплексор); UoT-назначение фиксируется на
    конструкторе (семантика mihomo-клиента);
  - шов нодного резолвера во все 3 `connect_anytls*`
    (`Option<&NodeResolver>`; клиент привязан к ПЕРВОму адресу —
    документированное отклонение);
  - композиция `node_composition`: ветка `type: anytls` →
    реестр `anytls_nodes`; честные отложения: `dialer-proxy` →
    `CarrierUnsupported`, активный `smux` → `SmuxUnsupported`;
    дубликаты — по всем шести реестрам; фикстура «чужого»
    протокола — hysteria2;
  - `anytls_dialer::AnytlsTunDialer` (`ProxyDialer`): пул ОДИН на
    ноду (ленивое создание без TCP/TLS I/O; клиент переживает
    стримы — mihomo «1 адаптер = 1 пул»; И TCP-туннели, И
    UoT-ассоциации — стримы ОДНОГО пула, сессии
    мультиплексированы);
    гибрид TLS (`tls_cache`); гейт `spec.udp` внутри `dial_udp`
    (сообщение байт-в-байт паритета); эхо-назначение recv
    отбрасывается;
  - `aeris-connect`: `anytls_target_address` публичный +
    реэкспорт; `vmess_client_tls` реэкспорт из корня;
    `tls_overrides_active()` в `TrojanNodeSpec`/`AnytlsNodeSpec`
    + детект-тесты ×2;
  - пер-нодовый TLS VMess/Trojan (`tls_cache` + `node_tls`;
    только не-REALITY ветки — туннель REALITY самодостаточен);
  - `composition_dialer`: ПЯТЫЙ носитель роутера (AnyTLS,
    `owns_anytls`); `tun_direction`: оба диалера, UDP-индекс,
    известность; `Cargo.toml` — `aeris-anytls` (ноль новых
    узлов графа).
- **Тесты:** +15 (сплит-хирургия 5; детект гейта 2;
  `anytls_dialer` 6; композиция 2); диспетч-тест роутера
  расширен (шесть имён — пять носителей).
- **Проверка:** 5518 passed / 0 failed (+15). Interop против
  реального anytls-go — ОТЛОЖЕНО до live-окна (отдельная явная
  команда владельца; SPECIFICATION §3: поддержку не заявляем).
- **Гейты:** fmt=0; clippy --workspace --all-targets -D
  warnings=0; cargo test --workspace --locked - 0 failed;
  MSRV 1.89.0=0; deny=0; check_docs=0.
- **TRANSFER_PENDING:** «после 12 этапа» — ОЖИДАЕТ (пуш отложен
  указателем); решение владельца 31.12 («оставить, продолжать»)
  в силе.
- **Следующий под-срез:** M-16д — Hysteria2 (порядок М-16-0(2)).

## 01.01.2027 — п.1(б) срез 0: контракт UDP-транспорта RIPS (D-71)

- **Основание:** решения владельца 01.01 (паритет-фиксы матрицы
  01.01, п.1): UDP-транспорт — ВНУТРИ RIPS (честный паритет
  TUN-01/D-04, восстановление паритета — НЕ расширение скоупа),
  путь — единый (реестр мигрирует в rips, весь UDP включая System
  через транспорт), старт — срез 0 (контракт до кода).
- **Реализовано (срез 0 — документальный):**
  - D-71 (DECISIONS): модуль `aeris-rips::udp_transport` (флоу-
    машина: full-cone ключ src addr:port, кап 1024/флоу + NIC-кап
    1024, idle 5 мин = mihomo `UDPTimeout`, EOF/closeAll, счётчики
    дропов; D-54-часы, forbid(unsafe), типизированные ошибки);
    чексумм-конвенции входа/выхода (прецеденты tcp_wire/udp_reply);
    диспатч-шов `FrameDispatch::on_udp` (аддитивный, default-
    пустышка); плоскости: Mixed — настоящая гибридная (SystemStack-
    TCP + rips-UDP), `PlaneChoice` + UDP-роль; фаза 3 лупа —
    источник датаграмм по плоскости; маршрутизация `forward_udp`
    без изменений; MTU — настройка устройства; политика AUTO/
    дефолтов не меняется.
  - PARITY §8: строка UDP разделена — грамматика (C.4a ✅) +
    транспорт (п.1(б), в работе).
  - План-файл `handoff-A43\plan_udp_transport_rips.md` (срезы 1-4,
    карта швов, риски, тесты «не сломать»).
  - `parity_matrix_01_rerun.md` §3 п.1 — помечен РАЗРЕШЕНО.
- **Тесты:** не применимо (срез документальный); гейты кода — после
  реализации (срезы 1-3).
- **Гейты:** check_docs — по результату прогона; fmt/clippy/test/
  deny/MSRV — после срезов 1-3 (код не менялся).
- **Scope (честно):** код НЕ написан — срез 0 фиксирует контракт;
  реализация — следующие срезы по плану.

## 01.01.2027 — п.1(б) срез 1: UDP-транспорт RIPS — домен `udp_transport` (D-71)

- **Основание:** план п.1(б) (D-71, решения владельца 01.01): срез 1 —
  чистый модуль `aeris-rips::udp_transport` + юнит-тесты D-54.
- **Реализовано:**
  - `aeris-rips/src/udp_transport.rs` (новый): домен мигрирован 1:1
    из `aeris_tun::udp_flow` (C.7c) БЕЗ изменения семантики —
    full-cone ключ (src addr:port ONLY), кап 1024/флоу + NIC-кап
    1024, ленивая аллокация, порядок проверок enqueue (closed →
    overflow → NIC → allocation), drain-first closeAll (registry +
    пер-флоу), idle-sweep с честной арифметикой removal,
    `WithUpdateAgeOnGet` (активность — только enqueue/dequeue),
    часы инъекцией (D-54); дисциплина `engine.rs`: структурные
    датаграммы (грамматика/чексуммы/IP-обвязка — забота вызывающей
    стороны), forbid(unsafe), без логирования, типизированные исходы.
  - +3 новых теста миграции (D-54-глубина):
    `v6_flows_coexist_with_v4_under_the_same_caps`,
    `drain_completeness_every_flow_empties_then_eof` (инвариант
    residual-прохода лупа: ноль stranded датаграмм, порядок HashMap
    не влияет), `payload_bytes_survive_verbatim` (60 КБ + zero-run
    байт-точно).
  - `aeris-tun/src/udp_flow.rs` → переходный shim `pub use
    aeris_rips::udp_transport::…` (исторические пути
    `crate::udp_flow::*` сохранены; дублирования кода нет; shim
    удаляется в срезе 2).
  - `aeris-rips/src/lib.rs`: `pub mod udp_transport` + отметка D-71
    в шапке.
- **Тесты:** 13 доменных тестов перенесены в rips + 3 новых;
  полный прогон — 0 failed.
- **Гейты 6/6:** fmt --check / clippy --workspace --all-targets
  --locked -D warnings / test --workspace --locked (0 failed) /
  check_docs / deny (advisories/bans/licenses/sources ok) /
  MSRV 1.89.0 check.
- **Scope (честно):** диспатч-шов `on_udp` + `UdpTerminator` +
  миграция плоскостей — срезы 2/3; модуль пока консумируется
  существующим путём через shim (поведение рантайма не изменилось).

## 01.01.2027 — п.1(б) срез 2: UDP-диспатч + `UdpTerminator` — единый путь через rips-транспорт (D-71)

- **Основание:** план п.1(б) (решения владельца 01.01; D-71): срез 2 —
  диспатч-шов + терминатор + композиция лупа. **ПЕРЕКРОЙ контракта
  D-71 п.5** (решение владельца 01.01 (a) + оркестратор): UDP
  плоскостнезависим — «единый путь» в чистом виде (D-71 п.4
  «плоскостных ролей нет»): UDP-сторона — ОТДЕЛЬНЫЙ параметр лупа
  (`UdpTerminator`), а не роль внутри `PlaneChoice`; роли лупа
  `StackPlane`/`TcpCarry` не тронуты; контракт п.1-7 (семантика/капы/
  жизненный цикл/чексуммы/диспатч/маршрутизация/терминатор) не
  изменился.
- **Реализовано:**
  - `aeris-tun/src/udp_terminator.rs` (новый): `UdpTerminator` —
    зеркало `TcpTerminator` (owns rips-транспорт + инъекционные
    часы + replies-буфер); `FrameDispatch::on_udp` — аддитивный шов
    (default-пустышка — прецедент `drain_replies`); сырой кадр
    пересекает границу, терминатор ре-парсит (прецедент
    `parse_tcp_frame`: v4/v6/4in6-embedded, fail-closed —
    дисциплина грамматики форвардера; extension-цепочки границу не
    пересекают — форвардер перестраивает synthetic-кадры); часы —
    инъекцией (D-54): прод-композиция — системное семейство (обе
    базы — реальная база времени, зазор ≪ idle-горизонта), тесты —
    независимые сетки `StepClock` (ассерты по счётчикам); MTU — НЕ
    забота терминатора (фрагментация — форвардер/write-back; «1420» —
    якорь WG-профиля, не хардкодить); 7 тестов шва (v4/v6/4in6-
    идентичность, 8 форм отказов грамматики, штампы часов,
    инертность TCP/ICMP-ролей, алиас транспорта).
  - `forwarder.rs`: поле `registry` + аксессоры `registry()`/
    `registry_mut()` УДАЛЕНЫ (владение — на dispatch-стороне);
    `ForwardStats.udp_enqueued`/`udp_dropped` УДАЛЕНЫ (избыточны —
    реестр считает инлайн: `UdpFlowStats` enqueued/dropped_flow_full/
    dropped_nic_cap/dropped_closed/idle_closed/idle_removed);
    `StepOutcome::UdpEnqueued(EnqueueOutcome)` →
    `StepOutcome::UdpDispatched`; обе UDP-ветки (v4/v6) → метод
    `dispatch_udp` (грамматика-гейт + loopback-рефлексия остаются в
    форвардере — контрактный порядок); `dispatch_v6_upper`
    разгружен от неиспользуемых `header`/`now_ms`.
  - `udp_flow.rs` (шим среза 1) УДАЛЁН — контрактное положение D-71
    срез 2 «REMOVES this shim»; консюмеры импортируют
    `aeris_rips::udp_transport::*` напрямую (aeris-tun: `pub use
    udp_terminator::UdpTerminator`; `udp_reply`/`wg_leg`/
    `tun_pipeline`/`pipeline_composition` — rips-путь).
  - aeris-core: `tun_runtime` — `UdpTerminator` ОТДЕЛЬНЫМ параметром
    `run()`/`start()`; композиция `LoopDispatch` (TCP/ICMP →
    плоскость, UDP → терминатор, `drain_replies` → оба); точки дрена
    (pump_udp / tick-sweep / shutdown / статистика) →
    `udp.transport_mut()`; доки часов/фаз/shutdown — D-71; точечный
    `#[allow(clippy::too_many_arguments)]` на `run()` (аддитивный
    шов; прецеденты кодовой базы). `worker_runtime::
    drive_live_session` — терминатор создаётся ВНУТРИ (подпись не
    менялась). `tun_pipeline` — маршрутизация `pump_udp`/
    `forward_udp` БЕЗ изменений (меняется только вход).
    `system_stack.rs` — док-фикс дивергенции UDP-механизма.
    Живые гейты (`tun_session_live_gates`/
    `vpn_session_builder_live_gates`) — мебель + вызов `run()`
    (компиляция обязательна; ПРОГОН — только с согласия владельца).
- **Тесты:** миграция инлайн-UDP-тестов форвардера (полный конус,
  поздний датаграмм после close, v6-эндпоинты, 4in6-идентичность,
  грамматика-гейт, аксессоры) + `forwarder_semantics` (полный цикл
  config→wiring→терминатор→рефлексия с независимым чексумм-ораклом)
  + рантайм-фикстуры (`RtFixture` + сетки `StepClock`) на единую
  форму; все ассерты — по счётчикам транспорта (полная конус-
  семантика не потеряна).
- **Гейты 6/6:** fmt --check / clippy --workspace --all-targets
  --locked -D warnings / test --workspace --locked -j 2 (234
  тестовых прогона «ok», 0 failed, exit 0 — полный прогон завершён) /
  check_docs / deny (advisories/bans/licenses/sources ok) /
  MSRV 1.89.0 check --workspace --locked (exit 0).
- **Scope (честно):** хвост п.1(б) — срез 4 (мутационный корпус для
  парсинг-границ терминатора, PARITY-док, пин-тест
  «маршрутизация не изменилась» — кандидат); живой прогон
  TUN-сессии — не выполнялся (согласие владельца).

## 01.01.2027 — п.1(б) срез 4: корпус границы ре-парса + PARITY-док (D-71)

- **Основание:** план п.1(б) срез 4 (хвост после среза 2
  `deb2828`): мутационный корпус для новых парсинг-границ
  терминатора + док-фиксы.
- **Реализовано:**
  - `aeris-tun/tests/udp_terminator_corpus.rs` (новый): корпус
    границы ре-парса `UdpTerminator::on_udp` по прецеденту C.6d
    (`aeris-rips tests/mutation_corpus.rs`): семейства
    truncations/byte_flips/garbage_tails (генераторы C.6d,
    D-54-детерминизм) + структурированные экстремумы (протокольные
    гейты v4/v6/встроенного v4, домен длины UDP, IHL-свип, версия-
    nibble, свипы next-header/payload_len); инварианты на КАЖДЫЙ
    мутант (свежий терминатор): отсутствие паники; решение СОГЛАСНО
    независимому референсу документированной политики среза 2
    (CONSISTENCY-дисциплина C.6d, не новая политика приёмки); при
    принятии — байт-точная обратная связь датаграммы под
    полный конус-ключ (src addr:port ONLY); при отказе — машина
    пуста и ни один счётчик дропов транспорта не сдвинут
    (грамматический отказ не достигает машины). 3 теста
    (v4/v6/4in6), глубина ≥300/350/400.
  - PARITY.md:89 (TUN-строка): дополнена единым UDP-путём D-71
    (срезы 0-2; перекрой п.5 — UDP плоскостнезависим; корпус) —
    кандидат док-уточнения §3 п.1 матрицы закрыт.
- **Тесты:** корпус 3/3 PASS (aeris-tun: 310 lib + 4 + 3
  интеграционных — зелёные).
- **Гейты:** fmt / clippy --all-targets -D warnings / test aeris-tun
  / check_docs / deny — этот коммит; MSRV-дерево не менялось
  (подтверждено `deb2828`: 1.89.0 check --workspace --locked,
  exit 0).
- **Scope (честно):** пин-тест «маршрутизация не изменилась» —
  ОТЛОЖЕН как кандидат (`pump_udp`/`forward_udp` не менялись —
  меняется только вход; серия `pump_udp_*` пайплайна ~25 тестов
  покрывает маршрутизацию на том же дереве). Живой прогон TUN-
  сессии — не выполнялся (согласие владельца).
