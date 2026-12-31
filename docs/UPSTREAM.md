# Эталоны / Upstream references

Baseline обновлён 2026-12-21 до текущего HEAD отслеживаемых ревизий по разрешению владельца (D-29). Машиночитаемый источник для мониторинга — [upstream/sources.json](../upstream/sources.json). Лицензии — [UPSTREAM-LICENSES.md](UPSTREAM-LICENSES.md). Для смены утверждённого baseline требуются ревью, тесты и действующее разрешение владельца.

| Репозиторий | Ревизия | Интервал |
|---|---|---|
| [Xray-core](https://github.com/XTLS/Xray-core/tree/d936ae393a2b78265accd568de1bb136fc369bb4) | d936ae393a2b78265accd568de1bb136fc369bb4 | 6h |
| [FlClashX](https://github.com/pluralplay/FlClashX/tree/64d0ef0b758f6b466478cd9b38611c569b483133) | 64d0ef0b758f6b466478cd9b38611c569b483133 | 24h |
| [MIPS](https://github.com/MetaCubeX/mipstack/tree/9a80a07eaeb9404d5bf416288e989ba7f947c899) | 9a80a07eaeb9404d5bf416288e989ba7f947c899 | 24h |
| [Zapret2](https://github.com/bol-van/zapret2/tree/b2be05b5b98474181af719c6b1bffb2fabe987ae) | b2be05b5b98474181af719c6b1bffb2fabe987ae | 6h |
| [Flowseal](https://github.com/Flowseal/zapret-discord-youtube/tree/25e5ea9d7ac0938bbfbce8e13537cb15f14d227e) | 25e5ea9d7ac0938bbfbce8e13537cb15f14d227e | 6h |
| [zapret2-gui](https://github.com/mqclass/zapret2-gui/tree/78bc61e720d391601c4fa01f44a4c62ed3126e63) | 78bc61e720d391601c4fa01f44a4c62ed3126e63 | 24h |
| [uTLS](https://github.com/refraction-networking/utls/tree/360383f893fbe954ff12a701b87295406abbc156) | 360383f893fbe954ff12a701b87295406abbc156 | 24h |
| [rustls](https://github.com/rustls/rustls/tree/b99155a4332a0fe7da78661da8b1c1a18d4130bb) | b99155a4332a0fe7da78661da8b1c1a18d4130bb (мониторинг); сборка — форк v/0.23.49, см. ниже | 24h |
| [Wintun](https://github.com/WireGuard/wintun/tree/ec0a6b98456fe1ba52567bb2add4bbf5f64315a1) | ec0a6b98456fe1ba52567bb2add4bbf5f64315a1 | 24h |
| [WinDivert](https://github.com/basil00/WinDivert/tree/479a87fda91b815cc978d70f8f4b1acf5b999148) | 479a87fda91b815cc978d70f8f4b1acf5b999148 | 24h |

Mihomo v1.19.35, resolved commit af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0, sing-tun v0.4.30 (upstream; в baseline-сборке использовался локальный replace на ./third_party/sing-tun), MIPS pin и референсы ML-KEM/uTLS metacubex/mlkem v0.1.0 и metacubex/utls v1.9.0-alpha.1 — проверять через [FlClashX/core/go.mod](https://github.com/pluralplay/FlClashX/blob/64d0ef0b758f6b466478cd9b38611c569b483133/core/go.mod). Не заменять эталон сборки на vanilla Mihomo. Точный текущий commit каждого транзитивного модуля проверять по исходному go.mod/go.sum/replace.

### Форк h2 (D-35, разрешение владельца 2026-12-22)

Локальный форк `h2 0.4.21` (тег `v0.4.21`, коммит `d1a9b403a6fc180c47e720274ad8f819d5187716`, лицензия MIT — в allowlist) в `third_party/h2`, через `[patch.crates-io]`. Поверхность патча — байты HEADERS-кадра (аналогично дисциплине форка rustls):

- апстрим только **парсит** PRIORITY-флаг, не умеет отправлять; патч добавляет `Headers::set_priority(StreamDependency)` + `HeadersFlag::set_priority()` и эмиссию 5-байтного поля (exclusive-бит + dependency id BE32 + weight) сразу после головы кадра, через существующий шов `EncodingHeaderBlock::encode` (замыкание `f` после `head.encode`);
- клиентский путь читает `StreamDependency` из расширений `http::Request` (`convert_send_message`); реэкспорт `h2::StreamDependency` + конструктор `root_exclusive(weight)` (избегает коллизии `frame::StreamId` / `share::StreamId`);
- ограничение задокументировано: несовместимо с PADDED-кадрами (клиентский путь h2 не паддит); `debug_assert` в `set_priority`.

Значения пресета — из чистого захвата реального запроса Edge (h2c+TLS зонд, `https://127.0.0.1`): HEADERS sid=1, flags 0x25 (PRIORITY|END_HEADERS|END_STREAM), **dep=0 (root), exclusive=true, weight=255**. Применение: `build_h2_request` в `aeris-xhttp-transport` (прод-путь XHTTP Chromium h2).

Доказательства: байт-векторный тест `test_headers_priority_field_encoding` (форк, точные байты 0x80/0x00/0x00/0x00/0xFF + контроль длины кадра); полный набор тестов форка 449+40 PASS; интероп-харнесс 10/10 PASS против Xray `d936ae3`.

`chromiumHold` — решение владельца 2026-12-23 («максимальная скрытность, сам реши»), закрыто по данным захвата: Edge прислал SETTINGS InitialWindowSize 6 MiB + **один** WINDOW_UPDATE sid=0 с инкрементом 15663105 (= 15728640 − 65535, т.е. поднятие коннект-окна до ровно 15 MiB) и **ноль** стримовых обновлений для тела 64 KiB. `chromium_h2_builder` уже выставляет `initial_connection_window_size(15 MiB)` → h2 через `set_target_window_size` (`client.rs`) эмитит ровно этот одиночный апдейт — поведение на проводе идентично. Стрим-уровень: кривая «hold half, refund excess» из эталона для тел > 6 MiB не захвачена (у Edge не было повода), выдумывать кривую без доказательств = отклониться от Chromium, а не приблизиться (D-26) — оставлен документированным разрывом без форка.

### Форк rustls (D-33 поправка, D-35)

Локальный форк `rustls 0.23.49` (тег `v/0.23.49`, коммит `b2228364e2f5165f81be82d9d1e8f871a22cf190`) в `third_party/rustls`, подключён через `[patch.crates-io]` в корневом `Cargo.toml`. Лицензия апстрима `Apache-2.0 OR ISC OR MIT` — все три в allowlist `deny.toml`.

Повышение владельца (D-33 поправка, 2026-12-22): единый переход на `torajs-tls` отклонён; `rustls` остаётся общим аудированным стеком, `torajs-tls` — точечный REALITY-хук. Разрешённая поверхность форка — байты `ClientHello`:

- `ClientConfig::browser_extension_order` (публичное поле): жёсткий порядок экстензий order-insensitive части CH вместо рандомизации `order_seed`. Точка шва: `src/client/hs.rs` → `ClientExtensions::forced_extension_order` → `order_insensitive_extensions_in_random_order` (`src/msgs/handshake.rs`).
- Порядок шифров: без форка — `CryptoProvider::cipher_suites` пересортировывается в `aeris-tls::apply_chromium_cipher_order` до сборки конфига.
- `ExtensionType` реэкспортирован на уровне крейта (`src/lib.rs`).

Пресеты: `aeris-tls::CHROMIUM_EXTENSION_ORDER` / `CHROMIUM_CIPHER_ORDER` — из локального захвата реального ClientHello Edge (чистая комната, наблюдение байтов на проводе, 2026-12-22). GREASE-расширения и GREASE-набор не представимы в типизированном API — документированный разрыв до raw-bytes среза.

Доказательства: юнит-тест патча `forced_extension_order_is_respected` (форк), тесты пресета в `aeris-tls`, полный набор тестов форка (259 PASS), интероп-харнесс 10/10 PASS против Xray `d936ae3` с браузерным CH на проводе.

Тестовые фикстуры форка (`third_party/test-ca`, `third_party/rustls-provider-test`, `fuzz/corpus` внутри форка) скопированы из апстрим-тега без изменений — требуются `include_bytes!` апстрим-тестов.

## Кандидаты на исследование

Сборка Mihomo из FlClashX остаётся обязательным эталоном поддерживаемого YAML и сетевого поведения. Оригинальный Xray определяет совместимость VLESS, REALITY, Vision, XHTTP и XUDP. Дополнительные источники работают в пределах своих ролей. Проверенные внутренние решения разрешено адаптировать по [D-26](DECISIONS.md#d-26--выбор-реализаций).

| Оригинальный репозиторий | Ветка | Копия владельца | Роль при достижении этапа |
|---|---|---|---|
| [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) | `main` | — | Дополнительный источник исправлений, форматов, алгоритмов и реализаций на этапах 2–9 |
| [chen08209/Clash.Meta](https://github.com/chen08209/Clash.Meta) | `FlClash` | [geliopat/Clash.Meta](https://github.com/geliopat/Clash.Meta) | Модификации ядра для FlClash на этапах 2–9 |
| [Vialibrex/FlClash](https://github.com/Vialibrex/FlClash) | `main` | [geliopat/FlClash](https://github.com/geliopat/FlClash) | Go-обвязка, клиентская и Windows-интеграция, этапы 12–15 и сопряжённые сетевые механизмы |
| [ibigbug/clash-rs](https://github.com/ibigbug/clash-rs) | `master` | [geliopat/clash-rs](https://github.com/geliopat/clash-rs) | Rust-архитектура, конфигурация, транспорт, протоколы, DNS, маршруты и TUN на этапах 2–9 |
| [YuanDevTeam/Vole](https://github.com/YuanDevTeam/Vole) | `main` | [geliopat/Vole](https://github.com/geliopat/Vole) | Встраивание, транспорт, протоколы, DNS, стеки и оптимизации на этапах 3–7 и 9 |
| [meow-rs/meow-rs](https://github.com/meow-rs/meow-rs) | `main` | [geliopat/meow-rs](https://github.com/geliopat/meow-rs) | Конфигурация, сетевые механизмы, маршрутизация и сравнение стеков на этапах 2–9 |
| [cfal/shoes](https://github.com/cfal/shoes) | `master` | [geliopat/shoes](https://github.com/geliopat/shoes) | Транспорт и протокольные реализации на этапах 3–6, применимые компоненты стека на этапе 9 |

Перед сравнением на профильном этапе подтвердить связь с upstream, отслеживаемую ветку, точную ревизию, исходники нужного компонента, лицензии, зависимости и тесты. Один проект может служить источником архитектуры, алгоритмов, исправлений, оптимизаций, диагностики, тестов или ресурсов. Отдельно фиксировать роль протокольного или функционального эталона, кандидата на портирование, Rust-зависимость либо эксперимент. Чистые ветки зеркал сохранять. Дополнительные подходящие проекты разрешено искать по тем же критериям.

### Модифицированный FlClash

Для релиза FlClash брать SHA ядра из фактического Git-подмодуля. `FlClash` и `main` у Clash.Meta обозначают разные ветки. По профильным этапам сравнивать точные ревизии официального Mihomo, сборки FlClashX, модифицированного FlClash и его Go-обвязки с текущим Aeris и альтернативными Rust-реализациями. Изучать полный релевантный diff, историю, зависимости, тесты и наблюдаемое поведение. Проверять парсинг YAML и конкурентное применение профилей, providers/GeoData, DNS-события и кэш, время и причины завершения соединений, симуляцию маршрутов и цепочки, селекторы/health checks, очереди и IPC, TUN/прокси/маршруты Windows и восстановление после сна. Приоритет у проверенного решения, соответствующего контракту Aeris.

### RIPS на этапе 9

В сравнении участвуют MIPS, сетевые механизмы Mihomo и FlClash, clash-rs, Vole, meow-rs, применимые компоненты shoes, smoltcp и другие подходящие нативные стеки. Допускается исследование архитектурных идей gVisor при разработке самостоятельного Rust-компонента. Сравнивать обработку TCP/UDP/ICMP, IPv4/IPv6, таймеры, очереди, память, congestion control, lifecycle и интеграцию с Windows. За кандидатом закрепляются доказательства и точный SHA после профильных проверок.

## DPI и AmneziaWG

На этапе 10 проверить текущие ревизии всех трёх проектов в утверждённом порядке.

1. [Flowseal на Zapret2](https://github.com/Flowseal/zapret-discord-youtube) — основной технический, архитектурный и функциональный эталон после завершения перехода.
2. [Оригинальный Zapret2](https://github.com/bol-van/zapret2) — семантика механизмов и пакетов, параметры движка и Lua API.
3. [Zapret2-gui](https://github.com/mqclass/zapret2-gui) — совместимые стратегии, функции, автоматизация и проектные решения. Доступна [копия владельца](https://github.com/geliopat/zapret2-gui).

По уточнению владельца, переход Flowseal на winws2 начался 2026-11-26. Если на этапе 10 он ещё не завершён, зафиксировать фактическое состояние без присвоения статуса полноценного эталона. Архитектура использует только семантику Zapret2. Ревизии выше в таблице относятся к исходному мониторингу. Ревизии реализации будут выбраны по проверкам на этапе 10.

На этапе 6 сверить обычный WireGuard с [официальной спецификацией и реализациями WireGuard](https://www.wireguard.com/protocol/). Определить актуальные и предыдущие официальные варианты клиентского AmneziaWG, сверить их параметры и провести межоперационные проверки. Эталоны: [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go), [amneziawg-tools](https://github.com/amnezia-vpn/amneziawg-tools), [amneziawg-windows](https://github.com/amnezia-vpn/amneziawg-windows), [amneziawg-linux-kernel-module](https://github.com/amnezia-vpn/amneziawg-linux-kernel-module) и [amnezia-client](https://github.com/amnezia-vpn/amnezia-client). Официальные исходники определяют протокол независимо от охвата Mihomo. Ревизии реализации выбираются и фиксируются на этапе 6. **Зафиксировано 23.12 (этап 6):** `amneziawg-go` = `1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11` (MIT, clean-room эталон обфускации); boringtun = `051c9d47dc9c5cb36e461b7d36dcd673820dc98b` (BSD-3, рантайм-ядро WG).

Текущее обновление требований не открывает исследование этих исходников или обновление upstream. Для переноса функций, публикации ресурсов и обновлений применяются проверки лицензий, безопасности и совместимости.

## UI и заголовки

Только чтение: [geliopat/FlClashZ, fix/zapret2-stability](https://github.com/geliopat/FlClashZ/tree/b279c9a7e6f37643ac23214ae180fb58ae41999d) (HEAD проверен при передаче, не означает что все файлы повторно прочитаны именно на этом SHA). Ранее изученные пути: lib/views/proxies/{list,tab,group_tabs,card,common,setting,proxies}.dart; lib/views/dashboard/provider_mode.dart и dashboard/widgets; lib/models/provider_headers.dart; lib/providers/zapret_diagnostics.dart. Найти актуальные пути при изменении структуры. FlClashZ — визуальный/функциональный эталон страниц, но поздние макеты Aeris приоритетнее. Не изменять FlClashZ.

Remnawave: точную ревизию API/формата HWID и response rules закрепить при реализации подписок по реальным документации и тестовым fixtures. Не переносить личные URL, токены, IP и реальные ключи в публичные fixtures.

## Правила обновления

XHTTP и DPI сохраняют шестичасовой приоритет. Новые кандидаты наблюдаются существующим monitor workflow каждые 24 часа. Исходные интервалы и закреплённые ревизии сохранены. Отчёт отдельно показывает наблюдаемый HEAD, исследованный SHA и baseline или утверждённый SHA реализации. Для регистрации достаточно проверенной ветки. Начальные SHA новых веток записаны по Git refs от 2026-11-28 в `observed_sha`, без переноса в `researched_sha` или `approved_implementation_sha`. Каждый текущий HEAD остаётся в отчёте запуска. Метаданные заголовков коммитов дают направления анализа, а доказанное изменение функций, безопасности, протокола, совместимости, Windows, производительности, архитектуры или зависимостей требует профильного ревью. При переносе фиксировать diff, лицензию, происхождение, совместимость и тесты. Перед сменой baseline получить разрешение владельца; постоянное разрешение на плановое обновление до текущего HEAD зафиксировано в [D-29](DECISIONS.md#d-29--непрерывное-обновление-upstream-baseline) (2026-12-21). Nightly возможен после действующих проверок. Не сливать автоматически чужой код или считать Rust-порт идентичным без тестов. Подписанные ресурсы допускают отдельное автоматическое обновление после проверки совместимости и прав распространения.

## Журнал обновлений baseline

### D-29-коррекция: ветка mihomo (2026-12-23)

Обнаружено при разборе конфига владельца: `MetaCubeX/mihomo` на GitHub — ветка `main` с 2025-02 посторонний Python-проект (`008b91b`), прежние проверки «mihomo без дельт» шли по ней тривиально. **Живое ядро Go — ветка `Meta`** (`af0c8cd6`, 2026-12-11, GPL-3.0; совпадает с историей интеграции `v1.19.35` локального форка FlClashZ). `sources.json`: ref переведён на `Meta`, baseline закреплён, ловушка задокументирована в purpose. Мониторинг FlClashX (`64d0ef0`, 24 ч) как функционального эталона не меняется.

### Xray-core `d936ae3` → `cb0b20e` (2026-12-23, D-29)

Плановое обновление до текущего HEAD по постоянному разрешению D-29 (после среза h3-стримов `50687d0`). Дельта: 1 коммит — **`cb0b20e`** (тег `v26.12.22`), единственный файл `common/version/version.go` (+2/−2): строка версии. **Wire-формат и логика не затронуты — реинтероп не требовался**; харнесс-профиль на новом бинаре — полный прогон 10/10 exit 0 (см. запись `a951613` в STATUS).

### Захват кривой возвратов окон (D-35 `chromiumHold`, 2026-12-23)

Закрытие остаточного разрыва D-35 доказательством, а не выдумкой (D-26). Стенд: локальный TLS+h2-сервер (x/net/http2, валидный HPACK — снимает прежний блок «Edge не потребляет тело без валидного HPACK»), тело 16 MiB (выше стримового окна 6 MiB и порога коннект-окна), headless Edge, логгер кадров на проводе.

**Результат (полная загрузка 16 MiB на conn#2)**: SETTINGS клиента id=4 val=6291456 (стрим-окно 6 MiB), id=1 65536, id=6 262144; WU sid=0 inc=15663105 (коннект-окно → 15 MiB, идентично захвату 2026-12-22); стримовые WU: **3145854 / 3153803 / 3153911 / 3153911**; коннектный возврат: **7864437**.

**Интерпретация**: каждый стримовый инкремент = 6291456/2 (3145728) + ε (126/8075/8183, все < 16384 = размер кадра — фрейм-гранулярность), коннектный = 15728640/2 + 117. Это **точное поведение дефолтной политики h2-крейта** (`flow_control.rs`: `UNCLAIMED_NUMERATOR/DENOMINATOR = 1/2` — обновление при потреблении 50% окна, возврат всего невозвращённого). Модель `chromiumHold` Xray (`window/2 − window/64`, «вернуть излишек сверх hold») **не подтвердилась**: при ней инкременты были бы ≈3194880 с произвольным ε, наблюдаемо ≈3145728+ε<16384. `chromiumHold` в Xray — собственная прокси-тюнинг-эмуляция («A bit less than half gives two updates per round trip» — комментарий самого Xray), не поведение Edge на проводе. **Вывод: наш Chromium h2-путь wire-идентичен Edge на обоих уровнях окон — разрыв закрыт, форк не требуется.** Захват: `C:\Users\gelio\AppData\Local\Temp\opencode\holdcapture\` ( стенд + логи capture3–8).

### Xray-core `9729c7b` → `d936ae3` (2026-12-22, D-29)

Плановое обновление до текущего HEAD по постоянному разрешению D-29 (перед срезом браузерной маскировки D-35). Дельта: 2 коммита:

- **`3f47266`** — XTLS Vision: отслеживание границ TLS-записей между записями (#7452; `proxy/proxy.go`). Серверная внутренность: `VisionWriter` теперь заканчивает пэддинг на последней границе записи в текущем write и отправляет остаток после переключения; поле `recordRemaining`/`recordType`. **Wire-формат блоков Vision не изменён** (кодирование заголовка/пэддинга прежнее) — клиент Aeris не зависит от границ серверных записей; **реинтероп на пересобранном бинаре `d936ae3` — PASS 2026-12-22**: харнесс 10/10 профилей exit 0 (баннер бинаря подтвердил ревизию `d936ae3`), включая профиль `vision`.
- **`d936ae3`** — Finalmask: TURN (UDP-only) (#7532). Finalmask — не утверждённый протокол этапа 5; вне скоупа.

Лицензия Xray-core — MPL-2.0 (без изменений). Код эталона не переносится (чистая комната, D-29).

### Xray-core `f964526` → `9729c7b` (2026-12-22, D-29 + находка D-34)

Плановое обновление до текущего HEAD по постоянному разрешению D-29 (перед подпунктом REALITY-срез в `aeris-connect`). Дельта: 5 коммитов, 30 файлов:

- **`0d9a2f5`** — http2: имитация Chromium по умолчанию для почти всех h2-клиентов Xray (#7674; новый `common/http2/chromium.go` + `transport.go`/`alpn.go`/`httpcommon`). Клиентский h2-фингерпринт: порядок SETTINGS (header table 64 KiB, stream window 6 MiB, conn window 15 MiB), приоритет HEADERS `u=1`, возврат половины окна, max header list 256 KiB. **Находка D-34, напрямую к подпункту «uTLS-фингерпринт»**: XHTTP-диалер Xray (`splithttp/dialer.go`) теперь всегда ставит `Browser: http2.Chromium`; h2-клиент Aeris (reqwest/h2) этой имитации пока не делает — зафиксировать для подпункта фингерпринтов.
- **`d92b9ef`** — Browser headers: следование двухнедельным релизам Chrome/Firefox, фикс UA Edge (#7725; `common/utils/browser.go` + DoH/geodata-загрузки). Данные браузерных заголовков — находка D-34 для подпункта фингерпринтов.
- **`a9f182b`** — ListenSystemUDP: пропуск слишком больших датаграмм на Windows (#7721; `transport/internet/system_listener.go`). Серверный Windows-UDP-листенер — зона этапа 7+ (TUN), не PROTO-01.
- **`0e7cdd0`** — header-custom finalmask: дроп непомещающихся UDP-пакетов, не возвращать больше прочитанного (#7723; `transport/internet/finalmask/header/custom/udp.go`). Зона DPI — этап 10.
- **`9729c7b`** — mKCP: пропуск пустых сегментов данных против паники (#7727; `transport/internet/kcp/receiving.go`). mKCP — не утверждённый протокол.
- **`transport/internet/reality/reality.go`** (+2/-1): только клиентская сторона (`Browser: http2.Chromium` для h2-транспорта `UClient`) — REALITY-семантика на проводе не изменилась, интероп-векторы baseline `f964526` остаются валидными.

Серверный wire-формат VLESS/XHTTP/XUDP/REALITY в дельте не затронут — интероп-тесты против бинаря `f964526` остаются валидными, пересборка не срочная. **Реинтероп на новом baseline — PASS 2026-12-22**: `tools/run-xray-interop.ps1` пересобрал сервер из `9729c7b` (баннер бинаря подтвердил ревизию: `Xray 26.11.9 ... 9729c7b`), все 7 профилей зелёные (`vless=0 xhttp=0 h3=0 udp=0 stream=0 connect=0 connectXhttp=0`, harness exit 0) — дельта не ввела регрессий на проводе. Лицензия Xray-core — MPL-2.0 (без изменений). Код эталона не переносится (чистая комната, D-29); находки `0d9a2f5`/`d92b9ef` — в план подпункта uTLS-фингерпринт (D-34).

### Xray-core `900fb48` → `f964526` (2026-12-22, D-29)

Плановое обновление до текущего HEAD по постоянному разрешению D-29 (перед подпунктом 5.3 — REALITY/uTLS этапа 5). Дельта: 3 коммита, 5 файлов:

- **`f964526`** — XDNS finalmask: закрытие h2-соединения DoH-резолвера вместе с резолвером (#7717; `transport/internet/finalmask/xdns/resolver_doh.go`). Транспортный фикс; не зона PROTO-01.
- **`765ab5aa`** — MASQUE outbound: повтор при транзитных ошибках диала в `Client.establish()` (#7705; `proxy/masque/client.go + client_test.go`). MASQUE — не утверждённый протокол этапа 5.
- **`0a6b25fb`** — TUN inbound: дроп пакетов в multicast и limited broadcast (#7618; `proxy/tun/stack.go + stack_test.go`). TUN — этап 7+.

Файлы `transport/internet/splithttp/` (XHTTP), `proxy/vless/`, `transport/internet/reality/` в дельте отсутствуют — wire-формат XHTTP, VLESS-семантика и interop-векторы не затрагиваются. REALITY-исследование (следующий подпункт) начинается на этом baseline.

Лицензия Xray-core — MPL-2.0 (без изменений). Код эталона не переносится (чистая комната, D-29).

### Xray-core `7f6bd90` → `900fb48` (2026-12-21, D-29)

Плановое обновление до текущего HEAD по постоянному разрешению D-29 (перед подпунктом 5.3 — ядро `aeris-xhttp`, wire-формат XHTTP этапа 5). Дельта: 1 коммит, 1 файл:

- **`900fb48`** — Shadowsocks: фикс паники на превышающем размер UDP-пакете (#7600; `proxy/shadowsocks/config.go` +3/-0). Протокол Shadowsocks не входит в утверждённый набор PROTO-01 (VLESS/Vision/XHTTP/XUDP); файлы `transport/internet/splithttp/` (XHTTP) в дельте отсутствуют — wire-формат XHTTP и interop-векторы не затрагиваются.

Лицензия Xray-core — MPL-2.0 (без изменений). Код эталона не переносится (чистая комната, D-29).

### Xray-core `0176bef` → `7f6bd90` (2026-12-21, D-29)

Плановое обновление до текущего HEAD по постоянному разрешению D-29 (перед подпунктом 5.1b — конфиг-схема протокольных полей этапа 5). Дельта: 3 коммита (`0176bef..7f6bd90`), 6 файлов:

- **`d19d06f`** — VLESS Encryption: клиент проверяет истечение 0-RTT ticket по wall clock (#7692; `proxy/vless/encryption/{client.go +5/-2, common.go +1/-1}`). Зона PROTO-01 (VLESS), но **wire-формат VLESS header не затронут**: изменения ограничены encryption-слоем (0-RTT early data), не `proxy/vless/encoding/` — cross-validation-векторы PR #23 (побайтовое совпадение с `encoding.EncodeRequestHeader` на `0176bef`) остаются в силе. Сама функция «VLESS Encryption» (0-RTT) в утверждённый набор протоколов не входит (SPECIFICATION: VLESS/Vision/XHTTP/XUDP) — зафиксирована как наблюдение; ~~scope не расширяется~~. **Пометка (M-10, 31.12):** решение владельца 31.12 изменило формулировку для паритет-набора — VLESS Encryption РЕАЛИЗОВ (P5, трек закрыт 12-49A/B/C, коммит `5b5d877`, `aeris-connect/src/lib.rs:1089-1107`); `tls:false` → Unsupported (12-49C) — задокументированное отклонение; Plaintext+encryption — кандидат P-queue (решение владельца).
- **`51b8d5f`** — XDNS finalmask: honor read deadlines to unblock QUIC shutdown (#7665; `transport/internet/finalmask/xdns/{client.go, deadline.go (новый), server.go}`). Транспортный фикс; не ключевая зона PROTO-01.
- **`7f6bd90`** — UDP inboundWorker: `udpSessionPipeBufferSize`поднят до 64 KiB (#7676; `app/proxyman/inbound/udp.go`). Серверная тюнинговая правка; клиентская семантика не затрагивается.

Лицензия Xray-core — MPL-2.0 (без изменений). Код эталона не переносится (чистая комната, D-29); дельта зафиксирована как направление анализа для PROTO-01.

### Xray-core `fccb346` → `0176bef` (2026-12-21, D-29)

Плановое обновление до текущего HEAD по постоянному разрешению D-29 (-before начала этапа 5 / PROTO-01). Дельта: 3 коммита (`fccb346..0176bef`, diverged +3/-1), 37 файлов. Затронуты зоны, прямо относящиеся к PROTO-01:

- **`881d5ab`** — uTLS/REALITY: отключён `DynamicRecordSizing`; применён Chrome 30s handshake timeout; всегда suppress CloseNotify для uTLS. Изменены `transport/internet/reality/{reality.go (+13/-19), config.go (+3/-2)}`. Влияет на поведение REALITY-handshake, которое будет исследоваться в рамках PROTO-01.
- **`58d5fcd`** — XHTTP/2 client: переход на кастомную библиотеку `common/http2` (новый vendored http2, ~10k строк: `frame.go`, `transport.go`, `httpcommon/`, `httpsfv/` и др.); поддержка `h2Params` и ALPN negotiation. Изменены `transport/internet/splithttp/{client.go, config.go, dialer.go, hub.go}`. Signifиканное изменение XHTTP-транспорта — зона PROTO-01 (XHTTP 4 режима).
- **`0176bef`** — TUN inbound: опциональный per-handler flow admission hook (`proxy/tun/handler.go`). Не прямая зона PROTO-01 (TUN — этап 7+), зафиксирована для полноты дельты.

Прочие файлы дельты: `app/dns/nameserver_doh.go`, `app/geodata/download.go`, `main/commands/all/tls/ping.go`, `transport/internet/grpc/dial.go`, `transport/internet/tls/{ech.go, tls.go}` — не затрагивают VLESS/REALITY/XHTTP-семантику существенно. Лицензия Xray-core — MPL-2.0 (как и ранее); новый vendored `common/http2` наследует MPL-2.0 + Apache/PATENTS (проверено по добавленным `LICENSE`/`PATENTS`). Код эталона не переносится (чистая комната, D-29); дельта зафиксирована как направление анализа для PROTO-01.
