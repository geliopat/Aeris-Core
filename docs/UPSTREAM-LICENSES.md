# Upstream inventory and preliminary license audit

Checked repository metadata and reference commits on 2026-11-26. These are review baselines, not statements of compatibility or a license approval. No upstream source or binary is copied into this initialization.

| Source | Ref | GitHub license metadata | Purpose |
|---|---|---|---|
| [XTLS/Xray-core](https://github.com/XTLS/Xray-core) | main | MPL-2.0 | XHTTP, XUDP, REALITY, Vision |
| [pluralplay/FlClashX](https://github.com/pluralplay/FlClashX) | main | GPL-3.0 | Authoritative Mihomo assembly / UI reference |
| [MetaCubeX/mipstack](https://github.com/MetaCubeX/mipstack) | master | MPL-2.0 | RIPS comparison candidate at stage 9; assembly pin 9a80a07eaeb9404d5bf416288e989ba7f947c899 |
| [bol-van/zapret2](https://github.com/bol-van/zapret2) | master | unverified | DPI and Lua semantics |
| [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) | main | NOASSERTION | Strategy/list reference |
| [mqclass/zapret2-gui](https://github.com/mqclass/zapret2-gui) | main | MIT | Strategy catalog |
| [refraction-networking/utls](https://github.com/refraction-networking/utls) | master | BSD-3-Clause | TLS fingerprint reference |
| [rustls/rustls](https://github.com/rustls/rustls) | main | NOASSERTION | TLS implementation candidate |
| [WireGuard/wintun](https://github.com/WireGuard/wintun) | master | NOASSERTION | Driver |
| [basil00/WinDivert](https://github.com/basil00/WinDivert) | master | NOASSERTION | Driver |

FlClashX `core/go.mod` at `a9bbb66f6aec3e47359819c93976148a1d270e23` requires Mihomo v1.19.34 (resolved tag `0455d0d28c4526937380505153e65a843d8612e8`) and mipstack commit `9a80a07eaeb9404d5bf416288e989ba7f947c899`; it also replaces sing-tun with its local third-party tree. These pins are the initial assembly reference, not a separate vanilla Mihomo tracking policy. FlClashZ (GPL-3.0 metadata) is a UI/behavior reference; do not modify it.

Before adapting any code, data or driver, review the license texts at the specific revisions, notices, per-file exceptions, dependencies, compatibility, source-distribution and driver redistribution obligations. NOASSERTION and absent metadata mean unresolved, not permission. Project LICENSE and third-party notices remain pending this review. Do not publish distributable releases or copy upstream code/resources until resolved.

## License text follow-up (2026-11-26)

Read at the recorded revisions, not inferred from GitHub license metadata:

| Source | Text | Finding and packaging constraint |
|---|---|---|
| Zapret2 | [docs/LICENSE.txt](https://github.com/bol-van/zapret2/blob/93fbe9af8110107f44b70dba1ee956a0902f65b6/docs/LICENSE.txt) | MIT; preserve copyright and notice; check exceptions and bundled resources separately. |
| Flowseal | [LICENSE.txt](https://github.com/Flowseal/zapret-discord-youtube/blob/ffce9179b2b1f2aeb961f4d17274ada3b6d6bea5/LICENSE.txt) | MIT for covered work; explicitly distinguishes bol-van binaries and WinDivert licensing. Do not import bundled executables wholesale. |
| rustls | [LICENSE](https://github.com/rustls/rustls/blob/e11f98090bee85e6cb2ca03b11819fd145668795/LICENSE) | Apache-2.0 OR MIT OR ISC, subject to dependency/per-file review. |
| Wintun source | [COPYING](https://github.com/WireGuard/wintun/blob/ec0a6b98456fe1ba52567bb2add4bbf5f64315a1/COPYING) | GPL v2 text. Inspect per-file notices; distinguish source from official signed binaries. |
| Wintun official binaries | [prebuilt-binaries-license.txt](https://github.com/WireGuard/wintun/blob/ec0a6b98456fe1ba52567bb2add4bbf5f64315a1/prebuilt-binaries-license.txt) | Separate license permits distribution alongside software using the permitted API, with restrictions; review actual archive license, keep notices and use unmodified binaries via documented API. |
| WinDivert | [LICENSE](https://github.com/basil00/WinDivert/blob/4f311999b0d93b88f09450bb56ba9cc8cb028d9c/LICENSE) | LGPL v3 OR GPL v2; use separate dynamically loaded official signed binaries, review corresponding-source and notice obligations before distribution. |

Preliminary project-license candidate: GPL-3.0 for Aeris and Aeris-Core if compatible with all adapted source and chosen driver distribution terms. The client and core are separate works with a documented IPC boundary; no license assignment is made in this change. Resource repository requires per-artifact licenses (lists and geodata may differ). This is not a completed legal audit; review the exact source files and actual distributable binaries before publishing. No upstream code or drivers have been copied.

При достижении этапов 6 и 10 проверить лицензии конкретных ревизий официальных AmneziaWG и трёх эталонов DPI из [UPSTREAM.md](UPSTREAM.md) (этап 10 — ВЫПОЛНЕНО 28.12, см. раздел «Ревизии этапа 10» ниже). Для заимствований и распространяемых стратегий, Lua, списков и драйверных компонентов отдельно зафиксировать точное происхождение, разрешение на использование и распространение, обязательные уведомления и подтверждённую совместимость. Приведённые выше лицензии относятся к указанным ревизиям.

## Регистрация кандидатов D-26

У семи новых источников из [UPSTREAM](UPSTREAM.md#кандидаты-на-исследование) подтверждены исходные репозитории и ветки. Лицензии исходного текста и зависимостей, исключения по файлам, условия переноса и распространения и SHA для принятия остаются в статусе pending. Копии владельца не предоставляют дополнительных прав. До использования зафиксировать отдельный результат для конкретной ревизии по [DEPENDENCY-POLICY](DEPENDENCY-POLICY.md). Действующие лицензии и исторические проверки выше относятся к указанным ревизиям.

## PSL-артефакты данных (этап 8, п.3 срез D, 2026-12-24)

Бандлемые артефакты **данных** (не код) для eTLD+1-экстрактора
`aeris-routing::psl` — по артефактной регистрации [DEPENDENCY-POLICY](DEPENDENCY-POLICY.md) (решение [D-44](DECISIONS.md)):

| Артефакт | Source / ревизия | Лицензия | SHA-256 |
|---|---|---|---|
| `crates/aeris-routing/data/public_suffix_list.dat` | [publicsuffix/list](https://github.com/publicsuffix/list), `63cbc63d470d7b52c35266aa96c4c98c96ec499c` (2023-08-03) — ревизия, встроенная в x/net v0.35.0 (закреплённый базлайн) | MPL-2.0 (notice в заголовке файла; текст — `data/LICENSE`) | `4DD388D5006A37C0748F17E1088ECD05C821DA88EFF36963BCC36297D7DEA96E` |
| `crates/aeris-routing/data/rules.psl` | производный: канонические ASCII-правила (IDNA-конвертация тулингом x/net v0.35.0, процедура — `data/README.md`; сверка с x/net `table_test.go` — ноль расхождений) | MPL-2.0 (производная данных апстрима) | `BC027DD4A81AAA66F0131C2D319A395E3372EDC1EA6309A572BC0D9F6A9DAB06` |
| `crates/aeris-routing/data/LICENSE` | текст MPL-2.0, дословно | — | `66A3107D5AD6A058AAB753EAAC2047CCB2ED0E39465DD0FE5844DA3E300D5172` |

Рантайм-парсер потребляет только производный актив; алгоритм — чистая
комната (D-26/D-40), код апстрима не копируется. Производный актив
остаётся MPL-2.0; обязательства: сохранить уведомления, предоставить
исходную форму (репозиторий содержит и оригинал, и процедуру
переработки). Обновление списка — отдельное решение с повторной
скачкой/конверсией/сверкой и обновлением хэшей (процедура —
`data/README.md`).

## P3-C C.4 референс-ревизии (2026-12-25)

Срез C.4 (транспорт RIPS, крейты `aeris-rips` + `aeris-tun`, ветка
`p3c-tun`, коммиты `e4c0880`..`77c53c2`) — чистая комната (D-26/D-40)
по запиненным ниже ревизиям: код апстрима НЕ копировался —
диктовалась собственная реализация по семантике/RFC-поведению.
`#![forbid(unsafe_code)]` (D-35).

| Референс | Ревизия | Лицензия | Использование в C.4 |
|---|---|---|---|
| [MetaCubeX/mipstack](https://github.com/MetaCubeX/mipstack) | `9a80a07eaeb9404d5bf416288e989ba7f947c899` | MPL-2.0 | TCP/CC грамматика: машина состояний, приемлемость Table 6, динамика CC, TLP-грамматика, keepAlive |
| [XTLS/Xray-core](https://github.com/XTLS/Xray-core) | `cb0b20e` (v26.12.22) | MPL-2.0 | TCP-движок `proxy/tun/tcp_lightweight.go`: порядок конвейера input/acknowledge/receive, таймеры, close |
| [metacubex/sing-tun](https://github.com/metacubex/sing-tun) | `28b73db26483ea2360c2890c510d1737fc4bf5cc` (v0.4.30) | Apache-2.0 | Линейка C.3: границы транспорт-заголовков (грамматики C.4a) |
| [metacubex/gvisor](https://github.com/metacubex/gvisor) | `e2cbcd6e74001f78951025900d9b3fee1664d6c2` | Apache-2.0 | Лимиты буферов/очередей (1..20 КиБ), семантика SACK-скорборда |

Xray-находки приняты как РЕШЕНИЯ (журнал сверки «сравни с xray tun,
перенеси полезные решения» — указание владельца 25.12), не как
копия. Лицензии относятся к указанным ревизиям; перед любым
заимствованием/распространением — отдельная проверка конкретных
файлов и уведомлений по [DEPENDENCY-POLICY](DEPENDENCY-POLICY.md).

## Lua-фикстуры совместимости, этап 10, подсрез 10c (2026-12-27)

Эталонные скрипты `crates/aeris-dpi/tests/fixtures/zapret-lua/` —
артефакты совместимости (паттерн D-47): тест-инфраструктура, НЕ граф
продукта; в рантайм-дистрибутив не попадают. Per-artifact ревью по
[DEPENDENCY-POLICY](DEPENDENCY-POLICY.md) правило 7: лицензии MIT
на обеих закреплённых ревизиях (Zapret2 `docs/LICENSE.txt`, Flowseal
`LICENSE.txt` — см. таблицу выше), хэши закреплены ниже, поверхность
отсканирована (top-level исполняемый код — COMPAT-гейт, константы
битов, `math.randomseed` и в `blobs.lua` — цикл загрузки `.bin`
файлов с агрегацией неудач; остальное — определения функций).

| Фикстур | SHA-256 | Байт | Источник |
|---|---|---|---|
| `zapret-lib.lua` | `E5A0E83CA363F8DF8FF8E7460FA1DC5E3B4A930932BE1048593A9465FFFBD944` | 96738 | [bol-van/zapret2](https://github.com/bol-van/zapret2)@`b2be05b5b98` == Flowseal@`25e5ea9d7ac` |
| `zapret-antidpi.lua` | `89F7185D50F9313FD0678EE71EDFEE96B1D5A88925226067824EE0396F2D9BEE` | 55907 | оба апстрима == копия |
| `zapret-auto.lua` | `9C38C9544CEB8D0914BBF4EF2D47FFEE693C45F6D44017A2E533A972143425D6` | 23093 | zapret2@`b2be05b5b98` (в Flowseal@`25e5ea9d7ac` ОТСУТСТВУЕТ — 404) |
| `blobs.lua` | `86365D0896C20C97E04BCEF9E229B84162A5AA0206116B534D57FF2D6C952A0F` | 3368 | Flowseal@`25e5ea9d7ac` (в zapret2@`b2be05b5b98` ОТСУТСТВУЕТ — 404) |
| `wssize-retry.lua` | `E7741078EA28D4100C0CCF1C2E308A740CEB2C35494001A810179F8A27926200` | 3132 | Flowseal@`25e5ea9d7ac` (скрипт-компаньон стратегии `wssize_first_retry`) |

Исправление факта (сверка API 27.12): изначальное утверждение
«`blobs.lua` — 404 на обеих ревизиях» НЕВЕРНО — файл существует в
Flowseal@`25e5ea9d7ac` и закреплён как фикстура. Дистрибутивное
содержимое `.bin`-блобов (имена — из таблицы `blobs` фикстуры) в
репозитории НЕ помещается: контент в тестах синтетический (ресурсы
дистрибутива — семя слоя 12). Обновление фикстур — отдельное решение
с повторной скачкой/сверкой хэшей.

## WinDivert API-поверхность, этап 10, подсрез 10d (2026-12-27)

FFI-граница загрузки пакетов (`aeris-windivert`, решение владельца
R10-D2) пишется по закреплённой публичной API-поверхности
basil00/WinDivert — чистая комната (D-26/D-40): код апстрима в
репозиторий НЕ копируется; `windivert.h`/`windivert.def` используются
как источник истины объявлений и списка экспортов (30: 9 core +
21 helper). Реализация FFI — собственная; артефакты в репозиторий
НЕ помещаются: ревизия и хэши закреплены здесь.

Source / ревизия: [basil00/WinDivert](https://github.com/basil00/WinDivert)
@ `479a87fda91b815cc978d70f8f4b1acf5b999148` (пин [UPSTREAM](UPSTREAM.md);
побайтовая сверка с raw-файлами апстрима — 27.12).

| Артефакт (путь в ревизии) | Лицензия | SHA-256 | Байт |
|---|---|---|---|
| `include/windivert.h` | шапка файла: GNU LGPL «version 3 … or any later version» OR GNU GPL «version 2 … or any later version» | `5017A1768C1592FD664C0C2D3D2D30F81FAD4AB98D322B1914C6F0A33FCACDF9` | 20041 |
| `dll/windivert.def` | список экспортов того же двойного текста | `19360851454639E6F9CE3D8F526717BE9CF09C38197634FCEC5BF541B5920B89` | 896 |
| `LICENSE` | текст двойной лицензии: «WinDivert is dual-licensed under your choice of the GNU LGPL Version 3 or the GNU GPL Version 2» | `14A0CB5214D536E4FDAE6AA3F5696F981EEDA106CD026E9794BBA489EE79D628` | 61349 |

Лицензия и обязательства:

- Решение владельца R10-D2 (27.12) выбирает ветку **LGPL v3**.
  Базовое ревью (таблица выше, лицензионный текст по ревизии
  `4f311999`) — тот же двойной текст; текст по ревизии `479a87f`
  прочитан и зафиксирован хэшем.
- Официальные подписанные бинарники `WinDivert.dll` (+ драйвер
  `WinDivert64.sys`) загружаются в рантайме через документированный
  API и НЕ распространяются этим репозиторием; доставка — стадия 12
  (R10-D3). Ядро только грузит: restricted search (каталог приложения
  + System32, никогда cwd/PATH) + TOFU-пин SHA-256 (прецедент
  `aeris-wintun`, WINTUN-SEC-1).
- Obligations при распространении (corresponding source, уведомления)
  — предмет ревью перед релизом (стадия 12). Повторная пере-пинизация
  артефактов — отдельное решение с повторной скачкой/сверкой хэшей.

## Ревизии этапа 10 (DPI), сверка 2026-12-28

Фоллоу-ап строки выше («при достижении этапов 6 и 10 проверить
лицензии конкретных ревизий») — для этапа 10 ВЫПОЛНЕН. Три эталона
DPI по закреплённым пинам [UPSTREAM](UPSTREAM.md) /
`sources.json`; лицензионные тексты ПРОЧИТАНЫ на точных ревизиях
(28.12, GitHub API), не вывод из метаданных GitHub:

| Эталон | Ревизия | Текст лицензии на ревизии | Finding |
|---|---|---|---|
| [bol-van/zapret2](https://github.com/bol-van/zapret2) | `b2be05b5b98474181af719c6b1bffb2fabe987ae` | `docs/LICENSE.txt` — **MIT** (Copyright 2016-2026 bol-van) | метаданные GitHub «unverified» сняты прочтением текста на ревизии |
| [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) | `25e5ea9d7ac0938bbfbce8e13537cb15f14d227e` | `LICENSE.txt` — **MIT** (Copyright 2016-2026 bol-van + 2024-2026 Flowseal); текст явно различает лицензии бинарников bol-van и WinDivert (базовое ревью выше) | бандловые исполняемые файлы НЕ импортируются (запрет базового ревью соблюдён) |
| [mqclass/zapret2-gui](https://github.com/mqclass/zapret2-gui) | `78bc61e720d391601c4fa01f44a4c62ed3126e63` | `LICENSE` — **MIT** (Copyright 2026 zapret2-gui Contributors) | совпадает с метаданными GitHub |

Использование в этапе 10 — **чистая комната** (D-26/D-40): код
апстрима в репозиторий НЕ копировался; семантика эталонов
(`params.c`/`desync.c`/`conntrack.c`/`applist.c`/`nfqws.c` zapret2,
тиры стратегий Flowseal, `probes.rs`/watchdog-семантика
zapret2-gui) воспроизведена собственными реализациями по
наблюдению поведения (журнал этапа 10 — FACT-разведки по каждой
подъединице). Lua-фикстуры совместимости (артефакты НЕ продукта,
хэши закреплены) — раздел «Lua-фикстуры совместимости» выше;
FFI-граница WinDivert — раздел «WinDivert API-поверхность» выше
(LGPL v3, R10-D2).

Обязательства при распространении (сохранение уведомлений MIT,
условия WinDivert/LGPL v3 при доставке драйверов) — предмет
ревью перед релизом (стадия 12); бинарники драйверов этим
репозиторием не распространяются (R10-D3). Update-пинизация
ревизий — отдельное решение с повторной сверкой.

## Доставка драйверов (R10-D3) — Core-подготовка этапа 12 (30.12)

Решение владельца 29.12 (вариант (a), журнал стадии 4 п.9):
этап 12 — ТОЛЬКО Core-подготовка доставки; инсталлятор и
бундлинг DLL/SYS — этап 15 / GUI-репо (ROADMAP:21/:52).

### wintun.dll

- Официальный подписанный бинарник репозиторием НЕ
  распространяется; доставка — инсталлятором (этап 15).
- Ядро только грузит: restricted search (каталог приложения +
  System32; НИКОГДА cwd/PATH — анти-DLL-hijack) либо явный путь
  (`AERIS_WINTUN_DLL` — env-переопределение НЕ TOFU-пинится,
  WINTUN-SEC-1).
- `WintunDeleteDriver` забинден (`aeris-wintun::
  WintunLibrary::delete_driver`, срез дистрибуции 12-18): забота
  инсталлятора/деинсталлятора; DESTRUCTIVE — автоматических
  живых гейтов нет (ручная операция, типизированный отказ с
  Win32-кодом).

### WinDivert.dll + WinDivert64.sys

- Лицензия — LGPL v3 (решение владельца R10-D2); официальные
  подписанные бинарники репозиторием НЕ распространяются —
  доставка инсталлятором (R10-D3).
- Ядро только грузит: restricted search + TOFU-пин SHA-256
  (прецедент WINTUN-SEC-1; резолвер — территория композиции
  `core_root`, `resolve_windivert_library`).
- Obligations при распространении (corresponding source, уведомления
  LGPL v3) — ревью ПЕРЕД релизом (стадия 12, раздел выше).

### Message-ресурсы службы `AerisSvc`

- Артефакт: `tools/event_messages/aeris_svc.mc` (генератор
  `tools/gen_event_messages.py`; первичный источник —
  `aeris-service::eventlog::render`; compile-время защита от
  дрейфа ID — юнит-тест `message_resources_cover_every_event_id`).
- Сборка/регистрация (`EventMessageFile`) — `BUILDING.md` там же;
  бинарная message-DLL — артефакт инсталлятора (в репо
  бинарники не кладутся — DEPENDENCY-POLICY).
- Рантайм ключ провайдера НЕ создаёт (граница 12-3c-i).

## Вендоренный форк `third_party/blake3` (стадия 12, срез 12-49A, 31.12)

Трек P5 (VLESS encryption) вводит в репозиторий вендоренный форк
`third_party/blake3` — источник узла `blake3` переключён с реестра на
path-форк через workspace `[patch.crates-io]` (учёт рёбер и пинов —
DEPENDENCY-POLICY.md, секция 12-49A):

| Поле | Значение |
|---|---|
| Upstream | [BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3), реестровый крейт `blake3 v1.8.9` |
| База форка | копия реестрового крейта v1.8.9: все исходники, `c/`-реализация (asm/intrinsics), `benches/`, лицензионные файлы — побайстно идентичны реестру (сверено SHA-256), кроме аддитивного патча `src/lib.rs` (+21 строка) и `src/hazmat.rs`; упаковочные метаданные реестра и CI-артефакты репозитория не включены |
| Патч | АДДИТИВНЫЙ: byte-form derive-key API (`derive_key_from_bytes`, `hazmat::hash_derive_key_context_from_bytes`) — wire-формат VLESS-шифрования подаёт в derive-key контекст произвольные байты (IV, запечатанный тикет, публичные ключи), апстрим принимает только `&str`; логика апстрима не изменяется |
| Лицензия | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` (поле `license` форка сохранено из апстрима; тексты: `LICENSE_CC0` / `LICENSE_A2` / `LICENSE_A2LLVM` в дереве форка) |
| Allowlist | все три лицензии в `deny.toml`; `cargo deny check` (licenses) — exit 0 (гейты среза) |
| Консюмеры | `aeris-shadowsocks2022` (срез P1-C, узел в графе до форка) + `aeris-vless` (новый); поведение существующего консюмера не изменилось — полный тестовый набор workspace зелёный (гейты 12-49A) |
| Provenance кода | модуль `encryption` — чистая комната (D-26): семантика wire-формата наблюдена по эталонам Xray-core/mihomo и подтверждена байт-векторами Go-оракула (метакубовский fork blake3/mlkem + stdlib); исходный код апстрима в модуль НЕ переносится |

Obligations при распространении (сохранение лицензионных уведомлений
CC0/Apache-2.0/LLVM-exception вендоренного дерева) — предмет релизного
ревью (стадия 12); пере-пинизация на новые версии апстрима — отдельное
решение с повторной сверкой патча.
