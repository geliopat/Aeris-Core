# Aeris Core — конфигурация

Проект контракта. Mihomo YAML — основа, но параметры новых модулей требуют формального schema и проверки реализации. Не считать приведённые примеры готовой рабочей конфигурацией. Имена расширений, не закреплённые явно, согласовать на этапе реализации.

## 1. Форматы и применение

- Mihomo YAML из сборки FlClashX и поддерживаемый Clash YAML; собственные расширения Aeris. Remnawave использует отдельный адаптированный шаблон и правило ответа. URI/QR для поддерживаемых ссылок. Не конвертировать полные конфиги Xray/sing-box.
- Исходный YAML подписки read-only. Нет произвольного override, редактирования оригинала или Lua-скриптов для замены параметров подписки. `nooverride` отсутствует. Пользовательские правила — отдельная структура, сохраняемая при обновлении.
- Приоритет: пользовательские правила в их порядке → правила провайдера в исходном порядке → завершающий MATCH провайдера (если он присутствует и расположен корректно). Не переставлять исходные правила молча; предупреждать о недостижимых правилах. Первое совпадение. Пользовательские правила могут быть отключены.
- Runtime-выбор прокси, состояния компонентов и разрешённые настройки GUI не являются редактированием YAML. Локальные самостоятельные конфиги для CLI поддерживаются.
- Парсинг, проверка типов, ссылок, циклов, совместимости и безопасности до активации; ошибки не игнорировать. Неподдерживаемый параметр не объявлять работающим. Атомарная активация, rollback, сохранить активные соединения там, где безопасно. Подписки: история, просмотр, обновление, откат, сохранение выбора.

## 2. Совместимый синтаксис

Базовые разделы: `proxies`, `proxy-groups`, `proxy-providers`, `rules`, `rule-providers`, `dns`, `hosts`, `tun`, `sniffer`, `mode`, `external-controller`, `external-ui`, `listeners`, `allow-lan`, `bind-address`, `lan-allowed-ips`, `lan-disallowed-ips`, `global-ua`, `find-process-mode`, `profile`, `kill-switch`, `geodata-mode`, `geo-auto-update`, `geox-url`, `ipv6`, `log-level`, параметры локальных портов и secret при поддержке. SMUX и ASN/sub-rules — в утверждённом подмножестве. Не подразумевать автоматически поддержку каждого ключа всех версий Mihomo; проверять по COMPATIBILITY.

Иллюстрация базового синтаксиса и утверждённого имени стека (не полный production-конфиг):

```yaml
mode: rule
ipv6: true
tun:
  enable: true
  stack: rips
  auto-route: true
  strict-route: true
  dns-hijack:
    - any:53
    - tcp://any:53
dns:
  enable: true
  enhanced-mode: fake-ip
  respect-rules: true
  nameserver:
    - https://resolver.example/dns-query
proxy-groups:
  - name: Example
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,Example
```

Пример использует зарезервированный домен `.example`, не действующий резолвер. Политики Aeris-расширений, IPv6 и DNS должны пройти тесты; значения по умолчанию не угадывать по этому примеру.

## 3. Протоколы

VLESS с REALITY, Vision, XHTTP, XUDP; VMess, Trojan, SS/2022, Hysteria2, TUIC, AnyTLS, WireGuard и актуальные и предыдущие официальные версии AmneziaWG, SOCKS5, HTTP/HTTPS, NaiveProxy (HTTP/2 и HTTP/3 по возможностям эталона). Формат `network`, `tls`, `reality-opts`, `client-fingerprint`, `flow`, `xhttp-opts`, `dialer-proxy` проверен по реальному эталону: Mihomo v1.19.35 (`af0c8cd6`, клиентский YAML сборки FlClashX) и Xray-core (`7f6bd90`, серверный протокол). XHTTP modes auto/packet-up/stream-up/stream-one, XMUX, separate download settings и пути — не вводить несовместимый формат без документации миграции. Неподдерживаемые протоколы перечислены в SPECIFICATION.

Утверждённая схема протокольных полей `proxies[]` (значения и defaults по эталону):

| Поле | Протоколы | Допустимые значения | По умолчанию | Источник (эталон) |
|---|---|---|---|---|
| `uuid` | vless | строка UUID, обязательно | — | `VlessOption.UUID` |
| `tls` | все | булево | `false` | `VlessOption.TLS` |
| `network` | vless/vmess/trojan | `tcp`, `ws`, `http`, `h2`, `grpc`, `xhttp` | `tcp` | `VlessOption.Network`, `StreamConnContext` |
| `flow` | vless | `""`, `xtls-rprx-vision` | `""` | `VlessOption.Flow`, `NewVless` |
| `client-fingerprint` | все | `""`, `none`, `random`, `randomized`, `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `360`, `qq`, `chrome120`, `firefox120`, `safari16`; устаревшие `chrome_psk`, `chrome_psk_shuffle`, `chrome_padding_psk_shuffle`, `chrome_pq`, `chrome_pq_psk` | `""` (выключен) | `component/tls/utls.go`, `GetFingerprint` |
| `reality-opts` | vless/vmess/trojan | `public-key` — обязателен, base64url без выравнивания, ровно 32 байта X25519; `short-id` — опционален, hex, не более 8 байт; `support-x25519mlkem768` — булево | блок выключен | `RealityOptions`, `RealityMaxShortIDLen` |
| `xhttp-opts` | vless | `mode`: `auto`, `packet-up`, `stream-up`, `stream-one`; `host`, `path`, `headers`, поля обфускации, XMUX `reuse-settings`, `download-settings` — формат эталона | `mode` = `auto` | `XHTTPOptions`, `XHTTPReuseSettings`, `XHTTPDownloadSettings` |

Aeris строже эталона (fail-closed); расхождения намеренные и задокументированы в коде `aeris-config::protocol`: неизвестные ключи внутри блоков `reality-opts`/`xhttp-opts` и протокольные поля неверного типа отклоняются (эталон их игнорирует); `network`/`flow`/`reality-opts`/`xhttp-opts` на протоколах, где их нет в эталоне, отклоняются; `reality-opts` требует `public-key` (эталон молча выключает REALITY при пустом ключе); `tls: false` в сочетании с `reality-opts` — противоречие и отклоняется; неизвестное имя `client-fingerprint` отклоняется (эталон предупреждает и продолжает). `null` в булевых полях — НЕ задано (паритет, D-66 п.1, владелец 30.12: эталон на null-скаляре — но-op, дефолт сохраняется, structure.go:54-59; прежняя строгость ОТМЕНЕНА). Устаревшие отпечатки принимаются ради совместимости, но поддержка не заявляется. Формат XHTTP полностью совпадает с эталоном, миграция не требуется. Схема не означает поддержку в runtime: варианты протоколов активируются только после межоперационных тестов (SPECIFICATION §3). Полная карта значений — в юнит-тестах `aeris-config::protocol` и фикстурах `crates/aeris-config/tests/fixtures/protocol.yaml`.

На этапе 6 зафиксировать распознавание официальных вариантов AmneziaWG, параметры обфускации каждой версии и диагностику несовместимых комбинаций. Сохранить обычный WireGuard и существующие конфигурации и подписки Mihomo, FlClashX, FlClashZ и Remnawave в пределах представимых в них параметров. Новые представления описать отдельно, без молчаливой замены протокола или параметров.

## 4. TUN и транспорт

System/RIPS/Mixed/Auto, Mixed TCP System + UDP RIPS, RIPS default после проверки. Системный proxy при разрешении. IPv4/IPv6, исключения локальных адресов и маршрутов, приложений/процессов/интерфейсов по технической возможности и отдельно для TUN/DPI/ядра. Настраиваемые MTU, таймауты, параметры стека и congestion control CUBIC/BBR3 там, где реально реализовано. Не дублировать эти параметры HTTP-заголовками. Пейсинг RIPS-стека (C.7e e-1b, 27.12): гейт ВКЛ по умолчанию (стартовый залп 10 сегментов, далее токен-бакет на дренажных точках); потолок `MaximumPacingRate` — API-поверхность `EngineConfig::with_max_pacing_rate` (aeris-rips; дефолт — без потолка), НЕ YAML-ключ (FACT e-1: профиль-уровень `TcpTerminationProfile` не расширялся; YAML-форма — отдельная единица при появлении в конфиг-контракте, согласование синтаксиса по правилом §2). Точные новые поля: TBD.

Ключ `tun.route-exclude-action` (расширение Aeris, 11-3c; [D-58](DECISIONS.md)): поведение пакетного пути для назначений из `tun.route-exclude-address`, ДОШЕДШИХ до TUN (маршрутная преграда C.7d — основной механизм). Значения: `drop` | `direct` | `pipeline`, регистронезависимо; отсутствие ключа — дефолт `drop` (DEFAULTS); неизвестное написание — отказ парсинга (fail-closed, D-35: путь поля, значение никогда не эхоится; структурный и семантический слои отклоняют одинаково — прецедент `kill-switch:`). Семантика: `drop` — назначение дропается форвардером (счётчик `dropped_excluded`) — намеренная no-leak-дивергенция: у эталона Mihomo исключение — только уровень маршрутизации (`BuildAutoRouteRanges`), фильтра на пути пакетов нет (`tun_windows.go`); `direct` — исключённый поток несёт закрытая DIRECT-нога 11-3a (обычные системные сокеты; счётчики `excluded_passed` в форвардере + `tcp/udp_excluded_direct_relayed` в пайплайне); `pipeline` — точный паритет эталона: поток обрабатывается обычными правилами. Kill-Switch-приоритет структурный (ARCHITECTURE §5): WFP-план детерминирован режимом, никогда действием; блоки strict/persistent (53/853) действуют на DIRECT-ногу по построению; классификация hijack предшествует проверке исключений — назначение :53 из списка исключений не достигает ноги.

## 5. DNS

Поддержать `hosts`, `nameserver`, `default-nameserver`, `proxy-server-nameserver`, `direct-nameserver`, `nameserver-policy`, `fallback`, `fallback-filter`, `respect-rules`, `enhanced-mode`, `fake-ip-range`, `fake-ip-filter`, `store-fake-ip` и связанные параметры при проверке совместимости. Поддержать маршрутизацию DNS `https://resolver.example/dns-query#Имя группы`; bootstrap не должен зациклиться. Реальные URI резолверов в профилях пользователя, не вшивать личный сервер разработчика в дистрибутив.

Новые возможности требуют точной схемы: группы DNS (select/parallel/sequential/fallback/load-balance/smart), UDP/TCP/DoH h1/h2/h3/DoT/DoQ, DNSSEC optional, Hybrid, IPv6 Fake-IP, negative caching/prefetch/serve-stale/coalescing/TTL, раздельная персистентность, DNS Always On, DNS Proxy Access, DNS Kill Switch, standard/strict/custom/off hijack, запрет известных шифрованных DNS endpoints optional, pin/ECS/stamps/rebinding exceptions, Happy Eyeballs/NAT64/DNS64. По умолчанию system DNS только при явной настройке, standard hijack с fail-closed согласно политике, fallback только указанный. Оптимизацию кэша выбрать по результатам бенчмарков, не закреплять W-TinyLFU без проверки.

Валидация DNSSEC — ключ `dnssec` (булев, по умолчанию `false`) в секции `dns:`: осознанная дивергенция Aeris — у эталона Mihomo такого ключа нет (решение владельца 2026-12-25, [D-51](DECISIONS.md)); михо-паритет-фикстура RawDNS (28 ключей) остаётся чистой. Семантика: при `true` сетевые ответы несут DO-бит и валидируются цепочкой до IANA root-якоря (включая CNAME-цепочки, RFC 4035 §5.3.1); вердикт `Secure`/`Insecure` — принять, `Bogus`/`Indeterminate` — отклонить с фолловером на следующий эндпоинт (отклонённый ответ не кэшируется); синтетические слои (hosts/fake-ip/rcode) не валидируются; при `false` — ноль off-path-запросов и нулевое изменение поведения резолва. Ядро, схема и enforcement в оркестраторе готовы (P3-B, 25.12); рантайм-применение ключа из YAML — этап 11.

Дефолты DNS (срез 12-30, паритет-кандидаты 2.1/2.2): при ОТСУТСТВИИ ключа `fake-ip-filter` действует дефолт эталона — три MS NCSI/ConnectTest-хоста (сетевое обнаружение Windows в fake-ip-режиме); явный null — пусто (паритет `string_list` FlClashX). При ОТСУТСТВИИ ключа `fallback-filter.geoip` — Aeris `false` (эталон `true`/`CN`): инъекция отложена — решение владельца 30.12 (D-66 п.3, Q3): до этапа 8 (GeoData); инъекция true/CN перевернула бы `fallback_allowed=false`, т.к. geoip-матчера в рантайме нет; ревизия обязательна при появлении GeoData (дивергенция задокументирована, PARITY §4). Дефолты + кросс-валидации (срез 12-36, D9 / D-66 п.2): при ОТСУТСТВИИ ключей `nameserver` (`https://doh.pub/dns-query`, `tls://223.5.5.5:853`) и `default-nameserver` (`114.114.114.114`, `223.5.5.5`, `8.8.8.8`, `1.0.0.1`) инъектируются дефолты эталона (config.go:523-532); явный null/[] обнуляет и затем: `enable: true` + пустой `nameserver` — ОТКАЗ (паритет config.go:1419-1421); пустой `default-nameserver` — ОТКАЗ без значимо от `enable` (паритет config.go:1469-1471); валидация `respect-rules`+`proxy-server-nameserver` — гейт пустоты LIVE с среза 12-38b (respect-rules ON + ключ absent/null/пустой список → отказ; значение ключа отложено — гейт читает сырую секцию).

## 6. Маршрутизация

Правила по domain/IP/ASN/process/port/protocol/interface и логические комбинации. Поддержать согласованное подмножество Mihomo: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, IP-CIDR6, GEOIP, GEOSITE, IP-ASN, PROCESS-NAME, PROCESS-PATH, RULE-SET, NETWORK, DST-PORT, AND/OR/NOT, MATCH, sub-rules и другие используемые проверенные типы. Синтаксис новых matcher согласовать. NETWORK/DST-PORT утверждены (срез 12-25, паритет-фикс D2 30.12): `NETWORK,tcp|udp,<цель>` — регистронезависимое сравнение протокола (эталон `NewNetworkType`; отличное значение отклоняет построение правила); `DST-PORT,<порты>,<цель>` — грамматики диапазонов эталона `NewUnsignedRanges[uint16]` (`порт`, `начало-конец` с обменом границ, разделители `,`/`/`, потолок 28 диапазонов, `*` — любой ПРИСУТСТВУЮЩИЙ порт); защитная строгость: значения вне u16 ОТКЛОНЯЮТСЯ (эталон усёкает через u64 — квирк эталона), отсутствующий порт/протокол никогда не совпадает (эталонный квирк нулевых значений). PROCESS-NAME/PROCESS-PATH рантайм-активны (срез 12-26, паритет-фикс D1 30.12): метаданные процесса обогащаются ДО матча лупапом эталона (сеть, src-IP, src-порт) → PID → образ процесса (`GetExtendedTcpTable`/`GetExtendedUdpTable` + `QueryFullProcessImageNameW` — паритет `process_windows.go`); ключ `find-process-mode` (`always`/`off`/`strict`, регистронезависимо; дефолт — `strict`, дефолт эталона `tunnel.go:65`): `off` — лупапа нет (точный паритет), `always`/`strict` — ленивая форма обогащения перед матчем (схлопнуты: в Aeris обогащение ВСЕГДА предшествует матчу — задокументированная дивергенция); гейт — цепь без процесс-правил не платит лупап никогда; дивергенция: ограниченный TTL-кэш результатов (эталон сканирует таблицы на каждое соединение — неподъёмно для пер-датаграммного UDP-грида Aeris; окно устаревания ограничено TTL). DIRECT, REJECT, REJECT-DROP, PASS согласно реальной семантике эталона; маршрут через PROXY/именованный исходящий узел или группу. Выбор группы разворачивается РЕКУРСИВНО (срез 12-22, паритет-фикс A1/A2 30.12): член может быть вложенной группой (резолв до уровня узла — эталон mihomo резолвит цепочку выбора через дерево адаптеров; каждый `include-all`-профиль FlClashX вложен) либо зарезервированным написанием DIRECT/REJECT/REJECT-DROP/ZAPRET/DIRECT-NO-ZAPRET (маппится в исход ровно как цель правила — A2); цикл членства отказывает закрыто (REJECT — эталон отвергает циклы на загрузке, рантайм-гард сохраняет детерминированность помпы). PROXY как литеральное зарезервированное имя не вводить без проверки эталона/согласования; явные Aeris-маршруты ZAPRET (полноценный outbound, D-31) и DIRECT-NO-ZAPRET. ZAPRET при выключенном DPI — DIRECT согласно согласованной политике, кроме запретов Kill Switch/REJECT. DPI не изменяет proxy-транспорт. `dialer-proxy` для цепочек.

Задокументированная строгость гейта (срез 12-29, окончательное решение
владельца 30.12, [D-63](DECISIONS.md)):
гейт Aeris намеренно строже эталона в трёх местах — COMPATIBLE/PASS-RULE не
являются целями правила (BUILTINS закрыт; рантайм COMPATIBLE не резолвит —
граница fail-closed, PARITY §5); опции `no-resolve`/`src` принимаются только
у типов, где они значимы (DOMAIN/GEOSITE/PROCESS-* — отказ); числовые поля
(`port`/`interval`/`timeout`/`tolerance`) требуют строгих целых (числовые
строки — отказ). Профиль владельца эти формы не использует.

Группы select/url-test/fallback/load-balance (D-39). Тест URL/interval/lazy, дедуп проверок, реальные измерения, sticky/weights/least latency/least connections. Не объявлять данные об удалённой нагрузке без источника. Геоданные и rule providers MRS/MMDB/YAML/text в поддерживаемых вариантах; update/rollback/validation. Прокси-группы с hidden, description, icon, порядок и выбранные элементы как в поддерживаемом формате.

Kill Switch — утверждённая схема (C.5b, 25.12; ARCHITECTURE §5, DEFAULTS): YAML-ключ верхнего уровня `kill-switch:` с полем `mode`: `off` | `proxy-only` | `strict` | `persistent`, регистронезависимо; отсутствие ключа или `null`-секция — дефолт `proxy-only` (DEFAULTS); неизвестное значение — отказ парсинга (fail-closed, режим никогда не ослабляется молча). Семантика режимов: `off` — блокирующих WFP-фильтров нет; `proxy-only` — блокируется весь исходящий трафик, не прошедший через туннель и не входящий в исключения; инвариант — VPN-транспорт приложения всегда разрешён (наивысший вес permit по AppId, клиент может переподключиться); `strict` — proxy-only + блокировка прямых DNS-утечек (удалённые порты 53/853, v4+v6) + NDP-страж (RS/NS/NA-разрешения, когда у TUN нет IPv6-адресов); `persistent` — strict + WFP-сессия не динамическая (фильтры переживают выход процесса/краш; риск-осознанный opt-in, сиротские блокировки митигируются применением/очисткой на старте и watchdog). Набор блокирующих фильтров зависит только от режима и адресации — никогда от доступности прокси (ARCHITECTURE §5). WFP-план строится как чистые данные (aeris-tun `killswitch`: подслой/фильтры/условия/действия); рантайм-применение через `fwpuclnt` — срез C.5c. Грамматика утечек в стиле Xray (`dns`/`all`/`allexceptlan`/`icmp`/`tcp`/`udp` с портами и CIDR-префиксами) в C.5b не вводится — ОТЛОЖЕННАЯ ВОЗМОЖНОСТЬ, зафиксирована (решение D-e2, 27.12: TUN-02 закрыт без грамматики — режимы + strict-DNS + ELEVATED-гейты; расширение xray-грамматики = отдельный возможность-срез по парити-программе/эскалации владельца); см. PARITY §7/§11.

## 7. Zapret2 и клиентские настройки

Параметры самого DPI образуют настройки outbound ZAPRET — полноценного outbound с собственными настройками, аналогичными параметрам движка/стратегий Zapret2 (D-31); точная схема утверждена и реализована (D-55 — закрытие TBD №3: парсинг — `aeris-config`, рантайм-мост — `aeris-core::zapret_outbound`, этап 10); не дублировать HTTP-заголовками. Режимы DIRECT-only/list-based, STRICT SPLIT/FULL BYPASS для совместимых стратегий, standalone/custom, исключения. STRICT SPLIT ограничивает обработку подходящим трафиком согласованных списков (YouTube/Discord/Google для соответствующего сценария); FULL BYPASS применяет совместимую стратегию на её перехватываемых портах, но не отменяет границу VPN-транспорта, DIRECT-NO-ZAPRET, REJECT и Kill Switch. Ultimate/custom могут определять собственные условия; UI явно показывает ограничения режима, отдельная DNS-политика, параметры таймаутов/портов, указание стратегий и списков с источниками. Импортировать и обновлять проверенные стратегии Flowseal в семантике Zapret2. Полная совместимость с оригинальным Zapret2 и Flowseal определяется его настройками и стратегиями в Lua- и BAT-форматах (D-31): BAT-стратегии интерпретируются как декларативные наборы параметров. Устаревшие параметры и форматы Zapret1 исключены. Произвольные BAT/CMD запрещены. Совместимые списки и стратегии обновляются отдельно после проверок.

**Схема секции `zapret:` (D-55; верхний уровень YAML, дом-прецедент
`kill-switch:`):**

| Поле | Тип | Дефолт |
|---|---|---|
| `mode` | `direct-only` \| `list-based` | `direct-only` (D-06) |
| `strategy-mode` | `strict-split` \| `full-bypass` | `strict-split` (DEFAULTS:25) |
| `standalone` | bool | `false` |
| `strategies` | список `{id*, source?, args?}` | пусто |
| `lists` | `{include?, exclude?, auto?}` — строки-ссылки на источники | пусто |
| `engine.ctrack-timeouts` | `{syn, est, fin, udp}` — неотрицательные целые | паритет params: 60/300/60/60 |

```yaml
zapret:
  mode: direct-only            # объём обработки: DIRECT-потоки / списки
  strategy-mode: strict-split  # применение совместимых стратегий
  standalone: false            # без захвата VPN
  strategies:
    - id: youtube-discord-standard   # проверенная Flowseal-стратегия
      source: flowseal@25e5ea9       # provenance (DPI-02)
    - id: custom-1                   # декларативный набор (D-31)
      args: ["--filter-tcp=443", "--lua-desync=fake"]
  lists:
    include: ["split-list.txt"]      # строки-ссылки (файл/инлайн — 10b)
    exclude: ["exclude-list.txt"]    # исключения — первыми (DPI-03)
    auto: ["auto-list.txt"]
  engine:
    ctrack-timeouts: { syn: 60, est: 300, fin: 60, udp: 60 }
```

Семантика: `strategies[].args` — декларативные токены winws2-
грамматики (валидация 10a при построении движка; НИКОГДА не
исполняются — D-31); «порты» — через токены стратегий
(`--filter-tcp`/`--filter-udp`), без глобального дублирования;
границы рантайма (VPN-транспорт, служебный трафик, инварианты
FULL BYPASS) — фиксированы, вне схемы (тесты — 10g-3); отдельного
DPI DNS нет (D-38). Секция отсутствует/null — не задана; дефолты
подставляет семантический слой (мост 10g-2); неизвестное написание
enum — отказ (fail-closed, D-35).

Настройки GUI (тема, анимации, горячие клавиши, локализация, уведомления, автозапуск) отдельно от YAML, интерфейсный режим исключительно из профиля. Пользователь не редактирует подписку. Нет глобального экспорта/импорта всех настроек; внутренние rollback snapshots не являются пользовательской функцией бэкапа.

## 8. До объявления формата стабильным

Создать машиночитаемую схему, набор валидных/невалидных fixtures, документацию всех значений/defaults, карту поддерживаемых параметров с источником и версией. Каждое расширение покрывается parser/runtime/reload тестами. Не выдавать предполагаемые имена параметров за утверждённый рабочий синтаксис. 
