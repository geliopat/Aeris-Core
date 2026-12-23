# PARITY — матрица паритета фич Xray + Mihomo ↔ Aeris

Инструкция владельца 2026-12-23: «должен быть полный набор фич из xray и mihomo,
но написанный на расте нативно» — ретроактивно (распространяется и на уже
сделанное). Метод: чистая комната по D-26 (наблюдение семантики конфигов и
поведения на проводе; код эталонов не переносится), D-34 (полезные фичи —
через оценку по D-26 + доказательство интеропом + порядок этапов ROADMAP).

Бейзлайны (D-29, закреплены в `upstream/sources.json`):

- Xray-core `cb0b20e` (тег `v26.12.22`, 2026-12-23);
- Mihomo ветка `Meta` `af0c8cd6` (v1.19.35, сборка FlClashX `64d0ef0`);
- состояние Aeris — по STATUS.md на 2026-12-23 (этапы 1–5 закрыты, этап 6 начат).

Легенда статусов: ✅ есть и проверено | 🟡 частично | ❌ нет | ⛔ серверная
сторона эталона (клиенту не нужна) | ⬜ вне скоупа клиента (третьи сети и т.п.)

## 1. Протоколы (исходящие)

| Протокол | Xray | Mihomo | Aeris | Этап / примечание |
|---|---|---|---|---|
| VLESS | ✅ | ✅ | ✅ полный (кодек побайтово против Go-оракла, клиент, TLS, Vision, XUDP, connect, CLI) | этап 5 закрыт |
| VMess | ✅ | ✅ | ❌ | PROTO-02 (этап 6) |
| Trojan | ✅ | ✅ | ❌ | PROTO-02 (этап 6) |
| Shadowsocks | ✅ | ✅ | ❌ | PROTO-02: SS/2022 (этап 6) |
| Shadowsocks-2022 | ✅ | ✅ | ❌ | PROTO-02 |
| Hysteria (v1/v2) | ✅ hysteria | ✅ hysteria + hysteria2 | ❌ | PROTO-02: Hysteria2 |
| TUIC | ❌ | ✅ | ❌ | PROTO-02 (только Mihomo) |
| AnyTLS | ❌ | ✅ | ❌ | PROTO-02 (только Mihomo) |
| ShadowQuic | ❌ | ✅ | ❌ | вне PROTO-02; кандидат D-29-мониторинга |
| WireGuard | ✅ | ✅ | ❌ | этап 6 (официальные эталоны: wireguard-go [MIT], boringtun [BSD-3]; конфликт D-30: boringtun тянет `ring` — требуется замена на aws-lc-rs) |
| AmneziaWG | ❌ | ✅ (amnezia-wg-option) | ❌ | этап 6; источники закреплены (`ea49d58`); amneziawg-go [MIT] — семантика clean-room |
| SOCKS5 (клиент) | ✅ socks | ✅ socks5 | ❌ | кандидат: транспорт для локальных цепочек; не в PROTO-02 — уточнить у владельца при интеграции (этап 8/11) |
| HTTP-прокси (клиент) | ✅ http | ✅ http | ❌ | аналогично SOCKS5 |
| SSR | ❌ | ✅ ssr | ❌ | вне PROTO-02 и вне Xray-матрицы; D-34-кандидат (низкий приоритет) |
| Snell / Mieru / Sudoku / TrustTunnel / GOST-relay / SSH / OpenVPN | ❌ | ✅ | ❌ | вне PROTO-02; сторонние/экспериментальные; D-34-мониторинг |
| Tailscale / ZeroTier / EasyTier / Masque | masque ✅ | ✅ все | ⬜ | сторонние overlay-сети; вне скоупа ядра (уточнить владельца при необходимости) |
| Freedom / Blackhole / Loopback / Dokodemo / DNS-прокси | ✅ | ✅ (direct/reject/dns/rematch) | 🟡 (BUILTINS `DIRECT`/`ZAPRET`/`DIRECT-NO-ZAPRET` распарсены) | рантайм-маршрутизация — этап 8 |

## 2. Транспорты

| Транспорт | Xray | Mihomo | Aeris | Этап / примечание |
|---|---|---|---|---|
| TCP | ✅ raw | ✅ | ✅ (+dual-stack проба, capacity) | этап 3/5 |
| XHTTP (splithttp) | ✅ | ✅ | ✅ все 4 режима × h1/h2(Chromium)/h3; интероп с реальным Xray | этап 5 закрыт |
| XHTTP + REALITY (stream-one) | ✅ (только TCP-ветка, `hub.go:554-563`) | ✅ | ✅ **интероп PASS 23.12** (`aeris-connect/tests/xhttp_reality_interop.rs` против реального Xray `cb0b20e`: живой HMAC + Chromium h2 через адаптер `RealityStream`); h3 — структурно не поддержан эталоном (`hub.go:485-539` без reality-обёртки), fail-closed `Unsupported` | P0 закрыт |
| XHTTP + REALITY (stream-up) | ✅ (GET+POST пары по sessionId на пути, `hub.go:158-209`) | ✅ | ✅ **интероп PASS 23.12** (`xhttp_reality_streamup_interop.rs`: две REALITY-соединения, даунлинк `[00,00]`+байт-в-байт эхо; контракт сырого даунлинка — паритет с `connect_xhttp_reality`) | P0 закрыт |
| XHTTP + REALITY (packet-up) | ✅ | ✅ | ✅ **интероп PASS 23.12** (`xhttp_reality_packetup_interop.rs`: GET+POST(seq=0) пары по `path/{sessionId}/{seq}`, даунлинк `[00,00]`+байт-в-байт эхо — тот же контракт заголовка, что у stream-up); явный `mode: packet-up` (эталон авто-резолвит только в stream-one) | P0 закрыт |
| WebSocket | ✅ websocket | ✅ ws-opts | ❌ | паритет: нужен (частый в конфигах Mihomo) |
| HTTPUpgrade | ✅ httpupgrade | ✅ (v2ray-http-upgrade поверх WS) | ❌ | паритет |
| gRPC | ✅ grpc | ✅ grpc-opts | ❌ | паритет |
| HTTP/2 (h2-транспорт) | ✅ | ✅ h2-opts | 🟡 (как транспорт XHTTP ✅; как самостоятельный транспорт VLESS ❌) | паритет: `network: h2` вне XHTTP |
| KCP / mKCP | ✅ kcp | ✅ mkcp/kcptun | ❌ | паритет (низкий приоритет — DPI-чувствительный транспорт) |
| QUIC/HTTP-3 (самостоят.) | ✅ quic | ✅ (через транспорты) | 🟡 (h3 как транспорт XHTTP ✅; самостоятельный QUIC-транспорт VLESS ❌) | паритет |
| MeKya | ❌ | ✅ mekya-opts | ❌ | вне Xray; D-34-кандидат |
| Hysteria/Masque/ShadowQuic-транспорты | ✅/—/— | ✅ | ❌ | см. протоколы |
| JLS / ReTLS / TLS-Mirror обёртки | ❌ | ✅ (jls-opts, restls-opts, tlsmirror-opts) | ❌ | экспериментальные; D-34-мониторинг |
| ECH | ✅ ech.go | ✅ ech-opts | ❌ | клиентский ECH — кандидат D-34 (после матрицы фингерпринтов) |
| Finalmask (TURN и пр.) | ✅ | ❌ | ❌ | серверная внутренность Xray; наблюдение, не клиентская фича |

## 3. TLS / REALITY / фингерпринты

| Фича | Xray | Mihomo | Aeris | Примечание |
|---|---|---|---|---|
| TLS 1.2/1.3 | ✅ | ✅ | ✅ rustls =0.23.49 + aws-lc-rs (D-30) | этап 4 |
| REALITY (TLS-хендшейк, HMAC) | ✅ | ✅ | ✅ живой HMAC-верификатор, интероп PASS | этап 5 |
| REALITY + XHTTP | ✅ (TCP-only) | ✅ | ✅ stream-one интероп PASS 23.12 | см. §2 |
| Vision (xtls-rprx-vision) | ✅ | ✅ | ✅ интероп PASS | этап 5 |
| X25519MLKEM768 (гибрид) | ✅ | ✅ | ✅ в CH (требование REALITY ≥26.9.9) | этап 5 |
| ML-DSA-65 (доп. подпись серта) | ✅ опц. | ✅ | ❌ | сервер по умолчанию выключен (лог Xray); открытый подпункт |
| uTLS-матрица фингерпринтов | ✅ (Preset/Modern/Other: chrome/firefox/safari/ios/android/edge/360/qq + версии 55–155 + randomized-пул с MLKEM) | ✅ (тот же core-набор + randomized, вес chrome6/safari3/firefox1) | 🟡 фаза A ✅ 23.12: реестр `aeris-tls::fingerprints` — карточки `BrowserProfile` с обязательным provenance (захват/дата/источник), lookup по имени, fail-closed валидация в `from_proxy_json` (неизвестные/устаревшие → `Unsupported`); объединение Xray+Mihomo **без устаревших** (решение владельца 23.12: psk/pq-семейство исключено). Рантайм: **только Chromium** (байтово захваченный пресет Edge 22.12–23.12) — документированный интерим: все browser-имена резолвятся в Chromium-карточку до фазы B | **фаза B в работе 23.12** (рантайм-прокладка ✅: профильный ALPN в REALITY-handshake из `config.fingerprint`; профильный cipher+extension order в rustls-клиенте через `system_client_config_with_profile` в `aeris-core` CLI — пакетный XHTTP-TLS путь получает тот же конфиг от вызывающей стороны; **h2-слой**: пер-браузерные SETTINGS через `h2_builder_for_profile` — Firefox-карта получает захваченный набор 23.12 (header table 65536, max frame 131072, initial window 16384, БЕЗ коннект-окна — парциальный паритет задокументирован: Firefox-кривая возвратов коннект-окна иная, фаза C); форк h2: аксессоры `settings()`/`initial_target_connection_window_size()` под тесты проводки; **прод-смок 23.12**: все 6 семейств реестра (chrome/edge/firefox/safari/ios/android) PASS полным путём config→connect против рабочего прода владельца (xhttp+reality stream-one)): живые захваты Edge/Chrome/Firefox (стенд `chcapture`, консенсус-анализ по байтам): **факт 1** — Chromium рандомизирует порядок расширений на каждый коннект (один и тот же набор, разные перестановки; GREASE-плейсхолдеры сверху) → фиксированный порядок в форке = паритет с пресетами эталонов, рандомизация = фаза C; **факт 2** — порядок Firefox стабилен (консенсус 9/12) и **разводится с uTLS-пресетом `firefox_148`** (захват добавляет `cca9/cca8/0023/0022/002d`, теряет `001b`, разворот `c013/c014`) → захват есть ground truth (D-26); **факт 3** — Edge≈Chrome сегодня: разница набора только `ca34`, шифры/группы/ALPN идентичны. SAFARI/IOS/ANDROID: Captured **отложен** как физический блокер (нет сборок Safari/Android на Windows, нет iOS-симулятора) — LAN-стенд с действием владельца (инструкция: `Desktop\Aeris_CH_capture_LAN_instruction.md`, отложение по правилу D-36); до захвата — Synthetic-карты uTLS@360383f + интероп-доказательство; **фаза C реализована 23.12**: пул с весами Mihomo (chrome 6 / safari 3 / firefox 1; synthetic-формы без веса эталона в пул не входят) + взвешенный CSPRNG-выбор карты на коннект (`fingerprints::resolve_for_connection`, aws-lc-rs rand, детерминированное ядро `pool_pick_weighted` под тесты границ) + пер-коннектный Fisher-Yates shuffle порядка расширений для Chromium-карты (факт захвата 23.12; Firefox-порядок стабилен по захвату — не шейфлится); `random`/`randomized*` имена получают пул-семантику, фиксированные — детерминированный резолв без шейфла; CSPRNG-fallback → детерминированная карта без шейфла (D-35 имитация остаётся включённой); GREASE-срез закрыт 23.12 (см. строку «GREASE» ниже §3); интероп-матрица 7/7 включая `randomized` против реального Xray `cb0b20e` |
| H2-имитация Chromium | ✅ (по умолчанию, `chromium.go`) | ✅ (клиентский h2) | ✅ SETTINGS/окна/приоритет HEADERS/кривая возвратов — все закрыты доказательствами (захват 22.12/23.12, форк h2 `c2920ca`) | D-35 закрыт |
| Браузерные заголовки + контекст fetch | ✅ browser.go | ✅ | ✅ профильная матрица `aeris-xhttp::browser` (chrome/edge/firefox/safari/curl/golang + fetch) | `9da95f8` |
| ALPN в REALITY-CH | ✅ (клиент предлагает) | ✅ | ✅ **закрыто 23.12**: запечатанный CH без ALPN → Go-сервер не выберет h2 (блокер найден при подготовке xhttp+reality). Фикс — `CHROMIUM_ALPN = [h2, http/1.1]` в `build_reality_client_hello` (единственный источник CH); интероп PASS подтвердил | закрыт |
| GREASE (расширения + шифр + группа) | ✅ | ✅ | ✅ **закрыто 23.12** (фаза C, GREASE-срез): форма захвата 23.12 — Chromium: 2 GREASE-плейсхолдера (лид `len=0`, трейл `len=1` + байт payload), GREASE-шифр ПЕРВЫМ в списке шифров, GREASE-группа ПЕРВОЙ в supported_groups; значения из пула `0x0a0a + i*0x1010` через CSPRNG провайдера (при сбое CSPRNG — без GREASE, capture-faithful); Firefox — без GREASE (захват); синтетика — без GREASE. Реализация в форке rustls: поля `ClientExtensions.grease_front_type/grease_back_type/grease_back_payload` + вставка байтов в `encode`; `ClientHelloPayload` — `CipherSuite::Unknown`/`NamedGroup::Unknown` инъекции в `client/hs.rs`; флаг `ClientConfig.browser_grease` (дефолт false); проводка из `BrowserProfile.grease` (только CHROMIUM-карта) в `aeris-tls`. Доказательства: форк-юниты (фрейминг + wire-порядок `0xbaba/0xdada` первыми) 261/261; e2e `connect_with_grease_client_hello_against_real_xray` — реальный Xray 26.12.22 принимает полный формат на rustls-пути; харнесс 13/13; матрица 7/7 | закрыт 23.12 |

## 4. TUN / DNS / сниффинг

| Фича | Mihomo | Aeris | Этап |
|---|---|---|---|
| TUN (Wintun/системный) | ✅ stack gvisor/mixed/system + маршруты | ❌ | этап 9 (обязательное сравнение MIPS) |
| DNS-резолверы (udp/tcp/tls/https/quic/system/dhcp/rcode) | ✅ полный набор | 🟡 структура (28 ключей RawDNS, фикстуры) | этап 7 |
| fake-ip / redir-host / normal | ✅ | 🟡 структура + enum-проверки | этап 7 |
| DNS-политики (nameserver-policy, default-nameserver, proxy-server-nameserver, fallback + fallback-filter) | ✅ | 🟡 структура | этап 7 |
| DoH с H3-приоритетом, DoQ, DoT | ✅ | ❌ | этап 7 |
| Sniffer | ✅ | ❌ | этап 7 (структурная часть CFG-01 — unchecked) |
|_hosts / use-hosts / use-system-hosts / lan | ✅ | 🟡 структура | этап 7 |

## 5. Маршрутизация / группы / провайдеры

| Фича | Mihomo | Aeris | Этап |
|---|---|---|---|
| Правила: DOMAIN-SUFFIX/KEYWORD/REGEX/WILDCARD, GEOSITE, GEOIP(+src,no-resolve), IP-CIDR/CIDR6/SUFFIX(+SRC-варианты), IP-ASN/SRC-IP-ASN, SRC/DST/IN-PORT, DSCP, PROCESS-* (6 форм), NETWORK, UID, IN-TYPE/IN-USER/IN-NAME, REMATCH-NAME, SUB-RULE, AND/OR/NOT, RULE-SET, MATCH | ✅ 38 типов | 🟡 парсинг `rules` + пользовательские правила (приоритетнее YAML); утверждённое подмножество CONFIGURATION §6 реализовано и оракульно сверено (включая RULE-SET через провайдеры); полный набор типов не сверен | этап 8 |
| Группы: select / url-test (+tolerance) / fallback / load-balance (4 стратегии + hash-key) | ✅ | 🟡 парсинг; п.2 реализован и влит (PR #39); LB hash-key: eTLD+1 через встроенный PSL — срез D п.3 (ветка `stage8-geodata-mrs-psl`, мердж по D-41; оракульно сверено с базлайновым x/net v0.35.0: 30375 PSL + 506 getKey векторов, ноль расхождений, D-44) | этап 8 |
| proxy-providers / rule-providers (URL/локальный, refresh) | ✅ | 🟡 парсинг + refresh_provider (сохраняет валидированные правила); rule-providers: парсинг YAML/text + стратегии classical/domain/ipcidr + RULE-SET матчинг (срез A п.3, оракульные векторы); URL-загрузка/периодический refresh — п.4 (Reload, ветка `stage8-reload`): крейт `aeris-reload` — слаботипные схемы (оракул 78 векторов, байтовый паритет), диспетч file/http/inline, HTTP-транспорт (ETag/редиректы/basic-auth/лимиты), fetcher-каскад + наблюдение за файлом, прод-смок 19/19 (D-45); рантайм-применение — этап 11 | этап 8 |
| GeoData (гео-режимы, авто-обновление, geox-url) | ✅ | 🟡 парсинг полей; п.4 (Reload, ветка `stage8-reload`): geox-url + geo-auto-update/geo-update-interval/geodata-mode — загрузка (`downloadToPath`-квирки без усечения), валидация перед записью (MMDB/ASN/GeoIP/GeoSite через `aeris-routing`), single-flight оркестрация + планировщик (немедленное обновление stale + фиксированное расписание); прод-смок 4 БД (18+8.5+9+95 МБ) PASS (D-45); рантайм-кэши reload — этап 11 | этап 8 |
| sub-rules | ✅ | 🟡 unchecked (CFG-01) | этап 8 |
| Rematch / rematch-провайдеры | ✅ | ❌ | этап 8 |

## 6. Верхнеуровневый YAML (RawConfig)

Сверено: все 60+ ключей `RawConfig` Mihomo `af0c8cd6` зафиксированы в инвентаре
субагента (см. STATUS/CFG-01). Aeris: парсинг + структурные проверки §2/§3;
открытыми остаются формы `sniffer`, `listeners`, `tunnels`, `ntp`, `experimental`
(CFG-01,unchecked-множество — сверить на этапе 2.5/7).

## 7. DPI / VPN

| Фича | Эталон | Aeris | Этап |
|---|---|---|---|
| DPI-механизм (Zapret2-семантика как полноценный outbound) | Zapret2/Flowseal | ❌ (D-31 закреплён; `dpi: unavailable` честно) | этап 10 |
| WinDivert | ✅ | ❌ | этап 10 |
| Kill Switch / независимые циклы VPN/DNS/DPI | — | ❌ | этап 11 |

## 8. Сводка разрывов по приоритету

**P0 (прод-путь владельца):** ✅ **закрыт 23.12** —
1. XHTTP+REALITY: интероп PASS против реального Xray `cb0b20e` — **все три
   режима** (D-36): stream-one (`xhttp_reality_interop.rs`, живой HMAC +
   Chromium h2 через `RealityStream` + пустой session-id по эталону
   `dialer.go:358-360`); stream-up (`xhttp_reality_streamup_interop.rs`,
   GET+POST пары по sessionId); packet-up
   (`xhttp_reality_packetup_interop.rs`, GET+POST(seq=0)); h3+reality —
   эталон структурно не поддерживает (`hub.go:485-539` без reality-обёртки),
   fail-closed `Unsupported`;
2. ALPN в REALITY-CH: `CHROMIUM_ALPN = [h2, http/1.1]` — закрыто;
3. Матрица фингерпринтов: фаза A ✅ (реестр с provenance + fail-closed
   валидация + прокладка в `NodeSpec`); фаза B: захваты Edge/Chrome/Firefox 23.12 сделаны и разобраны
    (карточки внедряются); SAFARI/IOS/ANDROID Captured **отложен** — физический
    блокер (нет браузеров на Windows), LAN-стенд + действие владельца,
    инструкция на рабочем столе; до захвата Synthetic-карты + интероп-
    доказательство (правило отложения D-36).

**P1 (PROTO-02, этап 6):** VMess, Trojan, SS/2022, Hysteria2, TUIC, AnyTLS;
WireGuard + AmneziaWG (решение D-30 по `ring` → aws-lc-rs до реализации).

**P2 (паритет транспортов Mihomo-конфигов):** WebSocket, HTTPUpgrade, gRPC,
самостоятельный `network: h2`; затем KCP/mKCP (низкий приоритет).

**P3 (этапы 7–11 по ROADMAP):** DNS-рантайм, маршрутизация/группы, TUN, DPI.

**Наблюдения D-34 (без немедленного включения):** ShadowQuic, MeKya, SSR,
JLS/ReTLS/TLS-Mirror, ECH, SOCKS5/HTTP-клиент — кандидаты на оценку по D-26
при появлении запроса владельца или в подписках (D-29-мониторинг).
