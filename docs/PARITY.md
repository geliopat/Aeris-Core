# PARITY — матрица паритета фич Xray + Mihomo ↔ Aeris

Инструкция владельца 2026-12-23: «должен быть полный набор фич из xray и mihomo,
но написанный на расте нативно» — ретроактивно (распространяется и на уже
сделанное). Метод: чистая комната по D-26 (наблюдение семантики конфигов и
поведения на проводе; код эталонов не переносится), D-34 (полезные фичи —
через оценку по D-26 + доказательство интеропом + порядок этапов ROADMAP).

Бейзлайны (D-29, закреплены в `upstream/sources.json`):

- Xray-core `cb0b20e` (тег `v26.12.22`, 2026-12-23);
- Mihomo ветка `Meta` `af0c8cd6` (v1.19.35, сборка FlClashX `64d0ef0`);
- состояние Aeris — по STATUS.md на 2026-12-23 (этапы 1–5 закрыты, этап 6 начат);
  **аудит D-43** (2026-12-24, после полного закрытия этапа 8): сверка этапов 1–8
  с матрицей, актуализация строк по факту мерджей PR #38–#42 — раздел «9.
  Аудит D-43».

Легенда статусов: ✅ есть и проверено | 🟡 частично | ❌ нет | ⛔ серверная
сторона эталона (клиенту не нужна) | ⬜ вне скоупа клиента (третьи сети и т.п.)

## 1. Протоколы (исходящие)

| Протокол | Xray | Mihomo | Aeris | Этап / примечание |
|---|---|---|---|---|
| VLESS | ✅ | ✅ | ✅ полный (кодек побайтово против Go-оракла, клиент, TLS, Vision, connect, CLI; **XUDP-сессия ЗАКРЫТА 12-44 (P2):** sugar `packet-encoding` (`vless.go:476-487`: `packetaddr`/`packet` → packet-addr-ветка; ИНАЧЕ/ПУСТО → XUDP) + Mux-заголовок БЕЗ адреса (`vless.go:460`, `conn.go:84-115`) + XUDP-фреймы (переиспользование верифицированного кодека `aeris_vmess::xudp`; globalID — нулевой/опущен, документированная аппроксимация: мост не протакивает source-адрес); гейты `!udp`/`packet_addr`/`!xudp` — до диала; проводка `tun_bridge` (прямой + carried-путь); живая wire-верификация — прогон §6/§7) | этап 5 закрыт; каскад `dialer-proxy` для vless-носителя — ЗАКРЫТО 12-40a (C23c): нода диалится поверх сессии несущего (паритет mihomo `base.go:212-215` + `vless.go:350` — нижний диал на эндпоинт ВНЕШНЕЙ ноды через `proxydialer`); носители — WG-нога (`WgLegCarrierStream`) / vless-нода (`BridgeCarrierStream` — асинхронная поверхность мостовых очередей, без новых потоков); имя вне носителей — честный отказ. **Границы P2 (12-44):** packet-addr-консумпция (packetaddr-фрейминг) — ОТДЕЛЬНЫЙ трек (честный Unsupported-гейт); smux-приоритет над XUDP-путём сохранён (эталон оборачивает XUDP-ноду пулом — smux-консумпция P6) |
| VMess | ✅ | ✅ | ✅ срез A (P1, PR #43): кодек побайтово против Go-оракла sing-vmess/mihomo (36 векторов + capture 20/20 + примитивы + живой verify-rust 7/7), security 1/3/4/5 + опции chunk-stream/chunk-mask/global-padding/authenticated-length, сессии TCP/UDP/XUDP/packet-addr, диспетч `aeris-connect::vmess` (TCP+TLS; резолв uuid — паритет gofrs v5.4.0 + UUIDv5(Nil)-фолбэк через aws-lc-rs SHA-1), **интероп PASS против реального Xray** (AEAD TCP/UDP, `vmess_interop.rs`) | **A1 закрыта 26.12**: VMess+REALITY (TCP+UDP) интероп 4/4 (`reality_compose_interop.rs`, §3). **A3 закрыта 26.12**: NTP-время — крейт `aeris-ntp` (глобальный офсет-стор + чистый SNTP-клиент + сервис-луп; паритет mihomo `ntp` @ `af0c8cd6` + sing `common/ntp` v0.5.9; тройной оркл Go≡Python≡Rust, 36 векторов `ntp-vectors.json`; квирки-паритет: случайный TransmitTime + перезапись OriginTime + Q32.32 раундинг/переполнение >2036 + 5-с дедлайн + 3 попытки + стоп→сброс офсета; `Response.Validate` НЕ вызывается — паритет mihomo); проводка: `HandshakeMaterial::generate_with_time` (aeris-vmess, `generate()` делегирует — байт-идентично) + 8 коллсайтов `aeris-connect::vmess` + REALITY session-id timestamp (`aeris-reality`; паритет mihomo `ntp.Now`); интероп 3/3 против реального Xray `cb0b20e` (`vmess_ntp_interop.rs`, оркестратор §4t): корректное время через сервис → PASS; офсет ±150 с → отказ сервера («invalid timestamp, perhaps unsynchronized time», окно ±120 с `aead/authid.go:110`) → EOF на первом I/O; REALITY `maxTimeDiff=30000` + skew 60 с → сервер отвергает сессию (fallback на dest) → клиентский хендшейк падает, корректное время → PASS. **D-46 аудит (29.12) актуализировал:** конфиг-блок `ntp:` ЗАКРЫТ 11-6 (структурная форма паритета RawNTP + рантайм-хаб `aeris-core::ntp_hub`); план цепочки `dialer-proxy` ЗАКРЫТ 11-4b (`deferred_apply::DialerChainPlan`; циклы — fail-closed; привязка NTP-диалера — этап 12); `write-to-system` — этап 12 (элевация — STATUS); rustls `current_time` — открытый фоллоу-ап D-36. VMess+XHTTP+REALITY — ПЕРЕВЯЗКА D-46: очередь P2 (§2) закрыта без этой композиции → отдельный срез по решению владельца (компоненты интероп-доказаны попарно). Прод-смок VMess-узлов — D-36 фоллоу-ап (нет в подписке); транспорты — P2 (§2, закрыты) |
| Trojan | ✅ | ✅ | ✅ срез B (P1, PR #44): кодек побайтово против Go-оракла Xray `cb0b20e` (6 ключевых + 4 TCP + 3 UDP + 6 edge векторов; независимая Python-верификация — ноль расхождений; кросс-сверка Mihomo `af0c8cd6` байт-в-байт), сессии TCP (сырые байты после заголовка запроса)/UDP (ассоциация с фиксированным назначением, потолок чтения 8192), диспетч `aeris-connect::trojan` (TCP+TLS; секреты редуцированы в Debug), **интероп PASS против реального Xray** (TCP-эхо + UDP 17/4096 байт + fail-closed, `trojan_interop.rs`), прод-стенд 2/2 (HTTP 200 + UDP DNS) + браузерный раунд (ручная реплика владельца) | **A1 закрыта 26.12**: REALITY-композиция для Trojan-нод (TCP-эхо + UDP 17/4096 сквозь `RealityTunnel`, `reality_compose_interop.rs`, §3); парити-программа **A7 закрыта** — полный объём надстроек mihomo `TrojanOption` @ `af0c8cd6`: `ech-opts` (общий модуль `ech.rs`, прод-путь `trojan_client_tls` — ECH НА БИЛД-ТАЙМЕ); `ss-opts` (крейт `aeris-shadowsocks-core` 23/23 — чистая комната `transport/shadowsocks`, семейства текущего графа, отложенные — `Unsupported` fail-closed (очередь A2 закрыта — строка 28); проводка `TrojanDataStream`: после TLS, перед заголовком, паритет `streamConnContext`:180-183); `shadow-tls-opts` v1/v2 (крейт `aeris-shadowtls-core` 13/13 — `HashTee`/`V2Stream`; проводка `dial_transport`; ECH-приоритет D-A7-3; ALPN-матрица `transport_alpn`; лупбэк 2/2 — серверная семантика v2-эхо; `version: 3` → `Unsupported` строже mihomo, форк-ворк-айтем D-A7-3); `restls-opts` — `Unsupported`, физический блокер D-36 (полный форк crypto/tls с record-эмуляцией ~500KB); `jls-opts` — отложен как форк-ворк-айтем (≥2 хуков форка за границей D-33 — решение владельца); не-tcp транспорты (tcp/ws/grpc) — закрыты срезом P2-I, регрессия стенд-раундом A7 :61101 4/4 PASS (инертный путь: tcp/grpc/ws HTTP 200 + udp DNS) |
| Shadowsocks | ✅ | ✅ | ✅ срез A2 (парити-программа): крейт `aeris-shadowsocks-core` — чистая комната mihomo `transport/shadowsocks` @ `af0c8cd6` + sing-shadowsocks2 v0.2.8 + Xray `cb0b20e` (источники прочитаны построчно): KDF MD5-каскад; реестр T1 (AEAD_AES_{128,192,256}_GCM + AEAD_{,X}CHACHA20_POLY1305 + алиасы PickCipher — интероп-паритет Xray) + T2 (AES-{128,192,256}-{CTR,CFB}, RC4-MD5, CHACHA20-IETF, CHACHA20-оригинал 8B, XCHACHA20 24B + расширение владельца RC4 :5517); AEAD-фрейминг (чанки ≤ 0x3FFF, LE-нонс-цепочки 12/24B, snell-чанк, `ZeroChunk` fail-closed) + стрим-фрейминг (CFB128/RC4 — чистая комната, ноль новых узлов графа); TCP-сессия (addr-прелюдия SOCKS5-стиль ПЕРВЫМ write-направлением; чтение — чистый поток БЕЗ addr); UDP-кодек (соль‖Seal(нулевой нонс) / IV‖свежий XOR на датаграмму, лимит 65535); двойной оркл 26.12 (Go stdlib + форк metacubex/chacha ≡ независимый Python — 15 векторов байт-идентичны); диспетч `aeris-connect::shadowsocks` (eager-парсинг; DUMMY/plugin/UOT/non-tcp/ss2022/T3 — fail-closed); ss-opts Trojana наследует реестр целиком | T3 (17 mihomo-only экзотов) + SIP003-плагины — задокументированное расхождение (решение владельца :5519-5522); UOT — отложен (A8/этапы 9/11/12); стенд-раунд не проводился (:5191 — оракул-векторы, без стенда); CHACHA20-orig/XCHACHA20-поток — паритет < 2^32 блоков (256 GiB/направление); голый `RC4` — вне реестров орклов (:5517) |
| Shadowsocks-2022 | ✅ | ✅ | ✅ срез C (P1, PR #45): кодек побайтово против Go-оракла Mihomo `sing-shadowsocks2 v0.2.8` (первичный, 18 векторов) + кросс-сверка Xray `cb0b20e` (вторичный, 32 вектора); независимая Python-верификация — ноль расхождений (389 побайтовых проверок), KDF-паритет доказан кросс-форком; три метода `2022-blake3-{aes-128-gcm, aes-256-gcm, chacha20-poly1305}`, EIH multi-PSK (блок i = хеш `psk[i+1]`), фрейминг `Seal(BE16(len)) ‖ Seal(data)`, cancel-safe рид-путь (репро-тест `select!`-гонки), сессии TCP (ленивый ответ, padding 1..=900)/UDP (строгие транзиции, session_id = первые 8 байт XOF-потока, padding только порт 53), диспетч `aeris-connect::shadowsocks2022` (TCP без TLS — SIP022; UDP bind+фикс. цель; legacy/plugin/UOT/non-tcp — fail-closed), **интероп PASS против реального Xray** (TCP/UDP эхо ×3 метода + неверный PSK + `udp`-флаг, `ss2022_interop.rs`), прод-стенд (UDP DNS-зонд PASS) + браузерный раунд (DOM example.com + выходной IP через туннель) | **A1 закрыта 26.12**: ss2022+REALITY (×3 метода + неверный PSK) и ss2022+TLS (×3 метода) — интероп PASS (`reality_compose_interop.rs`, §3; расширение сверх mihomo-поверхности по Xray-эталону); legacy-шифры — закрыты срезом A2 (строка 28) |
| Hysteria (v1/v2) | ✅ v2 (`hysteria` + `version: 2`; [D-48](DECISIONS.md)); v1-протокол — нет (v1 — только транспорт, §2) | ✅ hysteria + hysteria2 | ✅ срез D (P1, PR #46): крейт `aeris-hysteria2` — полный транспортный стек (QUIC quinn + TLS rustls/aws-lc-rs + auth h3 + обфускация salamander/gecko + CC brutal + сессии TCP/UDP); двойной оркл Xray `cb0b20e` + sing-quic/mihomo (96 векторов, кросс-форковый паритет); **интероп PASS против реального Xray** 6/6 (включая фикс взаимной блокировки brutal-окна — floor 2×MTU, отклонение 8 задокументировано); прод-стенд — оффициальный сервер v2.14.1 `9e09913`: матрица 6/6 × 4 конфигурации + обфускация 4/4+4/4 + браузерный раунд 2/2; спайк ChromeParrot/ECH — вне матрицы паритета Hysteria2 (кандидат D-34-мониторинга, STATUS) | Диспетч-интеграция закрыта срезом G (PR #49, merge `62a3e09`); парити-программа A4: **A4.1 закрыта** — конфиг-поля mihomo `up/down` (точный паритет StringToBps, ~60 оркл-векторов), `cwnd` (датаграммы BBR initial window)/`bbr-profile` (принят, инертен), `udp-mtu` (проактивная фрагментация + реактивный ретрай), QUIC-окна `stream-receive-window`/`connection-receive-window` (юнит-гейты + стенд-раунд :61104 7/7); **A4.2 закрыта** — port hopping: официальная udphop-семантика (новый локальный сокет + случайный порт назначения + prev-сокет принимает один интервал; сбой сокета → хоп пропускается), парсеры `ports`/`hop-interval` — точный mihomo-паритет (оркл 33+18 векторов; клэмп 0→30/<5→5/end<start→end=start; взаимоисключение с realm-opts); юниты 19 + стенд-раунд :61104 (DNAT-путь 61120 и мульти-порт юнион — TCP+UDP до/после хопа); **RX-rewrite logical remote** — адаптация к quinn (quinn отбрасывает пакеты с неожиданным source; `SetRemoteAddr`-аналога нет; TX — на реальный хоп-порт) — задокументировано в модуле и STATUS; **A4.3 закрыта** — realm-opts (Realms/NAT-traversal): чистая комната `aeris-hysteria2::realm` (8 файлов: punch-wire salt‖`HYRLMv1\0`‖type‖nonce‖padding 33..1057 + обфускация SHA-256(obfKey‖salt), STUN-кодек XOR-MAPPED-ADDRESS, дискавери-ретраи 500ms/2s/4s, punch-цикл 10s/100ms + symmetric-NAT-экспансия, `ControlClient` connect + JSON-транспорт, гонка семейств; диспетчер: server-url/token/realm-id/stun-servers/sni/skip-cert-verify/alpn, control-TLS http/https, взаимоисключение с портами R4); оркл PathEscape+SplitHostPort (50 векторов) + юниты D-54 (46 realm + 12 `a43_*`); **стенд-раунд PASS** (официальный hysteria-realm-server + hysteria v2.14.1 realm-режим + минимальный Go STUN: дискавери→регистрация→punch 27–33 мс→QUIC(h3)→auth→TCP-эхо 64/1024/4096 + семантика DialFailed; UFW не тронут, стенд снесён); **A4.4 закрыта** — ech-opts (Encrypted Client Hello): диспетчер `EchSpec` (enable-гейт mihomo `ECHOptions`; base64-декод ПРИ ПАРСИНГЕ — паритет Go `base64.StdEncoding` проверен эмпирически), DNS HTTPS/SVCB-резолв (тип 65) в `aeris-dns` (SystemResolver; TCP-ретрай только TC/сбой транспорта; первый well-formed-ответ авторитетен), приоритет источника = статика `config` → иначе DNS по `query-server-name ?? sni ?? server` (паритет mihomo), ECH-инъекция НА БИЛД-ТАЙМЕ (форк rustls `with_ech`, TLS 1.3-only автоматически; realm-контроль-канал — БЕЗ ECH); оркл miekg/dns v1.1.63 (V1/V2/V3/V5 + компрессия, вербатим round-trip) + юниты D-54 (37: dns 20 + tls 5 + connect 12); живой DNS-зонд 3/3 (min-ng.test.defo.ie: 72-байтный ECHConfigList X25519 — резолв + конструкция + полный диспетчерский шов); стенд-наблюдение (D-36, не гейт): ECH-клиент против сервера без ECH (:61104) — ФАКТ: outer CH cover-name `public.test.defo.ie` + подмена имени аутентификации после отклонения офера (RFC 9849 §6.1.6) → ошибка имени сертификата доказывает ECH на проводе; P1 остаток: ChromeParrot — D-34-мониторинг (спайк: выполним в quinn+rustls, физических блокеров нет); DNS-источник ECH = SystemResolver (прод-паритет ProxyServerHostResolver — этап A8) |
| TUIC | ❌ | ✅ | ✅ срез E (P1, PR #47): крейт `aeris-tuic` — полный транспортный стек (QUIC quinn + TLS rustls/aws-lc-rs + TUIC-фрейминг v5 + сессии TCP/UDP + heartbeat); оркл mihomo `af0c8cd6` (байт-векторы всех типов кадров, реплей в обе стороны 6/6); кросс-валидация — байт-векторы каноничной серверной реализации wind/Itsusinn `de1ae6a4` + живой прод-стенд v2.5.0: зонд 11/11 (TCP-эхо, UDP оба режима + фрагментация 3000 B, heartbeat, dissociate, наблюдения отказов dial/auth); браузерный раунд 4 запуска (ipleak.net через туннель: до 254KB/раунд + PDF-артефакт 440KB) | Диспетч-интеграция закрыта срезом G (PR #49, merge `62a3e09`); парити-программа **A5 закрыта** — полный объём фич mihomo `tuic`: транспорт-тюнинг (`TransportTuning` в `aeris-tuic`: CC-карта cubic/new_reno/bbr/bbr_meta_v1/v2 — ""/неизвестное→None NO-OP (расхождение: mihomo-дефолт = cubic+гибрид reno, quinn-дефолт = чистый cubic), bbr `cwnd`→`initial_window`=cwnd×1280 (v2-приближение psz→1280 задокументировано), эффективные окна ВСЕГДА (D-A5-7 КОРРЕКЦИЯ: `recv-window-conn`=STREAM 15728640, `recv-window`=CONNECTION 67108864 — имена mihomo обманчивы; у quinn один VarInt MAX-семантики, граница 2^62−1 fail-closed протестирована D-54), стримы n+ceil(n/10) дефолт 110, кадр датаграмм relay0+27 клэмп ≤1400 дефолт 1279, MTU-дискавери, heartbeat→QUIC keep-alive паритет (tuic.go:213; нулевой heartbeat→10s фолбэк)); `udp-over-stream-version` валидация БЕЗУСЛОВНО (0→1, {1,2} валидны, иное→`InvalidField` — паритет tuic.go:240-246); disable-sni (`enable_sni=false` + `SkipVerifyDelegatedSignatures` — паритет Go InsecureSkipVerify, верификатор извлечён в общий `skip_verify.rs`); ECH через общий модуль `ech.rs` (извлечение из hysteria2.rs, публичный API сохранён: `aeris_connect::EchSpec`/`resolve_ech_mode`); прод-путь `tuic_client_tls` (профиль+ECH+disable-sni); юниты D-54: aeris-tuic 30/30 + aeris-connect 167/167; стенд-раунд :61108 (v2.5.0) 4 вектора: базовый+дефолтный тюнинг (TCP-эхо), явный тюнинг (TCP+UDP-эхо), disable-sni (TCP-эхо) — PASS; ECH-отказ — честное наблюдение (alert 121); **паритет ECH-отказа ПОДТВЕРЖДЁН**: оба стека fail-closed (форк rustls tls13.rs:1535-1542 ≡ `metacubex/tls` common.go:846-849 + handshake_client_tls13.go:151-153 ECHRejectionError; ветка verifyServerCertificate — классификация ошибки против cover-имени, НЕ продолжение; mihomo без RejectionVerify/фолбэка; предыдущая гипотеза «mihomo продолжает» опровергнута полной сверкой источников — правка TLS-стека не требуется); ECH-приёмка — ЗАКРЫТА (d5, 26.12): пир = локальная сборка mihomo из эталонных исходников (`MetaCubeX/mihomo@af0c8cd6`; эталонный FlClashCore.exe непригоден как самостоятельный пир — IPC-труба GUI); живой гейт `aeris-connect/tests/ech_live_gates.rs` (env `AERIS_ECH_STAND`) — 3/3 PASS: валидный конфиг принят (ECH-wire-формат валиден для эталонного парсера `metacubex/tls@v0.1.9`), чужой ключ = мягкий откат эталона к внешнему CH (`processECHClientHello` → outer, БЕЗ алерта — неразличимо от приёмки на уровне рукопожатия, честная фиксация), контроль без ECH; серверный флаг приёмки (`ConnectionState.ECHAccepted`) — внутреннее состояние, внешняя наблюдаемость исчерпана возможностями эталона; прежний физический блокер действовал только для пары tuic-server v2.5.0 / Xray; сохраняющиеся отклонения: token (v4)/fast-open (TFO)/reduce-rtt (0-RTT)/udp-over-stream (UoT) — `Unsupported`; bbr-profile/request-timeout инертны; P1 остаток: 0-RTT — вне матрицы (оценка по D-26 при запросе) |
| AnyTLS | ❌ | ✅ | ✅ срез F (P1, PR #48): крейт `aeris-anytls` — полный транспортный стек (TCP+TLS rustls/aws-lc-rs (D-30) + фрейминг v1/v2 + аутентификация sha256(password) + мультиплексор + пул сессий (переиспользование ≤5s→30s, паритет mihomo) + UDP через UoT); оркл mihomo `af0c8cd6` (байт-векторы кадров/auth/padding/UoT, реплей в обе стороны 10/10); прод-стенд — референсная реализация anytls-go `fd6167a` (лицензионного гранта нет → строго тест-инфраструктура, [D-47](DECISIONS.md); пин `250d52f`): зонд 10/10 (включая крупную передачу 3×70000 B — найден и исправлен клиентский баг flush), браузерный раунд авто (эгресс ipify = IP стенда 80.87.199.150 vs хост 88.206.60.51; PDF 459KB/3.5MB через туннель) + ручная реплика владельца (193 CONNECT / 88 DONE, пик пула 101 сессий) | Диспетч-интеграция закрыта срезом G (PR #49, merge `62a3e09`); парити-программа **A6 закрыта** — полный объём фич mihomo `AnyTLSOption` @ `af0c8cd6`: `ech-opts` через общий модуль `ech.rs` (прецеденты A4.4/A5: enable-гейт, base64-декод при парсинге, `query-server-name ?? sni ?? server`; прод-путь `anytls_client_tls` — ECH НА БИЛД-ТАЙМЕ, TLS 1.3-пин; AnyTLS без `disable-sni` — проще среза tuic); крейт не менялся (ECH — билд-тайм `Arc<ClientConfig>`); shadow-tls/restls/jls остаются `Unsupported` (§2, D-34-мониторинг; взаимоисключение anytls.go:140-152 задокументировано); trust-поля (`skip-cert-verify`/`fingerprint`/`certificate`/`private-key`/`name-cert-verify`/`client-fingerprint`) и BaseOption-поля диалера — домен вызывающей стороны/ядра (прецедент tuic); юниты D-54: aeris-connect 170/170; стенд-раунд :61107 (anytls-go) 5/5 PASS (базовый TCP-эхо; UoT UDP-эхо LIVE; `udp:false` → Unsupported без сетевого I/O; параметры пула регрессия); ECH-наблюдение (D-36): anytls-go ACTIVELY ОТВЕРГАЕТ ECH (`ServerRejectedEncryptedClientHello` → фатал коннекта) — паритет с семантикой A5-коррекции (успех только при согласованном ECH, фолбэка нет — `metacubex/tls` common.go:846-849); P1 остаток: AnyTLS-ноды в подписке — прод-смок фоллоу-ап D-36 |
| ShadowQuic | ❌ | ✅ | ❌ | вне PROTO-02; кандидат D-29-мониторинга |
| WireGuard | ✅ | ✅ | ✅ парити-программа A8 (закрыта 26.12): форк boringtun 0.7.1 без `ring` (D-30; тесты форка 13/13) + крейт `aeris-wireguard` (типобезопасный конфиг с fail-closed валидацией, loopback Noise_XX 8/8); слой сессии `aeris-connect::wireguard` (A8.2 — модель таймеров эталона timers.go: rekey/reject/keepalive с джиттером, троттл initiation, staged-очередь 256, различение keepalive от cookie, адаптивное udpWindow); рантайм-мост `aeris-core::tun_wg` (TUN-форма, абстракция `TunDevice`, graceful-остановка); WFP-уровень + живые гейты (A8.3); CLI `aeris tun wg FILE PROXY [--duration\|--device]` (A8.4); живые гейты на стенде с реальным трафиком PASS | P1 закрыт (этап 12, срез 12-17 — решение владельца 30.12: полный скоуп): WG-нога нетстака `aeris-core::wg_leg` (поток → RIPS-адаптер → IPv4-кадры → `WireGuardSession` UDP; нога-драйвер `aeris-wg-leg`); композитный диалер `carrier_dialer` в TUN-пайплайне (ленивый connect ноги при первом диале; WG — IPv4 only, V6-dst — типизированный отказ); allowed-ips — объявление + дефолт-паритет mihomo (0.0.0.0/0 + ::/0); CLI/API — 15-й метод контракта `wg.status` (БЕЗ секретов) + `aeris wg status`; живой гейт `AERIS_WG_LIVE` PASS (композиция: сессия достигает `running` с WG-нодой); устройство-мост `tun_wg` + диагностика `aeris tun wg` — сохранены (паритет wg-quick-формы); мультипуть — N независимых ног (дивергенция задокументирована: `WireGuardSession` однопировая by design — session.rs:25-60); несущее `dialer-proxy` — ЗАКРЫТО 12-17-ii-b: шов датаграммного транспорта `WgTransport` в `aeris-connect` (сокет/мост) + синхронный мост `WgCarrierBridge` поверх UDP-сессии несущего прокси (паритет mihomo `net.Dialer` @ `af0c8cd6`; опросная модель, очереди без новых потоков) |
| AmneziaWG | ❌ | ✅ (amnezia-wg-option + совместимость mihomo-декода A8.5) | ✅ парити-программа A8 (закрыта 26.12): движок обфускации S1–S4/Jc/H1–H4/HPK ChaCha20 RFC 8439 (PR #38) + цепочки I1–I5 (`9fcce1f` — полный паритет с amneziawg-go@`1015ffbe`) + RandomTrailers TX/RX (`8419cd4`; DisableCookies — серверный механизм, клиентская TX-сторона не требует действий) + сверка HPK-раскладки и фиксы обфускационного слоя (A8.1) + приём v1.5 J1–J3/Itime (A8.5) + совместимость mihomo-декода (A8.5: weak-typing, peers[], матрица версий, вложенный блок `amnezia-wg-option`); прод-интероп PASS `fl.sweetyyoba.com` (реинтероп после A8.5: connect-путь + реальный трафик сквозь туннель) + `nt.sweetyyoba.com` (23.12); источники закреплены `1015ffbe` (amneziawg-go [MIT] — семантика clean-room; прежний пин `ea49d58` был ошибкой PARITY — коммита не существует, обнаружено при сверке A8.1), оракл device_v1 `0c1c6f40ecd7` (семантика v1.5) | P1 закрыт (решение владельца 26.12): паритет с `amneziawg-tools`/`amnezia-client` — продуктовый уровень вне P1 (tools = серверные C-инструменты + модуль ядра; client = отложенный этап подключаемых модулей; эталон протокола = официальный amneziawg-go); интеграция — ЗАКРЫТА 12-17 (см. строку WireGuard: AWG-параметры (`amnezia-wg-option`, J1–J3/Itime) проходят через `WireGuardNodeSpec` → обфускация S1–S4/HPK в `WireGuardSession` — тот же носитель WG-ноги нетстака); мультипуть — N независимых ног |
| SOCKS5 (клиент) | ✅ socks | ✅ socks5 | ❌ | вне утверждённого подмножества (CONFIGURATION §6); D-34-мониторинг; D-46 аудит: этап 11 закрыт без вопроса владельцу — вопрос ставится при запросе/подписке |
| HTTP-прокси (клиент) | ✅ http | ✅ http | ❌ | аналогично SOCKS5 |
| SSR | ❌ | ✅ ssr | ❌ | вне PROTO-02 и вне Xray-матрицы; D-34-кандидат (низкий приоритет) |
| Snell / Mieru / Sudoku / TrustTunnel / GOST-relay / SSH / OpenVPN | ❌ | ✅ | ❌ | вне PROTO-02; сторонние/экспериментальные; D-34-мониторинг |
| Tailscale / ZeroTier / EasyTier / Masque | masque ✅ | ✅ все | ⬜ | сторонние overlay-сети; вне скоупа ядра (уточнить владельца при необходимости) |
| Freedom / Blackhole / Loopback / Dokodemo / DNS-прокси | ✅ | ✅ (direct/reject/dns/rematch) | ✅ (BUILTINS `DIRECT`/`ZAPRET`/`DIRECT-NO-ZAPRET`/`REJECT`/`REJECT-DROP`/`PASS` распарсены в `aeris-config`; движок первого совпадения — этап 8 закрыт; рантайм-применение — этап 11 закрыт: `tun_pipeline` различает DIRECT/ZAPRET/DIRECT-NO-ZAPRET/REJECT/REJECT-DROP/группа) | рантайм-применение маршрутизации — ЗАКРЫТО (D-46 аудит: этап 11 — 11-1a адаптер `assembly`, 11-1c прод-путь `vpn_session_builder`, 11-3a DIRECT-нога — контракт C.7d3 закрыт, `route-exclude-action: drop\|direct\|pipeline` — D-58) |

## 2. Транспорты

| Транспорт | Xray | Mihomo | Aeris | Этап / примечание |
|---|---|---|---|---|
| TCP | ✅ raw | ✅ | ✅ (+dual-stack проба, capacity) | этап 3/5 |
| XHTTP (splithttp) | ✅ | ✅ | ✅ все 4 режима × h1/h2(Chromium)/h3; интероп с реальным Xray | этап 5 закрыт |
| XHTTP + REALITY (stream-one) | ✅ (только TCP-ветка, `hub.go:554-563`) | ✅ | ✅ **интероп PASS 23.12** (`aeris-connect/tests/xhttp_reality_interop.rs` против реального Xray `cb0b20e`: живой HMAC + Chromium h2 через адаптер `RealityStream`); h3 — структурно не поддержан эталоном (`hub.go:485-539` без reality-обёртки), fail-closed `Unsupported` | P0 закрыт |
| XHTTP + REALITY (stream-up) | ✅ (GET+POST пары по sessionId на пути, `hub.go:158-209`) | ✅ | ✅ **интероп PASS 23.12** (`xhttp_reality_streamup_interop.rs`: две REALITY-соединения, даунлинк `[00,00]`+байт-в-байт эхо; контракт сырого даунлинка — паритет с `connect_xhttp_reality`) | P0 закрыт |
| XHTTP + REALITY (packet-up) | ✅ | ✅ | ✅ **интероп PASS 23.12** (`xhttp_reality_packetup_interop.rs`: GET+POST(seq=0) пары по `path/{sessionId}/{seq}`, даунлинк `[00,00]`+байт-в-байт эхо — тот же контракт заголовка, что у stream-up); явный `mode: packet-up` (эталон авто-резолвит только в stream-one) | P0 закрыт |
| WebSocket | ✅ websocket | ✅ ws-opts | ✅ срез P2-H (PR #50, merge `04f43ca`): крейт `aeris-websocket` — RFC 6455 clean-room, побайтовый паритет хендшейка с Go 1.27.1, `MAX_FRAME_LEN` 16 MiB, duplex-стрим; интероп 5/5 против реального Xray + стенд-раунд + браузерная реплика | паритет закрыт |
| HTTPUpgrade | ✅ httpupgrade | ✅ (v2ray-http-upgrade поверх WS) | ✅ срез P2-H (PR #50): флаг `v2ray-http-upgrade` в ws-opts; интероп против реального Xray (инбаунд читает `httpupgradeSettings`) | паритет закрыт |
| HTTP (plain) | ❌ (удалён в Xray 26 → XHTTP stream-one) | ✅ http-opts | ✅ срез P2-H (PR #50): `plain_http.rs` — побайтовый паритет первого запроса с оркл `metacubex/http`; mock-сервер + оракл-векторы; trojan `network: http` → fail-closed отказ | паритет закрыт (решение владельца — вариант «а») |
| gRPC (GUN) | ✅ grpc (Xray 26 — настоящий grpc-go: путь `/<serviceName>/Tun`, `Hunk{data=1}`; деприкейт-варнинг) | ✅ gun @ `af0c8cd6` (`ServiceNameToPath` = `"/" + name + "/Tun"` — путь совпал с Xray 26) | ✅ срез P2-I: крейт `aeris-gun` (вендоренный форк h2 =0.4.21, ноль новых узлов графа); интероп 5/5 против реального Xray + стенд 3/3 + браузерная реплика 3/3 (владелец); рантайм-PING закрыт (A10 26.12): PING на read-idle + дедлайн PONG 15 с (паритет оркл-форка `metacubex/http`; инлайн-архитектура — остаточные расхождения D-36 задокументированы в модуль-доке); форк h2 НЕ менялся (публичный API `ping_pong()`/`send_ping`/`poll_pong` существует апстрим — прежняя посылка разрыва была неверна); гейты: лупбэк фрейм-тэп каденции + мёртвый пир → `PingTimeout` + LIVE `ping-interval=310` против реального Xray grpc-go (серверный `MinTime` 5 мин — страйки не срабатывают, туннель жив); разрывы: рантайм-пулинг (отложен), h2c/no-grpc-header (отклонены/вне скоупа) | паритет закрыт (A10) |
| HTTP/2 (h2-транспорт) | ❌ (Xray 26 отвергает `h2`/`h3`/`http` как удалённые) | ✅ h2-opts (mihomo-only; носители — vless/vmess, у trojan h2-транспорта нет) | ✅ срез P2-J: крейт `aeris-h2` — clean-room паритет `transport/vmess/h2.go` @ `af0c8cd6` + форк `metacubex/http` v0.1.8 (`3ffb994`): PUT-стрим, случайный `:authority` из `h2-opts.host` (пустой список → дефолт `www.example.com` — кривая mihomo `Default()`), `:path` пустой → `/`, `accept-encoding: identity`, `user-agent: Go-http-client/2.0`, БЕЗ content-length (потоковое тело); ALPN хардкод `["h2"]` (нодный `alpn` игнорируется); SNI = servername ?? хост узла; trojan `network: h2` → fail-closed отказ; отклонение от оркл: гейт `:status == 200` (fail-closed, прецедент GUN — оркл статус не сверяет); реконнект-ветка оркл мертва (форк никогда не ставит `Response.Close` в h2) → один PUT-стрим на коннект; интероп: мок-сервер + оракл-векторы головы (прецедент среза H) + стенд 4/4 против официального оркла Xray v24.11.30 (последний релиз с h2-сервером, удалён в `ae62a0fb`; зонд vless/vmess TCP+UDP) + браузерная реплика D-49 (ipleak.net, «работает») | паритет закрыт (mihomo-only фича) |
| KCP / mKCP | ✅ kcp | ✅ mkcp/kcptun | ✅ срез P2-K: крейт `aeris-kcp` — clean-room паритет `transport/mkcp` @ `af0c8cd6` (сегментный wire: conv/cmd/option BE, timestamp/number/sendingNext/payloadLen, ACK-окна, CmdOnly, RTT-оценка srtt/rttVar с квирком «ACK с номером 0 не обновляет RTT», flush-цикл TTI, idle/terminating-таймауты, cwnd×20 при Congestion, PING 3000 мс; обёртки simple-auth `[fnv1a32][len BE][plain]` + xorfwd и AES-128-GCM `sha256(seed)[:16]` с 12B nonce; заголовки none/srtp/utp/wechat-video/dtls/wireguard); носитель — **только vmess** (`network: mkcp`/`kcp`), VLESS/trojan mkcp — fail-closed отказ (прецедент REALITY-гейта); kcptun — заблокированный носитель (отдельный протокол плагина classic-Shadowsocks, задокументировано); Xray-сервер (`kcpSettings` + `finalmask.udp` `mkcp-legacy`) покрывает все три формы масок: simple / AES-GCM (`value`) / srtp-заголовок (`header`); **порядок масок Xray — JSON `[auth, header]`** (`NewFinalMask` реверсит список → wire `[header][sealed]` — подтверждено Go-зондом на оркле Xray 26, иначе сервер берёт 4 байта заголовка из области подписи → `invalid auth`); интероп: оракул-фикстуры 44 вектора (Go-оркл харнесс, коммитятся) + стенд 4/4 (default/seed/header/комбо GCM+srtp: эхо-байты, egress IP стенда, example.com HTTP 200) + браузерная реплика D-49 4/4 (209 CONNECT, владелец подтвердил «работает» в каждом режиме) | паритет закрыт (DPI-чувствительный транспорт; низкий приоритет — см. D-42) |
| QUIC/HTTP-3 (самостоят.) | ❌ (транспорт УДАЛЁН: #3754, 03.09.2024, коммит `9a953c07` — до бейзлайна `cb0b20e`; бейзлайн отвергает `network: quic` явным сообщением миграции «removed and migrated to XHTTP stream-one H3», exit 23 — эмпирически 26.12) | ❌ (quic-сеть vless/vmess никогда не существовала — `git log -S 'case "quic"' -- adapter/` пуст @ `af0c8cd6`; сети vless: tcp/ws/http/h2/grpc/xhttp, vmess:+mekya/mkcp/kcp/xudp/packetaddr; QUIC-протоколы hy2/tuic/shadowquic — отдельные строки) | ✅ паритет по отсутствию (A9, 26.12): путь миграции Xray покрыт — h3-транспорт (`aeris-xhttp-transport`, интероп `xhttp_h3_server` против реального Xray: ALPN h3 → QUIC/UDP сервера, `splithttp/hub.go` `isH3`) + режим stream-one (`xhttp_reality_interop` auto→stream-one, `xhttp_interop`); самостоятельный QUIC-транспорт VLESS — вне скоупа (нет эталона ни у одного; AGENTS §1 «не расширять scope») | A9 закрыта как паритет по отсутствию 26.12; легаси-совместимость (серверы ≤v24.8) — **решение владельца 29.12.2026: НЕ нужна, не реализовывать (D-59)**; вопрос закрыт |
| MeKya | ❌ | ✅ mekya-opts | ❌ | вне Xray; D-34-кандидат |
| Hysteria/Masque/ShadowQuic-транспорты | ✅/—/— | ✅ | ❌ | см. протоколы |
| JLS / ReTLS / TLS-Mirror обёртки | ❌ | ✅ (jls-opts, restls-opts, tlsmirror-opts) | ❌ | экспериментальные; D-34-мониторинг; разведка trojan-носителя (A7): restls — физический блокер (D-36: `metacubex/restls-client-go` — полный форк crypto/tls с record-эмуляцией + скриптовым движком ~500KB; эквивалентного механизма в нашем стеке нет — форк rustls: ClientHello-байты + ECH); jls — отложен как форк-ворк-айтем (≥2 хуков форка: контроль ClientHello random + raw ServerHello + HRR-детект — поверхность за границей D-33; решение владельца по расширению) |
| ECH | ✅ ech.go | ✅ ech-opts | ✅ клиентский (A4.4: hy2 `ech-opts` + A5: tuic `ech-opts` + A6: anytls `ech-opts` + A7: trojan `ech-opts`; форк rustls `with_ech` НА БИЛД-ТАЙМЕ, TLS 1.3-only; DNS HTTPS/SVCB-резолв тип 65 в `aeris-dns`; приоритет статика→DNS; общий модуль `aeris-connect::ech`; trojan: приоритет ShadowTLS > ECH — D-A7-3, паритет StreamTLSConn) | отказ сервера — fail-closed паритет `metacubex/tls` (alert 121 / ECHRejectionError, сверено 26.12 по полному исходнику форка); серверная ECH в эталонных бинарях-стендах отсутствует (tuic-server v2.5.0 / hy2 v2.14.1 серверной конфигурации не имеют), НО mihomo серверную ECH имеет (`listeners:` tuic/anytls с `ech-key`; верхняя секция `tuic-server:` НЕ маппит ech-key — `parseTuicServer`) — приёмка ЗАКРЫТА живым гейтом d5+d6 (`aeris-connect/tests/ech_live_gates.rs`; пир = локальная сборка mihomo@af0c8cd6 с РЕАЛЬНОЙ ECH-терминацией `listeners:` tuic/anytls/hy2 + `ech-key`): 9 векторов (3 протокола × валидный/чужой-ключ/контроль), **9/9 PASS**. **Честная коррекция d6**: wrong-key-векторы d5 были ЛОЖНОПОЛОЖИТЕЛЬНЫ — TUIC клал `ech-opts` без `enable: true` (enable-гейт делал блок инертным → ECH НЕ форкался), AnyTLS не делал рукопожатия (ленивый пул `connect_anytls` — хендшейк только при `create_stream`); в d6 исправлено (TUIC `enable: true`; AnyTLS — реальный хендшейк `connect_anytls_tcp`). Семантика «чужой ключ» переформулирована (решение владельца 26.12): сервер эталона при нерасшифруемом ECH делает мягкий откат к внешнему CH (`processECHClientHello` → `return outer`, без алерта), но КЛИЕНТ эталона (metacubex/tls) И наш форк при отсутствии подтверждения приёмки рвут коннект — алерт 121: `ECHRejectionError` (metacubex/tls `handshake_client_tls13.go:151-153`, `ech.go:500`) ≡ `ServerRejectedEncryptedClientHello` (форк `tls13.rs:1540-1542`); векторы ожидают СТРОГИЙ ОТКАЗ (подтверждено 9/9 на всех трёх протоколах). Мягкий откат — свойство СЕРВЕРА, строгость — КЛИЕНТА |
| Finalmask (TURN и пр.) | ✅ | ❌ | ❌ | серверная внутренность Xray; наблюдение, не клиентская фича |

## 3. TLS / REALITY / фингерпринты

| Фича | Xray | Mihomo | Aeris | Примечание |
|---|---|---|---|---|
| TLS 1.2/1.3 | ✅ | ✅ | ✅ rustls =0.23.49 + aws-lc-rs (D-30) | этап 4 |
| REALITY (TLS-хендшейк, HMAC) | ✅ | ✅ | ✅ живой HMAC-верификатор, интероп PASS | этап 5 |
| REALITY + XHTTP | ✅ (TCP-only) | ✅ | ✅ stream-one интероп PASS 23.12 | см. §2 |
| REALITY-композиции VMess/Trojan/SS2022 + SS2022-TLS | ✅ (dialer-обёртка, `raw/hub.go:112`) | ✅ VMess/Trojan (`reality-opts`); ❌ SS (нет полей) | ✅ **A1 закрыта 26.12**: `aeris-reality::dial::reality_dial` (pump-туннель `RealityTunnel`: duplex 64KiB + bounded mpsc 32×16KiB, честный backpressure, дедлайн только хендшейк); VMess+REALITY (TCP-эхо + UDP-ассоциация), Trojan+REALITY (TCP-эхо + UDP 17/4096), SS2022+REALITY (×3 метода + неверный PSK), SS2022+TLS (×3 метода) — интероп 4/4 PASS против реального Xray `cb0b20e` (`reality_compose_interop.rs`); SS-композиции — расширение сверх mihomo-поверхности по Xray-эталону (`proxy/shadowsocks/client.go:70`); VMess+XHTTP+REALITY — перевязка D-46 (очередь P2 закрыта без композиции → отдельный срез по решению владельца; компоненты интероп-доказаны попарно). **A3 26.12**: session-ID timestamp через офсет-стор `aeris-ntp` (паритет mihomo `ntp.Now`, `component/tls/reality.go:71`); интероп `maxTimeDiff`-гейта 3/3 (`vmess_ntp_interop.rs`) | A1 закрыта 26.12; A3: session-ID timestamp + maxTimeDiff интероп |
| Vision (xtls-rprx-vision) | ✅ | ✅ | ✅ интероп PASS | этап 5 |
| X25519MLKEM768 (гибрид) | ✅ | ✅ | ✅ в CH (требование REALITY ≥26.9.9) | этап 5 |
| ML-DSA-65 (доп. подпись серта) | ✅ опц. | ✅ | ❌ | сервер по умолчанию выключен (лог Xray); открытый подпункт |
| uTLS-матрица фингерпринтов | ✅ (Preset/Modern/Other: chrome/firefox/safari/ios/android/edge/360/qq + версии 55–155 + randomized-пул с MLKEM) | ✅ (тот же core-набор + randomized, вес chrome6/safari3/firefox1) | 🟡 фаза A ✅ 23.12: реестр `aeris-tls::fingerprints` — карточки `BrowserProfile` с обязательным provenance (захват/дата/источник), lookup по имени, fail-closed валидация в `from_proxy_json` (неизвестные/устаревшие → `Unsupported`); объединение Xray+Mihomo **без устаревших** (решение владельца 23.12: psk/pq-семейство исключено). Рантайм: **только Chromium** (байтово захваченный пресет Edge 22.12–23.12) — документированный интерим: все browser-имена резолвятся в Chromium-карточку до фазы B | **фаза B в работе 23.12** (рантайм-прокладка ✅: профильный ALPN в REALITY-handshake из `config.fingerprint`; профильный cipher+extension order в rustls-клиенте через `system_client_config_with_profile` (определена в `aeris-tls`, `aeris-tls/src/lib.rs:202`; CLI-проводка — `aeris-core`; уточнение M-24) — пакетный XHTTP-TLS путь получает тот же конфиг от вызывающей стороны; **h2-слой**: пер-браузерные SETTINGS через `h2_builder_for_profile` — Firefox-карта получает захваченный набор 23.12 (header table 65536, max frame 131072, initial window 16384, БЕЗ коннект-окна — парциальный паритет задокументирован: Firefox-кривая возвратов коннект-окна иная, фаза C); форк h2: аксессоры `settings()`/`initial_target_connection_window_size()` под тесты проводки; **прод-смок 23.12**: все 6 семейств реестра (chrome/edge/firefox/safari/ios/android) PASS полным путём config→connect против рабочего прода владельца (xhttp+reality stream-one)): живые захваты Edge/Chrome/Firefox (стенд `chcapture`, консенсус-анализ по байтам): **факт 1** — Chromium рандомизирует порядок расширений на каждый коннект (один и тот же набор, разные перестановки; GREASE-плейсхолдеры сверху) → фиксированный порядок в форке = паритет с пресетами эталонов, рандомизация = фаза C; **факт 2** — порядок Firefox стабилен (консенсус 9/12) и **разводится с uTLS-пресетом `firefox_148`** (захват добавляет `cca9/cca8/0023/0022/002d`, теряет `001b`, разворот `c013/c014`) → захват есть ground truth (D-26); **факт 3** — Edge≈Chrome сегодня: разница набора только `ca34`, шифры/группы/ALPN идентичны. SAFARI Captured ✅ 29.12 (LAN-стенд `Desktop\Aeris_CH_capture_LAN_instruction.md`: 40/40 iPhone-захабов, Safari 27.x / iPhone 14 Pro Max / iOS 27.2.1 — байт-идентичны; карта `safari_26_3` на `Provenance::Captured`, ключ реестра сохранён; GREASE есть (форма Chromium), MLKEM768+x25519 в key_share, дрейф шифров c02c/c030 + хвост c008/c012/000a — capture ground truth D-26); ANDROID-захват 29.12 (20/20, Chrome 159.0.8154.112, RedMagic 10 Pro Plus) подтвердил форму CHROMIUM (второй источник); карта ANDROID (OkHttp) — Synthetic, ANDROID_CHROME-дубль не заводится; IOS-карты — Synthetic uTLS@360383f + интероп-доказательство; **фаза C реализована 23.12**: пул с весами Mihomo (chrome 6 / safari 3 / firefox 1; synthetic-формы без веса эталона в пул не входят) + взвешенный CSPRNG-выбор карты на коннект (`fingerprints::resolve_for_connection`, aws-lc-rs rand, детерминированное ядро `pool_pick_weighted` под тесты границ) + пер-коннектный Fisher-Yates shuffle порядка расширений для Chromium-карты (факт захвата 23.12; Firefox-порядок стабилен по захвату — не шейфлится); `random`/`randomized*` имена получают пул-семантику, фиксированные — детерминированный резолв без шейфла; CSPRNG-fallback → детерминированная карта без шейфла (D-35 имитация остаётся включённой); GREASE-срез закрыт 23.12 (см. строку «GREASE» ниже §3); интероп-матрица 7/7 включая `randomized` против реального Xray `cb0b20e` |
| H2-имитация Chromium | ✅ (по умолчанию, `chromium.go`) | ✅ (клиентский h2) | ✅ SETTINGS/окна/приоритет HEADERS/кривая возвратов — все закрыты доказательствами (захват 22.12/23.12, форк h2 `c2920ca`) | D-35 закрыт |
| Браузерные заголовки + контекст fetch | ✅ browser.go | ✅ | ✅ профильная матрица `aeris-xhttp::browser` (chrome/edge/firefox/safari/curl/golang + fetch) | `9da95f8` |
| ALPN в REALITY-CH | ✅ (клиент предлагает) | ✅ | ✅ **закрыто 23.12**: запечатанный CH без ALPN → Go-сервер не выберет h2 (блокер найден при подготовке xhttp+reality). Фикс — `CHROMIUM_ALPN = [h2, http/1.1]` в `build_reality_client_hello` (единственный источник CH); интероп PASS подтвердил | закрыт |
| GREASE (расширения + шифр + группа) | ✅ | ✅ | ✅ **закрыто 23.12** (фаза C, GREASE-срез): форма захвата 23.12 — Chromium: 2 GREASE-плейсхолдера (лид `len=0`, трейл `len=1` + байт payload), GREASE-шифр ПЕРВЫМ в списке шифров, GREASE-группа ПЕРВОЙ в supported_groups; значения из пула `0x0a0a + i*0x1010` через CSPRNG провайдера (при сбое CSPRNG — без GREASE, capture-faithful); Firefox — без GREASE (захват); синтетика — без GREASE. Реализация в форке rustls: поля `ClientExtensions.grease_front_type/grease_back_type/grease_back_payload` + вставка байтов в `encode`; `ClientHelloPayload` — `CipherSuite::Unknown`/`NamedGroup::Unknown` инъекции в `client/hs.rs`; флаг `ClientConfig.browser_grease` (дефолт false); проводка из `BrowserProfile.grease` (только CHROMIUM-карта) в `aeris-tls`. Доказательства: форк-юниты (фрейминг + wire-порядок `0xbaba/0xdada` первыми) 261/261; e2e `connect_with_grease_client_hello_against_real_xray` — реальный Xray 26.12.22 принимает полный формат на rustls-пути; харнесс 13/13; матрица 7/7. **Коррекция 26.12**: исходная реализация рисовала front/back GREASE-типы независимо (`rnd[i]%16`) — с вероятностью 1/16 они совпадали, и серверы Go-семейства (Xray: `seenExts` в `clientHelloMsg.unmarshal`) отвергали ClientHello с дублем типа расширения (fatal `decode_error`, интермиттент ~1/16 browser-соединений против стенда). Настоящий Chrome не дублирует GREASE-значение в одном сообщении. Исправлено: `grease_ext_pair` (уникальная пара из пула, front равномерен, back равномерен по оставшимся 15) + исчерпывающие форк-юниты (26.12: 263/263; browser-цикл 20×2 = 0 фейков) | закрыт 23.12, коррекция 26.12 |
| TLS-trust поля верхнего уровня (`skip-cert-verify`/`fingerprint`/`name-cert-verify`/`certificate`/`private-key`) | ❌ (у Xray нет таких ключей карточки) | ✅ (`component/ca` @ `af0c8cd6`) | ✅ **C6 ЗАКРЫТ 12-40b** (срез 12-40, Q8 «Реализовать потребление» / D-66 п.8): общий модуль `aeris-connect::tls_trust` (`TrustFields`) — парсинг + шейп + загрузка пары НА РАЗБОРЕ КОНФИГА (паритет `GetTLSConfig`); приоритет fingerprint > name-cert-verify > skip-cert-verify + независимый mTLS-шов; пин — SHA-256 ЛЮБОГО сертификата цепи (не-лист-совпадение — цепь с рут-кандидатом `fingerprint.go:34-51`); пара — PEM ПЕРВЫЙ → пути с `IsSafePath`-паритетом (дом/`SAFE_PATHS`); шов `aeris-tls::Trust` в `system_client_config_*_with_trust`; билдеры trojan/hysteria2/tuic/anytls консумируют; tuic `disable-sni` — trust-верификатор приоритетнее skip-верификатора (паритет Go `VerifyConnection` vs `InsecureSkipVerify`); trojan REALITY-ветки — поля НЕ распространяются (иная TLS-поверхность, задокументировано); дивергенции: `SKIP_SAFE_PATH_CHECK` не перенесён (ужесточение), fswatch-хот-релоад — нет, шифрованные ключи — отказ (паритет); тесты: tls_trust 16 + протокольные 10 | закрыт 12-40b |
| Нодный `BasicOption` (`tfo`/`mptcp`/`ip-version`/`interface-name`/`routing-mark`) | ✅ (`adapter/outbound/base.go:193-207` @ `af0c8cd6`; слабый декодер `WeaklyTypedInput` — `adapter/parser.go:11-27`) | ✅ | ✅ **C7 ч.1 ЗАКРЫТ 12-40c** (D-66 п.9): гейт `aeris-config` (слабые формы эталона; нулл = НЕ задано ×5; `routing-mark` — строгая дом-форма, D12-прецедент) + парсинг `DialOptions` в 9 спеках + консумпция: `ip-version` — `IpVersion::select` во всех сайтах резолва (realm hysteria2 — `dual`, не тронут); `interface-name` — бинд `IP_UNICAST_IF` на TCP-диал-сайтах (`connect_node_stream` / `Transport::connect_tcp_bound` — акаунтинг сохранён; ТОЧНЫЙ резолв имени, ошибка пропагирует — паритет `ErrIfaceNotFound`); `tfo` — ЗАКРЫТ 12-40d (ленивая early-data обёртка `LazyTfoStream`: диал на первом непустом `Write`, байты — early-данные ConnectEx, ошибки пропагируют, ретрай после отказа, дедлайн 5s от создания обёртки; прямые REALITY-сайты — `NodeStream::Tfo`, транспортные — `Transport::connect_tcp_tfo`; гейт `supports_tfo()`, Win<1607 тихий no-op; `TfoDeferred`-предупреждение снято); `mptcp` — тихий no-op; `routing-mark` — честный warning композиции (`NodeWarning` + eprintln); разрывы (задокументированы): QUIC/WG-UDP `interface-name` — не биндится; ТОЧНЫЕ ключи гейта (`DefaultKeyReplacer` `_`→`-` не перенесён — ужесточение); FFI — крейт `aeris-winsock` (`is_global_unicast` — единый источник) | закрыт 12-40d |
| Нодный `smux`-блок (обёртка sing-mux) | ❌ (у Xray нет такой секции карточки) | ✅ (`adapter/parser.go:234-248` + `adapter/outbound/singmux.go:23-39` @ `af0c8cd6`; `metacubex/sing-mux@v0.3.12`) | ✅ **C8 ЗАКРЫТ 12-41** (D-67, Q9 «Реализовать обёртку»): крейт `aeris-singmux` (чистый порт; ноль внешних зависимостей — только tokio; `forbid(unsafe_code)`): сессии smux v1 / yamux / h2mux (h2mux — ручная реализация HTTP/2 CONNECT; вендоринг h2-форка ОТКЛОНЁН — DEPENDENCY-POLICY; 9 отличий задокументированы, байт-паритет преамбул/DATA — захват пробника); пул с порогами `min-streams`/`max-connections`/`max-streams` + `TCPTimeout`-дедлайн + вытеснение закрытых сессий (паритет `offer`/`offerNew`/`Reset`); переговорный заголовок + падинг (паритет :199-212); `StreamRequest`/`StreamResponse` (паритет `protocol.go:110-158` + адресный кодек `serializer.go:175-196`); гейт `aeris-config` (`check_smux_option`: слабые формы эталона; `protocol` — строка-множество, неизвестное — отказ загрузки; целые лимиты — строгая дом-форма; `brutal-opts` вложенный; нулл = НЕ задано); интеграция `aeris-connect::smux`: пул НА НODУ (ленивая сборка, реестр по имени прокси), REAL-цель в первом `StreamRequest` (паритет `DialContext`), `only-tcp` → UDP-фолбэк в адаптер ноды (паритет `ListenPacketContext`), каскад + `smux` — КОНСУМИРУЕТСЯ (срез 12-50B: пул цепочки — underlying-фабрика «несущий + стек внешней ноды» НА каждую сессию; границы — WG-несущее / вложенный `smux` несущего — честный отказ); WG-нога + активный `smux` — КОНСУМИРУЕТСЯ пулом (срез 12-50C: паритет `parser.go:234-248` — обёртка уровня АДАПТЕРА, не коннекта; underlying = НОВЫЙ TCP-поток внутри туннеля на PLACEHOLDER-цель `sp.mux.sing-box.arpa:444` НА КАЖДУЮ сессию — `sing-mux@v0.3.12 client.go offerNew` + `protocol.go Destination`; REAL-цель — `StreamRequest` (диалится mux-СЕРВЕРОМ); UDP не-`only-tcp` — TCP-сессия того же пула (`ListenPacketContext`); резолв placeholder'а — на фазе фабрики (паритет resolver-ветки WG-адаптера `wireguard.go:822-830`); граница — каскадная WG-нога (`dialer-proxy` + `smux`) — честный отказ P7-A3 (эндпоинт WG-ноги принадлежит транспорту сессии несущего)); `clientConn`/`clientPacketConn`-паритет полов (запрос ПЕРВАЯ запись, ответ ПЕРВОЕ чтение; датаграммы u16 BE); `StringToBps` — исправленная грамматика эталона (`mbps.go:18`: рекурсия `"%d Mbps"` → бит-формы /8; таблица — D-67/CONFIGURATION §3); brutal ОТЛОЖЕН — честный warning композиции (`NodeWarning::SmuxBrutalDeferred`; `statistic` инертен); ядро: реестр нодных пулов `VlessTunDialer` + обобщённые мостовые трейты; интероп-тесты TCP/UDP с фейк-сервером (читает переговорный префикс — паритет `protocolConn`) + ассерт REAL-цели `StreamRequest`; WG-консюмпция — срез 12-50C (офлайн-тесты сборки пула + границы каскада) | закрыт 12-41; WG-консюмпция 12-50C |

## 4. TUN / DNS / сниффинг

| Фича | Mihomo | Aeris | Этап |
|---|---|---|---|
| TUN (Wintun/системный) | ✅ stack gvisor/mixed/system + маршруты | 🟡 влит (C.1+C.2a+C.3+C.4+C.5+C.6, 25.12 + C.7 d1-d6+e, 26-27.12): крейт `aeris-tun` — типизированная модель tun-секции (полный набор `RawTun` + дефолты эталона), деривация IPv4-/30 из fake-ip-range, IPv6-гейт, детерминированный резолв стека с явной диагностикой (Auto: RIPS только при стабильности, иначе System с причиной; Mixed — обе половины; fail-closed без тихих смен политики); крейт `aeris-wintun` — FFI-граница Wintun (restricted-load DLL, RAII adapter/session/ring-пакеты, типизированный маппинг ошибок; 14 юнит + 3 L-гейта (C.5d: логгер-диагностика)); крейт `aeris-rips` — ядро нативного RIPS-стека (IPv4/IPv6 заголовки + грамматики опций, цепочка IPv6 extension headers, реассембли фрагментов v4/v6 с Linux-parity лимитами, CIDR-маршрутизация + LPM — C.3; транспорт TCP/CC + UDP + ICMP/ND — C.4; находки и матрица паритета — §8); маршруты + Kill Switch/WFP-план + рантайм-применение — C.5 (§7); MIPS-сравнение + стабильность — C.6 (§8 находки, §10 отчёт); парсинг сам по себе TUN-01 НЕ закрывает (TESTING) | транспорт RIPS (TCP SACK/RACK + cubic/bbr/bbr3/reno, UDP, ICMP+ND) — C.4; диагностика Wintun — C.5d (влита; мост в лог-канал ядра — ЗАКРЫТ C.7e e-2: `aeris-core::log` + RAII-мост в композиции; backend OBS-01 — кандидат); очереди по-флоу (UDP 1024/флоу + кап датаграмм NIC) + device-слой + применение MTU + forwarder-семантика — C.7; единый UDP-путь через RIPS — ЗАКРЫТ D-71 (срезы 0-2, 01.01; коммиты `7a5c213`/`84b4ad7`/`deb2828`): флоу-машина датаграмм — внутри `aeris-rips::udp_transport` (срез 1, full-cone ключ/капы/idle — паритет C.7c 1:1), диспатч-шов `FrameDispatch::on_udp` + `UdpTerminator` ОТДЕЛЬНЫМ параметром лупа (срез 2) — весь UDP (System/Rips/Mixed) через rips-транспорт, реестр форвардера упразднён; перекрой п.5 контракта: UDP плоскостнезависим (роли `PlaneChoice`/`StackPlane` не меняются); корпус границы ре-парса — `udp_terminator_corpus` (срез 4); живой прогон — ожидает согласия владельца; живые драйверные гейты — F4 ЗАКРЫТ 26.12 (элевация получена, 11/11 PASS); MIPS-сравнение — C.6 влит (отчёт §10; числа промежуточные — подтверждение на тихом хосте F5); wiring «движок+CC» — закрыт (C.7a selection + C.7e: TLP-проводка + пейсинг-гейт). C.7 (d1-d6 + e, 26-27.12) влит: рантайм-композиция сессии (d4c.1-d4c.3c), живые ELEVATED-гейты 26.12 (11/11), Xray-интероп 40/40 (18/18 раундов), DNS live 6/6, Routing-оракулы 4/4; send-планировщик (C.7e: TLP + пейсинг + потолок), лог-канал ядра + мост Wintun (e-2), сверка этапа 9 (§11); этап 11 (D-46 аудит): прод-установка RoutePlan/интерфейс-план (11-1c `vpn_session_builder`), `route-exclude-action: drop\|direct\|pipeline` (11-3c + D-58), DIRECT-нога (11-3a — C.7d3), DNS-метаданные + dns-hijack в пайплайне (11-2c), ZAPRET-payload нога + DPI-state (11-3b), сон/смена сети + восстановление (11-5 `network_recovery`); остаток — F5 (числа на тихом хосте, D-36), поведенческие живые гейты TLP/пейсинга — сводный раунд D-50 (P3 закрыт — назрел); живые ELEVATED-гейты этапа 11 — честный SKIP (wintun.dll на хосте отсутствует) |
| DNS-резолверы (udp/tcp/tls/https/quic/system/dhcp/rcode) | ✅ полный набор | ✅ **закрыто P3-A (24.12)**: полный набор схем эндпоинтов эталона — `udp://`/`tcp://` (IP-литералы, документированное отклонение: именованные хосты → fail-closed `BadEndpoint`), `tls://`/`https://`/`http://` (DoH plaintext HTTP/1.1)/`quic://`, `system://` (адаптерные NS: oper-up+gateway-фильтр, дедуп, flush 5 мин; пустой список → fail-closed без неявного публичного фолбэка), `dhcp://<iface>` (чистая комната RFC 2131: DISCOVER→OFFER, фильтр xid/53/опция 6, кэш 1 ч, таймаут 60 с; легаси-алиас `dhcp://system` → system), `rcode://` (синтез QR=1+rcode без сети/кэша); EDNS0 4096 в plain-запросах + правило TC=1→TCP-ретрай (паритет `dns/client.go`); `ts://`/`et://` вне парити-контракта → `BadEndpoint`. Отклонения (задокументированы): system/dhcp — последовательный фолловер вместо параллельной гонки эталона; IPv6 с ненулевым zone id пропускается; `udp/tcp` только IP-литералы | живой матрикс-гейт PASS (стенд DoH/UDP53/TCP53 + публичные); юнит-гейт TC→TCP с локальным стендом; системный/DHCP/hosts-зонд 24.12 (см. STATUS P3-A: DNS роутера владельца не отвечает — сетевое свойство); DoQ живой гейт — фоллоуау F2 (§9) |
| fake-ip / redir-host / normal | ✅ | ✅ **закрыто P3-A (24.12)** в объёме DNS-контура: `enhanced-mode` (normal/fake-ip/redir-host, дефолт redir-host) + гейты `use-hosts`/`use-system-hosts` (дефолт true) в `DnsPolicy`/`RawDnsConfig`; fake-ip-движок строится из конфига (`fake_ip_engine`: диапазон из `fake-ip-range`, дефолт 198.18.0.1/16, обязательный IPv4-префикс; фильтры из `fake-ip-filter`); `fake-ip-ttl` (дефолт 1, мин 1) штампует TTL синтетических ответов; порядок слоёв как в эталоне: hosts (конфиг+системный файл) → fake-ip → резолвер; redir-host-mapping — уровень connection-метаданных (туннельная проводка) — ЗАКРЫТО этапом 11 (D-46 аудит: Fake-IP-фид через шов `DnsHostLookup` — 11-2c/11-3a; redir-host-паритет «никогда не выдумывать домен» — пин `redir_host_lookup_never_invents_a_domain`; задокументированное расхождение: Aeris СОХРАНЯЕТ dst-адрес — референс очищает DstIP при fake-ip подтверждении, tunnel.go:303-306). **Паритет-срез 12-42 ([D-68](DECISIONS.md), Q13):** валидация `fake-ip-range`/`fake-ip-range6` БЕЗУСЛОВНАЯ на гейте (эталон парсит без mode-гейта — config.go:1491-1509, блочный вердикт — отдельный блок :1511) + нетип-точная грамматика (отказ ведущих нулей префикса и знака) | рантайм-интеграция mapping в движок — ЗАКРЫТА (этап 11, 11-2c/11-3a, D-46 аудит) |
| DNS-политики (nameserver-policy, default-nameserver, proxy-server-nameserver, fallback + fallback-filter) | ✅ | ✅ влит (этап 7; рантайм-интеграция — этап 11, D-46 аудит): парсер Mihomo-формата эндпоинтов (#Группа-суффикс), longest-suffix policy-матчинг, hosts-приоритет, fallback-фильтр, оркестратор (bootstrap→транспорт→кэш→фолбэк); живой сквозной гейт PASS; P3-A: оркестратор обрабатывает все виды эндпоинтов (system/dhcp/rcode включены), порядок слоёв hosts→fake-ip→резолвер как в эталоне; **срез A1 (AUD-T2-05, 02.01)**: рантайм-семантика fallback-filter паритет `ipExchange` @ resolver.go:299-343 — policy-совпадение → эндпоинты правила БЕЗ глобального фолбэка (`FallbackPolicy::Never`); непустой доменный фильтр + непустой фолбэк + совпадение имени → резолв ТОЛЬКО через фолбэк (паритет `shouldOnlyQueryFallback` @ resolver.go:279-297; формы — общий классификатор `PolicyKind` с nameserver-policy); успешный ответ основной цепи проверяется при непустом фолбэке — ответ БЕЗ IP-записей (NODATA/CNAME-only, паритет `msgToIP` @ util.go:304-322) или IP внутри ipcidr-фильтра → ответ фолбэка ЗАМЕЩАЕТ основной (провал фолбэка после триггера — честный отказ); ipcidr — STRICT CIDR (`netip.ParsePrefix` паритет; голая литерала → конфиг-отказ `BadIpCidr`, fail-closed); инверт-стаб `fallback_filter_gated` (непустой фильтр ОТКЛЮЧАЛ фолбэк) — ОТМЕНЁН | рантайм-интеграция в движок — ЗАКРЫТА (D-46 аудит: этап 11 — 11-2a YAML-маппер `dns_config` (паритет mihomo af0c8cd6 config.go:222-251), 11-2b фабрика резолвера `dns_runtime` (DNSSEC-проводка `with_dnssec` — хвост D-51 «этап 11» закрыт), 11-2c пайплайн-интеграция + раздельные чистки `purge_dns_cache`/`purge_fake_ip_table`); GeoIP-матчер fallback-filter — ОТЛОЖЕН (D-66 п.3, флаг `geoip_enabled` хранится, рантайм-консумпции нет — дивергенция §4 п.2) |
| DNSSEC (валидация до корня) | — (у эталона ключа нет) | ✅ **закрыто P3-B (25.12)** (D-51): opt-ин гейт `dnssec` (дефолт off — дивергенция Aeris, санкционирована CONFIGURATION.md); ядро `aeris-dns::dnssec`: DNSKEY/RRSIG, key tag (RFC 4034 App B), канонизация §3.1.8, DS-дайджест §5.1.4, обход цепочки до IANA root-якоря с off-path DS/DNSKEY-выборкой (мемоизация), CNAME-цепочки хоп-за-хопом (RFC 4035 §5.3.1, слабейшее звено, декомпрессия сжатых rdata на парсинге), RSA-1024..8192 для alg 8/10 (порог <1024 — fail-closed), ECDSA P-256/P-384; Secure/Insecure → принять, Bogus/Indeterminate → отклонить + фолловер (не кэшируется); синтетические слои (hosts/fake-ip/rcode) не валидируются; гейт off = ноль off-path трафика; NSEC/NSEC3 (детект стриппинга) → бэклог; прод-проводка «YAML → оркестратор» (хвост D-51 «этап 11») — ЗАКРЫТА 11-2b (`with_dnssec` под ключом `dnssec:`, дефолт off — D-51; D-46 аудит) | живой гейты PASS: `dnssec_live_root_chain` (оркестрация + цепь до рута), `dnssec_live_multi_resolver` (www.cloudflare.com + www.iana.org CNAME-цепочка → Secure ×4 независимых резолвера; RSA-1024 .org → Secure); юнит-тесты dnssec (вкл. CNAME-обход, RSA-векторы, тампер-кейсы) |
| DoH с H3-приоритетом, DoQ, DoT | ✅ | 🟡 влит (п.14–17, PR #38): DoH H2 (ALPN h2, POST `application/dns-message`), DoQ (RFC 9250 §4, ALPN doq, quinn), DoH H3 (h3+h3-quinn, ALPN h3); живой: DoH2 PASS, DoT/DoQ — ISP режет 853, DoH3 — наблюдение задокументировано | DoQ живой гейт — фоллоуау F2 (§9); P3-остаток сводится к F2 (D-46 аудит) |
| Sniffer | ✅ | 🟡 влит (этап 7): SNI из TLS ClientHello + Host из HTTP/1.x (ECH-хеллоу → None — задокументированное ограничение); QUIC-сниффинг (п.19: RFC 9001 §5.2–5.4, интероп-гейт quinn-proto `=0.11.19`, живой матрикс 3/3) | форма секции `sniffer:` в RawConfig — ЗАКРЫТА 11-6 (D-46 аудит: паритет RawSniffer config.go:377-395 + RawSniffingConfig :392-395; эталонный отказ на неизвестные протоколы sniff-карты — TLS/HTTP/QUIC, fail-closed регистронезависимо; CHECKED); серверный Initial (stateful DCID) — ПЕРЕВЯЗКА D-46 («этап 9+» неоднозначна → этап 12 или решение владельца); рантайм-применение сниффера — ЗАКРЫТО 12-16 (семантический маппер `sniffer_config` + шов пайплайна `with_sniffer`: TLS SNI / HTTP Host (TCP-накопление, бюджет 8192) + QUIC клиентский Initial; домен НИКОГДА не выдумывается; `geoip:`/`rule-set:` — честный перенос с предупреждением; СНИФФЕР-ПРИМЕНИМОСТЬ — ЗАКРЫТА 12-34 решениями D-65 (владелец 30.12, ОКОНЧАТЕЛЬНО): `override-destination`/`force-dns-mapping`/`parse-pure-ip` ИСПОЛНЯЮТСЯ в рантайме (дефолты эталона TRUE — config.go:592-601; shouldOverride-гейт паритет dispatcher.go:56-74; skip-domain гейтит перезалив сниффнутого домена — паритет domainCanReplace; подмена назначения — домен правит маршрутизацией, адрес гаснет из metadata (паритет replaceDomain), payload-нога едет к исходному пиру — задокументированная граница); выбор протоколов = КЛЮЧИ карты `sniff:` (карта пуста → `sniffing`-список; оба пусты → НИЧЕГО); портовые ветви ИСКЛЮЧИТЕЛЬНЫ (карта непуста → `port-whitelist` секции игнорируется; пустые пер-протокольные порты = все); null-запись протокола — zero-value; «N,M» в элементе порта — ОТКАЗ; хвост серверного Initial — D-46, ОТЛОЖЕН до закрытия этапа 12 (решение владельца 30.12); порт-списки (`port-whitelist`/`sniff.*.ports`) — скаляр-строкификация паритета go-yaml v3 (12-19, находка реального профиля FlClashX 30.12: целые элементы `- 80`; дивергенции >65535/пробельный — задокументированы в `port_scalar_list`)) |
|_hosts / use-hosts / use-system-hosts / lan | ✅ | 🟡 **закрыто P3-A (24.12)** в части hosts: hosts-приоритет (конфиг) + слой системного hosts-файла (`%SystemRoot%\System32\drivers\etc\hosts`: кэш 5 с + ревалидация mtime/size, `#`-комментарии, ASCII-lowercase + срезка завершающей точки, отсутствие/недоступность файла — слой молча отсутствует); гейты `use-hosts`/`use-system-hosts` (дефолт true) + env `DISABLE_SYSTEM_HOSTS` (`strconv.ParseBool`-совместимость), shape-проверка в `aeris-config`; **паритет-срез 12-32 (30.12)**: мульти-IP записи держат ВЕСЬ список (`HostValue::Ips`, ответ — всеми IP семьи запроса, паритет handleIPs; у эталона RandIP — выбор диал-пути, у Aeris точка консумпции — DNS-слой); `lan` раскрывается ВО ВСЕ подходящие адреса; дефолт `localhost → 127.0.0.1` инъецируется ВСЕГДА (config.go:1142-1147; пользовательский ключ побеждает детерминированно); domain→domain приняты (`HostValue::Domain` + CNAME-размотка ttl=10, паритет handleCName; детект циклов на загрузке — детерминированный суперсет эталонного обхода). ОСТАЮЩИЕ дивергенции ЗАКРЫТЫ решением владельца D-64 (30.12, ОКОНЧАТЕЛЬНО): wildcard-ключи `*.`/`+.`/`.` ПОДДЕРЖАНЫ (суффиксный матчинг, приоритет статика > `*` > `.` — паритет трие-поиска domain.go:134-172; `*` в средних позициях — отказ-граница); ключ с ведущим/хвостовым пробелом, завершающей точкой, пустыми метками — ОТКАЗ гейта (эталон — warning+skip); дубликаты — отказ (детерминизм D-54); грамматика домен-значения строже эталона (намеренно); TTL hosts-ответов 10 (паритет handleIPs/handleCName) | `lan`-ветвь и рантайм-проводка движка — ЗАКРЫТЫ (D-46 аудит: этап 11 — инъекция LAN-адресов хоста для маркера `lan` (11-2a `dns_config`, D-54 шов; `lan` без подходящего адреса — отказ) + `with_system_hosts` под двойным гейтом (11-2b) + host-feed в пайплайне (11-2c/11-3a)) |

**Дефолты DNS (срез 12-30, паритет-кандидаты разведок 2.1/2.2).**
1. **`fake-ip-filter` дефолт — ФИКС (паритет).** При ОТСУТСТВИИ ключа Aeris
   давал пустой список, эталон сохраняет три MS NCSI/ConnectTest-хоста
   (config.go:533-537) — от них зависит сетевое обнаружение Windows в
   fake-ip-режиме. Маппер теперь инъектирует дефолт эталона
   (`aeris-core::dns_config::fake_ip_filter_default`); явный null по-прежнему
   читается как пусто (паритет `string_list` FlClashX); дефолт держится и при
   полном отсутствии секции `dns:` (эталон заполняет DefaultRawConfig до
   наложения YAML). Профиль владельца задаёт 33 записи явно (включая
   `+.msftncsi.com`/`+.msftconnecttest.com`) — поведение профиля не меняется.
2. **`fallback-filter.geoip` дефолт — дивергенция задокументирована,
   инъекция ОТЛОЖЕНА.** Дефолт эталона `true`/`CN` (config.go:517-522),
   Aeris — `false`. GeoIP-матчер рантаймом НЕ потребляется: `geoip_code`
   хранится, `geoip_enabled` — нет (**актуализация 02.01, AUD-T2-05:**
   прежний аргумент «инъекция `true` переворачивает `fallback_filter_gated`
   → фолбэк перестал бы работать» УСТАРЕЛ — инверт-гейт ОТМЕНЁН находкой,
   `geoip_enabled` больше НЕ влияет на фолбэк-политику вообще); причина
   отложенности теперь иная: эталонный `geoip: true`/`CN` — это реальный
   гео-фильтр IP-ответов (`shouldIPFallback` через `MatchIPForString`),
   а у Aeris гео-матчера нет — инъекция `true`/`CN` была бы НЕЧЕСТНОЙ
   декларацией фильтра, который ничего не фильтрует. Инъекция — вместе со
   срезом рантайм-потребления fallback-filter geoip. Профиль владельца
   задаёт `geoip: false` явно — влияния нет.
3. **`nameserver`/`default-nameserver` дефолты + кросс-валидации — ФИКС
   (срез 12-36, D9 / D-66 п.2, решение владельца 30.12 «дефолты +
   валидации»).** При ОТСУТСТВИИ ключей маппер инъектирует дефолты
   эталона (`nameserver_default`: `https://doh.pub/dns-query`,
   `tls://223.5.5.5:853` — config.go:529-532; `default_nameserver_default`:
   `114.114.114.114`, `223.5.5.5`, `8.8.8.8`, `1.0.0.1` —
   config.go:523-528); явный null/[] обнуляет (паритет slice-null,
   D-66 п.1) и затем: `enable: true` + пустой `nameserver` — ОТКАЗ
   (паритет config.go:1419-1421); пустой `default-nameserver` — ОТКАЗ
   БЕЗЗНАЧНО от `enable` (паритет config.go:1469-1471), до правила
   чистого IP (:1475-1489 — уже реализовано). Валидация
   `respect-rules`+`proxy-server-nameserver` (config.go:1423-1425) —
   гейт ПУСТОТЫ LIVE с среза 12-38b (respect-rules ON + ключ
   absent/null/пустой список → отказ); значение ключа
   ОТЛОЖЕНО (гейт читает сырую секцию — дисциплина
   ключ-идентичности).
   Профиль владельца задаёт оба ключа явно — поведение профиля не
   меняется.
4. **`nameserver-policy` порядок + запятый-сплит — ФИКС (срез 12-37,
   D10/D11 / D-66 п.4, решение владельца 30.12 «обе по паритету»).**
   D11: пары идут в ПОРЯДКЕ ДОКУМЕНТА (эталонный обход orderedmap,
   config.go:1345-1346) — порядок извлекает целевой второй проход
   парсинга aeris-config (`ConfigDocument::nameserver_policy_pairs`);
   сортированный decode остаётся источником форм-проверок. D10
   (паритет `parseNameServerPolicy`, config.go:1355-1387): ключ с
   запятой — ветки `geosite:`/`rule-set:` (сегмент между первым и
   вторым двоеточием, каждый субключ сохраняет префикс) либо обычный
   сплит (субключи доезжают как есть); ключ без запятой с префиксом —
   суффикс сохраняет написание (префикс нормализуется). Пустые
   субключи всех веток — отказ (эталон отказывает загрузку на
   конструкторе матчера). `geosite:`/`rule-set:`-паттерны инертны до
   рантайма матчеров (провайдеры rule-set — срез 12-39, Q11/C17).
   ОСТАЮЩИЕ дивергенции (находки, НЕ объём Q4) — ЗАКРЫТЫ раундом
   владельца 31.12 (срез 14, `b1a1393`, «выровнять по эталону») —
   см. пункт 6 ниже.
 5. **D12 тип-чек отложенных DNS-ключей + D13
    грамматика/сенинал/шов — ФИКС (срез 12-38a, D12/D13 /
    D-66 п.5, решение владельца 30.12 Q5).** D12: девять
    отложенных RawDNS-ключей (видимые
    KeyDeferred-предупреждения остаются) тип-чекятся гейтом
    aeris-config по паритету с эталонным декодером
    (config.go:222-251): мусорная форма отказывает на
    загрузке в обоих ядрах; применение остаётся отложенным
    (толкование Q5 — ПРЕДПОЛОЖЕНИЕ, помечено в отчёте
    среза). D13: фрагментная грамматика ТОЧНО как эталон
    (`parseNameServer`, config.go:1215-1226: `&`-сплит;
    голый токен → группа, последний побеждает; `k=v` →
    params, `SplitN(s,"=",2)`); сенинал `RULES` запекается
    в `ep.group` на `from_config` (nameserver/fallback/
    policy — ДА; direct-nameserver — НЕТ,
    config.go:1453-1464); дедуп сравнивает params (паритет
    `NameServer.Equal`, resolver.go:438); шов
    `EndpointRouter` — групповой эндпоинт БЕЗ роутера
    FAIL-CLOSED (тихий прямой диал = дефект); реализация
    диала + проводка — срез 12-38b (aeris-core).
    Находка следующего раунда (вне D13): второй кросс-гейт
    config.go:1460-1462 — ЗАПЛАНИРОВАН решением владельца
    31.12 (M-15б) отдельным срезом «ключи + кросс-гейт»;
    M-15б-1 (срез 15) РЕАЛИЗОВАН: слоты `RawDnsConfig` +
    маппер (общая грамматика с nameserver-policy) + кросс-
    гейт; рантайм-консумпция нодного резолвера — M-15б-2а
    (сайты aeris-core: пере-резолв WG + каскадный резолв) /
    M-15б-2б РЕАЛИЗОВАН (шов-замыкание aeris-connect: vless-
    семейство `resolve_server_with` + WG `resolve_endpoint` +
    начальный резолв `WireGuardSession::connect`; шов — список
    адресов, семья — `prefer.select` на вызывающей стороне;
    `None` = системный путь; XHTTP ВЫЕДЕН из объёма — находка:
    НЕ прод-путь); находка-фикс M-15б-2в (указание владельца
    «чини»): фетч-путь подписок — шов ПРОВОДЕН
    (`build_fetch_node_seam`, паритет `ProxyServerHostResolver`
    — ВСЕ диалы адаптеров резолвят сервер через хук).
 6. **Паритет форм паттернов `nameserver-policy` — ФИКС
    (срез 14, M-15а, решение владельца 31.12 «выровнять по
    эталону», `b1a1393`).** `PolicyKind` (Plain/PlusDot/
    Wildcard/Dot) в `aeris-dns::policy`: ингестия
    классифицирует форму паттерна, `chain_for` матчит
    kind-aware — `*.x` поддомены ОДНОЙ метки без вершины
    (domain_test.go:55/63); `.x` поддомены любой глубины без
    вершины; `+.x` вершина + поддомены (двойная вставка
    domain.go:112-118); longest-domain-wins + порядок
    документа сохранены. Пробельные субключи — отказ при
    загрузке в ДВУХ слоях: гейт aeris-config (края сырого
    ключа до D10-сплита) + маппер aeris-core (края субключей
    после сплита + одноключевой ключ; субключи существуют
    только после сплита — паритет пост-сплит-валидации
    config.go:1408 → `ValidAndSplitDomain` domain.go:42-49);
    ветки `geosite:`/`rule-set:` не тронуты. Голый ключ
    сохраняет суффиксную семантику Aeris (вершина +
    поддомены) — находка ВНЕ списка D-66 п.4; TBD-вопрос
    владельцу ЗАКРЫТ решением 31.12 (вариант (а): семантика
    Aeris сохранена, дивергенция от трие «вершина только» —
    domain_test.go:32 — санкционирована).

## 5. Маршрутизация / группы / провайдеры

| Фича | Mihomo | Aeris | Этап |
|---|---|---|---|
| Правила: DOMAIN-SUFFIX/KEYWORD/REGEX/WILDCARD, GEOSITE, GEOIP(+src,no-resolve), IP-CIDR/CIDR6/SUFFIX(+SRC-варианты), IP-ASN/SRC-IP-ASN, SRC/DST/IN-PORT, DSCP, PROCESS-* (6 форм), NETWORK, UID, IN-TYPE/IN-USER/IN-NAME, REMATCH-NAME, SUB-RULE, AND/OR/NOT, RULE-SET, MATCH | ✅ 38 типов | ✅ этап 8 закрыт (аудит D-43): утверждённое подмножество CONFIGURATION §6 реализовано и оракульно сверено (PR #39–#41: парсер, матчеры, движок первого совпадения, RULE-SET через провайдеры, SUB-RULE с детекцией циклов/отсутствующих сетов); 21 справочный тип вне подмножества компилируется инертными `Unsupported` (не роняя активацию — `DEFERRED_REFERENCE_TYPES`); NETWORK/DST-PORT утверждены и типизированы (срез 12-25, паритет-фикс D2 30.12: грамматики `NewNetworkType`/`NewUnsignedRanges[uint16]` + защитная строгость u16/отсутствующее-поле) — список отложенных теперь 19 типов; PROCESS-NAME/PROCESS-PATH рантайм-данные закрыты (срез 12-26, паритет-фикс D1 30.12): обогащение метаданных процесса ДО матча — лупап (сеть, src-IP, src-порт) → PID → образ (`aeris-core::process_lookup`, паритет `process_windows.go`); гейты — `requires_process` цепи + `find-process-mode` (дефолт `strict` — дефолт эталона); дивергенции: TTL-кэш лупапа (пер-датаграммный UDP-грид) + `always`/`strict` схлопнуты в ленивую форму | рантайм-применение — ЗАКРЫТО (этап 11, D-46 аудит: 11-1a/11-1c); полный набор Mihomo — D-34-мониторинг (новые matcher — согласование синтаксиса, CONFIGURATION §6) |
| Группы: select / url-test (+tolerance) / fallback / load-balance (4 стратегии + hash-key) | ✅ | ✅ этап 8 закрыт (аудит D-43): п.2 реализован и влит (PR #39 — модели, зеркалированные квирки, jump consistent hashing бит-в-бит с векторами эталона); LB hash-key: eTLD+1 через встроенный PSL (срез D п.3, PR #41; оракульно сверено с базлайновым x/net v0.35.0: 30375 PSL + 506 getKey векторов, ноль расхождений, D-44) | рантайм-применение — ЗАКРЫТО (D-46 аудит: этап 11 — `GroupSet::compile` в адаптере 11-1a (пер-кайнд опции по паритету референса af0c8cd6; D-39 smart/adaptive/relay — fail-closed); исполнение health-check 11-4b (`deferred_apply`: `check_group`/`check_groups`/`health_check_due`/`finish_health_check` через шов `UrlProber`; паритет `HealthCheck.process` — lazy+guard+1s dedup, интервал 0 никогда; хвост healthCheck — сброс + очистка pick-cache). Остаток — этап 12: связанный рантайм-диал, мост UrlProber→outbound, таймерный цикл + конкурентные зонды (референс fan-out 10) |
| Членство групп: include-all / include-all-proxies / include-all-providers, `use`, filter / exclude-filter (разделитель backtick, `(?i)`), exclude-type, empty-fallback (дефолт «COMPATIBLE», «нода, не группа»), ошибка пустого результата | ✅ | ✅ срез 12-20: маппинг `aeris-core::assembly::build_groups` — паритет parser.go:89-121 + groupbase.go:66-80/200-232 (явный список + обход сортированного AllProxies — квирк дублей при нескольких совпавших выражениях зеркален; исключение-фильтр по всему списку — эталон рантайм, статическое членство даёт тот же итог; пустой результат → empty-fallback; совсем пусто — паритет errMissProxy); регулярки — RE2-подмножество (D-40) + только ведущий `(?i)` (дивергенция regexp2 задокументирована, вне подмножества — fail-closed); находка верификации: целая форма `expected-status` (скаляр-строкификация — прецедент 12-19); проверено на профиле владельца (14 групп, включая блокирующие «Автовыбор» — живой прогон предмета 1 разблокирован); exclude-type — 12-43d P9 (канон `AdapterType.String()` + EqualFold); **`use`/include-all-providers — ЗАКРЫТО 12-46 P13**: валидация `getProviders` (parser.go:235-249 — имя в инвентаре + не группа; типизированный отказ), include-all-providers = ЗАМЕНА инвентарём (parser.go:92-94), разворачивание на rebuild (`assembly::expand_use_members` — паритет GetProxies @ groupbase.go:122-235: явные члены первые (Compatible, parser.go:183) + члены провайдеров в порядке `use`; фильтр PER-провайдер с дедупликацией (145-167); квирк переупорядочивания MULTI-фильтра (169-194); exclude-фильтры по всему списку (196-224); пустой результат → empty-fallback (226-228)); окно старта — `use`-only компилируется пустым; URL-фолбэк (parser.go:138-148 — первый непустой health-check URL, `enable` не значим) | Динамическая версия членства (эталон перестраивает GetProxies при смене ВЕРСИЙ провайдеров; Aeris разворачивает на rebuild — структурная дивергенция задокументирована); протакивание URL группы провайдерам — ЗАКРЫТО (аудит M-11, срез 13: `aeris-routing::ProviderHealth` — паритет `RegisterHealthCheckTask`/`splitAndAddFiltersToExtra`/`NewHealthCheck` @ healthcheck.go:68-113/195-217 + `addTestUrlToProviders` @ outboundgroup/parser.go:149-151/251-259 — группа с `use` и ЯВНЫМ URL регистрирует URL+ranges+фильтр+интервал на каждом используемом провайдере; ветка фолбэка регистрации НЕ даёт; интервал-фолбэк ДО дедупа; дубль URL — ranges ПЕРВЫЕ + слияние фильтров; композиция раунда — `aeris-core::deferred_apply::check_provider` — паритет `check`/`execute` @ healthcheck.go:123-189: базовая ось (свой URL, свои ranges, БЕЗ фильтра) + оси задач (фильтр ВКЛЮЧЕНИЯ, таймаут собственный); порядок осей — сортировка по URL (D-54; эталонная карта `extra` недетерминирована, оси независимы); таймерная петля + lazy-тик + конкурентный fan-out (`singledo`) — этап 12, та же дисциплина, что у групповых раундов (:183)); хот-своп UDP-индекс не пересобирает (граница 12-45) |
| UDP-диспетчер-гейт: ключ группы `disable-udp` + `SupportUDP` (нодный `udp`-флаг) | ✅ | ✅ срез 12-45 (P8): парсинг `disable-udp` (parser.go:36 — общий ключ ВСЕХ типов; строгий bool, absent/null → false — строгий-shape-прецедент 12-20); гейт НА РАЗБОРЕ ПРАВИЛ (tunnel.go:691-694 — `UDP && !SupportUDP()` → адаптер ПРОПУСКАЕТСЯ, разбор ПРОДОЛЖАЕТСЯ СЛЕДУЮЩИМ правилом — НЕ отказ сессии): `RuleChain::first_match_with_accept` (предикат приёмника; `first_match` — делегат всегда-true) + индекс `aeris-core::udp_support::UdpSupportIndex` (сборка на ассембли: групповые спецификации + нодные `udp`-флаги) + `route_target_with` (потребление — `Pipeline::route`, прямой путь; шов живого пути — `WorkerSession::bind_udp_support`, прод-проводка `tun_direction` после композиции). Семантика групп: Select/URLTest/Fallback = `!disable-udp` И представитель-член способен (`fixed`-пин/первый член — СТАТИЧЕСКАЯ аппроксимация: runtime-переключение выбора не пересчитывается); LoadBalance = `!disable-udp` БЕЗ консумпции членов (точная асимметрия `loadbalance.go:158-160`); цикл вложенности — fail-closed (прецедент резолва); Builtin DIRECT/REJECT несут `UDP: true` (`direct.go:90/106/118`, `reject.go:52/62/73`) — пропуск недостижим (карта ROUTE-02 приоритетна — проверка ДО индекса); неизвестное имя → инертность гейта (12-14) | WG-ноги индексируются С 12-47A (P7-A1): нодный `udp`-ключ WG-шаблона консумируется спекой (`wireguard.go:361` — `UDP: option.UDP`; weak-bool грамматика гейта protocol.rs:410-423; absent/null → false — Go zero-value, дефолт-инъекций нет `parser.go:19-23`). Границы (задокументированы, модуль `udp_support`): DNS-диал-путь (`dns_dialer.go:113/175` — тот же гейт) — «DNS собственный lifecycle» (AGENTS §2), консумпция — отдельный трек (роутер DNS-эндпоинтов потребляет инертную форму); хот-своп провайдер-снимка индекс НЕ пересобирает (устаревшая запись → неизвестное имя → инертность); P1 connect-гейт (`!udp` → Unsupported) сохранён как второй эшелон обороны |
| WG-нода: продуктовые поля `udp`/`remote-dns-resolve`+`dns`/`refresh-server-ip-interval` (`wireguard.go:81/90/91/93`) | ✅ | ✅ срез 12-47A (P7): `udp` — weak-bool спека → WG-ноги в UDP-индекс (гейт — паритет `tunnel.go:691-694`); `remote-dns-resolve`+`dns` — BINDING неймсерверов WG-ноги через туннель (п.4(б), D-73, срезы 2-3: `aeris-core::wg_dns_binding` — нодный резолвер К неймсерверам диалятся ЧЕРЕЗ WG-туннель; консумация хост-назначений — шов `WgTargetResolver`: домен резолвится нодным резолвером ПЕРЕД диалом, диал остаётся IP-based — оговорка D-65 п.5: резолв-ПЕРЕД-диалом, НЕ re-dial по имени; эндпоинт WG-сервера — литерал→шов→система, прямая remote-dns ветка УДАЛЕНА; `dns` — только plain-DNS формы `IP`/`IP:port`); `refresh-server-ip-interval` — тик драйвера ноги + шов `WgTransport::set_endpoint` (паритет `updateServerAddr` @ `wireguard.go:609-626`: смена адреса → ре-адресовка + сброс хвостового окна, no-op при не-смене, ошибка → warn + старый эндпоинт + ретрай) | Дивергенции (задокументированы): `remote-dns-resolve` — дивергенция ЗАКРЫТА (п.4(б), D-73): неймсерверы WG-ноги ходят ЧЕРЕЗ сам туннель — паритет `ProxyAdapter = outbound` реализован (сверху); бутстрап-парадокс ЭНДПОИНТА сохранён (туннель не существует до резолва эндпоинта — эндпоинт резолвится швом/системой, НЕ нодными `dns`); каскад `dialer-proxy` — план пере-резолва НЕ ставится (эндпоинт принадлежит транспорту несущего — `WgCarrierBridge::set_endpoint` типизированно отказывает); `workers`/`ip-stack`/`ipv6` — ЧЕСТНЫЕ дивергенции: userspace-устройство эталона ↔ boringtun-сессия (форк запинен `051c9d47`, D-30 — воркер-пула нет); пер-нодовый выбор стека WG-адаптера ↔ глобальный TUN-стек (V6/TUN-01 — пер-нодовый выбор неуместен); IPv4-граница ноги (`WgLegError::UnsupportedFamily`) |
| proxy-providers / rule-providers (URL/локальный, refresh) | ✅ | ✅ этап 8 закрыт (аудит D-43): парсинг + refresh_provider; rule-providers — парсинг YAML/text + стратегии classical/domain/ipcidr + RULE-SET матчинг (срез A п.3, оракульные векторы); URL-загрузка/периодический refresh — п.4 (PR #42): крейт `aeris-reload` — слаботипные схемы (оракул 78 векторов, байтовый паритет), диспетч file/http/inline, HTTP-транспорт (ETag/редиректы/basic-auth/лимиты), fetcher-каскад + наблюдение за файлом, прод-смок 19/19 (D-45) | рантайм-применение — ЗАКРЫТО (D-46 аудит: этап 11 — 11-4a `provider_runtime` (биндинг inline/file/http, ETag/UA, lifecycle initial/update/close; Swap = REBUILD — честная форма: `RuleChain` запекает провайдер-сет при компиляции, горячей замены нет; гео-кэш `load_geo_bundle`); 11-4b план цепочки `dialer-proxy` (`DialerChainPlan`; циклы — отказ без значений); `age-secret-key` — документированная граница (эталонный ключ — ПРОВАЙДЕРСКИЙ age-armored payload'ов, age.go:86/provider.go:369-372; группового нет; крейт `age` вне lock-графа + AGENTS §2 — поле едет как opaque DATA); `override` НЕ вводится (D-45 п.2, запинено P15). Рантайм-цикл обновления + планировщик гео ЗАКРЫТЫ 12-9a (`provider_cycle::ProviderCycleOwner` — ReCreate `apply_document` + `refresh` + гео-шаг `refresh_geo`; `spawn_geo_auto_update` — гейт `auto_update` на слое интеграции, single-flight внутри п.4 `GeoUpdater`; снимок неизменяем после публикации, замена сериализована мутексом; отчёты — счётчики/флаги). Живая проводка ЗАКРЫТ 12-9b (`provider_wiring` — владелец-поток + шов п.4 onUpdate + гео-композиция + worker home из среды — решение владельца (а)). **Fetch-прокси (`proxy:` ключ провайдеров) — ЗАКРЫТ 12-46 P12**: шов `aeris_reload::FetchDialer`/`FetchStream` (публичная поверхность; `SeamConnector`/`SeamStream` — внутренняя сантехника HttpVehicle) + прод-реализация `aeris_core::fetch_dialer::CompositionFetchDialer` (паритет `resolveMetadata` @ tunnel.go:324-331): имя → vless-нода композиции; таргет-оверрайд URL-координатами (`spec_for`-семантика; домены — `Address::Domain`, удалённый резолв сервером прокси); пер-нода TLS при активном наборе переопределений 12-43d P3/P4 (AWAIT — дом-граница решения 7); C.7d4b памп-мост (connect → split → duplex + две памп-задачи); проводка на поколение (`provider_wiring::fetch_dialer_from_document`; отказ сборки — честный пропуск); диспатч `RuntimeWiring.fetch_dialer` (имя + шва НЕТ → типизированный `VehicleError::FetchDialUnavailable` на чтении — скрытых прямых фолбэков НЕТ, AGENTS §2). Границы: WG-ноги/отложенные протоколы — «неизвестное имя» (носитель шва — vless); активный `smux`-блок — КОНСУМИРУЕТСЯ пулом (срез 12-50A P6, паритет `NewSingMux`: эталон оборачивает адаптер после разбора — фетч через обёрнутый адаптер едет пулом; ленивый name-keyed реестр пулов, дисциплина C8; approximation: эталонный пул один на адаптер, у Aeris-консюмеров реестры раздельны — док `aeris_connect::smux`); TLS-перестройка на диале (кэш не переносится — частота фетчей пренебрежима; исключение: smux-нода — TLS запечён в фабрику пула, кэш по имени в пределах генерации) | Остаток — стадия 4: hot-swap живого пайплайна (потребление снимка — привязка устройств); содержимое бундла 7z; age-расшифровка; connection-mapping; `updated_at` |
| GeoData (гео-режимы, авто-обновление, geox-url) | ✅ | ✅ этап 8 закрыт (аудит D-43): парсинг полей; п.4 (PR #42): geox-url + geo-auto-update/geo-update-interval/geodata-mode — загрузка (`downloadToPath`-квирки без усечения), валидация перед записью (MMDB/ASN/GeoIP/GeoSite через `aeris-routing`), single-flight оркестрация + планировщик (немедленное обновление stale + фиксированное расписание); прод-смок 4 БД (18+8.5+9+95 МБ) PASS (D-45) | рантайм-кэши — ЗАКРЫТО (D-46 аудит: 11-4a `load_geo_bundle`/`load_geo_bundle_with` — загрузка + валидация + инъекция в маршрутизацию `assemble_with_geo`; отсутствующий файл — пропуск, повреждённый — fail-closed; тесты GEOIP+GEOSITE). Планировщик гео-обновления в рантайме ЗАКРЫТ 12-9a (`spawn_geo_auto_update`: гейт `geo-auto-update` — на слое интеграции, паритет-дефолт false; интервал 24 ч + CAS single-flight — п.4 `GeoUpdater`; `ProviderCycleOwner::refresh_geo` — шаг цикла: п.4-фаилы → `load_geo_bundle` → rebuild → публикация; `UpdateSkip` толеруется; тик потребления привязан в `service_mode` — ЗАКРЫТ 12-9b (`provider_wiring`: тик владельца `refresh_geo`, один интервал после поколения)) |
| sub-rules | ✅ | ✅ уровень правила закрыт (этап 8, аудит D-43): `Rule::SubRule` + скан сета с паритетом `matchSubRules`, предупреждения `SubRuleSetMissing`/`SubRuleCycle` (циклы — паритет `verifySubRule`) | форма секции `sub-rules:` в RawConfig — ЗАКРЫТА 11-6 (D-46 аудит: паритет config.go:459/1037-1097; форма РОВНО как адаптер 11-1a — пины целы; расхождение задокументировано: кривые sub-rules ранее молча пропускались структурным гейтом — теперь отказ; грамматика правил (SUB-RULE-ссылки/циклы) — на компиляции) |
| Rematch / rematch-провайдеры | ✅ | ❌ (аудит D-43: `REMATCH-NAME` — в `DEFERRED_REFERENCE_TYPES`, инертный `Unsupported`; rematch-провайдеры не парсятся) | вне утверждённого подмножества (CONFIGURATION §6); D-34-мониторинг (новые matcher — согласование синтаксиса) |

**Строгость гейта — три намеренные дивергенции (срез 12-29, окончательное
решение владельца 30.12, [D-63](DECISIONS.md)).**
Гейт `aeris-config` намеренно строже эталона в трёх местах; профиль владельца
ни одной из этих форм НЕ использует (сверено по `profile_test_copy.yaml`):

1. **C12/C13 — COMPATIBLE/PASS-RULE как цели.** `BUILTINS` (`aeris-config`) —
   закрытый набор DIRECT/REJECT/REJECT-DROP/PASS/GLOBAL/ZAPRET/DIRECT-NO-ZAPRET.
   Эталон дополнительно резолвит `COMPATIBLE` (псевдо-цель членства групп);
   `PASS-RULE` поддержан роутингом Aeris как маркер под-правила
   (`aeris-routing::rule::PASS_RULE_MARKER`), но гейт отвергает обе формы как
   цель. Добавление COMPATIBLE в BUILTINS небезопасно: рантайм-резолв
   `builtin_outcome` (`aeris-core::tun_pipeline`) его не делает — цель уходит
   в диал как имя прокси и падает. Граница — fail-closed; полный паритет
   требует резолва COMPATIBLE на рантайме.
2. **C16 — опции `no-resolve`/`src`.** Гейт принимает их только у типов, где
   они семантически значимы (IP-CIDR/CIDR6, GEOIP, IP-ASN/SRC-IP-ASN,
   RULE-SET); у DOMAIN/GEOSITE/PROCESS-* — отказ (эталон нерелевантные опции
   игнорирует, роутинг-слой Aeris их принимает; тест
   `rejects_unrecognized_or_misplaced_options_for_checked_rules` кодирует эту
   строгость как намеренную).
3. **C5 — слабые целые.** Гейт требует строгих целых для
   `port`/`interval`/`timeout`/`tolerance` (`aeris-config::port`,
   `check_group_health`); декодер эталона слаботипизирован и коэрсит
   числовые строки. Strict-shape-прецедент задокументирован в `aeris-config`
   (null читается как отсутствие, неверный тип — отказ).

**Срез 12-39 (решения владельца 30.12, [D-66 п.6](DECISIONS.md)) —
принятие proxies/rules:** паритет — C2 (`type: naive` — типа в
эталоне нет, `adapter/parser.go:226-228` — отказ); C14 (зарезер-
вированное имя `default` отвергается для `proxy-providers`;
область проверки эталона — `config.go:937-939`, `rule-providers`
не проверяются); C17 (вложенные RULE-SET — рекурсивная проверка
имён провайдеров сквозь логику AND/OR/NOT и SUB-RULE-наборы,
включая ненаправленные: `logic.go:252-257` + `config.go:1037-1059`
и `:1123-1127`; грамматика/существование сетов/циклы — по-прежнему
компиляция цепочки `aeris-routing`); C3 (ослабление по формам
эталона: `hysteria2` — `ports`-диапазон вместо скалярного порта,
`wireguard` — адрес в `peers[]`; vless и остальные — строго).
Строже эталона (намеренные дивергенции владельца): C23a —
групповой `dialer-proxy` ОТКЛОНЯЕТСЯ (эталон только логирует ключ,
`outboundgroup/parser.go:68-70`); C11 — GLOBAL-цель правила
требует объявленной группы (эталон создаёт GLOBAL неявно,
`config.go:980-993`; прокси-уровневый `dialer-proxy: GLOBAL` —
поведение сохранено); `hysteria2.ports` — строго строка (слаботип
эталона допускал строкификацию; домашний fail-closed паттерн).

## 6. Верхнеуровневый YAML (RawConfig)

Сверено: все 60+ ключей `RawConfig` Mihomo `af0c8cd6` зафиксированы в инвентаре
субагента (см. STATUS/CFG-01). Aeris: парсинг + структурные проверки §2/§3.
**Аудит D-43 закрепил unchecked-формы**; **актуализация D-46 (29.12,
этап 11 закрыт — срез 11-6)**: `sniffer` — функциональность влита
(`aeris-dns`: SNI/Host/QUIC-сниффинг), форма секции в RawConfig ЗАКРЫТА
(паритет RawSniffer config.go:377-395; CHECKED); рантайм-применение
сниффера в пайплайне — ЗАКРЫТО 12-16 (маппер + шов; D-38-ссылка уточнена: граница рантайма сниффера = PARITY §Sniffer + DNS-07 — в DECISIONS D-38 это DPI-DNS);
`sub-rules` — форма ЗАКРЫТА 11-6 (паритет config.go:459/1037-1097;
CHECKED; грамматика правил — на компиляции); `ntp` — форма ЗАКРЫТА 11-6
(паритет RawNTP config.go:266-273 + дефолты :540-546; CHECKED) +
рантайм-хаб `aeris-core::ntp_hub` (enable-гейт паритета `updateNTP`,
executor.go:224-235); остаток NTP (резолвинг хостнейма, владение
хэндлом, `dialer-proxy`/`write-to-system`) — этап 12;
`tunnels`/`listeners` — формы инбаунда эталона: TUN — этап 9, остальное
вне утверждённого скоупа клиента (D-34-мониторинг — НЕ тронуты 11-6,
закреплено пином теста); `experimental` — D-34-мониторинг (оценка по
D-26 при появлении в подписках/запросе; НЕ тронут 11-6).

**Паритет-срез 12-42 ([D-68](DECISIONS.md), 30.12, решения владельца
Q12/Q13/Q14a-Q14c — ОКОНЧАТЕЛЬНЫЕ):**

- **B1 (контроллер):** `external-ui` — вердикт IsSafePath
  (config.go:811-814 + constant/path.go:88-105: относительный путь —
  якорь-независимый вердикт побега, зарезерв. имена устройств на
  очищенном стеке — паритет вердикта эталона на результате `Rel`;
  абсолютный путь — документированная граница: якорь homeDir/
  SAFE_PATHS приземлится с рантаймом external-ui, ключ сегодня
  инертен — REPORTED); `external-ui-name` — паритет `filepath.IsLocal`
  (reserved-проверка на СЫРЫХ частях, go1.27.1 `isLocal`-подтверждено);
  `external-ui-url` НЕ валидируется путём (эталон лишь копирует —
  config.go:821). Дивергенции (задокументированы): проба
  `RtlIsDosDeviceName_U` не слинкована — Aeris СТРОЖЕ на `BASE.*`
  (fail-closed D-35); экзотические Go-базы — вне набора.
- **B3 (грамматики):** 8 декодерных `[]netip.Prefix`-ключей
  (`tun.route-address`/`route-exclude-address`/`inet6-address`/
  `inet4-route-*`/`inet6-route-*` — config.go:288/297/299/323-326 +
  `skip-auth-prefixes` — config.go:417) — netip-точная грамматика на
  гейте: ведущие нули префикса и знак — отказ («bad bits after
  slash», go1.27.1-confirmed), голый `/0` — принятие;
  `tun.loopback-address` — грамматика голых адресов (`[]netip.Addr`,
  config.go:295); `dns.fake-ip-range`/`fake-ip-range6` — валидация
  БЕЗУСЛОВНАЯ (эталон парсит без mode-гейта — config.go:1491-1509,
  блочный вердикт — отдельный блок :1511); семейственный вердикт
  (v4/v6) — рантайм. Рантайм-слой — та же грамматика (никогда не
  расходится: `aeris-tun::parse_prefix_bits` / `aeris-dns::
  fakeip::parse_range` / `aeris-core::parse_fake_ip_range`).
- **TUN-D2/TUN-D3 (отчётность инертных):** модуль `aeris-core::
  general_config` — PURE-проход по документу: присутствие + не-null
  инертного ключа (реестр 18 верхних + `profile.*` 2 +
  `external-ui-name`/`external-ui-url`/`skip-auth-prefixes`) →
  `GeneralWarning::InertKey`; 35 немаппленных ключей эталонного
  `RawTun` (config.go:276-334) → `UnmappedTunKey`. Порядок
  детерминирован (фиксированный словарь), значение НЕ эхоится;
  рендер — eprintln-сервитут `tun_direction::run_session` (ДО
  tun-гейта; CLI `aeris tun plan` — без рендера, заметка в журнале).
  5 ключей с ПОЛНОЙ цепочкой консумпции подключены к YAML-чтению:
  `tun.inet6-address`, `tun.inet4/6-route-address`,
  `tun.inet4/6-route-exclude-address` (консумпция: `routes.rs`,
  `iface_config.rs`).
- **TUN-C3 (null-семантика):** `lan-allowed-ips`/`lan-disallowed-ips`
  — ABSENT сохраняет дефолт эталона `[0.0.0.0/0, ::/0]`
  (config.go:490), явный NULL обнуляет срез (паритет го-yaml v3
  `d.null`; Q14c «паритет: null обнуляет»); закреплено гейт-тестами,
  наблюдаемость — с консумпцией (ключи несут REPORTED).

**Док-пачка 12-43 (решения владельца 30-31.12; матрица
`handoff-A43/parity_matrix_12_rerun.md`):**

- **REPORTED-словарь — расширение (N5/N6, матрица §2.5):** +10
  верхнеуровневых ключей — `routing-mark` (N5: видимость как нодный
  уровень RoutingMarkUnsupported; fwmark — Linux-механизм, на
  Windows применять нечего), `authentication`, `inbound-tfo`,
  `inbound-mptcp` (N6 группы B/E — «провод» под фичу слушателей),
  семейство контроллера `external-controller-pipe`/`-unix`/`-tls`/
  `-cors`/`-routing-mark` + `external-doh-server` (N6 группа C —
  «провод» под фичу контроллера; Linux-специфичные — «не применимо
  на Windows», зеркально N5). Реестр: 28 верхних ключей.
  **N7** — `global-client-fingerprint`: эталон ключ УДАЛИЛ
  (`config.go:764-766` — error-лог, парсинг продолжается); эхо-
  предупреждение `GeneralWarning::RemovedKey` с указателем
  поддерживаемого пути (нодовый `client-fingerprint`).
- **P14 — словарь гейта выровнен:** `smart`/`adaptive` УБРАНЫ из
  `GROUP_TYPES` (`aeris-config`) — ранний отказ на разборе (тайминг
  как эталонный errType `adapter/parser.go:218-219`); D-39 в силе
  (реализаций типов в программе НЕТ — удалять нечего, кроме записи
  словаря); второй слой `GroupKind::parse` сохраняет `Unsupported`.
- **P1 — VLESS `udp`:** двухчастный паттерн (прецедент ss/vmess/
  trojan): парсинг строгого bool в `NodeSpec` (absent/null → false)
  + гейт `!udp` → `Unsupported` в UDP-путях ДО диала
  (`connect_node_udp`/`connect_node_udp_carried`); эталон
  `vless.go:67` → `:500`.
- **N4 — граница `geosite-matcher`:** Aeris использует фиксированный
  geosite-матчер (единственная реализация — паритет
  `rules/common/geosite.go`); выбор алгоритма эталона (mph/succinct)
  — mihomo-специфика — задокументированная граница (решение
  владельца 31.12 (c)).
- **P10 — граница `hidden`/`icon` (карточки proxy/group):** UI-поля
  presentation-слоя — нулевая маршрутная семантика (эталон: только
  info-ответы контроллера-API); ядро НЕ консумирует — GUI рендерит
  из профиля; экспозиция через контроллер-API — отложенный трек
  (решение владельца 31.12 (c)). Профиль АКТИВЕН (hidden ×3,
  icon ×12), рантайм не затрагивают.

## 7. DPI / VPN

| Фича | Эталон | Aeris | Этап |
|---|---|---|---|
| DPI-механизм (Zapret2-семантика как полноценный outbound) | Zapret2/Flowseal | ✅ влит (этап 10 закрыт 28.12, окончательно 29.12 — журнал 10g-68): нативный Rust по семантике Zapret2 (D-31, чистая комната) — крейт `aeris-dpi` (модель параметров/профилей winws2-грамматики, десинх-движок fake/multisplit/..., conntrack + реассембл, Lua-рантайм mlua + фикстуры совместимости zapret-lib/zapret-antidpi/zapret-auto, списки DPI-03, автоподбор + диагностика DPI-04, live applist PID→имя), мост `aeris-core::zapret_outbound` (маршрут ZAPRET, `RouteOutcome::Zapret`, `ZapretRuntime`, сингл-гард сервиса, watchdog-циклы), FFI-граница `aeris-windivert`; схема `zapret:` — CONFIGURATION §7 (D-55); ELEVATED-прогон 28.12 — см. STATUS; композиция этапа 11 (D-46 аудит): `CoreRoot` lifecycle — независимые циклы VPN/DPI/DNS (11-1b), обёртка `WindowsDpiModule` + `DpiPlane`/`dpi_plane_from_states` поверх `ZapretSettings::from_document` (D-55) + ZAPRET-payload нога пайплайна (11-3b); `aeris-ipc` по-прежнему честно `dpi: unavailable` | этап 10 закрыт; 12-10-i ЗАКРЫТ (машина DPI-владельца + событийный шов DpiPlane — `dpi_runtime`, коммит `351cce3`); остаток — рантайм-сервис/CLI/инсталлятор + живая проводка (стадия 4). рантайм-биндинги «пер-роутинг выбор/хот-своп» КОРРЕКТИРОВАНЫ под D-55 + референс-факты 12-10: пер-роутинг выбор НЕ вводится (правило-цепь не несёт идентичность стратегии), смена набора стратегий = рестарт движка (D-g25) |
| WinDivert | ✅ | ✅ FFI-граница `aeris-windivert` (чистая комната по публичной API-поверхности 30 экспортов — 9 core + 21 helper; LGPL v3 по решению владельца R10-D2; restricted search + TOFU SHA-256, прецедент WINTUN-SEC-1); официальные подписанные бинарники репозиторием НЕ распространяются — доставка стадия 12 (R10-D3); живые гейты — env-гейт `AERIS_WINDIVERT_DLL` (без драйвера — явная типизированная ошибка, никогда не тихий fallback) | этап 10 |
| Kill Switch / независимые циклы VPN/DNS/DPI | — | 🟡 влит (C.5b+C.5c+C.5d, 25.12): грамматика режимов {off, proxy-only, strict, persistent} + WFP-план как чистые данные (`aeris-tun::killswitch`), YAML-контракт `kill-switch.mode` зафиксирован до кода (CONFIGURATION §6, ARCHITECTURE §5); рантайм-применение через `fwpuclnt` — крейт `aeris-wfp` (FFI-граница) + мост `aeris-tun::wfp_bridge` (C.5c), живой гейт `AERIS_WFP_LIVE` (админ, F4 §9.3); интеграционный гейт плана через мост+движок — `aeris-tun/tests/wfp_plan_gates.rs` (C.5d); интеграция в оркестратор — закрыта (C.7d4c: композиция сессии `compose_session` + живые ELEVATED-гейты 26.12 — полный lifecycle на реальном адаптере) | независимые циклы VPN/DNS/DPI — ЗАКРЫТЫ (D-46 аудит: этап 11 — `CoreRoot` 11-1b: три независимых дескриптора, решётка состояний Stopped/Starting/Running/Stopping/Failed, идемпотентный `shutdown_all` VPN→DPI→DNS, сбой модуля не роняет процесс (ARCHITECTURE §1); SPEC §4:43 выполнено); persistent-режим: каркас 11-5 (`killswitch_startup_sequence`: Open → CleanupOrphanFilters → Apply; очистка ОБЯЗАТЕЛЬНА до применения) — Fwpm-шов перечисления/очистки сирот — ЗАКРЫТ срезом 12-4 (`aeris-wfp`: курсорный drain `enumerate_filters`/`enumerate_sublayers`, живой гейт `AERIS_WFP_LIVE` 6/6; прод-драйвер шва — `aeris-core::killswitch_startup`, скоуп сканирования — display-name неймспейс `aeris_tun::killswitch`) — этап 12 (D-46 аудит); «питание» (WM_POWERBROADCAST) + мост колбэк→очередь `subscribe()` — этап 12; грамматика утечек Xray-стиля (DNS-05) — отложенная возможность (D-e2, 27.12: TUN-02 закрыт без грамматики — режимы + strict-DNS + ELEVATED-гейты; расширение = отдельный срез по парити-программе/эскалации владельца) |

**Заметка маппинга режимов автоподбора (10f D3 / D-g26, 28.12):**
словарь REQUIREMENTS DPI-04 АВТОРИТЕТЕН; семантика выведена из
уровней blockcheck2 + gui-watchdog; пресеты — `AutoSelectMode::
apply_to` (`aeris-dpi::autoselect`): **quick** ↔ blockcheck2
`quick` (минимальный набор — 4 HTTPS-пробы D-16, одна попытка,
стоп на первой неудаче); **standard** (дефолт) ↔ blockcheck2
`standard` (полный набор проб, 3 попытки, тестирование НЕ
прекращается при неудаче); **extended** ↔ расширенный (глубокая
deep-body-проба gui-паритет + полный пул кандидатов Flowseal
auto-BAT); **custom** ↔ настраиваемые цели/тесты (DPI-04
«configurable tests»). **veryquick/force** из blockcheck2 НЕ
заявляются (никогда не входили в DPI-04 — честная граница, не
«забыли»). Число попыток (3) — решение Aeris (эталон blockcheck2
оставляет счётчик попыток диалогу пользователя; задокументировано
в крейте). Manual-apply по умолчанию (D4): автоподбор выдаёт
`Proposal`, применение — явная операция API.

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
    (карточки внедряются); SAFARI Captured 29.12 (LAN-стенд, 40/40 iPhone-захабов — Safari 27.x / iPhone 14 Pro Max / iOS 27.2.1, консенсус байт-идентичен;
         карта `safari_26_3` переведена на `Provenance::Captured` (ключ реестра
    сохранён — стабильность пула/тестов); опровергнуто «Safari не несёт
    MLKEM/GREASE`; интероп-матрица PASS против реального Xray.
     ANDROID-захват (20/20, Chrome 159.0.8154.112, RedMagic 10 Pro Plus)
     подтвердил форму `CHROMIUM` (второй источник, мобильная платформа);
     карта `ANDROID` (OkHttp-форма) остаётся Synthetic — `ANDROID_CHROME`-
     дубль не заводится; IOS-карты — Synthetic (захвата по версиям iOS нет).

**P1 (PROTO-02, этап 6):** закрыты срез A VMess (PR #43), срез B Trojan
(PR #44), срез C SS/2022 (PR #45), срез D Hysteria2 (PR #46 — двойной оркл
Mihomo+Xray и интероп против реального Xray, оффициальный сервер — третья
реализация, [D-48](DECISIONS.md)), срез E TUIC v5 (PR #47 — оркл mihomo +
прод-стенд каноничной реализации Itsusinn/tuic, [D-47](DECISIONS.md)),
срез F AnyTLS (PR #48 — оркл mihomo + прод-стенд референсной реализации
anytls-go, [D-47](DECISIONS.md)), срез G диспетч Hysteria2/TUIC/AnyTLS
в `aeris-connect` (PR #49 — спеки + connect-пути + туннели, маппинг
полей по адаптерам mihomo `af0c8cd6`, стенд-раунд + ручная реплика
владельца);
WG/AWG — закрыт парити-программой A8 (26.12, A8.1–A8.6: цепочки I1–I5
`9fcce1f`, RandomTrailers TX/RX `8419cd4`, сверка HPK-раскладки + фиксы
обфускационного слоя A8.1, слой сессии + рантайм-мост A8.2, WFP-уровень +
живые гейты A8.3, CLI `aeris tun wg` A8.4, совместимость mihomo-декода +
приём v1.5 J1–J3/Itime A8.5; ядро закрыто PR #38; решение D-30 по `ring` →
aws-lc-rs реализовано; решение владельца 26.12: интеграция = этапы
9/11/12, паритет с tools/client — продуктовый уровень вне P1).
Ручные браузерные реплики по [D-49](DECISIONS.md):
VMess/Trojan/VLESS/Hysteria2/TUIC/AnyTLS — выполнены владельцем
(Hysteria2/TUIC/AnyTLS — также через диспетч-путь среза G);
SS2022 — раунд на стенде физически заблокирован (интермиттентная
фильтрация пути; диагностика и локальный контрольный раунд на loopback —
STATUS); решение владельца 2026-12-24: ретрай с другой сети не
нужен — инстанс :61102 погашен, раунд закрыт как невыполнимый на
стенде (UFW не тронут).

**P2 (паритет транспортов Mihomo-конфигов):** закрыты все четыре среза
— срез H: WebSocket, HTTPUpgrade, plain `network: http` (PR #50 — крейт
`aeris-websocket`, интероп против реального Xray + стенд + браузерная
реплика); срез I: gRPC/GUN (крейт `aeris-gun`, интероп 5/5 против
реального Xray + стенд 3/3 + браузерная реплика 3/3; разрывы —
рантайм-PING/пулинг, h2c); срез J: самостоятельный `network: h2` (крейт
`aeris-h2` — mihomo-only фича, Xray 26 транспорт отвергает; мок-сервер +
оракул-векторы головы PUT-запроса; стенд 4/4 против официального оркла
Xray v24.11.30 — последний релиз с h2-сервером, пин в sources.json — +
браузерная реплика D-49 ipleak.net, «работает»; см. STATUS); срез K:
KCP/mKCP (крейт `aeris-kcp`, носитель — vmess; оракул-фикстуры 44
вектора + стенд 4/4 против Xray 26 во всех трёх формах масок +
браузерная реплика D-49 4/4 — 209 CONNECT, «работает» в каждом
режиме; порядок масок Xray `[auth, header]` задокументирован по
Go-зонду — см. §2 и STATUS).

**P3 (этапы 7–11 по ROADMAP):** DNS-рантайм, маршрутизация/группы, TUN, DPI.

**Наблюдения D-34 (без немедленного включения):** ShadowQuic, MeKya, SSR,
JLS/ReTLS/TLS-Mirror, ECH, ChromeParrot (QUIC-фингерпринт оффициального
Hysteria2 — спайк среза D: вне матрицы паритета Hysteria2 (в референсах
Xray `proxy/hysteria`/Mihomo отсутствует), выполним в quinn+rustls без
физических блокеров, STATUS), SOCKS5/HTTP-клиент — кандидаты на оценку
по D-26 при появлении запроса владельца или в подписках (D-29-мониторинг).

**Находки P3-C C.1 (25.12) — задокументированные расхождения
(срез `aeris-tun`, ветка `p3c-tun`).** Чистая комната по запиненным
ревизиям (mihomo `af0c8cd6`, sing-tun `v0.4.30`); все расхождения
fail-closed (D-35), каждое запинено комментарием-решением в `config.rs`:

1. **Паритет-фикс (исправлен в срезе, D-53)**: `tun.stack` в aeris-config
   проверялся СТРОГИМ `enum_field`, тогда как эталон приводит значение к
   нижнему регистру перед матчингом (`constant/tun.go`
   `TUNStack.UnmarshalText`) и принимает `stack: System` — валидный
   Mihomo-конфиг отвергался (CFG-01). Исправлено на `enum_field_ci` +
   тест case-вариантов; `gvisor` остаётся отвергнутым (замена D-04 —
   единственное намеренное расхождение набора значений).
2. **Дефолт stack**: эталон `DefaultRawConfig` ставит явный `mips`;
   Aeris оставляет написание отсутствующим (→ `Auto` с явной
   диагностикой) — DEFAULTS запрещает RIPS-как-дефолт до подтверждения
   стабильности.
3. **Границы диапазонов**: эталон парсит endpoint как u64 и тихо кастует
   в ширину поля (порт >65535 оборачивался); Aeris отказывает
   (`InvalidField`).
4. **Whitespace-only элемент диапазона**: эталон материализует `0-0`
   (трим до пустоты в `newIntRange`); Aeris пропускает элемент.
5. **Длина префикса**: только ASCII-цифры (эталонный `Atoi` принял бы
   «+8»).
6. **Отрицательные `udp-timeout`/`icmp-timeout`**: эталон пропускает без
   проверки; Aeris отказывает.
7. **IPv6-зоны в адресах**: отказ (строже `netip.ParseAddr`, который
   зоны принимает).

Деривация адреса TUN (паритет, не расхождение): един IPv4-/30 префикс =
адрес `dns.fake-ip-range` (дефолт `198.18.0.1`) с префиксом /30, БЕЗ
маскирования (`netip.PrefixFrom`-паритет: `198.18.0.1/16` →
`198.18.0.1/30`, не `198.18.0.0/30`).

**P3-C C.2a находки (25.12) — Wintun FFI-граница (срез `aeris-wintun`,
ветка `p3c-tun`, коммит `ef416c9`).** Чистая комната по запиненной
ревизии wintun `ec0a6b9` (`api/wintun.h` + `api/exports.def`);
референсный код не копировался. Расхождения с практикой референсных
потребителей — fail-closed (D-35), каждое задокументировано:

1. **Загрузка DLL**: только restricted search (application dir +
   system32; поиск в cwd/PATH ЗАПРЕЩЁН — анти-DLL-hijack) либо явный
   путь; референсные примеры используют обычный `LoadLibrary`.
2. **Валидация на границе** до FFI-вызова: ёмкость кольца — степень
   двойки в [128 КиБ, 64 МиБ], пакет ≤ 0xFFFF, имена — непустые без
   внутренних NUL; референс передаёт значения в DLL как есть.
3. **Отложенная поверхность**: исчерпана — `WintunSetLogger`
   забинден в C.5 диагностики (конкурентная сериализация
   callback'ов), `WintunDeleteDriver` забинден в срезе
   дистрибуции 12-18 (забота инсталлятора; DESTRUCTIVE —
   автоматических живых гейтов нет, ручная операция R10-D3).
4. **SendPacket**: у Wintun нет cancel API — дроп неотправленного
   пакета течёт слотом кольца до конца сессии (задокументированный
   sharp edge; порядок аллокаций определяет порядок отправки).

Живые драйверные прогоны — открытый физический блокер F4 (§9.3): на
dev-хосте нет прав администратора. *(Пометка M-19, 31.12: ЗАПИСЬ
ИСТОРИЧЕСКАЯ — F4 ЗАКРЫТ 26.12, 11/11 PASS, см. §9.3; гейт-файл
`aeris-wintun/tests/wintun_live_gates.rs` существует.)* Срез покрыт 12 юнит-тестами + 2
закоммиченными L-гейтами (`AERIS_WINTUN_DLL`, самоскип); замер
покрытия 64.97% Lines — остаток класс J (драйвер-зависимые FFI-пути,
комментарии `// J (P3-C C.2)`) и артефакты тест-кода.

**P3-C C.3 находки (25.12) — ядро RIPS-стека (срез `aeris-rips`,
ветка `p3c-tun`, коммиты `7dcecc7` + `18ae591`).** Чистая комната по
запиненным ревизиям sing-tun `28b73db` (v0.4.30,
`internal/gtcpip/header/*`) и gvisor `e2cbcd6` (метакс-форк,
`pkg/tcpip/network/*` + `internal/fragmentation`): семантика/RFC-
поведение, код не копировался (Apache-2.0). `#![forbid(unsafe_code)]`
(D-35). Расхождения с практикой референсов — fail-closed, каждое
задокументировано решением в коде:

1. **Подмножество IPv4-опций**: известными признаны только EOL/NOP
   (однобайтовые), Timestamp (≥4), Record Route (≥3), Router Alert
   (==4); прочие типы — генерик (октет длины + влезание в заголовок).
   Grammatика паритетна с эталоном; состав зафиксирован мутационным
   корпусом тестов.
2. **EOL-терминация**: итерация опций останавливается на EOL
   (Linux-parity; остаток — паддинг). Эталонный итератор
   дополнительно выдаёт EOL-элемент — поведение после EOL совпадает
   (остановка).
3. **ESP (50) / AH (51) / Mobility (135)**: синтаксический обход
   трактует их как UpperLayer-элемент (цепочка не рвётся);
   политический отказ — диспетч протоколов вызывающей стороны (C.4/C.7).
   Граница модулей: синтаксис vs политика.
4. **Экспериментальные 253/254**: no-op паритет — содержимое
   пропускается, цепочка продолжается через Next Header (семантика
   эталона).
5. **Реассембли**: любое пересечение/конфликт — дроп всего
   реассемблера (RFC 8200 §4.5 + Linux-parity для IPv4); точный
   дубликат — игнор (НЕ дроп); IPv6-идентичность БЕЗ протокола
   (RFC 8200 §4.5), протокол берётся из ПЕРВОГО фрагмента;
   атомарные фрагменты (offset 0 + !More, RFC 6946) реассембли не
   проходят — `is_atomic()` на эндпоинте. Лимиты — Linux-parity:
   блок 8 байт, память 4/3 МиБ с вытеснением старых, таймауты
   30 с (IPv4) / 60 с (IPv6). Таблица clock-agnostic: вызывающая
   сторона инъецирует now_ms (детерминизм D-54).
6. **Leading zeros в IPv4-CIDR**: отклонены (паритет Go netip —
   во избежание октальной путаницы); IPv6-парсер — RFC 4291 §2
   (`::`-сжатие, встроенный IPv4 в последних 32 битах, без зон).
7. **Политика эндпоинта** (HBH только первым, остановка forwarding
   на первом не-HBH, запрет известного ext после Fragment): вне
   синтаксического модуля — проводка C.7; итератор даёт синтаксический
   обход + типизированные элементы.

**Матрица паритета RIPS ⊇ эталон (требование владельца 25.12: «Rips
не должен быть ни в чём хуже, чем mips и остальные стеки» — функции +
скорость + стабильность).** Инвентарь точной обвязки эталона
(sing-tun `28b73db` `stack_gvisor.go`): NetworkProtocols ipv4+ipv6;
TransportProtocols tcp+udp+icmp(4/6); дефолтные маршруты v4/v6 → NIC;
SetSpoofing(true) + SetPromiscuousMode(true); TCP: SACK явно включён,
ModerateReceiveBuffer, буферы 1..20 КиБ; forwarders TCP (с
loopback-адресами)/UDP/ICMP (ICMPTimeout); LinkEndpointFilter
(broadcast).

| Функция | RIPS-модуль | Срез |
|---|---|---|
| IPv4/IPv6 заголовки + валидация, классификация адресов | `ipv4`, `ipv6` | C.3 ✅ |
| Грамматика IPv4-опций (EOL/NOP/Timestamp/RecordRoute/RouterAlert + генерик) | `ipv4` | C.3 ✅ |
| Цепочка IPv6 extension headers (HBH/Routing/Fragment/DO/Exp/NoNext) + опции (Pad1/PadN/RouterAlert/биты действия) | `ipv6_ext` | C.3 ✅ |
| Реассембли фрагментов v4/v6 (дырочная модель, лимиты Linux-parity) | `fragment` | C.3 ✅ |
| CIDR-префиксы v4/v6 + LPM-таблица (метрики, изоляция семейств) | `route` | C.3 ✅ |
| TCP: SACK + RACK-стиль recovery-exit + HoL, буферы 1..20 КиБ | `sack`/`xmit`/`rcv`/`state`/`engine` | C.4 ✅ |
| Congestion control: CUBIC (дефолт, модификатор HyStart++) + BBR v1 + BBR v3; reno исключён из выбираемого набора (конфиг-маппинг `reno`→cubic + диагностика) | `congestion/{cubic,hystart,bbr,bbr3,rate}` | C.4 ✅ |
| UDP грамматика (заголовок/чексуммы/валидность `udp_valid`) | `udp` | C.4a ✅ |
| UDP транспорт: флоу-машина датаграмм (единый путь System/Rips/Mixed — D-71) | `udp_transport` | п.1(б): срез 0 ✅ (контракт), реализация — в работе |
| ICMPv4/ICMPv6 + ND (NS/NA/RS/RA + опции) | `icmp4`/`icmp6`/`ndp`/`ndp_options` | C.4a ✅ |
| forwarder-семантика/loopback/broadcast/spoofing/promisc/дефолтные маршруты | обвязка эндпоинтов | C.7 |
| IGMP/MLD/ARP/NDP-on-link/DHCPv6-RA | — | N/A: link-уровень, вне raw-IP TUN-пути (обоснованная граница, не пробел) |

Набор алгоритмов перегрузки (требование владельца 25.12: «в rips
должны быть bbr, bbr3 и другие алгоритмы перегрузки») ШИРЕ эталона:
gvisor@`e2cbcd6` знает только cubic/reno/rack/sack; в эталонной TUN-
сборке congestion для TUN-TCP НЕ настроен (в mihomo congestion живёт
только в QUIC-транспортах tuic/hysteria) — расширение требования
владельца, не дивергенция. BBR v3 — по draft-cardwell-iccrg-bbr-
congestion-control (ECN-обработка, ускоренный refill,
loss-avoidance); выбор — поле модели `congestion_control:
cubic|bbr|bbr3|reno`, дефолт cubic, неизвестное значение — ошибка
парсинга (fail-closed); тесты — детерминированные сценарии ACK/loss/
RTT + симуляция канала с инъекцией задержек/потерь.

Уточнение набора владельца (25.12, дословно: «Сетевые стеки помимо
cubic bbr bbr3 добавляй только если они могут быть лучше
3 вышеуказанных»): выбираемый набор RIPS = {cubic, bbr, bbr3};
**reno ИСКЛЮЧЁН из выбираемого набора** — доминируется всеми тремя
(cubic спроектирован как Reno-friendly ускорение; bbr — модельная),
критерий «может быть лучше» не выполнен; mips имеет reno →
дивергенция фиксируется здесь с обоснованием (инструкция владельца
25.12), статус «не хуже» пересчитан по новому критерию (качество >
количества). Конфиг-совместимость: пустое/`cubic`→cubic (дефолт),
`bbr`/`bbr3`→одноимённые, **`reno`→маппинг в cubic + явная
Info-диагностика** (замена видимая, не скрытая; прецедент mips→Rips),
неизвестное значение — отказ парсинга. HyStart++ (RFC 9406) —
ВНУТРЕННИЙ модификатор старта CUBIC (улучшает cubic → критерий
выполнен), НЕ выбираемый алгоритм; для BBR не применяется (BBR
владеет своим Startup).

Скорость/стабильность (требование владельца 25.12): criterion/divan в
workspace НЕТ — собственный микробенч-харнесс (std + `black_box`,
новые зависимости не вводятся); метрики C.6 обязательны:
throughput (Mpps/Gbps), latency p50/p99, CPU/пакет, идентичные
workload'ы RIPS vs gvisor-линейка vs системный стек; стабильность:
мутационный корпус на каждый парсер, ресурсные лимиты (фрагменты —
реализованы; TCP-буферы 1..20 КиБ — C.4; таймауты — C.3/C.4; очереди по-флоу (UDP 1024/флоу) + кап датаграмм NIC — C.7),
ни один невалидный пакет не роняет процесс, soak-прогон
#[ignore]/env-гейт (прецедент `wintun_live_gates`).

**P3-C C.4 находки (25.12) — транспорт RIPS (крейты `aeris-rips` +
`aeris-tun`, ветка `p3c-tun`, коммиты `e4c0880`..`77c53c2`).**
Чистая комната по запиненным ревизиям (UPSTREAM-LICENSES §«P3-C C.4
референс-ревизии»): mipstack `9a80a07` (MPL-2.0 — TCP/CC
грамматика), Xray `cb0b20e` v26.12.22 (MPL-2.0 — TCP-движок
`proxy/tun/tcp_lightweight.go`), sing-tun `28b73db` / gvisor
`e2cbcd6` (Apache-2.0 — границы заголовков и буферы, линейка C.3).
Код НЕ копировался — семантика/RFC-поведение. `#![forbid(unsafe_code)]`
(D-35).

1. **Xray-находки приняты как решения** (сверка по указанию
   владельца «следи за xray tun...»; журнал — не копирование):
   RFC 6298 RTO + tick-гранулярность (сетка 100 мс, порог 3 тика,
   удвоение, потолок 600 тиков, 5 SYN-ретрансмиссий + give-up,
   window-пробы каждые 10 тиков, FIN-linger 30 с); SACK-скорборд
   (кап 1024, скан дыр — `sack.rs`); RACK-стиль recovery-exit
   (una ≥ recover) + HoL-ретрансмиссия (находка 6 — лучше
   рено-«ACK ретрансмита»); PAWS-подобный TS-фильтр
   (seq ≤ rcvAcked); ssthresh-пол max(min(cwnd,flight)/2, 2·mss);
   порядок `on_ack` строго по эталону, включая exempt
   handshake-сегмента (input 453-478).
2. **Дивергенции движка от Xray `tcp_lightweight`** (каждая
   зафиксирована комментарием в коде):
   - TIME-WAIT 2·MSL = 60 с (литерал RFC + Linux-совместимый
     refresh) vs мгновенный аборт Xray (526-529);
   - close до установки — RST-аборт vs Xray-FIN (1236): dial-only
     машина не имеет перехода для подтверждённого FIN
     несинхронизированного соединения;
   - TLP: проводка выполнена (C.7e e-1a, коммит `a5647ce`): движок
     владеет штампом последнего отправления и испускает хвостовую
     пробу на тик-сетке (ARM через `plan_tail_loss_probe`, FIRE один
     раз за arm); разрешение — грамматика TxControl + хук
     `on_tail_loss_probe_recovered` контроллера; задокументированные
     дивергенции — модуль-доки `engine.rs` (пересчёт дедлайна от
     нового штампа, div_ceil-оценка outstanding, FIN-only без пробы,
     хвост = байты);
   - MSS-фолбэк 536 при отсутствии опций пира vs MTU-производный
     Xray (230/245);
   - PSH — queue-tail семантика vs per-call якорь Xray
     (1169-1171): конкурентная дописка в blocked-flush переносит
     PSH на более поздний сегмент; флаг advisory;
   - обработка ACK гейтится за sequence-приемлемостью vs
     безусловный `acknowledge()` Xray (input 522-524): замыкающий
     ACK на sequence-неприемлемом сегменте (ретрансмит FIN пира)
     отбрасывается; сетка FIN-ретрансмиссий + RST-бэкстоп
     ограничивают затык;
   - полная машина состояний (RFC 793/9293 + грамматика
     mipstack) vs lightweight Xray без состояний (нет simultaneous
     open, нет полноценного закрытия) — RIPS шире (критерий
     владельца «не хуже mips»).
3. **Строгий RST-вердикт (RFC 5961)** vs пермиссивная формула Xray
   (строка 481): on-path спрей в окне приёма не убьёт соединение;
   точное совпадение с RCV.NXT или исключение потреблённого FIN →
   Reset, в окне но не точное → Challenge ACK, вне окна → тихий
   дроп.
4. **Пейсер** — введён (C.7e e-1b, коммит `878e1a2`; доменный слой
   `engine.rs`, решение D-e4): токен-бакет на дренажных точках
   (бюджет = скорость × истёкшее время, долговой кап = залп×MSS —
   паритет `maximumDebt`); скорость — свой рейт контроллера
   (`pacing_rate()` > 0, BBR-семья), иначе формула окна Linux
   `max(cwnd, flight) × ratio / srtt` (паритет `windowPacingRate`);
   потолок `MaximumPacingRate` — API-опция
   `EngineConfig::with_max_pacing_rate` (дефолт — без потолка;
   YAML-формы нет — FACT e-1); стартовый залп 10 сегментов
   (паритет `tcpPacingInitialBurst`); субтиковый пейсинг неисполним
   на тик-драйве (100 мс) — дивергенция от дедлайн-планировщика
   mipstack задокументирована (модуль-доки); трейт-хук
   `pacing_delay` НЕ вводился — бюджет движок считает сам (D-e4);
   Xray пейсера не имеет — дивергенция в сторону усиления
   (критерий владельца «не хуже mips»: Mpps-ось C.6).
5. **Гейты/покрытие**: C.4a — 259 тестов (`ndp` 100% Lines,
   `ndp_options` 98.45% — остаток недостижимые panic-ветки
   let-else в тестах); C.4b — все cc-файлы 100% Lines; C.4c —
   `sack`/`rto`/`timer`/`state`/`xmit`/`rcv`/`keepalive`/`engine`
   все 100% Lines/Regions/Functions; aeris-rips lib 729 PASSED,
   TOTAL 99.65% Lines; aeris-tun + aeris-config 154 PASSED (C.4b
   конфиг-маппинг).
6. **Не проверено и почему (D-36)**: живые драйверные прогоны —
   F4 (нет прав администратора на dev-хосте, §9.3); замеры
   throughput/latency/CPU против эталонной линейки — C.6 (MIPS-
   сравнение обязательное, TUN-01/D-26); ModerateReceiveBuffer —
   N/A (явный drain, задокументировано в `rcv`); zero-copy
   keep-путь буферного retention (находка 13) — C.7.

**P3-C C.5 находки (25.12, закрыто C.5d) — маршруты + Kill Switch/WFP-план + WFP-рантайм + диагностика
(`aeris-tun`, `aeris-wfp`, `aeris-wintun`, ветка `p3c-tun`, коммиты `b0bef81` + C.5b + C.5c + C.5d).**

Чистая комната по запиненным ревизиям (UPSTREAM-LICENSES §«P3-C C.4
референс-ревизии»): sing-tun `28b73db` (маршруты/шлюзы/strict-route
WFP-лестница), mihomo `af0c8cd6` (смешанные `route-address` списки,
слияние/сплит семейств), Xray `cb0b20e` (грамматика утечек — только
исследование). Код НЕ копировался.

1. **C.5a — маршруты (`routes.rs`)**: авто-покрытия `0.0.0.0/0` +
   `::/0` (v6 — под IPv6-гейтом), явные таблицы вместо дефолта,
    вычитание исключений как каноническая префикс-разница (рекурсия
   «разрез вокруг дыры», сортировка + дедуп), деривация шлюзов
   («следующий адрес внутри префикса, иначе сам адрес»; переполнение
   границы вселенной → сам адрес, наблюдаемо как Go-fallthrough),
   `strict_wfp = auto-route && strict-route`. **Коррекция AUD-T1-02
   (триаж 02.01)**: план нормализуется ПОЛНОСТЬЮ перед передачей
   Windows — host bits каждой записанной сети и каждого исключения
   сбрасываются (`10.1.2.3/8` → `10.0.0.0/8`), вложенные/смежные
   префиксы схлопываются до нормальной формы
   (`10.0.0.0/8` + `10.1.0.0/16` → одна `10.0.0.0/8`; эталон —
   mihomo `listener/sing_tun/server.go:166-191,410-413`,
   `ipaddress.collapse_addresses`); сравнение — нормальная форма,
   а не порядок вывода.
2. **Паритет-фикс C.1**: `route-address`/`route-exclude-address` —
   смешанно-семейные списки (эталон `[]netip.Prefix`), разделение по
   семейству на границе wiring (разрез `Filter(Is4)`/`Filter(Is6)`);
   v4-in-v6 написания → семейство v6; порядок слияния — смешанный
   список вперёд, дедикейтед-таблицы позади (порядок внутри
   семейства сохраняется).
3. **Дивергенции routes (задокументированы в коде)**: канонический
   порядок (адрес, префикс) вместо порядка netipx; без капа на число
   маршрутов (паритет с эталоном).
4. **C.5b — Kill Switch (`killswitch.rs`)**: YAML-контракт
   `kill-switch.mode` {off, proxy-only, strict, persistent} зафиксирован
   ДО кода (ARCHITECTURE §5); дефолт `proxy-only` (DEFAULTS);
   регистронезависимо; неизвестное — fail-closed. WFP-план — чистые
   данные (подслой + фильтры + условия + действия), лестница весов
   13/12/11/10 (адаптация sing-tun: permit-приложений > permit
   интерфейса/NDP > DNS-блок > дефолт-блок). Инвариант «маршрут
   VPN-транспорта не пересекается с туннельным» — на уровне маршрутов
   не формулируется (маршруты не знают процессы); инвариант живёт в
   WFP-плане: permit VPN-транспорта по AppId — наивысший вес, всегда
   присутствует при активном режиме (клиент может переподключиться).
   Набор блокирующих фильтров зависит только от режима и адресации —
   НИКОГДА от доступности прокси (ARCHITECTURE §5).
5. **Отложенная возможность (решение C.5b)**: xray-грамматика утечек
   (`dns`/`all`/`allexceptlan`/`icmp`/`tcp`/`udp` с портами и CIDR,
   `wfp_block.go`) — TUN-02 требует четырёх режимов, не xray-
   грамматику; кандидат C.7 (политика DNS-05). Исключения моделируются
   как список AppId-дескрипторов + интерфейсы.
6. **C.5c — WFP-рантайм (`aeris-wfp` + мост `aeris-tun::wfp_bridge`)**:
   новый крейт `aeris-wfp` — домен-агонстичная FFI-граница (прецедент
   `aeris-wintun`): `fwpuclnt.dll` — системная DLL Windows (нет
   редистрибуции), объявления из запиненных `windows-sys =0.101.0`
   Win32-метаданных (`windows_link` режим "system" — анти-hijack),
   НОЛЬ новых зависимостей (lock-диф = запись пакета + рёбра).
   Семантика clean-room по запиненным ревизиям (sing-tun `28b73db` +
   Xray `cb0b20e`); GUID-векторы — литералы-оракулы этих ревизий
   (слои ALE_AUTH_CONNECT V4/V6, условия ALE_APP_ID/IP_PROTOCOL/
   IP_REMOTE_ADDRESS/IP_REMOTE_PORT); `FWPM_CONDITION_LOCAL_INTERFACE_INDEX`
   в Win32-метаданных ОТСУТСТВУЕТ — локальная константа-оракул
   (sing-tun constants.go:132); ICMP-алиасы: `ICMP_TYPE` = GUID
   `IP_LOCAL_PORT`, `ICMP_CODE` = GUID `IP_REMOTE_PORT` (алиасы —
   Xray tun_windows_wfp.go:72/76 + sing-tun constants.go:121-122).
   Архитектура: ЧИСТые билдеры/маршаллинг структур (тестируемы без
   DLL и без админа) + тонкие unsafe-оболочки с SAFETY-аргументами;
   RAII: `Engine` (Drop = close; динамическая сессия = teardown всех
   объектов — путь очистки Kill Switch), `Transaction` (Drop = abort
   если не committer — брошенная транзакция не держит write-lock
   BFE); condition-поддержки (ByteArray16/ByteBlob) — heap-boxes с
   keep-alive до конца синхронного вызова; типизированные ошибки
   `WfpError` + `error_name` для известных HRESULT (E_ACCESSDENIED/
   E_HANDLE/E_INVALIDARG); валидация имён/путей до DLL-вызова
   (fail-closed). Мост `wfp_bridge` (cfg(windows)) — план→спеки
   пословно (домен решает политику, граница исполняет); ключ
   подслоя передаётся аргументом (аппликатор создаёт подслой первым).
   Лейауты SDK-структур (FWPM_SESSION0=72, FWPM_SUBLAYER0=72,
   FWPM_FILTER0=200, FWPM_FILTER_CONDITION0=40) — ручные трассы
   x64-оффсетов + ассерты в тестах (ABI-drift guard); расхождение
   192↔200 ловлено ручным прогоном (арифметика хвоста).
7. **Паритет-фикс C.5b (в рамках C.5c)**: `FILTER_FLAG_CLEAR_ACTION_RIGHT`
   (флаг 8) на транспорт-permit — «жёсткий» permit, который нижние
   подслои/правила Windows Firewall не могут переопределить (эталон:
   sing-tun «protect ipv4/ipv6», Xray `selfFlags` на «permit Xray»);
   исключения-приложения — обычные permit (флаг 0). Поле
   `flags: u32` в `FilterDescriptor`; инвариант-тесты: транспорт = 8
   во всех активных режимах, остальное = 0.
8. **Не проверено и почему (D-36)**: живой WFP-прогон (полный
   lifecycle: open→transaction→sublayer→фильтры→teardown по ключам) —
   F4 (нет прав администратора на dev-хосте, §9.3); ручной путь:
   `$env:AERIS_WFP_LIVE = "1"; cargo test -p aeris-wfp --test
   wfp_live_gates -- --nocapture` в elevated-оболочке. Покрытие:
   `aeris-wfp` 88.30% Lines (остаток — FFI-оболочки, достижимые
   только с админом, + ветка отказа `UuidCreate`, недостижимая без
   fault-injection); `aeris-tun` мост 100% Lines; интеграция плана в
   оркестратор — C.7.
9. **C.5d — диагностика Wintun + интеграционные гейты (закрытие C.5)**:
   отложенная поверхность C.2a забинжена: `WintunSetLogger` →
   `WintunLibrary::set_logger` (необлигающий, процесс-глобальный;
   `None` = выключить) + `WintunLoggerCallback` (extern "system" fn;
   null-ниша `Option` = фиксируемый nullable-параметр) +
   `WintunLoggerLevel` (repr(i32) = C-enum ABI; INFO/WARN/ERR = 0/1/2
   — wintun.h) + `decode_logger_message` (lossy UTF-16 до NUL,
   защитный предел 4096 кодовых единиц против нарушителя контракта,
   NULL → пусто). Конкурентный контракт зафиксирован по wintun.h:
   драйвер MAY вызывает callback Конкурентно — sink сериализует сам;
   RE-вход в wintun из callback — защитная пометка (не цитата:
   логгер работает на потоках драйвера, ре-вход рискует дедлоком);
   потокобезопасность самого `WintunSetLogger` в wintun.h НЕ
   документирована — регистрация рано (start-up), подмена в рантайме
   — гонка, свойственная API.
   Мост в лог-канал ядра — ЗАКРЫТ (C.7e e-2, коммит `161e0f5`):
   канал ядра — `aeris-core::log` (минимальный OBS-01, D-e6/D-e7:
   уровни off..trace, дефолт warn, буфер 8 МиБ + счётчик дропов,
   хук redaction, точка присоединения backend); единственная
   установка `set_logger(Some(sink))` — RAII-гард
   `install_wintun_bridge` в композиции tun (`tun_wg_command`,
   C.5d-точка проводки), Drop снимает колбэк (дисциплина
   завершения); живой attach/detach-гейт — ELEVATED-раунд после
   сверки; backend (tracing или иной) — кандидат, полный OBS-01
   (файл/hybrid/история/export/метрики) — отдельный срез.
   Интеграционный гейт `aeris-tun/tests/wfp_plan_gates.rs`
   (`AERIS_WFP_LIVE`, админ F4 §9.3): strict-план — подслой +
   фильтры через мост → движок, commit, teardown по ключам; off-план
   — только подслой, ноль фильтров, пустая транзакция. Живое
   применение маршрутов в OS — device-слой (C.7) + на dev-хосте нет
   адаптера (F4). Покрытие: `decode_logger_message` +
   `WintunLoggerLevel` — 100% Lines (матрица null/пусто/ASCII/
   юникод/суррогат/предел); `aeris-wintun` всего 66.80% Lines
   (было 64.97% — прирост чистая логика; остаток = J-класс
   FFI-оболочки, живые гейты). Устаревшие указатели исправлены
   (§4 строка TUN, §8-C.3): очереди по-флоу — C.7 дизайн
   (UDP 1024/флоу + кап датаграмм NIC), не C.5.

**P3-C C.6 находки (25.12) — MIPS-сравнение: харнессы, стабильность, замеры (ветка `p3c-tun`, коммиты `bbc9938` + C.6b + C.6c + `ad75652`).**

Харнессы: Rust — интеграционный гейт `crates/aeris-rips/tests/rips_bench.rs`
+ общий модуль `tests/bench_harness/` (парсер workload'ов fail-closed,
статистика, wire-адаптер, скриптованный peer, драйвер с виртуальными
часами, ось CC); Go — `tools/bench/go/` (три линии: mipstack `9a80a07`,
gvisor `e2cbcd6`, системный стек; свой go.mod вне cargo workspace);
общие workload-файлы `tools/bench/workloads/*.bench` (один файл = один
сценарий). НОВЫХ зависимостей НЕТ (DEPENDENCY-POLICY): criterion/divan
в workspace нет — собственный харнесс (std + `black_box` / Go std).

1. **Две оси CC (находка C.6a, сверка по коду)**: движок C.4c поставлен
   по паритету Xray `tcp_lightweight` — встроенная модель окна; плагинные
   контроллеры C.4b в движок НЕ заведены (selection-поле — продуктовая
   интеграция C.7, журнал:283-285). Решение (в границах харнесса, НЕ
   отложение C.6): ось ENGINE (конвейер поставленного движка) + ось CC
   (чистые контроллеры {cubic, bbr, bbr3} на идентичных скриптах
   событий); разрыв «движок+CC» вынесен владельцу как вход C.7.
2. **Харнесс-фиксы C.6a** (ручная трассировка до прогонов): TCP-опции
   кодировались, но не копировались в область заголовка (MSS терялся →
   фолбэк 536); SACK-опции без NOP-выравнивания; чистый ACK и FIN пира
   на `peer_iss+1` (SYN занимает `peer_iss`) — иначе Table 6
   challenge-ACK/дроп; семантика `Value::size(a, b)` = b − a; финальный
   ACK handshake вычитывается до окна замера; **формула Mpps**
   (`packets*1e3/ns`) — Go-харнесс обязан использовать ту же формулу
   (иначе сравнение бессмысленно).
3. **Гранулярность часов (находка C.6c)**: часы dev-хоста ненадёжны на
   суб-мс масштабе (256KB net.Pipe-передача: wall=0, латент-сэмпли=0;
   64KB — то 0, то 511 мкс). CONSISTENT-вывод: сопоставимые межстековые
   метрики — WALL-производные (Mpps, MiB/s, spread); колонки латентности
   остаются в формате для паритета интерфейса, интерпретация — per stack.
4. **gvisor-линейка — явные отказы, не молчаливая замена**: CC-набор
   форка {reno, cubic} → ось CC живёт на RIPS/mipstack-линиях; bbr/bbr3
   workload'ы — явный отказ драйвера + skip-заметка протокола.
   Завершение — через `tcp.Stats.SegmentsReceived` (форк не экспортирует
   BytesAcknowledged): стабильность счётчика через опросы тишины =
   документированная замена гарда mipstack-линии.
5. **Находка ПРОДУКТА (C.6d мутационный корпус)**: `Ipv4Header::
   fragment_offset()` маскировал 9 БИТ (`0x1ff`) вместо 13 (`0x1fff`) —
   молчаливая тремкация смещений > 4088 байт. Внесено в C.3 (`7dcecc7`):
   doc-комментарий говорил «13-bit», юнит-тест проверял только смещение
   23 — дефект не вскрывался. Fiкс в том же коммите (D-36): маска
   `0x1fff` + юнит-тест границами (юниты 512 → 4096 байт — первое
   значение, невидимое 9-битной маске; 8191 → 65528 — потолок поля;
   слово 0xffff — флаги+смещение вместе). Корпус нашёл дефект БЕЗ
   предшествующих тестов — цена D-54-глубины подтверждена.
6. **Находка харнесса (C.6d, вскрыта чистым базлайном)**: peer потерь
   смешивал пространства (оффсет от базы vs сырой seq) — первый сегмент
   классифицировался как ретрансмиссия. Fiкс: единое сырое пространство
   + сравнения `Value` (wrap-семантика движка). Урок: базлайн «чистый
   канал через loss-раннер» — дешёвый страж смешения пространств.
7. **Не проверено и почему (D-36)**: подтверждение чисел на тихом
   хосте — F5 (§10.5; Q5-протокол требует тихой среды, на dev-хосте
   числа — промежуточные с оговоркой); часть Q6 «+ стенд» — отложена
   осознанно (службы стенда остановлены, изменение инфраструктуры
   требует разрешения владельца); живые драйверные гейты — F4 (§9.3).

## 9. Аудит D-43 (2026-12-24) — сверка этапов 1–8 после полного закрытия этапа 8

Решение [D-43](DECISIONS.md) (владелец, 2026-12-23): аудит по PARITY-матрице
после закрытия этапа 8 — закрыть все хвосты, остаток закрепить за этапами,
результаты внести в документацию, неразрешимое — отдельные фоллоу-апы с
причиной (правило отложения D-36). Порядок работ — [D-42](DECISIONS.md):
P1→P2→P3 после аудита.

### 9.1 Сверка этапов (доказательства — STATUS.md)

| Этап | Состояние | Доказательства (ревизии/PR) |
|---|---|---|
| 1 | закрыт | три репозитория, лицензии, workspace, CI — аудит 2026-12-20 (PR #10/#11, merge `bfa18d4`/`cfae56b`) |
| 2 | закрыт (чекпоинт) | YAML/схема/парсер/валидация — PR #14–#17 (merge `f79c027`/`72cff15`/`5849875`/`3b08801`): фикстуры FlClashX/Mihomo, паритет скаляров с go-yaml v3, store/persist, CLI `config check`; полная схема и runtime-применение — CFG-01 остаток (этап 11, D-45) |
| 3 | закрыт (чекпоинт) | нативный транспорт — PR #18/#19 (merge `a43d38e`/`f6ae423`): lifecycle-аудит, нагрузочные измерения, D-26-ревизия runtime |
| 4 | закрыт (чекпоинт) | TLS-фундамент — PR #22 (merge `464fa91`): `aeris-tls` (rustls `=0.23.49` + aws-lc-rs, D-30), interop handshake 2/2; REALITY-криптоядро — PR #35 + прямые коммиты (`a716dff` и далее): живой HMAC-верификатор, интероп PASS; фингерпринты — фаза A (реестр) + фазы B/C (захваты 22–23.12, пул с весами, GREASE, матрица 7/7) |
| 5 | закрыт (чекпоинт ROADMAP 23.12) | VLESS/Vision/XHTTP/XUDP — STATUS «Закрытие этапа 5»: 4 режима XHTTP × h1/h2(Chromium)/h3, интероп 10/10 профилей против реального Xray, REALITY/Vision/XUDP/`aeris-connect`/CLI; D-35 все задокументированные разрывы закрыты |
| 6 | закрыт (чекпоинт 23.12 + парити-программа A8 26.12) | WG/AWG — PR #38 (merge `08acdb2`): форк boringtun без `ring`, `aeris-wireguard`, обфускация AWG 2.0, прод-интероп PASS ×2 сервера, сквозной интероп; PROTO-02: **VMess срез A закрыт** (PR #43 — крейт `aeris-vmess` (оракул sing-vmess/mihomo) + диспетч `aeris-connect::vmess` + интероп PASS против реального Xray AEAD TCP/UDP + прод-смок 19/19), **Trojan срез B закрыт** (PR #44 — крейт `aeris-trojan` (оркл Xray cb0b20e + независимая Python-верификация) + диспетч `aeris-connect::trojan` + интероп PASS + прод-стенд 2/2 + браузерный раунд), **SS/2022 срез C закрыт** (PR #45 — крейт `aeris-shadowsocks2022` (оркл Mihomo sing-shadowsocks2 v0.2.8 + кросс-сверка Xray cb0b20e + независимая Python-верификация, cancel-safe рид-путь) + диспетч `aeris-connect::shadowsocks2022` + интероп PASS + прод-стенд + браузерный раунд), **Hysteria2 срез D закрыт** (PR #46 — крейт `aeris-hysteria2` (двойной оркл Xray `cb0b20e` + sing-quic/mihomo, 96 векторов, обфускация salamander/gecko, CC brutal, фикс взаимной блокировки окна — floor 2×MTU) + интероп PASS против реального Xray + прод-стенд оффициального сервера v2.14.1 + браузерный раунд 2/2), **TUIC срез E закрыт** (PR #47 — крейт `aeris-tuic` (оркл mihomo `af0c8cd6` + кросс-валидация байт-векторами каноничной серверной реализации wind/Itsusinn `de1ae6a4`, живой прод-стенд v2.5.0: зонд 11/11 + браузерный раунд 4 запуска)), **AnyTLS срез F закрыт** (PR #48 — крейт `aeris-anytls` (оркл mihomo `af0c8cd6`, реплей в обе стороны 10/10) + прод-стенд референсной реализации anytls-go `fd6167a`: зонд 10/10 включая крупную передачу 3×70000 B + браузерный раунд авто (эгресс = IP стенда, PDF через туннель) + ручная реплика владельца 193 CONNECT)), ручные реплики по D-49 (VMess 57, Hysteria2 127, TUIC 65 CONNECT — владелец подтвердил; SS2022 — раунд на стенде заблокирован фильтрацией пути, локальный контрольный PASS, STATUS); WG/AWG — закрыт парити-программой A8 (26.12, A8.1–A8.6: цепочки I1–I5 + TX-флаги + сверка HPK + слой сессии/мост + WFP + CLI + совместимость mihomo-декода + v1.5 — строки §1 34/35); интеграция = этапы 9/11/12 (решение владельца 26.12) |
| 7 | срезы A+B закрыты (P3-A 24.12, P3-B 25.12), остаток — рантайм-проводка (этап 11) | DNS п.1–19 — PR #38: `aeris-dns` (транспорты UDP/TCP/DoH/DoT/DoH-H2/DoQ/DoH-H3, stamps, кэш, политики, оркестратор, сниффер SNI/Host + QUIC, Fake-IP, CLI `resolve`); живые гейты PASS (матрикс, сквозной, DNSSEC, RFC 9001-векторы, quinn-proto интероп); **P3-A (24.12)**: полный набор схем эндпоинтов эталона (system/dhcp/rcode/udp/tcp/http + легаси `dhcp://system`), EDNS0 4096 + TC=1→TCP-ретрай, системный hosts-файл + гейты `use-hosts`/`use-system-hosts`/`DISABLE_SYSTEM_HOSTS`, enhanced-mode wiring (fake-ip-range/ttl/filter), живой матрикс + системный/DHCP/hosts-зонды (STATUS P3-A); **P3-B (25.12)**: DNSSEC-ядро до корня — обход цепочки с off-path DS/DNSKEY-выборкой, CNAME-цепочки (RFC 4035 §5.3.1), RSA-1024 (alg 8/10), гейт `dnssec` opt-in в оркестраторе, живые гейты root_chain + multi_resolver (×4 резолвера, STATUS P3-B, D-51); остаток: lan-ветвь и рантайм-проводка (этап 11); живой гейт DoQ — фоллоу-ап F2 |
| 8 | **закрыт** | PR #39–#42: движок правил + группы (оракули), rule-providers + MRS/zstd/PSL (оракули), GeoData + reload `aeris-reload` (оракул 78 векторов, прод-смок 19/19 + 4 БД); рантайм-применение — этап 11 (D-45) |

### 9.2 Закрепление остатка (хвостов без привязки не осталось)

Каждая строка матрицы с этапом 1–8 теперь либо ✅ закрыта (доказательства
9.1), либо явно закреплена: **P1** — PROTO-02 + остаток WG/AWG (D-42);
*позднее (26.12): остаток WG/AWG закрыт парити-программой A8 (A8.1–A8.6 —
строки §1 34/35, §8, §9.1); P1 по WG/AWG исчерпан (решение владельца
26.12: интеграция = этапы 9/11/12);*
**P2** — закрыт полностью: WebSocket/HTTPUpgrade/plain HTTP — срез H
(PR #50), gRPC/GUN — срез I (крейт `aeris-gun`, интероп 5/5 + стенд
3/3), `network: h2` — срез J (крейт `aeris-h2`, стенд 4/4 + браузерная
реплика), KCP/mKCP — срез K (крейт `aeris-kcp`, оракул-фикстуры +
стенд 4/4, носитель vmess; kcptun — заблокированный носитель);
**P3** — DNS-остаток этапа 7: срез A (DNS-рантайм: system/dhcp/rcode,
hosts-файл, enhanced-mode) закрыт 24.12; срез B (DNSSEC-ядро до корня:
обход цепочки, CNAME, RSA-1024, гейт `dnssec`) закрыт 25.12 (D-51);
остаются lan-ветвь и рантайм-проводка (этап 11);
рантайм-применение
маршрутизации/групп/провайдеров/гео (этап 11, D-45), TUN (этап 9),
DPI (этап 10); **D-34-мониторинг** — полный набор типов правил Mihomo
(21 инертный тип `DEFERRED_REFERENCE_TYPES`), REMATCH, SOCKS5/HTTP-клиент,
ML-DSA-65, ShadowQuic/MeKya/SSR/JLS/ECH, формы `listeners`/`tunnels`/`ntp`/
`experimental`. Устаревшие строки матрицы актуализированы этим аудитом
(§1 WireGuard/AmneziaWG/SOCKS5/Freedom, §4 DNS-блок, §5 правила/группы/
провайдеры/гео/sub-rules/rematch, §6 формы RawConfig, шапка).

### 9.3 Открытые фоллоу-апы (неразрешимые в данный момент — D-43, правило отложения D-36)

- **F1. uTLS-фингерпринты SAFARI/IOS/ANDROID — Captured-захваты**:
  **ЧАСТИЧНО ЗАКРЫТ (M-17, 31.12):** SAFARI/ANDROID-захваты 29.12
  LAN-стендом зафиксированы (строка 76 выше: SAFARI Captured ✅
  40/40 iPhone-захватов; ANDROID 29.12 — 20/20) и в коде
  (`aeris-tls/src/fingerprints.rs:172-183` — `SAFARI_26_3`
  `Provenance::Captured { date: "2026-12-29" }`); IOS-карты —
  по-прежнему **Synthetic** (физический блокер: нет iOS-
  симулятора). Прежняя блокерная формулировка — историческая:
  LAN-стенд с действием владельца (`Desktop\Aeris_CH_capture_LAN_instruction.md`)
  отработал 29.12.
- **F2. Живой гейт DoQ**: физический блокер — ISP режет UDP 853 на пути
  владельца (таймаут 10060); в прод-конфиге владельца DoQ не используется;
  реализация покрыта юнит-тестами + синтетическим интеропом quinn-proto
  (п.14–17); живой гейт — при доступности сетевого пути.
- **F3. Живой браузерный QUIC-каптур (pktmon)**: сетевое условие — Edge на
  текущей сети ходил по TCP (3×pktmon, 74k+ пакетов, ноль QUIC Initial);
  QUIC-сниффинг доказан векторами RFC 9001 A.1/A.2 + интероп-гейтом
  quinn-proto; живой каптур — этап 9/11 (WinDivert-захват) / при сетевом
  условии (диагностический пример `pcapng_probe` оставлен в дереве).
- **F4. Живые Wintun-драйверные гейты (P3-C C.2a, 25.12) — ЗАКРЫТ
  26.12**: элевация получена (решение владельца 26.12 — вариант A,
  UAC `requireAdministrator` при старте); прогон 26.12: ELEVATED
  **11/11 PASS** (секции 1+2: Wintun 3+2, WFP 4+2 — журнал, ПРОГОН
  26.12). History блокера: на dev-хосте не было прав администратора
  (`WindowsPrincipal.IsInRole(Administrator)=False`), установка
  драйвера Wintun = админ; срез был закрыт кодом + 12 юнит-тестами
  + 2 закоммиченными L-гейтами (`tests/wintun_live_gates.rs`, env
  `AERIS_WINTUN_DLL`, самоскип): без драйвера — явные ошибки
  (DriverNotLoaded / CreateAdapterFailed), с драйвером + админом —
  полный жизненный цикл (luid, сессия, read-wait, приём/отправка
  кадров).

### 9.4 Гейты и измерения аудита (HEAD `fd005e3`, main)

- CI на head `ebfd034` (PR #42): windows ×2 + dependency-policy ×2 — success;
  мердж `34fc52d`; CI на `fd005e3` — dependency-policy ✅, Core CI — зелёный
  (см. STATUS).
- Полный `cargo test --workspace` на main (аудит, 2026-12-24): все сьюты
  зелёные, кроме двух известных ограничений `::1` в `aeris-transport`
  (локальный WFP-блокер IPv6-лупбека, PermissionDenied — не регрессия, в CI
  проходят; задокументировано с PR #12).
- Оракульные счётчики этапов 6–8: WG/AWG — юнит 25+ и прод-интероп ×2;
  DNS — юнит 89/89 + живой матрикс 3/3; routing — 264 теста (оракули
  провайдеров/гео/PSL/MRS); reload — 108+2+1 (оракул схем 78 векторов,
  прод-смок 19/19 + 4 БД).
- D-29: дельты нет (mihomo `af0c8cd6`, xray `cb0b20e` — закреплённые
  базлайны).

**Итог аудита:** этапы 1–8 сверены с матрицей; хвостов без привязки не
осталось; остаток закреплён за P1/P2/P3/этапами 9+ и D-34-мониторингом;
неразрешимые позиции — фоллоу-апы F1–F3 (9.3). Следующий шаг по D-42 — P1
(PROTO-02, этап 6).

**Пост-аудит (решение [D-46](DECISIONS.md), владелец, 2026-12-24):**
после завершения P1→P2→P3 проводится новый аудит по данной матрице с
полным отчётом (паттерн настоящего раздела: сверка, закрепление
хвостов, фоллоу-апы с причинами, гейты и измерения).

## 10. P3-C C.6 — MIPS-сравнение: отчёт (25.12, TUN-01/D-26)

Мандат владельца: «Rips не должен быть ни в чём хуже, чем mips и
остальные стеки» — паритет по ФУНКЦИЯМ + СКОРОСТИ + СТАБИЛЬНОСТИ.
Харнессы: Rust (`crates/aeris-rips/tests/`, C.6a) + Go
(`tools/bench/go/`, C.6b/c: mipstack `9a80a07`, gvisor `e2cbcd6`,
системный стек); общие workload-файлы `tools/bench/workloads/*.bench`
(tcp_{cubic,bbr,bbr3}_send: segments=1000, mss=1460, паттерн `i % 251`).
Протокол замера (Q5) зафиксирован ДО прогонов: время-бокс 1 с/итерационный
набор (мин 3, макс 500), warmup `max(1, n/10)` вне обеих популяций,
медиана wall, p50/p99 nearest-rank, Mpps/MiB/s от медианы, spread
`(max−min)/median`; ТРИ повторных прогона на команду; без параллельных
сборок. Линии: RIPS — виртуальные инъекционные часы (синхронный движок,
детерминизм D-54); Go-стеки — нативная модель исполнения (реальные
таймеры/горутины); системная линия — end-to-end loopback (Q6, вне
пакетной оси). Асимметрия часов — документированная (README харнесса):
сопоставимые межстековые метрики — WALL-производные.

### 10.1 Числа (медианы трёх прогонов, dev-хост — оговорка 10.5)

Ось ENGINE (RIPS-конвейер; CC-выбор в движок не заведён — C.7, §8-C.6
находка 1; числа не присваиваются алгоритму):

| workload | iters | wall мс | p50 мкс/событие | p99 мкс/событие | Mpps | MiB/s |
|---|---|---|---|---|---|---|
| tcp_bbr3_send | ~443 | 1.926 | 69.6 | 129.2 | 0.521 | 722.8 |
| tcp_bbr_send | ~444 | 1.961 | 70.1 | 129.2 | 0.511 | 710.0 |
| tcp_cubic_send | ~450 | 1.922 | 69.7 | 124.0 | 0.522 | 724.6 |

Межстековая ось (те же workload'ы; медианы трёх прогонов):

| линия | cc | iters | wall мс | p99 мкс | Mpps | MiB/s |
|---|---|---|---|---|---|---|
| RIPS (движок) | — (C.7) | ~450 | 1.92–1.96 | ~124–129 | 0.51–0.52 | 710–725 |
| mipstack | cubic | ~216 | 4.159 | 530.5 | 0.241 | 334.8 |
| mipstack | bbr | ~126 | 7.226 | 1039.0 | 0.139 | 192.7 |
| mipstack | bbr3 | ~97 | 9.369 | 1029.0 | 0.107 | 148.6 |
| gvisor | cubic | ~111 | 8.261 | 0 (памп без блокировок) | 0.121 | 168.6 |
| system (loopback) | метка | ~380 | ~2.00 | ~547–999 | 0 (ядро не наблюдаемо) | ~695 |

Соотношения на cubic (wall-производные): RIPS-конвейер ~2.2× Mpps и
~2.2× MiB/s mipstack, ~4.3× gvisor; mipstack ~2.0× gvisor. Порядок
стоимости CC на mipstack (cubic < bbr < bbr3) консистентен со сложностью
алгоритмов. Числа C.6a–c (предыдущие срезы) и настоящие — в пределах
шума dev-хоста (консистентность харнесса между срезами подтверждена).

### 10.2 Ось CC

RIPS: чистые контроллеры {cubic, bbr, bbr3} — корректность траекторий
cwnd проверена (дым-гейт `cc_axis`, обычный CI-прогон); стоимость
события на чистой оси. В движок (ось ENGINE) выбор CC не заведён —
продуктовая интеграция C.7 (журнал:283-285; §8-C.6 находка 1).
mipstack: контроллеры стека — числа в таблице 10.1. gvisor: CC-набор
форка {reno, cubic} — bbr/bbr3 явный отказ (не молчаливая замена).

### 10.3 Стабильность (C.6d — факты корректности, от шума хоста НЕ зависят)

- **Мутационный корпус** (`tests/mutation_corpus.rs`, 13 тестов):
  рукописные валидные сиды × семейства детерминированных мутаций
  (обрезки, подмена байта × 6 операторов, хвосты-мусор, структурные
  экстремумы per-protocol) × инварианты (ноль паник; Ok ⇒ реадбэк
  аксессоров согласован с байтами + формулы RFC 791/4443; Err ⇒
  семейство своего парсера) + движковый уровень (21 adversarial-кейс,
  заморозка после ошибки, tick/write-шторма). НАШЁЛ дефект продукта —
  `fragment_offset()` 9 бит вместо 13 (фикс в том же коммите, D-36;
  §8-C.6 находка 5).
- **Ресурсные лимиты** (`tests/resource_limits.rs`, 5 тестов): флуды
  через потолки фрагментации (вытеснение + сходимость в пустую),
  максимальные фрагменты 65536 Б под дефолтным 4 МиБ, враждебные
  последовательности (дубликаты/перекрытия → `Dropped(Overlap)`,
  мусорные аргументы → `Err` без касания состояния), динамика окон
  движка (закрытое окно + write-шторм → очередь ≤ pushed; reopening →
  дренирование; экстремальные окна 0/1/65535/u32::MAX).
- **Сценарии потерь** (`tests/loss_scenarios.rs`, 5 тестов):
  LossPeer с детерминированной дроп-политикой (ретрансмиссии не
  дропаются — ALWAYS восстановимо), доска дыр → duplicate ACK со
  SACK-блоками (≤4, RFC 2018), мост дыр, побайтовая целостность
  паттерна на каждом прибытии; IDLE-шаг 100 мс (tick-грид Xray-
  паритета — RTO реально срабатывает). Сценарии: чистый базлайн
  (идентичен чистому исходу — скриптинг аддитивен), одиночная потеря
  (SACK/fast-retransmit), пачка потерь (RTO-грид), потеря SYN
  (syn_count ≥ 2), потеря FIN (fin_count ≥ 2).
- **Соковый гейт** (`tests/soak.rs`, 3 теста `#[ignore]` + env
  `AERIS_RIPS_SOAK`): churn 200 сессий (отпечаток конвейера стабилен —
  виртуальные часы), размаг 5000 раундов LCG (детерминированный сид)
  × 6 парсеров + 1667 движков (заморозка после ошибки), флуд 20000
  фрагментов (потолок на каждом раунде, сходимость, пост-флуд-сборка).
  Разовый локальный прогон с env — все три зелёные.
- Тесты C.6d: aeris-rips — 729 lib + 54 loss + 13 корпус + 5 лимиты +
  53 rips_bench + 49 soak-бинарник; clippy `--all-targets` 0; fmt чист.

### 10.4 Функциональный паритет (сводка)

RIPS-стек: TCP (SACK-скорборд RFC 2018 + RACK-стиль recovery-exit +
HoL-ретрансмиссия, RFC 6298 RTO + tick-гранулярность Xray, PAWS-
подобный TS-фильтр, строгий RST-вердикт RFC 5961, полная машина
состояний RFC 793/9293 — ШИРЕ Xray `tcp_lightweight` без состояний),
UDP (паритет nf_conntrack), ICMP/ND, фрагментация v4/v6 с
Linux-parity лимитами, CIDR-маршрутизация + LPM. CC-набор владельца
{cubic, bbr, bbr3} реализован (C.4b); reno — референсная линия, в
замеры не берётся. Глубина тестов: C.3 98.67% Lines → C.4 TOTAL
99.65% Lines (модули C.4 — 100% Lines/Regions/Functions).

### 10.5 Оговорка чисел (dev-хост) и фоллоу-ап F5 (D-36)

Числа 10.1–10.2 сняты на dev-хосте: внутрисценарный spread стенов
в одном прогоне высок (0.26–2.04 на пакетных линиях; системная
линия — редкие медленные выбросы 9.7–12.9 при стабильной медиане —
GC/планировщик); межпрогонный разброс медиан — 0.2–3.5%; часы
ненадёжны на суб-мс масштабе (§8-C.6 находка 3). Q5-протокол требует
тихой среды («тихий хост, без параллельных сборок, фиксированное
питание») — на момент замера тихий Windows-хост недоступен (стенд —
Linux, службы остановлены; изменение инфраструктуры требует
разрешения владельца). РЕШЕНИЕ (правило отложения D-36, прецедент
F1–F4): числа вносятся как ПРОМЕЖУТОЧНЫЕ с явной пометкой;
**F5 — подтверждение чисел на тихом хосте** (протокол Q5 без изменений:
три прогона, медианы, межпрогонный spread) — при появлении тихого
хоста либо по согласованной CI-политике (hosted Windows runners).
Стабильностные факты 10.3 — корректность, не скорость: вносятся как
факт без оговорки.

### 10.6 Что осталось (C.6 → C.7 → сверка 27.12)

- Wiring «движок + CC» (selection-поле `congestion_control` +
  проводка событий в `TxControl`) — ЗАКРЫТ (C.7a; C.7e добавил
  TLP-проводку и пейсинг-гейт — §8-C.4 находки 2/4);
  до wiring'а ось ENGINE не присваивалась алгоритму — после: да;
- F5 (тихий хост, 10.5) — ОСТАТОК (фоллоуап D-36, физический
  блокер); живые драйверные гейты — F4 ЗАКРЫТ 26.12 (11/11 PASS,
  §9.3); часть Q6 «+ стенд» — отложена осознанно
  (инфраструктура — владелец);
- udp/icmp/recv-ось замера, CPU/пакет, аллокации — явные отказы C.6a
  (драйвер C.6b/tcp-only), расширение — по решению владельца.

## 11. Сверка этапа 9 (паттерн D-43) — 27.12

Сверка сделанного этапа 9 (P3-C C.1–C.7) с матрицей §4/§7 и
закрепление хвостов. Полный аудит D-46 (весь P3) — после этапа 11
(решение D-e3, формулировка D-46: DECISIONS:52; PARITY 704-707).

**Сделано и сверено** (ветка `audit-triage-a`, реестр коммитов —
журнал `plan_p3c.md`; **пометка M-25, 31.12:** журналы срезов —
ВНЕШНИЕ process-файлы: `handoff-A43\plan_p3c.md`,
`handoff-A43\plan_stage12.md`, `handoff-A43\plan_audit_final.md` —
вне репозитория Aeris-Core, ссылка разрешима только с этим
пояснением):
- C.1–C.6: крейты `aeris-tun`/`aeris-wintun`/`aeris-rips`/`aeris-wfp`,
  MIPS-сравнение (отчёт §10), стабильностные факты 10.3;
- C.7a–C.7d6: транспорт RIPS в терминаторе (TCP-терминация, SACK/
  ретрансмиссии, CC-набор cubic/bbr/bbr3/reno), рантайм-композиция
  сессии (d4c.1–d4c.3c), живые ELEVATED-гейты 26.12 (11/11 PASS),
  Xray-интероп 40/40 (18/18 раундов), DNS live 6/6, Routing-оракулы
  4/4;
- C.7e (27.12): send-планировщик — TLP-проводка (`a5647ce`, +14
  тестов), пейсинг-гейт + потолок MaximumPacingRate (`878e1a2`, +3
  теста), лог-канал ядра + мост Wintun (`161e0f5`, +6 тестов),
  сверка+доки (e-3, этот раздел); гейты каждого подсреза —
  журнал (fmt/clippy `-D warnings`/`test --locked`/check_docs/deny —
  зелёные; CI — фоновые визоры).

**Хвосты (закреплены, с причинами)**:
- F5 — числа C.6 на тихом хосте (фоллоуап D-36, физический блокер);
- поведенческие живые ELEVATED-гейты TLP/пейсинга/лог-моста на
  реальной Wintun-сессии — раунд после сверки (сводный раунд D-50 —
  после всего P3);
- полный OBS-01 (файл/hybrid/история/export/метрики) — отдельный
  срез (D-e6); backend лог-канала (tracing или иной) — кандидат;
- DNS-05 xray-грамматика утечек — отложенная возможность (D-e2:
  TUN-02 закрыт без грамматики — режимы + strict-DNS +
  ELEVATED-гейты);
- прямой диал — отдельный срез (граница d4c);
- триаж B1–B13 — по решениям владельца (этапы 11/12, замеры,
  плановое касание); стриминг генерации мусора (obf.rs) — отложен
  владельцем 27.12;
- формы инбаунда `tunnels`/`listeners`, `sniffer`-секция в
  RawConfig, рантайм-применение DNS-политик/маршрутизации —
  этап 11 (CFG-01, D-45); TUN-инбаунд-форма — этап 9 (см. §6).

**Итог**: этап 9 закрыт с остатками выше (все — с привязкой и
причинами); хвостов без привязки не осталось.

## 12. Аудит D-46 (29.12.2026) — пост-аудит P1–P3 + этап 11: сверка матрицы

Решение [D-46](DECISIONS.md) (владелец, 2026-12-24; запуск —
29.12.2026, «1 давай»). Паттерн — §9 (сверка, закрепление,
фоллоу-апы, гейты и измерения); аудит D-43 (§9) — базовая точка
сверки, не отменяется (DECISIONS:527-528). Приоритет охвата
(DECISIONS:522-524): строки этапа 6 (PROTO-02, остаток WG/AWG),
этапа 7 (DNS-рантайм), P2 (транспорты), фоллоу-апы F1–F3.
Журналы: `plan_stage11_integration.md` (этап 11),
`plan_d46_audit.md` (аудит).

### 12.1 Сверка сделанного с матрицей (доказательства)

Этап 11 закрыт полностью: 13 коммитов `b695fc2`..`a37d2e7`
(ветка `audit-triage-a`, все запушены). Сверка построчная (§1–§7)
на HEAD `a37d2e7` — доказательства (коммиты / модули / тесты):

| Область | Что подтверждено | Доказательства (HEAD `a37d2e7`) |
|---|---|---|
| VPN-путь (11-1a/11-1c) | адаптер конфиг→маршрутизация + прод-путь сессии (TUN-деривация → RoutePlan → WFP-план → compose_session); единый резолв kill-switch-дефолта | `aeris-core::assembly` (`assemble`/`assemble_with_geo`), `vpn_session_builder`; коммиты `b695fc2`/`a1fb1bd` |
| CoreRoot lifecycle (11-1b) | независимые циклы VPN/DNS/DPI; идемпотентный `shutdown_all` VPN→DPI→DNS; сбой модуля не роняет процесс (ARCHITECTURE §1) | `core_root.rs`; коммит `13de4fd` |
| DNS (11-2a/b/c) | YAML-маппер `dns:`/`hosts:` (паритет mihomo `af0c8cd6`), фабрика резолвера + DNSSEC-проводка, пайплайн-интеграция (фид/hijack/раздельные чистки) | `dns_config.rs`, `dns_runtime.rs` (`build_resolver`), `dns_pipeline.rs`; коммиты `65b9733`/`68c7cf0` |
| Ноги (11-3a/b/c) | DIRECT — настоящий direct-dial (контракт C.7d3 закрыт); ZAPRET-payload нога + DPI-state; `route-exclude-action` все 3 значения | `direct_leg.rs`, `tun_pipeline.rs`, `aeris-tun::config::RouteExcludeAction` (config.rs:663); коммиты `73fc797`/`6c469e8`/`d7b37c9` (D-58) |
| Провайдеры/группы (11-4a/b) | vehicle-биндинг inline/file/http; Swap = REBUILD (честная форма); гео-кэш; план цепочки `dialer-proxy`; исполнение health-check через шов `UrlProber` | `provider_runtime.rs` (`load_geo_bundle` :1053), `deferred_apply.rs` (`DialerChainPlan` :221, `check_groups`); коммиты `c7c5f0e`/`7909f81` |
| Сеть/сон (11-5) | событийный шов + план восстановления (§8: без скрытых fallback), bounded-грамматика 15×1s, retention-пин-список, persistent-каркас (очистка сирот ОБЯЗАТЕЛЬНА до применения) | `network_recovery.rs` (`plan_recovery` :419, `execute_killswitch_startup` :664); коммит `9e89f7a` |
| CFG-01 формы (11-6) | структурные формы `sniffer:`/`sub-rules:`/`ntp:` (паритет RawSniffer/RawNTP/SubRules) + CHECKED + рантайм-хаб NTP | `aeris-config` (`ntp_section` lib.rs:523), `aeris-core::ntp_hub` (`spawn_ntp` :163); коммит `a37d2e7` |
| P1/P2/P3-база (§1/§2/§3) | строки протоколов/транспортов/TLS — без изменений с аудитов D-43 (§9)/§10/§11; интероп-доказательства в силе; дельта D-29 отсутствует (`upstream/sources.json` не менялся за этап 11 — пин `250d52f` — предок `b695fc2`) | матрицы §1–§3 (без правок по факту); тесты interop |

**Устаревшие строки матрицы актуализированы этим аудитом**
(прецедент D-43): §1 (VMess — конфиг-блок `ntp:`/`dialer-proxy`
закрыты; WG/AWG — перевязка; SOCKS5 — вопрос не задавался; Freedom/
BUILTINS — рантайм-применение закрыто, 🟡→✅), §3 (REALITY-
композиции — перевязка VMess+XHTTP+REALITY), §4 (TUN — факты этапа
11; fake-ip/redir-host; DNS-политики 🟡→✅; DNSSEC — проводка
закрыта; DoH/DoQ/DoT; Sniffer; hosts/lan), §5 (правила/группы/
провайдеры/гео/sub-rules — рантайм-применение закрыто), §6 (блок
RawConfig переписан под факт 11-6), §7 (DPI — 🟡→✅, композиция
этапа 11; Kill Switch — независимые циклы закрыты).

### 12.2 Закрепление остатков (этап 12 + решения владельца)

**Сводный перечень хвостов этапа 12** (границы срезов этапа 11 —
журналы 11-1c..11-6; ROADMAP:18 «12 | API/IPC/служба/CLI»):
- CLI-команды ядра / служба `AerisSvc` / IPC-диспетчеризация
  (`aeris-ipc` — все модули честно `unavailable`, dispatch.rs:196;
  `CoreRoot::states()` — снимок для будущего `status.get`);
- `write-to-system` (элевация — STATUS; NTP и вообще);
- dns-hijack: реле-машина ЗАКРЫТА 12-10-ii (`dns_relay` — паритет
  relayDnsPacket/RelayDnsConn, ServerFailure, лимит 2048, TCP
  длина-префикс); живой листнер `dns.listen` — ЗАКРЫТ AUD-Q11-a
  (02.01.2027, `dns_listener` — паритет `ReCreateServer`
  dns/server.go:64-130 + `ServeMsg` dns/service.go:17-39 +
  `updateDNS` executor.go:238-305; жизнь слушателя = поколение,
  сброс гасит; гейты: `dns.listen` пуст / `enable: false` /
  Kill Switch-конфликт 53/853 — доке модуля); привязка к TUN-
  пути — сессионный hijack-пайплайн (отдельный хвост); `dns.enable`
  — НЕ гейт установки TUN-реле (классификация hijack безусловна,
  референс-факт 12-10), но гейт ОБСЛУЖИВАНИЯ: при `false` эталон
  обнуляет `DefaultService` (executor.go:238-246 → service.go:16-21
  → relay.go:94-98) — реле эхоит ServerFailure без консумации
  резолвера (AUD-T2-04), а внешний слушатель не создаётся
  (паритет `updateDNS`);
- DPI: машина владельца + событийный шов переходов DpiPlane
  ЗАКРЫТЫ 12-10-i (`dpi_runtime`, рестарт-движок D-g25); остаток
  — рантайм-сервис/CLI/инсталлятор + живая проводка (стадия 4);
  «пер-роутинг выбор/хот-своп» НЕ вводится (референс-
  факты 12-10: смена набора стратегий = рестарт движка;
  атрибуция исправлена, M-14: D-55 регулирует ТОЛЬКО схему
  `zapret:` и к пер-роутингу отношения не имеет);
- провайдеры: hot-swap живого пайплайна (потребление снимка —
  стадия 4; рантайм-цикл обновления + планировщик гео + живая
  проводка — ЗАКРЫТЫ 12-9a/12-9b); мост `UrlProber`→outbound +
  конкурентные зонды (референс fan-out 10); age-расшифровка;
  connection-mapping; `updated_at`;
- NTP: резолвинг хостнейма + владение хэндлом (цикл ReCreate);
  привязка `dialer-proxy`; `write-to-system` NTP;
- сеть: «питание» — ЗАКРЫТО 12-8b (механизм
  референса `PowerRegisterSuspendResumeNotification` (powrprof.dll) —
  БЕЗ HWND-окна; граница — крейт `aeris-powrprof`, прод-источник
  `PowerEventSource`); мост колбэк→очередь `subscribe()` —
  ЗАКРЫТ 12-8a (класс «смена интерфейсов»: регистрация в ядре,
  SERVICE-BOUNDARY-решение 12-8; HWND не нужен); воскрешение
  активных удалённых ног; рантайм-проводка восстановления —
  12-8c (территория привязки пайплайна); **прод-перечисление
  сиротских WFP-фильтров (Fwpm-шов `aeris-wfp`) — ЗАКРЕПЛЕНО
  этим аудитом за этапом 12** (до живьём-среза — честный
  отказ, план NEVER применяется поверх неочищенных сирот);
- Wintun/TUN: source-binding (слой устройства); апгрейд
  синхронного DIRECT-коннекта на non-blocking;
- рантайм сниффера в пайплайне — ЗАКРЫТ 12-16 (маппер `sniffer_config` + шов пайплайна; хвост серверного Initial — D-46, отложен до закрытия этапа 12 — решение владельца 30.12);
- доставка WinDivert (R10-D3) — Core-подготовка ЗАКРЫТА 12-18
  (`WintunDeleteDriver` забинден; message-ресурсы `AerisSvc` —
  артефакт `tools/event_messages/`; документация доставки —
  UPSTREAM-LICENSES «Доставка драйверов»); инсталлятор/бундлинг
  — этап 15 / GUI-репо (решение владельца 29.12, вариант (a));
- WG/AWG-интеграция — ЗАКРЫТА 12-17 (сессия → WG-нога нетстака →
  композитный диалер TUN-пайплайна; allowed-ips — объявление +
  дефолт-паритет; CLI/API — `wg.status`/`aeris wg status`); мультипуть
  — N независимых ног; несущее `dialer-proxy` — ЗАКРЫТО 12-17-ii-b
  (шов `WgTransport` + мост `WgCarrierBridge`; паритет mihomo
  `net.Dialer`).
- членство групп (include-all-семейство / filter / exclude-filter / empty-fallback) — ЗАКРЫТО 12-20 (паритет parser.go:89-121; блокирующий дефект живого прогона предмета 1 — «Автовыбор» не компилировались (EmptyMembers) — снят; проверено на профиле владельца: 14 групп; регистрация — PARITY §5)

**Перевязка осиротелых хвостов (решения владельца):**
- **VMess+XHTTP+REALITY** — прежняя привязка «P2 очередь
  транспортов» ИСЧЕРПАНА (P2 закрыт без этой композиции):
  отдельный срез по решению владельца (компоненты интероп-
  доказаны попарно: VMess+REALITY 4/4, XHTTP+REALITY 3 режима);
- **QUIC серверный Initial (stateful DCID)** — прежняя привязка
  «этап 9+» неоднозначна (этап 9 — TUN, этап 10 — DPI): закреплено
  за этапом 12 (или решением владельца);
- **WG/AWG-интеграция** — прежняя привязка «этапы 9/11/12»: этап
  11 закрыт без WG → остаток целиком этап 12 (или отдельное
  решение владельца);
- **F3 (живой QUIC-каптур)** — привязка «этап 9/11» исчерпана →
  перевязка на «при сетевом условии / этап 12 (WinDivert-захват —
  доставка R10-D3)»;

### 12.3 Фоллоу-апы (статус на момент аудита)

- **F1** — **ЧАСТИЧНО ЗАКРЫТ (M-17, 31.12)**: SAFARI/ANDROID
  закрыты LAN-стендом 29.12 (захваты зафиксированы — §9.3 F1,
  строка 76, `fingerprints.rs` `Provenance::Captured`); IOS —
  остаётся Synthetic (физический блокер: нет iOS-симулятора).
  Прежняя формулировка «ОТКРЫТ, без изменений за этапы 9/10/11» —
  историческая (LAN-стенд отработал 29.12).
- **F2** — ОТКРЫТ, без изменений: ISP режет UDP 853 (таймаут
  10060); в прод-конфиге DoQ не используется; покрыто юнит-
  тестами + синтетическим интеропом quinn-proto.
- **F3** — ОТКРЫТ; привязка ИСЧЕРПАНА → перевязка (§12.2).
  RFC 9001 A.1/A.2 + интероп quinn-proto в силе; живой каптур —
  при сетевом условии.
- **F4** — ЗАКРЫТ 26.12 (элевация, 11/11 PASS — базовая точка
  §9.3; без изменений).
- **F5** — ОТКРЫТ, без изменений: тихий Windows-хост недоступен
  (протокол Q5: три прогона, медианы, межпрогонный spread);
  альтернатива — CI-политика (hosted Windows runners).
- **Сводный раунд D-50 — НАЗРЕЛ**: P3 полностью закрыт + этап 11
  закрыт — ручная проверка (поведенческие живые ELEVATED-гейты
  TLP/пейсинга/лог-моста, каркас persistent, MANUAL-протокол 11-5
  в доках `network_recovery`) — ожидает решения владельца (вопрос
  D-50: «что МНЕ надо и что ТЫ можешь предоставить»).

### 12.4 Гейты и измерения аудита (HEAD `a37d2e7`)

- `cargo test --locked` (перепрогон аудита, дев-хост): 198 сьютов —
  **4540 passed / 0 failed / 12 ignored**; дельта этапа 11
  сходится с журналом точно (4471 + 17 + 23 + 16 + 13 = 4540).
  12 ignored — штатные env/сетевые гейты (AWG-стенд ×2, DNSSEC
  live ×3, DNS live-политика ×3, rips bench ×1, RIPS soak ×3).
- Ключевые крейты (lib): `aeris-core` 401, `aeris-config` 128,
  `aeris-rips` 777, `aeris-dpi` 665, `aeris-tun` 282,
  `aeris-connect` 229, `aeris-routing` 210, `aeris-dns` 172,
  `aeris-hysteria2` 146, `aeris-reload` 115.
- CI HEAD: **ОБА SUCCESS** (Core CI 52483898470 + dependency
  policy 52483898416); инцидент единственное этапа — WSAEACCES
  10013 на Windows-раннере (резервация эфемерных портов
  Hyper-V/WSL) → починка тестовой гигиены `faece83` → подтверждён
  SUCCESS (штатное поведение раннера, продуктовое поведение не
  менялось).
- Гейты каждого среза этапа 11 (журнал): fmt `--check` / clippy
  `--all-targets -D warnings` / test `--locked` — exit 0 на всех
  11-1a..11-6 (под контролем оркестратора).
- `check_docs.py` — exit 0 (после правок аудита); `unittest
  tools` — 14/14.
- Живые гейты этапа 11: ЧЕСТНЫЙ SKIP — `wintun.dll` на хосте
  отсутствует (полный поиск, 11-1c; shell элевирован); гейт
  `full_assembled_path_on_real_host` исполним при наличии
  официального драйвера.
- Дельта D-29 (mihomo/xray пины): ОТСУТСТВУЕТ за этап 11 —
  `upstream/sources.json` не менялся (последний пин `250d52f` —
  предок `b695fc2`).

**Итог аудита**: этап 11 закрыт полностью; матрица актуализирована
под факт HEAD `a37d2e7`; все хвосты привязаны (этап 12 / D-34-
мониторинг / фоллоу-апы с причинами / решения владельца); хвостов
без привязки не осталось. Сводный раунд D-50 — ожидает решения
владельца.
