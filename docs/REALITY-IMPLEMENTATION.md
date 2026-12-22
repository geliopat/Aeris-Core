# REALITY Implementation (PROTO-01, этап 5)

## Статус: полный TLS 1.3 interop с реальным Xray 26.11.9 — ПРОЙДЕН

`cargo test -p aeris-reality --test xray_reality_server` — PASS (2026-12-22,
базовый бинарь Xray 26.11.9 `7f6bd90`, профиль `vless=0 xhttp=0 h3=0`).

### Реализовано

| Компонент | Commit | Состояние |
|---|---|---|
| Крипто-ядро (`auth`/`session`/`verify`/`config`) | `02760d6` (PR #35) | 23 теста PASS |
| Форк `torajs-tls` + геттер `reality_x25519_private_key()` | `f1966fa` | `[patch.crates-io]` |
| `handshake.rs`: ClientHello → второй ECDH → HKDF → AES-GCM seal → патч слота | `edeef63`+ | 28+2 теста PASS |
| X25519MLKEM768 в форке (`registry` 0x11EC, `key_share`, две записи в CH) | рабочий каталог | 69 тестов форка PASS |
| `agree()` — сопоставление группы сервера с записями клиента (гибрид + компанейский X25519) | рабочий каталог | интероп |
| Форк `torajs-x509`: `UnixTime` знаковый (i64), даты до эпохи (0001) парсятся | рабочий каталог | 15+23 теста PASS |
| Ed25519 (`CertificateVerify`): OID 1.3.101.110, схема 0x0807, бэкенд aws-lc-rs 1.20.0 (фича `ed25519`) | рабочий каталог | RFC 8032 вектор PASS |
| Интероп-тест с реальным Xray + камуфляжный dest-стенд | рабочий каталог | PASS |

### Wire-формат X25519MLKEM768 (подтверждён по `key_schedule.go` Xray, draft-ietf-tls-ecdhe-mlkem-02)

- Клиентский `key_share` (группа 0x11EC): `ek(1184) || x25519_pub(32)` = **1216 байт**, ML-KEM ключ ПЕРВЫЙ.
- Серверный: `ct(1088) || x25519_pub(32)` = **1120 байт**.
- Секреты: `mlkem_ss(32) || x25519_ss(32)` = 64 байта.
- REALITY-сервер (Xray `reality/tls.go:215-239`) сканирует записи `key_share` **по порядку**: X25519 до гибрида → reject. Поэтому `REALITY_GROUPS` в `handshake.rs`: гибрид первой, компанейский X25519 второй (порядок Chrome).

### Семантика камуфляжного полёта (проверено по исходникам xtls/reality)

Xray-сервер диалит `dest` **до** разбора ClientHello и форвардит CH через MirrorConn; затем сканирует ответ `dest` по типам записей (не расшифровывая): 0 — `0x16` с SH (версия `0303`, TLS 1.3 suite, `supported_versions=0304`, `key_share` X25519/MLKEM768), 1 — CCS ровно 6 байт, 2–5 — `0x17` (EE/Cert/CV/Fin), 6 — опциональный NST. Провал разбора → fallback-сплайс клиент↔`dest`.

После сканирования Xray строит собственный полёт: подменяет слот `key_share` в SH на свой эфемерный X25519-ключ (алиасинг подсреза `cryptobyte` меняет и `hs.hello.original` — на проводе клиенту уходит SH с ключом Xray), шлёт self-signed сертификат с HMAC-SHA512(AuthKey, ed25519Pub) в последних 64 байтах (портит внешний подпись сертификата, SPKI и `CertificateVerify` целы), свой `CertificateVerify` (ed25519) и `Finished`.

Критические детали, найденные интеропом:

1. **`maxTimeDiff` — в миллисекундах** (`reality/config.go`: `time.Duration(c.MaxTimeDiff) * time.Millisecond`); в конфиге теста 120000.
2. **SH обязан эхо-ить `legacy_session_id` клиента** (RFC 8446 §4.1.3; `check_echo`).
3. **Размеры `0x17`-записей `dest` покрывают зашифрованный полёт Xray**: Xray паддирует свои записи до длин записанного от `dest` (`conn.go:551-582`: `padding = handshakeLen[i] - len(record) - overhead`; при padding < 0 — ошибка). EE ≤ 512 (ранний выход `tls.go:355`).
4. **Даты сертификата 0001-01-01** (нулевые): парсер обязан их принимать (`torajs-x509` форк: `UnixTime` → i64, отрицательные значения; валидация — политика вызывающей стороны).
5. **Ed25519**: `torajs-tls` не знал схему 0x0807 → `UnsupportedCertificate`. Добавлены OID, `KeyKind::Ed25519`, алгоритм `30 05 06 03 2B 65 70`, верификация через `aws-lc-rs` (D-30: только aws-lc-rs, версия 1.20.0 как у rustls/quinn; фича `ed25519` в форке `torajs-tls`, `ed25519-aws-lc` в `torajs-x509`; по умолчанию выключено — форки остаются no_std без зависимостей).
6. **`agree()`**: сервер выбирает группу из предложенных (REALITY — из SH `dest`, она не обязана совпадать с первой записью клиента); клиент обязан найти запись по группе сервера (`entry_for`), иначе `illegal_parameter`.

### Хендшейк-поток клиента (сверено с Xray `reality.go` `UClient`, строки 134–295)

```text
ClientHello::new → encode(buf)
→ client_random = buf[6..38]
→ shared = ECDH(reality_x25519_private_key(), PublicKey::from_bytes(config.public_key))
→ auth_key = HKDF-SHA256(shared, salt=client_random[0..20], info="REALITY")
→ sealed = AES-256-GCM(auth_key, nonce=client_random[20..32],
         aad=buf с обнулённым слотом [39..71], plaintext[ver|0|ts_be|short_id])
→ reality_set_session_id(sealed) → повторный encode (транскрипт и транскрипт-хеш
  строятся по байтам ПОСЛЕ патча — сервер видит запечатанный слот)
→ encode_record → отправка; ответ: SH → transcript → ServerFlight::new
  (AcceptAll-верификатор: REALITY-сертификат self-signed; HMAC-верификация
  через verify.rs — отдельный юнит-тест) → Connection::from_flight → завершение.
```

### История блокировки (решена форком)

| Библиотека | Лицензия | Проблема |
|---|---|---|
| `rustls` 0.23 | Apache-2.0/MIT | Не экспонирует ECDH-ключи и байты ClientHello |
| `torajs-tls` 0.1.0 | MIT/Apache | Не экспонировал клиентский приватный ключ → **решено форком** (`third_party/torajs-tls`) |
| `torajs-x509` 0.1.1 | MIT/Apache | Отклонял даты до эпохи Unix и не знал Ed25519 → **решено форком** (`third_party/torajs-x509`) |
| `yip-utls` 0.2.1 | AGPL-3.0 | Запрещена (вне allowlist) |
| `xray-rs` 3.5.1 | MIT/Apache | Монолитный крейт, только референс семантики |

**Смещение Session ID** (сверено с Xray `reality.go`): байты 39:71 handshake-сообщения (без record header): `1(type) + 3(len) + 2(version) + 32(random) + 1(sid_len) = 39`.

### D-29 baseline

Xray-core `f964526` (проверка 2026-12-22: дельты нет; интероп против собранного 26.11.9 `7f6bd90`).

### Не проверено / осталось

1. **HMAC-верификация сертификата на интероп-полёте** (`verify.rs` покрыта юнит-тестами; на живом полёте не выполнялась — AcceptAll).
2. **uTLS-фингерпринт** (chrome и др.) — отложен: точная подмена порядка расширений не сделана; Xray принимает текущий CH.
3. **ML-DSA-65 слой** (опциональный, `Mldsa65Key`) — не реализован.
4. **X25519MLKEM768 на проводе против реального dest** — интероп прошёл с X25519-выбором группы `dest`; гибридный путь покрыт юнит-тестами форка (layout/round-trip/двухзаписная раскладка).
