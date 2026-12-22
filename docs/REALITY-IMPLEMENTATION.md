# REALITY Implementation (PROTO-01, этап 5)

## Статус: TLS-интеграция разблокирована, полный interop — следующий шаг

### Реализовано

| Компонент | Commit | Состояние |
|---|---|---|
| Крипто-ядро (`auth`/`session`/`verify`/`config`) | `02760d6` (PR #35) | 23 теста PASS |
| Форк `torajs-tls` + геттер `reality_x25519_private_key()` | `f1966fa` | `[patch.crates-io]`, один `pub const fn`, без логических изменений |
| `handshake.rs`: ClientHello → второй ECDH → HKDF → AES-GCM seal → патч буфера | `edeef63` + текущий | 27+2 теста PASS |
| Round-trip тест: sealed session ID открываеться тем же auth_key/nonce/AAD | текущий | PASS |

### Ключевое решение: реальный ключ из ClientHello (исправлен баг)

Первая версия `handshake.rs` генерировала **свежую** пару aws-lc-rs для AuthKey-ECDH — это несовместимо с протоколом: сервер извлекает клиентский публичный ключ из расширения `key_share` **того же** ClientHello и выводит AuthKey из него. Сейчас ECDH выполняется через `torajs_crypto::x25519::SecretKey::agree()` **с тем же ключом**, что ушёл в `key_share` (форк-геттер `reality_x25519_private_key()`), и через `derive_auth_key` (HKDF, aws-lc-rs). Round-trip тест доказывает согласованность seal/open на одном буфере.

Хендшейк-поток (сверено с Xray `reality.go`, `UClient` строки 134–295):

```text
ClientHello::new → encode(buf)
→ client_random = buf[6..38]
→ shared = ECDH(reality_x25519_private_key(), PublicKey::from_bytes(config.public_key))
→ auth_key = HKDF-SHA256(shared, salt=client_random[0..20], info="REALITY")
→ sealed = AES-256-GCM(auth_key, nonce=client_random[20..32], aad=buf с обнулённым слотом [39..71], plaintext[ver|0|ts_be|short_id])
→ buf[39..71] = sealed
→ отправка; после ответа: ServerFlight + verify_cert_hmac(auth_key, cert_pub, cert_sig)
```

### История блокировки (решена форком)

| Библиотека | Лицензия | Проблема |
|---|---|---|
| `rustls` 0.23 | Apache-2.0/MIT | Не экспонирует ECDH-ключи и байты ClientHello |
| `torajs-tls` 0.1.0 | MIT/Apache | Не экспонировал клиентский приватный ключ → **решено форком** (`third_party/torajs-tls`) |
| `yip-utls` 0.2.1 | AGPL-3.0 | Запрещена (вне allowlist) |
| `xray-rs` 3.5.1 | MIT/Apache | Монолитный крейт, только референс семантики |

**Смещение Session ID** (сверено с Xray `reality.go`): байты 39:71 handshake-сообщения (без record header): `1(type) + 3(len) + 2(version) + 32(random) + 1(sid_len) = 39`.

### D-29 baseline

Xray-core `f964526` (дельта `900fb48..f964526` не затронула REALITY/XHTTP/VLESS).

### Не проверено / осталось

1. **Полный interop с реальным Xray** (`realitySettings`): требует генерации валидной X25519 пары в base64 (Xray принимает raw 32 байта в base64) и клиентского `ServerFlight` (полный TLS 1.3 после подмены слота) — следующий подпункт.
2. **uTLS-фингерпринт** (chrome и др.) — отложен: `torajs-tls` формирует ClientHello в своём порядке расширений; точная подмена требует парсинга/перестройки расширений.
3. **ML-DSA-65 слой** (опциональный) — не реализован.

### Следующие шаги

1. Interop-тест: Xray-сервер с `realitySettings` (dest/serverNames/privateKey/shortIds) + клиентский `build_reality_client_hello` → проверка, что сервер принимает сессию.
2. uTLS-фингерпринт при необходимости.
