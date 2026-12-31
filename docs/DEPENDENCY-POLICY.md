# Rust dependency policy / Проверка зависимостей Rust

The Windows x64 dependency graph is checked with cargo-deny through its verified upstream stable action v2.1.4. CI runs on push and pull request; daily checks apply to the default branch after merge. Checks cover the RustSec database (including unmaintained/unsound reports), license metadata/text, forbidden wildcard requirements and unapproved registries/Git origins. A single scoped advisory exception is configured (`RUSTSEC-2026-0620` — curve25519-dalek AVX-512 backend; the vulnerable code path is never compiled in Aeris builds — see «Advisory-исключение» below); no unapproved source exceptions are configured. Multiple crate versions are reported (`multiple-versions = "warn"`), not automatically forbidden — acceptance is documented in «Дубликаты версий крейтов — принятие» below.

The initial third-party license allowlist is conservative and must be reviewed before expansion. Unknown or non-allowlisted licenses fail CI. This is an engineering gate, not a legal opinion or permission to copy upstream code/resources. Local Aeris workspace crates explicitly set publish=false and are excluded from the license check until project licensing is decided; they are still included in the dependency graph. This does not prevent GitHub binary releases once the release gates and licensing are resolved. No crates.io publication is planned.

No dependency-policy test is claimed passed until its workflow reports success. Driver binaries, Lua resources, lists, TLS data and adapted upstream source require a separate per-artifact review. A separate cargo-audit invocation can be added if necessary; cargo-deny already checks the RustSec advisory database.

Для значимой новой зависимости, адаптации или порта фиксировать upstream и точную ревизию, полный текст лицензии и условия отдельных файлов, транзитивные зависимости, уведомления и требования распространения. Перенос алгоритма или кода на Rust не отменяет лицензирование. Неутверждённые лицензии и `NOASSERTION` требуют проверки до переноса. Патчи держать вне чистых зеркальных веток. Обоснованная внутренняя замена подлежит проверкам и ревью по D-26. Смена утверждённой лицензии, allowlist или закреплённой ревизии функционального эталона следует действующему порядку согласования.

## Учёт новых узлов графа — `aeris-vmess` (PROTO-02, этап 6, P1 срез A)

Крейт `aeris-vmess` (VMess-кодек, чистая комната по D-26) добавил в lock-граф
семь новых внешних узлов (сверено `git diff HEAD -- Cargo.lock` + `cargo tree`).
Все лицензии покрыты allowlist `deny.toml` (`MIT`, `Apache-2.0`); все пины
зафиксированы `=`, новых upstream-источников (git/локальные патчи) нет;
транзитивные зависимости (digest 0.10.7, block-buffer, crypto-common,
generic-array, typenum, inout, zeroize, subtle, cpufeatures, cfg-if,
opaque-debug, universal-hash 0.5.1, rand_core/getrandom) уже присутствовали
в графе на предыдущем HEAD.

| Пин | Upstream | Лицензия | Новые транзитивные зависимости |
| --- | --- | --- | --- |
| `aes =0.8.4` | [RustCrypto/block-ciphers](https://github.com/RustCrypto/block-ciphers) | MIT OR Apache-2.0 | — |
| `aes-gcm =0.10.3` | [RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) | Apache-2.0 OR MIT | `aes`, `ctr`, `ghash` |
| `ctr =0.9.2` | [RustCrypto/block-modes](https://github.com/RustCrypto/block-modes) | MIT OR Apache-2.0 | — |
| `ghash =0.5.1` | [RustCrypto/universal-hashes](https://github.com/RustCrypto/universal-hashes) | Apache-2.0 OR MIT | `polyval` |
| `polyval =0.6.2` | [RustCrypto/universal-hashes](https://github.com/RustCrypto/universal-hashes) | Apache-2.0 OR MIT | — |
| `sha2 =0.10.9` | [RustCrypto/hashes](https://github.com/RustCrypto/hashes) | MIT OR Apache-2.0 | — |
| `md5 =0.7.0` | [stainless-steel/md5](https://github.com/stainless-steel/md5) | Apache-2.0/MIT | нет зависимостей |

Уже присутствовавшие в графе пины, переиспользованные крейтом (не новые
узлы): `chacha20poly1305 =0.10.1`, `hmac =0.12.1`, `shake =0.1.0` (через
`ml-kem`), `aead =0.5.2`, `cipher =0.4.4`, `tokio`, `aws-lc-rs` (D-30).
Инвариант D-30 соблюдён: `ring` в runtime-дереве `aeris-vmess` отсутствует
(проверено `cargo tree`); MSRV 1.89 совместимость подтверждена сборкой.

## Учёт новых узлов графа — `aeris-shadowsocks2022` (PROTO-02, этап 6, P1 срез C)

Крейт `aeris-shadowsocks2022` (кодек Shadowsocks 2022, чистая комната по
D-26/D-40) добавил в lock-граф три новых внешних узла (сверено `git diff
HEAD -- Cargo.lock`: добавлены `blake3`, `arrayvec`, `constant_time_eq`;
удалений нет). Все лицензии покрыты allowlist `deny.toml` (`cargo deny
check` — exit 0); все пины зафиксированы `=`; новых upstream-источников
(git/локальные патчи) нет. Транзитивные зависимости новых узлов (`cc`,
`cfg-if`, `rustversion`, `cpufeatures 0.3.2`) уже присутствовали в графе на
этом HEAD: blake3 переиспользует существующий второй узел `cpufeatures`
(расщепление на две версии предшествовало срезу — не новый конфликт).

| Пин | Upstream | Лицензия | Новые транзитивные зависимости |
| --- | --- | --- | --- |
| `blake3 =1.8.9` | [BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3) (официальная реализация BLAKE3) | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | `arrayvec`, `constant_time_eq`, `cc`, `cfg-if`, `cpufeatures 0.3.2` (все уже в графе) |
| `arrayvec =0.7.9` | [bluss/arrayvec](https://github.com/bluss/arrayvec) | MIT OR Apache-2.0 | — |
| `constant_time_eq =0.6.2` | [cesarb/constant_time_eq](https://codeberg.org/cesarb/constant_time_eq) | CC0-1.0 OR MIT-0 OR Apache-2.0 | `rustversion` (уже в графе) |

Переиспользованные крейтом пины (не новые узлы графа): `tokio =1.54.1`,
`aws-lc-rs =1.20.0` (D-30), `aes-gcm =0.10.3`, `chacha20poly1305 =0.10.1`,
`aes =0.8.4`, `cipher =0.4.4`, `aead =0.5.2`, `base64 =0.23.1`. Инвариант
D-30 соблюдён: `ring` в runtime-дереве крейта отсутствует; AVX-512-бэкенд
blake3 отключён (`no_avx512` — дисциплина RUSTSEC-2026-0620, см. также
заметку в `Cargo.toml` крейта); MSRV 1.89 совместимость подтверждена
сборкой `cargo +1.89.0 check --workspace --all-targets --locked`.

## Учёт новых узлов графа — `aeris-hysteria2` (PROTO-02, этап 6, P1 срез D)

Крейт `aeris-hysteria2` (Hysteria2-стек, чистая комната по D-26/D-48) не
добавил в lock-граф ни одного нового внешнего узла (сверено `git diff
6b8014a..ec94430 -- Cargo.lock`: добавлена только запись workspace-
пакета `aeris-hysteria2`; `cargo deny check` — exit 0). QUIC/HTTP-3 стек
уже был в графе через `aeris-dns` (DoQ/DoH-H3) и `aeris-xhttp-transport`,
BLAKE2b/digest — через `aeris-reload` (срез R1: blake2b-256-хэш) и
boringtun-форк. Все прямые пины крейта зафиксированы `=`; новых
upstream-источников (git/локальные патчи) нет:

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `quinn =0.11.12` | [quinn-rs/quinn](https://github.com/quinn-rs/quinn) | MIT OR Apache-2.0 | `aeris-dns` (DoQ) |
| `quinn-proto =0.11.19` | [quinn-rs/quinn](https://github.com/quinn-rs/quinn) | MIT OR Apache-2.0 | транзитивно через quinn (требование `^0.11.18`); новый прямой пин — публичный API `RttEstimator`/`congestion` (единственный источник RTT для `on_ack`; quinn не реэкспортирует) |
| `h3 =0.0.9` | [h3-h3/h3](https://github.com/h3-h3/h3) | MIT | `aeris-dns` (DoH-H3) |
| `h3-quinn =0.0.12` | [h3-h3/h3-quinn](https://github.com/h3-h3/h3-quinn) | MIT | `aeris-dns` (DoH-H3) |
| `hyper =1.13.1` | [hyperium/hyper](https://github.com/hyperium/hyper) | MIT | `aeris-dns` (doh_h3) / `aeris-xhttp-transport` |
| `rustls =0.23.49` | [rustls/rustls](https://github.com/rustls/rustls) | Apache-2.0 OR ISC OR MIT | `aeris-tls` / `aeris-dns` (D-30) |
| `aws-lc-rs =1.20.0` | [awslc/aws-lc-rs](https://github.com/awslc/aws-lc-rs) | ISC AND (Apache-2.0 OR ISC) | форк rustls (D-30) |
| `blake2 =0.10.6` | [RustCrypto/blake2](https://github.com/RustCrypto/blake2) | MIT OR Apache-2.0 | `aeris-reload` (R1) / boringtun-форк |
| `digest =0.10.7` | [RustCrypto/traits](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 | `aeris-reload` / vmess-стек |
| `tokio =1.54.1`, `bytes =1.12.2` | [tokio-rs](https://github.com/tokio-rs) | MIT | базовые библиотеки графа (bytes — через h3-quinn/hyper) |

Dev-пины (`base64 =0.23.1`, `serde =1.0.230`, `serde_json =1.0.157` —
MIT OR Apache-2.0) — те же залоченные пины, что в срезах A/C (уже в
workspace-локе, в прод-зависимости не добавляются). Инвариант D-30
соблюдён: `ring` в runtime-дереве крейта отсутствует; MSRV 1.89
совместимость подтверждена `cargo +1.89.0 check --workspace --all-targets
--locked`.

## Учёт новых узлов графа — `aeris-tuic` (PROTO-02, этап 6, P1 срез E)

Крейт `aeris-tuic` (TUIC v5-стек, чистая комната по D-26/D-47) не
добавил в lock-граф ни одного нового внешнего узла (сверено `git diff
f25fbcb..94fcf20 -- Cargo.lock`: добавлена только запись workspace-
пакета `aeris-tuic`, +14 строк; `cargo deny check` — exit 0,
advisories/bans/licenses/sources ok). QUIC/TLS-стек уже был в графе
через `aeris-dns` (DoQ) и `aeris-hysteria2`, aws-lc-rs — через форк
rustls (D-30). Все прямые пины крейта зафиксированы `=`; новых
upstream-источников (git/локальные патчи) нет:

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `quinn =0.11.12` | [quinn-rs/quinn](https://github.com/quinn-rs/quinn) | MIT OR Apache-2.0 | `aeris-dns` (DoQ) / `aeris-hysteria2` |
| `rustls =0.23.49` | [rustls/rustls](https://github.com/rustls/rustls) | Apache-2.0 OR ISC OR MIT | `aeris-tls` / `aeris-dns` (D-30, форк) |
| `aws-lc-rs =1.20.0` | [awslc/aws-lc-rs](https://github.com/awslc/aws-lc-rs) | ISC AND (Apache-2.0 OR ISC) | форк rustls (D-30) |
| `tokio =1.54.1`, `bytes =1.12.2` | [tokio-rs](https://github.com/tokio-rs) | MIT | базовые библиотеки графа (bytes — через h3-quinn/hyper) |

Dev-пины (`base64 =0.23.1`, `serde =1.0.230`, `serde_json =1.0.157` —
MIT OR Apache-2.0) — те же залоченные пины, что в срезах A/C/D (уже в
workspace-локе, в прод-зависимости не добавляются). Инвариант D-30
соблюдён: `ring` в runtime-дереве крейта отсутствует; MSRV 1.89
совместимость подтверждена `cargo +1.89.0 check --workspace --all-targets
--locked`.

## Учёт новых узлов графа — `aeris-anytls` (PROTO-02, этап 6, P1 срез F)

Крейт `aeris-anytls` (AnyTLS-стек, чистая комната по D-26/D-47) не
добавил в lock-граф ни одного нового внешнего узла (сверено `git diff
250d52f..6ea8702 -- Cargo.lock`: добавлена только запись workspace-
пакета `aeris-anytls`, +14 строк; `cargo deny check` — exit 0,
advisories/bans/licenses/sources ok). TLS-стек уже был в графе через
`aeris-tls`/`aeris-dns`/`aeris-tuic` (форк rustls, D-30), sha2/md5 —
через `aeris-vmess`/`aeris-trojan`, aws-lc-rs — через форк rustls. Все
прямые пины крейта зафиксированы `=`; новых upstream-источников
(git/локальные патчи) нет — стендовый бинарь anytls-go (лицензионного
гранта нет) строго тест-инфраструктура, вне графа продукта
([D-47](DECISIONS.md)):

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `rustls =0.23.49` | [rustls/rustls](https://github.com/rustls/rustls) | Apache-2.0 OR ISC OR MIT | `aeris-tls` / `aeris-dns` / `aeris-tuic` (D-30, форк) |
| `tokio-rustls =0.26.6` | [rustls/tokio-rustls](https://github.com/rustls/tokio-rustls) | Apache-2.0 OR ISC OR MIT | `aeris-connect` |
| `aws-lc-rs =1.20.0` | [awslc/aws-lc-rs](https://github.com/awslc/aws-lc-rs) | ISC AND (Apache-2.0 OR ISC) | форк rustls (D-30) |
| `sha2 =0.10.9`, `md5 =0.7.0` | [RustCrypto](https://github.com/RustCrypto) | Apache-2.0 OR MIT | `aeris-vmess` / `aeris-trojan` |
| `tokio =1.54.1` | [tokio-rs](https://github.com/tokio-rs) | MIT | базовые библиотеки графа |

Dev-пины (`serde =1.0.230`, `serde_json =1.0.157` —
MIT OR Apache-2.0) — те же залоченные пины, что в срезах A–E (уже в
workspace-локе, в прод-зависимости не добавляются). Инвариант D-30
соблюдён: `ring` в runtime-дереве крейта отсутствует; MSRV 1.89
совместимость подтверждена `cargo +1.89.0 check --workspace --all-targets
--locked`.

## Учёт рёбер графа — `aeris-connect` диспетч Hysteria2/TUIC/AnyTLS (PROTO-02, этап 6, P1 срез G)

Срез G не добавил ни нового узла, ни новой внешней зависимости: три
диспетч-модуля (`hysteria2.rs`/`tuic.rs`/`anytls.rs`) подключают
существующие члены workspace как path-зависимости (сверено `git diff
693bd85..c056037 -- Cargo.lock`: в записи `aeris-connect` добавлены
только три ребра `aeris-anytls`/`aeris-hysteria2`/`aeris-tuic`, +3
строки; `cargo deny check` — exit 0, advisories/bans/licenses/sources
ok). Все три целевых крейта уже были в lock-графе (слияния PR #46/
#47/#48 — срезы D/E/F), поэтому **ноль новых узлов графа**; транзитивные
зависимости (quinn/rustls-форк D-30/aws-lc-rs/sha2/md5/tokio/h3-quinn —
те же залоченные пины `=`) не менялись.

| Ребро (path, `=0.1.0`) | Целевой крейт | Член графа до среза |
| --- | --- | --- |
| `aeris-connect → aeris-hysteria2` | Hysteria2-стек | срез D (PR #46, merge `ec94430`) |
| `aeris-connect → aeris-tuic` | TUIC v5-стек | срез E (PR #47, merge `94fcf20`) |
| `aeris-connect → aeris-anytls` | AnyTLS-стек | срез F (PR #48, merge `33bbe39`) |

Dev-пины (`serde`/`serde_json` — те же залоченные пины, что в срезах
A–F) в прод-зависимости не добавляются. Инвариант D-30 соблюдён: `ring`
в runtime-дереве `aeris-connect` отсутствует; MSRV 1.89 подтверждён
`cargo +1.89.0 check -p aeris-connect --all-targets`.

## Учёт новых узлов графа — `aeris-websocket` (PROTO-02, P2 срез H)

Крейт `aeris-websocket` (RFC 6455 WebSocket-транспорт, чистая комната
по D-26) не добавил в lock-граф ни одного нового внешнего узла
(сверено `git diff main...p2-transport-slice-h -- Cargo.lock`:
добавлены запись workspace-пакета `aeris-websocket` и одно ребро
`aeris-connect → aeris-websocket`; `cargo deny check` — exit 0,
advisories/bans/licenses/sources ok). CSPRNG/SHA-1 — через aws-lc-rs
(D-30, уже в графе через форк rustls); base64 — через aeris-config/
aeris-xhttp. Все прямые пины крейта зафиксированы `=`; новых
upstream-источников (git/локальные патчи) нет:

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `tokio =1.54.1` (фича io-util) | [tokio-rs](https://github.com/tokio-rs) | MIT | базовые библиотеки графа |
| `base64 =0.23.1` | [marshallpierce/rust-base64](https://github.com/marshallpierce/rust-base64) | MIT OR Apache-2.0 | `aeris-config` / `aeris-xhttp` (PR #27) |
| `aws-lc-rs =1.20.0` | [aws-lc/aws-lc-rs](https://github.com/aws-lc/aws-lc-rs) | ISC AND (Apache-2.0 OR ISC) | форк rustls (D-30) |

Dev-пины (`serde =1.0.230`, `serde_json =1.0.157` —
MIT OR Apache-2.0) — те же залоченные пины, что в срезах A–G (уже в
workspace-локе, в прод-зависимости не добавляются). Инвариант D-30
соблюдён: `ring` в runtime-дереве крейта отсутствует; MSRV 1.89
совместимость подтверждена `cargo +1.89.0 check --workspace
--all-targets --locked` (exit 0, 2026-12-24, мердж `04f43ca`).

## Учёт новых узлов графа — `aeris-gun` (PROTO-02, P2 срез I)

Срез I не добавил в lock-граф ни одного нового внешнего узла (сверено
`git diff main...p2-transport-slice-i -- Cargo.lock`: добавлены только
запись workspace-пакета `aeris-gun` и её рёбра `bytes`/`h2`/`http`/
`tokio`; удалений нет). h2-движок — вендоренный форк `third_party/h2`
(потребляется через `[patch.crates-io]` в workspace `Cargo.toml`):
upstream [hyperium/h2](https://github.com/hyperium/h2) v0.4.21
(MIT OR Apache-2.0 — обе лицензии в allowlist `deny.toml`;
вендоренный файл LICENSE — MIT), форк заведён ранее (D-35
priority-патч + пер-браузерный SETTINGS-слой, ревизии `c2920ca`/
`081ec2d`, owner-approved 2026-12-22); срез I форк НЕ менял. Все
прямые пины крейта зафиксированы `=`; новых upstream-источников
(локальные патчи сверх существующего форка) нет:

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `h2 =0.4.21` | [hyperium/h2](https://github.com/hyperium/h2) (форк `third_party/h2`, `[patch.crates-io]`) | MIT OR Apache-2.0 | `aeris-xhttp-transport` (форк, D-35) |
| `http =1.6.0` | [hyperium/http](https://github.com/hyperium/http) | MIT OR Apache-2.0 | `aeris-xhttp-transport` / hyper 1.x |
| `bytes =1.12.2` | [tokio-rs/bytes](https://github.com/tokio-rs/bytes) | MIT | базовые библиотеки графа (h3-quinn/hyper) |
| `tokio =1.54.1` (фича io-util) | [tokio-rs](https://github.com/tokio-rs) | MIT | базовые библиотеки графа |

Dev-пины (`serde`/`serde_json` — те же залоченные пины, что в срезах
A–H) в прод-зависимости не добавляются. Инвариант D-30 соблюдён:
`ring` в runtime-дереве крейта отсутствует; AVX-512-бэкенды не
включаются (дисциплина RUSTSEC-20620); MSRV 1.89 подтверждён сборкой
`cargo +1.89.0 check -p aeris-gun --all-targets`.

## Учёт новых узлов графа — `aeris-h2` (PROTO-02, P2 срез J)

Срез J не добавил в lock-граф ни одного нового внешнего узла (сверено
`git diff main...p2-transport-slice-j -- Cargo.lock`: добавлены только
запись workspace-пакета `aeris-h2` и её рёбра `h2`/`http`/`bytes`/
`tokio`/`aws-lc-rs`; удалений нет). h2-движок — тот же вендоренный форк
`third_party/h2` (потребляется через `[patch.crates-io]` в workspace
`Cargo.toml`): upstream [hyperium/h2](https://github.com/hyperium/h2)
v0.4.21 (MIT OR Apache-2.0 — обе лицензии в allowlist `deny.toml`;
вендоренный файл LICENSE — MIT), форк заведён ранее (D-35
priority-патч + пер-браузерный SETTINGS-слой, ревизии `c2920ca`/
`081ec2d`, owner-approved 2026-12-22); срез J форк НЕ менял. Wire-
контракт оркл — `transport/vmess/h2.go` @ mihomo `af0c8cd6` + форк
[metacubex/http](https://github.com/MetaCubeX/metacubex) v0.1.8
(`3ffb994`) — зафиксирован в UPSTREAM.md (чистая комната, код не
переносится). Все прямые пины крейта зафиксированы `=`; новых
upstream-источников (локальные патчи сверх существующего форка) нет:

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `h2 =0.4.21` | [hyperium/h2](https://github.com/hyperium/h2) (форк `third_party/h2`, `[patch.crates-io]`) | MIT OR Apache-2.0 | `aeris-xhttp-transport` / `aeris-gun` (форк, D-35) |
| `http =1.6.0` | [hyperium/http](https://github.com/hyperium/http) | MIT OR Apache-2.0 | `aeris-xhttp-transport` / hyper 1.x |
| `bytes =1.12.2` | [tokio-rs/bytes](https://github.com/tokio-rs/bytes) | MIT | базовые библиотеки графа (h3-quinn/hyper) |
| `tokio =1.54.1` (фича io-util) | [tokio-rs](https://github.com/tokio-rs) | MIT | базовые библиотеки графа |
| `aws-lc-rs =1.20.0` (CSPRNG `:authority`) | [aws/aws-lc-rs](https://github.com/aws/aws-lc-rs) | Apache-2.0 OR ISC | rustls / aeris-tls / aeris-websocket (D-30) |

Dev-пины (`h2`/`http` мок-сервера в `aeris-connect` — те же залоченные
пины, что в прод-зависимостях) новых узлов не добавляют. Инвариант D-30
соблюдён: `ring` в runtime-дереве крейта отсутствует; AVX-512-бэкенды
не включаются (дисциплина RUSTSEC-20620); MSRV 1.89 подтверждён сборкой
`cargo +1.89.0 check -p aeris-h2 --all-targets`.

## Учёт новых узлов графа — `aeris-dns` (DNS-рантайм, P3 срез A)

Срез P3-A не добавил в lock-граф ни одного нового внешнего узла:
узел `windows-sys 0.101.0` был в графе и до среза (тот же пин `=`
зафиксировали `aeris-ipc`/`aeris-store`). Срез добавил только
target-ребро `aeris-dns → windows-sys 0.101.0` (сверено
`git diff -- Cargo.lock`: одна строка `+ "windows-sys 0.101.0"` в
dependencies пакета `aeris-dns`; записей пакетов не добавлено/удалено)
и набор фич.

| Пин (прямой, `[target.'cfg(windows)']`) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `windows-sys =0.101.0` (фичи: `Win32_Foundation`, `Win32_NetworkManagement_IpHelper`, `Win32_NetworkManagement_Ndis`, `Win32_Networking_WinSock`) | [microsoft/windows-rs](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 | `aeris-ipc` / `aeris-store` (тот же пин `=0.101.0`) |

Примечания:

- **Фичи-унификация**: cargo объединяет фичи одного узла по всему графу;
  итоговый набор фич `windows-sys 0.101.0` — объединение требований
  `aeris-ipc`/`aeris-store`/`aeris-dns`. UB-кода из-за этого не
  возникает (узлы разделяют одну компиляцию), объём кода узла растёт
  только за счёт новых `#[link]`-обёрток.
- **Unsafe-дисциплина** (прецедент `aeris-store::platform`): FFI
  `GetAdaptersAddresses`/`setsockopt` confined в `aeris_dns::platform` и
  одну функцию `set_reuseaddr_windows` в `aeris_dns::dhcp`; на корень
  крейта `#![warn(unsafe_code)]`, на границах локальный
  `#[allow(unsafe_code)]` c SAFETY-комментариями на каждый вызов.
- **D-30**: `ring` в runtime-дереве `aeris-dns` отсутствует (CSPRNG для
  DHCP-транзакции — `aws-lc-rs::rand::fill`, уже залоченный
  `=1.20.0`); AVX-512-бэкенды не включаются (RUSTSEC-20620).
- **MSRV**: `windows-sys 0.101.0` требует Rust ≥1.85 — совместим с
  MSRV 1.89 проекта; подтверждено `cargo +1.89.0 check -p aeris-dns`.
- `cargo deny check` (advisories/bans/licenses/sources) — чисто на
  изменённом графе.

## Учёт новых узлов графа — `aeris-dpi` (DPI, этап 10, подсрез 10b)

Срез 10b (списки, DPI-03) вводит gzip-поддержку списков по решению
владельца от 27.12 (TBD №6, вариант (b)): `flate2` с ПИНом `=` и
дефолтными (чистый Rust) фичами. C-бэкенды (`libz-sys`, `zlib-ng`,
`cloudflare`) НЕ включены.

| Пин (прямой) | Upstream | Лицензия | MSRV узла | Роль в runtime-дереве |
| --- | --- | --- | --- | --- |
| `flate2 =1.1.11` | [rust-lang/flate2-rs](https://github.com/rust-lang/flate2-rs) | MIT OR Apache-2.0 | 1.67 | Декомпрессия gzip-списков (`MultiGzDecoder`) |
| `miniz_oxide 0.9.1` (транзитивный) | fromfigured/miniz_oxide | MIT OR Zlib OR Apache-2.0 | — | Чистый-Rust DEFLATE-бэкенд flate2 |
| `crc32fast 1.5.6` (транзитивный) | liftiris/crc32fast-rs | MIT OR Apache-2.0 | 1.63 | CRC32 для потоков flate2 |
| `adler2 2.0.1` (транзитивный) | owillo/ADLER32 | 0BSD OR MIT OR Apache-2.0 | — | Адлеров чексумм (miniz_oxide) |
| `simd-adler32 0.3.10` (транзитивный) | meadowsgarb/simd-adler32 | MIT | — | SIMD-адлер (miniz_oxide) |

Присутствие в графе до среза: НЕТ — все пять узлов новые
(сверено `git diff -- Cargo.lock`: +5 записей пакетов; `cfg-if` уже
был в графе). Плюс `zlib-rs 0.6.10` (лицензия Zlib) — ПОТЕНЦИАЛЬНЫЙ
(optional) зависимый узел `flate2`, в lock-граф попал как возможная
зависимость, но НЕ включён фичами и НЕ компилируется (дефолтный
бэкенд — `miniz_oxide`); в runtime-дерево бинарников не входит.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся `cargo check`
  (минимальное разрешение), НЕ `cargo generate-lockfile` (тот
  поднял бы соседние пины) — в диффе только новые записи,
  существующие пины не тронуты.
- **Unsafe-дисциплина**: `aeris-dpi` сохраняет
  `#![forbid(unsafe_code)]`; `flate2`/`miniz_oxide` — внешняя
  безопасная API, под ограничение крейта не попадают.
- **MSRV**: максимум среди новых узлов — 1.75 (`zlib-rs`, но он не
  компилируется); включённые узлы ≤1.67 — совместимы с MSRV 1.89.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0 на
  изменённом графе (27.12); лицензии всех новых узлов покрыты
  allowlist `deny.toml` (MIT/Apache-2.0/Zlib; `adler2`
  резолвится в MIT).

## Учёт новых узлов графа — `aeris-dpi` (DPI, этап 10, подсрез 10c)

Срез 10c (Lua-рантайм) вводит движок `mlua` по решению владельца
от 27.12 (R10-D1): `mlua = { version = "=0.12.3", features =
["lua54", "vendored"] }` — ПИН `=`, C-ядро PUC Lua 5.4.9 вендорится
из реестрового crate `lua-src` (лицензия MIT — та же, что у самого
Lua). Системный Lua и обёртки (`lua54-sys` и подобное) НЕ
используются.

| Пин (прямой) | Upstream | Лицензия | MSRV узла | Роль в runtime-дереве |
| --- | --- | --- | --- | --- |
| `mlua =0.12.3` | [mlua-rs/mlua](https://github.com/mlua-rs/mlua) | MIT | 1.88 | Safe-обёртка Lua-состояния (песочница, реестр функций) |
| `mlua-sys 0.14.0` (транзитивный) | mlua-rs/mlua | MIT | 1.88 | FFI-привязки C-ядра (единственная unsafe-граница — ВНЕ нашего крейта) |
| `lua-src 551.1.1` (транзитивный, build) | [PUC-Rio Lua](https://www.lua.org/) (реестровый вендор `lua-src`) | MIT | — | Исходники PUC Lua 5.4.9 (`vendored`) |
| `luajit-src 210.7.5+63c8f1a` (транзитивный, build) | [LuaJIT](https://github.com/LuaJIT/LuaJIT) (реестровый вендор) | MIT | — | Build-зависимость `vendored`-фичи `mlua-sys`; при фиче `lua54` LuaJIT-ядро НЕ линкуется (собирается только PUC-источник) |
| `which 8.0.7` (транзитивный, build) | [build-tools/which-rs](https://github.com/build-tools/which-rs) | MIT | 1.70 | Build-зависимость `luajit-src` |
| `bstr 1.14.0` (транзитивный) | [BurntSushi/bstr](https://github.com/BurntSushi/bstr) | MIT OR Apache-2.0 | 1.65 | Байтовые строки mlua |
| `maybe-dangling 0.1.2` (транзитивный) | [mlua-rs/mlua](https://github.com/mlua-rs/mlua) | Zlib OR MIT OR Apache-2.0 | 1.65 | Указательная обвязка mlua |

Присутствие в графе до среза: НЕТ — сверено `git diff e2e8819 --
Cargo.lock`: +7 записей пакетов (mlua, mlua-sys, lua-src, luajit-src,
which, bstr, maybe-dangling); `cc`, `cfg-if`, `libc`, `pkg-config`,
`either`, `num-traits`, `parking_lot`, `rustc-hash`, `memchr`,
`serde_core` уже были в графе. Цепочка `flate2` (10b) не изменилась.

Дополнительно 10c: `crc32fast` ПОВЫШЕН до прямой зависимости
(`=1.5.6`) — верификация gzip-трейлера (CRC32, паритет `wrap&4`) в
`zstream`. Узел уже был в графе транзитивным (цепочка `flate2`,
таблица 10b); версия не изменилась — НОЛЬ новых узлов графа.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`
  — существующие пины не тронуты.
- **GPL-поверхности нет**: все семь новых узлов — MIT /
  MIT-OR-Apache-2.0 / Zlib-OR-MIT-OR-Apache-2.0; GPL-узлов в цепочке
  не появилось (сверено по `Cargo.toml` реестрового кэша).
- **Unsafe-дисциплина**: `aeris-dpi` сохраняет
  `#![forbid(unsafe_code)]`; FFI-граница (`mlua-sys`) — внешний
  безопасный API для нашего крейта, C-ядро компилируется `cc` на
  build-этапе.
- **MSRV**: максимум среди новых узлов — 1.88 (`mlua`, `mlua-sys`) —
  совместим с MSRV 1.89 проекта.
- `cargo deny check` (advisories/bans/licenses/sources) — запускается
  в гейтах 10c на изменённом графе; лицензии покрыты allowlist
  `deny.toml` (MIT/Apache-2.0/Zlib).

## Учёт новых узлов графа — `aeris-windivert` (DPI, этап 10, подсрез 10d)

Срез 10d вводит крейт `aeris-windivert` — FFI-границу загрузки пакетов
(решение владельца R10-D2: собственная FFI-реализация по закреплённому
`windivert.h`, ветка LGPL v3; прецедент `aeris-wintun` TUN-02 —
доменно-агностичен, unsafe изолирован в модуле `platform`).

| Пин (прямой) | Upstream | Лицензия | MSRV узла | Роль в runtime-дереве |
| --- | --- | --- | --- | --- |
| `windows-sys =0.101.0` (фичи: `Win32_Foundation`, `Win32_System_LibraryLoader`) | [microsoft/windows-rs](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 | 1.85 | Примитивы Win32-загрузчика (restricted `LoadLibraryExW`, `GetLastError`) — тот же пин, что `aeris-ipc`/`aeris-store`/`aeris-dns` |
| `sha2 =0.10.9` | [RustCrypto/hashes](https://github.com/RustCrypto/hashes) | MIT OR Apache-2.0 | — | TOFU-пин SHA-256 `WinDivert.dll` (прецедент WINTUN-SEC-1) |
| `thiserror = "2"` | [dtolnay/thiserror](https://github.com/dtolnay/thiserror) | MIT OR Apache-2.0 | — | Типизированные ошибки FFI-границы |

Присутствие в графе до среза: крейт НОВЫЙ (workspace-член), но
**НОЛЬ новых узлов графа зависимостей** — сверено `git diff --
Cargo.lock`: единственная запись `+9` строк — пакет `aeris-windivert`;
все три пина уже были в графе (`windows-sys =0.101.0` — `aeris-ipc`/
`aeris-store`/`aeris-dns`; `sha2 =0.10.9` — PROTO-02 срез A;
`thiserror` — рабочий стол workspace). Набор фич `windows-sys
0.101.0` — объединение требований (ребро фич, не узел); версии
не изменились.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`
  — существующие пины не тронуты.
- **Unsafe-дисциплина**: `aeris-windivert` — целевая FFI-граница: в
  отличие от `aeris-dpi` (`#![forbid(unsafe_code)]`) здесь unsafe
  разрешён, но изолирован в модуле `platform` с SAFETY-документацией
  на каждый вызов (прецедент `aeris-wintun`, TUN-02); фасад `lib.rs`
  — без unsafe.
- **MSRV**: максимум среди пинов — 1.85 (`windows-sys 0.101.0`) —
  совместим с MSRV 1.89 проекта.
- **Provenance**: API-поверхность WinDivert — ревизия
  `479a87fda91b815cc978d70f8f4b1acf5b999148` (UPSTREAM.md), SHA256
  зарегистрированы в [UPSTREAM-LICENSES](UPSTREAM-LICENSES.md);
  код апстрима не копируется (чистая комната, D-26/D-40);
  бинарники DLL/SYS в репозиторий не кладутся (доставка — стадия 12,
  R10-D3); новые лицензии не появились — все три пина учтены ранее.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0 на
  изменённом графе (27.12).

## Учёт новых рёбер графа — `aeris-dpi` (DPI, этап 10, подсрез 10e)

Подсрез 10e (единца 4c(ii)) вводит в `aeris-dpi` MTProto-пробу
первого data-пакета (`protocol.c:1486-1508` `IsMTProto`): ОДИН блок
AES-256 ECB-шифрования счётчика `ctr_add(iv, 3)` с побайтовым
сравнением `EF EF EF EF`. Использованы крейты RustCrypto:

| Пин (прямой) | Upstream | Лицензия | MSRV узла | Роль в runtime-дереве |
| --- | --- | --- | --- | --- |
| `aes =0.8.4` | [RustCrypto/block-ciphers](https://github.com/RustCrypto/block-ciphers) | MIT OR Apache-2.0 | — | AES-256-шифрование одного блока (`Aes256::new_from_slice` + `encrypt_block`) |
| `cipher =0.4.4` | [RustCrypto/traits](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 | — | Трейты `KeyInit`/`BlockEncrypt` + тип `Block<T>` |

Присутствие в графе до среза: ДА — оба узла в графе с этапа 6
(прецеденты объявлений: `aeris-vmess` — секция выше, строка `aes =0.8.4`;
`aeris-shadowsocks2022` — `aes`/`cipher` как переиспользованные пины).
**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` —
единственная запись `+2` строки: рёбра `aeris-dpi → aes` и
`aeris-dpi → cipher` в списке зависимостей пакета `aeris-dpi`; версии
узлов не изменились. API-форма вызова — прецедент
`aeris-vmess/src/kdf.rs` (`new_from_slice` ровно 32 байта → `Err`
недостижим, смаплен в `false`).

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`
  — существующие пины не тронуты.
- **Unsafe-дисциплина**: `aeris-dpi` сохраняет
  `#![forbid(unsafe_code)]`; `aes`/`cipher` — внешняя безопасная API.
- **MSRV**: узлы учтены в графе с этапа 6 при том же MSRV 1.89 —
  совместимость подтверждена сборкой гейтов 10e.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0 на
  изменённом графе (27.12); лицензии покрыты allowlist `deny.toml`
  (MIT/Apache-2.0).

## Учёт новых рёбер графа — `aeris-dpi` (DPI, этап 10, QUIC-ядро)

Подъединица UDP-1(a) единицы 10e вводит в `aeris-dpi` ядро
расшифровки QUIC Initial (`protocol.c:979-1365`: варинты, драфт-
версии, HKDF-SHA256, initial secret, длинный заголовок/DCID,
`QUICDecryptInitial` (AES-128-GCM + HP-маска), `IsQUICCryptoHello`,
`QUICDefragCrypto`). Крипто-примитивы референса (`hkdfExtract`/
`hkdfExpand`/`aes_gcm_crypt`/`aes_setkey`/`aes_cipher`) живут в
каталоге `crypto/`, ОТСУТСТВУЮЩЕМ в чекауте референса; семантика
установлена по апстрим-источнику (`crypto/aes-gcm.c`: обёртка
`gcm_crypt_and_tag`) и по стандартам (RFC 5869, NIST SP 800-38D).
Использованы крейты:

| Пин (прямой) | Upstream | Лицензия | MSRV узла | Роль в runtime-дереве |
| --- | --- | --- | --- | --- |
| `hmac =0.12.1` | [RustCrypto/mac](https://github.com/RustCrypto/mac) | MIT OR Apache-2.0 | — | HKDF-Extract/Expand (HMAC-SHA-256) |
| `sha2 =0.10.9` | [RustCrypto/hashes](https://github.com/RustCrypto/hashes) | MIT OR Apache-2.0 | — | SHA-256 (хэш HKDF) |
| `aes-gcm =0.10.3` | [RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) | Apache-2.0 OR MIT | — | AEAD-расшифровка + верификация тега (`decrypt_in_place`) |

Присутствие в графе до подъединицы: ДА — `aes-gcm`/`sha2` (секция
`aeris-vmess`, этап 6) и `hmac` (уже присутствовавший узел на момент
этапа 6 — список переиспользованных пинов той же секции; пины в
манифестах `aeris-kcp`/`aeris-shadowsocks-core`/
`aeris-shadowsocks2022`/`aeris-vmess`). **НОЛЬ новых узлов графа**:
сверено `git diff -- Cargo.lock` — ровно +3 строки: рёбра
`aeris-dpi → hmac`, `aeris-dpi → sha2`, `aeris-dpi → aes-gcm`; версии
узлов не изменились. HP-маска использует уже запиненные `aes`/`cipher`
(прецедент 4c(ii)) — один AES-128 ECB-блок, новых пинов нет.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`
  — существующие пины не тронуты.
- **Unsafe-дисциплина**: `aeris-dpi` сохраняет
  `#![forbid(unsafe_code)]`; hmac/sha2/aes-gcm — внешняя безопасная API.
- **MSRV**: узлы в графе с этапа 6 при том же MSRV 1.89 —
  совместимость подтверждена сборкой гейтов UDP-1(a).
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0 на
  изменённом графе (28.12); лицензии покрыты allowlist `deny.toml`
  (MIT/Apache-2.0).

## Учёт dev-инструментария измерения покрытия — `cargo-llvm-cov` (D-54)

Инструмент измерения базиса покрытия (D-54: «каждая строчка, каждый файл») —
`cargo-llvm-cov =0.9.4` ([taiki-e/cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov),
лицензия `Apache-2.0 OR MIT`, сверено по `Cargo.toml` в реестровом кэше при
установке `cargo install cargo-llvm-cov --locked`). Статус: **dev-инструмент
вне графа поставки** — не зависит ни от одного крейта workspace, не попадает
в `Cargo.lock` продукта, в runtime-дерево бинарников (D-30) не входит;
устанавливается отдельно (`rustup component add llvm-tools-preview` +
`cargo install --locked`), в CI-гейтах не используется (измерение — локальная
процедура отчётов срезов). Ограничение платформы, зафиксированное смоуком:
на Windows/MSVC LLVM branch-coverage недоступна (`Branches = 0`), ветви
учитываются через regions; MSRV-гейт и продуктовые гейты не затрагиваются.

## Учёт ребра `aeris-core → aeris-dpi` (DPI, этап 10, подъединица 10g-2)

Подъединица 10g-2 (мост ZAPRET-outbound, решение D-g1) вводит ребро
`aeris-core → aeris-dpi`: модуль `zapret_outbound` собирает движок из
D-55-схемы `zapret:` (токены стратегий → 10a-грамматика, списки →
10b-реестр, Lua-рантайм с инъекцией часов/шов транспорта) и
`RouteOutcome::Zapret` в пайплайне маршрутизации. Пин — workspace
path-зависимость (`aeris-dpi = { version = "=0.1.0",
path = "../aeris-dpi" }`), прецеденты записей 10b/10c/10e.

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` —
единственная запись `+1` строка: ребро `aeris-core → aeris-dpi` в
списке зависимостей пакета `aeris-core`; версии узлов не изменились
(ребро внутри уже существующих узлов графа — ациклично: `aeris-dpi`
не зависит от `aeris-core`).

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`
  — существующие пины не тронуты.
- **Unsafe-дисциплина**: `aeris-dpi` сохраняет
  `#![forbid(unsafe_code)]`; мост `zapret_outbound` в `aeris-core`
  FFI-свободен (шов `PacketTransport` — инъекция; конкретный
  WinDivert-адаптер — 10g-3, изоляция unsafe по прецеденту
  `aeris-windivert`).
- **MSRV**: оба узла в графе с этапа 10 при том же MSRV 1.89 —
  совместимость подтверждена сборкой гейтов 10g-2.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0 на
  изменённом графе (28.12); внешних лицензий не появилось (ребро
  внутреннее).

## Учёт ребра `aeris-core → aeris-windivert` (DPI, этап 10, подъединица 10g-3а)

Подъединица 10g-3а (WinDivert-адаптер, решения D-g8..D-g13) вводит
ребро `aeris-core → aeris-windivert`: модуль `zapret_divert` —
конкретный `PacketTransport` поверх FFI-границы загрузки пакетов
(open/recv/send/shutdown/close-паритет с эталоном darkmagic.c,
импостор-гард петель, порт-абстракция для детерминированных тестов).
Пин — workspace path-зависимость под `[target.'cfg(windows)']`
(`aeris-windivert = { version = "=0.1.0", path = "../aeris-windivert" }`),
прецеденты записей 10b/10c/10e/10g-2; узел `aeris-windivert` уже
живёт в графе (workspace member, срез 10d).

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` —
единственная запись `+1` строка: ребро `aeris-core → aeris-windivert`
в списке зависимостей пакета `aeris-core` (windows-целевая
зависимость); версии узлов не изменились (ациклично:
`aeris-windivert` не зависит от `aeris-core`).

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`.
- **Unsafe-дисциплина**: `aeris-windivert` — целевая FFI-граница
  (запись 10d); мост `zapret_outbound` остаётся FFI-свободным;
  `zapret_divert` — единственная точка контакта ядра с границей
  (unsafe изолирован в крейте по прецеденту).
- **MSRV**: оба узла в графе с этапа 10 при том же MSRV 1.89 —
  совместимость подтверждена сборкой гейтов 10g-3а.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0 на
  изменённом графе (28.12); внешних лицензий не появилось (ребро
  внутреннее; WinDivert.dll — отдельная загрузка, R10-D2/R10-D3).

## Учёт новых рёбер графа — `aeris-dpi` (DPI, этап 10, подъединица 10g-5а)

Подъединица 10g-5а (крипто-семья, решение D-g6) вводит в `aeris-dpi`
шесть Lua-хост-функций паритета `lua.c:558-775` (`bcryptorandom`/
`hash`/`aes`/`aes_gcm`/`aes_ctr`/`hkdf`) с ручными крипто-конструкциями:
GCM — собственная транскрипция NIST SP 800-38D поверх `ghash` +
`aes`/`cipher` (референс `gcm.c` валидирует ЛЮБУЮ ненулевую длину IV,
тогда как `aes-gcm` 0.10.3 пинит nonce на этапе компиляции); CTR —
полный 128-бит BE-инкремент `Ctr128BE`; HKDF — RFC 5869 с выбором
дайджеста SHA-224/SHA-256; CSPRNG — `aws-lc-rs::rand::fill` (класс
BCryptGenRandom на Windows — тот же класс, что у референса).
Использованы крейты:

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до подъединицы |
| --- | --- | --- | --- |
| `ctr =0.9.2` | [RustCrypto/block-modes](https://github.com/RustCrypto/block-modes) | MIT OR Apache-2.0 | ДА — цепочка `aes-gcm 0.10.3 → ctr` и ребро `aeris-shadowsocks-core → ctr` (этап 6) |
| `ghash =0.5.1` | [RustCrypto/universal-hashes](https://github.com/RustCrypto/universal-hashes) | Apache-2.0 OR MIT | ДА — ребро `aes-gcm 0.10.3 → ghash` (этап 6) |
| `aws-lc-rs =1.20.0` | [aws/aws-lc-rs](https://github.com/aws/aws-lc-rs) | ISC AND (Apache-2.0 OR ISC) | ДА — прецедент D-30 (`aeris-dns` DHCP CSPRNG и ~16 других узлов графа) |

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` — ровно
+3 строки: рёбра `aeris-dpi → ctr`, `aeris-dpi → ghash`,
`aeris-dpi → aws-lc-rs` в списке зависимостей пакета `aeris-dpi`;
версии узлов не изменились. `aes`/`cipher`/`hmac`/`sha2` переиспользуют
пины секций «aeris-vmess»/«QUIC-ядро» — новых прямых рёбер под них нет.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`.
- **Unsafe-дисциплина**: `aeris-dpi` сохраняет
  `#![forbid(unsafe_code)]`; ctr/ghash/aws-lc-rs — внешняя безопасная
  API (ручная GCM-транскрипция — безопасный Rust поверх trait-методов).
- **Лицензии**: все три узла уже в графе и покрыты allowlist
  `deny.toml` (проверено `cargo deny check` на изменённом графе).
- **MSRV**: узлы в графе с этапа 6 (`ctr`/`ghash`) и с более раннего
  среза (`aws-lc-rs`, D-30) при том же MSRV 1.89 — совместимость
  подтверждена сборкой гейтов 10g-5а.

## Учёт новых рёбер графа — `aeris-dpi` (DPI, этап 10, подъединица 10g-5б)

Подъединица 10g-5б (решение D-g7) вводит в `aeris-dpi` хост-функцию
`get_ifaddrs` паритета `lua.c:3163-3330` + маска-грамматика
`helpers.c:778-801` — последнее имя уходит из стаб-списка (реестр
поверхности полностью реален). Сырая энумерация адаптеров едет через
границу `aeris-iphlpapi` (аддитивный `adapters_full()` — двухфазная
грамматика `GetAdaptersAddresses`, сырые байты family/addr/prefix);
ВЕСЬ шейпинг байт (netmask/broadcast-грамматика с паритетным v4-кворком
хост-порядка, правила присутствия полей, winws2-ключ `{IfIndex}.0`)
живёт в `lua_ifaddrs` и тестируется синтетическими записями без FFI.
Новое ребро:

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до подъединицы |
| --- | --- | --- | --- |
| `aeris-iphlpapi =0.1.0` (path `../aeris-iphlpapi`) | внутренний крейт этапа 10 | MIT OR Apache-2.0 (workspace) | ДА — узел в графе с создания `aeris-iphlpapi` (этап 10, FFI-граница `GetAdaptersAddresses`); ребро `aeris-dpi → aeris-iphlpapi` НОВОЕ, узел — нет |

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` — ровно
+1 строка: ребро `aeris-iphlpapi` в списке зависимостей пакета
`aeris-dpi`; версии узлов не изменились. `windows-sys` 0.101.0 (зависимость
самого `aeris-iphlpapi`) уже в графе — прямых рёбер `aeris-dpi →
windows-sys` под энумерацию НЕ добавлено: доменная сторона
(`lua_ifaddrs`) не зависит от windows-sys, AF_INET/AF_INET6 заданы
локальными константами паритета.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`.
- **Unsafe-дисциплина**: `aeris-dpi` сохраняет
  `#![forbid(unsafe_code)]`; весь unsafe энумерации изолирован в
  `aeris-iphlpapi::platform` (прецедент FFI-границы, запись 10d).
- **Ребро БЕЗУСЛОВНОЕ**: стаб `aeris-iphlpapi` компилируется на
  не-Windows, поверхность регистрации идентична на всех таргетах;
  не-Windows → `Err` → nil (паритет nil-формы референса).
- **MSRV**: оба узла в графе с этапа 10 при том же MSRV 1.89 —
  совместимость подтверждена сборкой гейтов 10g-5б.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0 на
  изменённом графе (28.12); внешних лицензий не появилось (ребро
  внутреннее).

## Учёт ребра `aeris-core → aeris-ipc` (этап 12, срез 12-1b)

Срез 12-1b (рантайм-шов IPC-статусов) вводит ребро
`aeris-core → aeris-ipc`: модуль `ipc_status` маппит
`CoreRoot::states()` на `aeris_ipc::runtime::RuntimeStatus`-форму
(только состояния жизненного цикла, значений не несёт — редация
структурна). Пин — workspace path-зависимость
(`aeris-ipc = { version = "=0.1.0", path = "../aeris-ipc" }`);
прецеденты записей 10b/10c/10g-2/10g-3а; узел `aeris-ipc` уже живёт
в графе (workspace member, IPC-скелет, PR #12).

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` —
единственная запись `+1` строка: ребро `aeris-ipc` в списке
зависимостей пакета `aeris-core`; версии узлов не изменились
(ациклично: `aeris-ipc` не зависит от `aeris-core` — направление
ядро → IPC-скелет, обратного ребра нет).

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`.
- **Ребро БЕЗУСЛОВНОЕ**: шов `aeris_ipc::runtime` платформенно
  нейтрален (гейтнуты только `server`/`client`/`winpipe`);
  `ipc_status` — платформенно-нейтральный рендеринг снимка рута.
- **Слойность**: направление ядро → IPC-скелет ациклично; `CoreRoot`
  остаётся точкой композиций (документ 11-1b: «stage-12 dispatch may
  hold the root behind a shared handle»), `ipc_status` только
  рендерит снимок в форму контракта.
- **MSRV**: оба узла в графе при том же MSRV 1.89 — совместимость
  подтверждена сборкой гейтов 12-1b.
- `cargo deny check` — внешних лицензий не появилось (ребро
  внутреннее); итог прогона зафиксировать в журнале среза.

## Учёт крейта `aeris-cli` (этап 12, срез 12-2)

Срез 12-2 (CLI `aeris`, решение владельца D-60) вводит новый
workspace-крейт `aeris-cli` (бинарь `aeris`) — чистый клиент
контрактного endpoint A (IPC-CONTRACT §1). Рёбра:

| Ребро | Пин | Примечание |
|---|---|---|
| `aeris-cli → aeris-ipc` | `=0.1.0` (path) | типы контракта + клиентский API; узел в графе с IPC-скелета (PR #12) |
| `aeris-cli → serde_json` | `=1.0.157` | тот же пин, что в `aeris-core`; узел в графе |
| `aeris-cli → aeris-core` | `=0.1.0` (path) | **срез 12-2b**: локальные диагностики (`diagnostics`/`tun_command`/`tun_wg_command`) — ЕДИНАЯ копия с скаффолд-бинарём (AGENTS §3, D-60 решение 4); узел в графе с этапа 2; ациклично (`aeris-core` не зависит от CLI) |
| `aeris-cli → aeris-wintun` | `=0.1.0` (path), `cfg(windows)` | `doctor`: переиспользование списка кандидатов загрузчика (AGENTS §3); узел в графе (прецеденты aeris-tun/aeris-core) |
| `aeris-cli → aeris-windivert` | `=0.1.0` (path), `cfg(windows)` | то же |
| `aeris-cli → aeris-config` | `=0.1.0` (path), **dev** | фикстура e2e-тестов; узел в графе с этапа 2 |

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` —
срез 12-2a: единственная запись `+11` строк: пакет `aeris-cli` со
списком зависимостей (все — существующие узлы); срез 12-2b:
`+1` строка (`aeris-core` в списке зависимостей `aeris-cli`) —
тоже существующий узел; версии узлов не изменились.
Ациклично: `aeris-ipc`/`aeris-core`/`aeris-wintun`/
`aeris-windivert`/`aeris-config` не зависят от `aeris-cli`.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`.
- **Windows-специфичные рёбра** (`aeris-wintun`/`aeris-windivert`) —
  в `[target.'cfg(windows)'.dependencies]`: крейты-границы компилируются
  в пустые на не-Windows, драйверная проверка `doctor` гейтнута.
- **Слойность**: направление CLI → IPC/FFI-границы/`aeris-core`
  (диагностики) ациклично; CLI не содержит домена (конфиг/туннели/DPI)
  — только контракт, рендер и делегирование диагностик в библиотеку
  `aeris-core` (срез 12-2b).
- **MSRV**: все узлы в графе при том же MSRV 1.89 — совместимость
  подтверждена сборкой гейтов 12-2a.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0
  (29.12); новых внешних лицензий не появилось (рёбра внутреннее +
  `serde_json` с существующей лицензией).

## Учёт ребра `aeris-core → aeris-wfp` (этап 12, срез 12-4)

Срез 12-4 (Fwpm-шов WFP-сирот): прод-драйвер стартовой последовательности
Kill Switch (`aeris-core::killswitch_startup`, `WfpStartupDriver`)
компонует поверхность перечисления `aeris-wfp` onto шов
`network_recovery::WfpStartupOps` (очистка сирот persistent-режима).

| Ребро | Пин | Обоснование |
|---|---|---|
| `aeris-core → aeris-wfp` | `=0.1.0` (path) | прод-драйвер очистки сирот (срез 12-4); узел в графе с ребра `aeris-tun` (C.5c); ациклично (`aeris-wfp` domain-agnostic, не зависит ни от чего) |

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` —
единственная запись `+1` строка: `aeris-wfp` в списке зависимостей
пакета `aeris-core`; версии узлов не изменились.
Ациклично: `aeris-wfp` — FFI-граница (прецедент C.2a), зависимостей не
имеет.

Примечания:

- **Минимальное разрешение**: лок-граф обновлялся обычным
  `cargo check`, НЕ `cargo generate-lockfile`.
- **Обычный `[dependencies]`, не `cfg(windows)`**: `aeris-wfp`
  компилируется в пустой крейт на не-Windows (прецедент: ребро
  `aeris-tun → aeris-wfp`); модуль драйвера гейтнут `#[cfg(windows)]`
  в `aeris-core`.
- **Слойность**: направление ядро → FFI-граница (прецеденты
  `aeris-iphlpapi`/`aeris-wintun`/`aeris-windivert`) ациклично; сырые
  Fwpm-вызовы остаются в `aeris-wfp` — драйвер компонует только
  типизированную поверхность границы.
- **MSRV**: все узлы в графе при том же MSRV 1.89.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0
  (29.12); новых внешних лицензий не появилось (ребро внутреннее).

## Учёт ребра `aeris-service → windows-sys` (этап 12, подсрез 12-3a)

Подсрез 12-3a (каркас службы `AerisSvc`): новый крейт `aeris-service`
(бинарь `aeris-svc`) — SCM-обвязка (ServiceMain/dispatcher/handler Ex),
супервизор дочернего `aeris-core.exe`, чистая машина перезапуска
(SYS-01, D-62). Unsafe изолирован в `scm.rs` (единственный модуль,
конталяющий SCM API); `policy.rs`/`supervisor.rs` — без unsafe.

| Ребро | Пин | Обоснование |
|---|---|---|
| `aeris-service → windows-sys` | `=0.101.0` (фичи: `Win32_Foundation`, `Win32_System_Services`, `Win32_System_Threading`), `cfg(windows)` | Примитивы SCM (`StartServiceCtrlDispatcherW`, `RegisterServiceCtrlHandlerExW`, `SetServiceStatus`); тот же пин, что `aeris-ipc`/`aeris-store`/`aeris-dns`/`aeris-windivert` |

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` —
единственная запись `+7` строк: пакет `aeris-service` с зависимостью
`windows-sys 0.101.0` (существующий узел). Только включение фич
(`Win32_System_Services`, `Win32_System_Threading`) — рёбра фич, не
узлы; версии не изменились.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным `cargo check`,
  НЕ `cargo generate-lockfile`.
- **`cfg(windows)`-ребро**: крейт-граница Windows; на не-Windows
  `main.rs` честно отказывает («targets Windows SCM only»).
- **Слойность**: `aeris-service` не зависит от доменных крейтов;
  супервизор запускает `aeris-core.exe` как ОС-процесс (D-62:
  Separate-процесс), ациклично.
- **MSRV**: максимум среди пинов — 1.85 (`windows-sys 0.101.0`) —
  совместим с MSRV 1.89 проекта.
- `cargo deny check` (advisories/bans/licenses/sources) — exit 0
  (29.12); новых внешних лицензий не появилось (пины учтены ранее).

## Учёт рёбер `aeris-service → aeris-ipc` и `aeris-service → aeris-config` (этап 12, подсрез 12-3b)

Подсрез 12-3b-i (канал служба↔ядро, endpoint B): служба хостит
`\\.\pipe\aeris.core.v1` (`aeris_ipc::core_channel::CoreChannelServer`,
DACL SYSTEM-only, IPC-CONTRACT §4) и запускает воркер ядра с
аргументом `service` (D-62: Separate-процесс). Ребро `cfg(windows)`:
весь клиентский/серверный surface `aeris-ipc` (named pipes)
платформенно гейтнут Windows.

Подсрез 12-3b-ii (A→B маршрутизация): служба хостит endpoint A
(`RunMode::Service`) — lifecycle-методы (§8.1) маршрутизируются в ядро
через B (шов `CoreForward`), config/profile/rules обслуживаются
ЛОКАЛЬНО: служба хостит `aeris_config::ProfileStore` (скелетный
начальный снимок). Ребро `cfg(windows)` (тот же целевой гейт —
SCM-путь службы).

| Ребро | Пин | Обоснование |
|---|---|---|
| `aeris-service → aeris-ipc` | `=0.1.0` (path), `cfg(windows)` | хостинг endpoint B (`CoreChannelServer`) и endpoint A (`IpcServer` + шов `CoreForward`); тот же пин, что ребро `aeris-core → aeris-ipc` (срез 12-1b) |
| `aeris-service → aeris-config` | `=0.1.0` (path), `cfg(windows)` | A-поверхность конфигурации службы: `ProfileStore`/`ConfigDocument`/`UserRules` (дизайн 12-3b: config/profile/rules — локально); тот же пин, что ребро `aeris-core → aeris-config` |

**НОЛЬ новых узлов графа**: `git diff -- Cargo.lock` по обоим
подсрезам — ровно две добавленные строки: зависимости `aeris-ipc`
(12-3b-i) и `aeris-config` (12-3b-ii) в пакете `aeris-service` (оба
узла живут в графе: `aeris-ipc` — с IPC-скелета, PR #12;
`aeris-config` — с этапа конфигурации). Версии не изменились, новых
внешних лицензий нет.

Примечания:

- **Ациклично**: `aeris-ipc`/`aeris-config` не зависят от
  `aeris-service` (направление service → …; прецеденты 12-1b
  `aeris-core → aeris-ipc`, `aeris-core → aeris-config`).
- **Слойность**: `aeris-service` подключает ОДИН доменный крейт —
  `aeris-config` (A-поверхность конфигурации, дизайн 12-3b: служба
  хостит `ProfileStore`); сетевых/доменных рантайм-зависимостей нет —
  рантайм-модули живут в ядре (служба хостит каналы и супервизирует
  `aeris-core.exe` как ОС-процесс, D-62).
- **MSRV**: оба крейта — workspace (MSRV 1.89); новых пинов нет.
- `cargo deny check` (advisories/bans/licenses/sources) — см. гейты
  подсреза 12-3b (жинал `handoff-A43/plan_stage12.md`).

## Учёт рёбер/фич `aeris-service` (этап 12, подсрез 12-3c-i)

Подсрез 12-3c-i (наблюдаемость и восстановление службы): Event Log
канал (`RegisterEventSourceW`/`ReportEventW`/`DeregisterEventSource`,
источник `AerisSvc`) и JSON-payload сесси-уровневого события
`core.unavailable` (`IpcServer::close_sessions_with_event`).

| Ребро/фича | Пин | Обоснование |
|---|---|---|
| `aeris-service → windows-sys` (фичи `Win32_System_EventLog`, `Win32_Security`) | `=0.101.0` (тот же пин) | Примитивы Event Log (`RegisterEventSourceW`, `ReportEventW`, `DeregisterEventSource`); `Win32_Security` — тип `PSID` в сигнатуре `ReportEventW` (граф фич `Win32_System_EventLog` его НЕ тянет). Только включение фич — рёбра фич, не узлы (прецедент 12-3a) |
| `aeris-service → serde_json` | `=1` | Payload события `core.unavailable` — JSON-значение; узел уже жив в графе (транзитивно через `aeris-ipc`/`aeris-config`); версий/лицензий не добавляет |

**НОЛЬ новых узлов графа**: `git diff -- Cargo.lock` подсреза —
ровно одна добавленная строка: `"serde_json"` в записи пакета
`aeris-service` (узел в графе — версии не изменились, новых внешних
лицензий нет).

Примечания:

- **Слойность**: `eventlog.rs` — инфраструктурный модуль службы
  (рендер событий — чистые данные, юнит-тесты без Win32); unsafe
  остаётся в `scm.rs`/`eventlog::report` (единственная точка
  Event Log-вызовов), `policy.rs`/`supervisor.rs` — по-прежнему без
  unsafe (fatal-проводка — через хуки, без Win32).
- **Переиспользование без дублей**: wide-конвертация строк —
  `aeris_ipc::winpipe::to_wide` (существующая публичная функция),
  не новая копия.
- **MSRV**: пины те же (workspace 1.89; `windows-sys 0.101.0` —
  1.85), новых пинов нет.
- `cargo deny check` (advisories/bans/licenses/sources) — см. гейты
  подсреза 12-3c-i (журнал `handoff-A43/plan_stage12.md`).

## Подсрез 12-3c-ii: НОЛЬ новых узлов/рёбер/фич

Наблюдатель пересчёта DACL (консольная сессия → `session.reset`)
построен на POLLING существующего источника
(`aeris_ipc::winpipe::console_user_sid` — WTS-вызовы уже скомпилированы
в `aeris-ipc`), а не на WTS message-window: новых фич windows-sys
(`Win32_System_RemoteDesktop`/`Win32_UI_WindowsAndMessaging` из
предварительного плана НЕ потребовались), новых зависимостей нет.
Обоснование выбора — журнал `handoff-A43/plan_stage12.md` (секция
12-3c-ii). `cargo deny check` — см. гейты подсреза.

## Учёт новых узлов графа — `aeris-powrprof` (этап 12, срез 12-8b)

Срез 12-8b (сеть/восстановление, класс «питание») вводит крейт `aeris-powrprof` — FFI-границу powrprof.dll (`PowerRegisterSuspendResume`-
Notification` / `PowerUnregisterSuspendResumeNotification`): регистрация suspend/resume-нотификаций
+ RAII-отписка + мост «колбэк → ограниченная очередь» (прецедент 12-8a). Решение о размещении — журнал
`handoff-A43/plan_stage12.md` (секция 12-8b PROJECT): домашний паттерн «один
граничный крейт на семейство Windows API» (`aeris-iphlpapi`/`aeris-wfp`/`aeris-wintun`/
`aeris-windivert`); расширять `aeris-iphlpapi` — нарушение хартии крейта.

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `windows-sys =0.101.0` (фичи: `Win32_Foundation`, `Win32_System_Power`,
  `Win32_UI_WindowsAndMessaging`) | [microsoft/windows-rs](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 | ДА — тот же пин (`aeris-ipc`/`aeris-store`/`aeris-dns`/`aeris-iphlpapi`) |
| `thiserror =2` | [dtolnay/thiserror](https://github.com/dtolnay/thiserror) | MIT OR Apache-2.0 | ДА — рабочий стол workspace |

**НОЛЬ новых ВНЕШНих узлов**: сверено `git diff -- Cargo.lock` — +9 строк: +1 строка
ребра `aeris-core → aeris-powrprof` + +8 строк записи пакета
`aeris-powrprof` (workspace member — НОВЫй узел графа, но зависимостей нет);
внешние пины крейта уже были в графе. Набор фич `windows-sys 0.101.0` — объединение
требований (прецедент P3-A: фичи — рёбро фич, не узел); `Win32_System_Power`/
`Win32_UI_WindowsAndMessaging` ранее в графе не включены (заметка 12-3c-ii: те не потребовались
для WTS-поллинга) — сейчас включены для powrprof-границы (объём кода узла
растёт только за счёт новых `#[link]`-обёрток).

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным `cargo test`
  (минимальное разрешение), не `cargo generate-lockfile` — существующие
  пины не тронуты.
- **Unsafe-дисциплина**: `aeris-powrprof` — целевая FFI-граница (преценд 10d
  `aeris-windivert`): unsafe изолирован в модуле `platform` с SAFETY-документацией
  на каждый вызов; фасад `lib.rs` — без unsafe; не-Windows стаб — fail-closed.
- **Provenance**: грамматика вызова — паритет референса mihomo `component\power\event_windows.go:53-67`
  (чистая комната, код не переносится — UPSTREAM-LICENSES); `powrprof.dll` — системный
  компонент Windows (без редистрибуции).
- **MSRV**: максимум среди пинов — 1.85 (`windows-sys 0.101.0`) — совместим с MSRV 1.89
  проекта.
- `cargo deny check` (advisories/bans/licenses/sources) — см. гейты среза 12-8b.


## Учёт ребра `aeris-core → aeris-rips` (стадия 4, срез 12-17-i)

Срез 12-17-i (WG-нога нетстака) вводит ребро
`aeris-core → aeris-rips`: модуль `wg_leg` исполняет роль
userspace-нетстака WG-ноги ядром RIPS (`Engine`/`EngineConfig` +
грамматики `ipv4`/`tcp`/`udp`/`rto`): поток пайплайна → TCP-движок →
IPv4-кадры (`aeris-tun::tcp_wire::encode_reply_frame`) →
`WireGuardSession` UDP.

| Ребро | Пин | Обоснование |
|---|---|---|
| `aeris-core → aeris-rips` | `=0.1.0` (path) | нетстак-ядро WG-ноги (срез 12-17-i); узел в графе с ребра `aeris-tun → aeris-rips` (прецедент: TUN-терминация использует то же ядро); ациклично (`aeris-rips` — чистый userspace-стек, зависимостей от `aeris-core` не имеет) |

**НОЛЬ новых узлов графа**: сверено `git diff -- Cargo.lock` —
единственная запись `+1` строка: `aeris-rips` в списке зависимостей
пакета `aeris-core`; версии узлов не изменились.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным
  `cargo check` (минимальное разрешение), НЕ `cargo generate-lockfile`.
- **Ребро БЕЗУСЛОВНОЕ**: ядро RIPS платформенно нейтрально; драйвер
  ноги (`wg_leg`) — std-поток, без платформенных гейтов.
- **Слойность**: направление ядро → RIPS-ядро ациклично; WG-сессия
  (aeris-connect) и грамматики кадров (aeris-tun) — соседи среза, их
  рёбра в графе ранее (прецеденты 10b/12-1b).
- **MSRV**: оба узла в графе при том же MSRV — совместимость
  подтверждена сборкой гейтов 12-17-i.
- `cargo deny check` — внешних лицензий не появилось (ребро
  внутреннее); итог прогона зафиксировать в журнале среза.

## Учёт рёбер `aeris-vless` и источника узла `blake3` (этап 12, срез 12-49A)

Срез 12-49A (трек P5, VLESS encryption — клиентская wire-криптография
конфигурации `mlkem768x25519plus`, модуль `encryption` в крейте
`aeris-vless`) добавил +8 рёбер пакету `aeris-vless` и **НОЛЬ новых
внешних узлов** lock-графа (сверено `git diff -- Cargo.lock`: новых
записей `[[package]]` нет; `aead`/`aes-gcm`/`chacha20poly1305`/`aes`/
`ctr`/`ml-kem`/`base64 0.23.1` присутствовали в графе на HEAD).
Изменение графа — источник узла `blake3`: реестр → path-форк
`third_party/blake3` (workspace `[patch.crates-io]` + `exclude`). Все
пины зафиксированы `=`:

| Пин (прямой) | Upstream | Лицензия | Присутствие в графе до среза |
| --- | --- | --- | --- |
| `aes-gcm =0.10.3` | [RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) | Apache-2.0 OR MIT | `aeris-shadowsocks2022` (прецедент crypto.rs) |
| `chacha20poly1305 =0.10.1` | [RustCrypto/ChaCha20-Poly1305](https://github.com/RustCrypto/ChaCha20-Poly1305) | Apache-2.0 OR MIT | `aeris-shadowsocks2022` / `aeris-vmess` |
| `aead =0.5.2` | [RustCrypto/traits](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 | `aeris-shadowsocks2022` / `aeris-vmess` |
| `aes =0.8.4` | [RustCrypto/block-ciphers](https://github.com/RustCrypto/block-ciphers) | MIT OR Apache-2.0 | `aeris-vmess` / цепочка `aeris-shadowsocks-core` |
| `ctr =0.9.2` | [RustCrypto/block-modes](https://github.com/RustCrypto/block-modes) | MIT OR Apache-2.0 | цепочка `aeris-shadowsocks-core` / `aeris-dpi` |
| `ml-kem =0.3.8` (default-features=false, фича `hazmat`) | [RustCrypto/KEMs](https://github.com/RustCrypto/KEMs) | Apache-2.0 OR MIT | `aeris-reality` (REALITY; фича — ребро фич, не узел) |
| `base64 =0.23.1` | [marshallpierce/rust-base64](https://github.com/marshallpierce/rust-base64) | MIT OR Apache-2.0 | парсинг конфигов (версия 0.23.1 уже в графе) |
| `blake3 =1.8.9` (default-features=false, фичи `std`+`no_avx512`) | [BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3) v1.8.9 (форк `third_party/blake3`, `[patch.crates-io]`) | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | `aeris-shadowsocks2022` (P1-C) — узел в графе; срез меняет его источник |

**Форк blake3** (вводится в репозиторий этим срезом): копия реестрового
крейта blake3 v1.8.9 (включая `c/` asm-исходники и `benches/`) +
АДДИТИВНЫЙ патч — byte-form derive-key API
(`derive_key_from_bytes(&[u8], &[u8]) -> [u8; 32]` и
`hazmat::hash_derive_key_context_from_bytes(&[u8])`). Обоснование:
wire-формат VLESS-шифрования (Xray/mihomo) подаёт в BLAKE3 derive-key
контекст произвольные байты (случайный IV, запечатанный тикет, публичные
ключи), тогда как апстрим принимает только `&str`. Логика апстрима не
меняется; существующий консюмер (`aeris-shadowsocks2022`) не затронут —
подтверждено полным тестовым набором workspace (гейты среза).
Лицензионная запись — UPSTREAM-LICENSES.md.

Примечания:

- **Разрешение минимальное**: лок-граф обновлялся обычным прогоном cargo
  (минимальное разрешение), НЕ `cargo generate-lockfile` — существующие
  пины не тронуты.
- **RUSTSEC-2026-0620 дисциплина**: AVX-512-бэкенд blake3 отключён
  (`no_avx512`) — тот же пин/фичи, что у `aeris-shadowsocks2022`.
- **D-30**: `ring` в runtime-дереве крейта отсутствует (AEAD —
  RustCrypto, CSPRNG — `aws-lc-rs`); случайность ML-KEM берётся из
  CSPRNG aws-lc-rs (фича `hazmat` — cfg-флаг видимости доков;
  `default-features = false` — рёбер `rand_core`/`getrandom` к крейту не
  подключается).
- **MSRV**: 1.89 совместимость подтверждена сборкой `cargo +1.89.0 check
  -p aeris-vless --all-targets` (все пины — уже присутствующие в графе
  версии).
- `cargo deny check` (advisories/bans/licenses/sources) — гейты среза
  12-49A (итог прогона зафиксирован в журнале
  `handoff-A43/plan_stage12.md`).

## Фича-ребро `tokio` «time» у `aeris-vless` (этап 12, срез 12-49B)

Срез 12-49B (трек P5: `ClientInstance::handshake` + `EncryptionConn`/
`XorConn`) добавил пакету `aeris-vless` фичу `time` к УЖЕ ЗАПИНЕННОМУ
узлу `tokio =1.54.1` (до среза — только `io-util`). Обоснование: интервалы
фрагментов рукопожатия выдерживаются через `tokio::time::sleep` —
паритет таймингов с эталонным `time.Sleep` (mihomo `client.go`, Xray
`encryption/client.go`). **Ноль изменений графа**: `git diff -- Cargo.lock`
пуст — это ребро фич на существующем узле, НЕ новый пакет/версия.
Лицензионный и advisory-статус не изменились (MIT; новых записей нет);
`cargo deny check` зелёный (гейты среза 12-49B, итог прогона зафиксирован
в журнале `handoff-A43/plan_stage12.md`). MSRV 1.89 подтверждён сборкой
`cargo +1.89.0 check -p aeris-vless --all-targets`.
## Dev-ребро `ml-kem` у `aeris-connect` (этап 12, срез 12-49C)

Срез 12-49C (трек P5: проводка VLESS-шифрования в connect-путь —
`NodeSpec.encryption` + `TransportStream::Encrypted` + интероп
TLS+шифрование против реального Xray) добавил пакету `aeris-connect`
DEV-зависимость `ml-kem =0.3.8` (фича `hazmat`) — генерация
релейного материала (64-байтный seed → ML-KEM-768 encapsulation key)
для серверного `decryption`-конфига интероп-теста. **Ноль новых
узлов графа**: `ml-kem` уже в lock-графе через `aeris-vless` (тот же
пин `=0.3.8`, те же фичи); `git diff -- Cargo.lock` — ровно одна
строка (ребро `aeris-connect → ml-kem` в dev-секции). Licenses/
advisories не изменились (MIT/Apache-2.0, как у существующего узла);
`cargo deny check` зелёный (гейты среза 12-49C, итог прогона
зафиксирован в журнале `handoff-A43/plan_stage12.md`).

## Advisory-исключение — `RUSTSEC-2026-0620` (M-39)

- **Конфиг**: `deny.toml` `[advisories] ignore` — единственное
  настроенное исключение `RUSTSEC-2026-0620` (curve25519-dalek
  1.1.0–5.0.0, баг скалярного умножения AVX-512-бэкенда).
- **Обоснование**: адварили влияет ТОЛЬКО на сборки с AVX-512-бэкендом
  (`--cfg curve25519_dalek_backend="avx512"`, `target_feature=+avx512ifma/
  +avx512vl`, или `-C target-cpu=native` на AVX-512-цели). Сборка Aeris
  ни одного из этого не включает — перепроверено на HEAD (A-1/S6,
  31.12): каталога `.cargo` НЕТ (нет target-cpu конфига), RUSTFLAGS
  отсутствуют, CI target_feature — 0 совпадений; уязвимый путь кода
  НЕ компилируется, дефолтные serial/fiat/AVX2-бэкенды не затронуты.
- **Граф**: транзитивно через `quinn -> x25519-dalek 2.0.1` (этап 7
  DoQ); `curve25519-dalek 4.1.3` в заявленном диапазоне. Апгрейд на
  патченный 5.x требует major-каскад, заблокированный
  DEPENDENCY-POLICY.
- **Статус**: исключение обосновано, предпосылки перепроверены на HEAD —
  CONFIRMED; surfaced to owner 23.12 (`deny.toml:18`). Это ЕДИНСТВЕННОЕ
  настроенное advisory-исключение — шапка DP ранее утверждала
  «no advisory exceptions configured»; формулировка исправлена (M-39).

## Пин-дисциплина: `=`-фиксация и карет-диапазоны (M-32)

- **Факт**: секции хроники выше («Учёт новых узлов графа») многократно
  констатируют фиксацию пинов `=`. Эти утверждения Верны для НОВЫХ
  ПРЯМЫХ пинов соответствующего среза, но их НЕЛЬЗЯ трактовать как
  глобальную дисциплину всего воркспейса.
- **На HEAD 16 крейтов воркспейса используют карет-диапазоны**
  (версия без `=`-префикса): `serde`/`serde_json` (aeris-config,
  aeris-ipc, aeris-reload, aeris-routing, aeris-service), `thiserror`
  (aeris-dns, aeris-iphlpapi, aeris-powrprof, aeris-reload, aeris-rips,
  aeris-tun, aeris-wfp, aeris-windivert, aeris-wireguard, aeris-wintun
  — 10 крейтов), `base64`/`chacha20`/`rand`/`boringtun`
  (aeris-wireguard, aeris-connect, aeris-core dev-зависимость).
- **Нормативного запрета карет в тексте DP НЕТ** — кареты не
  запрещены. Смягчающие факторы: лок-файл закоммичен (детерминированная
  сборка); `[patch.crates-io]` жёстко подменяет форки; НОВЫЕ срезы
  соблюдают дисциплину `=` (прецедент `aeris-vmess`: `tokio = "=1.54.1"`).
- **Решение владельца 31.12 (M-32)**: пины на `=` НЕ переводить
  (нормативного запрета карет нет; перевод 16 крейтов — отдельный
  большой труд, текущей политикой не требуемый); скорректировать
  формулировки хроники (это уточнение).

## Дубликаты версий крейтов — принятие (M-31)

- **Конфиг**: `deny.toml` `[bans] multiple-versions = "warn"` —
  дубликаты репортятся, но НЕ запрещаются автоматически. На HEAD
  сессии — 12 имён с несколькими версиями (11 `duplicate`-предупреждений
  + `cpufeatures`).
- **Принятие**: для `cpufeatures` (0.2.17/0.3.2) задокументировано в
  секции `aeris-shadowsocks2022` выше («расщепление на две версии
  предшествовало срезу»). Для остальных 11 имён принятие закрепляется
  здесь:

| Крейт | Версии | Источник расхождения |
|---|---|---|
| `base64` | 0.22.1 / 0.23.1 | 0.22.1 ← boringtun-форк (+ aeris-wireguard); 0.23.1 ← основной граф |
| `chacha20` | 0.9.1 / 0.10.2 | 0.9.1 ← boringtun-форк / ss-core (+ aeris-wireguard); 0.10.2 ← основной граф |
| `crypto-common` | 0.1.7 / 0.2.2 | старый пин (форк/транзитив) vs основной граф |
| `digest` | 0.10.7 / 0.11.3 | старый пин (форк/транзитив) vs основной граф |
| `getrandom` | 0.2.17 / 0.4.4 | старый пин (форк/транзитив) vs основной граф |
| `rand` | 0.8.8 / 0.10.5 | 0.8 ← aeris-wireguard / aeris-connect; 0.10 ← основной граф |
| `rand_core` | 0.6.4 / 0.10.1 | 0.6.4 ← boringtun-форк; 0.10 ← основной граф |
| `syn` | 2.0.119 / 3.0.10 | транзитивная (derive-макросы разных веток) |
| `untrusted` | 0.7.1 / 0.9.0 | 0.7.1 ← boringtun-форк; 0.9 ← основной граф |
| `windows-link` | 0.2.1 / 0.101.0 | расхождение версий windows-sys |
| `windows-sys` | 0.52.0 / 0.61.2 / 0.101.0 | ТРИ версии — FFI/платформенные крейты (0.52/0.61) vs основной граф (0.101) |

- **Источники дублей**: (a) «хождение» зависимостей boringtun-форка
  (старые пины: base64 0.22, chacha20 0.9, rand_core 0.6, untrusted
  0.7); (b) старые пины в платформенных/FFI крейтах; (c) транзитивное
  разрешение версий.
- **Обоснование принятия**: лок-файл закоммичен (детерминированная
  сборка); форки жёстко закреплены через `[patch.crates-io]`;
  `cargo deny` advisories зелёный (безопасно-критичных дублей нет);
  `multiple-versions = "warn"` легализует режим репортинга. Уклонение
  дублей (сведение к единой версии) возможно как отдельный труд, но
  текущей политикой не требуется.

## Вендоренный форк `boringtun` (WireGuard, этап 6, срез A8) — M-33

- **Upstream**: [cloudflare/boringtun](https://github.com/cloudflare/boringtun),
  реестровый крейт `boringtun v0.7.1` (BSD-3-Clause).
- **База форка**: коммит
  `051c9d47dc9c5cb36e461b7d36dcd673820dc98b` (`.cargo_vcs_info.json`
  форка + `Cargo.toml:86-91` + `UPSTREAM.md:84`). Форк — крупнейший
  вендоренный каталог (порядка 1500+ файлов).
- **Патч**: `ring` удалён из runtime-дерева (D-30) — транспортный AEAD
  через RustCrypto ChaCha20Poly1305, constant-time compare в
  `noise/mod.rs`.
- **Консюмер**: крейт `aeris-wireguard` (этап 6, WG-срез A8).
- **Узлы графа** (блок зависимостей форка в `Cargo.lock`, строки
  ~781-799): `ip_network`, `ip_network_table`, `nix`, `libc`,
  `parking_lot`, `portable-atomic`, `tracing`, `hex`, `rand_core
  0.6.4`, `curve25519-dalek 4.1.3`, `x25519-dalek 2.0.1`, `untrusted
  0.9.0`, `base64 0.22.1` (часть — общие с основным графом узлы; часть
  породила дубликаты версий — см. «Дубликаты версий крейтов —
  принятие» выше).
- **Лицензия**: BSD-3-Clause (в allowlist `deny.toml`).
- **Примечание (M-33)**: секция закрывает пробел — в хронике DP НЕ
  было учёта крупнейшего вендоренного форка (провенанс держался только
  в `Cargo.toml` + `UPSTREAM.md`, требование DP:9 «фиксировать upstream
  и точную ревизию» для boringtun выполнялось ВНЕ DP-хроники).

## Покрытие хроники: этапы 1–5 и крейты вне попере-секционного учёта — M-33 (честная пометка)

- **Факт**: дисциплина DP-хроники («Учёт новых узлов графа») заведена
  начиная с **этапа 6 (PROTO-02, `aeris-vmess`)**. Граф зависимостей
  **этапов 1–5 попере-секционно НЕ зафиксирован**.
- **Крейты воркспейса вне попере-секционного учёта**: `aeris-tun`,
  `aeris-wintun`, `aeris-mux`, `aeris-singmux`, `aeris-kcp`,
  `aeris-ntp`, `aeris-shadowsocks-core` (ss-core),
  `aeris-shadowtls-core`. Их граф-рёбра не занесены в отдельные DP-
  секции.
- **Честная пометка**: полный реконструкт «графа этапов 1–5»
  (постадийный `cargo tree` на исторических коммитах) — отдельный
  большой труд, требующий checkout коммитов этапов. В этом срезе граф
  НЕ реконструируется и НЕ выдумывается — фиксируется пробел. Узлы
  графа перечисленных крейтов — это либо базовые зависимости (присут-
  вовали в графе до дисциплины хроники), либо вклад вендоренных форков
  (boringtun — задокументирован выше). Если владельцу нужна полная
  постадийная реконструкция 1–5 — это отдельная задача (вынесена в
  итоговый отчёт как открытый вопрос).
