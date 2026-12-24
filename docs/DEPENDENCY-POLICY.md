# Rust dependency policy / Проверка зависимостей Rust

The Windows x64 dependency graph is checked with cargo-deny through its verified upstream stable action v2.1.4. CI runs on push and pull request; daily checks apply to the default branch after merge. Checks cover the RustSec database (including unmaintained/unsound reports), license metadata/text, forbidden wildcard requirements and unapproved registries/Git origins. No advisory exceptions or unapproved source exceptions are configured. Multiple crate versions are reported, not automatically forbidden.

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
