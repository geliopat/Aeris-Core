//! QUIC Initial decryption + Crypto defrag — parity `protocol.c` @
//! `b2be05b5b98` (QUIC-семейство :979-1404). 10e-единица UDP,
//! подъединица UDP-1(a).
//!
//! Provenance: `bol-van/zapret2@b2be05b5b98` (закреплённая ревизия,
//! журнал FACT :59). Крипто-примитивы эталона (`hkdfExtract` /
//! `hkdfExpand` / `aes_gcm_crypt` / `aes_setkey` / `aes_cipher`) живёт
//! в каталоге `crypto/` — ОТСУТСТВУЕТ в чекауте референса; семантика
//! установлена по апстрим-исходнику (`crypto/aes-gcm.c`: обёртка
//! `gcm_crypt_and_tag` — шифрование/расшифровка + ОТДЕЛЬНЫЙ расчёт
//! тега, возврат 0 = успех) и по стандарту (RFC 5869 HKDF-SHA256,
//! NIST SP 800-38D GCM, ECB-блок для HP-маски).
//!
//! Дивергенции (структурные, D-36):
//!
//! 1. C-аут-параметры → типизированные возвраты: `QUICExtractDCID` →
//!    `Option<QuicCid>`; `QUICDecryptInitial(clean, &clean_len)` →
//!    `Option<usize>` (вместимость = `clean.len()`, факт = возврат);
//!    `IsQUICCryptoHello(&off, &len)` → `Option<(usize, usize)>`;
//!    `QUICDefragCrypto(&defrag_len, &bFull)` →
//!    `Option<(usize, bool)>` (вместимость = `defrag.len()`).
//! 2. `tvb_get_varint`: эталон читает через указатель без проверки
//!    длины (гейты вызывающих гарантируют достаточность); Aeris —
//!    тотальная версия (`Option`: `None` на коротком срезе). Гейт-
//!    паритет сохранён ТОЧНО (включая строгость `>=`/`>` — п.3).
//! 3. Гейты границ транскрибируются КАК ЕСТЬ (строгость `>=`/`>` в
//!    :1010/:1013/:1210/:1214/:1297/:1300 — как в эталоне; доработка
//!    «строгости» вне scope парити-транскрипции).
//! 4. `hkdfExtract`-буфер `secret[USHAMaxHashSize]` — значимы первые
//!    32 байта (SHA256); Aeris — `[u8; 32]` точно по хэш-размеру.
//! 5. `QuicCid.cid` — нулевое заполнение хвоста (эталон копирует
//!    `len` байт в неиспользованный остаток); потребители читают
//!    ровно `len` байт — наблюдаемо эквивалентно.
//! 6. `QUICDecryptInitial`: эталон расшифровывает в буфер вызывающего
//!    и считает тег, затем `memcmp` с хвостовым тегом (:1247-1251) —
//!    AEAD-верификация `decrypt_in_place` наблюдаемо эквивалентна
//!    (успех ⟺ тег совпал). XOR `pkn` в младшие 8 байт IV (:1233) —
//!    ПОВЕДЕНИЕ ЭТАЛОНА (транскрибируется как есть; самосогласован-
//!    ность тестируется по алгоритму эталона, реальный трафик —
//!    винвс2-оракул).
//! 7. `QUICDefragCrypto`: стековый `ranges[128]` → `Vec` (куча;
//!    граница гейтом `MAX_DEFRAG_PIECES`); `qsort` (нестабильный,
//!    сравнение только по `offset`) → `sort_by_key` (стабильный —
//!    при равных `offset` порядок не влияет на итог мерджа:
//!    `len = max(end) - offset` коммутативен).
//! 8. HP-смещение `data + pn_offset + 4` (:1220) — паритет-как-есть;
//!    достаточность чита: гейт :1216 (`payload_len >= 20`,
//!    `pn_offset + payload_len <= len`) ⇒ `pn_offset + 20 <= len`.
//!
//! `IsQUICInitial` (probe-предикат) — в `protocol.rs` (семейство проб,
//! подъединица UDP-1(b); зависит от публичных хелперов здесь).

use aes::Aes128;
use aes_gcm::{
    Aes128Gcm,
    aead::{AeadInPlace, KeyInit},
};
use cipher::{Block, BlockEncrypt};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::protocol::is_tls_handshake_client_hello;

/// Parity `QUIC_MAX_CID_LENGTH` (nfq2_protocol.h:171).
pub const QUIC_MAX_CID_LEN: usize = 20;

/// SHA-256 output size (parity `SHA256HashSize` — семантика
/// стандартная; константа вне закреплённых файлов референса).
const SHA256_HASH_SIZE: usize = 32;

/// Parity `quic_cid_t` (nfq2_protocol.h:172-175): DCID + длина.
/// Дивергенция 5: хвост `cid` нулевой (эталон — неиспользованный
/// остаток).
#[derive(Clone, Copy, Debug, Default)]
pub struct QuicCid {
    /// Число значимых байт CID (parity `len`).
    pub len: u8,
    /// Буфер CID (parity `cid[QUIC_MAX_CID_LENGTH]`).
    pub cid: [u8; QUIC_MAX_CID_LEN],
}

// ---------------------------------------------------------------------------
// QUIC varints — parity protocol.c:979-1003.
// ---------------------------------------------------------------------------

/// Parity `tvb_get_size` (protocol.c:1000-1003): размер переменной
/// части по старшим 2 битам (`1 << (b >> 6)`).
#[inline]
pub fn tvb_get_size(b: u8) -> usize {
    1usize << (b >> 6)
}

/// Parity `tvb_get_varint` (protocol.c:979-999): (значение, число
/// прочитанных байт). Дивергенция 2: тотальность — `None` на срезе
/// короче размера (гейты вызывающих обеспечивают достаточность;
/// `None` здесь — страховка, недостижима при пройденных гейтах).
/// «Невозможный случай» эталона (:996-998) недостижим: `b >> 6` —
/// тотальное ветвление.
pub fn tvb_get_varint(tvb: &[u8]) -> Option<(u64, usize)> {
    let b = *tvb.first()?;
    match b >> 6 {
        // 0b00 => 1 байт (6 значимых бит)
        0 => Some((u64::from(b & 0x3F), 1)),
        // 0b01 => 2 байта (14 значимых бит)
        1 => {
            let v = u16::from_be_bytes([b, *tvb.get(1)?]);
            Some((u64::from(v & 0x3FFF), 2))
        }
        // 0b10 => 4 байта (30 значимых бит); pntoh32 читает 4 байта
        // НАЧИНАЯ С tvb[0] (байт-префикс b — значимый, старший)
        2 => {
            let v = u32::from_be_bytes([b, *tvb.get(1)?, *tvb.get(2)?, *tvb.get(3)?]);
            Some((u64::from(v & 0x3FFF_FFFF), 4))
        }
        // 0b11 => 8 байт (62 значимых бита)
        _ => {
            let mut arr = [0u8; 8];
            arr[0] = b;
            arr[1..].copy_from_slice(tvb.get(1..8)?);
            let v = u64::from_be_bytes(arr);
            Some((v & 0x3FFF_FFFF_FFFF_FFFF, 8))
        }
    }
}

// ---------------------------------------------------------------------------
// Draft-версии — parity protocol.c:1021-1065.
// ---------------------------------------------------------------------------

/// Parity `is_quic_v2` (protocol.c:1021-1024). Pub — паритет
/// `IsQUICInitial` (protocol.c:1376) в [`crate::protocol`] (UDP-1(b)).
pub fn is_quic_v2(version: u32) -> bool {
    version == 0x709A_50C4 || version == 0x6B33_43CF
}

/// Parity `QUICDraftVersion` (protocol.c:1026-1060): номер IETF-
/// драфта или 0, если неприменимо.
pub fn quic_draft_version(version: u32) -> u8 {
    // IETF Draft versions: 0xff0000xx
    if (version >> 8) == 0xFF_0000 {
        return (version & 0xFF) as u8;
    }
    // Facebook mvfst, draft -22
    if version == 0xface_b001 {
        return 22;
    }
    // Facebook mvfst, draft -27
    if version == 0xface_b002 || version == 0xface_b00e {
        return 27;
    }
    // GQUIC Q050/T050/T051: «смысленное» значение
    if version == 0x5130_3530 || version == 0x5430_3530 || version == 0x5430_3531 {
        return 27;
    }
    // 0x?a?a?a?a — резерв под версионный неглициейшн (драфт-32 §15):
    // «надеемся, что обрабатываем только последние драфты...»
    if (version & 0x0F0F_0F0F) == 0x0A0A_0A0A {
        return 29;
    }
    // v1: константы определены в драфте-33, финал — драфт-34
    if version == 0x0000_0001 {
        return 34;
    }
    // QUIC v2: «временно 100 — посмотрим, как эволюционируют драфты v2»
    if is_quic_v2(version) {
        return 100;
    }
    0
}

/// Parity `is_quic_draft_max` (protocol.c:1062-1065).
fn is_quic_draft_max(draft_version: u8, max_version: u8) -> bool {
    draft_version != 0 && draft_version <= max_version
}

// ---------------------------------------------------------------------------
// HKDF-SHA256 (RFC 5869) — обёртки эталона `hkdfExtract`/`hkdfExpand`.
// ---------------------------------------------------------------------------

/// Parity `hkdfExtract(SHA256, ...)` — HKDF-Extract (RFC 5869 §2.2):
/// `PRK = HMAC-SHA-256(key=salt, msg=IKM)`.
fn hkdf_extract(salt: &[u8], ikm: &[u8], out: &mut [u8; SHA256_HASH_SIZE]) -> bool {
    // HMAC принимает ЛЮБУЮ длину ключа — `Err` недостижим (прецедент
    // 4c(ii): смаплен в `false`). Вызов полностью-квалифицирован:
    // `Mac` и `KeyInit` оба дают `new_from_slice` (иначе E0034).
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(salt) else {
        return false;
    };
    mac.update(ikm);
    out.copy_from_slice(&mac.finalize().into_bytes());
    true
}

/// Parity `hkdfExpand(SHA256, ...)` — HKDF-Expand (RFC 5869 §2.3):
/// `T(i) = HMAC(PRK, T(i-1) || info || i)`, `T(0)` = пусто; выход —
/// префикс конкатенации длины `out.len()`. Ошибка RFC (L > 255·
/// HashLen) — `false`. Все вызовы крейта ≤ 32 байт (один блок);
/// итерации — полнота стандарта.
fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> bool {
    if out.len() > 255 * SHA256_HASH_SIZE {
        return false;
    }
    let mut okm = Vec::with_capacity(out.len());
    let mut prev: [u8; SHA256_HASH_SIZE] = [0; SHA256_HASH_SIZE];
    let mut prev_len = 0usize; // T(0) = пусто (RFC 5869 §2.3)
    let mut counter = 1u8;
    while okm.len() < out.len() {
        // ключ = PRK; новый Mac на итерацию (HMAC не переиспользуемый);
        // fully-qualified — см. `hkdf_extract` (E0034)
        let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(prk) else {
            return false;
        };
        mac.update(&prev[..prev_len]);
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize().into_bytes();
        prev.copy_from_slice(&block);
        prev_len = SHA256_HASH_SIZE;
        okm.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.copy_from_slice(&okm[..out.len()]);
    true
}

/// Parity `quic_hkdf_expand_label` (protocol.c:1067-1081): TLS 1.3
/// HKDF-=label-раскрытие (`hkdflabel = len16(out) || len8(label) ||
/// label || 0x00`).
fn quic_hkdf_expand_label(secret: &[u8], label: &[u8], out: &mut [u8]) -> bool {
    // parity :1072-1074: оба гейта как есть (лабораторный буфер 64 —
    // ограничение эталона; все метки крейта коротки).
    if label.len() > 255 {
        return false;
    }
    if 2 + 1 + label.len() + 1 > 64 {
        return false;
    }
    let mut hkdflabel = Vec::with_capacity(4 + label.len());
    hkdflabel.extend_from_slice(&(out.len() as u16).to_be_bytes());
    hkdflabel.push(label.len() as u8);
    hkdflabel.extend_from_slice(label);
    hkdflabel.push(0);
    hkdf_expand(secret, &hkdflabel, out)
}

// ---------------------------------------------------------------------------
// Initial secret — parity protocol.c:1083-1168.
// ---------------------------------------------------------------------------

/// Соль драфта-22 (parity `handshake_salt_draft_22` :1098-1101).
const SALT_DRAFT_22: [u8; 20] = [
    0x7F, 0xBC, 0xDB, 0x0E, 0x7C, 0x66, 0xBB, 0xE9, 0x19, 0x3A, 0x96, 0xCD, 0x21, 0x51, 0x9E, 0xBD,
    0x7A, 0x02, 0x64, 0x4A,
];
/// Соль драфта-23 (parity `handshake_salt_draft_23` :1102-1105).
const SALT_DRAFT_23: [u8; 20] = [
    0xC3, 0xEE, 0xF7, 0x12, 0xC7, 0x2E, 0xBB, 0x5A, 0x11, 0xA7, 0xD2, 0x43, 0x2B, 0xB4, 0x63, 0x65,
    0xBE, 0xF9, 0xF5, 0x02,
];
/// Соль драфта-29 (parity `handshake_salt_draft_29` :1106-1109).
const SALT_DRAFT_29: [u8; 20] = [
    0xAF, 0xBF, 0xEC, 0x28, 0x99, 0x93, 0xD2, 0x4C, 0x9E, 0x97, 0x86, 0xF1, 0x9C, 0x61, 0x11, 0xE0,
    0x43, 0x90, 0xA8, 0x99,
];
/// Соль v1 (parity `handshake_salt_v1` :1110-1113).
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17, 0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD,
    0xCC, 0xBB, 0x7F, 0x0A,
];
/// Соль GQUIC Q050 (parity `hanshake_salt_draft_q50` :1114-1117).
const SALT_Q50: [u8; 20] = [
    0x50, 0x45, 0x74, 0xEF, 0xD0, 0x66, 0xFE, 0x2F, 0x9D, 0x94, 0x5C, 0xFC, 0xDB, 0xD3, 0xA7, 0xF0,
    0xD3, 0xB5, 0x6B, 0x45,
];
/// Соль GQUIC T050 (parity `hanshake_salt_draft_t50` :1118-1121).
const SALT_T50: [u8; 20] = [
    0x7F, 0xF5, 0x79, 0xE5, 0xAC, 0xD0, 0x72, 0x91, 0x55, 0x80, 0x30, 0x4C, 0x43, 0xA2, 0x36, 0x7C,
    0x60, 0x48, 0x83, 0x10,
];
/// Соль GQUIC T051 (parity `hanshake_salt_draft_t51` :1122-1125).
const SALT_T51: [u8; 20] = [
    0x7A, 0x4E, 0xDE, 0xF4, 0xE7, 0xCC, 0xEE, 0x5F, 0xA4, 0x50, 0x6C, 0x19, 0x12, 0x4F, 0xC8, 0xCC,
    0xDA, 0x6E, 0x03, 0x3D,
];
/// Соль v2 (parity `handshake_salt_v2` :1126-1129).
const SALT_V2: [u8; 20] = [
    0x0D, 0xED, 0xE3, 0xDE, 0xF7, 0x00, 0xA6, 0xDB, 0x81, 0x93, 0x81, 0xBE, 0x6E, 0x26, 0x9D, 0xCB,
    0xF9, 0xBD, 0x2E, 0xD9,
];

/// Parity `quic_derive_initial_secret` (protocol.c:1083-1168):
/// `initial_secret = HKDF-Expand-Label(HKDF-Extract(salt(version),
/// DCID), "tls13 client in", "", 32)` (драфт-ietf-quic-tls-29 §5.2).
/// Дивергенция: аут-параметр → `Option<[u8; 32]>`; NULL-гейт :1164
/// схлопнут (вызывающие всегда передают буфер).
fn quic_derive_initial_secret(cid: &QuicCid, version: u32) -> Option<[u8; SHA256_HASH_SIZE]> {
    let draft = quic_draft_version(version);
    // parity :1136-1159: выбор соли — точный порядок ветвлений.
    let salt: &[u8] = if version == 0x5130_3530 {
        &SALT_Q50
    } else if version == 0x5430_3530 {
        &SALT_T50
    } else if version == 0x5430_3531 {
        &SALT_T51
    } else if is_quic_draft_max(draft, 22) {
        &SALT_DRAFT_22
    } else if is_quic_draft_max(draft, 28) {
        &SALT_DRAFT_23
    } else if is_quic_draft_max(draft, 32) {
        &SALT_DRAFT_29
    } else if is_quic_draft_max(draft, 34) {
        &SALT_V1
    } else {
        &SALT_V2
    };
    let mut secret = [0u8; SHA256_HASH_SIZE];
    if !hkdf_extract(salt, &cid.cid[..usize::from(cid.len)], &mut secret) {
        return None;
    }
    let mut client_initial_secret = [0u8; SHA256_HASH_SIZE];
    if !quic_hkdf_expand_label(&secret, b"tls13 client in", &mut client_initial_secret) {
        return None;
    }
    Some(client_initial_secret)
}

// ---------------------------------------------------------------------------
// Long header — parity protocol.c:1169-1184.
// ---------------------------------------------------------------------------

/// Parity `QUICIsLongHeader` (protocol.c:1169-1172): минимум 9 байт
/// + старший бит первого байта.
#[inline]
pub fn quic_is_long_header(data: &[u8]) -> bool {
    data.len() >= 9 && (data[0] & 0x80) != 0
}

/// Parity `QUICExtractVersion` (protocol.c:1173-1177): поле версии
/// длинного заголовка (0 — короткий/невалидный).
#[inline]
pub fn quic_extract_version(data: &[u8]) -> u32 {
    if quic_is_long_header(data) {
        u32::from_be_bytes([data[1], data[2], data[3], data[4]])
    } else {
        0
    }
}

/// Parity `QUICExtractDCID` (protocol.c:1178-1184): DCID из
/// длинного заголовка. Дивергенция 1: `Option<QuicCid>`; дивергенция
/// 5: нулевой хвост.
pub fn quic_extract_dcid(data: &[u8]) -> Option<QuicCid> {
    if !quic_is_long_header(data) {
        return None;
    }
    // гейт :1180 — как есть (строгость `(6+len) > len` эталона)
    let l = usize::from(data[5]);
    if l == 0 || l > QUIC_MAX_CID_LEN || (6 + l) > data.len() {
        return None;
    }
    let mut cid = [0u8; QUIC_MAX_CID_LEN];
    cid[..l].copy_from_slice(&data[6..6 + l]);
    Some(QuicCid { len: data[5], cid })
}

// ---------------------------------------------------------------------------
// QUICDecryptInitial — parity protocol.c:1185-1252.
// ---------------------------------------------------------------------------

/// Parity `QUICDecryptInitial` (protocol.c:1185-1252): расшифровка
/// тела QUIC Initial-пакета (клиентского). `clean` — буфер открытого
/// текста (вместимость = `clean.len()`); возврат — длина открытого
/// текста (`Some`) или `None` (любой провал гейтов/тега).
///
/// Дивергенция 6: AEAD-верификация тега (эталон — отдельный
/// `memcmp`); XOR `pkn` в IV (:1233) — поведение эталона как есть.
pub fn quic_decrypt_initial(data: &[u8], clean: &mut [u8]) -> Option<usize> {
    let ver = quic_extract_version(data);
    if ver == 0 {
        return None;
    }
    let dcid = quic_extract_dcid(data)?;
    let client_initial_secret = quic_derive_initial_secret(&dcid, ver)?;

    let mut aeskey = [0u8; 16];
    let mut aesiv = [0u8; 12];
    let mut aeshp = [0u8; 16];
    let v1_label = !is_quic_v2(ver);
    // parity :1198-1203: три раскрытия метки (ключ/IV/HP).
    if !quic_hkdf_expand_label(
        &client_initial_secret,
        if v1_label {
            b"tls13 quic key"
        } else {
            b"tls13 quicv2 key"
        },
        &mut aeskey,
    ) || !quic_hkdf_expand_label(
        &client_initial_secret,
        if v1_label {
            b"tls13 quic iv"
        } else {
            b"tls13 quicv2 iv"
        },
        &mut aesiv,
    ) || !quic_hkdf_expand_label(
        &client_initial_secret,
        if v1_label {
            b"tls13 quic hp"
        } else {
            b"tls13 quicv2 hp"
        },
        &mut aeshp,
    ) {
        return None;
    }

    // -- обход раскладки пакета (parity :1205-1216) ----------------------
    // data[5] достаточен: ver != 0 ⇒ длинный заголовок ⇒ len >= 9.
    let mut pn_offset = 1 + 4 + 1 + usize::from(data[5]);
    if pn_offset >= data.len() {
        return None;
    }
    // SCID length
    pn_offset += 1 + usize::from(data[pn_offset]);
    if pn_offset >= data.len() || pn_offset + tvb_get_size(data[pn_offset]) >= data.len() {
        return None;
    }
    // token length
    let (token_len, n) = tvb_get_varint(&data[pn_offset..])?;
    pn_offset += n;
    pn_offset += usize::try_from(token_len).ok()?;
    if pn_offset >= data.len() || pn_offset + tvb_get_size(data[pn_offset]) >= data.len() {
        return None;
    }
    let (payload_len, n) = tvb_get_varint(&data[pn_offset..])?;
    pn_offset += n;
    if payload_len < 20 || pn_offset + payload_len as usize > data.len() {
        return None;
    }

    // -- HP-маска (parity :1218-1231) ------------------------------------
    // Дивергенция 8: достаточность чита `pn_offset + 20 <= len` — из
    // гейта :1216 (`payload_len >= 20`).
    let Ok(hp) = Aes128::new_from_slice(&aeshp) else {
        return None; // недостижимо: срез ровно 16 байт
    };
    let sample_start = pn_offset + 4;
    // прецедент is_mtproto (protocol.rs:1181-1187): [u8; 16] → Block
    let sample: [u8; 16] = data[sample_start..sample_start + 16].try_into().ok()?;
    let mut block: Block<Aes128> = sample.into();
    hp.encrypt_block(&mut block);
    let mask = [block[0] & 0x0F, block[1], block[2], block[3], block[4]];

    let packet0 = data[0] ^ (mask[0] & 0x0F);
    // pkn_len: 1..=4 (parity :1226); usize — индексная арифметика ниже
    let pkn_len = usize::from((packet0 & 0x03) + 1);
    let mut pkn: u32 = 0;
    for i in 0..pkn_len {
        pkn |= u32::from(data[pn_offset + i] ^ mask[1 + i]) << (8 * (pkn_len - 1 - i));
    }

    // parity :1233: XOR pkn в младшие 8 байт IV (BE u64) — поведение
    // эталона (дивергенция 6).
    let iv_tail = u64::from_be_bytes(aesiv[4..12].try_into().unwrap());
    aesiv[4..12].copy_from_slice(&(iv_tail ^ u64::from(pkn)).to_be_bytes());

    // parity :1235-1237: под вычитанием защищён гейт :1216
    // (`payload_len >= 20`, `pkn_len <= 4`).
    let cryptlen = payload_len as usize - pkn_len - 16;
    if cryptlen > clean.len() {
        return None;
    }

    // -- заголовок для AAD (parity :1240-1245) ---------------------------
    let header_len = pn_offset + pkn_len;
    if header_len > 2048 {
        return None; // «вероятно, заголовок не будет таким большим» (:1242)
    }
    let mut header = data[..header_len].to_vec();
    header[0] = packet0;
    for i in 0..pkn_len {
        header[header_len - 1 - i] = (pkn >> (8 * i)) as u8;
    }

    // -- GCM-расшифровка (parity :1247-1251) -----------------------------
    // Дивергенция 6: `decrypt_in_place` верифицирует тег (успех ⟺
    // тег совпал — эквивалентно `memcmp` эталона с хвостовым тегом).
    // Границы: `pn_offset + payload_len <= len` (гейт :1216) и
    // `payload_len = pkn_len + cryptlen + 16` ⇒ срез ct||tag в
    // границах.
    let decrypt_start = pn_offset + pkn_len;
    let Ok(cipher) = Aes128Gcm::new_from_slice(&aeskey) else {
        return None; // недостижимо: срез ровно 16 байт
    };
    let mut buf = data[decrypt_start..decrypt_start + cryptlen + 16].to_vec();
    cipher
        .decrypt_in_place(&aesiv.into(), &header, &mut buf)
        .ok()?;
    clean[..cryptlen].copy_from_slice(&buf[..cryptlen]);
    Some(cryptlen)
}

// ---------------------------------------------------------------------------
// IsQUICCryptoHello — parity protocol.c:1005-1019.
// ---------------------------------------------------------------------------

/// Parity `IsQUICCryptoHello` (protocol.c:1005-1019): поиск TLS
/// ClientHello внутри одного CRYPTO-фрагамента. Возврат —
/// `(hello_offset, hello_len)` (паритет аут-параметров).
///
/// Дивергенция 2: `tvb_get_varint` тотальна; гейты :1010/:1013 —
/// строгость как в эталоне. `IsTLSHandshakeClientHello(..., true)` —
/// частичный допуск (журнал UDP-1(a), п.8).
pub fn is_quic_crypto_hello(data: &[u8]) -> Option<(usize, usize)> {
    if data.len() < 3 || data[0] != 6 {
        return None;
    }
    let mut offset = 1usize;
    if offset + tvb_get_size(data[offset]) >= data.len() {
        return None;
    }
    let (coff, n) = tvb_get_varint(&data[offset..])?;
    offset += n;
    // offset должен быть 0 для полного сегмента (не чанка)
    if coff != 0 || offset + tvb_get_size(data[offset]) >= data.len() {
        return None;
    }
    let (clen, n) = tvb_get_varint(&data[offset..])?;
    offset += n;
    let clen = usize::try_from(clen).ok()?;
    if offset + clen > data.len() {
        return None;
    }
    if !is_tls_handshake_client_hello(&data[offset..offset + clen], true) {
        return None;
    }
    Some((offset, clen))
}

// ---------------------------------------------------------------------------
// QUICDefragCrypto — parity protocol.c:1254-1365.
// ---------------------------------------------------------------------------

/// Parity `MAX_DEFRAG_PIECES` (protocol.c:1258).
const MAX_DEFRAG_PIECES: usize = 128;

/// Parity `range64` (protocol.c:1254-1257).
#[derive(Clone, Copy, Debug)]
struct Range64 {
    offset: u64,
    len: u64,
}

/// Parity `QUICDefragCrypto` (protocol.c:1270-1365): сборка CRYPTO-
/// фрагментов в единый буфер. `defrag` — выходной буфер
/// (вместимость = `defrag.len()`; раскладка выхода: `[6][0][len64 BE
/// | 0xC0][данные]`); возврат — `(длина, bFull)` либо `None`.
///
/// `bFull` (паритет :1361): одно покрытие, начинающееся с нуля.
/// Дивергенция 7: `Vec` вместо стекового массива; стабильная
/// сортировка.
pub fn quic_defrag_crypto(defrag: &mut [u8], clean: &[u8]) -> Option<(usize, bool)> {
    // parity :1276: гейт вместимости
    if defrag.len() < 10 {
        return None;
    }
    let defrag_data_len = defrag.len() - 10;
    let mut ranges: Vec<Range64> = Vec::new();
    let mut pos = 0usize;
    let mut found = false;
    let mut zeropos: u64 = 0;
    let mut szmax: u64 = 0;
    {
        // parity :1277: `defrag_data = defrag + 10`
        let defrag_data = &mut defrag[10..];
        while pos < clean.len() {
            // parity :1288-1289: frame type
            let ft = clean[pos];
            pos += 1;
            if ft > 1 {
                // 00 — padding, 01 — ping
                // parity :1292: форматы прочих фреймов неизвестны
                if ft != 6 {
                    return None;
                }
                if pos >= clean.len() {
                    return None;
                }
                // parity :1295: гейт ДО дедупа (порядок эталона)
                if ranges.len() >= MAX_DEFRAG_PIECES {
                    return None;
                }
                // parity :1297: строгость `>=` — как в эталоне
                if pos + tvb_get_size(clean[pos]) >= clean.len() {
                    return None;
                }
                let (offset, n) = tvb_get_varint(&clean[pos..])?;
                pos += n;
                // parity :1300: строгость `>` — как в эталоне
                if pos + tvb_get_size(clean[pos]) > clean.len() {
                    return None;
                }
                let (sz, n) = tvb_get_varint(&clean[pos..])?;
                pos += n;
                if pos + sz as usize > clean.len() {
                    return None;
                }
                // parity :1304: переполнение буфера сборки
                if offset + sz > defrag_data_len as u64 {
                    return None;
                }
                // parity :1306-1309: ранний дедуп точных дубликатов
                if ranges.iter().any(|r| r.offset == offset && r.len == sz) {
                    pos += sz as usize;
                    continue;
                }
                // parity :1311-1313: зануление гэпа (полнота покрытия)
                if zeropos < offset {
                    defrag_data[zeropos as usize..offset as usize].fill(0);
                }
                if offset + sz > zeropos {
                    zeropos = offset + sz;
                }
                found = true;
                if offset + sz > szmax {
                    szmax = offset + sz;
                }
                let start = offset as usize;
                defrag_data[start..start + sz as usize]
                    .copy_from_slice(&clean[pos..pos + sz as usize]);
                ranges.push(Range64 { offset, len: sz });
                pos += sz as usize;
            }
        }
    }
    if !found {
        return None;
    }
    // parity :1329-1348: сортировка + мердж покрытий
    ranges.sort_by_key(|r| r.offset);
    let mut j = 0usize;
    for i in 1..ranges.len() {
        let current_end = ranges[j].offset + ranges[j].len;
        let next_start = ranges[i].offset;
        let next_end = ranges[i].offset + ranges[i].len;
        if next_start <= current_end {
            ranges[j].len = next_end.max(current_end) - ranges[j].offset;
        } else {
            j += 1;
            ranges[j] = ranges[i];
        }
    }
    let range = j + 1;
    // parity :1353-1359: заголовок выхода — тип 6 + offset 0 + len64
    // BE с маркером 64-битного значения
    defrag[0] = 6;
    defrag[1] = 0;
    defrag[2..10].copy_from_slice(&szmax.to_be_bytes());
    defrag[2] |= 0xC0;
    // parity :1361: полное покрытие — одно значение с нуля
    Some((szmax as usize + 10, range == 1 && ranges[0].offset == 0))
}

// ---------------------------------------------------------------------------
// Тесты
// ---------------------------------------------------------------------------

// UDP-1(d): `pub(crate)` — тесты UDP-лэйн-оркестрации (desync.rs)
// используют билдер `build_initial` (тестовая инверсия
// `quic_decrypt_initial`).
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, Payload};

    // -- helpers ------------------------------------------------------------

    /// Минимальный валидный TLS ClientHello-хендшейк (гейты
    /// `is_tls_handshake_hello`: type=1, len24, version 0x03 0x03,
    /// частичный допуск — достаточны первые 6 байт + длина).
    fn tls_ch_like() -> Vec<u8> {
        let mut hs = vec![0x01];
        hs.extend_from_slice(&[0x00, 0x00, 0x00]);
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0xAA; 16]);
        hs
    }

    /// Varint-энкодер для билдера (тестовая инверсия `tvb_get_varint`:
    /// минимальная форма по старшим битам). UDP-1(d): `pub(crate)` —
    /// CRYPTO-фрейм-билдеры тестов desync.rs.
    pub(crate) fn varint_encode(v: u64) -> Vec<u8> {
        if v < 0x40 {
            vec![v as u8]
        } else if v < 0x4000 {
            ((0x4000 | v) as u16).to_be_bytes().to_vec()
        } else if v < 0x4000_0000 {
            (0x8000_0000 | v as u32).to_be_bytes().to_vec()
        } else {
            (0xC000_0000_0000_0000 | v).to_be_bytes().to_vec()
        }
    }

    /// Билдер QUIC Initial-пакета ПО АЛГОРИТМУ ЭТАЛОНА (дивергенция 6:
    /// nonce = IV XOR pkn — поведение `QUICDecryptInitial` :1233; при
    /// pkn=0 совпадает со стандартным RFC 9001).
    ///
    /// Header protection — обратный ход эталона (:1218-1231): sample =
    /// packet[pn_offset+4..+20]; так как `pkn_len <= 4`, область sample
    /// начинается ПОСЛЕ pn-поля и содержит ТОЛЬКО шифротекст — маска
    /// вычислима до маскировки (самосогласованность с
    /// `quic_decrypt_initial`). Маскировка байта 0 и pn-поля — ПОСЛЕ
    /// вычисления маски. Пакеты `payload_len < 20` не моделируются:
    /// гейт :1216 отвергает их ДО чтения sample (см.
    /// `quic_decrypt_initial_rejects`). UDP-1(d): `pub(crate)` —
    /// тесты UDP-лэйн-оркестрации (desync.rs).
    pub(crate) fn build_initial(
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        token: &[u8],
        plaintext: &[u8],
        pkn: u32,
        pkn_len: usize,
    ) -> Vec<u8> {
        assert!((1..=4).contains(&pkn_len));
        // ключи — теми же примитивами (самосогласованность)
        let cid = QuicCid {
            len: dcid.len() as u8,
            cid: {
                let mut c = [0u8; QUIC_MAX_CID_LEN];
                c[..dcid.len()].copy_from_slice(dcid);
                c
            },
        };
        let secret = quic_derive_initial_secret(&cid, version).unwrap();
        let v1_label = !is_quic_v2(version);
        let mut aeskey = [0u8; 16];
        let mut aesiv = [0u8; 12];
        let mut aeshp = [0u8; 16];
        assert!(quic_hkdf_expand_label(
            &secret,
            if v1_label {
                b"tls13 quic key"
            } else {
                b"tls13 quicv2 key"
            },
            &mut aeskey
        ));
        assert!(quic_hkdf_expand_label(
            &secret,
            if v1_label {
                b"tls13 quic iv"
            } else {
                b"tls13 quicv2 iv"
            },
            &mut aesiv
        ));
        assert!(quic_hkdf_expand_label(
            &secret,
            if v1_label {
                b"tls13 quic hp"
            } else {
                b"tls13 quicv2 hp"
            },
            &mut aeshp
        ));
        // раскладка: заголовок + pn + (ct || tag)
        let payload_len = pkn_len + plaintext.len() + 16;
        assert!(
            payload_len >= 20,
            "пакеты payload_len < 20 отвергаются гейтом :1216 до чтения sample"
        );
        let token_v = varint_encode(token.len() as u64);
        let payload_v = varint_encode(payload_len as u64);
        let pn_offset =
            1 + 4 + 1 + dcid.len() + 1 + scid.len() + token_v.len() + token.len() + payload_v.len();
        // AAD-заголовок в восстановленной форме (:1243-1245):
        // header[0] = packet0 (до маскировки), pn-поле = pkn BE.
        let packet0 = 0xC0 | (pkn_len - 1) as u8;
        let mut header = Vec::with_capacity(pn_offset + pkn_len);
        header.push(packet0);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(scid.len() as u8);
        header.extend_from_slice(scid);
        header.extend_from_slice(&token_v);
        header.extend_from_slice(token);
        header.extend_from_slice(&payload_v);
        for i in 0..pkn_len {
            header.push((pkn >> (8 * (pkn_len - 1 - i))) as u8);
        }
        assert_eq!(header.len(), pn_offset + pkn_len);
        // GCM: nonce = IV XOR pkn (алгоритм эталона; pkn=0 ⇒ стандарт);
        // AAD = весь восстановленный заголовок, шифруется только
        // plaintext, тег — в хвосте sealed.
        let iv_tail = u64::from_be_bytes(aesiv[4..12].try_into().unwrap());
        let mut nonce = aesiv;
        nonce[4..12].copy_from_slice(&(iv_tail ^ u64::from(pkn)).to_be_bytes());
        let cipher = Aes128Gcm::new_from_slice(&aeskey).unwrap();
        let sealed = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .unwrap();
        // сборка: заголовок (с открытым pn-полем) + ct || tag
        let mut pkt = header;
        pkt.extend_from_slice(&sealed);
        assert_eq!(pkt.len(), pn_offset + payload_len);
        // HP-маска: sample = pkt[pn_offset+4..pn_offset+20] — только
        // шифротекст (pkn_len <= 4 ⇒ область после pn-поля).
        let sample_start = pn_offset + 4;
        let hp = Aes128::new_from_slice(&aeshp).unwrap();
        let sample: [u8; 16] = pkt[sample_start..sample_start + 16].try_into().unwrap();
        let mut block: Block<Aes128> = sample.into();
        hp.encrypt_block(&mut block);
        pkt[0] ^= block[0] & 0x0F;
        for i in 0..pkn_len {
            pkt[pn_offset + i] ^= block[1 + i];
        }
        pkt
    }

    // -- тесты ---------------------------------------------------------------

    #[test]
    fn tvb_varint_table() {
        // 1 байт
        assert_eq!(tvb_get_varint(&[0x3F]).unwrap(), (0x3F, 1));
        assert_eq!(tvb_get_varint(&[0x00]).unwrap(), (0, 1));
        // 2 байта
        assert_eq!(tvb_get_varint(&[0x40, 0x01]).unwrap(), (0x0001, 2));
        assert_eq!(
            tvb_get_varint(&[0x7F, 0xFF]).unwrap(),
            (0x3FFF, 2) // маскировка 14 бит
        );
        // 4 байта
        assert_eq!(tvb_get_varint(&[0x80, 0x00, 0x00, 0x01]).unwrap(), (1, 4));
        // 8 байт
        assert_eq!(
            tvb_get_varint(&[0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05]).unwrap(),
            (5, 8)
        );
        // короткіе срезы — тотальность (дивергенция 2)
        assert!(tvb_get_varint(&[]).is_none());
        assert!(tvb_get_varint(&[0x40]).is_none());
        assert!(tvb_get_varint(&[0x80, 0x00]).is_none());
        // размеры
        assert_eq!(tvb_get_size(0x00), 1);
        assert_eq!(tvb_get_size(0x40), 2);
        assert_eq!(tvb_get_size(0x80), 4);
        assert_eq!(tvb_get_size(0xC0), 8);
    }

    #[test]
    fn quic_draft_version_table() {
        assert_eq!(quic_draft_version(0x0000_0001), 34); // v1
        assert_eq!(quic_draft_version(0x709A_50C4), 100); // v2
        assert_eq!(quic_draft_version(0x6B33_43CF), 100); // v2
        assert_eq!(quic_draft_version(0xFF00_0013), 0x13); // драфт ff0000xx
        assert_eq!(quic_draft_version(0xface_b001), 22);
        assert_eq!(quic_draft_version(0xface_b002), 27);
        assert_eq!(quic_draft_version(0xface_b00e), 27);
        assert_eq!(quic_draft_version(0x5130_3530), 27); // GQUIC Q050
        assert_eq!(quic_draft_version(0x5430_3530), 27); // GQUIC T050
        assert_eq!(quic_draft_version(0x5430_3531), 27); // GQUIC T051
        assert_eq!(quic_draft_version(0x0A0A_0A0A), 29); // 0x?a?a?a?a
        assert_eq!(quic_draft_version(0xFAFA_FAFA), 29); // старший ниббл произволен
        assert_eq!(quic_draft_version(0x6A33_43CF), 0); // неизвестная
    }

    #[test]
    fn hkdf_rfc5869_a1_vector() {
        // RFC 5869 A.1 (HMAC-SHA256)
        let ikm = [0x0Bu8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
        ];
        let info = [0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9];
        // Extract → PRK
        let mut prk = [0u8; SHA256_HASH_SIZE];
        assert!(hkdf_extract(&salt, &ikm, &mut prk));
        assert_eq!(
            prk,
            [
                0x07, 0x77, 0x09, 0x36, 0x2C, 0x2E, 0x32, 0xDF, 0x0D, 0xDC, 0x3F, 0x0D, 0xC4, 0x7B,
                0xBA, 0x63, 0x90, 0xB6, 0xC7, 0x3B, 0xB5, 0x0F, 0x9C, 0x31, 0x22, 0xEC, 0x84, 0x4A,
                0xD7, 0xC2, 0xB3, 0xE5,
            ]
        );
        // Expand → OKM (42 байта — две итерации)
        let mut okm = [0u8; 42];
        assert!(hkdf_expand(&prk, &info, &mut okm));
        assert_eq!(
            okm,
            [
                0x3C, 0xB2, 0x5F, 0x25, 0xFA, 0xAC, 0xD5, 0x7A, 0x90, 0x43, 0x4F, 0x64, 0xD0, 0x36,
                0x2F, 0x2A, 0x2D, 0x2D, 0x0A, 0x90, 0xCF, 0x1A, 0x5A, 0x4C, 0x5D, 0xB0, 0x2D, 0x56,
                0xEC, 0xC4, 0xC5, 0xBF, 0x34, 0x00, 0x72, 0x08, 0xD5, 0xB8, 0x87, 0x18, 0x58, 0x65,
            ]
        );
    }

    #[test]
    fn quic_long_header_and_dcid() {
        // короткий заголовок / короткий срез
        assert!(!quic_is_long_header(&[0x00; 9]));
        assert!(!quic_is_long_header(&[0x80; 8]));
        assert!(quic_is_long_header(&[0x80; 9]));
        // версия (длинный заголовок требует len >= 9)
        let mut d = vec![0xC0];
        d.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        d.extend_from_slice(&[0u8; 4]);
        assert_eq!(quic_extract_version(&d), 1);
        // DCID
        let mut d = vec![0xC0, 0, 0, 0, 1, 8];
        d.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let cid = quic_extract_dcid(&d).unwrap();
        assert_eq!(cid.len, 8);
        assert_eq!(&cid.cid[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        // нулевая длина / переполнение (len >= 9 — решают гейты data[5])
        let mut d = vec![0xC0, 0, 0, 0, 1, 0];
        d.extend_from_slice(&[0u8; 4]);
        assert!(quic_extract_dcid(&d).is_none());
        let mut d = vec![0xC0, 0, 0, 0, 1, 21];
        d.extend_from_slice(&[0u8; 4]);
        assert!(quic_extract_dcid(&d).is_none());
        // короткий срез (len < 9 — гейт длинного заголовка)
        let d = vec![0xC0, 0, 0, 0, 1, 8];
        assert!(quic_extract_dcid(&d).is_none());
    }

    #[test]
    fn quic_derive_initial_secret_salt_selection() {
        let cid = QuicCid {
            len: 8,
            cid: {
                let mut c = [0u8; QUIC_MAX_CID_LEN];
                c[..8].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4]);
                c
            },
        };
        // v1 — ручное вычисление по соли v1
        let mut secret = [0u8; SHA256_HASH_SIZE];
        assert!(hkdf_extract(&SALT_V1, &cid.cid[..8], &mut secret));
        let mut expect = [0u8; SHA256_HASH_SIZE];
        assert!(quic_hkdf_expand_label(
            &secret,
            b"tls13 client in",
            &mut expect
        ));
        assert_eq!(
            quic_derive_initial_secret(&cid, 0x0000_0001).unwrap(),
            expect
        );
        // GQUIC Q050 — отдельная соль
        let q = quic_derive_initial_secret(&cid, 0x5130_3530).unwrap();
        assert_ne!(q, expect);
        // v2 — отдельная соль
        let v2 = quic_derive_initial_secret(&cid, 0x709A_50C4).unwrap();
        assert_ne!(v2, expect);
        // драфт-22 (mvfst faceb001)
        let d22 = quic_derive_initial_secret(&cid, 0xface_b001).unwrap();
        assert_ne!(d22, expect);
        // драфт-29 (0x?a?a?a?a)
        let d29 = quic_derive_initial_secret(&cid, 0x0A0A_0A0A).unwrap();
        assert_ne!(d29, expect);
    }

    #[test]
    fn is_quic_crypto_hello_basic() {
        // [6][coff=0 (1 байт)][clen][TLS CH]
        let ch = tls_ch_like();
        let mut data = vec![6];
        data.push(0x00); // coff = 0
        data.extend_from_slice(&varint_encode(ch.len() as u64));
        data.extend_from_slice(&ch);
        let (off, len) = is_quic_crypto_hello(&data).unwrap();
        assert_eq!(off, 1 + 1 + varint_encode(ch.len() as u64).len());
        assert_eq!(len, ch.len());
        // ненулевой coff (чанк) → None
        let mut data2 = vec![6, 0x01];
        data2.extend_from_slice(&varint_encode(ch.len() as u64));
        data2.extend_from_slice(&ch);
        assert!(is_quic_crypto_hello(&data2).is_none());
        // не тип 6
        assert!(is_quic_crypto_hello(&[0x00, 0x00, 0x00]).is_none());
        // короткий срез
        assert!(is_quic_crypto_hello(&[6, 0x00]).is_none());
        // невалидный TLS CH
        let mut data3 = vec![6, 0x00];
        data3.extend_from_slice(&varint_encode(4));
        data3.extend_from_slice(&[1, 2, 3, 4]);
        assert!(is_quic_crypto_hello(&data3).is_none());
    }

    #[test]
    fn quic_defrag_single_full_chunk() {
        // один CRYPTO-фрагмент с offset=0, размер = данные
        let payload = b"hello-quic-crypto-frame-data";
        let mut clean = vec![6];
        clean.extend_from_slice(&varint_encode(0)); // offset
        clean.extend_from_slice(&varint_encode(payload.len() as u64));
        clean.extend_from_slice(payload);
        let mut defrag = vec![0u8; 16384];
        let (len, full) = quic_defrag_crypto(&mut defrag, &clean).unwrap();
        assert!(full);
        assert_eq!(len, payload.len() + 10);
        assert_eq!(defrag[0], 6);
        assert_eq!(defrag[1], 0);
        // заголовок длины: BE u64, маркер 0xC0 — СТАРШИЕ 2 бита старшего
        // байта (префикс 8-байтового варинта)
        assert_eq!(defrag[2] & 0xC0, 0xC0);
        let sz = u64::from_be_bytes(defrag[2..10].try_into().unwrap()) & 0x3FFF_FFFF_FFFF_FFFF;
        assert_eq!(sz as usize, payload.len());
        assert_eq!(&defrag[10..len], payload.as_slice());
    }

    #[test]
    fn quic_defrag_merge_adjacent() {
        // два смежных фрагмента [0,4) + [4,8) → мердж → bFull
        let mut clean = vec![0x00, 0x01]; // padding + ping — пропуск
        clean.push(6);
        clean.extend_from_slice(&varint_encode(0));
        clean.extend_from_slice(&varint_encode(4));
        clean.extend_from_slice(b"AAAA");
        clean.push(6);
        clean.extend_from_slice(&varint_encode(4));
        clean.extend_from_slice(&varint_encode(4));
        clean.extend_from_slice(b"BBBB");
        let mut defrag = vec![0u8; 1024];
        let (len, full) = quic_defrag_crypto(&mut defrag, &clean).unwrap();
        assert!(full); // одно покрытие с нуля
        assert_eq!(len, 8 + 10);
        assert_eq!(&defrag[10..len], b"AAAABBBB");
    }

    #[test]
    fn quic_defrag_gap_zeroed() {
        // фрагменты [0,4) + [8,12) → гэп [4,8) занулён, bFull=false
        let mut clean = Vec::new();
        clean.push(6);
        clean.extend_from_slice(&varint_encode(0));
        clean.extend_from_slice(&varint_encode(4));
        clean.extend_from_slice(b"AAAA");
        clean.push(6);
        clean.extend_from_slice(&varint_encode(8));
        clean.extend_from_slice(&varint_encode(4));
        clean.extend_from_slice(b"BBBB");
        let mut defrag = vec![0xFFu8; 1024];
        let (len, full) = quic_defrag_crypto(&mut defrag, &clean).unwrap();
        assert!(!full);
        assert_eq!(len, 12 + 10);
        assert_eq!(&defrag[10..14], b"AAAA");
        assert_eq!(&defrag[14..18], &[0, 0, 0, 0]); // гэп занулён
        assert_eq!(&defrag[18..22], b"BBBB");
    }

    #[test]
    fn quic_defrag_duplicates_removed() {
        // точный дубликат [0,4) дважды → один диапазон
        let mut clean = Vec::new();
        for _ in 0..2 {
            clean.push(6);
            clean.extend_from_slice(&varint_encode(0));
            clean.extend_from_slice(&varint_encode(4));
            clean.extend_from_slice(b"AAAA");
        }
        let mut defrag = vec![0u8; 1024];
        let (len, full) = quic_defrag_crypto(&mut defrag, &clean).unwrap();
        assert!(full);
        assert_eq!(len, 4 + 10);
        assert_eq!(&defrag[10..len], b"AAAA");
    }

    #[test]
    fn quic_defrag_overlap_merged() {
        // перекрывающиеся [0,6) + [4,10) → мердж [0,10)
        let mut clean = Vec::new();
        clean.push(6);
        clean.extend_from_slice(&varint_encode(0));
        clean.extend_from_slice(&varint_encode(6));
        clean.extend_from_slice(b"AAAABB");
        clean.push(6);
        clean.extend_from_slice(&varint_encode(4));
        clean.extend_from_slice(&varint_encode(6));
        clean.extend_from_slice(b"EEFFFF");
        let mut defrag = vec![0u8; 1024];
        let (len, full) = quic_defrag_crypto(&mut defrag, &clean).unwrap();
        assert!(full);
        assert_eq!(len, 10 + 10);
        // копирование в порядке появления: второй фрагмент перезатирает
        // позиции 4..10 ([0,6) «AAAABB» → [4,10) «EEFFFF»)
        assert_eq!(&defrag[10..len], b"AAAAEEFFFF");
    }

    #[test]
    fn quic_defrag_rejects() {
        // вместимость < 10
        let mut defrag = vec![0u8; 9];
        assert!(quic_defrag_crypto(&mut defrag, &[6, 0x00, 0x01, 0x41]).is_none());
        // формат фрейда != 6 (> 1)
        let mut defrag = vec![0u8; 1024];
        assert!(quic_defrag_crypto(&mut defrag, &[0x02, 0x00, 0x01, 0x41]).is_none());
        // переполнение буфера сборки
        let mut clean = vec![6];
        clean.extend_from_slice(&varint_encode(1000));
        clean.extend_from_slice(&varint_encode(100));
        clean.extend_from_slice(&[0u8; 100]);
        let mut defrag = vec![0u8; 100]; // capacity 90 < 1000+100
        assert!(quic_defrag_crypto(&mut defrag, &clean).is_none());
        // только padding/ping → не найдено
        let mut defrag = vec![0u8; 1024];
        assert!(quic_defrag_crypto(&mut defrag, &[0x00, 0x01, 0x00]).is_none());
        // > MAX_DEFRAG_PIECES
        let mut clean = Vec::new();
        for i in 0..129u64 {
            clean.push(6);
            clean.extend_from_slice(&varint_encode(i * 64));
            clean.extend_from_slice(&varint_encode(1));
            clean.push(0x41 + i as u8);
        }
        let mut defrag = vec![0u8; 16384];
        assert!(quic_defrag_crypto(&mut defrag, &clean).is_none());
    }

    #[test]
    fn quic_decrypt_initial_roundtrip_v1_pkn0() {
        // pkn=0: XOR-в-IV — no-op ⇒ пакет стандартно-совместим
        let plaintext = b"QUIC-initial-plaintext-payload-0000";
        let pkt = build_initial(0x0000_0001, &[1, 2, 3, 4], &[5, 6], &[], plaintext, 0, 1);
        let mut clean = vec![0u8; 16384];
        let n = quic_decrypt_initial(&pkt, &mut clean).unwrap();
        assert_eq!(&clean[..n], plaintext.as_slice());
    }

    #[test]
    fn quic_decrypt_initial_roundtrip_v1_pkn_nonzero() {
        let plaintext = b"second-initial-packet-data-here!!";
        let pkt = build_initial(
            0x0000_0001,
            &[0xAA; 8],
            &[0xBB],
            &[0x01, 0x02],
            plaintext,
            12345,
            2,
        );
        let mut clean = vec![0u8; 16384];
        let n = quic_decrypt_initial(&pkt, &mut clean).unwrap();
        assert_eq!(&clean[..n], plaintext.as_slice());
    }

    #[test]
    fn quic_decrypt_initial_roundtrip_v2() {
        let plaintext = b"quicv2-initial-data-payload";
        let pkt = build_initial(0x709A_50C4, &[9, 9, 9, 9], &[7], &[], plaintext, 3, 4);
        let mut clean = vec![0u8; 16384];
        let n = quic_decrypt_initial(&pkt, &mut clean).unwrap();
        assert_eq!(&clean[..n], plaintext.as_slice());
    }

    #[test]
    fn quic_decrypt_initial_roundtrip_crypto_hello() {
        // интеграция: открытый текст = CRYPTO-фрагмент с TLS CH →
        // расшифровка + is_quic_crypto_hello
        let ch = tls_ch_like();
        let mut frame = vec![6];
        frame.push(0x00);
        frame.extend_from_slice(&varint_encode(ch.len() as u64));
        frame.extend_from_slice(&ch);
        let pkt = build_initial(0x0000_0001, &[1, 2, 3, 4], &[5], &[], &frame, 0, 1);
        let mut clean = vec![0u8; 16384];
        let n = quic_decrypt_initial(&pkt, &mut clean).unwrap();
        let (off, len) = is_quic_crypto_hello(&clean[..n]).unwrap();
        assert_eq!(len, ch.len());
        assert_eq!(&clean[off..off + len], ch.as_slice());
    }

    #[test]
    fn quic_decrypt_initial_rejects() {
        let plaintext = b"reject-case-plaintext-data!!!";
        let pkt = build_initial(0x0000_0001, &[1, 2, 3, 4], &[5], &[], plaintext, 0, 1);
        // повреждённый тег (последний байт)
        let mut bad = pkt.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let mut clean = vec![0u8; 16384];
        assert!(quic_decrypt_initial(&bad, &mut clean).is_none());
        // невалидная версия (поле версии = 0)
        let mut nov = pkt.clone();
        nov[1] = 0;
        nov[2] = 0;
        nov[3] = 0;
        nov[4] = 0;
        // версия 0 → ver=0 → None (даже при валидном длинном заголовке)
        assert!(quic_decrypt_initial(&nov, &mut clean).is_none());
        // payload_len < 20 — сырой пакет (билдер такие не моделирует:
        // гейт :1216 отвергает их ДО чтения sample):
        // [0xC0][ver=1][dcid_len=4][dcid][scid_len=0][tok=0][len=0][...]
        let mut short = vec![0xC0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 0, 0x00, 0x00];
        short.extend_from_slice(&[0u8; 8]);
        assert!(quic_decrypt_initial(&short, &mut clean).is_none());
        // вместимость чистого буфера мала
        let mut tiny = vec![0u8; 4];
        assert!(quic_decrypt_initial(&pkt, &mut tiny).is_none());
    }
}
