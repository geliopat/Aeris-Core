//! QUIC Initial-пакет сниффинг (п.19, этап 7): best-effort извлечение SNI
//! из клиентских Initial-пакетов без ключей. RFC 9001 §5.2–5.4: Initial
//! всегда защищён AEAD_AES_128_GCM, `initial_secret = HMAC-Extract(
//! INITIAL_SALT, DCID)`, ключи пакета — HKDF-Expand-Label (RFC 8446 §7.1,
//! `uint16 length` BE). DCID лежит в самом пакете → расшифровка
//! статична (stateless). Server Initial требует корреляции DCID с
//! клиентским пакетом (stateful) — отложен до DPI этапа 9+.
//! Fail-closed: любое несогласованность структуры → типизированная ошибка,
//! паника на враждебном входе невозможна (только проверенные срезы).

use aws_lc_rs::{aead, cipher, hmac};

use crate::sniffer::{SniffError, parse_client_hello_sni};

/// RFC 9001 §5.2: Initial salt QUIC v1 (20 байт, верифицирован по
/// векторам A.1 — `initial_secret` из A.2 воспроизводится точно).
pub const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// QUIC v1 (RFC 9000 §16.1).
const VERSION_V1: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// Ошибка QUIC-сниффинга (типизированная, без эха полезной нагрузки).
#[derive(Debug, thiserror::Error)]
pub enum QuicSniffError {
    /// Long header испорчен (биты формы/типа, длина connection ID).
    #[error("quic sniff: malformed long header")]
    BadHeader,
    /// Пакет обрезан относительно заявленного поля Length.
    #[error("quic sniff: truncated packet")]
    Truncated,
    /// AEAD-верификация не прошла (портча/неверные ключи).
    #[error("quic sniff: payload authentication failed")]
    BadPayload,
    /// TLS-уровень повреждён (общий парсер сниффера).
    #[error("quic sniff: {0}")]
    Tls(#[from] SniffError),
}

/// Информация из расшифрованного клиентского Initial-пакета.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicInitialInfo {
    /// Packet number из восстановленного заголовка (RFC 9001 §5.4).
    pub packet_number: u64,
    /// SNI из ClientHello; `None` — нет расширения/ECH/не ClientHello.
    pub sni: Option<String>,
}

/// Ключи защиты Initial-пакета (RFC 9001 §5.2–5.3).
#[derive(Clone, Debug)]
pub(crate) struct InitialKeys {
    // Читается юнит-тестом A.1 (сверка векторов); будет нужен для
    // stateful-деривации server-ключей на этапе 9 (DPI).
    #[allow(dead_code)]
    pub initial_secret: Vec<u8>,
    #[allow(dead_code)]
    pub client_secret: Vec<u8>,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub hp: Vec<u8>,
}

/// HKDF-Expand-Label (RFC 8446 §7.1):
/// `info = u16BE(length) || len("tls13 "+label) || "tls13 "+label ||
/// len(context)=0 || 0x01`, `T(1) = HMAC-SHA256(prk, info)`, срез до
/// `length`. Формула верифицирована на векторах A.1/A.5.
fn expand_label(prk: &[u8], label: &[u8], length: usize) -> Vec<u8> {
    let mut full = Vec::with_capacity(6 + label.len());
    full.extend_from_slice(b"tls13 ");
    full.extend_from_slice(label);
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(0x00); // пустой context (TLS 1.3).
    info.push(0x01); // счётчик HKDF-Expand (RFC 5869 §2.3).
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let tag = hmac::sign(&key, &info);
    tag.as_ref()[..length].to_vec()
}

/// Вывод всех Initial-ключей из DCID (RFC 9001 §5.2).
pub(crate) fn derive_initial_keys(dcid: &[u8]) -> InitialKeys {
    let salt_key = hmac::Key::new(hmac::HMAC_SHA256, &INITIAL_SALT);
    let initial_secret = hmac::sign(&salt_key, dcid).as_ref().to_vec();
    let client_secret = expand_label(&initial_secret, b"client in", 32);
    InitialKeys {
        key: expand_label(&client_secret, b"quic key", 16),
        iv: expand_label(&client_secret, b"quic iv", 12),
        hp: expand_label(&client_secret, b"quic hp", 16),
        initial_secret,
        client_secret,
    }
}

/// QUIC-вариант переменной длины (RFC 9000 §16): префикс 2 бита → длина.
fn read_varint(buf: &[u8]) -> Result<(u64, usize), QuicSniffError> {
    let b = *buf.first().ok_or(QuicSniffError::Truncated)?;
    let n = 1usize << (b >> 6);
    if buf.len() < n {
        return Err(QuicSniffError::Truncated);
    }
    let mut v = (b & 0x3f) as u64;
    for &bi in &buf[1..n] {
        v = (v << 8) | bi as u64;
    }
    Ok((v, n))
}

/// Попытка расшифровать клиентский Initial-пакет и извлечь SNI.
/// Не-Initial пакеты → `Ok(None)` (смешанный трафик в DPI-конвейере);
/// структурная порча → `Err` (вызывающий сторона пропускает пакет).
pub fn sniff_quic_initial(packet: &[u8]) -> Result<Option<QuicInitialInfo>, QuicSniffError> {
    let first = *packet.first().ok_or(QuicSniffError::Truncated)?;
    // Long header (биты 7-6 = 11) и тип Initial (биты 5-4 = 00).
    if first & 0xc0 != 0xc0 || first & 0x30 != 0x00 {
        return Ok(None);
    }
    if packet.len() < 6 {
        return Err(QuicSniffError::Truncated);
    }
    if packet[1..5] != VERSION_V1 {
        return Ok(None); // другая версия — статичная расшифровка невозможна.
    }

    // Поля заголовка до PN не маскируются (RFC 9001 §17.2).
    let mut pos = 5;
    let dcid_len = packet[pos] as usize;
    if dcid_len > 20 {
        return Err(QuicSniffError::BadHeader);
    }
    pos += 1 + dcid_len;
    if pos >= packet.len() {
        return Err(QuicSniffError::Truncated);
    }
    let scid_len = packet[pos] as usize;
    if scid_len > 20 {
        return Err(QuicSniffError::BadHeader);
    }
    pos += 1 + scid_len;
    if pos >= packet.len() {
        return Err(QuicSniffError::Truncated);
    }
    let (_, n_tok) = read_varint(&packet[pos..])?;
    pos += n_tok;
    if pos >= packet.len() {
        return Err(QuicSniffError::Truncated);
    }
    let (payload_len, n_len) = read_varint(&packet[pos..])?;
    let pn_offset = pos + n_len;
    // Сэмпл HP: 16 байт после PN; payload минимум = тег(16) + 1 байт фрейма.
    if packet.len() < pn_offset + 20 || packet.len() < pn_offset + 4 + 17 {
        return Err(QuicSniffError::Truncated);
    }

    let dcid = &packet[6..6 + dcid_len];
    let keys = derive_initial_keys(dcid);

    // Header protection (RFC 9001 §5.4): mask = AES-ECB(hp, sample)[0..5].
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[pn_offset + 4..pn_offset + 20]);
    let hp_unbound = cipher::UnboundCipherKey::new(&cipher::AES_128, &keys.hp)
        .map_err(|_| QuicSniffError::BadHeader)?;
    let hp_enc = cipher::EncryptingKey::ecb(hp_unbound).map_err(|_| QuicSniffError::BadHeader)?;
    let _ = hp_enc
        .encrypt(&mut sample)
        .map_err(|_| QuicSniffError::BadHeader)?;
    let mask = &sample[..5];

    // Восстановление: byte0 → pn_len, затем PN-поле.
    let mut head = packet[..pn_offset + 4].to_vec();
    head[0] ^= mask[0] & 0x0f;
    let pn_len = ((head[0] & 0x03) + 1) as usize;
    for i in 0..pn_len {
        head[pn_offset + i] ^= mask[1 + i];
    }

    // Length-поле = PN + фреймы + тег (RFC 9001 §17.2).
    let payload_end = pn_offset + payload_len as usize;
    if payload_len < (pn_len + 16) as u64 || payload_end > packet.len() {
        return Err(QuicSniffError::Truncated);
    }
    let payload = &packet[pn_offset + pn_len..payload_end];
    let (ct, tag) = payload.split_at(payload.len() - 16);

    // Nonce = IV XOR packet number, справа выровнен (RFC 9001 §5.3).
    let pn_bytes = &head[pn_offset..pn_offset + pn_len];
    let mut nonce = keys.iv.clone();
    for (i, &b) in pn_bytes.iter().enumerate() {
        nonce[12 - pn_len + i] ^= b;
    }
    let nonce =
        aead::Nonce::try_assume_unique_for_key(&nonce).map_err(|_| QuicSniffError::BadPayload)?;

    // AEAD open: AAD = восстановленный заголовок (RFC 9001 §5.3).
    let unbound = aead::UnboundKey::new(&aead::AES_128_GCM, &keys.key)
        .map_err(|_| QuicSniffError::BadPayload)?;
    let opener = aead::LessSafeKey::new(unbound);
    let mut buf = ct.to_vec();
    // AAD = заголовок РОВНО до конца восстановленного PN (RFC 9001 §5.3):
    // интероп-гейт с реальным пакетом quinn поймал баг — при pn_len < 4
    // срез `..pn_offset + 4` включал лишние защищённые байты (в A.2
    // pn_len = 4 и дефект маскировался).
    let pt = opener
        .open_in_place_separate_tag(
            nonce,
            aead::Aad::from(&head[..pn_offset + pn_len]),
            tag,
            &mut buf,
        )
        .map_err(|_| QuicSniffError::BadPayload)?;

    let mut packet_number = 0u64;
    for &b in pn_bytes {
        packet_number = (packet_number << 8) | b as u64;
    }

    let sni = extract_sni_from_frames(pt)?;
    Ok(Some(QuicInitialInfo { packet_number, sni }))
}

/// Сборка подряд идущих CRYPTO-фреймов (RFC 9000 §19.6... §20: тип 0x06)
/// и парсинг ClientHello через общий сниффер TLS. PADDING/PING
/// пропускаются; на первой не-CRYPTO рамке останавливаемся (дальнейшие
/// фреймы в Initial после ClientHello не несут SNI).
fn extract_sni_from_frames(pt: &[u8]) -> Result<Option<String>, QuicSniffError> {
    let mut hs: Vec<u8> = Vec::new();
    let mut p = 0usize;
    while p < pt.len() {
        let ft = pt[p];
        p += 1;
        match ft {
            0x00 | 0x01 => continue, // PADDING / PING.
            0x06 => {
                let (off, n1) = read_varint(&pt[p..])?;
                p += n1;
                let (len, n2) = read_varint(&pt[p..])?;
                p += n2;
                let end = p + len as usize;
                if end > pt.len() {
                    break; // обрезанный фрейм — best effort.
                }
                if off as usize == hs.len() {
                    hs.extend_from_slice(&pt[p..end]);
                }
                p = end;
            }
            _ => break, // ACK и прочие фреймы — SNI дальше нет.
        }
    }
    if hs.len() < 4 || hs[0] != 0x01 {
        return Ok(None); // не ClientHello (например, ServerHello).
    }
    // Handshake: type(1) + length(3), тело — ClientHello без record-слоя.
    Ok(parse_client_hello_sni(&hs[4..])?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9001 Appendix A.2: защищённый клиентский Initial, 1200 байт.
    /// Извлечено программно из авторитетного текста
    /// rfc-editor.org/rfc/rfc9001.txt (строки 2420–2457).
    const A2_PACKET: &str = concat!(
        "c000000001088394c8f03e5157080000",
        "449e7b9aec34d1b1c98dd7689fb8ec11",
        "d242b123dc9bd8bab936b47d92ec356c",
        "0bab7df5976d27cd449f63300099f399",
        "1c260ec4c60d17b31f8429157bb35a12",
        "82a643a8d2262cad67500cadb8e7378c",
        "8eb7539ec4d4905fed1bee1fc8aafba1",
        "7c750e2c7ace01e6005f80fcb7df6212",
        "30c83711b39343fa028cea7f7fb5ff89",
        "eac2308249a02252155e2347b63d58c5",
        "457afd84d05dfffdb20392844ae81215",
        "4682e9cf012f9021a6f0be17ddd0c208",
        "4dce25ff9b06cde535d0f920a2db1bf3",
        "62c23e596d11a4f5a6cf3948838a3aec",
        "4e15daf8500a6ef69ec4e3feb6b1d98e",
        "610ac8b7ec3faf6ad760b7bad1db4ba3",
        "485e8a94dc250ae3fdb41ed15fb6a8e5",
        "eba0fc3dd60bc8e30c5c4287e53805db",
        "059ae0648db2f64264ed5e39be2e20d8",
        "2df566da8dd5998ccabdae053060ae6c",
        "7b4378e846d29f37ed7b4ea9ec5d82e7",
        "961b7f25a9323851f681d582363aa5f8",
        "9937f5a67258bf63ad6f1a0b1d96dbd4",
        "faddfcefc5266ba6611722395c906556",
        "be52afe3f565636ad1b17d508b73d874",
        "3eeb524be22b3dcbc2c7468d54119c74",
        "68449a13d8e3b95811a198f3491de3e7",
        "fe942b330407abf82a4ed7c1b311663a",
        "c69890f4157015853d91e923037c227a",
        "33cdd5ec281ca3f79c44546b9d90ca00",
        "f064c99e3dd97911d39fe9c5d0b23a22",
        "9a234cb36186c4819e8b9c5927726632",
        "291d6a418211cc2962e20fe47feb3edf",
        "330f2c603a9d48c0fcb5699dbfe58964",
        "25c5bac4aee82e57a85aaf4e2513e4f0",
        "5796b07ba2ee47d80506f8d2c25e50fd",
        "14de71e6c418559302f939b0e1abd576",
        "f279c4b2e0feb85c1f28ff18f58891ff",
        "ef132eef2fa09346aee33c28eb130ff2",
        "8f5b766953334113211996d20011a198",
        "e3fc433f9f2541010ae17c1bf202580f",
        "6047472fb36857fe843b19f5984009dd",
        "c324044e847a4f4a0ab34f719595de37",
        "252d6235365e9b84392b061085349d73",
        "203a4a13e96f5432ec0fd4a1ee65accd",
        "d5e3904df54c1da510b0ff20dcc0c77f",
        "cb2c0e0eb605cb0504db87632cf3d8b4",
        "dae6e705769d1de354270123cb11450e",
        "fc60ac47683d7b8d0f811365565fd98c",
        "4c8eb936bcab8d069fc33bd801b03ade",
        "a2e1fbc5aa463d08ca19896d2bf59a07",
        "1b851e6c239052172f296bfb5e724047",
        "90a2181014f3b94a4e97d117b4381303",
        "68cc39dbb2d198065ae3986547926cd2",
        "162f40a29f0c3c8745c0f50fba3852e5",
        "66d44575c29d39a03f0cda721984b6f4",
        "40591f355e12d439ff150aab7613499d",
        "bd49adabc8676eef023b15b65bfc5ca0",
        "6948109f23f350db82123535eb8a7433",
        "bdabcb909271a6ecbcb58b936a88cd4e",
        "8f2e6ff5800175f113253d8fa9ca8885",
        "c2f552e657dc603f252e1a8e308f76f0",
        "be79e2fb8f5d5fbbe2e30ecadd220723",
        "c8c0aea8078cdfcb3868263ff8f09400",
        "54da48781893a7e49ad5aff4af300cd8",
        "04a6b6279ab3ff3afb64491c85194aab",
        "760d58a606654f9f4400e8b38591356f",
        "bf6425aca26dc85244259ff2b19c41b9",
        "f96f3ca9ec1dde434da7d2d392b905dd",
        "f3d1f9af93d1af5950bd493f5aa731b4",
        "056df31bd267b6b90a079831aaf579be",
        "0a39013137aac6d404f518cfd4684064",
        "7e78bfe706ca4cf5e9c5453e9f7cfd2b",
        "8b4c8d169a44e55c88d4a9a7f9474241",
        "e221af44860018ab0856972e194cd934",
    );

    fn hex_decode(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(s.len() % 2, 0);
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(s.len() / 2);
        for i in (0..s.len()).step_by(2) {
            let hi = (b[i] as char).to_digit(16).expect("hex") as u8;
            let lo = (b[i + 1] as char).to_digit(16).expect("hex") as u8;
            out.push(hi << 4 | lo);
        }
        out
    }

    /// Полный конвейер на векторе RFC 9001 A.2: заголовок → HP → AEAD →
    /// CRYPTO-фреймы → ClientHello → SNI.
    #[test]
    fn a2_full_pipeline_extracts_sni() {
        let pkt = hex_decode(A2_PACKET);
        assert_eq!(pkt.len(), 1200, "вектор A.2 = 1200 байт");
        let info = sniff_quic_initial(&pkt).expect("расшифровка A.2");
        let info = info.expect("Initial-пакет распознан");
        assert_eq!(info.packet_number, 2);
        assert_eq!(info.sni.as_deref(), Some("example.com"));
    }

    /// Вывод ключей из DCID совпадает с опубликованными векторами A.1.
    #[test]
    fn a1_key_vectors_match_rfc() {
        let keys = derive_initial_keys(&hex_decode("8394c8f03e515708"));
        assert_eq!(
            keys.initial_secret,
            hex_decode("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
        );
        assert_eq!(
            keys.client_secret,
            hex_decode("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        assert_eq!(keys.key, hex_decode("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(keys.iv, hex_decode("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(keys.hp, hex_decode("9f50449e04a0e810283a1e9933adedd2"));
    }

    /// Короткий заголовок (1-RTT) — не наш случай, без ошибки.
    #[test]
    fn short_header_returns_none() {
        let pkt = vec![0x00u8; 40];
        assert_eq!(sniff_quic_initial(&pkt).expect("нет паники"), None);
    }

    /// Long header, тип не Initial (Handshake) — ключи статично не выводимы.
    #[test]
    fn handshake_type_returns_none() {
        let mut pkt = vec![0xe3u8, 0, 0, 0, 1, 8, 0, 0, 0, 0];
        pkt.resize(40, 0);
        assert_eq!(sniff_quic_initial(&pkt).expect("нет паники"), None);
    }

    /// Обрезанный Initial — fail-closed, без паники.
    #[test]
    fn truncated_packet_fails_closed() {
        let pkt = hex_decode(A2_PACKET);
        assert!(matches!(
            sniff_quic_initial(&pkt[..30]),
            Err(QuicSniffError::Truncated)
        ));
    }

    /// Портча полезной нагрузки → провал AEAD-тега (целостность).
    #[test]
    fn corrupted_payload_fails_closed() {
        let mut pkt = hex_decode(A2_PACKET);
        pkt[500] ^= 0x01;
        assert!(matches!(
            sniff_quic_initial(&pkt),
            Err(QuicSniffError::BadPayload)
        ));
    }

    /// Синтетический пакет с контролируемым `pn_len` (1..4): фиксирует
    /// границу AAD `..pn_offset + pn_len`. Интероп-гейт с реальным
    /// пакетом quinn поймал дефект при `pn_len < 4` (в A.2 `pn_len = 4`
    /// и баг маскировался) — этот тест делает регрессию детерминированной.
    #[test]
    fn synthetic_packet_roundtrip_all_pn_lens() {
        use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};

        let sni = "synthetic.test";
        for pn_len in 1..=4usize {
            let dcid: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
            let keys = derive_initial_keys(&dcid);

            // ClientHello с SNI (та же раскладка, что в тестах сниффера).
            let mut ch = Vec::new();
            ch.extend_from_slice(&[0x03, 0x03]); // version
            ch.extend_from_slice(&[0u8; 32]); // random
            ch.push(0); // session id len
            ch.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // 1 cipher suite
            ch.extend_from_slice(&[0x01, 0x00]); // 1 compression
            let mut sni_payload = Vec::new();
            sni_payload.push(0x00); // host_name
            sni_payload.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            sni_payload.extend_from_slice(sni.as_bytes());
            // server_name_list: list_len(2) + entries; расширение:
            // ext_type(2) + ext_data_len(2) + list.
            let mut sni_list = Vec::new();
            sni_list.extend_from_slice(&(sni_payload.len() as u16).to_be_bytes());
            sni_list.extend_from_slice(&sni_payload);
            let mut exts = Vec::new();
            exts.extend_from_slice(&0u16.to_be_bytes()); // EXT_SNI
            exts.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_list);
            ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            ch.extend_from_slice(&exts);
            // Handshake: type(1) + length(3).
            let mut hs = vec![0x01u8];
            hs.extend_from_slice(&(ch.len() as u32).to_be_bytes()[1..]);
            hs.extend_from_slice(&ch);
            // CRYPTO-фрейм: type(06) + offset varint(0) + length varint(2B) + data.
            let mut payload = vec![0x06u8, 0x00];
            payload.push(0x40 | ((hs.len() >> 8) as u8));
            payload.push((hs.len() & 0xff) as u8);
            payload.extend_from_slice(&hs);

            // PN (BE, pn_len байт) и заголовок: byte0 | version | DCID |
            // SCID(0) | token(0) | length varint(2B) | PN.
            let pn_value: u64 = 7;
            let mut pn_bytes = vec![0u8; pn_len];
            for (i, b) in pn_bytes.iter_mut().enumerate() {
                *b = ((pn_value >> (8 * (pn_len - 1 - i))) & 0xff) as u8;
            }
            let pn_offset = 18usize;
            let total_len = (pn_len + payload.len() + 16) as u64;
            let mut header: Vec<u8> = vec![0xc0 | ((pn_len - 1) as u8), 0, 0, 0, 1, 8];
            header.extend_from_slice(&dcid);
            header.push(0); // scid len
            header.push(0); // token len varint
            header.push(0x40 | ((total_len >> 8) as u8));
            header.push((total_len & 0xff) as u8);
            assert_eq!(header.len(), pn_offset);
            header.extend_from_slice(&pn_bytes);

            // Nonce = IV XOR PN справа выровнен; AAD = невосстановленный
            // заголовок ровно до конца PN.
            let mut nonce = keys.iv.clone();
            for i in 0..pn_len {
                nonce[12 - pn_len + i] ^= pn_bytes[i];
            }
            let aead_nonce = Nonce::try_assume_unique_for_key(&nonce).unwrap();
            let aad = Aad::from(&header[..pn_offset + pn_len]);
            let unbound = UnboundKey::new(&AES_128_GCM, &keys.key).unwrap();
            let sealer = LessSafeKey::new(unbound);
            let mut ct = payload.clone();
            let tag = sealer
                .seal_in_place_separate_tag(aead_nonce, aad, &mut ct)
                .unwrap();
            let mut packet = header.clone();
            packet.extend_from_slice(&ct);
            packet.extend_from_slice(tag.as_ref());

            // Header protection: sample_offset = pn_offset + 4 (фиксирован,
            // RFC 9001 §5.4.1 псевдокод), маска снимается с byte0 и PN.
            let mut sample = [0u8; 16];
            sample.copy_from_slice(&packet[pn_offset + 4..pn_offset + 20]);
            let hp_key = UnboundCipherKey::new(&AES_128, &keys.hp).unwrap();
            let hp_enc = EncryptingKey::ecb(hp_key).unwrap();
            let mut mask_block = sample;
            hp_enc.encrypt(&mut mask_block).unwrap();
            packet[0] ^= mask_block[0] & 0x0f;
            for i in 0..pn_len {
                packet[pn_offset + i] ^= mask_block[1 + i];
            }

            let info = sniff_quic_initial(&packet)
                .expect("нет паники")
                .expect("распознан как Initial");
            assert_eq!(info.packet_number, pn_value, "pn_len={pn_len}");
            assert_eq!(info.sni.as_deref(), Some(sni), "pn_len={pn_len}");
        }
    }

    /// Varint: границы 1/2/4/8-байтных форм и обрезанный вход.
    #[test]
    fn varint_roundtrip() {
        assert_eq!(read_varint(&[0x3f]).expect("1b"), (0x3f, 1));
        assert_eq!(read_varint(&[0x40, 0xf1]).expect("2b"), (0xf1, 2));
        assert_eq!(read_varint(&[0x80, 0, 0, 0x0a]).expect("4b"), (0x0a, 4));
        assert_eq!(
            read_varint(&[0xc0, 0, 0, 0, 0, 0, 0, 0x01]).expect("8b"),
            (1, 8)
        );
        assert!(matches!(
            read_varint(&[0x40]),
            Err(QuicSniffError::Truncated)
        ));
        assert!(matches!(read_varint(&[]), Err(QuicSniffError::Truncated)));
    }

    // -- D-54 gap closure: structural guards, truncation arms, frame arms --

    /// D-54 helper: build a protected synthetic Initial packet around the
    /// given frame payload (pn_len fixed at 4, pn=7, caller-chosen dcid).
    /// Mirrors the sealing + header-protection steps of the roundtrip test.
    fn build_initial_packet(dcid: &[u8], payload: &[u8]) -> Vec<u8> {
        use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};

        let pn_len = 4usize;
        let keys = derive_initial_keys(dcid);
        let pn_value: u64 = 7;
        let mut pn_bytes = vec![0u8; pn_len];
        for (i, b) in pn_bytes.iter_mut().enumerate() {
            *b = ((pn_value >> (8 * (pn_len - 1 - i))) & 0xff) as u8;
        }
        let pn_offset = 6 + dcid.len() + 1 + 1 + 2;
        let total_len = (pn_len + payload.len() + 16) as u64;
        let mut header: Vec<u8> = vec![0xc0 | ((pn_len - 1) as u8), 0, 0, 0, 1, dcid.len() as u8];
        header.extend_from_slice(dcid);
        header.push(0); // scid len
        header.push(0); // token len varint
        header.push(0x40 | ((total_len >> 8) as u8));
        header.push((total_len & 0xff) as u8);
        assert_eq!(header.len(), pn_offset);
        header.extend_from_slice(&pn_bytes);

        let mut nonce = keys.iv.clone();
        for i in 0..pn_len {
            nonce[12 - pn_len + i] ^= pn_bytes[i];
        }
        let aead_nonce = Nonce::try_assume_unique_for_key(&nonce).unwrap();
        let aad = Aad::from(&header[..pn_offset + pn_len]);
        let unbound = UnboundKey::new(&AES_128_GCM, &keys.key).unwrap();
        let sealer = LessSafeKey::new(unbound);
        let mut ct = payload.to_vec();
        let tag = sealer
            .seal_in_place_separate_tag(aead_nonce, aad, &mut ct)
            .unwrap();
        let mut packet = header;
        packet.extend_from_slice(&ct);
        packet.extend_from_slice(tag.as_ref());

        let mut sample = [0u8; 16];
        sample.copy_from_slice(&packet[pn_offset + 4..pn_offset + 20]);
        let hp_key = UnboundCipherKey::new(&AES_128, &keys.hp).unwrap();
        let hp_enc = EncryptingKey::ecb(hp_key).unwrap();
        let mut mask_block = sample;
        hp_enc.encrypt(&mut mask_block).unwrap();
        packet[0] ^= mask_block[0] & 0x0f;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask_block[1 + i];
        }
        packet
    }

    /// D-54 helper: one CRYPTO frame (offset 0) carrying a ClientHello
    /// with the given SNI (same layout as the roundtrip test).
    fn sni_crypto_frame(sni: &str) -> Vec<u8> {
        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // version
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session id len
        ch.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // 1 cipher suite
        ch.extend_from_slice(&[0x01, 0x00]); // 1 compression
        let mut sni_payload = vec![0x00]; // host_name
        sni_payload.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_payload.extend_from_slice(sni.as_bytes());
        let mut sni_list = Vec::new();
        sni_list.extend_from_slice(&(sni_payload.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(&sni_payload);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes()); // EXT_SNI
        exts.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_list);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);
        let mut hs = vec![0x01u8]; // ClientHello
        hs.extend_from_slice(&(ch.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&ch);
        let mut frame = vec![0x06u8, 0x00]; // CRYPTO, offset 0
        frame.push(0x40 | ((hs.len() >> 8) as u8));
        frame.push((hs.len() & 0xff) as u8);
        frame.extend_from_slice(&hs);
        frame
    }

    #[test]
    fn structural_header_guards() {
        // D-54: short packet right after the long-header check.
        assert!(matches!(
            sniff_quic_initial(&[0xc0, 0, 0, 0, 1]),
            Err(QuicSniffError::Truncated)
        ));
        // Non-V1 version: static decryption impossible → None.
        let mut pkt = vec![0xc0, 0, 0, 0, 0x0a, 8];
        pkt.extend_from_slice(&[0u8; 8]);
        pkt.resize(40, 0);
        assert_eq!(sniff_quic_initial(&pkt).expect("no panic"), None);
        // DCID longer than 20 → BadHeader.
        let mut pkt = vec![0xc0, 0, 0, 0, 1, 21];
        pkt.extend_from_slice(&[0u8; 21]);
        pkt.resize(40, 0);
        assert!(matches!(
            sniff_quic_initial(&pkt),
            Err(QuicSniffError::BadHeader)
        ));
        // SCID longer than 20 → BadHeader.
        let mut pkt = vec![0xc0, 0, 0, 0, 1, 0, 21];
        pkt.resize(40, 0);
        assert!(matches!(
            sniff_quic_initial(&pkt),
            Err(QuicSniffError::BadHeader)
        ));
    }

    #[test]
    fn header_truncation_arms() {
        // D-54: packet ends exactly after DCID (no SCID byte).
        let mut pkt = vec![0xc0, 0, 0, 0, 1, 8];
        pkt.extend_from_slice(&[1u8; 8]);
        assert!(matches!(
            sniff_quic_initial(&pkt),
            Err(QuicSniffError::Truncated)
        ));
        // Packet ends exactly after SCID (no token varint).
        let pkt = vec![0xc0, 0, 0, 0, 1, 0, 0];
        assert!(matches!(
            sniff_quic_initial(&pkt),
            Err(QuicSniffError::Truncated)
        ));
        // Packet ends after a zero-length token (no length varint).
        let pkt = vec![0xc0, 0, 0, 0, 1, 0, 0, 0];
        assert!(matches!(
            sniff_quic_initial(&pkt),
            Err(QuicSniffError::Truncated)
        ));
    }

    #[test]
    fn payload_length_sanity_arm() {
        // D-54: length field claims less than PN+tag → Truncated at the
        // payload sanity check (the packet itself passes earlier bounds).
        let mut pkt = vec![0xc0, 0, 0, 0, 1, 8];
        pkt.extend_from_slice(&[7u8; 8]); // dcid
        pkt.push(0); // scid len
        pkt.push(0); // token len varint
        pkt.push(0x40);
        pkt.push(0x04); // length = 4 (< pn_len + 16)
        pkt.extend_from_slice(&[0u8; 24]); // padding past the bounds
        assert!(matches!(
            sniff_quic_initial(&pkt),
            Err(QuicSniffError::Truncated)
        ));
    }

    #[test]
    fn frame_edge_arms() {
        let dcid = [9u8; 8];
        // (a) Out-of-order second CRYPTO frame skipped (offset != hs.len),
        //     ACK frame stops the scan; the first frame still yields SNI.
        let mut payload = sni_crypto_frame("skip.test");
        payload.push(0x06);
        payload.push(0x05); // offset 5 != hs.len() → skipped
        payload.push(0x40);
        payload.push(0x02); // len 2
        payload.extend_from_slice(&[0xaa, 0xbb]);
        payload.push(0x02); // ACK → break
        let pkt = build_initial_packet(&dcid, &payload);
        let info = sniff_quic_initial(&pkt)
            .expect("no panic")
            .expect("recognized");
        assert_eq!(info.sni.as_deref(), Some("skip.test"));

        // (b) ServerHello-type handshake → Initial still recognized, but
        //     no SNI (hs[0] != ClientHello).
        let mut payload = vec![0x06u8, 0x00];
        payload.push(0x40);
        payload.push(0x04);
        payload.extend_from_slice(&[0x02, 0x00, 0x00, 0x01]); // SH type + len
        let pkt = build_initial_packet(&dcid, &payload);
        let info = sniff_quic_initial(&pkt)
            .expect("no panic")
            .expect("Initial recognized");
        assert_eq!(info.sni, None, "ServerHello carries no SNI");

        // (c) CRYPTO frame length beyond the payload → best-effort stop,
        //     no handshake accumulated → Initial recognized, no SNI.
        let payload = vec![0x06u8, 0x00, 0x40, 0x80]; // len 128 > remaining
        let pkt = build_initial_packet(&dcid, &payload);
        let info = sniff_quic_initial(&pkt)
            .expect("no panic")
            .expect("Initial recognized");
        assert_eq!(info.sni, None, "truncated frame yields no SNI");
    }
}
