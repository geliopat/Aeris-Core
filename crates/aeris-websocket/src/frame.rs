//! Кодек кадров RFC 6455 (чистая комната).
//!
//! Функции работают поверх байтовых буферов: I/O и буферизация — забота
//! [`crate::stream`]. Клиентские кадры **маскируются** (RFC 6455 §5.3);
//! входящие (сервер→клиент) — без маски (но маска обрабатывается толерантно).
//!
//! Wire-наблюдение: mihomo `transport/vmess/websocket.go` @ `af0c8cd6`
//! (`WriteBuffer`: `header[0] = OpBinary | 0x80`, маска клиентом, длины
//! `<126`/`<65536`/иначе) + RFC 6455.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::Error;

/// FIN-бит старшего байта кадра.
const FIN_BIT: u8 = 0x80;
/// Бит маски (второй байт заголовка).
const MASK_BIT: u8 = 0x80;
/// Маска длины: 126 → 16-битное расширение, 127 → 64-битное.
const LEN7_16: u8 = 126;
const LEN7_64: u8 = 127;

/// Opcodes (RFC 6455 §5.2 / §11.8).
pub const OPCODE_CONTINUATION: u8 = 0x0;
pub const OPCODE_TEXT: u8 = 0x1;
pub const OPCODE_BINARY: u8 = 0x2;
pub const OPCODE_CLOSE: u8 = 0x8;
pub const OPCODE_PING: u8 = 0x9;
pub const OPCODE_PONG: u8 = 0xA;

/// GUID из RFC 6455 §1.3 (основа `Sec-WebSocket-Accept`).
///
/// Значение сверено с RFC 6455 (SHA-1 примера §1.3: `b37a4f2c...`) и с
/// `gobwas/ws@v1.4.0` (`const magic`, используется mihomo для WS-транспорта).
pub const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Код закрытия «нормальное закрытие» (mihomo `ws.NewCloseFrameBody(
/// ws.StatusNormalClosure, "")`).
pub const CLOSE_NORMAL: u16 = 1000;

/// Разобранный заголовок кадра.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// FIN-бит (завершающий кадр сообщения).
    pub fin: bool,
    /// RSV1 (должен быть 0 без согласованных расширений).
    pub rsv1: bool,
    /// RSV2 (должен быть 0).
    pub rsv2: bool,
    /// RSV3 (должен быть 0).
    pub rsv3: bool,
    /// Opcode (`OPCODE_*`).
    pub opcode: u8,
    /// Установлен ли бит маски.
    pub masked: bool,
    /// Истинная длина payload (после раскрытия расширения длины).
    pub len: u64,
    /// Ключ маски (4 байта), если `masked`.
    pub mask_key: Option<[u8; 4]>,
}

impl FrameHeader {
    /// Это control-кадр (opcode >= 0x8)?
    #[must_use]
    pub fn is_control(&self) -> bool {
        self.opcode >= OPCODE_CLOSE
    }

    /// Это data-кадр (binary/text/continuation)?
    #[must_use]
    pub fn is_data(&self) -> bool {
        matches!(
            self.opcode,
            OPCODE_CONTINUATION | OPCODE_TEXT | OPCODE_BINARY
        )
    }
}

/// Разобрать заголовок кадра из начала `buf`.
///
/// Возвращает:
/// * `Ok(None)` — байт пока недостаточно даже для заголовка (нужно читать ещё);
/// * `Ok(Some((header, header_len)))` — заголовок разобран, `header_len` —
///   полная длина заголовка (для вычисления смещения payload);
/// * `Err(Error::Frame)` — заголовок повреждён (RSV, длина control-кадра,
///   старший бит 64-битной длины).
///
/// Длина payload может не помещаться в `buf` — это проверяет вызывающая
/// сторона (`buf.len() >= header_len + header.len`), здесь разбирается только
/// заголовок.
pub fn parse_header(buf: &[u8]) -> Result<Option<(FrameHeader, usize)>, Error> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = b0 & FIN_BIT != 0;
    let rsv1 = b0 & 0x40 != 0;
    let rsv2 = b0 & 0x20 != 0;
    let rsv3 = b0 & 0x10 != 0;
    let opcode = b0 & 0x0F;
    let masked = b1 & MASK_BIT != 0;
    let len7 = b1 & 0x7F;

    // RSV-биты должны быть нулевы (расширения не согласовывались).
    if rsv1 || rsv2 || rsv3 {
        return Err(Error::Frame("RSV bits set without negotiated extension"));
    }

    let (len, len_bytes): (u64, usize) = match len7 {
        n if n < LEN7_16 => (u64::from(n), 0),
        LEN7_16 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (u64::from(u16::from_be_bytes([buf[2], buf[3]])), 2)
        }
        _ => {
            // LEN7_64
            if buf.len() < 10 {
                return Ok(None);
            }
            let raw = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            // Старший бит должен быть нулев (RFC 6455 §5.2).
            if raw >> 63 != 0 {
                return Err(Error::Frame("64-bit length has MSB set"));
            }
            (raw, 8)
        }
    };

    let mut header_len = 2 + len_bytes;
    let mut mask_key = None;
    if masked {
        if buf.len() < header_len + 4 {
            return Ok(None);
        }
        mask_key = Some([
            buf[header_len],
            buf[header_len + 1],
            buf[header_len + 2],
            buf[header_len + 3],
        ]);
        header_len += 4;
    }

    // Control-кадры: длина <= 125 (RFC 6455 §5.5).
    let is_control = opcode >= OPCODE_CLOSE;
    if is_control && len > 125 {
        return Err(Error::Frame("control frame payload exceeds 125 bytes"));
    }
    // Control-кадры не фрагментируются: FIN должен быть установлен.
    if is_control && !fin {
        return Err(Error::Frame("control frame with FIN clear"));
    }

    Ok(Some((
        FrameHeader {
            fin,
            rsv1,
            rsv2,
            rsv3,
            opcode,
            masked,
            len,
            mask_key,
        },
        header_len,
    )))
}

/// Закодировать клиентский кадр (FIN + opcode + маскированный payload) в `out`.
///
/// `mask_key` — 4-байтовый ключ маски (CSPRNG, вызывающая сторона). Длина
/// кодируется минимальным расширением (`<126` / `126`+BE16 / `127`+BE64) —
/// семантика mihomo `WriteBuffer`.
pub fn encode_frame(fin: bool, opcode: u8, payload: &[u8], mask_key: [u8; 4], out: &mut Vec<u8>) {
    let len = payload.len();
    out.reserve(2 + 8 + 4 + len);
    out.push((FIN_BIT * u8::from(fin)) | (opcode & 0x0F));
    if len < 126 {
        out.push(MASK_BIT | u8::try_from(len).unwrap_or(127));
    } else if len < 65_536 {
        out.push(MASK_BIT | LEN7_16);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    } else {
        out.push(MASK_BIT | LEN7_64);
        out.extend_from_slice(&u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes());
    }
    out.extend_from_slice(&mask_key);
    // Маскирование payload (RFC 6455 §5.3): cyclic XOR с ключом.
    let start = out.len();
    out.extend_from_slice(payload);
    apply_mask_in_place(mask_key, &mut out[start..]);
}

/// Закодировать control-кадр (close/ping/pong) в `out`.
pub fn encode_control(opcode: u8, payload: &[u8], mask_key: [u8; 4], out: &mut Vec<u8>) {
    encode_frame(true, opcode, payload, mask_key, out);
}

/// Закодировать close-кадр с кодом `code` (BE16) и опциональной причиной.
pub fn encode_close(code: u16, reason: &[u8], mask_key: [u8; 4], out: &mut Vec<u8>) {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason);
    encode_control(OPCODE_CLOSE, &payload, mask_key, out);
}

/// Применить маска-ключ `key` к `data` **на месте** (инволюция: повторный
/// вызов с тем же ключом восстанавливает исходные байты).
pub fn apply_mask_in_place(key: [u8; 4], data: &mut [u8]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i & 3];
    }
}

/// Раскодировать (размаскировать) payload кадра на месте, если он маскирован.
pub fn unmask_in_place(header: &FrameHeader, payload: &mut [u8]) {
    if let Some(key) = header.mask_key {
        apply_mask_in_place(key, payload);
    }
}

/// Вычислить `Sec-WebSocket-Accept` для данного `Sec-WebSocket-Key`
/// (RFC 6455 §1.3): `base64(sha1(key || GUID))`.
///
/// Используется для валидации ответа сервера (Aeris проверяет **всегда**, в
/// отличие от mihomo, сверяющего только на DEBUG — см. шапку `lib.rs`).
pub fn compute_accept(sec_key: &[u8]) -> Result<String, Error> {
    let mut material = Vec::with_capacity(sec_key.len() + WEBSOCKET_GUID.len());
    material.extend_from_slice(sec_key);
    material.extend_from_slice(WEBSOCKET_GUID.as_bytes());
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &material);
    Ok(STANDARD.encode(digest.as_ref()))
}

/// Сгенерировать 16 случайных байт для `Sec-WebSocket-Key` (CSPRNG;
/// fail-closed при отказе).
pub fn random_key_16() -> Result<[u8; 16], Error> {
    let mut buf = [0u8; 16];
    // J (D-54): отказ CSPRNG недостижим в тестах (без unsafe не
    // внедряется); fail-closed.
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| Error::Csprng)?;
    Ok(buf)
}

/// Сгенерировать 4-байтовый ключ маски (CSPRNG; fail-closed).
pub fn random_mask_key() -> Result<[u8; 4], Error> {
    let mut buf = [0u8; 4];
    // J (D-54): отказ CSPRNG недостижим в тестах (без unsafe не
    // внедряется); fail-closed.
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| Error::Csprng)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_small_frame_layout() {
        // FIN=1, opcode=binary(0x2), mask=1, len=5 → b0=0x82, b1=0x80|0x05.
        let key = [0x37, 0xFA, 0x21, 0x3D];
        let mut out = Vec::new();
        encode_frame(true, OPCODE_BINARY, b"Hello", key, &mut out);
        assert_eq!(out[0], 0x82);
        assert_eq!(out[1], 0x85);
        assert_eq!(&out[2..6], &key);
        // Payload замаскирован: "Hello" XOR key.
        let mut expect = *b"Hello";
        apply_mask_in_place(key, &mut expect);
        assert_eq!(&out[6..11], &expect);
        assert_eq!(out.len(), 11);
    }

    #[test]
    fn encode_mid_length_uses_16bit() {
        let key = [1, 2, 3, 4];
        let payload = vec![0xAA; 300]; // 126 <= 300 < 65536
        let mut out = Vec::new();
        encode_frame(true, OPCODE_BINARY, &payload, key, &mut out);
        assert_eq!(out[1] & 0x7F, LEN7_16);
        assert_eq!(u16::from_be_bytes([out[2], out[3]]), 300);
        assert_eq!(out.len(), 2 + 2 + 4 + 300);
    }

    #[test]
    fn encode_large_length_uses_64bit() {
        let key = [9, 8, 7, 6];
        // Не аллоцируем 64K+ в тесте заголовка: проверим только кодировку длины.
        let mut out = Vec::new();
        // Ручная сборка заголовка для длины >= 65536.
        out.push(0x82);
        out.push(MASK_BIT | LEN7_64);
        out.extend_from_slice(&65_536u64.to_be_bytes());
        out.extend_from_slice(&key);
        // Проверем, что parse_header понимает такой заголовок.
        let (hdr, hlen) = parse_header(&out).unwrap().unwrap();
        assert_eq!(hdr.len, 65_536);
        // 2 (FIN/opcode + mask/len7) + 8 (BE64 длина) + 4 (маска).
        assert_eq!(hlen, 14);
        assert!(hdr.masked);
        assert_eq!(hdr.mask_key, Some(key));
    }

    #[test]
    fn parse_header_roundtrip() {
        let key = [0xDE, 0xAD, 0xBE, 0xEF];
        let mut frame = Vec::new();
        encode_frame(true, OPCODE_TEXT, b"hi", key, &mut frame);
        let (hdr, hlen) = parse_header(&frame).unwrap().unwrap();
        assert!(hdr.fin);
        assert_eq!(hdr.opcode, OPCODE_TEXT);
        assert!(!hdr.is_control());
        assert!(hdr.is_data());
        assert_eq!(hdr.len, 2);
        assert_eq!(hlen, 6); // 2 + 4 (mask)
        assert_eq!(hdr.mask_key, Some(key));
    }

    #[test]
    fn parse_header_needs_more_bytes() {
        // 16-битное расширение, но только 3 байта.
        let buf = [0x82, 0x81 | LEN7_16, 0x00];
        assert!(parse_header(&buf).unwrap().is_none());
    }

    #[test]
    fn parse_header_rejects_rsv() {
        let buf = [0x82 | 0x40, 0x80, 0x00]; // RSV1 set
        assert!(matches!(
            parse_header(&buf),
            Err(Error::Frame("RSV bits set without negotiated extension"))
        ));
    }

    #[test]
    fn parse_header_rejects_long_control() {
        // control (close), len=126 → должно быть отклонено.
        let mut buf = vec![0x88, MASK_BIT | LEN7_16, 0x00, 0x7E];
        buf.extend_from_slice(&[0u8; 4]); // mask
        assert!(matches!(parse_header(&buf), Err(Error::Frame(_))));
    }

    #[test]
    fn parse_header_rejects_control_without_fin() {
        // 0x08: FIN=0 + opcode CLOSE — control-кадры не фрагментируются
        // (RFC 6455 §5.5): FIN обязан быть установлен.
        let buf = [0x08, 0x00];
        assert!(matches!(parse_header(&buf), Err(Error::Frame(_))));
        // 0x09 (PING) с FIN=0 — то же отклонение.
        let buf = [0x09, 0x00];
        assert!(matches!(parse_header(&buf), Err(Error::Frame(_))));
    }

    #[test]
    fn mask_is_involution() {
        let key = [1, 2, 3, 4];
        let data = b"the quick brown fox";
        let mut buf = data.to_vec();
        apply_mask_in_place(key, &mut buf);
        assert_ne!(&buf, data);
        apply_mask_in_place(key, &mut buf);
        assert_eq!(&buf, data);
    }

    #[test]
    fn accept_matches_rfc_example() {
        // RFC 6455 §1.3 каноничный пример.
        let key = b"dGhlIHNhbXBsZSBub25jZQ==";
        assert_eq!(compute_accept(key).unwrap(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn random_keys_differ() {
        let a = random_mask_key().unwrap();
        let b = random_mask_key().unwrap();
        // Статистически почти никогда не совпадут; не строгий тест, но
        // ловит константный RNG (4 байта: коллизия ~2^-32 на прогон).
        assert_ne!(a, b);
        let k1 = random_key_16().unwrap();
        let k2 = random_key_16().unwrap();
        assert_ne!(k1, k2);
    }

    #[test]
    fn encode_close_layout() {
        let key = [5, 6, 7, 8];
        let mut out = Vec::new();
        encode_close(CLOSE_NORMAL, b"", key, &mut out);
        assert_eq!(out[0], 0x88); // FIN + close
        assert_eq!(out[1] & 0x7F, 2); // длина = 2 (код)
        // Код 1000 BE16 замаскирован.
        let mut code = CLOSE_NORMAL.to_be_bytes();
        apply_mask_in_place(key, &mut code);
        assert_eq!(&out[6..8], &code);
    }

    #[test]
    fn parse_header_too_short() {
        // Меньше 2 байт — не хватает даже на базовый заголовок (D-54 б3 с1).
        assert!(parse_header(&[]).unwrap().is_none());
        assert!(parse_header(&[0x82]).unwrap().is_none());
    }

    #[test]
    fn parse_header_16bit_needs_more() {
        // 16-битное расширение (len7=126), но байт ещё не дочитан (нужно 4).
        let buf = [0x82, MASK_BIT | LEN7_16, 0x00];
        assert_eq!(buf[1] & 0x7F, LEN7_16);
        assert!(parse_header(&buf).unwrap().is_none());
    }

    #[test]
    fn parse_header_64bit_msb_set() {
        // 64-битная длина со старшим битом — отклонение (RFC 6455 §5.2).
        let mut buf = vec![0x82, MASK_BIT | LEN7_64];
        buf.extend_from_slice(&0x8000_0000_0000_0000u64.to_be_bytes());
        assert!(matches!(
            parse_header(&buf),
            Err(Error::Frame("64-bit length has MSB set"))
        ));
    }

    #[test]
    fn parse_header_mask_incomplete() {
        // Маскированный кадр, но байты ключа маски ещё не пришли.
        let mut buf = vec![0x82, MASK_BIT | 0x05]; // len=5, маска
        buf.extend_from_slice(&[0x01, 0x02]); // только 2 из 4 байт ключа
        // header_len=2, нужно 2+4=6, в буфере 4 → Ok(None).
        assert!(parse_header(&buf).unwrap().is_none());
    }

    #[test]
    fn unmask_in_place_variants() {
        let key = [1, 2, 3, 4];
        let hdr = FrameHeader {
            fin: true,
            rsv1: false,
            rsv2: false,
            rsv3: false,
            opcode: OPCODE_BINARY,
            masked: true,
            len: 4,
            mask_key: Some(key),
        };
        // Маскированный заголовок: unmask восстанавливает исходные байты
        // (инволюция маскирования).
        let mut payload = b"AAAA".to_vec();
        apply_mask_in_place(key, &mut payload);
        unmask_in_place(&hdr, &mut payload);
        assert_eq!(&payload, b"AAAA");
        // Немаскированный заголовок: payload без изменений.
        let hdr_plain = FrameHeader {
            masked: false,
            mask_key: None,
            ..hdr
        };
        let mut keep = b"BBBB".to_vec();
        unmask_in_place(&hdr_plain, &mut keep);
        assert_eq!(&keep, b"BBBB");
    }

    #[test]
    fn encode_frame_64bit_layout() {
        // Payload >= 65536 → 64-битное расширение длины (ветка `else`).
        let key = [7, 8, 9, 10];
        let payload = vec![0xCD; 65_536];
        let mut out = Vec::new();
        encode_frame(true, OPCODE_BINARY, &payload, key, &mut out);
        assert_eq!(out[0], 0x82);
        assert_eq!(out[1] & 0x7F, LEN7_64);
        assert_eq!(u64::from_be_bytes(out[2..10].try_into().unwrap()), 65_536);
        assert_eq!(out.len(), 2 + 8 + 4 + 65_536);
        // Round-trip: parse_header понимает такой заголовок.
        let (hdr, hlen) = parse_header(&out).unwrap().unwrap();
        assert_eq!(hdr.len, 65_536);
        assert_eq!(hlen, 14); // 2 + 8 (BE64) + 4 (маска)
    }
}
