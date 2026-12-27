//! L7 protocol detection testers — parity `protocol.c` @ `b2be05b5b98`;
//! также probe-механизм (`desync.c:22-46`), UDP-массив проб
//! (`desync.c:1736-1755`) и байтовые хелперы
//! (`helpers.c`: `strncasestr` :83-104, `strip_host_to_ip` :200-247).
//!
//! 10e-единца 4c(ii). Scope (журнал, развёртка 4c):
//! - probe-механизм ([`ProtocolProbe`]/[`protocol_probe`]);
//! - HTTP-тестеры (запрос/ответ, извлечение хоста, DPI-редирект-
//!   эвристика авто-хостлиста);
//! - TLS record/handshake-длины + hello-детекция + поиск расширений/SNI;
//! - XMPP stream/STARTTLS-тестеры;
//! - [`is_bt_handshake`]; [`is_mtproto`] (AES-256 один блок, крейт `aes`);
//! - UDP-тестеры (QUIC-initial/Discord/STUN/DNS×2/DHT/DTLS×2/UTP-BT/
//!   WireGuard×5) + [`udp_standard_protocol_probe`] — 10e-единца UDP-1(b).
//!
//! NOT transcribed (scope/runtime-забота):
//! - `TLSDebug`/`TLSDebugHandshake`/`TLSVersionStr` — рантайм-логирование;
//! - `IsUTP_BTHandshake`/QUIC/Discord/STUN/DNS/DHT/DTLS/WireGuard-
//!   тестеры — UDP-поверхность пробы LANDED с 10e-единцей UDP-1(b);
//! - `HttpPos`/`TLSPos`/`AnyProtoPos` — posmarker-поверхность LANDED
//!   с 10e-единцей 6г(i) (позиционные маркеры resolve_*-семейства);
//! - таблицы имён/маски — уже в [`crate::l7`] (10a).
//!
//! Структурная дивергенция: probe-механизм в референсе живёт в
//! desync.c:22-46 (статик-хелпер рядом с потребителями) — размещён
//! здесь по связности с тестерами.
//!
//! Чтения порядка байт `pntoh16/24/32` (helpers.c:314-336) инлайн
//! как `u16::from_be_bytes`/составное 24-битное (тривиально эквивалентно).

use aes::Aes256;
use cipher::{BlockEncrypt, KeyInit};

use crate::conntrack::Track;
use crate::l7::{L7PMask, L7Payload, L7Proto};
use crate::quic;

// ---------------------------------------------------------------------------
// Probe mechanism — parity desync.c:22-46.
// ---------------------------------------------------------------------------

/// Parity `t_protocol_probe` (desync.c:22-28).
///
/// Divergence (structural): `Clone`/`Copy` — все поля копируемы;
/// референсная таблица статична, здесь пробы удобно переносить.
#[derive(Clone, Copy)]
pub struct ProtocolProbe {
    /// Payload type reported on a hit (parity `l7p`).
    pub l7p: L7Payload,
    /// Protocol reported while the current l7proto is UNKNOWN
    /// (parity `l7`).
    pub l7: L7Proto,
    /// Detection predicate (parity `check`).
    pub check: fn(&[u8]) -> bool,
    /// Require the current l7proto to EQUAL `l7` (parity `l7match`;
    /// false across the whole TCP surface — desync.c:1552-1559,
    /// :1637-1643, :1651-1653; true only for WireguardData in the
    /// UDP array :1752).
    pub l7match: bool,
}

/// Parity `protocol_probe` (desync.c:30-46): first probe passing the
/// gate wins (`break`).
///
/// Divergence (structural): the reference reads `params.payload_disable`
/// from the global params — an explicit parameter here (pure-function
/// discipline). `ctrack` is optional (parity the NULL check :40).
pub fn protocol_probe(
    probes: &[ProtocolProbe],
    payload_disable: L7PMask,
    data: &[u8],
    mut ctrack: Option<&mut Track>,
    l7proto: &mut L7Proto,
    l7payload: &mut L7Payload,
) {
    for probe in probes {
        // parity :34: `!l7_payload_match(probe.l7p, params.payload_disable)`
        if payload_disable.matches_payload(probe.l7p) {
            continue;
        }
        // parity :34: `(!probe.l7match || *l7proto == probe.l7)`
        if probe.l7match && *l7proto != probe.l7 {
            continue;
        }
        if !(probe.check)(data) {
            continue;
        }
        // parity :36-43
        *l7payload = probe.l7p;
        if *l7proto == L7Proto::Unknown {
            *l7proto = probe.l7;
            if let Some(ct) = ctrack.as_mut()
                && ct.l7proto == L7Proto::Unknown
            {
                ct.l7proto = *l7proto;
            }
        }
        break;
    }
}

// ---------------------------------------------------------------------------
// Byte helpers — parity helpers.c / protocol.c.
// ---------------------------------------------------------------------------

/// Parity `strncasestr` (helpers.c:83-104): case-insensitive search of
/// `needle` inside `hay` — the match start offset.
///
/// Divergences: the reference scans NUL-terminated C strings with an
/// `slen` budget; Aeris takes exact slices. Empty needle — parity
/// returns the start pointer (offset 0). `toupper` compares in the C
/// locale = ASCII only (`to_ascii_lowercase`).
pub fn strncasestr(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > hay.len() {
        return None;
    }
    for i in 0..=(hay.len() - needle.len()) {
        if hay[i..i + needle.len()]
            .iter()
            .zip(needle)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(i);
        }
    }
    None
}

/// Parity `FindNLD` (protocol.c:16-33): the domain label bounded by
/// the (level-1)-th and level-th dots from the right — level=2 gives
/// the label directly under the last dot ("censor" of "censor.net",
/// "c" of "a.b.c.d"). `None` = fewer dots than needed / the dot sits
/// at position 0 / level < 1.
///
/// Divergence (safety): the reference does pointer arithmetic on
/// `dom+dlen` — an empty `dom` is UB there; Aeris returns `None`.
pub fn find_nld(dom: &[u8], level: usize) -> Option<&[u8]> {
    find_nld_idx(dom, level).map(|(_, s)| s)
}

/// Offset-aware [`find_nld`]: `(start_index, label)` within `dom`
/// (6г(i): the posmarker surface needs the label position, not just
/// the slice).
fn find_nld_idx(dom: &[u8], level: usize) -> Option<(usize, &[u8])> {
    if level < 1 || dom.is_empty() {
        return None;
    }
    let mut p2 = dom.len();
    for _ in 1..level {
        // parity :24: `for(p2--; p2>dom && *p2!='.'; p2--);`
        p2 -= 1;
        while p2 > 0 && dom[p2] != b'.' {
            p2 -= 1;
        }
        // parity :25: `if (p2<=dom) return false;`
        if p2 == 0 {
            return None;
        }
    }
    // parity :27: `for (p1=p2-1; p1>dom && *p1!='.'; p1--);`
    let mut p1 = p2 - 1;
    while p1 > 0 && dom[p1] != b'.' {
        p1 -= 1;
    }
    // parity :28 (`p1<dom` — недостижимо, страж цикла) ;
    // parity :29: `if (*p1=='.') p1++;`
    if dom[p1] == b'.' {
        p1 += 1;
    }
    // parity :30-31
    Some((p1, &dom[p1..p2]))
}

fn parse_ipv6(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
}

fn parse_ipv4(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|s| s.parse::<std::net::Ipv4Addr>().is_ok())
}

/// Parity `strip_host_to_ip` (helpers.c:200-247): normalize a host
/// literal — skip leading whitespace, unwrap `[...]` brackets, strip
/// the port — and report whether the result is an IP literal.
///
/// Divergence (structural): the reference mutates `host` in place and
/// returns the flag; Aeris returns the normalized bytes + flag (the
/// redirect heuristic consumes both). The mutation-on-failure paths of
/// the reference (bracket-less v6 fail, v4 pton fail — `host` IS
/// rewritten before returning false) are preserved: the returned
/// normalization reflects the reference's mutated buffer.
///
/// inet_pton strictness: Rust's `Ipv4Addr`/`Ipv6Addr` parsers reject
/// trailing garbage exactly like inet_pton. Residual difference on
/// exotic forms (IPv4-in-IPv6 literals) — не влияет на эвристику
/// редиректов (флаг может различаться на патологических литералах).
pub fn strip_host_to_ip(host: &[u8]) -> (Vec<u8>, bool) {
    // parity :206: skip leading spaces/tabs
    let mut h = host;
    while let Some((&c, rest)) = h.split_first() {
        if c == b' ' || c == b'\t' {
            h = rest;
        } else {
            break;
        }
    }
    let l = h.len();
    if l >= 2 {
        if h[0] == b'[' {
            // parity :210-221: ipv6 in brackets — find ']'
            if let Some(rel) = h[1..].iter().position(|&b| b == b']') {
                let inner = &h[1..1 + rel];
                return (inner.to_vec(), parse_ipv6(inner));
            }
            // parity: нет ']' — host НЕ мутирован, fall-through :246
        } else {
            // parity :224-234: whole remainder as ipv6?
            if parse_ipv6(h) {
                return (h.to_vec(), true);
            }
            // parity :237-242: ipv4 — cut at the first ':'
            let cut = h.iter().position(|&b| b == b':').unwrap_or(h.len());
            let truncated = &h[..cut];
            return (truncated.to_vec(), parse_ipv4(truncated));
        }
    }
    // parity :246
    (host.to_vec(), false)
}

// ---------------------------------------------------------------------------
// HTTP testers — parity protocol.c:251-417.
// ---------------------------------------------------------------------------

const HTTP1: &[u8] = b"HTTP/1.";

/// Parity `http_methods[]` (protocol.c:251) — trailing spaces included.
const HTTP_METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"OPTIONS ",
    b"PUT ",
    b"DELETE ",
    b"CONNECT ",
    b"TRACE ",
    b"PATCH ",
];

/// Parity `HttpMethod` (protocol.c:252-267): prefix match against the
/// methods table. The `len>=4` gate (:257) is implied by `starts_with`
/// (the shortest method is 4 bytes) — kept explicit for shape parity.
fn http_method(data: &[u8]) -> Option<&'static [u8]> {
    if data.len() >= 4 {
        for method in HTTP_METHODS {
            if data.starts_with(method) {
                return Some(method);
            }
        }
    }
    None
}

/// Parity `IsHttp` (protocol.c:268-282): method + URI + `HTTP/1.`
/// request line shape.
pub fn is_http(data: &[u8]) -> bool {
    if http_method(data).is_none() {
        return false;
    }
    let n = data.len();
    let mut i = 0;
    // parity :273: skip the method token
    while i < n && data[i] != b' ' && data[i] != b'\t' && data[i] != b'\r' && data[i] != b'\n' {
        i += 1;
    }
    if i >= n || (data[i] != b' ' && data[i] != b'\t') {
        return false;
    }
    while i < n && (data[i] == b' ' || data[i] == b'\t') {
        i += 1;
    }
    // parity :277: skip the URI token
    while i < n && data[i] != b' ' && data[i] != b'\t' && data[i] != b'\r' && data[i] != b'\n' {
        i += 1;
    }
    if i >= n || (data[i] != b' ' && data[i] != b'\t') {
        return false;
    }
    while i < n && (data[i] == b' ' || data[i] == b'\t') {
        i += 1;
    }
    // parity :280: `len<10 || \r || \n` — остаточный бюджет
    if n - i < 10 || data[i] == b'\r' || data[i] == b'\n' {
        return false;
    }
    // parity :281: memcmp(data, "HTTP/1.", 7)
    &data[i..i + 7] == HTTP1
}

/// Parity `IsHttpReply` (protocol.c:326-333): `HTTP/1.x NNN` shape
/// (x ∈ {0,1}, три цифры кода).
pub fn is_http_reply(data: &[u8]) -> bool {
    data.len() > 14
        && data.starts_with(HTTP1)
        && (data[7] == b'0' || data[7] == b'1')
        && data[8] == b' '
        && data[9].is_ascii_digit()
        && data[10].is_ascii_digit()
        && data[11].is_ascii_digit()
}

/// Parity `HttpReplyCode` (protocol.c:334-337): the 3-digit status
/// code.
///
/// Divergence (safety): the reference reads data[9..12] unconditionally
/// (the call chain gates on [`is_http_reply`] — digits guaranteed);
/// Aeris validates and returns `None` on short/non-digit input
/// (недостижимо из оркестрации, тотально для публичной поверхности).
pub fn http_reply_code(data: &[u8]) -> Option<u16> {
    if data.len() < 12 {
        return None;
    }
    if !(data[9].is_ascii_digit() && data[10].is_ascii_digit() && data[11].is_ascii_digit()) {
        return None;
    }
    Some((data[9] - b'0') as u16 * 100 + (data[10] - b'0') as u16 * 10 + (data[11] - b'0') as u16)
}

/// Parity `HttpExtractHeader` (protocol.c:338-362): case-insensitive
/// search of `header`, then the token up to the line end / next space.
///
/// Divergence (structural): the reference writes the lowercased token
/// into a caller buffer with `len_buf-1` truncation; Aeris returns the
/// FULL lowercased token — вызывающий применяет свой бюджет (фиксированный
/// `loc[256]` внутри редирект-эвристики транскрибирован там).
/// Lowercasing сохраняет длину → порядок усечения ненаблюдаем.
pub fn http_extract_header(data: &[u8], header: &[u8]) -> Option<Vec<u8>> {
    let p = strncasestr(data, header)?;
    // parity :346-347: skip the header, then spaces/tabs
    let mut start = p + header.len();
    while start < data.len() && (data[start] == b' ' || data[start] == b'\t') {
        start += 1;
    }
    // parity :348-349: scan to the token end
    let mut s = start;
    while s < data.len()
        && data[s] != b'\r'
        && data[s] != b'\n'
        && data[s] != b' '
        && data[s] != b'\t'
    {
        s += 1;
    }
    // parity :350-360: пустой токен -> false
    if s > start {
        Some(
            data[start..s]
                .iter()
                .map(|b| b.to_ascii_lowercase())
                .collect(),
        )
    } else {
        None
    }
}

/// Parity `HttpExtractHost` (protocol.c:363-366).
pub fn http_extract_host(data: &[u8]) -> Option<Vec<u8>> {
    http_extract_header(data, b"\nHost:")
}

/// Parity `HttpReplyLooksLikeDPIRedirect` (protocol.c:368-417): a
/// 302/307 reply redirecting to ANOTHER site (domain or IP) — the DPI
/// block heuristic of the auto-hostlist reverse path.
///
/// `host` — имя оригинального запроса (parity `const char *host`);
/// `host_is_ip` — parity-квоум: в референсе приходит из вызывающей
/// стороны (десync.c — авто-хостлист reverse-ветки).
pub fn http_reply_looks_like_dpi_redirect(data: &[u8], host: &str, host_is_ip: bool) -> bool {
    // parity :373
    if host.is_empty() || !is_http_reply(data) {
        return false;
    }
    // parity :375-377: код — ПЕРВЫЙ гейт (короткое замыкание:
    // HttpExtractHeader для чужих кодов НЕ вызывается)
    let Some(code) = http_reply_code(data) else {
        return false;
    };
    if code != 302 && code != 307 {
        return false;
    }
    let Some(loc_full) = http_extract_header(data, b"\nLocation:") else {
        return false;
    };
    // parity :370: `char loc[256]` — извлечение усечено до 255
    let loc: Vec<u8> = loc_full.into_iter().take(255).collect();
    // parity :381-386: схема
    let redirect_host: &[u8] = if loc.starts_with(b"http://") {
        &loc[7..]
    } else if loc.starts_with(b"https://") {
        &loc[8..]
    } else {
        return false;
    };
    // parity :393-394: authority — до первого '/' '?' '#' (или конца)
    let authority = match redirect_host
        .iter()
        .position(|&b| b == b'/' || b == b'?' || b == b'#')
    {
        Some(i) => &redirect_host[..i],
        None => redirect_host,
    };
    // parity :395: пустой authority -> false
    if authority.is_empty() {
        return false;
    }
    // parity :397-398: ip <-> domain mismatch — не site-local
    let (norm, is_ip) = strip_host_to_ip(authority);
    if is_ip != host_is_ip {
        return true;
    }
    // parity :400-404: сравнение литералов IP (strcmp — точные байты)
    if is_ip {
        return norm != host.as_bytes();
    }
    // parity :406-415: сравнение 2-уровневых доменов (strcasecmp)
    let Some(drhost) = find_nld(&norm, 2) else {
        return false;
    };
    let Some(dhost) = find_nld(host.as_bytes(), 2) else {
        return true; // parity :412 «no SLD redirects to SLD»
    };
    !drhost.eq_ignore_ascii_case(dhost)
}

// ---------------------------------------------------------------------------
// TLS testers — parity protocol.c:476-705.
// ---------------------------------------------------------------------------

/// Parity `TLSHandshakeDataLen` (protocol.c:476-479): pntoh24(data+1).
///
/// Divergence (safety): референс читает data[1..4] без проверки (гейт
/// call-chain: len >= 6); Aeris тотальна — `None` на коротких данных.
pub fn tls_handshake_data_len(data: &[u8]) -> Option<usize> {
    let b = data.get(1..4)?;
    Some(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
}

/// Parity `TLSHandshakeLen` (protocol.c:480-483).
pub fn tls_handshake_len(data: &[u8]) -> Option<usize> {
    tls_handshake_data_len(data).map(|l| l + 4)
}

/// Parity `IsTLSHandshakeFull` (protocol.c:484-487).
pub fn is_tls_handshake_full(data: &[u8]) -> bool {
    tls_handshake_len(data).is_some_and(|l| l <= data.len())
}

/// Parity `TLSRecordDataLen` (protocol.c:488-491): pntoh16(data+3).
pub fn tls_record_data_len(data: &[u8]) -> Option<usize> {
    data.get(3..5)
        .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
}

/// Parity `TLSRecordLen` (protocol.c:492-495).
pub fn tls_record_len(data: &[u8]) -> Option<usize> {
    tls_record_data_len(data).map(|l| l + 5)
}

/// Parity `IsTLSRecordFull` (protocol.c:496-499).
pub fn is_tls_record_full(data: &[u8]) -> bool {
    tls_record_len(data).is_some_and(|l| l <= data.len())
}

/// Parity `IsTLSHandshakeHello` (protocol.c:500-506).
///
/// `hs_type` — parity `uint8_t type`: 0 = «любой из ClientHello
/// (0x01)/ServerHello (0x02)» (закодировано [`None`]; C-приоритет
/// `(type && ...) || (!type && ...)` эквивалентен ветвлению).
pub fn is_tls_handshake_hello(data: &[u8], hs_type: Option<u8>, partial_ok: bool) -> bool {
    data.len() >= 6
        && (match hs_type {
            Some(t) => data[0] == t,
            None => data[0] == 0x01 || data[0] == 0x02,
        })
        && data[4] == 0x03
        && data[5] <= 0x03
        && (partial_ok || is_tls_handshake_full(data))
}

/// Parity `IsTLSHandshakeClientHello` (protocol.c:507-510).
pub fn is_tls_handshake_client_hello(data: &[u8], partial_ok: bool) -> bool {
    is_tls_handshake_hello(data, Some(0x01), partial_ok)
}

/// Parity `IsTLSHandshakeServerHello` (protocol.c:511-514).
pub fn is_tls_handshake_server_hello(data: &[u8], partial_ok: bool) -> bool {
    is_tls_handshake_hello(data, Some(0x02), partial_ok)
}

/// Parity `IsTLSClientHelloPartial` (protocol.c:515-518): record-level
/// CH с допуском частичного буфера.
pub fn is_tls_client_hello_partial(data: &[u8]) -> bool {
    is_tls_client_hello(data, true)
}

/// Parity `IsTLSServerHelloPartial` (protocol.c:519-522).
pub fn is_tls_server_hello_partial(data: &[u8]) -> bool {
    is_tls_server_hello(data, true)
}

/// Parity `IsTLSHello` (protocol.c:524-527): record header
/// (0x16/0x03/<=0x03) + вложенный handshake.
pub fn is_tls_hello(data: &[u8], hs_type: Option<u8>, partial_ok: bool) -> bool {
    data.len() >= 6
        && data[0] == 0x16
        && data[1] == 0x03
        && data[2] <= 0x03
        && (partial_ok || is_tls_record_full(data))
        && is_tls_handshake_hello(&data[5..], hs_type, partial_ok)
}

/// Parity `IsTLSClientHello` (protocol.c:528-531).
pub fn is_tls_client_hello(data: &[u8], partial_ok: bool) -> bool {
    is_tls_hello(data, Some(0x01), partial_ok)
}

/// Parity `IsTLSServerHello` (protocol.c:532-535).
pub fn is_tls_server_hello(data: &[u8], partial_ok: bool) -> bool {
    is_tls_hello(data, Some(0x02), partial_ok)
}

/// Parity `TLSFindExtLenOffsetInHandshake` (protocol.c:538-579):
/// смещение поля ExtensionsLength внутри handshake-тела (data[0] =
/// тип handshake).
///
/// Safety-forced: все чтения данных покрыт гейтами `len <` референса
/// (:563/:566/:571/:576) — транскрибированы буквально, внедиапазонных
/// чтений нет.
pub fn tls_find_ext_len_offset_in_handshake(data: &[u8]) -> Option<usize> {
    let len = data.len();
    let client = data.first() == Some(&0x01);
    let mut l = 1 + 3 + 2 + 32;
    // parity :562-564: SessionIDLength
    if len < l + 1 {
        return None;
    }
    l += data[l] as usize + 1;
    // parity :565-569: CipherSuitesLength (CLIENT only)
    if len < l + 2 {
        return None;
    }
    if client {
        l += u16::from_be_bytes([data[l], data[l + 1]]) as usize;
    }
    l += 2;
    // parity :570-574: CompressionMethodsLength (CLIENT only)
    if len < l + 1 {
        return None;
    }
    if client {
        l += data[l] as usize;
    }
    l += 1;
    // parity :575-578: ExtensionsLength
    if len < l + 2 {
        return None;
    }
    Some(l)
}

/// Parity `TLSFindExtLen` (protocol.c:580-586): то же для полного
/// TLS-записи-контекста (record header +5).
pub fn tls_find_ext_len(data: &[u8]) -> Option<usize> {
    if data.len() < 5 {
        return None;
    }
    Some(tls_find_ext_len_offset_in_handshake(&data[5..])? + 5)
}

/// Parity `TLSFindExtInHandshake` (protocol.c:589-647): поиск
/// расширения `ext_type` внутри handshake-тела; `Some` — срез данных
/// расширения.
pub fn tls_find_ext_in_handshake(data: &[u8], ext_type: u16, partial_ok: bool) -> Option<&[u8]> {
    // parity :612
    if !partial_ok && !is_tls_handshake_full(data) {
        return None;
    }
    // parity :614
    let off = tls_find_ext_len_offset_in_handshake(data)?;
    // parity :616-618: `data += l; len -= l; l = pntoh16(data); data += 2;`
    let rest = &data[off..];
    // гейт :576 гарантирует len >= off+2
    let blob_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    let mut rest = &rest[2..];
    let mut l = if partial_ok {
        // parity :620-623: усечение до доступного бюджета
        blob_len.min(rest.len())
    } else {
        // parity :626
        if rest.len() < blob_len {
            return None;
        }
        blob_len
    };
    // parity :628-644: обход расширений (инвариант rest.len() >= l
    // поддерживается: каждоеConsumption вычитается из обоих)
    while l >= 4 {
        let etype = u16::from_be_bytes([rest[0], rest[1]]);
        let elen = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        rest = &rest[4..];
        l -= 4;
        if l < elen {
            break;
        }
        if etype == ext_type {
            let (ext, _) = rest.split_at(elen);
            return Some(ext);
        }
        rest = &rest[elen..];
        l -= elen;
    }
    None
}

/// Parity `TLSFindExt` (protocol.c:648-659): поиск расширения внутри
/// TLS-записи (гейт [`is_tls_hello`], длина корректируется записью).
pub fn tls_find_ext(data: &[u8], ext_type: u16, partial_ok: bool) -> Option<&[u8]> {
    // parity :655
    if !is_tls_hello(data, None, partial_ok) {
        return None;
    }
    // parity :656-657: `if (reclen<len) len=reclen;`
    let Some(reclen) = tls_record_len(data) else {
        return None; // недостижимо: гейт :655 гарантирует len >= 6
    };
    let len = data.len().min(reclen);
    // parity :658
    tls_find_ext_in_handshake(&data[5..len], ext_type, partial_ok)
}

/// Parity `TLSAdvanceToHostInSNI` (protocol.c:660-671): продвинуть
/// срез SNI-расширения к имени хоста; `Some` — (имя, длина).
fn tls_advance_to_host_in_sni(ext: &[u8]) -> Option<(&[u8], u16)> {
    // parity :665
    if ext.len() < 5 || ext[2] != 0 {
        return None;
    }
    let nll = u16::from_be_bytes([ext[0], ext[1]]);
    let slen = u16::from_be_bytes([ext[3], ext[4]]);
    // parity :668: `nll<(*slen+3) || nll>(*elen-2)`
    if (nll as usize) < slen as usize + 3 || nll as usize > ext.len() - 2 {
        return None;
    }
    // parity :669-670
    Some((&ext[5..], slen))
}

/// 6г(ii-a): SNI-позиция для `tls_mod` — `(ext_value_offset,
/// host_offset, slen)`. Композиция паритетных гейтов `TLSFindExt`
/// (protocol.c:648-659, `partial_ok=false` как в TLSMod :814) +
/// `TLSAdvanceToHostInSNI` (:660-671): имя хоста всегда смещено на
/// `ext+5` (parity :669-670), поэтому смещение хоста —
/// `ext_offset+5` без показательной арифметики по срезам.
pub(crate) fn tls_sni_location(data: &[u8]) -> Option<(usize, usize, u16)> {
    let (ext_off, ext) = tls_find_ext_with_offset(data, 0, false)?;
    let (_, slen) = tls_advance_to_host_in_sni(ext)?;
    Some((ext_off, ext_off + 5, slen))
}

/// Parity `TLSExtractHostFromExt` (protocol.c:672-687): имя хоста из
/// SNI-расширения (приведённое к нижнему регистру).
///
/// Divergence (structural): паритетная усечение под буфер вызывающего
/// (`len_host-1`) в Aeris не нужна — хосты owned ([`String`]/`Vec`).
fn tls_extract_host_from_ext(ext: &[u8]) -> Option<Vec<u8>> {
    let (name, slen) = tls_advance_to_host_in_sni(ext)?;
    Some(
        name[..slen as usize]
            .iter()
            .map(|b| b.to_ascii_lowercase())
            .collect(),
    )
}

/// Parity `TLSHelloExtractHost` (protocol.c:688-696): SNI-хост из
/// полной TLS-записи.
pub fn tls_hello_extract_host(data: &[u8], partial_ok: bool) -> Option<Vec<u8>> {
    let ext = tls_find_ext(data, 0, partial_ok)?;
    tls_extract_host_from_ext(ext)
}

/// Parity `TLSHelloExtractHostFromHandshake` (protocol.c:697-705):
/// SNI-хост из handshake-тела.
pub fn tls_hello_extract_host_from_handshake(data: &[u8], partial_ok: bool) -> Option<Vec<u8>> {
    let ext = tls_find_ext_in_handshake(data, 0, partial_ok)?;
    tls_extract_host_from_ext(ext)
}

// ---------------------------------------------------------------------------
// Position markers — parity protocol.c:112-248, :418-458, :707-741 +
// protocol.h:70-98 (10e-единца 6г(i)).
// ---------------------------------------------------------------------------

/// Parity `t_marker` (protocol.h:70-81).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TMarker {
    Abs,
    Host,
    HostEnd,
    HostSld,
    HostMidSld,
    HostEndSld,
    HttpMethod,
    ExtLen,
    SniExt,
}

/// Parity `posmarker_names` (protocol.c:112) — the enum order IS the
/// index order (parity `posmarker_from_name` via `str_index`).
const POS_MARKER_NAMES: [&str; 9] = [
    "abs", "host", "endhost", "sld", "midsld", "endsld", "method", "extlen", "sniext",
];

const POS_MARKER_VARIANTS: [TMarker; 9] = [
    TMarker::Abs,
    TMarker::Host,
    TMarker::HostEnd,
    TMarker::HostSld,
    TMarker::HostMidSld,
    TMarker::HostEndSld,
    TMarker::HttpMethod,
    TMarker::ExtLen,
    TMarker::SniExt,
];

/// Parity `struct proto_pos` (protocol.h:82-86).
#[derive(Clone, Copy)]
pub struct ProtoPos {
    pub pos: i16,
    pub marker: TMarker,
}

/// Parity `POS_NOT_FOUND` (protocol.h:93).
pub const POS_NOT_FOUND: isize = -1;

/// Parity `parse_int16` (helpers.c:750-759): the `atoi`-prefix parse
/// (optional sign + digits, stopping at the first non-digit) with the
/// int16 overflow gate (`*v == i`).
///
/// Divergence (safety): `atoi` overflow is UB in the reference; Aeris
/// saturates deterministically at the i32 range before the i16 gate.
fn parse_int16_compat(s: &[u8]) -> Option<i16> {
    // parity :752: the first-char guard
    let first = *s.first()?;
    if first != b'+' && first != b'-' && !first.is_ascii_digit() {
        return None;
    }
    let mut i = 0usize;
    let sign = if first == b'-' { -1i64 } else { 1i64 };
    if first == b'+' || first == b'-' {
        i = 1;
    }
    let mut acc: i64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        acc = acc * 10 + (s[i] - b'0') as i64;
        i += 1;
    }
    let v = sign * acc;
    // parity :754-756: `int i = atoi(p); *v = (int16_t)i; return *v==i;`
    let v32 = v.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let v16 = v32 as i16;
    if v16 as i32 == v32 {
        Some(v16)
    } else {
        None // parity: the overflow check fails
    }
}

/// Parity `posmarker_parse` (protocol.c:123-148): a bare integer →
/// [`TMarker::Abs`]; otherwise `name[+/-pos]` (the name stops at the
/// first sign byte; a missing suffix means pos=0).
pub fn posmarker_parse(s: &[u8]) -> Option<ProtoPos> {
    if let Some(pos) = parse_int16_compat(s) {
        return Some(ProtoPos {
            pos,
            marker: TMarker::Abs,
        });
    }
    // parity :136: the name = prefix up to the first '+'/'-'
    let end = s
        .iter()
        .position(|&c| c == b'+' || c == b'-')
        .unwrap_or(s.len());
    if end >= 32 {
        return None; // parity :137: `sm[32]` overflow guard
    }
    let name = std::str::from_utf8(&s[..end]).ok()?;
    let idx = POS_MARKER_NAMES.iter().position(|n| *n == name)?;
    let pos = if end < s.len() {
        parse_int16_compat(&s[end..])?
    } else {
        0
    };
    Some(ProtoPos {
        pos,
        marker: POS_MARKER_VARIANTS[idx],
    })
}

/// Parity `posmarker_list_parse` (protocol.c:149-180): the
/// comma-separated marker list (each element < 32 bytes); an empty
/// string → an empty list; more than `max` elements → None.
pub fn posmarker_list_parse(s: &[u8], max: usize) -> Option<Vec<ProtoPos>> {
    if s.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    loop {
        let comma = s[start..]
            .iter()
            .position(|&c| c == b',')
            .map(|i| start + i);
        // parity :164-170: the element slice (comma-terminated or to end)
        let sm = match comma {
            Some(e) => &s[start..e],
            None => &s[start..],
        };
        if sm.len() >= 32 {
            return None; // parity :165-166: `sm[32]` overflow guard
        }
        out.push(posmarker_parse(sm)?);
        match comma {
            Some(e) => {
                if out.len() >= max {
                    return None; // parity: the loop bound reached, string remains
                }
                start = e + 1;
            }
            None => return Some(out),
        }
    }
}

/// Parity `CheckPos` (protocol.c:182-185).
fn check_pos(sz: usize, offset: isize) -> Option<usize> {
    if offset >= 0 && (offset as usize) < sz {
        Some(offset as usize)
    } else {
        None
    }
}

/// Parity `AnyProtoPos` (protocol.c:186-197): only the absolute
/// marker resolves (negative offsets count from the end).
fn any_proto_pos(marker: TMarker, pos: i16, _data: &[u8], sz: usize) -> Option<usize> {
    match marker {
        TMarker::Abs => {
            let offset = if pos < 0 {
                sz as isize + pos as isize
            } else {
                pos as isize
            };
            check_pos(sz, offset)
        }
        _ => None,
    }
}

/// Parity `HostPos` (protocol.c:198-224): the host-relative markers
/// over the `(offset_host, len_host)` span.
fn host_pos(
    marker: TMarker,
    pos: i16,
    data: &[u8],
    sz: usize,
    offset_host: usize,
    len_host: usize,
) -> Option<usize> {
    let offset = match marker {
        // parity :206-211: the pos lands in the final CheckPos below
        TMarker::Host => offset_host as isize,
        TMarker::HostEnd => offset_host as isize + len_host as isize,
        TMarker::HostSld | TMarker::HostMidSld | TMarker::HostEndSld => {
            // parity :215: the span fits + the label resolves
            if offset_host + len_host > sz {
                return None;
            }
            let (lstart, label) = find_nld_idx(&data[offset_host..offset_host + len_host], 2)?;
            let start = (offset_host + lstart) as isize;
            let slen = label.len() as isize;
            // parity :217: SLD → the label start; ENDSLD → past it;
            // MIDSLD → the middle (a single-char label skips itself)
            match marker {
                TMarker::HostSld => start,
                TMarker::HostEndSld => start + slen,
                _ => {
                    if slen == 1 {
                        start + 1
                    } else {
                        start + slen / 2
                    }
                }
            }
        }
        _ => return None,
    };
    check_pos(sz, offset + pos as isize)
}

/// Parity `FindHostIn` + `HttpFindHost` (protocol.c:283-324): the
/// offset of the `Host:` header value start (the parity `++` in
/// `HttpFindHost` skips the `\n` the scanner matched on).
fn http_find_host(data: &[u8]) -> Option<usize> {
    if data.len() < 6 {
        return None;
    }
    // parity :297-298: `bs -= 6; for(pos=0; pos<=bs; pos++)`
    let budget = data.len() - 6;
    for pos in 0..=budget {
        let p = &data[pos..];
        // parity IsHostAt (:283-292): case-insensitive "Host:"
        if p[0] == b'\n'
            && p[1].eq_ignore_ascii_case(&b'H')
            && p[2].eq_ignore_ascii_case(&b'o')
            && p[3].eq_ignore_ascii_case(&b's')
            && p[4].eq_ignore_ascii_case(&b't')
            && p[5] == b':'
        {
            return Some(pos + 1);
        }
    }
    None
}

/// Parity `HttpPos` (protocol.c:418-458).
pub fn http_pos(marker: TMarker, pos: i16, data: &[u8], sz: usize) -> Option<usize> {
    match marker {
        TMarker::HttpMethod => {
            // parity :429-436: recognize some tpws pre-applied hacks
            if sz < 12 {
                return None; // parity :430: `if (sz<12) break;`
            }
            let mut m = 0usize;
            if data[0] == b'\n' || data[0] == b'\r' {
                m += 1;
            }
            if data[m] == b'\n' || data[m] == b'\r' {
                m += 1;
            }
            // parity :433-434: max method length is PROPPATCH
            let mut i = 0;
            while i < 9 && data[m + i].is_ascii_uppercase() {
                i += 1;
            }
            if i < 3 || data[m + i] != b' ' {
                return None;
            }
            check_pos(sz, m as isize + pos as isize)
        }
        TMarker::Host
        | TMarker::HostEnd
        | TMarker::HostSld
        | TMarker::HostMidSld
        | TMarker::HostEndSld => {
            let h = http_find_host(data)?;
            if h + 7 >= sz {
                return None; // parity :442: `(host-data+7) < sz`
            }
            // parity :444-445: `host+=5` (the value start), skip one space/tab
            let mut v = h + 5;
            if data[v] == b' ' || data[v] == b'\t' {
                v += 1;
            }
            let offset_host = v;
            // parity :447-450: the host span ends at CRLF (PM_HOST: zero)
            let len_host = if marker != TMarker::Host {
                let mut l = 0usize;
                while offset_host + l < sz
                    && data[offset_host + l] != b'\r'
                    && data[offset_host + l] != b'\n'
                {
                    l += 1;
                }
                l
            } else {
                0
            };
            host_pos(marker, pos, data, sz, offset_host, len_host)
        }
        _ => any_proto_pos(marker, pos, data, sz),
    }
}

/// Offset-aware parity `TLSFindExt` (protocol.c:648-659): `(offset in
/// `data`, ext slice)` — the posmarker surface needs the position,
/// which the slice-returning [`tls_find_ext`] cannot provide.
/// `pub(crate)`: the 6г(ii-a) `tls_mod` padencap branch needs the
/// padding-extension position too (protocol.c:925-933).
pub(crate) fn tls_find_ext_with_offset(
    data: &[u8],
    ext_type: u16,
    partial_ok: bool,
) -> Option<(usize, &[u8])> {
    // parity :655
    if !is_tls_hello(data, None, partial_ok) {
        return None;
    }
    // parity :656-657: `if (reclen<len) len=reclen;`
    let Some(reclen) = tls_record_len(data) else {
        return None; // недостижимо: гейт :655 гарантирует len >= 6
    };
    let len = data.len().min(reclen);
    // parity :658: the handshake body starts at +5
    let hs = &data[5..len];
    let off = tls_find_ext_len_offset_in_handshake(hs)?;
    let rest0 = &hs[off..];
    // гейт :576 гарантирует len >= off+2
    let blob_len = u16::from_be_bytes([rest0[0], rest0[1]]) as usize;
    let mut rest = &rest0[2..];
    // parity :620-627: the budget clamp
    let mut l = if partial_ok {
        blob_len.min(rest.len())
    } else {
        if rest.len() < blob_len {
            return None;
        }
        blob_len
    };
    // parity :628-644: the extension walk (offset = 5 + off + 2 +
    // the bytes consumed before this extension's value)
    let mut consumed = 0usize;
    while l >= 4 {
        let etype = u16::from_be_bytes([rest[0], rest[1]]);
        let elen = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        rest = &rest[4..];
        l -= 4;
        consumed += 4;
        if l < elen {
            break;
        }
        if etype == ext_type {
            let (ext, _) = rest.split_at(elen);
            return Some((5 + off + 2 + consumed, ext));
        }
        rest = &rest[elen..];
        l -= elen;
        consumed += elen;
    }
    None
}

/// Parity `TLSPos` (protocol.c:707-741).
pub fn tls_pos(marker: TMarker, pos: i16, data: &[u8], sz: usize) -> Option<usize> {
    match marker {
        TMarker::Host
        | TMarker::HostEnd
        | TMarker::HostSld
        | TMarker::HostMidSld
        | TMarker::HostEndSld
        | TMarker::SniExt => {
            // parity :721: TLSFindExt(..., partial_ok=true)
            let (ext_off, ext) = tls_find_ext_with_offset(data, 0, true)?;
            if marker == TMarker::SniExt {
                return check_pos(sz, ext_off as isize + pos as isize);
            }
            // parity :729-732: advance to the host name; the offset is
            // the ADVANCED ext position (name start)
            let (_name, slen) = tls_advance_to_host_in_sni(ext)?;
            host_pos(marker, pos, data, sz, ext_off + 5, slen as usize)
        }
        TMarker::ExtLen => {
            // parity :736-737: TLSFindExtLen → CheckPos(offset+pos)
            let off = tls_find_ext_len(data)?;
            check_pos(sz, off as isize + pos as isize)
        }
        _ => any_proto_pos(marker, pos, data, sz),
    }
}

/// Parity `ResolvePos` (protocol.c:225-236): the marker dispatch over
/// the payload type.
pub fn resolve_pos(data: &[u8], l7payload: L7Payload, sp: &ProtoPos) -> Option<usize> {
    match l7payload {
        L7Payload::HttpReq => http_pos(sp.marker, sp.pos, data, data.len()),
        L7Payload::TlsClientHello => tls_pos(sp.marker, sp.pos, data, data.len()),
        _ => any_proto_pos(sp.marker, sp.pos, data, data.len()),
    }
}

/// Parity `ResolveMultiPos` (protocol.c:237-248): resolve every
/// marker, drop the misses, sort + dedup (parity `qsort_ssize_t` +
/// `unique_ssize_t`, helpers.c:20-55).
pub fn resolve_multi_pos(data: &[u8], l7payload: L7Payload, markers: &[ProtoPos]) -> Vec<usize> {
    let mut pos: Vec<usize> = markers
        .iter()
        .filter_map(|m| resolve_pos(data, l7payload, m))
        .collect();
    pos.sort_unstable();
    pos.dedup();
    pos
}

// ---------------------------------------------------------------------------
// XMPP testers — parity protocol.c:1408-1423.
// ---------------------------------------------------------------------------

const XMPP_STREAM: &[u8] = b"<stream:stream ";
const XML_DECL: &[u8] = b"<?xml ";

/// Parity `IsXMPPStream` (protocol.c:1408-1411): прямой префикс ИЛИ
/// XML-декларация с stream-тегом далее.
///
/// Parity-квоум: бюджет memmem — `len-21` (поиск тега начинается с
/// байта 21, а не 6 — арифметика референса транскрибирована буквально).
pub fn is_xmpp_stream(data: &[u8]) -> bool {
    (data.len() >= 16 && data.starts_with(XMPP_STREAM))
        || (data.len() >= 36
            && data.starts_with(XML_DECL)
            && data[21..].windows(15).any(|w| w == XMPP_STREAM))
}

/// Parity `IsXMPPStartTLS` (protocol.c:1412-1415).
pub fn is_xmpp_starttls(data: &[u8]) -> bool {
    data.len() >= 10 && data.starts_with(b"<starttls ")
}

/// Parity `IsXMPPProceedTLS` (protocol.c:1416-1419).
pub fn is_xmpp_proceed_tls(data: &[u8]) -> bool {
    data.len() >= 9 && data.starts_with(b"<proceed ")
}

/// Parity `IsXMPPFeatures` (protocol.c:1420-1423).
///
/// Parity-квоум: префикс 16 байт, а гейт требует len>=17.
pub fn is_xmpp_features(data: &[u8]) -> bool {
    data.len() >= 17 && data.starts_with(b"<stream:features")
}

// ---------------------------------------------------------------------------
// BT / MTProto — parity protocol.c:1529-1533 / :1486-1508.
// ---------------------------------------------------------------------------

/// Parity `IsBTHandshake` (protocol.c:1529-1533): минимум 68 байт
/// (1+19+8+20+20) + pstrlen-префикс имени протокола.
pub fn is_bt_handshake(data: &[u8]) -> bool {
    data.len() >= 68 && data.starts_with(b"\x13BitTorrent protocol")
}

/// Parity `ctr_add` (crypto/aes-ctr.c @ b2be05b5b98 — каталог `crypto/`
/// ОТСУТСТВУЕТ в чекауте референса; семантика установлена по апстрим-
/// исходнику): прибавление `add` к МЛАДШИМ 64 битам 16-байтового
/// big-endian счётчика, с переносом в СТАРШИЕ 64 бита при overflow.
fn ctr_add_low64(ctr: &mut [u8; 16], add: u64) {
    let lsw = u64::from_be_bytes(ctr[8..16].try_into().unwrap());
    let (sum, overflow) = lsw.overflowing_add(add);
    ctr[8..16].copy_from_slice(&sum.to_be_bytes());
    if overflow {
        let hsw = u64::from_be_bytes(ctr[0..8].try_into().unwrap());
        ctr[0..8].copy_from_slice(&hsw.wrapping_add(1).to_be_bytes());
    }
}

/// Parity `IsMTProto` (protocol.c:1486-1508): детекция MTProto-
/// initial-пакета — ОДИН блок AES-256 вместо 4-блочного CTR-прохода
/// из закомментированного оригинала (:1490-1494 — эквивалентность
/// оптимизации: байты 56..60 попадают в 4-й счётный блок, офсет 8).
///
/// Раскладка: ключ = data[8..40], счётчик/IV = data[40..56],
/// проверяемые байты = data[56..60]; гейт `len >= 64`.
///
/// Divergences: референс XOR'ит через нативный `uint32_t`-каст (с
/// GCC-атрибутом `no-strict-aliasing`) — Aeris XOR'ит побайтово
/// (эндиань-независимо, результат эквивалентен); ветка провала
/// `aes_setkey` недостижима при точном 32-байтовом срезе.
pub fn is_mtproto(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }
    // parity :1499-1500: iv = data[40..56]; ctr_add(iv, 3)
    let mut iv: [u8; 16] = data[40..56].try_into().unwrap();
    ctr_add_low64(&mut iv, 3);
    // parity :1501: AES-256 ENCRYPT одного блока (ключ = data[8..40])
    let Ok(enc) = <Aes256 as KeyInit>::new_from_slice(&data[8..40]) else {
        return false; // недостижимо: срез ровно 32 байт
    };
    let mut block: cipher::Block<Aes256> = iv.into();
    enc.encrypt_block(&mut block);
    // parity :1503-1504: decrypt[8..12] ^= data[56..60]; == EF EF EF EF
    (0..4).all(|i| block[8 + i] ^ data[56 + i] == 0xEF)
}

// ---------------------------------------------------------------------------
// UDP-пробы — parity protocol.c:1367-1404 (`IsQUICInitial`), :1426-1482
// (DNS/WireGuard/DHT/Discord/STUN), :1510-1538 (DTLS/UTP) + UDP-массив
// проб desync.c:1736-1755. 10e-единца UDP-1(b).
// ---------------------------------------------------------------------------

/// Parity `IsQUICInitial` (protocol.c:1367-1404): QUIC Initial —
/// длинный заголовок, фикс-нибл по версии (v1: `0xC0`, v2: `0xD0`),
/// вменяемая структура DCID/SCID/token/payload-length.
///
/// Дивергенции:
/// - строгость гейтов — паритет как есть: `>=` на :1384/:1391/:1394,
///   `>` на :1391/:1398/:1401;
/// - `offset` — u64 (паритет); индексы через `as usize`: каждый
///   читающий гейт гарантирует `offset < len` (x64: сужение
///   отсутств); арифметика без переполнения — слагаемые ограничены
///   гейтами до сложения;
/// - `tvb_get_varint` — тотальный (дивергенция 2 [`crate::quic`]):
///   `None` — страховка, недостижима при пройденных гейтах
///   (`offset + tvb_get_size(...) <= len` ⇒ достаточность среза).
pub fn is_quic_initial(data: &[u8]) -> bool {
    // parity :1369-1371: слишком короткие пакеты — правдоподобно не initials
    if data.len() < 128 {
        return false;
    }

    // parity :1373-1374: драфт-версия >= 11
    let ver = quic::quic_extract_version(data);
    if quic::quic_draft_version(ver) < 11 {
        return false;
    }

    // parity :1376: фикс-нибл — v2: 0xD0, иначе: 0xC0
    let fixed = if quic::is_quic_v2(ver) { 0xD0u8 } else { 0xC0 };
    if data[0] & 0xF0 != fixed {
        return false;
    }

    // parity :1378: смещение (u64 — паритет)
    let mut offset: u64 = 5;
    let len = data.len() as u64;

    // parity :1380-1384: DCID
    if usize::from(data[offset as usize]) > quic::QUIC_MAX_CID_LEN {
        return false;
    }
    offset += 1 + u64::from(data[offset as usize]);
    if offset >= len {
        return false;
    }

    // parity :1386-1388: SCID
    if usize::from(data[offset as usize]) > quic::QUIC_MAX_CID_LEN {
        return false;
    }
    offset += 1 + u64::from(data[offset as usize]);

    // parity :1390-1394: длина токена
    if offset >= len || offset + quic::tvb_get_size(data[offset as usize]) as u64 > len {
        return false;
    }
    let Some((sz, adv)) = quic::tvb_get_varint(&data[offset as usize..]) else {
        return false; // страховка (дивергенция 2): недостижимо при гейте
    };
    offset += adv as u64 + sz;
    if offset >= len {
        return false;
    }

    // parity :1396-1401: длина payload
    let sz2 = quic::tvb_get_size(data[offset as usize]) as u64;
    if offset + sz2 > len {
        return false;
    }
    let Some((sz, _)) = quic::tvb_get_varint(&data[offset as usize..]) else {
        return false; // страховка: недостижимо при гейте
    };
    offset += sz2 + sz;
    // parity :1401: строгость `>` (НЕ `>=`, как на :1394) — как есть
    offset <= len
}

/// Parity `IsDNSQuery` (protocol.c:1426-1431): сообщение — запрос,
/// тип стандартный, вопросов 1, ответов 0, авторитетных 0,
/// дополнительных <= 3 (OPT и подобное).
///
/// Примечание: лимит RFC 1035 в 512 байт может игнорироваться
/// клиентами или серверами (:1429) — гейта длины нет.
pub fn is_dns_query(data: &[u8]) -> bool {
    data.len() >= 12
        && data[2] & 0xFE == 0
        && data[4..10] == [0x00, 0x01, 0x00, 0x00, 0x00, 0x00]
        && u16::from_be_bytes([data[10], data[11]]) <= 3
}

/// Parity `IsDNSResponse` (protocol.c:1432-1437): сообщение — ответ,
/// тип стандартный, вопросов 1, ответов <= 100, авторитетных <= 100,
/// дополнительных <= 100.
pub fn is_dns_response(data: &[u8]) -> bool {
    data.len() >= 12
        && data[2] & 0xF8 == 0x80
        && u16::from_be_bytes([data[4], data[5]]) == 1
        && u16::from_be_bytes([data[6], data[7]]) <= 100
        && u16::from_be_bytes([data[8], data[9]]) <= 100
        && u16::from_be_bytes([data[10], data[11]]) <= 100
}

/// Parity `IsWireguardHandshakeInitiation` (protocol.c:1438-1441):
/// тип 1, ровно 148 байт.
pub fn is_wireguard_handshake_initiation(data: &[u8]) -> bool {
    data.len() == 148 && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == 0x0100_0000
}

/// Parity `IsWireguardHandshakeResponse` (protocol.c:1442-1445):
/// тип 2, ровно 92 байта.
pub fn is_wireguard_handshake_response(data: &[u8]) -> bool {
    data.len() == 92 && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == 0x0200_0000
}

/// Parity `IsWireguardHandshakeCookie` (protocol.c:1446-1449):
/// тип 3, ровно 64 байта.
pub fn is_wireguard_handshake_cookie(data: &[u8]) -> bool {
    data.len() == 64 && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == 0x0300_0000
}

/// Parity `IsWireguardData` (protocol.c:1450-1454): тип 4, >= 52 байт
/// (16 заголовок WG + минимум 20 зашифрованного IPv4-заголовка +
/// 16-байтовый auth-тег).
pub fn is_wireguard_data(data: &[u8]) -> bool {
    data.len() >= 52 && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == 0x0400_0000
}

/// Parity `IsWireguardKeepalive` (protocol.c:1455-1458): тип 4,
/// ровно 32 байта.
pub fn is_wireguard_keepalive(data: &[u8]) -> bool {
    data.len() == 32 && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == 0x0400_0000
}

/// Parity `IsDht` (protocol.c:1459-1466): bencode-запрос DHT —
/// `d...e` с парами `1ad`/`1rd`/`2ip`/`1el` на офсетах 1/3/4.
pub fn is_dht(data: &[u8]) -> bool {
    data.len() >= 5
        && data[0] == b'd'
        && data[2] == b':'
        && data[data.len() - 1] == b'e'
        && ((data[1] == b'1' && data[3] == b'a' && data[4] == b'd')
            || (data[1] == b'1' && data[3] == b'r' && data[4] == b'd')
            || (data[1] == b'2' && data[3] == b'i' && data[4] == b'p')
            || (data[1] == b'1' && data[3] == b'e' && data[4] == b'l'))
}

/// Parity `IsDiscordIpDiscoveryRequest` (protocol.c:1467-1474):
/// запрос Discord IP Discovery — 74 байта, заголовок `[0,1,0,70]`,
/// 64 нулевых байта по офсету 8 (адрес в запросе НЕ установлен).
pub fn is_discord_ip_discovery_request(data: &[u8]) -> bool {
    data.len() == 74
        && data[0] == 0
        && data[1] == 1
        && data[2] == 0
        && data[3] == 70
        && data[8..72].iter().all(|&b| b == 0)
}

/// Parity `IsStunMessage` (protocol.c:1475-1482): STUN —
/// старшие 2 бита нулевые, поле длины кратно 4, magic cookie
/// `0x2112A442` по офсету 4, поле длины <= остатка после 20-байтового
/// заголовка.
pub fn is_stun_message(data: &[u8]) -> bool {
    data.len() >= 20
        && data[0] & 0xC0 == 0
        && data[3] & 3 == 0
        && u32::from_be_bytes([data[4], data[5], data[6], data[7]]) == 0x2112_A442
        && usize::from(u16::from_be_bytes([data[2], data[3]])) <= data.len() - 20
}

/// Parity `IsDTLS` (protocol.c:1510-1519): контент-тип 0x14..0x17
/// (Handshake/ChangeCipherSpec/ApplicationData/Alert), версия из
/// таблицы (FEFF/FDFD/FDFC/0100), заявленная длина + 13 <= длины
/// пакета. Приватный хелпер: в массиве проб участвуют только
/// Client/Server-варианты.
fn is_dtls(data: &[u8]) -> bool {
    data.len() > 13
        && (0x14..=0x17).contains(&data[0])
        && ((data[1] == 0xFE && matches!(data[2], 0xFF | 0xFD | 0xFC))
            || (data[1] == 0x01 && data[2] == 0x00))
        && usize::from(u16::from_be_bytes([data[11], data[12]])) + 13 <= data.len()
}

/// Parity `IsDTLSClientHello` (protocol.c:1520-1523): DTLS + тип 0x16
/// +Handshake-тип 1 по офсету 13.
pub fn is_dtls_client_hello(data: &[u8]) -> bool {
    is_dtls(data) && data[0] == 0x16 && data[13] == 1
}

/// Parity `IsDTLSServerHello` (protocol.c:1524-1527): DTLS + тип 0x16
/// +Handshake-тип 2 по офсету 13.
pub fn is_dtls_server_hello(data: &[u8]) -> bool {
    is_dtls(data) && data[0] == 0x16 && data[13] == 2
}

/// Parity `IsUTP_BTHandshake` (protocol.c:1534-1538): uTP-хендшейк
/// BitTorrent — 20 байт uTP-заголовка + имя протокола
/// (`\x13BitTorrent protocol`) по офсету 20; минимум 88 байт
/// (20+1+19+8+20+20).
pub fn is_utp_bt_handshake(data: &[u8]) -> bool {
    data.len() >= 88 && data[0] == 0x01 && data[20..40] == b"\x13BitTorrent protocol"[..]
}

/// Parity `udp_standard_protocol_probe` (desync.c:1736-1755): UDP-массив
/// проб — первое попадание побеждает (паритет [`protocol_probe`] :30-46).
///
/// Дивергенция (структурная): эталон — статик-хелпер, собирающий массив
/// на стеке вызова; здесь — публичная функция семейства [`ProtocolProbe`]
/// (размещена рядом с тестерами — решение 1 ПЛАНА единицы).
/// `payload_disable` — явный параметр (дисциплина [`protocol_probe`]:
/// эталон читает глобальные params).
pub fn udp_standard_protocol_probe(
    payload_disable: L7PMask,
    data: &[u8],
    ctrack: Option<&mut Track>,
    l7proto: &mut L7Proto,
    l7payload: &mut L7Payload,
) {
    // parity :1738-1752: 14 записей; единственная `l7match=true` —
    // WireguardData (:1752).
    const TESTERS: [ProtocolProbe; 14] = [
        ProtocolProbe {
            l7p: L7Payload::QuicInitial,
            l7: L7Proto::Quic,
            check: is_quic_initial,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::DiscordIpDiscovery,
            l7: L7Proto::Discord,
            check: is_discord_ip_discovery_request,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::Stun,
            l7: L7Proto::Stun,
            check: is_stun_message,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::DnsQuery,
            l7: L7Proto::Dns,
            check: is_dns_query,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::DnsResponse,
            l7: L7Proto::Dns,
            check: is_dns_response,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::Dht,
            l7: L7Proto::Dht,
            check: is_dht,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::DtlsClientHello,
            l7: L7Proto::Dtls,
            check: is_dtls_client_hello,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::DtlsServerHello,
            l7: L7Proto::Dtls,
            check: is_dtls_server_hello,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::UtpBtHandshake,
            l7: L7Proto::UtpBt,
            check: is_utp_bt_handshake,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::WireguardInitiation,
            l7: L7Proto::Wireguard,
            check: is_wireguard_handshake_initiation,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::WireguardResponse,
            l7: L7Proto::Wireguard,
            check: is_wireguard_handshake_response,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::WireguardCookie,
            l7: L7Proto::Wireguard,
            check: is_wireguard_handshake_cookie,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::WireguardKeepalive,
            l7: L7Proto::Wireguard,
            check: is_wireguard_keepalive,
            l7match: false,
        },
        ProtocolProbe {
            l7p: L7Payload::WireguardData,
            l7: L7Proto::Wireguard,
            check: is_wireguard_data,
            l7match: true,
        },
    ];

    protocol_probe(&TESTERS, payload_disable, data, ctrack, l7proto, l7payload);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l7::PAYLOAD_DISABLE_DEFAULT;

    // -- helpers -----------------------------------------------------------

    /// Minimal TLS ClientHello record (full, с SNI-расширением).
    ///
    /// Wire-раскладка handshake-тела (паритет-гейты :538-579):
    /// type(1) + len24(3) + version(2) + random(32) + sid_len(1)=0 +
    /// cs_len(2)=2 + suites(2) + cm_len(1)=1 + method(1) + ext_len(2)
    /// + SNI-ext. Extensions-офсет = 45.
    fn tls_ch_with_sni(host: &[u8]) -> Vec<u8> {
        // SNI extension VALUE (RFC 6066): [list_len(2)][type=0(1)]
        // [name_len(2)][name]
        let name_list_len = (3 + host.len()) as u16;
        let mut value = Vec::new();
        value.extend_from_slice(&name_list_len.to_be_bytes());
        value.push(0x00); // server name type: host_name
        value.extend_from_slice(&(host.len() as u16).to_be_bytes());
        value.extend_from_slice(host);
        // extension: type 0 + length + value
        let mut ext = vec![0x00, 0x00];
        ext.extend_from_slice(&(value.len() as u16).to_be_bytes());
        ext.extend_from_slice(&value);
        // handshake body
        let mut hs = vec![0x01];
        hs.extend_from_slice(&[0x00, 0x00, 0x00]); // len24 placeholder
        hs.extend_from_slice(&[0x03, 0x03]); // version
        hs.extend_from_slice(&[0xAA; 32]); // random
        hs.push(0x00); // sid_len = 0
        hs.extend_from_slice(&2u16.to_be_bytes()); // cipher suites length
        hs.extend_from_slice(&[0xC0, 0x2F]); // one suite
        hs.push(0x01); // compression methods length
        hs.push(0x00); // null compression
        // ExtensionsLength = 4 (type+len заголовок экстипа) + значение —
        // паритет-трейс protocol.c:632-633 вычитает заголовок из бюджета
        hs.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        // handshake length (24-bit BE) = тело без 4-байтового заголовка
        let hs_len = hs.len() - 4;
        hs[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
        // record header: 0x16 0x03 0x01 + len16
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// ServerHello-тело с пустым расширениями-полем: реальный TLS-
    /// формат (cipher 2 байта БЕЗ длины + один comp-метод БЕЗ длины) —
    /// Extensions-офсет = 42 (паритет-трейс :559-578).
    fn tls_server_hello_body() -> Vec<u8> {
        let mut hs = vec![0x02];
        hs.extend_from_slice(&[0x00, 0x00, 0x00]); // len24 placeholder
        hs.extend_from_slice(&[0x03, 0x03]); // version
        hs.extend_from_slice(&[0xBB; 32]); // random
        hs.push(0x00); // sid_len = 0
        hs.extend_from_slice(&[0xC0, 0x2F]); // cipher suite (2 байта)
        hs.push(0x00); // compression method (1 байт)
        hs.extend_from_slice(&0u16.to_be_bytes()); // ext_len = 0
        let hs_len = hs.len() - 4;
        hs[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
        hs
    }

    // -- strncasestr / find_nld / strip_host_to_ip ---------------------------

    #[test]
    fn strncasestr_parity() {
        assert_eq!(strncasestr(b"Hello World", b"lo Wo"), Some(3));
        assert_eq!(strncasestr(b"Hello World", b"HELLO"), Some(0));
        assert_eq!(strncasestr(b"Hello", b"World"), None);
        // parity :88: пустой find — возвращает стартовый указатель
        assert_eq!(strncasestr(b"Hello", b""), Some(0));
        // needle длиннее стога
        assert_eq!(strncasestr(b"Hi", b"Hello"), None);
        // паритет :98/:100: toupper BOTH sides — «aA» находится на нуле
        assert_eq!(strncasestr(b"aaa", b"aA"), Some(0));
        // хвостовое вхождение (регистр игнорируется)
        assert_eq!(strncasestr(b"xaa", b"aA"), Some(1));
    }

    #[test]
    fn find_nld_parity() {
        // level=2: метка под последней точкой
        assert_eq!(find_nld(b"censor.net", 2), Some(&b"censor"[..]));
        assert_eq!(find_nld(b"a.b.c.d", 2), Some(&b"c"[..]));
        // level=3: метка между 2-й и 3-й точками справа
        assert_eq!(find_nld(b"a.b.c.d", 3), Some(&b"b"[..]));
        // «a.b»: одна точка — метка перед ней
        assert_eq!(find_nld(b"a.b", 2), Some(&b"a"[..]));
        // нет структуры / точка в нуле / level < 1 / пустой дом
        assert_eq!(find_nld(b"localhost", 2), None);
        assert_eq!(find_nld(b".example", 2), None);
        assert_eq!(find_nld(b"a.b.c.d", 0), None);
        assert_eq!(find_nld(b"", 2), None);
        // соседние точки — пустая метка (паритет len=0, true)
        assert_eq!(find_nld(b"a..b", 2), Some(&b""[..]));
    }

    #[test]
    fn strip_host_to_ip_parity() {
        // helpers.c:194-198 — документированные формы
        assert_eq!(
            strip_host_to_ip(b"       [fd00::1]"),
            (b"fd00::1".to_vec(), true)
        );
        assert_eq!(
            strip_host_to_ip(b"[fd00::1]:8000"),
            (b"fd00::1".to_vec(), true)
        );
        assert_eq!(
            strip_host_to_ip(b"127.0.0.1"),
            (b"127.0.0.1".to_vec(), true)
        );
        assert_eq!(
            strip_host_to_ip(b" 127.0.0.1:8000"),
            (b"127.0.0.1".to_vec(), true)
        );
        assert_eq!(
            strip_host_to_ip(b" vk.com:8000"),
            (b"vk.com".to_vec(), false)
        );
        // одиночный v6 без скобок/порта
        assert_eq!(strip_host_to_ip(b"fd00::1"), (b"fd00::1".to_vec(), true));
        assert_eq!(strip_host_to_ip(b"\t[::1]"), (b"::1".to_vec(), true));
        // '[' без ']' — паритет: host НЕ мутирован, false (:246)
        assert_eq!(
            strip_host_to_ip(b"[unclosed"),
            (b"[unclosed".to_vec(), false)
        );
        // не-IP формы
        assert_eq!(
            strip_host_to_ip(b"999.1.1.1"),
            (b"999.1.1.1".to_vec(), false)
        );
        assert_eq!(strip_host_to_ip(b""), (Vec::new(), false));
        assert_eq!(strip_host_to_ip(b"a"), (b"a".to_vec(), false));
    }

    // -- HTTP ----------------------------------------------------------------

    #[test]
    fn is_http_request_shapes() {
        assert!(is_http(b"GET /uri HTTP/1.1\r\n\r\n"));
        // паритет :280: остаточный бюджет РОВНО 10 («HTTP/1.0\r\n») —
        // гейт len<10 проходит, детектится
        assert!(is_http(b"POST /a HTTP/1.0\r\n"));
        // остаток 9 («HTTP/1.0\r») — НЕ детектится
        assert!(!is_http(b"POST /a HTTP/1.0\r"));
        assert!(is_http(b"POST /a HTTP/1.0 x"));
        assert!(is_http(b"HEAD / HTTP/1.0\r\nyy"));
        // нет метода / нет HTTP/1. / обрыв
        assert!(!is_http(b"BREW /x HTTP/1.1\r\n"));
        assert!(!is_http(b"GET /uri HTTP/2.0\r\n"));
        assert!(!is_http(b"GET /uri"));
        assert!(!is_http(b"GET\r\n/x HTTP/1.1"));
        assert!(!is_http(b"GE")); // len < 4
    }

    #[test]
    fn is_http_reply_and_code() {
        assert!(is_http_reply(b"HTTP/1.1 200 OK\r\n"));
        assert_eq!(http_reply_code(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert!(is_http_reply(b"HTTP/1.0 302 xx"));
        assert_eq!(http_reply_code(b"HTTP/1.0 302 xx"), Some(302));
        // паритет :329: len>14, x ∈ {0,1}, три цифры
        assert!(!is_http_reply(b"HTTP/1.1 200 x")); // 14 байт
        assert!(!is_http_reply(b"HTTP/1.2 200 xx"));
        assert!(!is_http_reply(b"HTTP/1.1 20a xx"));
        // тотальность http_reply_code (safety-дивергенция)
        assert_eq!(http_reply_code(b"short"), None);
        assert_eq!(http_reply_code(b"HTTP/1.1 20a xx"), None);
    }

    #[test]
    fn http_extract_header_and_host() {
        let req = b"GET / HTTP/1.1\r\nHost: Example.COM\r\n\r\n";
        assert_eq!(http_extract_host(req).as_deref(), Some(&b"example.com"[..]));
        // регистронезависимый поиск заголовка
        let resp = b"HTTP/1.1 302 x\r\nlocation: http://A/B\r\n\r\n";
        assert_eq!(
            http_extract_header(resp, b"\nLocation:").as_deref(),
            Some(&b"http://a/b"[..])
        );
        // пустой токен -> None (паритет :361)
        assert_eq!(http_extract_host(b"x\nHost: \r\ny"), None);
        // токен обрывается пробелом
        assert_eq!(
            http_extract_header(b"\nHost: a b\r\n", b"\nHost:").as_deref(),
            Some(&b"a"[..])
        );
        // отсутствующий заголовок
        assert_eq!(http_extract_host(b"x\r\ny\r\n"), None);
    }

    #[test]
    fn dpi_redirect_heuristic() {
        // домен -> другой домен: редирект
        let r302 = b"HTTP/1.1 302 Found\r\nLocation: http://other.com/page\r\n\r\n";
        assert!(http_reply_looks_like_dpi_redirect(
            r302,
            "censor.net",
            false
        ));
        // тот же домен (регистр не важен — strcasecmp-паритет)
        let r_same = b"HTTP/1.1 302 Found\r\nLocation: http://CENSOR.NET/x\r\n\r\n";
        assert!(!http_reply_looks_like_dpi_redirect(
            r_same,
            "censor.net",
            false
        ));
        // чужой код — false
        let r200 = b"HTTP/1.1 200 OK\r\nLocation: http://other.com/\r\n\r\n";
        assert!(!http_reply_looks_like_dpi_redirect(
            r200,
            "censor.net",
            false
        ));
        // 307 + https
        let r307 = b"HTTP/1.1 307 Temp\r\nLocation: https://different.org/x\r\n\r\n";
        assert!(http_reply_looks_like_dpi_redirect(
            r307,
            "censor.net",
            false
        ));
        // без схемы / пустой authority
        let r_noscheme = b"HTTP/1.1 302 F\r\nLocation: other.com/p\r\n\r\n";
        assert!(!http_reply_looks_like_dpi_redirect(
            r_noscheme,
            "censor.net",
            false
        ));
        let r_empty = b"HTTP/1.1 302 F\r\nLocation: http:///x\r\n\r\n";
        assert!(!http_reply_looks_like_dpi_redirect(
            r_empty,
            "censor.net",
            false
        ));
        // ip -> домен (несовпадение флаг-типа): редирект
        let r_ip = b"HTTP/1.1 302 F\r\nLocation: http://1.2.3.4/\r\n\r\n";
        assert!(http_reply_looks_like_dpi_redirect(
            r_ip,
            "censor.net",
            false
        ));
        // домен -> ip
        let r_toip = b"HTTP/1.1 302 F\r\nLocation: http://9.9.9.9/\r\n\r\n";
        assert!(http_reply_looks_like_dpi_redirect(r_toip, "1.2.3.5", true));
        // тот же IP-литерал: не редирект
        let r_sameip = b"HTTP/1.1 302 F\r\nLocation: http://1.2.3.5/\r\n\r\n";
        assert!(!http_reply_looks_like_dpi_redirect(
            r_sameip, "1.2.3.5", true
        ));
        // паритет :411-412: у оригинала нет SLD — редирект
        let r_nosld = b"HTTP/1.1 302 F\r\nLocation: http://other.com/\r\n\r\n";
        assert!(http_reply_looks_like_dpi_redirect(
            r_nosld,
            "localhost",
            false
        ));
        // паритет :409-410: у редиректа нет SLD — не редирект
        let r_nold = b"HTTP/1.1 302 F\r\nLocation: http://localhost/\r\n\r\n";
        assert!(!http_reply_looks_like_dpi_redirect(
            r_nold,
            "censor.net",
            false
        ));
        // пустой host
        assert!(!http_reply_looks_like_dpi_redirect(r302, "", false));
    }

    // -- TLS -----------------------------------------------------------------

    #[test]
    fn tls_length_functions_parity() {
        // handshake: type + len24 + version...
        let hs = [0x01u8, 0x00, 0x00, 0x10, 0x03, 0x03];
        assert_eq!(tls_handshake_data_len(&hs), Some(0x10));
        assert_eq!(tls_handshake_len(&hs), Some(0x14));
        assert!(!is_tls_handshake_full(&hs)); // 0x14 > 6
        assert!(is_tls_handshake_full(&[0u8; 20])); // len24=0 -> 4 <= 20
        assert_eq!(tls_handshake_data_len(&[0x01, 0x00]), None); // коротко
        // record: 0x16 0x03 0x01 + len16
        let rec = [0x16u8, 0x03, 0x01, 0x00, 0x05];
        assert_eq!(tls_record_data_len(&rec), Some(5));
        assert_eq!(tls_record_len(&rec), Some(10));
        assert!(!is_tls_record_full(&rec));
        assert!(is_tls_record_full(&[0u8; 10]));
    }

    #[test]
    fn tls_hello_detection_parity() {
        let ch = tls_ch_with_sni(b"www.example.com");
        // полная запись
        assert!(is_tls_client_hello(&ch, false));
        assert!(is_tls_client_hello_partial(&ch));
        assert!(!is_tls_server_hello_partial(&ch)); // тип не совпал
        // частичный буфер (обрыв внутри тела)
        let truncated = &ch[..20];
        assert!(is_tls_client_hello_partial(truncated));
        assert!(!is_tls_client_hello(truncated, false)); // не полная
        // гейт версии записи :526 (data[2] <= 0x03)
        let mut bad_ver = ch.clone();
        bad_ver[2] = 0x04;
        assert!(!is_tls_client_hello_partial(&bad_ver));
        // handshake-уровень
        let hs = &ch[5..];
        assert!(is_tls_handshake_client_hello(hs, false));
        assert!(!is_tls_handshake_server_hello(hs, false));
        assert!(is_tls_handshake_hello(hs, None, false));
        // серверный SH: тип 0x02
        let sh = tls_server_hello_body();
        assert!(is_tls_handshake_server_hello(&sh, false));
        assert!(!is_tls_handshake_client_hello(&sh, false));
    }

    #[test]
    fn tls_find_ext_len_offset_client_server() {
        // клиент: sid(0) + cs_len(2)+suites(2) + cm_len(1)+method(1)
        // -> офсет ExtensionsLength = 45
        let ch = tls_ch_with_sni(b"x");
        let hs = &ch[5..];
        assert_eq!(tls_find_ext_len_offset_in_handshake(hs), Some(45));
        // полный контекст записи: +5
        assert_eq!(tls_find_ext_len(&ch), Some(50));
        // сервер: sid(0) + cipher(2) + method(1) -> офсет 42
        let sh = tls_server_hello_body();
        assert_eq!(tls_find_ext_len_offset_in_handshake(&sh), Some(42));
        // короткий буфер — гейты отклоняют
        assert_eq!(tls_find_ext_len_offset_in_handshake(&hs[..44]), None);
        assert_eq!(tls_find_ext_len(&ch[..4]), None);
    }

    #[test]
    fn tls_find_ext_walk() {
        let ch = tls_ch_with_sni(b"www.example.com");
        let hs = &ch[5..];
        // SNI (тип 0) найдено — значение расширения
        let ext = tls_find_ext_in_handshake(hs, 0, false).unwrap();
        // значение = [list_len(2)][type(1)][name_len(2)][name]
        assert_eq!(ext.len(), 5 + "www.example.com".len());
        assert_eq!(&ext[5..], b"www.example.com");
        // отсутствующий тип
        assert!(tls_find_ext_in_handshake(hs, 0x9999, false).is_none());
        // уровень записи
        let ext2 = tls_find_ext(&ch, 0, false).unwrap();
        assert_eq!(&ext2[5..], b"www.example.com");
        // гейт :612: неполный handshake без partial -> false
        assert!(tls_find_ext_in_handshake(&hs[..20], 0, false).is_none());
        // паритет :620-627: ext_len завышен — partial усечение,
        // полный режим -> false
        // type(1) + len24-заглушка(3), далее version(2) + random(32)...
        let mut lying = vec![0x01u8, 0, 0, 0];
        lying.extend_from_slice(&[0x03, 0x03]);
        lying.extend_from_slice(&[0xAA; 32]);
        lying.push(0x00); // sid_len
        lying.extend_from_slice(&2u16.to_be_bytes());
        lying.extend_from_slice(&[0xC0, 0x2F]);
        lying.push(0x01);
        lying.push(0x00);
        lying.extend_from_slice(&1000u16.to_be_bytes()); // ext_len = 1000
        lying.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x7F]); // 5 байт мусора
        let hs_len = lying.len() - 4;
        lying[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
        // полный режим: blob не помещается -> None (паритет :626)
        assert!(tls_find_ext_in_handshake(&lying, 0, false).is_none());
        // partial: обход усечён до 5 байт — etype=0, elen=1 -> Some(1 байт)
        let ext = tls_find_ext_in_handshake(&lying, 0, true).unwrap();
        assert_eq!(ext, &[0x7F]);
    }

    #[test]
    fn tls_hello_extract_host_sni() {
        let ch = tls_ch_with_sni(b"WWW.Example.COM");
        // паритет :683: tolower при извлечении
        assert_eq!(
            tls_hello_extract_host(&ch, false).as_deref(),
            Some(&b"www.example.com"[..])
        );
        // уровень handshake
        assert_eq!(
            tls_hello_extract_host_from_handshake(&ch[5..], false).as_deref(),
            Some(&b"www.example.com"[..])
        );
        // без SNI-расширения — None
        let no_sni = tls_ch_with_sni(b"");
        // пустое имя: slen=0 — токен пуст, но экстракция формально
        // успешна (паритет :680-685: slen=0 -> пустая строка)
        assert_eq!(
            tls_hello_extract_host(&no_sni, false).as_deref(),
            Some(&b""[..])
        );
        // чужой тип расширения ищем — не наш ход
        assert!(tls_find_ext(&ch, 0x00FF, false).is_none());
    }

    // -- XMPP / BT / MTProto --------------------------------------------------

    #[test]
    fn xmpp_testers_parity() {
        assert!(is_xmpp_stream(b"<stream:stream to='x'"));
        // XML-декларация + тег с офсета 21 (паритет-квоум бюджета)
        let mut xml = b"<?xml ".to_vec();
        xml.extend_from_slice(b"version=\"1.0\"?>"); // ровно 21 байт
        xml.extend_from_slice(b"<stream:stream ");
        assert_eq!(xml.len(), 36);
        assert!(is_xmpp_stream(&xml));
        // 35 байт — гейт :1410 не проходит
        assert!(!is_xmpp_stream(&xml[..35]));
        assert!(is_xmpp_starttls(b"<starttls xmlns"));
        assert!(!is_xmpp_starttls(b"<starttls")); // 8 < 10
        assert!(is_xmpp_proceed_tls(b"<proceed x"));
        assert!(is_xmpp_features(b"<stream:features>"));
        // паритет-квоум :1422: префикс 16 байт, гейт len>=17
        assert!(!is_xmpp_features(b"<stream:features"));
    }

    #[test]
    fn bt_handshake_parity() {
        let mut bt = b"\x13BitTorrent protocol".to_vec();
        bt.extend_from_slice(&[0u8; 48]); // 1+19+8+20+20 = 68
        assert_eq!(bt.len(), 68);
        assert!(is_bt_handshake(&bt));
        assert!(!is_bt_handshake(&bt[..67]));
        let mut wrong = bt.clone();
        wrong[0] = 0x14;
        assert!(!is_bt_handshake(&wrong));
    }

    #[test]
    fn ctr_add_low64_parity() {
        // простое прибавление без переноса
        let mut ctr = [0u8; 16];
        ctr[15] = 1;
        ctr_add_low64(&mut ctr, 3);
        assert_eq!(ctr[15], 4);
        // перенос в старшие 64 бита: low = MAX, +3 -> low=2, high=1
        let mut ctr2 = [0u8; 16];
        ctr2[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
        ctr_add_low64(&mut ctr2, 3);
        assert_eq!(u64::from_be_bytes(ctr2[..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_be_bytes(ctr2[8..].try_into().unwrap()), 2);
        // перенос через границу: low = MAX-1, +3 -> low=1, high += 1
        let mut ctr3 = [0u8; 16];
        let mut low = u64::MAX.to_be_bytes();
        low[7] = 0xFE;
        ctr3[8..16].copy_from_slice(&low);
        // high = 0 (нулевые старшие 64 бита)
        ctr_add_low64(&mut ctr3, 3);
        assert_eq!(u64::from_be_bytes(ctr3[..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_be_bytes(ctr3[8..].try_into().unwrap()), 1);
    }

    #[test]
    fn is_mtproto_parity() {
        let key = [0x42u8; 32];
        let iv = [0x07u8; 16];
        // паритет-счётчик: ctr_add(iv, 3) — младший байт 0x07+3 = 0x0A
        let mut ctr = iv;
        ctr[15] = 0x0A;
        let enc = <Aes256 as KeyInit>::new_from_slice(&key).unwrap();
        let mut block: cipher::Block<Aes256> = ctr.into();
        enc.encrypt_block(&mut block);
        let mut data = vec![0u8; 64];
        data[8..40].copy_from_slice(&key);
        data[40..56].copy_from_slice(&iv);
        for i in 0..4 {
            data[56 + i] = block[8 + i] ^ 0xEF;
        }
        assert!(is_mtproto(&data));
        // инверсия одного байта ломает проверку
        let mut bad = data.clone();
        bad[56] ^= 0xFF;
        assert!(!is_mtproto(&bad));
        // короткий буфер
        assert!(!is_mtproto(&data[..63]));
        // путь переноса: low64 = MAX-1 -> +3 оборачивается, high += 1
        let mut data2 = vec![0u8; 64];
        data2[8..40].copy_from_slice(&key);
        let mut low = u64::MAX.to_be_bytes();
        low[7] = 0xFE;
        data2[48..56].copy_from_slice(&low);
        let mut ctr2 = [0u8; 16];
        ctr2[..8].copy_from_slice(&1u64.to_be_bytes());
        ctr2[8..16].copy_from_slice(&1u64.to_be_bytes());
        let mut block2: cipher::Block<Aes256> = ctr2.into();
        enc.encrypt_block(&mut block2);
        for i in 0..4 {
            data2[56 + i] = block2[8 + i] ^ 0xEF;
        }
        assert!(is_mtproto(&data2));
    }

    // -- probe mechanism -------------------------------------------------------

    #[test]
    fn protocol_probe_gates_and_updates() {
        let http_reply_probe = ProtocolProbe {
            l7p: L7Payload::HttpReply,
            l7: L7Proto::Http,
            check: is_http_reply,
            l7match: false,
        };
        let reply = b"HTTP/1.1 200 OK\r\n";
        // дефолтный payload_disable (бит 31) НЕ отключает http_reply
        let mut l7proto = L7Proto::Unknown;
        let mut l7payload = L7Payload::Unknown;
        let mut ct = Track::fresh();
        ct.l7proto = L7Proto::Unknown;
        protocol_probe(
            &[http_reply_probe],
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            reply,
            Some(&mut ct),
            &mut l7proto,
            &mut l7payload,
        );
        assert_eq!(l7payload, L7Payload::HttpReply);
        assert_eq!(l7proto, L7Proto::Http);
        assert_eq!(ct.l7proto, L7Proto::Http);

        // отключенный пейлоад — проба пропускается
        let mut l7proto2 = L7Proto::Unknown;
        let mut l7payload2 = L7Payload::Unknown;
        let disabled = L7PMask(1 << (L7Payload::HttpReply as u8));
        protocol_probe(
            &[http_reply_probe],
            disabled,
            reply,
            None,
            &mut l7proto2,
            &mut l7payload2,
        );
        assert_eq!(l7proto2, L7Proto::Unknown);
        assert_eq!(l7payload2, L7Payload::Unknown);

        // l7match: несоответствующий l7proto — пропуск
        let l7match_probe = ProtocolProbe {
            l7match: true,
            ..http_reply_probe
        };
        let mut l7proto3 = L7Proto::Unknown;
        let mut l7payload3 = L7Payload::Unknown;
        protocol_probe(
            &[l7match_probe],
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            reply,
            None,
            &mut l7proto3,
            &mut l7payload3,
        );
        assert_eq!(l7payload3, L7Payload::Unknown);
        // соответствующий l7proto — попадание
        let mut l7proto4 = L7Proto::Http;
        let mut l7payload4 = L7Payload::Unknown;
        protocol_probe(
            &[l7match_probe],
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            reply,
            None,
            &mut l7proto4,
            &mut l7payload4,
        );
        assert_eq!(l7payload4, L7Payload::HttpReply);
        assert_eq!(l7proto4, L7Proto::Http); // не перезаписан (известен)
    }

    #[test]
    fn protocol_probe_first_match_and_ctrack_gate() {
        // две попадающие пробы — побеждает ПЕРВАЯ (паритет break :43)
        let p1 = ProtocolProbe {
            l7p: L7Payload::HttpReply,
            l7: L7Proto::Http,
            check: is_http_reply,
            l7match: false,
        };
        let p2 = ProtocolProbe {
            l7p: L7Payload::TlsServerHello,
            l7: L7Proto::Tls,
            check: is_tls_server_hello_partial,
            l7match: false,
        };
        let reply = b"HTTP/1.1 200 OK\r\n";
        let mut l7proto = L7Proto::Unknown;
        let mut l7payload = L7Payload::Unknown;
        protocol_probe(
            &[p1, p2],
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            reply,
            None,
            &mut l7proto,
            &mut l7payload,
        );
        assert_eq!(l7payload, L7Payload::HttpReply);
        // паритет :40: ctrack пишется только при l7proto == UNKNOWN;
        // свежий трек = L7_UNKNOWN (conntrack.c:115) → ПОЛУЧАЕТ запись
        let mut ct = Track::fresh();
        let mut l7proto2 = L7Proto::Unknown;
        let mut l7payload2 = L7Payload::Unknown;
        protocol_probe(
            &[p1],
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            reply,
            Some(&mut ct),
            &mut l7proto2,
            &mut l7payload2,
        );
        assert_eq!(ct.l7proto, L7Proto::Http); // гейт :40 открыт
        // гейт закрыт: трек с устоявшимся протоколом НЕ перезаписывается
        let mut ct2 = Track::fresh();
        ct2.l7proto = L7Proto::Tls;
        let mut l7proto2b = L7Proto::Unknown;
        let mut l7payload2b = L7Payload::Unknown;
        protocol_probe(
            &[p1],
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            reply,
            Some(&mut ct2),
            &mut l7proto2b,
            &mut l7payload2b,
        );
        assert_eq!(l7proto2b, L7Proto::Http); // ps-сторона обнаружила
        assert_eq!(ct2.l7proto, L7Proto::Tls); // трек не перезаписан
        // пустая коллекция проб — без изменений
        let mut l7proto3 = L7Proto::Unknown;
        let mut l7payload3 = L7Payload::Unknown;
        protocol_probe(
            &[],
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            reply,
            None,
            &mut l7proto3,
            &mut l7payload3,
        );
        assert_eq!(l7payload3, L7Payload::Unknown);
    }

    // -- UDP-пробы (UDP-1(b)) ------------------------------------------------

    /// Билдер длинного заголовка QUIC Initial для тестов
    /// [`is_quic_initial`]: `[form(1)][version(4)][dcid_len(1)][dcid]
    /// [scid_len(1)][scid][token_len варинт(1)][token][payload_len
    /// варинт(1)]` + паддинг до `min_total`. Длины < 64 — однобайтовые
    /// варинты (паритет-энкодер).
    fn quic_initial_raw(
        version: [u8; 4],
        form: u8,
        dcid_len: u8,
        scid_len: u8,
        token_len: u8,
        payload_len: u8,
        min_total: usize,
    ) -> Vec<u8> {
        let mut p = vec![form];
        p.extend_from_slice(&version);
        p.push(dcid_len);
        p.extend(std::iter::repeat_n(0xAA, dcid_len as usize));
        p.push(scid_len);
        p.extend(std::iter::repeat_n(0x55, scid_len as usize));
        p.push(token_len);
        p.extend(std::iter::repeat_n(0x77, token_len as usize));
        p.push(payload_len);
        p.resize(min_total.max(p.len()), 0x33);
        p
    }

    #[test]
    fn is_quic_initial_parity() {
        // валидный v1 initial: драфт 34 >= 11, фикс-нибл 0xC0
        let p = quic_initial_raw([0x00, 0x00, 0x00, 0x01], 0xC3, 4, 4, 5, 20, 128);
        assert!(is_quic_initial(&p));

        // гейт :1371 — короткий пакет
        let mut short = p.clone();
        short.truncate(127);
        assert!(!is_quic_initial(&short));

        // драфт < 11 (0xff0000xx → драфт 5) — отказ (:1374)
        let d5 = quic_initial_raw([0xFF, 0x00, 0x00, 0x05], 0xC3, 0, 0, 0, 0, 128);
        assert!(!is_quic_initial(&d5));

        // неизвестная версия → драфт 0 < 11
        let unk = quic_initial_raw([0xDE, 0xAD, 0xBE, 0xEF], 0xC3, 0, 0, 0, 0, 128);
        assert!(!is_quic_initial(&unk));

        // фикс-нибл: v1 требует 0xC0 — 0xB0 и 0xD0 отказ (:1376)
        let nibble_b = quic_initial_raw([0x00, 0x00, 0x00, 0x01], 0xB3, 0, 0, 0, 0, 128);
        assert!(!is_quic_initial(&nibble_b));
        let nibble_d = quic_initial_raw([0x00, 0x00, 0x00, 0x01], 0xD3, 0, 0, 0, 0, 128);
        assert!(!is_quic_initial(&nibble_d));

        // DCID/SCID > QUIC_MAX_CID_LENGTH — отказ (:1381/:1387)
        let big_dcid = quic_initial_raw([0x00, 0x00, 0x00, 0x01], 0xC3, 21, 0, 0, 0, 128);
        assert!(!is_quic_initial(&big_dcid));
        let big_scid = quic_initial_raw([0x00, 0x00, 0x00, 0x01], 0xC3, 0, 21, 0, 0, 128);
        assert!(!is_quic_initial(&big_scid));

        // v2: фикс-нибл 0xD0, драфт 100 >= 11 — успех
        let v2 = quic_initial_raw([0x70, 0x9A, 0x50, 0xC4], 0xD3, 4, 4, 5, 20, 128);
        assert!(is_quic_initial(&v2));
        // v2 с ниблом 0xC0 — отказ (:1376)
        let v2_wrong = quic_initial_raw([0x70, 0x9A, 0x50, 0xC4], 0xC3, 4, 4, 5, 20, 128);
        assert!(!is_quic_initial(&v2_wrong));
        // вторая версия v2 (0x6B3343CF)
        let v2b = quic_initial_raw([0x6B, 0x33, 0x43, 0xCF], 0xDF, 0, 0, 0, 0, 128);
        assert!(is_quic_initial(&v2b));
    }

    #[test]
    fn is_quic_initial_gates() {
        // гейт :1394 — токен заявляет огромный размер: offset >= len
        let mut d = vec![0xC3, 0x00, 0x00, 0x00, 0x01];
        d.push(0); // DCID 0
        d.push(0); // SCID 0 → offset 7
        d.push(0x7F);
        d.push(0xFF); // токен-варинт 2 байта: значение 0x3FFF = 16383
        d.resize(128, 0x33);
        assert!(!is_quic_initial(&d));

        // гейт :1398 — 8-байтовый префикс длины payload у края:
        // offset + sz2 > len
        let mut e = vec![0xC3, 0x00, 0x00, 0x00, 0x01];
        e.push(20);
        e.extend(std::iter::repeat_n(0xAA, 20)); // offset 26
        e.push(20);
        e.extend(std::iter::repeat_n(0x55, 20)); // offset 47
        e.push(0x40);
        e.push(75); // токен-варинт 2 байта: 75 → offset 47+2+75 = 124
        e.resize(128, 0x33);
        e[124] = 0xC0; // sz2 = 8; 124 + 8 = 132 > 128 → отказ
        assert!(!is_quic_initial(&e));

        // гейт :1401 (`>`) — заявленная длина payload выводит за край
        let mut c = vec![0xC3, 0x00, 0x00, 0x00, 0x01];
        c.push(4);
        c.extend(std::iter::repeat_n(0xAA, 4)); // offset 10
        c.push(4);
        c.extend(std::iter::repeat_n(0x55, 4)); // offset 15
        c.push(0x40);
        c.push(109); // токен-варинт 2 байта: 109 → offset 15+2+109 = 126
        c.resize(128, 0x33);
        // payload-варинт на офсете 126: паддинг-байт 0x33 → значение 51;
        // offset = 126 + 1 + 51 = 178 > 128 → отказ
        assert!(!is_quic_initial(&c));

        // граница :1401 (`>`): offset == len — УСПЕХ
        let mut b = vec![0xC3, 0x00, 0x00, 0x00, 0x01];
        b.push(20);
        b.extend(std::iter::repeat_n(0xAA, 20)); // offset 26
        b.push(20);
        b.extend(std::iter::repeat_n(0x55, 20)); // offset 47
        b.push(0x40);
        b.push(78); // токен-варинт 2 байта: 78 → offset 47+2+78 = 127
        b.resize(127, 0x33);
        b.push(0x00); // payload-варинт 0 на офсете 127
        // offset = 127 + 1 + 0 = 128 == len → гейт `>` НЕ срабатывает
        assert_eq!(b.len(), 128);
        assert!(is_quic_initial(&b));
    }

    #[test]
    fn udp_testers_dns_parity() {
        // DNS-запрос: стандартный, qd=1, an=0, ns=0, ar=0
        let mut q = vec![0x12, 0x34, 0x01, 0x00]; // ID, флаги (QR=0)
        q.extend_from_slice(&[
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
        ]);
        q.extend_from_slice(&[0x04, b'w', b'w', b'w', 0x00]); // вопрос (не проверяется)
        assert!(is_dns_query(&q));

        // ARCOUNT = 4 > 3 — отказ (:1430)
        let mut q4 = q.clone();
        q4[10] = 0x00;
        q4[11] = 0x04;
        assert!(!is_dns_query(&q4));

        // QR=1 → data[2] & 0xFE != 0 — отказ
        let mut qr = q.clone();
        qr[2] = 0x81;
        assert!(!is_dns_query(&qr));

        // короткий — отказ (гейт :1430 `len>=12`)
        assert!(!is_dns_query(&q[..11]));

        // DNS-ответ: QR=1, стандартный opcode, qd=1, an=1
        let mut r = vec![0x12, 0x34, 0x81, 0x80];
        r.extend_from_slice(&[
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
        ]);
        assert!(is_dns_response(&r));

        // ANCOUNT = 101 > 100 — отказ (:1436)
        let mut r_big = r.clone();
        r_big[7] = 0x65;
        assert!(!is_dns_response(&r_big));

        // QDCOUNT = 2 != 1 — отказ
        let mut r_qd2 = r.clone();
        r_qd2[5] = 0x02;
        assert!(!is_dns_response(&r_qd2));

        // QR=0 — не ответ: data[2] & 0xF8 != 0x80 — отказ
        let mut r_noqr = r.clone();
        r_noqr[2] = 0x01;
        assert!(!is_dns_response(&r_noqr));

        // короткий — отказ
        assert!(!is_dns_response(&r[..11]));
    }

    #[test]
    fn udp_testers_wireguard_parity() {
        // тип 1 (initiation): ровно 148
        let mut init = vec![0x01, 0x00, 0x00, 0x00];
        init.resize(148, 0);
        assert!(is_wireguard_handshake_initiation(&init));
        assert!(!is_wireguard_handshake_initiation(&init[..147]));

        // тип 2 (response): ровно 92
        let mut resp = vec![0x02, 0x00, 0x00, 0x00];
        resp.resize(92, 0);
        assert!(is_wireguard_handshake_response(&resp));
        assert!(!is_wireguard_handshake_response(&resp[..91]));

        // тип 3 (cookie): ровно 64
        let mut cookie = vec![0x03, 0x00, 0x00, 0x00];
        cookie.resize(64, 0);
        assert!(is_wireguard_handshake_cookie(&cookie));

        // тип 4: data >= 52, keepalive == 32
        let mut data = vec![0x04, 0x00, 0x00, 0x00];
        data.resize(52, 0);
        assert!(is_wireguard_data(&data));
        assert!(!is_wireguard_data(&data[..51]));
        let mut ka = vec![0x04, 0x00, 0x00, 0x00];
        ka.resize(32, 0);
        assert!(is_wireguard_keepalive(&ka));
        // 52 != 32 — не keepalive
        assert!(!is_wireguard_keepalive(&data));

        // длина 40 при типе 4: ни data, ни keepalive
        let mut mid = vec![0x04, 0x00, 0x00, 0x00];
        mid.resize(40, 0);
        assert!(!is_wireguard_data(&mid));
        assert!(!is_wireguard_keepalive(&mid));

        // перекрёстная проверка типа/длины: 148 байт при типе 2 —
        // не initiation
        let mut wrong = vec![0x02, 0x00, 0x00, 0x00];
        wrong.resize(148, 0);
        assert!(!is_wireguard_handshake_initiation(&wrong));
    }

    #[test]
    fn udp_testers_dht_discord_stun_parity() {
        // DHT: все четыре шаблона (паритет :1461-1465)
        assert!(is_dht(b"d1:ad1:e"));
        assert!(is_dht(b"d1:rd1:e"));
        assert!(is_dht(b"d2:ip1:e"));
        assert!(is_dht(b"d1:el1:e"));
        // отказ: шаблон не совпадает / последний байт не 'e' / data[2] != ':'
        assert!(!is_dht(b"d1:xx1:e"));
        assert!(!is_dht(b"d1:ad1:x"));
        assert!(!is_dht(b"d1xad1:e"));
        // отказ: короткий (< 5)
        assert!(!is_dht(b"d1:ad"));

        // Discord IP Discovery: [0,1,0,70] + 64 нуля по офсету 8
        let mut dc = vec![0u8; 74];
        dc[1] = 1;
        dc[3] = 70;
        assert!(is_discord_ip_discovery_request(&dc));
        // длина 73 — отказ
        assert!(!is_discord_ip_discovery_request(&dc[..73]));
        // ненулевой байт в нулевом поле — отказ
        let mut nz = dc.clone();
        nz[71] = 1;
        assert!(!is_discord_ip_discovery_request(&nz));
        // поля заголовка
        let mut bad1 = dc.clone();
        bad1[1] = 2;
        assert!(!is_discord_ip_discovery_request(&bad1));
        let mut bad3 = dc.clone();
        bad3[3] = 69;
        assert!(!is_discord_ip_discovery_request(&bad3));
        // байты 4..8 НЕ проверяются (паритет :1469-1472)
        let mut mid = dc.clone();
        mid[5] = 0xFF;
        assert!(is_discord_ip_discovery_request(&mid));

        // STUN: 20 байт, поле длины 0, magic cookie
        let mut s = vec![0u8; 20];
        s[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        assert!(is_stun_message(&s));
        // поле длины <= len-20: длина 4 при len 24 — успех
        let mut s24 = vec![0u8; 24];
        s24[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        s24[2] = 0x00;
        s24[3] = 0x04;
        assert!(is_stun_message(&s24));
        // длина 8 > 4 — отказ (гейт длины)
        s24[3] = 0x08;
        assert!(!is_stun_message(&s24));
        // длина 1: не кратна 4 — отказ (гейт :1479)
        s24[3] = 0x01;
        assert!(!is_stun_message(&s24));
        // старшие 2 бит nonzero — отказ (:1478)
        let mut msb = s.clone();
        msb[0] = 0x40;
        assert!(!is_stun_message(&msb));
        // cookie не совпадает — отказ
        let mut bc = s.clone();
        bc[4] = 0x00;
        assert!(!is_stun_message(&bc));
        // короткий — отказ
        assert!(!is_stun_message(&s[..19]));
    }

    #[test]
    fn udp_testers_dtls_utp_parity() {
        // DTLS ClientHello: тип 0x16, версия FEFD, длина 1, [13] = 1
        let ch = vec![0x16, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1];
        assert!(is_dtls_client_hello(&ch));
        assert!(!is_dtls_server_hello(&ch));

        // ServerHello: [13] = 2
        let mut sh = ch.clone();
        sh[13] = 2;
        assert!(is_dtls_server_hello(&sh));
        // [13] = 3 — ни клиентский, ни серверный
        let mut third = ch.clone();
        third[13] = 3;
        assert!(!is_dtls_client_hello(&third));
        assert!(!is_dtls_server_hello(&third));

        // версия 0x0100 допустима (:1517)
        let mut v1 = ch.clone();
        v1[1] = 0x01;
        v1[2] = 0x00;
        assert!(is_dtls_client_hello(&v1));
        // версия вне таблицы — отказ
        let mut badv = ch.clone();
        badv[1] = 0x01;
        badv[2] = 0x01;
        assert!(!is_dtls_client_hello(&badv));
        // остальные версии таблицы: FEFF/FDFC
        for ver in [0xFFu8, 0xFC] {
            let mut v = ch.clone();
            v[2] = ver;
            assert!(is_dtls_client_hello(&v));
        }

        // тип вне 0x14..0x17 — отказ (:1513)
        let mut badt = ch.clone();
        badt[0] = 0x18;
        assert!(!is_dtls_client_hello(&badt));
        let mut badt2 = ch.clone();
        badt2[0] = 0x13;
        assert!(!is_dtls_client_hello(&badt2));
        // 0x14..0x17 допустимы как DTLS-запись (но не CH/SH: тип != 0x16)
        for t in [0x14u8, 0x15, 0x17] {
            let mut v = ch.clone();
            v[0] = t;
            assert!(!is_dtls_client_hello(&v));
        }

        // заявленная длина выводит за пакет — отказ (:1518)
        let mut toolong = ch.clone();
        toolong[12] = 0x02; // 2 + 13 = 15 > 14
        assert!(!is_dtls_client_hello(&toolong));

        // короткий — отказ (гейт `len > 13`)
        assert!(!is_dtls_client_hello(&ch[..13]));

        // UTP BT-хендшейк: 88 байт, [0] = 0x01, имя по офсету 20
        let mut u = vec![0u8; 88];
        u[0] = 0x01;
        u[20..40].copy_from_slice(b"\x13BitTorrent protocol");
        assert!(is_utp_bt_handshake(&u));
        // короткий — отказ (минимум 88)
        assert!(!is_utp_bt_handshake(&u[..87]));
        // [0] != 0x01 — отказ
        let mut bad0 = u.clone();
        bad0[0] = 0x02;
        assert!(!is_utp_bt_handshake(&bad0));
        // имя по офсету 0 (TCP-раскладка) — отказ
        let mut wrongoff = vec![0u8; 88];
        wrongoff[0] = 0x01;
        wrongoff[1..21].copy_from_slice(b"\x13BitTorrent protocol");
        assert!(!is_utp_bt_handshake(&wrongoff));
    }

    #[test]
    fn udp_standard_protocol_probe_order_l7match_disable() {
        // ДВОЙНОЙ пакет: WG-тип 4 + STUN-голова — попадает и в пробу #3
        // (STUN), и в #14 (WireguardData): побеждает ПЕРВАЯ (паритет
        // массива desync.c:1738-1752).
        let mut dual = vec![0x04, 0x00, 0x00, 0x00];
        dual.resize(52, 0);
        dual[2] = 0x00;
        dual[3] = 0x00; // поле длины 0 <= len-20; [3] & 3 == 0
        dual[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // magic cookie

        // порядок массива: STUN (#3) побеждает WireguardData (#14)
        let mut l7proto = L7Proto::Unknown;
        let mut l7payload = L7Payload::Unknown;
        let mut ct = Track::fresh();
        udp_standard_protocol_probe(
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            &dual,
            Some(&mut ct),
            &mut l7proto,
            &mut l7payload,
        );
        assert_eq!(l7payload, L7Payload::Stun);
        assert_eq!(l7proto, L7Proto::Stun);
        // паритет protocol_probe :40 — свежий трек получает запись
        assert_eq!(ct.l7proto, L7Proto::Stun);

        // QUIC-initial пакет — проба #1 (через ядро UDP-1(a))
        let qi = quic_initial_raw([0x00, 0x00, 0x00, 0x01], 0xC3, 4, 4, 5, 20, 128);
        let mut l7proto_q = L7Proto::Unknown;
        let mut l7payload_q = L7Payload::Unknown;
        udp_standard_protocol_probe(
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            &qi,
            None,
            &mut l7proto_q,
            &mut l7payload_q,
        );
        assert_eq!(l7payload_q, L7Payload::QuicInitial);
        assert_eq!(l7proto_q, L7Proto::Quic);

        // l7match=true (единственная запись — WireguardData, :1752):
        // чистый WG-пакет (cookie нулевой → STUN-гейт не проходит)
        let mut pure = vec![0x04, 0x00, 0x00, 0x00];
        pure.resize(52, 0);
        // при l7proto=Unknown — пропуск (l7match-гейт :34)
        let mut l7proto_u = L7Proto::Unknown;
        let mut l7payload_u = L7Payload::Unknown;
        udp_standard_protocol_probe(
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            &pure,
            None,
            &mut l7proto_u,
            &mut l7payload_u,
        );
        assert_eq!(l7payload_u, L7Payload::Unknown);
        // при устоявшемся Wireguard — попадание
        let mut l7proto_w = L7Proto::Wireguard;
        let mut l7payload_w = L7Payload::Unknown;
        udp_standard_protocol_probe(
            L7PMask(PAYLOAD_DISABLE_DEFAULT),
            &pure,
            None,
            &mut l7proto_w,
            &mut l7payload_w,
        );
        assert_eq!(l7payload_w, L7Payload::WireguardData);
        assert_eq!(l7proto_w, L7Proto::Wireguard); // не перезаписан (известен)

        // payload_disable: отключённый STUN — двойной пакет падает в
        // WireguardData (l7proto=Wireguard)
        let disabled_stun = L7PMask(1 << (L7Payload::Stun as u8));
        let mut l7proto_d = L7Proto::Wireguard;
        let mut l7payload_d = L7Payload::Unknown;
        udp_standard_protocol_probe(disabled_stun, &dual, None, &mut l7proto_d, &mut l7payload_d);
        assert_eq!(l7payload_d, L7Payload::WireguardData);
    }

    // -- 6г(i): position markers ----------------------------------------

    #[test]
    fn posmarker_parse_parity() {
        // bare integers → Abs
        let m = posmarker_parse(b"12").unwrap();
        assert_eq!(m.marker, TMarker::Abs);
        assert_eq!(m.pos, 12);
        let m = posmarker_parse(b"-3").unwrap();
        assert_eq!(m.marker, TMarker::Abs);
        assert_eq!(m.pos, -3);
        // the atoi-prefix quirk: trailing garbage is ignored
        assert_eq!(posmarker_parse(b"12abc").unwrap().pos, 12);
        // names → the marker variants (pos=0 without a suffix)
        for (name, expect) in [
            ("host", TMarker::Host),
            ("endhost", TMarker::HostEnd),
            ("sld", TMarker::HostSld),
            ("midsld", TMarker::HostMidSld),
            ("endsld", TMarker::HostEndSld),
            ("method", TMarker::HttpMethod),
            ("extlen", TMarker::ExtLen),
            ("sniext", TMarker::SniExt),
            ("abs", TMarker::Abs),
        ] {
            let m = posmarker_parse(name.as_bytes()).unwrap();
            assert_eq!(m.marker, expect, "{name}");
            assert_eq!(m.pos, 0, "{name}");
        }
        // name + signed suffix (the name stops at the first sign)
        let m = posmarker_parse(b"host+3").unwrap();
        assert_eq!(m.marker, TMarker::Host);
        assert_eq!(m.pos, 3);
        let m = posmarker_parse(b"sld-2").unwrap();
        assert_eq!(m.marker, TMarker::HostSld);
        assert_eq!(m.pos, -2);
        // rejections: unknown names / i16 overflow / 32-byte names
        assert!(posmarker_parse(b"foo").is_none());
        assert!(posmarker_parse(b"").is_none());
        assert!(posmarker_parse(b"99999").is_none()); // i16 overflow
        assert!(posmarker_parse(b"32767").is_some()); // the boundary
        assert!(posmarker_parse(&[b'h'; 32]).is_none()); // sm[32] guard
    }

    #[test]
    fn posmarker_list_parse_parity() {
        // empty string → an empty list
        assert_eq!(posmarker_list_parse(b"", 128).unwrap().len(), 0);
        // comma-separated
        let l = posmarker_list_parse(b"host,sld,5", 128).unwrap();
        assert_eq!(l.len(), 3);
        // more elements than the cap → None (parity the loop bound)
        assert!(posmarker_list_parse(b"host,sld,5", 2).is_none());
        // an oversized element → None
        assert!(posmarker_list_parse(&[b'h'; 32], 128).is_none());
        // a trailing comma / an empty element → None
        assert!(posmarker_list_parse(b"host,", 128).is_none());
        assert!(posmarker_list_parse(b"host,,sld", 128).is_none());
        // a bad element → None
        assert!(posmarker_list_parse(b"host,foo", 128).is_none());
    }

    /// The HTTP fixture for the pos tests (offsets traced):
    /// "GET / HTTP/1.1\r\nHost: censor.net\r\n\r\n" —
    /// the value "censor.net" starts at 22, ends at 32.
    fn http_fixture() -> Vec<u8> {
        b"GET / HTTP/1.1\r\nHost: censor.net\r\n\r\n".to_vec()
    }

    #[test]
    fn any_proto_pos_abs_offsets() {
        let data = vec![0u8; 10];
        // non-HTTP/TLS payloads resolve ONLY the absolute marker
        assert_eq!(
            resolve_pos(&data, L7Payload::All, &posmarker_parse(b"5").unwrap()),
            Some(5)
        );
        // negative offsets count from the end
        assert_eq!(
            resolve_pos(&data, L7Payload::All, &posmarker_parse(b"-1").unwrap()),
            Some(9)
        );
        // out-of-bounds → NOT_FOUND
        assert!(resolve_pos(&data, L7Payload::All, &posmarker_parse(b"10").unwrap()).is_none());
        // named markers never resolve on the generic payload
        assert!(resolve_pos(&data, L7Payload::All, &posmarker_parse(b"host").unwrap()).is_none());
    }

    #[test]
    fn http_pos_markers() {
        let data = http_fixture();
        let sz = data.len();
        // смещения фикстуры (трейс): "GET / HTTP/1.1\r\n" = 0..16;
        // "Host:" = 16..21; пробел = 21; "censor.net" = 22..32
        // method+0 → the request start; the tpws hack skips \r\n
        assert_eq!(http_pos(TMarker::HttpMethod, 0, &data, sz), Some(0));
        let hacked = b"\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        assert_eq!(
            http_pos(TMarker::HttpMethod, 0, &hacked, hacked.len()),
            Some(2)
        );
        // host+0 → the value start (22)
        assert_eq!(http_pos(TMarker::Host, 0, &data, sz), Some(22));
        // endhost+0 → past the value (32)
        assert_eq!(http_pos(TMarker::HostEnd, 0, &data, sz), Some(32));
        // sld+0 → the label under the last dot ("censor") = the start
        assert_eq!(http_pos(TMarker::HostSld, 0, &data, sz), Some(22));
        // endsld+0 → past the SLD (22 + 6)
        assert_eq!(http_pos(TMarker::HostEndSld, 0, &data, sz), Some(28));
        // midsld: slen=6 → start + 3
        assert_eq!(http_pos(TMarker::HostMidSld, 0, &data, sz), Some(25));
        // shifted markers
        assert_eq!(http_pos(TMarker::Host, 2, &data, sz), Some(24));
        // a single-char label: midsld skips it (parity :217) —
        // "a.b" → the label "a" resolves with slen=1
        let short = b"GET / HTTP/1.1\r\nHost: a.b\r\n\r\n".to_vec();
        assert_eq!(
            http_pos(TMarker::HostMidSld, 0, &short, short.len()),
            Some(23)
        );
        // no Host header → None (parity :457)
        let nohost = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        assert!(http_pos(TMarker::Host, 0, &nohost, nohost.len()).is_none());
        // a short buffer: the method gate (sz<12)
        assert!(http_pos(TMarker::HttpMethod, 0, b"GET /", 5).is_none());
    }

    #[test]
    fn tls_pos_markers() {
        let data = tls_ch_with_sni(b"censor.net");
        let _sz = data.len();
        // the relationships traced from the fixture layout:
        // sniext+0 = the SNI value start; host+0 = value start + 5
        // (name-list len + type + name len); endhost+0 = host+0 + 10
        let sniext = resolve_pos(
            &data,
            L7Payload::TlsClientHello,
            &posmarker_parse(b"sniext").unwrap(),
        );
        let host = resolve_pos(
            &data,
            L7Payload::TlsClientHello,
            &posmarker_parse(b"host").unwrap(),
        );
        let endhost = resolve_pos(
            &data,
            L7Payload::TlsClientHello,
            &posmarker_parse(b"endhost").unwrap(),
        );
        let sld = resolve_pos(
            &data,
            L7Payload::TlsClientHello,
            &posmarker_parse(b"sld").unwrap(),
        );
        let extlen = resolve_pos(
            &data,
            L7Payload::TlsClientHello,
            &posmarker_parse(b"extlen").unwrap(),
        );
        let host = host.unwrap();
        assert_eq!(sniext, Some(host - 5));
        // паритет-граница: фикстура заканчивается ровно на конце имени
        // → endhost+0 == sz → CheckPos строгий → None (и в референсе);
        // сдвиг -1 разрешается
        assert!(endhost.is_none());
        assert_eq!(
            resolve_pos(
                &data,
                L7Payload::TlsClientHello,
                &posmarker_parse(b"endhost-1").unwrap()
            ),
            Some(host + 9)
        );
        // "censor.net": the SLD starts at the host start
        assert_eq!(sld, Some(host));
        // extlen resolves inside the record
        assert!(extlen.is_some());
        // the host name really sits at the traced offset
        assert_eq!(&data[host..host + 10], b"censor.net");
        // a non-TLS blob → the TLS branch never resolves
        let garbage = b"not a tls record at all, just bytes".to_vec();
        assert!(
            resolve_pos(
                &garbage,
                L7Payload::TlsClientHello,
                &posmarker_parse(b"host").unwrap()
            )
            .is_none()
        );
        // the HTTP payload type does NOT use the TLS branch
        assert!(
            resolve_pos(
                &data,
                L7Payload::HttpReq,
                &posmarker_parse(b"host").unwrap()
            )
            .is_none()
        );
    }

    #[test]
    fn resolve_multi_pos_sorts_and_dedups() {
        let data = http_fixture();
        // 5, 5 (dup), host (22), -1 (sz-1) → sorted unique
        let markers = posmarker_list_parse(b"5,5,host,-1", 128).unwrap();
        let pos = resolve_multi_pos(&data, L7Payload::HttpReq, &markers);
        assert_eq!(pos.len(), 3);
        assert!(pos.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(pos[0], 5);
        assert_eq!(pos[1], 22);
        assert_eq!(pos[2], data.len() - 1);
        // all misses → an empty list
        let markers = posmarker_list_parse(b"100,200", 128).unwrap();
        assert!(resolve_multi_pos(&data, L7Payload::HttpReq, &markers).is_empty());
    }
}
