//! Desync decision mechanics — parity `desync.c` (zapret2 @
//! `b2be05b5b98`): position predicates (:716-775), verdict
//! aggregation (:921-934), Lua result validation (:884-919), the
//! instance naming (`lua.c:52-55`) and the profile matching
//! (`dp_match_data`/`dp_match`/`dp_find`, :206-386).
//!
//! Clean room (D-26/D-40): an independent transcription of the pure
//! C-side mechanics that the `desync()` machine (:935) drives AROUND
//! the Lua technique functions. The Lua orchestration itself (arg
//! table, pcall, per-instance cutoff tables) is the runtime binding
//! unit (10e-единца 6); the technique bodies are the Lua fixtures
//! (10c model / 10f-10g).
//!
//! Parity notes:
//!
//! 1. **u32 seq arithmetic kept**: `pos_get` modes `s`/`p` compute
//!    `seq_last - seq0` / `pos - seq0` with u32 WRAPPING in C, then
//!    widen to u64 — transcribed literally (`wrapping_sub`).
//! 2. **`pos == NULL` semantics kept exactly**: `check_pos_from`/
//!    `check_pos_to` return false for a missing position in every
//!    mode except `a` (always); `check_pos_cutoff` has the reference's
//!    asymmetric null handling (:767-771) — for a missing position
//!    the cutoff is `!to || !from`, which for the common `x`/bounded
//!    modes degenerates to «cutoff».
//! 3. **Overflow modes**: `s`/`p` positions are unusable once
//!    `rseq_over_2g` is set (`pos_overflow`, :716-719) — both bounds
//!    then evaluate false (never in range, cutoff true).
//! 4. **Verdict bits** (darkmagic.h:101-108): PASS=0 / MODIFY=1 /
//!    DROP=2 / MASK=3 / PRESERVE_NEXT=4 / NOCSUM=8 /
//!    MASK_VALID=15 / MASK_VALID_LUA=7. A Lua technique may only
//!    return values within `MASK_VALID_LUA` (validation parity
//!    :905-909); aggregation (:921-934) keeps v1's flag bits, takes
//!    the stronger action (DROP > MODIFY > PASS), and OR-s in
//!    v2's PRESERVE_NEXT.
//! 5. **Profile matching is the Windows build**: `HAS_APPLIST`=1
//!    (nfqws.h:9-10) so the applist checks ARE transcribed;
//!    `HAS_FILTER_SSID` is Linux-only (nfqws.h:5-6) and the fwmark
//!    check is `#ifdef __linux__` (desync.c:232-235) — both compiled
//!    out, matching the reference Windows build (lib.rs divergence
//!    note 1 drops the Linux-only option surface).

use std::time::SystemTime;

use crate::auto::{FailNote, HostFailPool};
use crate::checksum::{ip4_fix_checksum, tcp4_fix_checksum, tcp6_fix_checksum};
use crate::conntrack::{
    ConnKey, ConnState, ConntrackHandle, ConntrackPool, Position, Positions, RETRANS_COUNTER_STOP,
    Track,
};
use crate::dissect::{Dissect, Family, IpAddrView};
use crate::error::DpiError;
use crate::ipcache::IpCache;
use crate::l7::{L7PMask, L7Payload, L7Proto, PAYLOAD_DISABLE_DEFAULT};
use crate::lua::LuaDesyncCall;
use crate::packet_queue::{RawPacket, RawPacketQueue, RawSink, rawsend_rp, send_delayed};
use crate::profile::{AppStatus, DesyncProfile};
use crate::protocol::{
    ProtocolProbe, http_extract_host, http_reply_looks_like_dpi_redirect, is_bt_handshake, is_http,
    is_http_reply, is_mtproto, is_tls_client_hello_partial, is_tls_handshake_full,
    is_tls_record_full, is_tls_server_hello_partial, is_xmpp_features, is_xmpp_proceed_tls,
    is_xmpp_starttls, is_xmpp_stream, protocol_probe, strip_host_to_ip, tls_hello_extract_host,
    tls_hello_extract_host_from_handshake, tls_record_len, udp_standard_protocol_probe,
};
use crate::quic::{is_quic_crypto_hello, quic_decrypt_initial, quic_defrag_crypto};
use crate::ranges::{PacketRange, PosMode};
use crate::reasm::Reassemble;
use crate::sources::hostlist_check;

/// TCP reassembly budget (parity `TCP_MAX_REASM`, desync.c:19).
pub const TCP_MAX_REASM: usize = 16384;
/// UDP reassembly budget (parity `UDP_MAX_REASM`, desync.c:20).
pub const UDP_MAX_REASM: usize = 16384;

/// TCP RST flag bit inside the packed flags byte (parity `TH_RST`,
/// conntrack.h family / netinet tcp.h).
const TH_RST: u8 = 0x04;
/// TCP SYN flag bit inside the packed flags byte (parity `TH_SYN`).
const TH_SYN: u8 = 0x02;

/// VERDICT_PASS (darkmagic.h:101).
pub const VERDICT_PASS: u8 = 0;
/// VERDICT_MODIFY (darkmagic.h:102).
pub const VERDICT_MODIFY: u8 = 1;
/// VERDICT_DROP (darkmagic.h:103).
pub const VERDICT_DROP: u8 = 2;
/// Action bits (darkmagic.h:104).
pub const VERDICT_MASK: u8 = 3;
/// PRESERVE_NEXT flag (darkmagic.h:105).
pub const VERDICT_PRESERVE_NEXT: u8 = 4;
/// Valid Lua return mask (darkmagic.h:106).
pub const VERDICT_MASK_VALID_LUA: u8 = VERDICT_MASK | VERDICT_PRESERVE_NEXT;
/// NOCSUM flag (darkmagic.h:107).
pub const VERDICT_NOCSUM: u8 = 8;
/// Valid overall mask (darkmagic.h:108).
pub const VERDICT_MASK_VALID: u8 = 15;

/// Position overflow flag — parity `pos_overflow` (desync.c:716).
/// Only the seq-relative modes (`s`/`p`) can overflow.
#[inline]
pub fn pos_overflow(pos: Option<&Position>, mode: PosMode) -> bool {
    matches!(mode, PosMode::S | PosMode::P) && pos.is_some_and(|p| p.rseq_over_2g)
}

/// Position value by mode — parity `pos_get` (desync.c:720).
///
/// Missing position → 0 (parity). Modes `s`/`p` use u32 WRAPPING
/// subtraction then widen (parity note 1).
#[inline]
pub fn pos_get(pos: Option<&Position>, mode: PosMode) -> u64 {
    match pos {
        None => 0,
        Some(p) => match mode {
            PosMode::N => p.pcounter,
            PosMode::D => p.pdcounter,
            PosMode::S => u64::from(p.seq_last.wrapping_sub(p.seq0)),
            PosMode::P => u64::from(p.pos.wrapping_sub(p.seq0)),
            PosMode::B => p.pbcounter,
            PosMode::X | PosMode::A => 0,
        },
    }
}

/// Lower bound check — parity `check_pos_from` (desync.c:735).
pub fn check_pos_from(pos: Option<&Position>, range: &PacketRange) -> bool {
    if range.from.mode == PosMode::X || pos_overflow(pos, range.from.mode) {
        return false;
    }
    if range.from.mode != PosMode::A {
        return pos.is_some_and(|p| pos_get(Some(p), range.from.mode) >= u64::from(range.from.pos));
    }
    true
}

/// Upper bound check — parity `check_pos_to` (desync.c:751).
///
/// The bound is EXCLUSIVE unless `upper_cutoff` is false, in which
/// case equality also passes (parity :760).
pub fn check_pos_to(pos: Option<&Position>, range: &PacketRange) -> bool {
    if range.to.mode == PosMode::X || pos_overflow(pos, range.to.mode) {
        return false;
    }
    if range.to.mode != PosMode::A {
        return pos.is_some_and(|p| {
            let ps = pos_get(Some(p), range.to.mode);
            ps < u64::from(range.to.pos) || (!range.upper_cutoff && ps == u64::from(range.to.pos))
        });
    }
    true
}

/// Cutoff condition — parity `check_pos_cutoff` (desync.c:767).
///
/// With a position: cutoff ⇔ the upper bound is missed. Without one
/// (parity note 2): `!to || !from`.
pub fn check_pos_cutoff(pos: Option<&Position>, range: &PacketRange) -> bool {
    let bto = check_pos_to(pos, range);
    match pos {
        Some(_) => !bto,
        None => !bto || !check_pos_from(pos, range),
    }
}

/// In-range condition — parity `check_pos_range` (desync.c:772).
pub fn check_pos_range(pos: Option<&Position>, range: &PacketRange) -> bool {
    check_pos_from(pos, range) && check_pos_to(pos, range)
}

/// Payload filter check — parity `l7_payload_match` call sites
/// (:1001/:1095): `wanted` is the technique's `payload_type` filter
/// ([`L7PMask`], the 10a surface); `payload` is the packet's payload
/// type discovered by the pipeline.
#[inline]
pub fn l7_payload_match(payload: L7Payload, wanted: L7PMask) -> bool {
    wanted.matches_payload(payload)
}

/// Whether a raw Lua-returned verdict value is valid — parity
/// `desync_get_result`'s integer gate (desync.c:905-909): only bits
/// within [`VERDICT_MASK_VALID_LUA`] are allowed.
#[inline]
pub fn is_valid_lua_verdict(v: u8) -> bool {
    (v & !VERDICT_MASK_VALID_LUA) == 0
}

/// Verdict aggregation — parity `verdict_aggregate`
/// (desync.c:921-934): keep v1's flag bits; the stronger action wins
/// (DROP beats MODIFY beats PASS); v2's PRESERVE_NEXT is OR-ed in.
pub fn verdict_aggregate(v1: u8, v2: u8) -> u8 {
    let mut action = v1 & VERDICT_MASK;
    match v2 & VERDICT_MASK {
        VERDICT_MODIFY => {
            if action == VERDICT_PASS {
                action = VERDICT_MODIFY;
            }
        }
        VERDICT_DROP => {
            action = VERDICT_DROP;
        }
        _ => {}
    }
    (v1 & !VERDICT_MASK) | action | (v2 & VERDICT_PRESERVE_NEXT)
}

/// Instance name — parity `desync_instance` (lua.c:52-55):
/// `"{func}_{dp_n}_{func_n}"` (the reference snprintf into 256 bytes;
/// Aeris builds a `String`, no truncation surface).
pub fn desync_instance(func: &str, dp_n: u32, func_n: u32) -> String {
    format!("{func}_{dp_n}_{func_n}")
}

// ---------------------------------------------------------------------------
// Play-prolog primitives — parity `setup_direction` (desync.c:1206-1240),
// `ttl46` (darkmagic.c:662-665) and the IP-cache hostname/TTL helpers
// (desync.c:780-880). 10e-единца 4b-ii.
// ---------------------------------------------------------------------------

/// Parity `setup_direction` (desync.c:1206-1240): select the target
/// (server-side) address and port used for the profile / ipcache
/// search. `b_reverse_fixed` is the fixed reverse-direction flag,
/// `server` the engine server mode (parity `params.server`).
///
/// Returns `(target_ip, target_port)`. The reference routes through
/// `extract_endpoints` + `saport` over a `sockaddr_storage` pair; Aeris
/// reads the [`Dissect`] accessors directly — structural divergence,
/// semantics equal:
/// - target IP: reverse → source address, forward → destination;
/// - target port: the endpoint selected by `b_reverse_fixed ^ server`
///   (its source port, else the destination endpoint's port); L4-less
///   packets (ICMP/raw) yield port 0 (parity `extract_endpoints`).
pub fn setup_direction(
    dis: &Dissect<'_>,
    b_reverse_fixed: bool,
    server: bool,
) -> (Option<IpAddrView>, u16) {
    let target_ip = if b_reverse_fixed {
        dis.src_addr()
    } else {
        dis.dst_addr()
    };
    let (sport, dport) = dis
        .tcp_ports()
        .or_else(|| dis.udp_ports())
        .unwrap_or((0, 0));
    let target_port = if b_reverse_fixed ^ server {
        sport
    } else {
        dport
    };
    (target_ip, target_port)
}

/// Parity `ttl46` (darkmagic.c:662-665): IPv4 TTL or IPv6 hop limit
/// (0 when neither — unreachable through a parsed [`Dissect`]).
#[inline]
pub fn ttl46(dis: &Dissect<'_>) -> u8 {
    dis.ttl().unwrap_or(0)
}

/// Parity `ipcache_put_hostname` (desync.c:780-802): cache the
/// hostname for an address. `cache_hostname` is `params.cache_hostname`
/// (disabled → no-op, parity `return true`). iface is always NULL
/// (parity). Divergence: the reference strdup-s into a fixed item
/// field; Aeris stores an owned `String` (no OOM path).
pub fn ipcache_put_hostname(
    cache: &mut IpCache,
    addr: IpAddrView,
    hostname: &str,
    hostname_is_ip: bool,
    cache_hostname: bool,
    now: u64,
) {
    if !cache_hostname {
        return;
    }
    let item = cache.touch(addr, None, now);
    // parity: update when NULL or differing (`!ipc->hostname ||
    // strcmp(...)`).
    if item.hostname.as_deref() != Some(hostname) {
        item.hostname = Some(hostname.to_owned());
        item.hostname_is_ip = hostname_is_ip;
    }
}

/// Parity `ipcache_get_hostname` (desync.c:803-836): look up a cached
/// hostname. Returns `Some((hostname, hostname_is_ip))` or `None`
/// (parity: disabled cache, or no/empty cached hostname → the
/// reference returns `*hostname == 0` false). iface is always NULL
/// (parity). Divergence: the reference copies into a caller buffer
/// (truncating at `hostname_buf_len - 1`); Aeris borrows the cached
/// `String` (no fixed-buffer truncation surface).
pub fn ipcache_get_hostname(
    cache: &IpCache,
    addr: IpAddrView,
    cache_hostname: bool,
) -> Option<(&str, bool)> {
    if !cache_hostname {
        return None;
    }
    cache.find(addr, None).and_then(|item| {
        item.hostname
            .as_deref()
            // parity: the reference returns `*hostname` — an
            // empty cached hostname reads as false (not found).
            .filter(|h| !h.is_empty())
            .map(|h| (h, item.hostname_is_ip))
    })
}

/// Parity `ipcache_update_ttl` (desync.c:837-867): push the track's
/// incoming TTL into the cache, or pull a cached TTL back when the
/// track has none. No-op in server mode (parity: the first packet is
/// incoming there). `now` is the boot clock for the cache touch.
pub fn ipcache_update_ttl(
    cache: &mut IpCache,
    track: &mut Track,
    addr: IpAddrView,
    iface: Option<&str>,
    server: bool,
    now: u64,
) {
    if server {
        return;
    }
    if track.incoming_ttl != 0 {
        let item = cache.touch(addr, iface, now);
        item.ttl = track.incoming_ttl;
    } else if let Some(item) = cache.find(addr, iface).filter(|item| item.ttl != 0) {
        track.incoming_ttl = item.ttl;
    }
}

/// Parity `ipcache_get_ttl` (desync.c:868-880): pull a cached TTL into
/// the track when it has none. No-op in server mode or when the track
/// already carries an incoming TTL.
pub fn ipcache_get_ttl(
    cache: &IpCache,
    track: &mut Track,
    addr: IpAddrView,
    iface: Option<&str>,
    server: bool,
) {
    if track.incoming_ttl != 0 || server {
        return;
    }
    if let Some(item) = cache.find(addr, iface).filter(|item| item.ttl != 0) {
        track.incoming_ttl = item.ttl;
    }
}

// ---------------------------------------------------------------------------
// DNS-фид — parity `dns_extract_name`/`dns_skip_name`/`feed_dns_response`
// (desync.c:1757-1896). 10e-единца UDP-1(c).
// ---------------------------------------------------------------------------

/// Паритет-ёмкость имени: `char name[256]` вызывающего (desync.c:1831).
const DNS_NAME_MAX: usize = 256;

/// Parity `dns_extract_name` (desync.c:1757-1794): извлечение имени
/// из DNS-сообщения — реальные метки или указатель компрессии
/// (`0xC0`-префикс, смещение ОТ НАЧАЛА СООБЩЕНИЯ); метки склеиваются
/// через `.` в нижнем регистре. Возврат — смещение ПОСЛЕ имени
/// (паритет `bptr ? a+2 : p+1`).
///
/// Дивергенции (структурные):
/// - `data` — всё сообщение (паритет `b..e`), `pos` — смещение `a`;
///   типизированный `Option<usize>` вместо NULL-возврата;
/// - `name` — байтовый `Vec<u8>` (паритет `char name[256]`: сырые
///   байты + `to_ascii_lowercase` по байту; гейты ёмкости сохранены —
///   `DNS_NAME_MAX`); вызывающий обнуляет буфер ПЕРЕД каждым вызовом
///   (паритет :1844 `*name = 0`) — здесь `clear()` внутри (эквивалент:
///   при провале вызывающий сразу выходит); строковая конверсия —
///   на стороне потребителя (прецедент TCP-лэйна `from_utf8_lossy`);
/// - `tolower` — C-локаль ASCII-only → `to_ascii_lowercase`
///   (прецедент `strncasestr`).
fn dns_extract_name(data: &[u8], pos: usize, name: &mut Vec<u8>) -> Option<usize> {
    // parity :1764: `if (!name_size) return NULL` — ёмкость фикс-
    // константа (`DNS_NAME_MAX`), ноль недостижим.
    name.clear();

    // Граница: эталон при `a == e` читает байт ЗА границей, но ОБА
    // пути дают NULL (:1769 `a+1>=e` / :1778 `p>=e`) — результат
    // эквивалентен; Aeris за границу не читает (без UB-поверхности).
    if pos >= data.len() {
        return None;
    }

    // parity :1766-1776: указатель или реальное имя
    let bptr = data[pos] & 0xC0 == 0xC0;
    let mut p = if bptr {
        // parity :1769: a+1 >= e → NULL
        if pos + 1 >= data.len() {
            return None;
        }
        // parity :1771: off = (*a & 0x3F)<<8 | a[1]
        (usize::from(data[pos] & 0x3F) << 8) | usize::from(data[pos + 1])
    } else {
        // parity :1776: реальное имя
        pos
    };

    // parity :1778: p >= e → NULL
    if p >= data.len() {
        return None;
    }

    // parity :1779-1790: обход меток
    while data[p] != 0 {
        if !name.is_empty() {
            // parity :1781-1784: разделитель + гейт ёмкости
            if name.len() >= DNS_NAME_MAX {
                return None;
            }
            name.push(b'.');
        }
        // parity :1786-1787: mixed ptr+real не поддерживается
        let y = data[p];
        if y & 0xC0 != 0
            || p + usize::from(y) + 1 >= data.len()
            || usize::from(y) + 1 >= DNS_NAME_MAX - name.len()
        {
            return None;
        }
        // parity :1788: копия метки в нижнем регистре
        p += 1;
        for x in 0..usize::from(y) {
            name.push(data[p + x].to_ascii_lowercase());
        }
        p += usize::from(y);
    }

    // parity :1791-1792: финальный гейт ёмкости + терминальный нуль
    // (у `Vec<u8>` терминирования нет)
    if name.len() >= DNS_NAME_MAX {
        return None;
    }
    // parity :1793: bptr ? a+2 : p+1
    Some(if bptr { pos + 2 } else { p + 1 })
}

/// Parity `dns_skip_name` (desync.c:1795-1819): ленивый пропуск имени
/// — поддерживаются смешанные компрессированные/несжатые имена
/// (:1797-1798). Дивергенция (структурная): курсор в лоб (`&mut &[u8]`)
/// вместо пары `(*a, *len)` наружу.
fn dns_skip_name(cur: &mut &[u8]) -> bool {
    loop {
        // parity :1801: *len < 2 → false
        if cur.len() < 2 {
            return false;
        }
        if cur[0] & 0xC0 == 0xC0 {
            // parity :1802-1806: указатель — конец имени
            *cur = &cur[2..];
            break;
        }
        if cur[0] == 0 {
            // parity :1808-1812: нулевая длина — конец имени
            *cur = &cur[1..];
            break;
        }
        // parity :1814-1816: метка
        let y = usize::from(cur[0]);
        if cur.len() < y + 1 {
            return false;
        }
        *cur = &cur[y + 1..];
    }
    true
}

/// Parity `feed_dns_response` (desync.c:1821-1896): DNS-ответ →
/// ipcache — вопросы типа A/AAAA (класс IN), ответы IN-класса с
/// RDATA 4/16 байт. `now` — часы загрузки (инъекция `now_boot`,
/// дисциплина [`PrologParams`]); DLOG-вызовы опущены
/// (runtime-логирование — прецедент TLSDebug).
///
/// Дивергенция (структурная): `cache_hostname`/`ipcache`/`now` —
/// явные параметры (эталон читает глобальные `params`/статик-кэш).
///
/// Стадия: публичная поверхность — подключение к UDP-лэйну
/// (`udp_packet_play`) в 10e-единце UDP-1(d); прецедент —
/// `udp_standard_protocol_probe` (UDP-1(b)).
pub fn feed_dns_response(
    ipcache: &mut IpCache,
    cache_hostname: bool,
    now: u64,
    data: &[u8],
) -> bool {
    // parity :1823: кэш отключён — no-op с успехом
    if !cache_hostname {
        return true;
    }

    // parity :1833: минимум заголовка + флаг ответа
    if data.len() < 12 || data[2] & 0x80 == 0 {
        return false;
    }
    // parity :1834-1836: счётчики вопросов/ответов
    let qcount = u16::from_be_bytes([data[4], data[5]]);
    if qcount == 0 {
        return false;
    }
    let acount = u16::from_be_bytes([data[6], data[7]]);
    // parity :1838-1842: ответ без записей — false
    if acount == 0 {
        return false;
    }

    // parity :1843: a += 12; len -= 12
    // parity :1844-1864: обход вопросов
    let mut name = Vec::new();
    let mut pos = 12usize;
    for _ in 0..qcount {
        // parity :1846: несколько запросов с именами не поддерживаются
        // (паритет `if (*name)` — ПЕРВЫЙ байт имени)
        if name.first().is_some_and(|&b| b != 0) {
            return false;
        }
        // parity :1848: запоминаем исходное имя запроса
        let Some(end) = dns_extract_name(data, pos, &mut name) else {
            return false;
        };
        // parity :1849-1850: len -= p-a; QCLASS обязан быть IN (1)
        if data.len() - end < 4 || data[end + 2] != 0 || data[end + 3] != 1 {
            return false;
        }
        // parity :1851-1857: запрос обязан быть A или AAAA
        let typ = u16::from_be_bytes([data[end], data[end + 1]]);
        if typ != 1 && typ != 28 {
            return false; // (DLOG опущен)
        }
        // parity :1863: a = p+4; len -= 4
        pos = end + 4;
    }
    // parity :1865: имя так и не извлечено — false (паритет `!*name`)
    if name.first().is_none_or(|&b| b == 0) {
        return false;
    }
    // Дивергенция: байты → строка для кэша (прецедент TCP-лэйна —
    // `String::from_utf8_lossy`, desync.rs ps.host); паритет кладёт в
    // кэш сырые байты.
    let name_str = String::from_utf8_lossy(&name);

    // parity :1866-1894: обход ответов
    let mut cur = &data[pos..];
    for _ in 0..acount {
        // parity :1868: пропуск имени записи
        if !dns_skip_name(&mut cur) {
            return false;
        }
        // parity :1869-1871: фикс-заголовок записи + RDATA-длина
        if cur.len() < 10 {
            return false;
        }
        let dlen = u16::from_be_bytes([cur[8], cur[9]]) as usize;
        if cur.len() < dlen + 10 {
            return false;
        }
        // parity :1872-1892: IN-класс + A/AAAA
        if cur[2] == 0 && cur[3] == 1 {
            let typ = u16::from_be_bytes([cur[0], cur[1]]);
            match typ {
                // parity :1877-1882: A — RDATA ровно 4 байта; при
                // ином dlen — пропуск (паритет :1878)
                1 if dlen == 4 => {
                    // срез точно 4 байт (гейт выше) — unwrap
                    // безопасен; порядок байт — network (паритет
                    // `(struct in_addr *)(a+10)` без конверсий)
                    let addr = IpAddrView::V4(cur[10..14].try_into().unwrap());
                    ipcache_put_hostname(ipcache, addr, &name_str, false, cache_hostname, now);
                }
                // parity :1883-1888: AAAA — RDATA ровно 16 байт; при
                // ином dlen — пропуск (паритет :1884)
                28 if dlen == 16 => {
                    let addr = IpAddrView::V6(cur[10..26].try_into().unwrap());
                    ipcache_put_hostname(ipcache, addr, &name_str, false, cache_hostname, now);
                }
                // parity :1889-1890: прочие типы/размеры — пропуск
                // (DLOG опущен)
                _ => {}
            }
        }
        // parity :1893: len -= 10+dlen; a += 10+dlen
        cur = &cur[10 + dlen..];
    }
    // parity :1895
    true
}

// ---------------------------------------------------------------------------
// Profile matching — parity `dp_match_data`/`dp_match`/`dp_find`
// (desync.c:206-386). 10e-единца 4b(i).
// ---------------------------------------------------------------------------

/// L3 protocol numbers used by the match dispatch (parity `IPPROTO_*`;
/// the dissect module keeps its own private copies).
/// TCP protocol number (parity `IPPROTO_TCP`).
pub const L3PROTO_TCP: u8 = 6;
/// UDP protocol number (parity `IPPROTO_UDP`).
pub const L3PROTO_UDP: u8 = 17;
/// ICMP protocol number (parity `IPPROTO_ICMP`).
pub const L3PROTO_ICMP: u8 = 1;
/// ICMPv6 protocol number (parity `IPPROTO_ICMPV6`).
pub const L3PROTO_ICMPV6: u8 = 58;

/// Match input — parity `struct dp_match_data` (desync.c:206-222).
///
/// Divergences (structural, D-36):
/// - the reference keeps `ip`/`ip6` (and `ipr`/`ipr6`) as separate
///   pointers; [`IpAddrView`] is family-typed, so ONE slot carries
///   either family. The reference never has both families at once
///   (`setup_direction` NULLs the other), so the semantics are equal.
/// - `ssid` is NOT a field: `HAS_FILTER_SSID` is Linux-only
///   (nfqws.h:5-6) — the Windows build compiles the check out, and
///   lib.rs divergence note 1 already drops the Linux-only
///   `--filter-ssid*` options.
/// - `fwmark` is kept for struct parity but the check itself is
///   `#ifdef __linux__` (desync.c:232-235) — compiled out here like
///   in the reference Windows build.
#[derive(Clone, Copy, Debug)]
pub struct DpMatchData<'a> {
    /// L3 protocol number (parity `l3proto`).
    pub l3proto: u8,
    /// Target (server-side) address (parity `ip`/`ip6`).
    pub ip: Option<IpAddrView>,
    /// Reversed (client-side) address (parity `ipr`/`ipr6`).
    pub ipr: Option<IpAddrView>,
    /// Hostname (parity `hostname`; NULL = unknown).
    pub hostname: Option<&'a str>,
    /// `--filter-hostlist-nosubdom` semantics (parity `bNoSubdom`).
    pub b_no_subdom: bool,
    /// L7 protocol of the packet (parity `l7proto`).
    pub l7proto: L7Proto,
    /// Firewall mark (parity `fwmark`; unchecked — Linux-only).
    pub fwmark: u32,
    /// L4 port (parity `port`).
    pub port: u16,
    /// ICMP type (parity `icmp_type`).
    pub icmp_type: u8,
    /// ICMP code (parity `icmp_code`).
    pub icmp_code: u8,
    /// Process name (parity `process_name`; NULL = unknown).
    pub process_name: Option<&'a str>,
}

/// Resolved list collections of ONE profile — parity the registered
/// `hl_collection`/`hl_collection_exclude`/`ips_collection`/
/// `ips_collection_exclude` items (hostlist.c:313-336,
/// ipset.c:287-309 register each source as one item).
///
/// The reference walks the collections WITH a reload check first
/// (`HostlistsReloadCheckForProfile`, desync.c:299; `IpsetCheck_`
/// reloads too, ipset.c:241). Reload is a registry concern in Aeris
/// ([`crate::sources::ListRegistry::reload_all`]) — the CALLER must
/// have refreshed the lists before matching (parity: a failed reload
/// makes the check return false; wire in the engine unit).
#[derive(Clone, Copy, Debug, Default)]
pub struct ProfileLists<'a> {
    /// Resolved include hostlists.
    pub hl_include: &'a [crate::sources::RegisteredList],
    /// Resolved exclude hostlists.
    pub hl_exclude: &'a [crate::sources::RegisteredList],
    /// Resolved include ipsets.
    pub ips_include: &'a [crate::sources::RegisteredList],
    /// Resolved exclude ipsets.
    pub ips_exclude: &'a [crate::sources::RegisteredList],
    /// Resolved applist contents, in `dp.filter_applist` NAME order
    /// (parity: the reference profile holds resolved applist POINTERS
    /// — nfqws.c:2949 «resolve names once»). A missing name resolves
    /// to an empty list (the reference `strpool_search` on an absent
    /// pool never matches).
    pub applists: &'a [&'a [String]],
}

/// Parity `dp_match` (desync.c:224-326), Windows build (`HAS_APPLIST`
/// = 1 — nfqws.h:9-10; `HAS_FILTER_SSID`/fwmark compiled out).
///
/// Check order is the reference's: L3 family → applist fast path →
/// L7 → L4 dispatch → applist full → hostlist/ipset gates →
/// autohostlist win → hostlist check.
///
/// **`filter_defaults` normalization is applied inline** (parity
/// nfqws.c:1575-1589, run once per profile at startup in the
/// reference): the reference materialises the normalized state
/// (`!b_filter_l3` → both families allowed; any non-empty L4 list →
/// empty sibling categories get a never-matching deny filter). Aeris
/// keeps profiles immutable, so the SAME decisions are computed here
/// without mutation — an equivalence transformation, behaviourally
/// identical (the deny filters never match, so an empty category with
/// a configured sibling rejects; with NO L4 filter at all an empty
/// category matches everything — pools.c:771/829/887).
pub fn dp_match(dp: &DesyncProfile, m: &DpMatchData<'_>, lists: &ProfileLists<'_>) -> bool {
    // L3 filter (parity :237-239 + filter_defaults :1578): an address
    // of a family the profile does not accept kills the match. With
    // no `--filter-l3` both families are allowed.
    let v4_ok = !dp.b_filter_l3 || dp.filter_ipv4;
    let v6_ok = !dp.b_filter_l3 || dp.filter_ipv6;
    match m.ip {
        Some(IpAddrView::V4(_)) if !v4_ok => return false,
        Some(IpAddrView::V6(_)) if !v6_ok => return false,
        _ => {}
    }

    // applist fast-path pre-check (parity :243-247).
    let has_applist_filter =
        dp.filter_app_status == AppStatus::Known || !dp.filter_applist.is_empty();
    if (has_applist_filter && m.process_name.is_none())
        || (dp.filter_app_status == AppStatus::Unknown && m.process_name.is_some())
    {
        return false;
    }

    // L7 filter (parity :251-253).
    if !dp.filter_l7.matches_proto(m.l7proto) {
        return false;
    }

    // L4 dispatch (parity :255-269) with the filter_defaults
    // deny-if-empty normalization inline: an EMPTY category matches
    // everything ONLY when no L4 filter is configured at all; with a
    // configured sibling the reference's deny filter rejects.
    let any_l4 =
        !dp.pf_tcp.is_empty() || !dp.pf_udp.is_empty() || !dp.icf.is_empty() || !dp.ipf.is_empty();
    let l4_ok = match m.l3proto {
        L3PROTO_TCP => !any_l4 || dp.pf_tcp.iter().any(|f| f.matches(m.port)),
        L3PROTO_UDP => !any_l4 || dp.pf_udp.iter().any(|f| f.matches(m.port)),
        L3PROTO_ICMP | L3PROTO_ICMPV6 => {
            !any_l4 || dp.icf.iter().any(|f| f.matches(m.icmp_type, m.icmp_code))
        }
        _ => !any_l4 || dp.ipf.iter().any(|f| f.matches(m.l3proto)),
    };
    if !l4_ok {
        return false;
    }

    // applist full check (parity :276-297): walk the profile's applist
    // NAMES (LIST_FOREACH over `filter_applist`); each name carries its
    // resolved contents in `lists.applists` (same order — a missing
    // resolution is an empty pool, never matches). First hit wins,
    // then `in_list == neg` rejects.
    if !dp.filter_applist.is_empty() {
        let proc = m.process_name.unwrap_or("");
        let mut in_list = false;
        for (idx, _name) in dp.filter_applist.iter().enumerate() {
            let items = lists.applists.get(idx).copied().unwrap_or(&[] as &[String]);
            if items.iter().any(|p| p == proc) {
                in_list = true;
                break;
            }
        }
        let neg = dp.filter_applist_neg.unwrap_or(false);
        if in_list == neg {
            return false;
        }
    }

    // hostlists (parity :299-324).
    //
    // `hostlists_empty` mirrors `PROFILE_HOSTLISTS_EMPTY` (params.h:
    // 124: hl_collection + hl_collection_exclude both empty). The
    // reference registers the auto hostlist INTO hl_collection
    // (RegisterHostlist bExclude=false, nfqws.c:2732), so an auto
    // hostlist makes the collection non-empty; Aeris stores it in the
    // separate `hostlist_auto` field, so it is counted here explicitly
    // (independent of how the caller resolves the slices).
    let hostlists_empty =
        lists.hl_include.is_empty() && lists.hl_exclude.is_empty() && dp.hostlist_auto.is_none();
    if dp.hostlist_auto.is_none() && m.hostname.is_none() && !hostlists_empty {
        // avoid cpu-consuming ipset check: profile cannot win without
        // a hostname while regular hostlists are present.
        return false;
    }
    // IpsetCheck (parity :305-307; ipset.c:276-284): absent
    // collections pass; otherwise excludes first (original AND
    // reversed), then old-compat empty-include pass, then includes.
    if !ipset_profile_check(dp, lists, m) {
        return false;
    }

    // autohostlist profiles always win with a known hostname
    // (parity :309-314).
    if dp.hostlist_auto.is_some() && m.hostname.is_some() {
        return true;
    }
    if hostlists_empty {
        // profile without hostlist filter wins (parity :316-318).
        return true;
    }
    // hostlists present: match only with a hostname satisfying them
    // (parity :319-324; `HostlistCheck(..., bSkipReloadCheck=true)`).
    if let Some(host) = m.hostname {
        return crate::sources::hostlist_check(
            lists.hl_include,
            lists.hl_exclude,
            host,
            m.b_no_subdom,
        )
        .matched;
    }
    false
}

/// Parity `IpsetCheck` (ipset.c:276-284) + `IpsetCheck_`
/// (:233-274): both the original and the reversed address are
/// checked inside every collection walk.
fn ipset_profile_check(dp: &DesyncProfile, lists: &ProfileLists<'_>, m: &DpMatchData<'_>) -> bool {
    // PROFILE_IPSETS_ABSENT (params.h:122): both collections empty
    // → pass. The resolved slices mirror the sources 1:1.
    if dp.ips_collection.is_empty() && dp.ips_collection_exclude.is_empty() {
        return true;
    }
    let addr = match m.ip {
        Some(a) => match view_to_ipaddr(a) {
            Some(a) => a,
            None => return false,
        },
        // No L3 address: the reference `SearchIpset` with both NULLs
        // never matches (ipset.c:212-215), so excludes never fire and
        // a non-empty include collection rejects. `dp_find` callers
        // (play_prolog `setup_direction`) always supply an address, so
        // this is a defensive branch; conservative reject.
        None => return false,
    };
    match m.ipr.and_then(view_to_ipaddr) {
        Some(rev) => {
            crate::sources::ipset_check_dual(lists.ips_include, lists.ips_exclude, addr, rev)
        }
        None => crate::sources::ipset_check(lists.ips_include, lists.ips_exclude, addr),
    }
}

/// [`IpAddrView`] (network byte order) → [`std::net::IpAddr`] for the
/// ipset membership surface.
fn view_to_ipaddr(a: IpAddrView) -> Option<std::net::IpAddr> {
    match a {
        IpAddrView::V4(b) => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(b))),
        IpAddrView::V6(b) => Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(b))),
    }
}

/// One profile together with its resolved lists — the unit `dp_find`
/// walks (parity `LIST_FOREACH` over `desync_profiles`).
#[derive(Clone, Copy, Debug)]
pub struct ProfileEntry<'a> {
    /// The profile.
    pub profile: &'a DesyncProfile,
    /// Its resolved list collections.
    pub lists: ProfileLists<'a>,
}

/// Parity `dp_find` (desync.c:327-386): first matching profile in
/// list order wins; `None` = no profile matches (the reference logs
/// «desync profile not found» — DLOG is the runtime's concern).
pub fn dp_find<'a>(
    entries: &'a [ProfileEntry<'a>],
    m: &DpMatchData<'_>,
) -> Option<&'a DesyncProfile> {
    dp_find_with_index(entries, m).map(|(_, dp)| dp)
}

/// [`dp_find`] returning the LIST INDEX alongside the profile — the
/// track's profile cache stores an index (`Track::dp_index`, a safe
/// equivalent of the reference's `desync_profile *dp` pointer).
pub fn dp_find_with_index<'a>(
    entries: &'a [ProfileEntry<'a>],
    m: &DpMatchData<'_>,
) -> Option<(usize, &'a DesyncProfile)> {
    entries
        .iter()
        .enumerate()
        .find(|(_, e)| dp_match(e.profile, m, &e.lists))
        .map(|(i, e)| (i, e.profile))
}

// ---------------------------------------------------------------------------
// Play prolog — parity `play_state`/`play_prolog` (desync.c:1261-1396)
// and the `pass:` verdict shield (:1715-1719, :681-714). 10e-единца
// 4b-ii-b.
// ---------------------------------------------------------------------------

/// Engine parameters the prolog reads (parity the `params` globals:
/// `server`, `ctrack_disable`, `cache_hostname` + the injected boot
/// clock; `debug` logging is the runtime unit's concern).
#[derive(Debug, Clone, Copy, Default)]
pub struct PrologParams {
    /// Engine server mode (parity `params.server`).
    pub server: bool,
    /// Conntrack disabled (parity `params.ctrack_disable`).
    pub ctrack_disable: bool,
    /// Hostname caching enabled (parity `params.cache_hostname`).
    pub cache_hostname: bool,
    /// Boot clock for the pool purge/feed and the cache touches.
    pub now_boot: u64,
}

/// Play state — parity `struct play_state` (desync.c:1261-1278),
/// Windows build surface.
///
/// Divergences (structural, D-36):
/// - `src`/`dst` (the `sockaddr_storage` pair filled by
///   `setup_direction`) are NOT stored: the endpoints are readable
///   from the [`Dissect`] at any time (`src_addr`/`dst_addr`).
/// - `ssid` is absent (`HAS_FILTER_SSID` is Linux-only, nfqws.h:5-6).
/// - `ctrack`/`ctrack_replay` collapse into ONE [`Track`] slot: real
///   mode feeds ctrack (= ctrack_replay), replay mode holds the
///   double-searched ctrack_replay with ctrack NULL — the pipeline
///   distinguishes the modes by its own replay input.
/// - TWO lifetimes (6д(iii-a)): `'a` = the caller-owned data (the
///   profile list, the resolved `dp`) — long-lived; `'p` = the
///   longitudinal track reference derived from the pool borrow —
///   SHORT-lived (it dies at the run entry: the pipeline kills it
///   before the `desync()` run so the host can reach the pool —
///   pipeline header note 11). Unifying them forced the pool borrow
///   to span the whole run (E0597) — the split is the sound shape.
pub struct PlayState<'a, 'p> {
    /// Current verdict (parity `verdict`; PASS until the desync
    /// machine decides — the prolog never changes it).
    pub verdict: u8,
    /// Track direction flag (parity `bReverse`).
    pub b_reverse: bool,
    /// Fixed direction flag (parity `bReverseFixed`).
    pub b_reverse_fixed: bool,
    /// Target (server-side) address (parity `sdip4`/`sdip6`).
    pub sdip: Option<IpAddrView>,
    /// Target port (parity `sdport`).
    pub sdport: u16,
    /// Extracted hostname (parity `host[256]`; empty until the
    /// extraction stages fill it — 10e-единца 4c; the prolog fills it
    /// only from the IP-cache path, parity :1362).
    pub host: String,
    /// L7 protocol (parity `l7proto`).
    pub l7proto: L7Proto,
    /// L7 payload type (parity `l7payload`).
    pub l7payload: L7Payload,
    /// Firewall mark (parity `fwmark`; unchecked — Linux-only).
    pub fwmark: u32,
    /// Resolved desync profile (parity `dp`; ALWAYS present after a
    /// successful prolog — every failure path returns `None`, parity
    /// :1326/:1375 «should never happen»).
    pub dp: &'a DesyncProfile,
    /// Index of [`PlayState::dp`] into the caller-owned profile list.
    /// Divergence (structural): the reference profile OWNS the
    /// resolved list collections (`dp->hl_collection`), so
    /// `HostlistCheck` never needs an index; Aeris lists run parallel
    /// to `entries` (4c decision 2), so the index travels with the
    /// play state — `dp_rediscovery` (4d) reads it for the hostlist
    /// check EVEN WITHOUT a track. Set by the prolog at every
    /// resolution site (the :826/:843-845/:852/:891-894 parity
    /// write-backs). ALWAYS present after a successful prolog.
    pub dp_index: Option<usize>,
    /// Position block for the desync machine (parity `tpos`).
    pub tpos: Option<Positions>,
    /// The tracked connection (parity `ctrack`/`ctrack_replay`;
    /// `None` = untracked packet or conntrack disabled).
    ///
    /// 6д(iii-a) borrow discipline: the longitudinal reference lives
    /// ONLY through the prolog/play/tail-pre phases (no host calls
    /// there). The run entry KILLS it (`ps.track = None` — the
    /// pipeline call sites) and the driver re-derives the track by
    /// [`PlayState::track_key`] through the binding in short borrows
    /// (the host `conntrack_feed` needs the pool during the run —
    /// pipeline header note 11).
    pub track: Option<&'p mut Track>,
    /// 6д(iii-a): the key [`PlayState::track`] lives under (parity
    /// the `ctx->ctrack` identity the reference carries into
    /// `desync()` — desync.c:986). Set by the prolog at the track
    /// resolution sites; the run-slot identity the driver uses once
    /// the longitudinal reference is killed. `None` = trackless run
    /// (parity `ctx->ctrack == NULL` — the adoption gate of 6д(iii-b)).
    pub track_key: Option<ConnKey>,
}

/// Parity `ct_new_postnat_fix` (desync.c:681-714) — Windows build
/// surface.
///
/// The reference's Linux branch (NOT transcribed, D-36): dropping the
/// FIRST packet of a conntracked connection in the postnat chain
/// tears the conntrack entry down, so the workaround rewrites the
/// packet into `MODIFY | NOCSUM` (invalid L3 protocol 255 +
/// TTL/hop-limit 1) instead of dropping. The condition: the tracked
/// first packet (`pcounter == 1`, server-side in server mode) or an
/// untracked SYN/SYN-ACK, and the packet fits the modified buffer.
///
/// The Windows build compiles the branch out: the function always
/// returns `VERDICT_DROP`. Aeris targets Windows (lib.rs divergence
/// note 1) — kept explicit so the pipeline shape stays parity-visible.
pub fn ct_new_postnat_fix() -> u8 {
    VERDICT_DROP
}

/// Parity `pass:` shield (desync.c:1715-1719): a FORWARD
/// (non-reverse-fixed) DROP verdict is routed through
/// [`ct_new_postnat_fix`]; on the Windows surface that degenerates to
/// the identity (see the function docs).
pub fn pass_verdict(b_reverse_fixed: bool, verdict: u8) -> u8 {
    if !b_reverse_fixed && (verdict & VERDICT_MASK) == VERDICT_DROP {
        ct_new_postnat_fix()
    } else {
        verdict
    }
}

/// Parity `play_prolog` (desync.c:1279-1396), Windows build surface.
///
/// Resolves direction, target endpoints, the tracked connection and
/// the desync profile for ONE packet. `None` = the prolog failed and
/// the packet passes with `VERDICT_PASS` (the :1540-1541 shield — the
/// verdict is initialised to PASS at :1287 before every failure
/// path).
///
/// Parity notes:
///
/// 1. The :1290 safety check (`!!dis->ip == !!dis->ip6`) is the
///    family validity gate: the typed view makes the both-set case
///    impossible, `Family::None` = both pointers NULL (parse
///    failure).
/// 2. `dp_find`'s `bNoSubdom` parameter receives `hostname_is_ip` at
///    ALL THREE reference call sites (:1325, :1371, :1455) — the
///    reference's own semantics (an IP-literal hostname is checked
///    without subdomain matching); transcribed as-is.
/// 3. The `HostFailPoolPurgeRateLimited` call (:1377) does NOT run
///    here: the fail-pool binding needs the track's profile index,
///    so the rate-limited purge runs in [`tcp_packet_play`] right
///    after the profile resolution (see the divergence note at its
///    call site — REAL mode only).
/// 4. [`ipcache_update_ttl`]/[`ipcache_get_ttl`] run only with a
///    track present: the reference guards `ctrack &&` INSIDE the
///    helpers (:840, :871), so a NULL track is a no-op either way.
/// 5. Hostname caching: the reference keeps `char *` pointers into
///    the track; Aeris stores owned [`String`]s (divergence — no
///    OOM surface, one clone per cached hostname per packet).
#[allow(clippy::too_many_arguments)]
pub fn play_prolog<'a, 'p>(
    // 6д(iii-a): the pool borrow rides `'p` — the SHORT track slot
    // lifetime (the struct docs); `'a` stays the caller-owned data.
    pool: &'p mut ConntrackPool,
    entries: &'a [ProfileEntry<'a>],
    // 6д(ii): INDEPENDENT lifetime — the cache is read/written inside
    // the prolog only (the hostname is cloned into the owned `host`,
    // :886; nothing borrows the cache out). Tying it to `'a` forced
    // the caller's `ctx.ipcache` reborrow to live as long as the
    // returned `PlayState<'a>`, clashing with the pipeline's second
    // reborrow for `tcp_packet_tail` (same packet). Relaxing it is
    // strictly more permissive — existing callers are unaffected.
    ipcache: &mut IpCache,
    params: &PrologParams,
    dis: &Dissect<'_>,
    tpos: Option<Positions>,
    b_replay: bool,
    ifin: Option<&str>,
    ifout: Option<&str>,
    fwmark: u32,
) -> Option<PlayState<'a, 'p>> {
    // parity :1290: exactly one family present.
    if !matches!(dis.family(), Family::V4 | Family::V6) {
        return None;
    }

    // parity :1296-1301: initial state.
    let mut host = String::new();
    let mut l7proto = L7Proto::Unknown;
    let l7payload = if dis.payload().is_empty() {
        L7Payload::Empty
    } else {
        L7Payload::Unknown
    };
    let mut b_reverse = false;
    let b_reverse_fixed: bool;
    let mut track: Option<&mut Track> = None;
    // 6д(iii-a): the run-slot identity (parity `ctx->ctrack` —
    // desync.c:986). Set at both track resolution sites below.
    let mut track_key: Option<ConnKey> = None;
    let mut dp: Option<&DesyncProfile> = None;
    let mut dp_index: Option<usize> = None;

    // -- direction resolution (parity :1305-1344) -------------------
    if b_replay {
        // parity :1305-1312: replay mode — the queued FORWARD packet
        // is found by double search; a reverse hit never replays.
        let (key, tr, reverse) = pool.double_search_mut(dis)?;
        if reverse {
            return None;
        }
        b_reverse = reverse;
        b_reverse_fixed = b_reverse ^ params.server;
        track = Some(tr);
        track_key = Some(key);
    } else {
        // parity :1332-1340: purge + feed (unless conntrack is
        // disabled).
        if !params.ctrack_disable {
            pool.purge(params.now_boot);
            if let Some((tr, reverse)) = pool.feed(dis, params.now_boot) {
                b_reverse = reverse;
                track = Some(tr);
                // 6д(iii-a): the feed key rule (parity :293-301 —
                // `feed` anchors on the direct key for a forward hit/
                // SYN/UDP creation and on the SWAPPED key for a
                // reverse hit/SYN-ACK; `reverse` carries exactly that
                // distinction): `key = reverse ? conn.swap() : conn`.
                // The extraction cannot fail here — `feed` succeeded,
                // so the packet yielded a key.
                track_key =
                    ConnKey::extract(dis).map(|conn| if reverse { conn.swap() } else { conn });
            }
        }
        // parity :1342: with no track, guess the direction by the
        // interface names (won't work on BSD — noted upstream).
        b_reverse_fixed = if track.is_some() {
            b_reverse ^ params.server
        } else {
            b_reverse = ifin.is_some_and(|s| !s.is_empty()) && ifout.is_none_or(|s| s.is_empty());
            b_reverse
        };
    }

    // parity :1313/:1343: target endpoints.
    let (sdip, sdport) = setup_direction(dis, b_reverse_fixed, params.server);

    // -- profile resolution (parity :1319-1327 replay /
    // :1337+:1349-1390 real) ----------------------------------------
    if b_replay {
        // `track` is always set in replay mode (the double search
        // above bailed otherwise) — the if-let is the reborrow.
        if let Some(tr) = track.as_deref_mut() {
            l7proto = tr.l7proto; // parity :1319
            dp = tr.dp_index.and_then(|i| entries.get(i).map(|e| e.profile)); // :1320
            dp_index = tr.dp_index;
            if dp.is_none() {
                // parity :1325-1326: dp_find fallback + write-back
                // («should never happen» upstream).
                let m = DpMatchData {
                    l3proto: dis.proto(),
                    ip: sdip,
                    ipr: None,
                    hostname: tr.hostname.as_deref(),
                    b_no_subdom: tr.hostname_is_ip, // parity quirk (note 2)
                    l7proto,
                    fwmark,
                    port: sdport,
                    icmp_type: 0xFF,
                    icmp_code: 0xFF,
                    process_name: tr.process_name.as_deref(),
                };
                let (idx, found) = dp_find_with_index(entries, &m)?;
                dp = Some(found);
                tr.dp_index = Some(idx); // parity :1325 write-back
                dp_index = Some(idx);
            }
        }
    } else {
        // parity :1337/:1349: cached profile + l7proto from the track.
        if let Some(tr) = track.as_ref() {
            l7proto = tr.l7proto;
            dp = tr.dp_index.and_then(|i| entries.get(i).map(|e| e.profile));
            dp_index = tr.dp_index;
        }
        // parity :1352-1375: cache miss — hostname sourcing + search.
        if dp.is_none() {
            let mut hostname: Option<String> = None;
            let mut hostname_is_ip = false;
            if let Some(tr) = track.as_deref_mut() {
                hostname = tr.hostname.clone();
                hostname_is_ip = tr.hostname_is_ip;
                // parity :1360-1369: forward direction only — pull
                // the hostname from the IP cache. A NULL target (the
                // reference's both-NULL ipcacheFind) skips the pull:
                // the cache never matches.
                if hostname.is_none()
                    && !b_reverse
                    && let Some((h, is_ip)) = sdip
                        .and_then(|sdip| ipcache_get_hostname(ipcache, sdip, params.cache_hostname))
                {
                    host = h.to_owned();
                    hostname = Some(host.clone());
                    hostname_is_ip = is_ip;
                    tr.hostname = Some(host.clone());
                    tr.hostname_is_ip = is_ip;
                }
            }
            let process_name = track.as_ref().and_then(|tr| tr.process_name.as_deref());
            let m = DpMatchData {
                l3proto: dis.proto(),
                ip: sdip,
                ipr: None,
                hostname: hostname.as_deref(),
                b_no_subdom: hostname_is_ip, // parity quirk (note 2)
                l7proto,
                fwmark,
                port: sdport,
                icmp_type: 0xFF,
                icmp_code: 0xFF,
                process_name,
            };
            let (idx, found) = dp_find_with_index(entries, &m)?; // parity :1371/:1375
            dp = Some(found);
            dp_index = Some(idx);
            if let Some(tr) = track.as_deref_mut() {
                tr.dp_index = Some(idx); // parity :1372-1373
            }
        }

        // parity :1377: HostFailPoolPurgeRateLimited — runs in
        // tcp_packet_play after the profile resolution (note 3).

        // parity :1380-1390: TTL flow (server mode no-ops inside the
        // helpers; a NULL track skips them — note 4).
        if let Some(sdip) = sdip {
            if b_reverse_fixed {
                if let Some(tr) = track.as_deref_mut() {
                    if tr.incoming_ttl == 0 {
                        tr.incoming_ttl = ttl46(dis); // parity :1384
                    }
                    ipcache_update_ttl(ipcache, tr, sdip, ifin, params.server, params.now_boot);
                }
            } else if let Some(tr) = track.as_deref_mut() {
                ipcache_get_ttl(ipcache, tr, sdip, ifout, params.server);
            }
        }
    }

    // parity :1393: fall back to the track's positions.
    let mut tpos = tpos;
    tpos = tpos.or_else(|| track.as_ref().map(|tr| tr.positions));

    // parity :1326/:1375: a successful prolog always resolves the
    // profile (every failure path above returns None).
    let dp = dp?;

    Some(PlayState {
        verdict: VERDICT_PASS, // parity :1287
        b_reverse,
        b_reverse_fixed,
        sdip,
        sdport,
        host,
        l7proto,
        l7payload,
        fwmark,
        dp,
        // инвариант пролога: dp найден ⇒ индекс разрешён (каждый
        // путь выше, где dp=Some, выставляет dp_index=Some).
        dp_index,
        tpos,
        track,
        // 6д(iii-a): выставляется на обоих сайтах разрешения трека
        // (replay: ключ из double_search_mut; real: правило вывода
        // из reverse — см. там же).
        track_key,
    })
}

// ---------------------------------------------------------------------------
// Reasm/delayed orchestration primitives — parity desync.c:389-678 and
// the `rawsend` family (darkmagic.c:2066-2085), the auto-hostlist
// retrans group (desync.c:395-557) and `replay_queue` (desync.c:
// 2330-2375). 10e-единца 4c(i).
//
// Injection surface (`rawsend`/RST emission/replay re-injection) is
// the runtime unit's concern (10e-единца 6): 4c models the control
// flow against the injectable [`RawSink`] (journal 4c decision 1).
// DLOG/HOSTLIST_DEBUGLOG_APPEND lines are runtime logging — dropped
// (decision 4). The fail pools are caller-owned per profile (decision
// 2: Aeris profiles are immutable — the pools live beside the
// profile list, indexed like `dp_index`).
// ---------------------------------------------------------------------------

/// Parity `ctrack_stop_retrans_counter` (desync.c:389-393): halt the
/// retransmission tracking — but ONLY while the autohostlist check is
/// active (the reference gate `ctrack->hostname_ah_check`).
pub fn ctrack_stop_retrans_counter(ctrack: &mut Track) {
    if ctrack.hostname_ah_check {
        ctrack.req_retrans_counter = RETRANS_COUNTER_STOP;
    }
}

/// Parity `auto_hostlist_reset_fail_counter` (desync.c:395-409): the
/// site is working — drop the host's fail counter. `None` hostname =
/// no-op (parity `if (hostname)`). Returns whether a counter existed
/// (the reference only logs then).
pub fn auto_hostlist_reset_fail_counter(
    fail_pool: &mut HostFailPool,
    hostname: Option<&str>,
) -> bool {
    match hostname {
        Some(h) => fail_pool.reset(h),
        None => false,
    }
}

/// Parity `seq_within` (helpers.c:307-310): wrap-aware inclusive
/// range — transcribed literally (plain u32 compares, the two interval
/// shapes).
pub fn seq_within(s: u32, s1: u32, s2: u32) -> bool {
    (s2 >= s1 && s >= s1 && s <= s2) || (s2 < s1 && (s <= s2 || s >= s1))
}

/// Parity `is_retransmission` (desync.c:411-414): true when
/// `uppos_prev - pos` has bit 31 CLEAR (u32 wrapping subtract — the
/// reference tests `!((uppos_prev - pos) & 0x80000000)`).
pub fn is_retransmission(pos: &Position) -> bool {
    (pos.uppos_prev.wrapping_sub(pos.pos) & 0x8000_0000) == 0
}

/// Parity `reasm_start` (desync.c:601-618).
///
/// The reference `proto` parameter is unused in the body — dropped.
/// `ReasmInit` fails only on OOM (parity :606-613; Aeris `new` cannot
/// fail — reasm.rs divergence); the `ReasmFeed` result is IGNORED
/// (parity :608). A too-large `sz` returns false WITHOUT touching the
/// session (parity: ReasmClear ran first, then the size gate fails —
/// the session stays empty).
pub fn reasm_start(
    reasm: &mut Reassemble,
    seq: u32,
    sz: usize,
    sz_max: usize,
    payload: &[u8],
) -> bool {
    reasm.clear();
    if sz <= sz_max {
        *reasm = Reassemble::new(sz, seq);
        let _ = reasm.feed(seq, payload); // parity :608: result ignored
        true
    } else {
        false
    }
}

/// Parity `reasm_client_start` (desync.c:619-634): the server-window
/// gate (:621-631 — `pcounter != 0` means the server window is known;
/// a window smaller than the expected reasm size cancels the session
/// BEFORE the payload type is recorded), then the payload-type
/// recording (:632) and the TCP seq choice (:633 — UDP feeds with
/// `size_present`, handled by [`reasm_client_feed`]).
pub fn reasm_client_start(
    ctrack: &mut Track,
    proto: u8,
    pl: L7Payload,
    sz: usize,
    sz_max: usize,
    payload: &[u8],
) -> bool {
    // parity :623: `winsize_calc < sz` — the reference compares a
    // uint32 against a size_t (widening); same on 64-bit.
    if proto == L3PROTO_TCP
        && ctrack.positions.server.pcounter != 0
        && (ctrack.positions.server.winsize_calc as usize) < sz
    {
        return false;
    }
    ctrack.reasm_client_payload = pl;
    let seq = if proto == L3PROTO_TCP {
        ctrack.positions.client.seq_last
    } else {
        0
    };
    reasm_start(&mut ctrack.reasm_client, seq, sz, sz_max, payload)
}

/// Parity `reasm_feed` (desync.c:635-652).
///
/// Divergence (structural): the reference takes `ctrack` (for
/// `send_delayed`) plus a separate `reasm` pointer; Aeris takes the
/// two DISJOINT borrows explicitly so callers can pass
/// `&mut ctrack.reasm_client` and `&mut ctrack.delayed` at once. The
/// reference `proto` parameter is unused — dropped. A failed feed
/// clears the session and flushes the delayed queue (parity :646-648);
/// the `send_delayed` result is ignored (parity).
pub fn reasm_feed<S: RawSink + ?Sized>(
    reasm: &mut Reassemble,
    delayed: &mut RawPacketQueue,
    seq: u32,
    payload: &[u8],
    sink: &mut S,
) -> bool {
    if !reasm.is_empty() {
        if reasm.feed(seq, payload) {
            true
        } else {
            reasm.clear();
            let _ = send_delayed(sink, delayed); // parity :648
            false
        }
    } else {
        false
    }
}

/// Parity `reasm_client_feed` (desync.c:653-657): TCP feeds with
/// `seq_last`, UDP with the session's `size_present` (parity cast).
pub fn reasm_client_feed<S: RawSink + ?Sized>(
    ctrack: &mut Track,
    proto: u8,
    payload: &[u8],
    sink: &mut S,
) -> bool {
    let seq = if proto == L3PROTO_TCP {
        ctrack.positions.client.seq_last
    } else {
        ctrack.reasm_client.size_present() as u32
    };
    // parity: ctrack->reasm_client + ctrack->delayed are disjoint
    let (reasm, delayed) = (&mut ctrack.reasm_client, &mut ctrack.delayed);
    reasm_feed(reasm, delayed, seq, payload, sink)
}

/// Parity `reasm_client_stop` (desync.c:658-670): a non-empty session
/// is cleared with the payload type reset to L7P_UNKNOWN; the delayed
/// queue flushes ALWAYS (parity :668 — outside the emptiness check).
/// The reference `dlog_msg` parameter is logging — dropped (decision
/// 4); [`reasm_client_cancel`] / [`reasm_client_fin`] differ in the
/// message only (parity :671-678).
pub fn reasm_client_stop<S: RawSink + ?Sized>(ctrack: &mut Track, sink: &mut S) {
    if !ctrack.reasm_client.is_empty() {
        ctrack.reasm_client.clear();
        ctrack.reasm_client_payload = L7Payload::Unknown;
    }
    let _ = send_delayed(sink, &mut ctrack.delayed);
}

/// Parity `reasm_client_cancel` (desync.c:671-674).
pub fn reasm_client_cancel<S: RawSink + ?Sized>(ctrack: &mut Track, sink: &mut S) {
    reasm_client_stop(ctrack, sink);
}

/// Parity `reasm_client_fin` (desync.c:675-678).
pub fn reasm_client_fin<S: RawSink + ?Sized>(ctrack: &mut Track, sink: &mut S) {
    reasm_client_stop(ctrack, sink);
}

/// Parity `reverse_ip` (darkmagic.c:634-649): swap the L3
/// source/destination; the IPv4 lane also fixes the header checksum
/// (parity :641 — `ip4_fix_checksum` inside). Operates on the FIXED
/// header bytes (20 = IPv4 / 40 = IPv6); any other length is a caller
/// bug (the RST builder passes dissect-guaranteed sizes).
pub fn reverse_ip(l3: &mut [u8]) {
    match l3.len() {
        20 => {
            let (head, tail) = l3.split_at_mut(16);
            let mut src: [u8; 4] = head[12..16].try_into().unwrap();
            let mut dst: [u8; 4] = tail[0..4].try_into().unwrap();
            std::mem::swap(&mut src, &mut dst);
            head[12..16].copy_from_slice(&src);
            tail[0..4].copy_from_slice(&dst);
            // parity :641: the v4 lane fixes the checksum
            ip4_fix_checksum(l3).expect("reverse_ip: 20-byte header covers the checksum field");
        }
        40 => {
            let (head, tail) = l3.split_at_mut(24);
            let mut src: [u8; 16] = head[8..24].try_into().unwrap();
            let mut dst: [u8; 16] = tail[0..16].try_into().unwrap();
            std::mem::swap(&mut src, &mut dst);
            head[8..24].copy_from_slice(&src);
            tail[0..16].copy_from_slice(&dst);
        }
        n => unreachable!("reverse_ip: fixed header must be 20 or 40 bytes, got {n}"),
    }
}

/// Parity `reverse_tcp` (darkmagic.c:650-659): swap the ports and the
/// seq/ack pair in a 20-byte TCP header.
pub fn reverse_tcp(tcp: &mut [u8]) {
    // ports
    let sport = [tcp[0], tcp[1]];
    let dport = [tcp[2], tcp[3]];
    tcp[0..2].copy_from_slice(&dport);
    tcp[2..4].copy_from_slice(&sport);
    // seq <-> ack
    let mut seq = [0u8; 4];
    let mut ack = [0u8; 4];
    seq.copy_from_slice(&tcp[4..8]);
    ack.copy_from_slice(&tcp[8..12]);
    tcp[4..8].copy_from_slice(&ack);
    tcp[8..12].copy_from_slice(&seq);
}

/// RST packet assembly for the retrans reset (parity desync.c:442-484,
/// decision 8): the fixed headers copied from the dissected packet
/// (options/extension headers dropped), reversed, RST-flagged with
/// the tracked server window, checksummed.
///
/// Buffer invariants (no bounds surface): the family gate guarantees
/// `packet().len() >= 20/40` (dissect lanes) and the TCP gate
/// `l4().len() >= 20` (`check_tcp` — `th_off << 2 >= 20`).
fn build_rst_packet(ctrack: &Track, dis: &Dissect<'_>) -> Vec<u8> {
    // parity :459/:470: *tcp = *dis->tcp (fixed 20 bytes)
    let mut tcp = dis.l4()[..20].to_vec();
    let mut l3: Vec<u8> = match dis.family() {
        Family::V4 => {
            // parity :450-459: *ip = *dis->ip; ip_hl=5; ip_len=40; ip_id=0
            let mut ip = dis.packet()[..20].to_vec();
            ip[0] = (ip[0] & 0xF0) | 5;
            ip[2..4].copy_from_slice(&40u16.to_be_bytes()); // htons(20+20)
            ip[4..6].copy_from_slice(&0u16.to_be_bytes()); // ip_id = 0
            ip
        }
        Family::V6 => {
            // parity :461-470: *ip6 = *dis->ip6; plen=20; nxt=TCP;
            // flow = server pos ip6flow or 0x60000000 (htonl)
            let mut ip6 = dis.packet()[..40].to_vec();
            ip6[4..6].copy_from_slice(&20u16.to_be_bytes());
            ip6[6] = L3PROTO_TCP;
            let flow = ctrack.positions.server.ip6flow;
            ip6[0..4].copy_from_slice(&(if flow != 0 { flow } else { 0x6000_0000 }).to_be_bytes());
            ip6
        }
        // parity :472-473 `else return true` (should never happen) —
        // the caller gates on family validity; unreachable here.
        Family::None => unreachable!("build_rst_packet: caller gates on family"),
    };

    // parity :475-480: reverse + RST fields + checksum
    reverse_ip(&mut l3);
    reverse_tcp(&mut tcp);
    tcp[12] = (tcp[12] & 0xF0) | 5; // th_off = 5 (options removed)
    tcp[13] = TH_RST; // th_flags = RST
    tcp[14..16].copy_from_slice(&ctrack.positions.server.winsize.to_be_bytes());
    match dis.family() {
        Family::V4 => {
            let src: &[u8; 4] = l3[12..16].try_into().unwrap();
            let dst: &[u8; 4] = l3[16..20].try_into().unwrap();
            tcp4_fix_checksum(&mut tcp, src, dst).expect("build_rst_packet: 20-byte TCP header");
        }
        Family::V6 => {
            let src: &[u8; 16] = l3[8..24].try_into().unwrap();
            let dst: &[u8; 16] = l3[24..40].try_into().unwrap();
            tcp6_fix_checksum(&mut tcp, src, dst).expect("build_rst_packet: 20-byte TCP header");
        }
        Family::None => unreachable!("build_rst_packet: caller gates on family"),
    }

    let mut pkt = l3;
    pkt.extend_from_slice(&tcp);
    pkt
}

/// Parity `auto_hostlist_retrans` (desync.c:417-490) — returns true
/// when the retrans trigger fires.
///
/// The reference `client_ip_port`/`l7proto` parameters feed
/// DLOG/HOSTLIST_DEBUGLOG only — dropped (decision 4). The
/// `ctrack->dp` presence gate is the caller's contract (the profile
/// is resolved from `dp_index` before the call); the fail pool is
/// caller-owned per profile (decision 2). The RST injection sends
/// through the sink with `fwmark = 0` (parity :483 — the result is
/// NOT aggregated there).
#[allow(clippy::too_many_arguments)]
pub fn auto_hostlist_retrans<S: RawSink + ?Sized>(
    ctrack: &mut Track,
    dp: &DesyncProfile,
    dis: &Dissect<'_>,
    threshold: i32,
    client: IpAddrView,
    ifclient: Option<&str>,
    fail_pool: &mut HostFailPool,
    sink: &mut S,
) -> bool {
    // parity :421: the active-check gate
    if !ctrack.hostname_ah_check
        || ctrack.failure_detect_finalized
        || ctrack.req_retrans_counter == RETRANS_COUNTER_STOP
    {
        return false;
    }
    // parity :423-435: the TCP retransmission window
    if dis.proto() == L3PROTO_TCP && ctrack.positions.state != ConnState::Syn {
        let maxseq = dp.hostlist_auto_retrans_maxseq_or_default();
        if !seq_within(
            ctrack.positions.client.seq_last,
            ctrack.positions.client.seq0,
            ctrack.positions.client.seq0.wrapping_add(maxseq),
        ) {
            // parity :427-431: outside the window — stop tracking and
            // reset the fail counter (the site works).
            ctrack.failure_detect_finalized = true;
            ctrack_stop_retrans_counter(ctrack);
            auto_hostlist_reset_fail_counter(fail_pool, ctrack.hostname.as_deref());
            return false;
        }
        if !is_retransmission(&ctrack.positions.client) {
            return false;
        }
    }
    // parity :436-437: u8 counter increment (the STOP gate above
    // keeps the wrap unreachable in practice — transcribed literally)
    ctrack.req_retrans_counter = ctrack.req_retrans_counter.wrapping_add(1);
    if (ctrack.req_retrans_counter as i32) >= threshold {
        // parity :439-441
        ctrack_stop_retrans_counter(ctrack);
        ctrack.failure_detect_finalized = true;
        // parity :442-484: RST injection at the threshold. The
        // `dis.l4().len() >= 20` term parity `dis->tcp` (the L4
        // header pointer is set only when the TCP header parsed — a
        // malformed TCP packet keeps proto==TCP with an empty l4()).
        if dis.proto() == L3PROTO_TCP
            && dis.l4().len() >= 20
            && dp.hostlist_auto_retrans_reset_or_default()
            && matches!(dis.family(), Family::V4 | Family::V6)
        {
            let pkt = build_rst_packet(ctrack, dis);
            // parity :483: rawsend result ignored here
            let _ = sink.rawsend(client, 0, ifclient, &pkt);
        }
        return true;
    }
    false
}

/// Structured outcome of parity `auto_hostlist_failed`
/// (desync.c:491-538) — decision 3: the registry-side effects (auto
/// list append + mod-signature refresh) are REPORTED to the caller
/// instead of performed (Aeris profiles are immutable; the registry
/// owns list mutation — the «reload = вызывающая сторона» pattern).
///
/// 10g-13 (the «later stage» of decision 3 — now wired): every
/// variant carries the firing profile's entries INDEX (`profile` —
/// structural identity for the engine's parallel per-profile arrays;
/// the engine logs `profile.n` + name, parity `dp->n`/PROFILE_NAME,
/// nfqws.c:2364 `dp->n = ++desync_profile_count` — 1-based) and the
/// POST-INCREMENT fail counter (parity desync.c:506 logs it on EVERY
/// note). The pipeline surfaces AT MOST ONE event per packet through
/// `PipelineCtx::auto_hostlist_out` (the reverse and forward branches
/// are mutually exclusive); the engine consumes it after the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoHostlistOutcome {
    /// Counter incremented below the threshold (parity :506).
    Counted {
        host: String,
        profile: u32,
        counter: u32,
    },
    /// Threshold reached but the host already matches / is excluded —
    /// NOT added (parity anti-duplicate recheck :515, :534).
    Duplicate {
        host: String,
        profile: u32,
        counter: u32,
    },
    /// Threshold reached and the host is unmatched — the caller must
    /// append it to the auto hostlist (parity `HostlistPoolAddStr` +
    /// `append_to_list_file` + `file_mod_signature`, :519-530).
    Add {
        host: String,
        profile: u32,
        counter: u32,
    },
}

/// Parity `auto_hostlist_failed` (desync.c:491-538) — the pure half:
/// the counter via [`HostFailPool::note_fail`] (find-or-add with
/// `fail_time` expiry, increment, threshold removal) and the
/// anti-duplicate recheck.
///
/// The recheck parity is `HostlistCheck(dp, ...)` = the profile's
/// INCLUDE collection (which REGISTERS the auto list itself —
/// nfqws.c:2732 `RegisterHostlist(dp, false, filename, true)`) plus
/// the exclude collection; the caller composes [`ProfileLists`]
/// accordingly. `now` is the injected clock (parity `HostFailPoolAdd`
/// boottime arithmetic — auto.rs divergence discipline).
pub fn auto_hostlist_failed(
    fail_pool: &mut HostFailPool,
    dp: &DesyncProfile,
    hostname: &str,
    no_match_subdomains: bool,
    lists: &ProfileLists<'_>,
    now: SystemTime,
    profile: u32,
) -> AutoHostlistOutcome {
    let note = fail_pool.note_fail(
        hostname,
        now,
        dp.hostlist_auto_fail_time_or_default() as i64,
        dp.hostlist_auto_fail_threshold_or_default(),
    );
    // parity :506 logs the counter on EVERY note (the threshold
    // branch included) — the outcome carries it to the engine.
    let counter = match note {
        FailNote::Counted { counter } | FailNote::ThresholdReached { counter } => counter,
    };
    if matches!(note, FailNote::Counted { .. }) {
        return AutoHostlistOutcome::Counted {
            host: hostname.to_owned(),
            profile,
            counter,
        };
    }
    // parity :515: `!HostlistCheck(...) && !bExcluded` — a matched or
    // excluded host is NOT added again.
    let res = hostlist_check(
        lists.hl_include,
        lists.hl_exclude,
        hostname,
        no_match_subdomains,
    );
    if res.matched || res.excluded {
        AutoHostlistOutcome::Duplicate {
            host: hostname.to_owned(),
            profile,
            counter,
        }
    } else {
        AutoHostlistOutcome::Add {
            host: hostname.to_owned(),
            profile,
            counter,
        }
    }
}

/// Parity `process_retrans_fail` (desync.c:546-557).
///
/// Divergences: the reference `client_ip_port` buffer feeds logging
/// only — dropped; the reference returns void because it performs the
/// auto-list append itself — Aeris surfaces the structured
/// [`AutoHostlistOutcome`] (decision 3). `hostname` is cloned before
/// the mutable retrans call (the reference keeps a `char *` into the
/// track — divergence class documented with the prolog hostnames).
#[allow(clippy::too_many_arguments)]
pub fn process_retrans_fail<S: RawSink + ?Sized>(
    server_mode: bool,
    ctrack: &mut Track,
    dp: Option<&DesyncProfile>,
    fail_pool: &mut HostFailPool,
    lists: &ProfileLists<'_>,
    dis: &Dissect<'_>,
    client: IpAddrView,
    ifclient: Option<&str>,
    sink: &mut S,
    now: SystemTime,
    profile: u32,
) -> Option<AutoHostlistOutcome> {
    if server_mode {
        return None; // parity :548: no autohostlists in server mode
    }
    // parity :552: `ctrack && ctrack->dp && ctrack->hostname`
    let dp = dp?;
    let hostname = ctrack.hostname.clone()?;
    let threshold = dp.hostlist_auto_retrans_threshold_or_default();
    if auto_hostlist_retrans(
        ctrack, dp, dis, threshold, client, ifclient, fail_pool, sink,
    ) {
        // parity :554-555: the trigger fired — count the failure
        // (`bNoSubdom` receives `hostname_is_ip` — the reference
        // quirk, desync.c:555).
        Some(auto_hostlist_failed(
            fail_pool,
            dp,
            &hostname,
            ctrack.hostname_is_ip,
            lists,
            now,
            profile,
        ))
    } else {
        None
    }
}

/// UDP-1(d): parity `process_udp_fail` (desync.c:558-589) — the UDP
/// auto-hostlist failure detection. The reference performs the
/// auto-list mutation itself; Aeris surfaces the structured
/// [`AutoHostlistOutcome`] (decision 3 pattern — [`process_retrans_fail`]).
///
/// Divergences: the reference `client_ip_port` buffer feeds logging
/// only (`fill_client_ip_port` + DLOG/HOSTLIST_DEBUGLOG) — dropped;
/// the reference reads `params.server` globally — explicit parameter
/// (4c decision 4 discipline).
#[allow(clippy::too_many_arguments)]
pub fn process_udp_fail(
    server_mode: bool,
    ctrack: &mut Track,
    dp: &DesyncProfile,
    tpos: Option<&Positions>,
    fail_pool: &mut HostFailPool,
    lists: &ProfileLists<'_>,
    now: SystemTime,
    profile: u32,
) -> Option<AutoHostlistOutcome> {
    // parity :560-561: no autohostlists in server mode.
    if server_mode {
        return None;
    }
    // parity :561-562: `ctrack->hostname && hostname_ah_check &&
    // !failure_detect_finalized && hostlist_auto_udp_out` — the
    // hostname gate is total here (the owned-String discipline).
    if !ctrack.hostname_ah_check || ctrack.failure_detect_finalized {
        return None;
    }
    let hostname = ctrack.hostname.as_deref()?;
    // parity :562: the `hostlist_auto_udp_out` gate — a C `int` is
    // non-zero; the effective value carries the profile default
    // (params.c:382-383 — the `_or_default` discipline).
    let udp_out = dp.hostlist_auto_udp_out_or_default();
    let udp_in = dp.hostlist_auto_udp_in_or_default();
    if udp_out == 0 {
        return None;
    }
    // parity :566: the tpos fallback — the Aeris prolog bakes the
    // fallback in (lua_desync_run divergence 3); the track fallback
    // keeps the parity shape defensively.
    let tpos = tpos.unwrap_or(&ctrack.positions);
    // parity :568/:576: `uint64_t` vs `int` — the C usual arithmetic
    // conversions sign-extend the int to u64.
    if tpos.server.pcounter > (udp_in as i64) as u64 {
        // parity :570-574: success — the site works, drop the counter.
        ctrack.failure_detect_finalized = true;
        auto_hostlist_reset_fail_counter(fail_pool, Some(hostname));
        None
    } else if tpos.client.pcounter >= (udp_out as i64) as u64 {
        // parity :576-586: failure — count it.
        ctrack.failure_detect_finalized = true;
        Some(auto_hostlist_failed(
            fail_pool,
            dp,
            hostname,
            ctrack.hostname_is_ip,
            lists,
            now,
            profile,
        ))
    } else {
        // parity :568/:576: neither threshold reached — the detection
        // stays open.
        None
    }
}

/// UDP-1(d): parity desync.c:1508-1509 — the UDP fail-processing
/// context of [`dp_rediscovery`] (4c decision 9: `process_udp_fail`
/// lands with the UDP path). The TCP surface never reaches the gate
/// (`dis.proto() == IPPROTO_UDP`) — `None` there.
pub struct UdpFailContext<'a> {
    /// Engine server mode (parity `params.server` — the :561 gate).
    pub server: bool,
    /// Auto-hostlist fail pools, parallel to `entries` (4c decision 2).
    pub fail_pools: &'a mut [HostFailPool],
    /// Injected wall clock (the [`auto_hostlist_failed`] discipline).
    pub now: SystemTime,
    /// The structured outcome out-param (decision 3 channel — 10g-13:
    /// the pipeline copies it into `PipelineCtx::auto_hostlist_out`
    /// and the engine consumes it after the call).
    pub outcome: &'a mut Option<AutoHostlistOutcome>,
}

/// Parity `replay_queue` (desync.c:2330-2375): drain a delayed queue,
/// re-injecting every packet through the play pipeline.
///
/// `play` parity `dpi_desync_packet_play(i, count, offset,
/// fwmark_orig, ifin, ifout, tpos, packet, len, mod_buf, &modlen)`:
/// receives the replay offset accounting and writes the modified
/// packet into `mod_buf`, returning `(verdict, modlen)`. The pipeline
/// itself (the recursive `dpi_desync_packet_play` re-injection) is
/// 6д(ii) — [`crate::pipeline::dpi_desync_packet_play`] IS the real
/// callback; 4c models the queue/verdict/offset control flow.
///
/// Divergences: the reference stacks a fixed `RECONSTRUCT_MAX_SIZE`
/// buffer (params.h:49 — 65536); Aeris takes the scratch slice from
/// the caller (same budget discipline — the callback contract:
/// `modlen <= mod_buf.len()`). The `send_delayed`-style aggregation
/// keeps the reference `b &=` shape: EVERY packet is attempted even
/// after a failure (no short-circuit). 6д(ii): the callback carries
/// the injection [`RawSink`] as its LAST argument — the reference's
/// `dpi_desync_packet_play` reaches the sink globally (nfqws
/// `rawsend`); the injected-sink pipeline cannot capture it in the
/// closure (this function holds the borrow across the callback), so
/// the sink travels per call (same divergence family as 4c).
pub fn replay_queue<S, F>(
    sink: &mut S,
    q: &mut RawPacketQueue,
    mut play: F,
    mod_buf: &mut [u8],
) -> bool
where
    S: RawSink + ?Sized,
    F: FnMut(
        usize,              // parity index i
        usize,              // parity count
        usize,              // parity offset
        u32,                // parity fwmark_orig
        Option<&str>,       // parity ifin
        Option<&str>,       // parity ifout
        Option<&Positions>, // parity tpos snapshot
        &[u8],              // parity packet
        &mut [u8],          // parity mod buffer
        &mut S,             // injection sink (6д(ii))
    ) -> (u8, usize), // parity (verdict, modlen)
{
    let count = q.count();
    let mut offset = 0usize;
    let mut seq0 = 0u32;
    let mut b = true;
    for i in 0..count {
        let Some(rp) = q.dequeue() else { break };
        // parity :2344-2351: TCP offset tracking from the queue's
        // tpos snapshots (the first packet seeds seq0, later ones
        // measure `seq_last - seq0`).
        let bseq = rp.tpos.as_ref().is_some_and(|t| t.ipproto == L3PROTO_TCP);
        if bseq && let Some(tpos) = rp.tpos.as_ref() {
            let pos = if rp.server_side {
                &tpos.server
            } else {
                &tpos.client
            };
            if i != 0 {
                offset = pos.seq_last.wrapping_sub(seq0) as usize;
            } else {
                seq0 = pos.seq_last;
            }
        }
        let (verdict, modlen) = play(
            i,
            count,
            offset,
            rp.fwmark_orig,
            rp.ifin.as_deref(),
            rp.ifout.as_deref(),
            rp.tpos.as_ref(),
            &rp.packet,
            mod_buf,
            sink,
        );
        // parity :2356-2369: the verdict switch (other values — no
        // action, parity has no default arm).
        match verdict & VERDICT_MASK {
            VERDICT_MODIFY => {
                let ok = sink.rawsend(rp.dst, rp.fwmark, rp.ifout.as_deref(), &mod_buf[..modlen]);
                b = b && ok;
            }
            VERDICT_PASS => {
                let ok = rawsend_rp(sink, &rp);
                b = b && ok;
            }
            VERDICT_DROP => {}
            _ => {}
        }
        // parity :2371-2372: non-seq packets advance the offset by
        // the payload length.
        if !bseq {
            offset = offset.wrapping_add(rp.len_payload);
        }
    }
    b
}

// ---------------------------------------------------------------------------
// TCP play orchestration — parity `dpi_desync_tcp_packet_play`
// (desync.c:1530-1727): the body BETWEEN the play prolog and the
// `rediscover:` label. 10e-единца 4c(iii).
// ---------------------------------------------------------------------------

/// Engine parameters the TCP play orchestration reads (parity the
/// `params` globals inside `dpi_desync_tcp_packet_play`: `server`
/// (:1569), `desync_fwmark` (:1543), `payload_disable` (:1560/:1644/
/// :1654) and the SEPARATE `reasm_payload_disable` mask (:1667).
/// `now_boot` drives the deferred `HostFailPoolPurgeRateLimited`
/// binding (pools.c:110 — the prolog note 3 deferral).
#[derive(Debug, Clone, Copy)]
pub struct PlayParams {
    /// Engine server mode (parity `params.server`).
    pub server: bool,
    /// Firewall-mark OR-mask for the delayed-packet injection
    /// (parity `params.desync_fwmark`).
    pub desync_fwmark: u32,
    /// Payload types excluded from detection (parity
    /// `params.payload_disable`).
    pub payload_disable: L7PMask,
    /// Payload types excluded from reasm — a SEPARATE mask (parity
    /// `params.reasm_payload_disable`).
    pub reasm_payload_disable: L7PMask,
    /// Boot clock for the rate-limited fail-pool purge.
    pub now_boot: u64,
}

impl Default for PlayParams {
    fn default() -> Self {
        Self {
            server: false,
            desync_fwmark: 0,
            // parity params.c:649 (init_params): BOTH disable masks
            // default to the single L7P_NONE bit — NOT to zero. Zero
            // is L7P_ALL («every type matches», l7.rs), which would
            // disable EVERY probe; the L7P_NONE bit matches exactly
            // one (impossible) payload type, so all real detections
            // run.
            payload_disable: L7PMask(PAYLOAD_DISABLE_DEFAULT),
            reasm_payload_disable: L7PMask(PAYLOAD_DISABLE_DEFAULT),
            now_boot: 0,
        }
    }
}

/// The payload selection for the detection/extraction stages — parity
/// the `rdata_payload`/`rlen_payload` pair (desync.c:1544-1545,
/// :1621-1630, reset :1723-1724).
pub enum Rdata<'d> {
    /// The packet transport payload (`dis->data_payload`) — including
    /// the `reasm_cancel_rediscover` reset (desync.c:1723-1724).
    Packet(&'d [u8]),
    /// A SNAPSHOT of a reasm session buffer (real mode after a
    /// successful feed, replay mode unconditionally — desync.c:1623-1629).
    ///
    /// Divergence (structural): the reference keeps a pointer INTO the
    /// track's reasm buffer while mutating the whole track afterwards
    /// (`process_retrans_fail` and friends). The intervening mutations
    /// never touch the reasm buffer — established by the control-flow
    /// analysis: a successful feed leaves the session NON-EMPTY, which
    /// closes the `reasm_client_start` gate (:1670); the cancel runs
    /// only in the mutually exclusive else-branch (:1700-1705, and a
    /// successful feed implies the :1658 condition holds). So a
    /// snapshot at selection time is observationally identical — and
    /// it frees the borrow checker from the aliasing dance. The copy
    /// is bounded by `TCP_MAX_REASM`.
    Reasm(Vec<u8>),
}

impl Rdata<'_> {
    /// The payload bytes (parity `rdata_payload`/`rlen_payload`).
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Packet(b) => b,
            Self::Reasm(v) => v,
        }
    }
}

/// The continuation at the `rediscover:` boundary (desync.c:1709) —
/// everything past the label (`dp_rediscovery` + `desync()` + the pass
/// machine) is 10e-единца 4d.
///
/// Allow justification (`large_enum_variant`): the boundary value is
/// moved exactly once per packet across the function boundary and then
/// destructured by the 4d tail. Boxing `PlayState` would trade a ~250
/// byte stack move for a heap allocation on EVERY packet that reaches
/// rediscovery — strictly worse on the data path.
#[allow(clippy::large_enum_variant)]
pub enum TcpContinuation<'a, 'p, 'd> {
    /// desync.c:1695: DROP while the reasm session is in progress —
    /// the packet sits in the delayed queue. The reference returns the
    /// RAW verdict (the `pass:` shield is bypassed).
    Drop,
    /// desync.c:1709: hand off to the rediscovery stage with the
    /// updated play state and the payload selection.
    Rediscover {
        /// The play state (host/l7 updates applied).
        ps: PlayState<'a, 'p>,
        /// The payload selection at the boundary.
        rdata: Rdata<'d>,
    },
}

/// The structured result of [`tcp_packet_play`].
pub struct TcpPlayResult<'a, 'p, 'd> {
    /// The continuation at the `rediscover:` boundary.
    pub continuation: TcpContinuation<'a, 'p, 'd>,
    /// The registry-side auto-hostlist event (4c decision 3 — the
    /// reference performs the auto-list mutation itself; Aeris profiles
    /// are immutable, the event goes to the registry owner via
    /// `PipelineCtx::auto_hostlist_out` — 10g-13). AT MOST ONE per
    /// packet: the reverse and forward branches are mutually exclusive
    /// and each fires the fail counter at most once.
    pub auto_hostlist: Option<AutoHostlistOutcome>,
    /// 6д(ii): the reasm session COMPLETED on this packet (parity
    /// :1690 `ReasmIsFull`) — the pipeline must drain the track's
    /// delayed queue through the real play callback and finish the
    /// session (parity :1692-1693). Always `false` except the
    /// `TcpContinuation::Drop` reasm-complete path (design decision 2
    /// — the inline re-injection moved to the pipeline level).
    pub reasm_replay: bool,
}

/// Parity `HostFailPoolPurgeRateLimited` (pools.c:110-119): purge the
/// fail pool at most once per boot second (`purge_prev != now` gate —
/// the reference comment «do not purge too often to save resources»).
///
/// Divergence (two clocks): the reference runs the whole pool group on
/// `boottime()`; [`HostFailPool`] models the expiry moments as
/// [`SystemTime`] (the injectable-clock discipline — auto.rs header),
/// while the rate-limit state stays the prolog boot clock
/// ([`PrologParams::now_boot`]). Each clock is internally consistent;
/// the reference's single clock is the degenerate case.
pub fn host_fail_pool_purge_rate_limited(
    pool: &mut HostFailPool,
    last_purge: &mut u64,
    now_boot: u64,
    now: SystemTime,
) {
    if *last_purge != now_boot {
        pool.purge_expired(now);
        *last_purge = now_boot;
    }
}

/// Parity `dpi_desync_tcp_packet_play` (desync.c:1530-1727) — the body
/// BETWEEN the play prolog and the `rediscover:` label (10e-единца
/// 4c(iii)). The prolog ([`play_prolog`], 4b-ii-b) and the rediscovery
/// tail (`dp_rediscovery` + `desync()` + the pass machine,
/// desync.c:1709-1726 — 4d) are separate units; the pipeline composes
/// them: prolog → this function → 4d tail, carrying the boundary state
/// in [`TcpPlayResult`].
///
/// Divergences (structural, D-36):
///
/// 1. `dis->tcp->th_flags` dereferences: a malformed TCP packet keeps
///    proto==TCP with an unparsed L4 — the reference reads through a
///    missing pointer here (UB). [`Dissect::tcp_flags`] maps that case
///    to `None` → flags 0 (every flag gate closed, the RST gate shut).
/// 2. `rdata_payload`: the reasm variant is a SNAPSHOT (see [`Rdata`]).
/// 3. `ps.ctrack` vs `ps.ctrack_replay`: the collapsed [`Track`] slot
///    (PlayState docs) — the reference's `ctrack`-only gates (NULL in
///    replay mode) become explicit `!b_replay` gates; the
///    `ctrack_replay` reads (non-NULL in both modes) use the slot.
/// 4. `fill_client_ip_port`/DLOG/HOSTLIST_DEBUGLOG — logging only,
///    dropped (4c decision 4). `TLSDebug` — runtime logging (4c(ii)).
/// 5. Host buffers `char[256]` → owned [`String`] (no truncation
///    surface; non-UTF-8 bytes go through `from_utf8_lossy`). BOTH
///    extraction sites clear the buffer FIRST (parity protocol.c:693 /
///    :342) — a failed extraction leaves an EMPTY host.
/// 6. The replay re-injection (parity :1692 `replay_queue`) MOVED to
///    the pipeline level (6д(ii) design decision 2): the reasm-
///    complete path reports [`TcpPlayResult::reasm_replay`] and
///    returns the RAW DROP; the pipeline drains the track's delayed
///    queue through the real play callback where the pool borrow is
///    dead (safe-Rust ownership forbids the reentrant closure form —
///    the reference reaches the conntrack pool globally).
/// 7. `TLSRecordLen(dis->data_payload)` at :1674 reads the record
///    length unconditionally (UB on a short payload — unreachable: CH
///    detection requires len >= 6); the total mapping treats a missing
///    length as 0.
///
/// Caller contract: `fail_pools`/`last_purge` run parallel to
/// `entries` (4c decision 2 — the profile-index pattern); `dp_index`
/// is resolved by a successful prolog.
// parity note: the argument count mirrors the reference's parameter
// bundle (params globals folded into explicit arguments — 4c decision
// 4); grouping them would obscure the parity mapping.
#[allow(clippy::too_many_arguments)]
pub fn tcp_packet_play<'a, 'p, 'd, S>(
    mut ps: PlayState<'a, 'p>,
    replay_piece_count: usize,
    fwmark: u32,
    ifin: Option<&str>,
    ifout: Option<&str>,
    dis: &Dissect<'d>,
    params: &PlayParams,
    entries: &[ProfileEntry<'_>],
    fail_pools: &mut [HostFailPool],
    last_purge: &mut [u64],
    now: SystemTime,
    sink: &mut S,
) -> TcpPlayResult<'a, 'p, 'd>
where
    S: RawSink + ?Sized,
{
    let b_replay = replay_piece_count != 0;
    // parity :1543.
    let desync_fwmark = fwmark | params.desync_fwmark;
    // parity :1544-1545: the selection starts as the packet payload.
    let mut rdata = Rdata::Packet(dis.payload());
    // divergence 1: the flag gates read 0 without a parsed TCP header.
    let tcp_flags = dis.tcp_flags().unwrap_or(0);
    // divergence doc: at most one registry event per packet.
    let mut auto_hostlist: Option<AutoHostlistOutcome> = None;

    // parity :1377 (the prolog note 3 deferral): the rate-limited
    // fail-pool purge — REAL mode only, after the profile resolution.
    // The pool binding needs the track's profile index; a trackless
    // packet skips the purge (divergence: the reference purges the
    // resolved profile's pool regardless of the track — counters are
    // only added under a track, so the skipped purge is a no-op in
    // practice).
    if !b_replay && let Some(idx) = ps.track.as_ref().and_then(|tr| tr.dp_index) {
        host_fail_pool_purge_rate_limited(
            &mut fail_pools[idx],
            &mut last_purge[idx],
            params.now_boot,
            now,
        );
    }

    if ps.b_reverse {
        // -- parity :1547-1613: REVERSE direction ----------------------
        // protocol detection.
        if tcp_flags & TH_SYN == 0 && !dis.payload().is_empty() {
            const TESTERS: [ProtocolProbe; 6] = [
                ProtocolProbe {
                    l7p: L7Payload::TlsServerHello,
                    l7: L7Proto::Tls,
                    check: is_tls_server_hello_partial,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::HttpReply,
                    l7: L7Proto::Http,
                    check: is_http_reply,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::XmppStream,
                    l7: L7Proto::Xmpp,
                    check: is_xmpp_stream,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::XmppProceed,
                    l7: L7Proto::Xmpp,
                    check: is_xmpp_proceed_tls,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::XmppFeatures,
                    l7: L7Proto::Xmpp,
                    check: is_xmpp_features,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::BtHandshake,
                    l7: L7Proto::Bt,
                    check: is_bt_handshake,
                    l7match: false,
                },
            ];
            // parity :1560: the probe runs on the PACKET payload (the
            // reverse branch never selects the reasm buffer);
            // `ps.ctrack` may be absent (divergence 3).
            protocol_probe(
                &TESTERS,
                params.payload_disable,
                dis.payload(),
                ps.track.as_deref_mut(),
                &mut ps.l7proto,
                &mut ps.l7payload,
            );
            // parity :1562-1563: TLSDebug — runtime logging (dropped).
        }

        // parity :1566-1612: auto hostlist processing of the incoming
        // replies — RSTs or DPI-redirect HTTP replies decide whether
        // the original request was blocked. Client mode only; first
        // sequence window only (no reaction to subsequent redirects).
        if !params.server
            && let Some(tr) = ps.track.as_deref_mut()
            && tr.hostname_ah_check
            && !tr.failure_detect_finalized
        {
            let incoming_maxseq = ps.dp.hostlist_auto_incoming_maxseq_or_default();
            if incoming_maxseq != 0 {
                // parity :1571: the server-side relative seq.
                let rseq = tr
                    .positions
                    .server
                    .seq_last
                    .wrapping_sub(tr.positions.server.seq0);
                if rseq != 0 {
                    // parity :1574-1575: fill_client_ip_port —
                    // logging only (dropped).
                    let in_window = seq_within(
                        tr.positions.server.seq_last,
                        tr.positions.server.seq0.wrapping_add(1),
                        tr.positions.server.seq0.wrapping_add(incoming_maxseq),
                    );
                    if in_window {
                        let mut b_fail = false;
                        if tcp_flags & TH_RST != 0 {
                            // parity :1580-1584: incoming RST.
                            b_fail = true;
                        } else if !dis.payload().is_empty() && ps.l7payload == L7Payload::HttpReply
                        {
                            // parity :1586-1597: the redirect
                            // heuristic. The reference passes
                            // `ps.ctrack->hostname` under the
                            // implicit «`hostname_ah_check` ⇒
                            // hostname» contract
                            // (dp_rediscovery sets the flag
                            // together with the hostname) — a
                            // missing hostname skips the check
                            // (Aeris: total).
                            b_fail = tr.hostname.as_deref().is_some_and(|h| {
                                http_reply_looks_like_dpi_redirect(
                                    dis.payload(),
                                    h,
                                    tr.hostname_is_ip,
                                )
                            });
                        }
                        if b_fail {
                            // parity :1598-1602: count the
                            // failure + finalize.
                            let idx = tr
                                .dp_index
                                .expect("tcp_packet_play: the prolog resolves dp_index");
                            if let Some(hostname) = tr.hostname.as_deref() {
                                auto_hostlist = Some(auto_hostlist_failed(
                                    &mut fail_pools[idx],
                                    ps.dp,
                                    hostname,
                                    tr.hostname_is_ip,
                                    &entries[idx].lists,
                                    now,
                                    idx as u32,
                                ));
                            }
                            tr.failure_detect_finalized = true;
                        }
                    } else {
                        // parity :1604-1610: the window
                        // exceeded — treat the connection as
                        // successful.
                        let idx = tr
                            .dp_index
                            .expect("tcp_packet_play: the prolog resolves dp_index");
                        auto_hostlist_reset_fail_counter(
                            &mut fail_pools[idx],
                            tr.hostname.as_deref(),
                        );
                        tr.failure_detect_finalized = true;
                    }
                }
            }
        }
    } else if tcp_flags & TH_SYN == 0 && !dis.payload().is_empty() {
        // -- parity :1614-1706: FORWARD direction ----------------------
        // the payload selection for the detection stages (:1621-1630).
        if b_replay {
            // replay mode: the replay track's reasm buffer,
            // unconditionally (the track is always present in replay
            // mode — prolog :1310).
            if let Some(tr) = ps.track.as_ref() {
                rdata = Rdata::Reasm(tr.reasm_client.bytes().to_vec());
            }
        } else if let Some(tr) = ps.track.as_deref_mut() {
            // parity :1626-1630: real mode — feed the session; the
            // buffer is selected iff the feed succeeded (a non-empty
            // session absorbed the payload). A trackless packet keeps
            // the packet payload (parity: `reasm_client_feed(NULL)` =
            // false).
            if reasm_client_feed(tr, L3PROTO_TCP, dis.payload(), sink) {
                rdata = Rdata::Reasm(tr.reasm_client.bytes().to_vec());
            }
        }

        // parity :1632: the retrans failure processing — `ps.ctrack`
        // only (divergence 3: the reference gates the NULL inside
        // `process_retrans_fail`; the Rust signature takes `&mut
        // Track`, so the gate lives here).
        if !b_replay && let Some(tr) = ps.track.as_deref_mut() {
            let idx = tr
                .dp_index
                .expect("tcp_packet_play: the prolog resolves dp_index");
            // divergence 1 class: the family gate guarantees the
            // address fields.
            let client = dis
                .src_addr()
                .expect("tcp_packet_play: a parsed family has the source address");
            auto_hostlist = process_retrans_fail(
                params.server,
                tr,
                Some(ps.dp),
                &mut fail_pools[idx],
                &entries[idx].lists,
                dis,
                client,
                ifin,
                sink,
                now,
                idx as u32,
            );
        }

        // parity :1634-1657: detect the payload UNLESS a reasm session
        // is in progress (`ctrack_replay` = the slot in both modes).
        if ps
            .track
            .as_ref()
            .is_none_or(|tr| tr.reasm_client.is_empty())
        {
            const TESTERS: [ProtocolProbe; 5] = [
                ProtocolProbe {
                    l7p: L7Payload::TlsClientHello,
                    l7: L7Proto::Tls,
                    check: is_tls_client_hello_partial,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::HttpReq,
                    l7: L7Proto::Http,
                    check: is_http,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::XmppStream,
                    l7: L7Proto::Xmpp,
                    check: is_xmpp_stream,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::XmppStarttls,
                    l7: L7Proto::Xmpp,
                    check: is_xmpp_starttls,
                    l7match: false,
                },
                ProtocolProbe {
                    l7p: L7Payload::BtHandshake,
                    l7: L7Proto::Bt,
                    check: is_bt_handshake,
                    l7match: false,
                },
            ];
            protocol_probe(
                &TESTERS,
                params.payload_disable,
                rdata.as_bytes(),
                ps.track.as_deref_mut(),
                &mut ps.l7proto,
                &mut ps.l7payload,
            );

            // parity :1646-1656: MTProto — detection requires AES and
            // can succeed only for the FIRST data packet.
            if ps.l7payload == L7Payload::Unknown
                && ps
                    .tpos
                    .is_some_and(|t| t.client.seq_last.wrapping_sub(t.client.seq0) == 1)
            {
                const MT_TESTERS: [ProtocolProbe; 1] = [ProtocolProbe {
                    l7p: L7Payload::MtprotoInitial,
                    l7: L7Proto::Mtproto,
                    check: is_mtproto,
                    l7match: false,
                }];
                protocol_probe(
                    &MT_TESTERS,
                    params.payload_disable,
                    rdata.as_bytes(),
                    ps.track.as_deref_mut(),
                    &mut ps.l7proto,
                    &mut ps.l7payload,
                );
            }
        }

        // parity :1658: the TLS ClientHello orchestration — detected
        // NOW or a CH reasm session in progress.
        let ch_session = ps.track.as_ref().is_some_and(|tr| {
            tr.reasm_client_payload == L7Payload::TlsClientHello && !tr.reasm_client.is_empty()
        });
        if ps.l7payload == L7Payload::TlsClientHello || ch_session {
            ps.l7payload = L7Payload::TlsClientHello;
            // parity :1662: the record fullness of the selection.
            let b_req_full = is_tls_record_full(rdata.as_bytes());
            // parity :1663-1665: DLOG + TLSDebug — logging (dropped).

            // parity :1667-1697: the reasm orchestration —
            // `ps.ctrack` only (divergence 3).
            if !b_replay
                && !params.reasm_payload_disable.matches_payload(ps.l7payload)
                && let Some(tr) = ps.track.as_deref_mut()
            {
                // parity :1669-1676: start the session for a
                // PARTIAL first packet — no reasm of
                // retransmissions, the server window must fit the
                // expected size.
                if !b_req_full
                    && tr.reasm_client.is_empty()
                    && !is_retransmission(&tr.positions.client)
                {
                    // divergence 7: the total record length.
                    let sz = tls_record_len(dis.payload()).unwrap_or(0);
                    if !reasm_client_start(
                        tr,
                        L3PROTO_TCP,
                        L7Payload::TlsClientHello,
                        sz,
                        TCP_MAX_REASM,
                        dis.payload(),
                    ) {
                        // parity :1675: goto rediscover.
                        return TcpPlayResult {
                            continuation: TcpContinuation::Rediscover { ps, rdata },
                            auto_hostlist,
                            reasm_replay: false,
                        };
                    }
                }
                // parity :1678-1696: the session in progress.
                if !tr.reasm_client.is_empty() {
                    // parity :1680: queue the packet for the
                    // delayed replay.
                    let dst = dis
                        .dst_addr()
                        .expect("tcp_packet_play: a parsed family has the destination address");
                    let queued = tr.delayed.push(RawPacket::new(
                        dst,
                        fwmark,
                        desync_fwmark,
                        ifin,
                        ifout,
                        dis.packet(),
                        dis.payload().len(),
                        Some(tr.positions),
                        false,
                    ));
                    if !queued {
                        // parity :1684-1688: goto
                        // reasm_cancel_rediscover — cancel, reset
                        // the selection to the packet payload, the
                        // payload type to UNKNOWN (a middle packet).
                        reasm_client_cancel(tr, sink);
                        rdata = Rdata::Packet(dis.payload());
                        ps.l7payload = L7Payload::Unknown;
                        return TcpPlayResult {
                            continuation: TcpContinuation::Rediscover { ps, rdata },
                            auto_hostlist,
                            reasm_replay: false,
                        };
                    }
                    // parity :1690-1694: the session completed —
                    // 6д(ii) design decision 2: the delayed-queue
                    // drain + `reasm_client_fin` run at the PIPELINE
                    // level (divergence 6); report the trigger.
                    let reasm_replay = tr.reasm_client.is_full();
                    // parity :1695: the RAW DROP — the `pass:`
                    // shield is bypassed.
                    return TcpPlayResult {
                        continuation: TcpContinuation::Drop,
                        auto_hostlist,
                        reasm_replay,
                    };
                }
            }
            // parity :1698: the SNI extraction (clears the host first
            // — divergence 5).
            ps.host = tls_hello_extract_host(rdata.as_bytes(), true)
                .map(|h| String::from_utf8_lossy(&h).into_owned())
                .unwrap_or_default();
        } else {
            // parity :1700-1705: not a CH — cancel any session
            // (`ps.ctrack` only) and extract the HTTP host.
            if !b_replay && let Some(tr) = ps.track.as_deref_mut() {
                reasm_client_cancel(tr, sink);
            }
            if ps.l7payload == L7Payload::HttpReq {
                ps.host = http_extract_host(rdata.as_bytes())
                    .map(|h| String::from_utf8_lossy(&h).into_owned())
                    .unwrap_or_default();
            }
        }
    }

    // parity :1709 `rediscover:` — the handoff (the tail is 4d).
    TcpPlayResult {
        continuation: TcpContinuation::Rediscover { ps, rdata },
        auto_hostlist,
        reasm_replay: false,
    }
}

// ---------------------------------------------------------------------------
// UDP play orchestration — parity `dpi_desync_udp_packet_play`
// (desync.c:1898-2059): the body BETWEEN the play prolog and the
// `rediscover_cancel:` label. 10e-единица UDP-1(d).
// ---------------------------------------------------------------------------

/// The continuation at the `rediscover_cancel:` boundary
/// (desync.c:2050) — the tail (cancel + `dp_rediscovery` + the
/// `desync()` run + the pass shield) is composed at the pipeline
/// level (UDP-1(d); the TCP model — [`TcpContinuation`]).
///
/// Allow justification (`large_enum_variant`): identical to the TCP
/// model — the boundary value is moved exactly once per packet and
/// then destructured; boxing `PlayState` would trade a ~250 byte
/// stack move for a heap allocation on every packet reaching the
/// rediscovery boundary.
#[allow(clippy::large_enum_variant)]
pub enum UdpContinuation<'a, 'p, 'd> {
    /// desync.c:1995/:2026: RAW DROP while the reasm session is in
    /// progress — the packet sits in the delayed queue. The reference
    /// returns the RAW `ct_new_postnat_fix` (the `pass:` shield is
    /// bypassed).
    Drop,
    /// desync.c:2050: hand off to the tail with the updated play
    /// state and the decrypted QUIC hello slice.
    Rediscover {
        /// The play state (host/l7 updates applied).
        ps: PlayState<'a, 'p>,
        /// The decrypted QUIC hello (parity `data_decrypt` — NULL =
        /// no extraction; the slice lives in the lane frame's
        /// `defrag` scratch until the desync call ends — decision 6).
        /// Divergence (structural): the reference carries
        /// `data_decrypt`/`len_decrypt` as a pair — the slice length
        /// IS `len_decrypt` (the hello slice is always contiguous).
        decrypt: Option<&'d [u8]>,
    },
}

/// The structured result of [`udp_packet_play`].
pub struct UdpPlayResult<'a, 'p, 'd> {
    /// The continuation at the `rediscover_cancel:` boundary.
    pub continuation: UdpContinuation<'a, 'p, 'd>,
    /// Decision 5 (divergence 2 — the TCP `reasm_replay` model): the
    /// reasm session COMPLETED with a full TLS ClientHello on this
    /// packet (parity :1990 `bReqFull`) — the pipeline must drain the
    /// track's delayed queue through the real play callback and finish
    /// the session (parity :1992-1993). Always `false` except the
    /// `UdpContinuation::Drop` bReqFull path.
    pub reasm_replay: bool,
}

/// Parity `dpi_desync_udp_packet_play` (desync.c:1898-2059) — the body
/// BETWEEN the play prolog and the `rediscover_cancel:` label. The
/// prolog ([`play_prolog`], 4b-ii-b) and the tail (cancel +
/// [`dp_rediscovery`] + the `desync()` run + the pass shield,
/// desync.c:2050-2058) are composed by the pipeline: prolog → this
/// function → tail, carrying the boundary state in [`UdpPlayResult`].
///
/// Divergences (structural, D-36):
///
/// 1. `ps.ctrack` vs `ps.ctrack_replay`: the collapsed [`Track`] slot
///    (PlayState docs) — the reference's `ctrack`-only gates (NULL in
///    replay mode) become explicit `!b_replay` gates; the
///    `ctrack_replay` reads (non-NULL in both modes) use the slot.
/// 2. The reasm-complete re-injection (parity :1992-1993
///    `replay_queue`/`reasm_client_fin`) MOVED to the pipeline level
///    (decision 5 — the TCP divergence 6 model): the bReqFull path
///    reports [`UdpPlayResult::reasm_replay`] and returns the RAW
///    DROP; the pipeline drains the track's delayed queue through
///    the real play callback.
/// 3. The `clean`/`defrag` pointers into the track's reasm buffer
///    (parity :1929-1930/:1945-1946) are materialized as SNAPSHOTS in
///    the stack buffers (the [`Rdata`]::Reasm precedent): the
///    intervening track mutations never touch the selected bytes
///    before the defrag read (the control-flow analysis — the feed
///    leaves the session NON-EMPTY, which closes the
///    `reasm_client_start` gate at :1973).
/// 4. The probe write-back rides the collapsed slot in BOTH modes
///    (parity :1918 passes `ps.ctrack` — NULL in replay): the TCP
///    forward-probe precedent (the write-back is idempotent — the
///    replayed payload re-probes to the same result).
/// 5. `fill_client_ip_port`/DLOG family — logging only, dropped
///    (4c decision 4). `TLSDebug` — runtime logging (4c(ii)).
/// 6. Host buffers `char[256]` → owned [`String`] (the TCP divergence
///    5 discipline — a failed extraction leaves an EMPTY host).
/// 7. `quic_reasm_cancel` (desync.c:1730-1734) = [`reasm_client_cancel`]
///    (the DLOG dropped); the label cancel runs again on the fall-through
///    — idempotent (parity :2050-2051).
///
/// Caller contract: `defrag` — the lane frame's scratch buffer
/// (decisions 6/7 — the hello slice lives until the desync call);
/// `ipcache`/`cache_hostname`/`now_boot` — the DNS feed injections
/// (decision 3/5: the reference reads the globals).
// parity note: the argument count mirrors the reference's parameter
// bundle (params globals folded into explicit arguments — 4c decision
// 4); grouping them would obscure the parity mapping.
#[allow(clippy::too_many_arguments)]
pub fn udp_packet_play<'a, 'p, 'x, S>(
    mut ps: PlayState<'a, 'p>,
    replay_piece_count: usize,
    fwmark: u32,
    ifin: Option<&str>,
    ifout: Option<&str>,
    dis: &Dissect<'_>,
    params: &PlayParams,
    ipcache: &mut IpCache,
    cache_hostname: bool,
    now_boot: u64,
    defrag: &'x mut [u8],
    sink: &mut S,
) -> UdpPlayResult<'a, 'p, 'x>
where
    S: RawSink + ?Sized,
{
    let b_replay = replay_piece_count != 0;
    // parity :1911.
    let desync_fwmark = fwmark | params.desync_fwmark;
    // parity :1913-1914: the decrypted hello slice (NULL until the
    // QUIC extraction; `len_decrypt` = the slice length — divergence
    // doc on UdpContinuation::Rediscover).
    let mut decrypt: Option<&[u8]> = None;

    // parity :1916: `if (dis->len_payload)`.
    if !dis.payload().is_empty() {
        // parity :1918: the UDP probe array (UDP-1(b); divergence 4 —
        // the write-back rides the slot in both modes).
        udp_standard_protocol_probe(
            params.payload_disable,
            dis.payload(),
            ps.track.as_deref_mut(),
            &mut ps.l7proto,
            &mut ps.l7payload,
        );

        // parity :1920-2043: QUIC orchestration — FORWARD only.
        if !ps.b_reverse && ps.l7payload == L7Payload::QuicInitial {
            // parity :1924: `uint8_t clean[UDP_MAX_REASM]`
            // (decision 7 — stack; the zero-fill is unobservable —
            // the reads are bounded by clean_len).
            let mut clean = [0u8; UDP_MAX_REASM];
            let clean_len: usize;
            // parity :1935/:1937: `pclean` — the decrypt-result gate.
            let pclean_ok;
            if b_replay {
                // parity :1927-1931: the replay source is the track's
                // reasm buffer — divergence 3 (the snapshot).
                let tr = ps
                    .track
                    .as_ref()
                    .expect("udp_packet_play: the replay prolog resolves a track");
                // parity :1929: clean_len = size_present; the session
                // size_max = UDP_MAX_REASM (reasm_client_start parity
                // :1976/:2014) — the snapshot always fits (the min()
                // guards the unreachable case).
                let bytes = tr.reasm_client.bytes();
                clean_len = bytes.len().min(clean.len());
                clean[..clean_len].copy_from_slice(&bytes[..clean_len]);
                pclean_ok = true;
            } else {
                // parity :1934-1935: decrypt into the stack buffer —
                // the reference clean_len is IN/OUT (the plaintext
                // length in).
                match quic_decrypt_initial(dis.payload(), &mut clean) {
                    Some(len) => {
                        clean_len = len;
                        pclean_ok = true;
                    }
                    None => {
                        clean_len = 0;
                        pclean_ok = false;
                    }
                }
            }

            // parity :1937: `if (pclean)` — decrypt failed → cancel +
            // fall through to the label.
            if pclean_ok {
                let mut pclean_len = clean_len;
                // parity :1939.
                let reasm_disable = l7_payload_match(ps.l7payload, params.reasm_payload_disable);
                // parity :1940-1953: feed the existing session
                // (`ps.ctrack` only — divergence 1).
                if !b_replay
                    && !reasm_disable
                    && let Some(tr) = ps.track.as_deref_mut()
                    && !tr.reasm_client.is_empty()
                {
                    // parity :1942: ReasmHasSpace gate.
                    if tr.reasm_client.has_space(pclean_len) {
                        // parity :1944: feed — the result is IGNORED
                        // (parity: the reference does not check it; a
                        // failed feed clears the session + flushes the
                        // delayed queue, and the snapshot below reads
                        // size_present = 0 → the defrag fails → the
                        // cancel path runs).
                        let _ = reasm_client_feed(tr, L3PROTO_UDP, &clean[..pclean_len], sink);
                        // parity :1945-1946: the selection switches to
                        // the reasm buffer — divergence 3 (the
                        // snapshot; `clean` is free — the decrypt
                        // payload was copied into the session).
                        let bytes = tr.reasm_client.bytes();
                        pclean_len = bytes.len().min(clean.len());
                        clean[..pclean_len].copy_from_slice(&bytes[..pclean_len]);
                    } else {
                        // parity :1950-1951: DLOG + goto
                        // rediscover_cancel.
                        return UdpPlayResult {
                            continuation: UdpContinuation::Rediscover { ps, decrypt: None },
                            reasm_replay: false,
                        };
                    }
                }
                // parity :1954-1956: QUICDefragCrypto.
                match quic_defrag_crypto(defrag, &clean[..pclean_len]) {
                    // parity :1958-2005: FULL fragment coverage.
                    Some((defrag_len, true)) => {
                        // parity :1962-1963: the hello detection +
                        // the full-CH request.
                        let hello = is_quic_crypto_hello(&defrag[..defrag_len]);
                        let b_req_full = hello.is_some_and(|(off, len)| {
                            is_tls_handshake_full(&defrag[off..off + len])
                        });
                        // parity :1969-1997: `ps.ctrack &&
                        // !reasm_disable` (divergence 1).
                        if !b_replay
                            && !reasm_disable
                            && let Some(tr) = ps.track.as_deref_mut()
                        {
                            // parity :1971: no hello → cancel.
                            if hello.is_none() {
                                return UdpPlayResult {
                                    continuation: UdpContinuation::Rediscover { ps, decrypt: None },
                                    reasm_replay: false,
                                };
                            }
                            // parity :1973-1978: preallocate the max
                            // buffer (the partial hello — no reasm of
                            // retransmissions: the UDP session has no
                            // seq window gate).
                            if !b_req_full
                                && tr.reasm_client.is_empty()
                                && !reasm_client_start(
                                    tr,
                                    L3PROTO_UDP,
                                    L7Payload::QuicInitial,
                                    UDP_MAX_REASM,
                                    UDP_MAX_REASM,
                                    &clean[..pclean_len],
                                )
                            {
                                return UdpPlayResult {
                                    continuation: UdpContinuation::Rediscover { ps, decrypt: None },
                                    reasm_replay: false,
                                };
                            }
                            // parity :1979-1996: the session in
                            // progress — queue the packet for the
                            // delayed replay.
                            if !tr.reasm_client.is_empty() {
                                let dst = dis.dst_addr().expect(
                                    "udp_packet_play: a parsed family has the destination address",
                                );
                                let queued = tr.delayed.push(RawPacket::new(
                                    dst,
                                    fwmark,
                                    desync_fwmark,
                                    ifin,
                                    ifout,
                                    dis.packet(),
                                    dis.payload().len(),
                                    Some(tr.positions),
                                    false,
                                ));
                                if !queued {
                                    // parity :1985-1988: goto
                                    // rediscover_cancel.
                                    return UdpPlayResult {
                                        continuation: UdpContinuation::Rediscover {
                                            ps,
                                            decrypt: None,
                                        },
                                        reasm_replay: false,
                                    };
                                }
                                // parity :1990-1995 + decision 5: the
                                // drain trigger rides the result — the
                                // pipeline drains + finishes (bReqFull)
                                // or keeps the session (partial).
                                return UdpPlayResult {
                                    continuation: UdpContinuation::Drop,
                                    reasm_replay: b_req_full,
                                };
                            }
                        }
                        // parity :1998-2004: reasm is not possible
                        // here — the hello slice feeds the desync call.
                        if let Some((hello_offset, hello_len)) = hello {
                            // parity :2001-2003 (divergence 6 — the
                            // owned host; a failed extraction leaves
                            // an EMPTY host).
                            decrypt = Some(&defrag[hello_offset..hello_offset + hello_len]);
                            ps.host = tls_hello_extract_host_from_handshake(
                                &defrag[hello_offset..hello_offset + hello_len],
                                true,
                            )
                            .map(|h| String::from_utf8_lossy(&h).into_owned())
                            .unwrap_or_default();
                        }
                    }
                    // parity :2006-2029: PARTIAL fragment coverage.
                    Some((_, false)) => {
                        // divergence 1: the `ps.ctrack &&
                        // !reasm_disable` gate.
                        if !b_replay
                            && !reasm_disable
                            && let Some(tr) = ps.track.as_deref_mut()
                        {
                            // parity :2011-2016: preallocate.
                            if tr.reasm_client.is_empty()
                                && !reasm_client_start(
                                    tr,
                                    L3PROTO_UDP,
                                    L7Payload::QuicInitial,
                                    UDP_MAX_REASM,
                                    UDP_MAX_REASM,
                                    &clean[..pclean_len],
                                )
                            {
                                return UdpPlayResult {
                                    continuation: UdpContinuation::Rediscover { ps, decrypt: None },
                                    reasm_replay: false,
                                };
                            }
                            // parity :2017-2025: queue + RAW DROP.
                            let dst = dis.dst_addr().expect(
                                "udp_packet_play: a parsed family has the destination address",
                            );
                            let queued = tr.delayed.push(RawPacket::new(
                                dst,
                                fwmark,
                                desync_fwmark,
                                ifin,
                                ifout,
                                dis.packet(),
                                dis.payload().len(),
                                Some(tr.positions),
                                false,
                            ));
                            if !queued {
                                return UdpPlayResult {
                                    continuation: UdpContinuation::Rediscover { ps, decrypt: None },
                                    reasm_replay: false,
                                };
                            }
                            // parity :2026: RAW DROP (the session
                            // continues — no fin).
                            return UdpPlayResult {
                                continuation: UdpContinuation::Drop,
                                reasm_replay: false,
                            };
                        }
                        // parity :2028: reasm is not possible — fall
                        // through.
                    }
                    // parity :2031-2035: defrag failed —
                    // quic_reasm_cancel (divergence 7; the label
                    // cancel runs again — idempotent).
                    None => {
                        if !b_replay && let Some(tr) = ps.track.as_deref_mut() {
                            reasm_client_cancel(tr, sink);
                        }
                    }
                }
            } else {
                // parity :2037-2041: decrypt failed —
                // quic_reasm_cancel (divergence 7).
                if !b_replay && let Some(tr) = ps.track.as_deref_mut() {
                    reasm_client_cancel(tr, sink);
                }
            }
        }

        // parity :2045-2046: the DNS feed — BOTH directions, the FULL
        // packet payload (UDP has no rdata selection here).
        if ps.l7payload == L7Payload::DnsResponse {
            feed_dns_response(ipcache, cache_hostname, now_boot, dis.payload());
        }
    }

    // parity :2050 `rediscover_cancel:` — the handoff (the tail is the
    // pipeline level: cancel + dp_rediscovery + the desync run + the
    // pass shield).
    UdpPlayResult {
        continuation: UdpContinuation::Rediscover { ps, decrypt },
        reasm_replay: false,
    }
}

// ---------------------------------------------------------------------------
// The TCP tail — parity the `rediscover:`/`pass:`/`pass_reasm_cancel:`
// labels (desync.c:1708-1726), `dp_rediscovery` (:1397-1527) and
// `dp_changed` (:1242-1258). 10e-единца 4d. The range primitives
// (:716-775) and `verdict_aggregate` (:921-934) landed earlier — see
// the module head (4b preparation), they are not redefined here.
//
// The `desync()` Lua driver BODY (:935-1202) lands with the runtime
// unit (ед.6): its execution layer (the dissect/ctrack argument
// tables, the instance-cutoff callbacks, the pcall loop and the
// VERDICT_MODIFY reconstruction) is a typed stub in the host-function
// registry until the packet path lands (lua_runtime.rs header —
// «implementation lands with the packet path, slices 10e/10f»;
// dissect.rs header — reconstruction is ед.6). 4d threads the CALL
// SITE with a prothesized executor (4c decision 1 pattern).
// ---------------------------------------------------------------------------

/// Parity `dp_changed` (desync.c:1242-1258): a profile change clears
/// the Lua cutoff flags AND the check caches — `bCheckDone` and
/// `hostname_ah_check` (parity :1256 chained assignment; the cached
/// `bCheckResult`/`bCheckExcluded` are NOT cleared — parity).
/// `None` track = no-op (parity the `ctrack &&` guard).
pub fn dp_changed(track: Option<&mut Track>) {
    if let Some(tr) = track {
        // parity :1246-1255: the DLOG lines — runtime logging (dropped).
        tr.b_lua_in_cutoff = false;
        tr.b_lua_out_cutoff = false;
        tr.b_check_done = false;
        tr.hostname_ah_check = false;
    }
}

/// Parity `dp_rediscovery` (desync.c:1397-1527), Windows/TCP surface.
///
/// Revealed L7 protocol / hostname re-run the profile search; the
/// auto-hostlist check caches its verdict on the track; a previous
/// NEGATIVE check vetoes tampering. `false` = the caller skips the
/// `desync()` stage (parity :1710-1711 → `pass_reasm_cancel`).
///
/// Divergences (structural, D-36):
///
/// 1. `host` resolves to an OWNED clone — the reference keeps `char *`
///    pointers into `ps->host` / the track buffer (the owned-String
///    discipline, prolog note 5: one clone per packet).
/// 2. The :1442-1446 strdup-OOM and :1447-1448 ipcache-OOM failure
///    paths DROP (no allocation surface; D-36 alloc-failure discipline).
/// 3. The lists lookup uses [`PlayState::dp_index`] — the reference
///    profile owns its collections (see the field docs).
/// 4. The :1508-1509 UDP fail processing ([`process_udp_fail`]) LANDED
///    with the UDP unit (UDP-1(d), 4c decision 9); the `udp_fail`
///    context carries it — the TCP surface passes `None` (the proto
///    gate never fires there).
/// 5. The reload check inside `HostlistCheck_` (`bSkipReloadCheck=
///    false`) is the CALLER's job — the registry refreshes the lists
///    before the pipeline runs (ProfileLists docs).
/// 6. UDP-1(d): the `udp_fail` context carries the parity :1508-1509
///    UDP fail processing ([`process_udp_fail`], 4c decision 9); the
///    TCP surface passes `None` — the proto gate never fires there.
#[allow(clippy::too_many_arguments)]
pub fn dp_rediscovery<'a, 'p>(
    ps: &mut PlayState<'a, 'p>,
    dis: &Dissect<'_>,
    entries: &'a [ProfileEntry<'a>],
    ipcache: &mut IpCache,
    cache_hostname: bool,
    now_boot: u64,
    mut udp_fail: Option<UdpFailContext<'_>>,
) -> bool {
    // parity :1402-1421: resolve (host, bHostIsIp).
    let mut host: Option<String> = None;
    let mut b_host_is_ip = false;
    if !ps.host.is_empty() {
        // parity :1404: strip_host_to_ip normalises the buffer IN
        // PLACE (Aeris: the normalised bytes replace ps.host — the
        // reference's mutation-on-failure semantics live in the
        // returned value, protocol.rs docs).
        let (norm, is_ip) = strip_host_to_ip(ps.host.as_bytes());
        ps.host = String::from_utf8_lossy(&norm).into_owned();
        b_host_is_ip = is_ip;
        // parity :1406-1414: hostname CHANGED — force rediscover.
        // No implicit «hostname_ah_check ⇒ hostname» contract here:
        // the reference compares the raw buffers.
        if let Some(tr) = ps.track.as_deref_mut()
            && let Some(prev) = tr.hostname.as_deref()
            && (b_host_is_ip != tr.hostname_is_ip || ps.host != prev)
        {
            tr.hostname = None;
            tr.b_check_done = false;
            tr.hostname_ah_check = false;
        }
        host = Some(ps.host.clone());
    } else if let Some(tr) = ps.track.as_ref() {
        // parity :1417-1421.
        host = tr.hostname.clone();
        b_host_is_ip = tr.hostname_is_ip;
    }

    // parity :1423-1431: L7 discovery — the track records the fact
    // (`l7proto_discovered`); a trackless packet discovers statelessly.
    // The gate reads the TRACK's l7proto (parity :1426 — the probe
    // write-back at :40-41 keeps it in step with `ps.l7proto`, but the
    // reference expression is the track's).
    let b_discovered_l7 = if let Some(tr) = ps.track.as_deref_mut() {
        let hit = !tr.l7proto_discovered && tr.l7proto != L7Proto::Unknown;
        if hit {
            tr.l7proto_discovered = true;
        }
        hit
    } else {
        ps.l7proto != L7Proto::Unknown
    };

    // parity :1433: hostname discovery — the change detection above
    // may have CLEARED the track hostname (then this fires again).
    let b_discovered_hostname =
        !ps.host.is_empty() && !ps.track.as_ref().is_some_and(|tr| tr.hostname.is_some());

    // parity :1434-1450: cache the discovered hostname.
    if b_discovered_hostname && let Some(tr) = ps.track.as_deref_mut() {
        tr.hostname = Some(ps.host.clone());
        tr.hostname_is_ip = b_host_is_ip;
        // parity :1447-1448: a NULL target skips the put (the
        // reference's both-NULL ipcacheTouch never matches; a valid
        // family always resolves sdip in the prolog).
        if let Some(sdip) = ps.sdip {
            ipcache_put_hostname(
                ipcache,
                sdip,
                &ps.host,
                b_host_is_ip,
                cache_hostname,
                now_boot,
            );
        }
    }

    // parity :1451-1466: re-search the profile when L7 or the
    // hostname was revealed.
    if b_discovered_l7 || b_discovered_hostname {
        let dp_prev = ps.dp;
        let process_name = ps.track.as_ref().and_then(|tr| tr.process_name.as_deref());
        let m = DpMatchData {
            l3proto: dis.proto(),
            ip: ps.sdip,
            ipr: None,
            hostname: host.as_deref(),
            // parity quirk (prolog note 2): the 11th dp_find argument
            // (bNoSubdom) receives hostname_is_ip at ALL call sites —
            // :1455 included.
            b_no_subdom: b_host_is_ip,
            l7proto: ps.l7proto,
            fwmark: ps.fwmark,
            port: ps.sdport,
            icmp_type: 0xFF,
            icmp_code: 0xFF,
            process_name,
        };
        match dp_find_with_index(entries, &m) {
            None => {
                // parity :1458-1460: the write-back runs BEFORE the
                // failure check — a failed search NULLs the track's
                // profile cache («should never happen» is reachable:
                // the revealed l7/hostname can narrow the match away).
                // Divergence (structural): `ps.dp` is a reference in
                // Aeris (the stale value stays) — unobservable, the
                // caller passes the packet after `false` without
                // reading `ps.dp`; the NEXT packet's prolog re-searches
                // from the NULLed `dp_index` (parity :1325/:1371).
                if let Some(tr) = ps.track.as_deref_mut() {
                    tr.dp_index = None;
                }
                return false;
            }
            Some((idx, found)) => {
                // parity :1458-1459: write-back.
                if let Some(tr) = ps.track.as_deref_mut() {
                    tr.dp_index = Some(idx);
                }
                ps.dp = found;
                ps.dp_index = Some(idx);
                // parity :1461-1465: pointer inequality → the profile
                // changed — clear the cutoff/check caches.
                if !std::ptr::eq(found, dp_prev) {
                    dp_changed(ps.track.as_deref_mut());
                }
            }
        }
    }

    // parity :1468-1476: the check cache lives on the track.
    let mut b_check_done = false;
    let mut b_check_result = false;
    let mut b_check_excluded = false;
    if let Some(tr) = ps.track.as_ref() {
        b_check_done = tr.b_check_done;
        b_check_result = tr.b_check_result;
        b_check_excluded = tr.b_check_excluded;
    }

    // parity :1478-1506: the auto-hostlist check.
    if host.is_some() && ps.dp.hostlist_auto.is_some() {
        if !b_check_done {
            // parity :1483: HostlistCheck(dp, host, bHostIsIp, &excluded,
            // false) — the bNoSubdom quirk pattern (bHostIsIp →
            // no_match_subdomains).
            let idx = ps
                .dp_index
                .expect("dp_rediscovery: the prolog resolves dp_index");
            let lists = &entries[idx].lists;
            let res = hostlist_check(
                lists.hl_include,
                lists.hl_exclude,
                host.as_deref().expect("host checked above"),
                b_host_is_ip,
            );
            b_check_result = res.matched;
            b_check_excluded = res.excluded;
            b_check_done = true;
            // parity :1485-1490: write-back.
            if let Some(tr) = ps.track.as_deref_mut() {
                tr.b_check_done = true;
                tr.b_check_result = b_check_result;
                tr.b_check_excluded = b_check_excluded;
            }
        }
        // parity :1492-1505.
        if let Some(tr) = ps.track.as_deref_mut() {
            if b_check_result {
                if dis.proto() == L3PROTO_TCP {
                    ctrack_stop_retrans_counter(tr);
                }
            } else {
                tr.hostname_ah_check = !b_check_excluded;
                if dis.proto() == L3PROTO_TCP && !tr.hostname_ah_check {
                    ctrack_stop_retrans_counter(tr);
                }
            }
        }
    }

    // parity :1508-1509: `ps->ctrack_replay && dis->proto==UDP` →
    // process_udp_fail — BEFORE the negative-check veto (:1511-1515).
    // UDP-1(d): the collapsed slot holds the track in both modes
    // (the reference ctrack_replay is non-NULL whenever the packet
    // is tracked); the TCP surface passes `None` (proto gate).
    if dis.proto() == L3PROTO_UDP
        && let Some(udp_fail) = &mut udp_fail
        && let Some(tr) = ps.track.as_deref_mut()
    {
        // parity :561: `ctrack->dp` — dp_index None = the reference
        // NULL dp (the gate closes).
        if let Some(idx) = tr.dp_index
            && let Some(entry) = entries.get(idx)
        {
            let outcome = process_udp_fail(
                udp_fail.server,
                tr,
                entry.profile,
                ps.tpos.as_ref(),
                &mut udp_fail.fail_pools[idx],
                &entry.lists,
                udp_fail.now,
                idx as u32,
            );
            if outcome.is_some() {
                *udp_fail.outcome = outcome;
            }
        }
    }

    // parity :1511-1515: a previous NEGATIVE hostlist check vetoes
    // tampering («not applying tampering because of previous negative
    // hostlist check»).
    if b_check_done && !b_check_result {
        return false;
    }

    // parity :1517-1524: debug DLOG — runtime logging (dropped).
    true
}

/// The outcome of [`tcp_packet_tail_pre`] — the split point of the
/// tail around the `desync()` call site (6д(iii-a)).
///
/// The pipeline call site kills the longitudinal track reference and
/// releases the pool borrow BEFORE the run (the host `conntrack_feed`
/// needs the pool during the run — pipeline header note 11), so the
/// tail cannot stay a single closure-taking function there: the
/// pre-phase runs with the borrow LIVE (rediscovery touches the
/// track), the run happens after the release, the post-phase needs
/// no track at all. [`tcp_packet_tail`] keeps the composed form for
/// executor-based callers (tests/mocks — no pool involved).
///
/// 6д(iii-a): the `Run` payload is BOXED ([`TailRun`]) — `PlayState`
/// is bulky (host `String` + `Option<Positions>`), and the enum sits
/// on the hot-path caller's stack (`clippy::large_enum_variant`).
/// The allocation lands on the rediscover path only, where the Lua
/// technique calls dominate anyway.
pub enum TailOutcome<'a, 'p, 'd> {
    /// The final verdict (the Drop arm — parity :1695; or the
    /// `pass_reasm_cancel` path — parity :1717-1719).
    Verdict(u8),
    /// The `desync()` stage must run with this state (parity :1713).
    Run(Box<TailRun<'a, 'p, 'd>>),
}

/// The [`TailOutcome::Run`] payload — the play state + the payload
/// selection at the boundary (parity :1713 arguments).
pub struct TailRun<'a, 'p, 'd> {
    /// The play state (rediscovery applied; the longitudinal
    /// track reference is STILL LIVE here — the caller kills it
    /// before the run).
    pub ps: PlayState<'a, 'p>,
    /// The payload selection at the boundary.
    pub rdata: Rdata<'d>,
}

/// Parity the tail BEFORE the `desync()` call site (desync.c:1708-1711):
/// the `rediscover:` handoff from the orchestration (4c(iii)) —
/// `dp_rediscovery` + the `pass_reasm_cancel:` path (:1717-1719).
///
/// [`TcpContinuation::Drop`] returns the RAW `VERDICT_DROP` — the
/// `pass:` shield is bypassed (parity :1695, 4c(iii)).
///
/// `pass_reasm_cancel` (:1717-1719): a failed rediscovery cancels the
/// reasm session and passes with the CURRENT verdict (PASS — the
/// prolog initialises it, :1287; `desync()` never ran). The reference
/// cancels `ps.ctrack` — NULL in replay mode (the wrapper no-ops);
/// the collapsed Aeris slot holds the replay track, so the cancel is
/// gated on `!b_replay` (divergence 3 of [`tcp_packet_play`]).
#[allow(clippy::too_many_arguments)]
pub fn tcp_packet_tail_pre<'a, 'p, 'd, S>(
    continuation: TcpContinuation<'a, 'p, 'd>,
    b_replay: bool,
    dis: &Dissect<'_>,
    entries: &'a [ProfileEntry<'a>],
    ipcache: &mut IpCache,
    cache_hostname: bool,
    now_boot: u64,
    sink: &mut S,
) -> TailOutcome<'a, 'p, 'd>
where
    S: RawSink + ?Sized,
{
    match continuation {
        // parity :1695: the RAW DROP — the shield is bypassed.
        TcpContinuation::Drop => TailOutcome::Verdict(VERDICT_DROP),
        TcpContinuation::Rediscover { mut ps, rdata } => {
            // parity :1710-1711: rediscovery; failure → pass_reasm_cancel.
            // UDP-1(d): the TCP surface — `None` UDP fail context (the
            // proto gate at parity :1508 never fires).
            if !dp_rediscovery(
                &mut ps,
                dis,
                entries,
                ipcache,
                cache_hostname,
                now_boot,
                None,
            ) {
                // parity :1717-1719.
                if !b_replay && let Some(tr) = ps.track.as_deref_mut() {
                    reasm_client_cancel(tr, sink);
                }
                // parity :1715-1716: the verdict is still the prolog's
                // PASS — desync() never ran.
                return TailOutcome::Verdict(pass_verdict(ps.b_reverse_fixed, ps.verdict));
            }
            TailOutcome::Run(Box::new(TailRun { ps, rdata }))
        }
    }
}

/// Parity the tail AFTER the `desync()` call site (desync.c:1715-1716):
/// the `pass:` shield ([`pass_verdict`]) over the driver verdict — a
/// FORWARD DROP routes through `ct_new_postnat_fix`, the Windows
/// surface degenerates to the identity (D-36; 4b-ii-b).
///
/// 6д(iii-a): OWNED arguments — the production pipeline captures
/// `b_reverse_fixed` at the run entry (the play state is untouchable
/// after the pool borrow is released: E0505 region unification).
pub fn tcp_packet_tail_post(b_reverse_fixed: bool, desync_verdict: u8) -> u8 {
    pass_verdict(b_reverse_fixed, desync_verdict)
}

/// The composed tail — parity the tail labels (desync.c:1708-1726):
/// [`tcp_packet_tail_pre`] → the executor → [`tcp_packet_tail_post`].
///
/// The composed form serves the executor-based callers (the tests /
/// mock surfaces — no conntrack pool involved, so the borrow-split of
/// 6д(iii-a) does not apply). The PRODUCTION pipeline composes
/// pre/run/post directly around the pool-aware driver
/// ([`lua_desync_run`]).
///
/// The `desync()` argument surface (desync.c:935-949 + :1713): the
/// executor closure receives the play state and the rdata selection;
/// ед.6 captures the remaining handles from the pipeline scope
/// (fwmark/ifin/ifout, replay_piece/replay_piece_count/reasm_offset,
/// mod_pkt/len_mod_pkt, `data_decrypt=NULL`/`len_decrypt=0` on the
/// TCP surface).
#[allow(clippy::too_many_arguments)]
pub fn tcp_packet_tail<'a, 'p, 'd, S, F>(
    continuation: TcpContinuation<'a, 'p, 'd>,
    b_replay: bool,
    dis: &Dissect<'_>,
    entries: &'a [ProfileEntry<'a>],
    ipcache: &mut IpCache,
    cache_hostname: bool,
    now_boot: u64,
    sink: &mut S,
    mut desync_call: F,
) -> u8
where
    S: RawSink + ?Sized,
    // 6д(ii): the executor takes `&mut PlayState` — the real
    // `desync()` driver ([`lua_desync_run`]) mutates the track state
    // (cutoff flags, rediscovery writes); the reference passes the
    // `conntrack *` through (`desync(ctrack, ...)`, desync.c:1713).
    F: FnMut(&mut PlayState<'_, '_>, &[u8]) -> u8,
{
    match tcp_packet_tail_pre(
        continuation,
        b_replay,
        dis,
        entries,
        ipcache,
        cache_hostname,
        now_boot,
        sink,
    ) {
        TailOutcome::Verdict(v) => v,
        TailOutcome::Run(run) => {
            // parity :1713: the desync() call site (prothesized).
            // The executor mutates the play state (track cutoff/
            // rediscovery writes) and returns the raw verdict.
            let TailRun { mut ps, rdata } = *run;
            let desync_verdict = desync_call(&mut ps, rdata.as_bytes());
            tcp_packet_tail_post(ps.b_reverse_fixed, desync_verdict)
        }
    }
}

// ---------------------------------------------------------------------------
// 10e-единца 6а: the `desync()` driver — parity desync.c:935-1202.
//
// The driver mechanics are transcribed; the Lua surface is INJECTED
// ([`DesyncBackend`]) — the 6б/6в/6д units bind the real mlua
// implementations (argument tables, the technique call, the
// reconstruction), tests bind mocks. The DLOG family is dropped
// (4c decision 4 — runtime logging).
// ---------------------------------------------------------------------------

/// A cutoff state change requested by a Lua technique during a run
/// (6б). Parity sources: `instance_cutoff` (lua.c:898-951 — raises
/// the per-technique OUT/IN flags under the current instance name)
/// and `lua_cutoff` (lua.c:982-1012 — raises the whole-connection
/// direction flags, one-way transition).
///
/// DIVERGENCE (6б): the reference host functions write the track
/// state DIRECTLY (`ctx->ctrack`); Aeris QUEUES the request because
/// the track borrow lives in the driver ([`lua_desync_run`] reads
/// [`DesyncBackend::call_technique`]'s caller state). Parity timing
/// is preserved: the driver drains and applies the queue after each
/// call returns and before the next iteration reads the cutoff state
/// (the reference reads it in the next loop pass — desync.c:1083).
/// Requests queued without a track are dropped by the driver —
/// parity the reference's `ctx->ctrack` guard (lua.c:924/:1001).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CutoffRequest {
    /// `instance_cutoff(ctx[, b_out])`: raise the per-technique flags
    /// (profile number = the run's profile; direction protocol —
    /// lua.c:916-923: an absent/nil second argument raises BOTH).
    Instance {
        /// The instance name at call time (`ctx->instance`).
        instance: String,
        /// Parity `bOut` (index 0 of the reference table).
        b_out: bool,
        /// Parity `bIn` (index 1).
        b_in: bool,
    },
    /// `lua_cutoff(ctx[, b_out])`: raise the whole-connection
    /// direction flags (parity lua.c:1005-1006).
    Lua { b_in: bool, b_out: bool },
}

/// 6д(iii-b): the adoption slot payload — parity the `ctx->ctrack`/
/// `ctx->incoming` pair the host `conntrack_feed` writes when the
/// run is trackless (lua.c:3107-3113: `ctx->ctrack = ctrack;
/// ctx->incoming = bReverse`), drained by the driver after each
/// successful technique call (desync.c:1133-1142).
#[derive(Debug, Clone, Copy)]
pub struct AdoptedTrack {
    /// The adopted track's pool key (6д(iii) design п.3: the host
    /// derives it from the dissect — direct hit/SYN/UDP creation →
    /// the direct key, reverse hit/SYN-ACK → the swapped one).
    pub key: ConnKey,
    /// Parity `ctx->incoming` (lua.c:3111 — the feed's reverse flag:
    /// the adopted connection's direction sense; the driver rebinds
    /// `b_incoming` with it — desync.c:1138).
    pub incoming: bool,
}

/// The injected Lua surface of [`lua_desync_run`].
pub trait DesyncBackend {
    /// Parity argument-table build (desync.c:1036-1074): called ONCE
    /// per run, only when the techniques pass the cutoff/payload
    /// gates. The backend keeps the table for [`Self::call_technique`]
    /// (parity: the registry ref `ref_arg` persists across the calls
    /// of one run, :1035). Infallible by parity: the reference build
    /// has no failure path (the blob substitution failures are
    /// PER-CALL — :1108-1113 — and live in [`Self::call_technique`];
    /// D-36 drops the alloc-failure surface).
    fn prepare_args(&mut self, args: &DesyncArgs<'_, '_>);

    /// Parity the per-technique call block (desync.c:1099-1129):
    /// global function lookup + the per-call fields (`arg` sub-table
    /// with the blob substitution + `func`/`func_n`/`func_instance`
    /// merged into the prepared table — lua.c:1791-1846) + the call
    /// (the scripts' convention is `function NAME(ctx, desync)`) +
    /// the result gate ([`is_valid_lua_verdict`], parity
    /// :905-909/:1128). Err → the driver passes the packet
    /// unmodified (parity the err path :1197-1201).
    fn call_technique(
        &mut self,
        call: &LuaDesyncCall,
        instance: &str,
        func_n: u32,
    ) -> Result<u8, DpiError>;

    /// Parity `ctx->cancel` observation (desync.c:1156): the
    /// `execution_plan_cancel` host function (lua.c:1085-1095, 6б)
    /// sets it; the driver breaks the technique loop.
    fn cancel_requested(&self) -> bool;

    /// Drain the cutoff requests queued by the Lua surface during the
    /// calls so far (6б divergence — see [`CutoffRequest`]). The
    /// driver applies them to the track after EVERY call returns —
    /// including a FAILED one (parity: the reference mutates the
    /// track state before a potential pcall error, desync.c:1120-1127
    /// — the writes persist). Default: no requests (mock backends).
    fn take_cutoff_requests(&mut self) -> Vec<CutoffRequest> {
        Vec::new()
    }

    /// 6д(iii-b): drain the adoption slot (parity desync.c:1133-1142
    /// — the reference reads `ctx->ctrack` after every successful
    /// call; the host `conntrack_feed` wrote it mid-call, lua.c:3107-
    /// 3113). The driver rebinds the run slot (track key + incoming
    /// direction + positions) with the payload. Default: `None`
    /// (mock backends — no Lua surface, nothing can adopt).
    fn take_adopted(&mut self) -> Option<AdoptedTrack> {
        None
    }

    /// Parity `lua_reconstruct_dissect` (desync.c:1177): rebuild the
    /// modified packet into `mod_buf` (capacity bound — «packet size
    /// cannot grow», :1163-1164). `Some(new_len)` → the driver OR-s
    /// `VERDICT_NOCSUM` (:1187); `None` → the driver resets the
    /// verdict to PASS (:1179-1184; the reference's «dissect data is
    /// bad» guard :1169-1174 lands here too — both paths PASS).
    fn reconstruct_modifying(&mut self, mod_buf: &mut [u8], preserve_next: bool) -> Option<usize>;
}

/// The argument-table source data (desync.c:1036-1074) — the read-only
/// view [`DesyncBackend::prepare_args`] receives. UDP-1(d):
/// `decrypt_data` rides the bundle (parity :1063 + lua.c:1196-1208 —
/// NULL → nil, otherwise a raw string); the TCP surface keeps `None`
/// (parity :1713 NULL/0), the UDP lane carries the decrypted QUIC
/// hello (parity :2056).
pub struct DesyncArgs<'a, 'd> {
    /// The resolved profile (parity `dp` — `n`/`name`/`cookie`).
    pub dp: &'a DesyncProfile,
    /// The dissect (parity `dis` — `lua_pushf_dissect`).
    pub dis: &'d Dissect<'d>,
    /// Parity `bIncoming` (:1713 passes `ps.bReverseFixed`).
    pub b_incoming: bool,
    /// Parity `params.server` (engine server mode — the ctrack table's
    /// `direct`/`reverse` selection reads `server ^ bIncoming`,
    /// lua.c:1765/:1769; 6б).
    pub server: bool,
    /// Parity `ifin`/`ifout` (NULL → `None`; the reference pushes
    /// NULL for an empty string too — :1043-1044).
    pub ifin: Option<&'a str>,
    pub ifout: Option<&'a str>,
    /// Parity `fwmark` (the RAW mark — :1713 passes `fwmark`, NOT
    /// `desync_fwmark`).
    pub fwmark: u32,
    /// Target address (parity `sdip4`/`sdip6` → the `target` table).
    pub sdip: Option<IpAddrView>,
    /// Target port (parity `sdport` → `target.port`; 0 skips).
    pub sdport: u16,
    /// Parity `l7payload` (the `l7payload` string field).
    pub l7payload: L7Payload,
    /// Parity `l7proto` (the `l7proto` string field).
    pub l7proto: L7Proto,
    /// Direction-selected positions (parity :976-977 `pos`/`rpos` —
    /// the ctrack table and the `tcp_mss` minimum read them).
    pub pos: Option<&'a Position>,
    pub rpos: Option<&'a Position>,
    /// The full positions block (parity `tpos` — the :1713 argument;
    /// the ctrack table reads BOTH directions + `t_last` for `dt`,
    /// lua.c:1742-1761; `None` → the builder falls back to the
    /// track's own positions, parity lua.c:1728).
    pub tpos: Option<&'a Positions>,
    /// The track (parity `ctrack` — the ctrack table and the cutoff
    /// state need it; `None` = untracked).
    pub track: Option<&'a Track>,
    /// Parity `replay_piece` (0-based).
    pub replay_piece: usize,
    /// Parity `replay_piece_count` (0 = no replay; the `replay` field
    /// and the piece fields follow :1052-1058).
    pub replay_piece_count: usize,
    /// Parity `reasm_offset`.
    pub reasm_offset: usize,
    /// The rdata bytes (parity `rdata_payload`/`rlen_payload` →
    /// `reasm_data`).
    pub rdata: &'d [u8],
    /// The decrypted QUIC hello payload (parity `data_decrypt` —
    /// desync.c:2056 → :1063 → lua.c:1196-1208; `None` → nil).
    /// UDP-1(d): the UDP lane carries the hello slice; the TCP
    /// surface keeps `None` (parity :1713 NULL/0).
    pub decrypt_data: Option<&'d [u8]>,
}

/// The pipeline-scope handles of the `desync()` call site (desync.c:
/// :1713) that 4d prothesized — 6д captures them from the pipeline
/// scope. `mod_buf`/`mod_len` are the parity `mod_pkt`/`len_mod_pkt`
/// pair; the initial `mod_len` is the caller's contract (the packet
/// loop seeds it — 6д).
pub struct DesyncHandles<'a> {
    /// Engine server mode (parity `params.server` — the :976-977
    /// direction selection).
    pub server: bool,
    /// Parity `ifin`.
    pub ifin: Option<&'a str>,
    /// Parity `ifout`.
    pub ifout: Option<&'a str>,
    /// Parity `replay_piece` (0-based; `replay_piece_count == 0` =
    /// no replay).
    pub replay_piece: usize,
    /// Parity `replay_piece_count`.
    pub replay_piece_count: usize,
    /// Parity `reasm_offset`.
    pub reasm_offset: usize,
    /// Parity `mod_pkt` (the reconstruct target buffer).
    pub mod_buf: &'a mut [u8],
    /// Parity `len_mod_pkt` (updated by a successful reconstruct).
    pub mod_len: usize,
    /// 10g-14б instrumentation (divergence class — the parity struct
    /// gains ONE output field): TRUE once the driver INVOKED a
    /// technique (`call_technique` — parity :1099-1129) during this
    /// run. The pipeline lanes read it to attribute the packet to the
    /// resolved profile (the engine's per-profile counters answer
    /// «какая стратегия сработала» — the live-run attribution surface).
    /// Pre-pass early exits (cutoff / empty funclist / payload
    /// mismatch) leave it FALSE — the driver ran, nothing applied.
    pub applied: bool,
}

/// The run-slot bundle (6д(iii-a)) — the owned slice of the play state
/// the `desync()` driver reads, captured AT THE RUN ENTRY.
///
/// Parity: the reference driver reads the play state through raw
/// pointers (`desync(ctrack, ...)` — desync.c:935-949/:1713; the
/// `ctx->ctrack`/`dp`/`tpos` captures at :961-992). Aeris captures an
/// OWNED bundle instead: the longitudinal track reference dies at the
/// run entry (the host needs the pool during the technique calls —
/// pipeline header note 11), and the region unification of
/// `PlayState<'a, 'p>` forbids touching the play state after the pool
/// borrow is released (E0505 — verified). The bundle is all-Copy:
/// one stack move per packet, no heap.
///
/// `b_incoming` is NOT a field: it rides the driver's argument
/// (parity desync.c:940 — `desync(ctrack, bIncoming, ...)`; the
/// pipeline passes `ps.b_reverse_fixed`, captured before the kill).
///
/// UDP-1(d): the second lifetime `'d` is the `decrypt_data` slice
/// region — the QUIC-hello slice lives in the LANE frame's stack
/// (`defrag` scratch) until the desync call ends (UDP-1(d) decision
/// 6 — parity: the reference `defrag` buffer is the same-frame
/// stack, desync.c:1912/:2056). The TCP surface keeps `None`
/// (parity :1713 NULL/0).
#[derive(Clone, Copy, Debug)]
pub struct DesyncRun<'a, 'd> {
    /// The resolved profile (parity `dp`).
    pub dp: &'a DesyncProfile,
    /// Parity `fwmark` (the run-entry value).
    pub fwmark: u32,
    /// Target address (parity `sdip4`/`sdip6`).
    pub sdip: Option<IpAddrView>,
    /// Target port (parity `sdport`).
    pub sdport: u16,
    /// L7 payload type (parity `l7payload`).
    pub l7payload: L7Payload,
    /// L7 protocol (parity `l7proto`).
    pub l7proto: L7Proto,
    /// The resolved positions block (parity `tpos` — the prolog
    /// fallback is baked in).
    pub tpos: Option<Positions>,
    /// The run-track key (parity `ctx->ctrack` — desync.c:986;
    /// `None` = trackless run).
    pub track_key: Option<ConnKey>,
    /// The decrypted QUIC hello payload (parity `data_decrypt` —
    /// desync.c:2056 → :1063 → lua.c:1196-1208: NULL → nil,
    /// otherwise a raw string). `None` = the TCP surface (parity
    /// :1713 NULL/0) and the UDP paths without a hello extraction.
    pub decrypt_data: Option<&'d [u8]>,
}

// 'd не связан аргументами — вывод на месте вызова (from_ps
// кладёт None; UDP-лэйн выставляет срез хеллоу).
impl<'a, 'd> DesyncRun<'a, 'd> {
    /// Capture the bundle from the play state — CALL THIS BEFORE the
    /// run entry kills `ps.track` (the capture reads only the
    /// bundle fields, none of them the track reference). UDP-1(d):
    /// `decrypt_data` starts as `None` — the UDP lane sets it from
    /// the QUIC-hello extraction (decision 6).
    pub fn from_ps(ps: &PlayState<'a, '_>) -> Self {
        Self {
            dp: ps.dp,
            fwmark: ps.fwmark,
            sdip: ps.sdip,
            sdport: ps.sdport,
            l7payload: ps.l7payload,
            l7proto: ps.l7proto,
            tpos: ps.tpos,
            track_key: ps.track_key,
            decrypt_data: None,
        }
    }
}

/// Parity `lua_instance_cutoff_check` (lua.c:953-980): read the
/// technique's voluntary-cutoff flag from the track's table; no
/// track → false (parity the `ctx->ctrack` guard). The reference
/// reads a Lua registry table; Aeris reads the plain
/// [`InstanceCutoffTable`](crate::conntrack::InstanceCutoffTable)
/// (6а divergence — documented on the type).
fn instance_cutoff_check(
    track: Option<&Track>,
    instance: &str,
    profile_n: u32,
    b_in: bool,
) -> bool {
    track.is_some_and(|tr| tr.lua_instance_cutoff.get(instance, profile_n, b_in))
}

/// Apply the cutoff requests queued by the Lua surface during a run
/// (6б divergence — see [`CutoffRequest`]). No track → the requests
/// are dropped (parity the reference's `ctx->ctrack` guard,
/// lua.c:924/:1001 — a cutoff request without conntrack is a no-op).
fn apply_cutoff_requests(
    requests: Vec<CutoffRequest>,
    mut track: Option<&mut Track>,
    profile_n: u32,
) {
    for req in requests {
        // reborrow per iteration: the `Option<&mut Track>` stays owned
        // by the caller's play state across the requests.
        let Some(tr) = track.as_deref_mut() else {
            continue;
        };
        match req {
            CutoffRequest::Instance {
                instance,
                b_out,
                b_in,
            } => {
                // parity lua.c:942-943: raise OUT/IN (false→true only).
                tr.lua_instance_cutoff
                    .set(&instance, profile_n, b_out, b_in);
            }
            CutoffRequest::Lua { b_in, b_out } => {
                // parity lua.c:1005-1006: one-way direction flags.
                if b_in {
                    tr.b_lua_in_cutoff = true;
                }
                if b_out {
                    tr.b_lua_out_cutoff = true;
                }
            }
        }
    }
}

/// 6д(iii-a): the keyed run-track access — a SHORT borrow through the
/// binding. The run-slot identity is `ps.track_key` (the longitudinal
/// `ps.track` reference is KILLED at the call site — the host
/// `conntrack_feed` needs the pool during the run; pipeline header
/// note 11). `None` key → `f(None)` WITHOUT touching the binding
/// (parity the `ctx->ctrack == NULL` guards). The borrow section
/// lives exactly as long as the closure call — the driver never
/// carries a track reference across sections.
fn run_track<R>(
    binding: &ConntrackHandle,
    key: Option<ConnKey>,
    f: impl FnOnce(Option<&mut Track>) -> R,
) -> R {
    match key {
        Some(k) => {
            let mut b = binding.borrow_mut();
            f(b.pool.track_mut(&k))
        }
        None => f(None),
    }
}

/// Parity desync.c:976-977 (and the :1140-1141 rebind): the
/// direction-selected positions — `(b_incoming ^ server)` picks the
/// server end as `pos`. 6д(iii-b): OWNED copies (the adoption drain
/// rebinds them; a pool reference cannot outlive its borrow
/// section).
fn select_dir_positions(
    tpos: Option<&Positions>,
    b_incoming: bool,
    server: bool,
) -> (Option<Position>, Option<Position>) {
    match tpos {
        Some(t) if b_incoming ^ server => (Some(t.server), Some(t.client)),
        Some(t) => (Some(t.client), Some(t.server)),
        None => (None, None),
    }
}

/// Parity `desync()` (desync.c:935-1202) — the driver mechanics with
/// the Lua surface injected ([`DesyncBackend`]). Returns the verdict;
/// `handles.mod_len` carries the parity `len_mod_pkt` (updated by a
/// successful VERDICT_MODIFY reconstruction).
///
/// 6д(iii-a) run-slot discipline: the track identity is
/// [`DesyncRun::track_key`] + [`ConntrackHandle`] — every track
/// access is a short borrow through [`run_track`]. The call site
/// captures the bundle ([`DesyncRun::from_ps`]), kills the
/// longitudinal `ps.track` reference and releases the pool borrow
/// BEFORE the run (the host `conntrack_feed` needs the pool during
/// the technique calls — pipeline header note 11). Parity the
/// reference's `ctx->ctrack` (desync.c:986 — set at the run entry,
/// used through raw pointers).
///
/// Divergences (structural, D-36):
///
/// 1. 6д(iii-b): the :1133-1142 ctrack-rebind branch IS transcribed
///    — the adoption channel ([`DesyncBackend::take_adopted`], the
///    host `conntrack_feed` writes the slot mid-call). The run slot
///    is the KEY (never a pool reference); the drain copies the
///    adopted positions into a local (a pool reference cannot
///    outlive its borrow section). The reference's own comment marks
///    the branch unreachable in replay mode (replay keeps a track).
/// 2. The DLOG family is dropped (4c decision 4).
/// 3. The :974 `tpos` fallback is already baked into the prolog
///    (Aeris prolog :933-934 — `tpos.or(track.positions)`), so the
///    driver reads the bundle's `tpos` as the resolved block.
pub fn lua_desync_run<B>(
    backend: &mut B,
    run: DesyncRun<'_, '_>,
    dis: &Dissect<'_>,
    b_incoming: bool,
    handles: &mut DesyncHandles<'_>,
    rdata: &[u8],
    binding: &ConntrackHandle,
) -> u8
where
    B: DesyncBackend + ?Sized,
{
    // 6д(iii-a): the run-slot identity (captured at the call site —
    // parity `ctx->ctrack` set at the run entry, desync.c:986).
    // 6д(iii-b): MUTABLE — the adoption drain rebinds it
    // (parity :1133-1142).
    let mut track_key = run.track_key;
    // parity :961-975: the cutoff fast path.
    let cutoff_hit = run_track(binding, track_key, |tr| {
        tr.is_some_and(|tr| {
            (b_incoming && tr.b_lua_in_cutoff) || (!b_incoming && tr.b_lua_out_cutoff)
        })
    });
    if cutoff_hit {
        return VERDICT_PASS;
    }
    // parity :976-977: the direction selection (divergence 3: the
    // tpos fallback is resolved). 6д(iii-b): OWNED position copies —
    // the adoption drain rebinds them from the adopted track's
    // positions (parity :1139-1141); a pool reference cannot outlive
    // its borrow section. `b_incoming` mutates with the drain too
    // (parity :1138 — the adopted connection's direction sense).
    let mut b_incoming = b_incoming;
    let (mut pos, rpos) = select_dir_positions(run.tpos.as_ref(), b_incoming, handles.server);

    let dp = run.dp;
    // parity :981/:1191-1192: no Lua functions → PASS.
    if dp.lua_desync.is_empty() {
        return VERDICT_PASS;
    }

    let mut verdict = VERDICT_PASS; // :951

    // -- pass 1 (:991-1024): the cutoff/payload pre-pass --------------
    let mut b_cutoff_all = true; // :991
    let mut b_unwanted_payload = true; // :991
    for (idx, call) in dp.lua_desync.iter().enumerate() {
        let func_n = (idx + 1) as u32; // :992 (ctx->func_n starts at 1)
        let instance = desync_instance(&call.func, dp.n, func_n); // :996-997
        // parity :1000-1001.
        if b_unwanted_payload {
            b_unwanted_payload &= !l7_payload_match(run.l7payload, call.payload_type);
        }
        // parity :1003-1022: the cutoff chain stops at the first
        // function that is neither voluntarily nor positionally cut.
        if b_cutoff_all {
            let range = if b_incoming {
                &call.range_in
            } else {
                &call.range_out
            }; // :998
            let voluntary = run_track(binding, track_key, |tr| {
                instance_cutoff_check(tr.as_deref(), &instance, dp.n, b_incoming)
            });
            if voluntary {
                // :1005-1006: voluntary cutoff — stays cut.
            } else if check_pos_cutoff(pos.as_ref(), range) {
                // :1007-1018: position cutoff — stays cut.
            } else {
                b_cutoff_all = false; // :1020-1021
            }
        }
        // :1023: ctx->func_n++ (the enumerate index carries it).
    }

    // parity :1025-1033.
    if b_cutoff_all {
        // :1028-1030: record the cutoff on the track.
        run_track(binding, track_key, |tr| {
            if let Some(tr) = tr {
                if b_incoming {
                    tr.b_lua_in_cutoff = true;
                } else {
                    tr.b_lua_out_cutoff = true;
                }
            }
        });
        return verdict; // PASS
    }
    if b_unwanted_payload {
        // :1031-1032: DLOG only — the verdict stays PASS.
        return verdict;
    }

    // parity :1036-1074: the argument table (built once per run).
    // 6д(iii-a): the track reference lives ONLY inside the borrow
    // section — the table build reads it through the short binding
    // borrow; nothing carries a track reference out of the section.
    run_track(binding, track_key, |tr| {
        let args = DesyncArgs {
            dp,
            dis,
            b_incoming,
            server: handles.server,
            ifin: handles.ifin,
            ifout: handles.ifout,
            fwmark: run.fwmark,
            sdip: run.sdip,
            sdport: run.sdport,
            l7payload: run.l7payload,
            l7proto: run.l7proto,
            pos: pos.as_ref(),
            rpos: rpos.as_ref(),
            tpos: run.tpos.as_ref(),
            track: tr.as_deref(),
            replay_piece: handles.replay_piece,
            replay_piece_count: handles.replay_piece_count,
            reasm_offset: handles.reasm_offset,
            rdata,
            // UDP-1(d): parity :1063 — the bundle's decrypt slice
            // (the TCP surface: None → nil).
            decrypt_data: run.decrypt_data,
        };
        backend.prepare_args(&args);
    });

    // -- pass 2 (:1076-1158): the technique calls ---------------------
    for (idx, call) in dp.lua_desync.iter().enumerate() {
        let func_n = (idx + 1) as u32; // :1076 (func_n resets to 1)
        let instance = desync_instance(&call.func, dp.n, func_n); // :1080-1081
        // parity :1083: a voluntary cutoff set by an EARLIER technique
        // skips the rest.
        let voluntary = run_track(binding, track_key, |tr| {
            instance_cutoff_check(tr.as_deref(), &instance, dp.n, b_incoming)
        });
        if !voluntary {
            let range = if b_incoming {
                &call.range_in
            } else {
                &call.range_out
            }; // :1085
            if check_pos_range(pos.as_ref(), range) {
                // :1086
                if l7_payload_match(run.l7payload, call.payload_type) {
                    // :1095
                    // parity :1099-1129: the call block.
                    // 10g-14б: the technique INVOCATION is the
                    // attribution signal (the engine's per-profile
                    // counters — «какая стратегия сработала»).
                    handles.applied = true;
                    let call_result = backend.call_technique(call, &instance, func_n);
                    // 6д(iii-b): the adoption drain FIRST — parity
                    // :1133-1142 (the SUCCESS path; the reference err
                    // path skips the rebind). Ordering vs the cutoff
                    // application below: manual.md:2549 — the script
                    // feeds conntrack_feed THEN queues the cutoff
                    // writes; they must land on the adopted track.
                    if call_result.is_ok()
                        && track_key.is_none()
                        && let Some(adopted) = backend.take_adopted()
                    {
                        // parity :1136: replay mode keeps a run
                        // track — adoption unreachable there.
                        // The adopted positions are COPIED into a
                        // temporary (a pool reference cannot
                        // outlive its borrow section).
                        let positions =
                            run_track(binding, Some(adopted.key), |tr| tr.map(|t| t.positions));
                        if let Some(tp) = positions {
                            track_key = Some(adopted.key);
                            b_incoming = adopted.incoming; // parity :1138
                            let (p, _r) =
                                select_dir_positions(Some(&tp), b_incoming, handles.server);
                            // parity :1139-1141: `pos` rebinds.
                            // `rpos` — the reference recomputes it
                            // too (:1141), but NO post-drain reader
                            // exists in the transcription: the
                            // argument table is built ONCE before
                            // pass 2 (:1036-1074) — storing it
                            // would be a dead store.
                            pos = p;
                        }
                        // defensive: the adopted track vanished
                        // from the pool between the adoption and
                        // the drain (impossible under the protect
                        // list — a purge cannot remove it) → the
                        // run slot stays trackless.
                    }
                    // 6б divergence ([`CutoffRequest`]): apply the
                    // cutoff writes queued during the call —
                    // INCLUDING a FAILED one (parity: the reference
                    // mutates the track state before a potential
                    // pcall error, :1120-1127 — the writes persist;
                    // the next loop pass reads the cutoff state,
                    // :1083). 6д(iii-a): the track rides the keyed
                    // borrow section (the reference writes through
                    // `ctx->ctrack` directly). 6д(iii-b): the key may
                    // be the ADOPTED one (the drain above).
                    run_track(binding, track_key, |tr| {
                        apply_cutoff_requests(backend.take_cutoff_requests(), tr, dp.n);
                    });
                    match call_result {
                        Ok(verdict_func) => {
                            verdict = verdict_aggregate(verdict, verdict_func); // :1131
                        }
                        // parity :1197-1201: err → pass unmodified.
                        Err(_) => return VERDICT_PASS,
                    }
                }
                // :1097/:1144-1145: DLOG — dropped.
            }
            // :1147-1154: DLOG — dropped.
        }
        // parity :1156: the cancel break.
        if backend.cancel_requested() {
            break;
        }
        // :1157: ctx->func_n++ (the enumerate index carries it).
    }

    // parity :1161-1189: the VERDICT_MODIFY reconstruction.
    if (verdict & VERDICT_MASK) == VERDICT_MODIFY {
        match backend.reconstruct_modifying(
            handles.mod_buf,
            (verdict & VERDICT_PRESERVE_NEXT) != 0, // :1177
        ) {
            Some(new_len) => {
                handles.mod_len = new_len;
                // :1185-1187: no checksum recalc after reconstruct.
                verdict |= VERDICT_NOCSUM;
            }
            // :1179-1184: reconstruction failed — pass unmodified.
            None => verdict = VERDICT_PASS,
        }
    }

    verdict // :1196 (the `ex:` unref is backend-internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ranges::{PacketPos, PosMode};

    fn pos(
        pcounter: u64,
        pdcounter: u64,
        pbcounter: u64,
        seq_last: u32,
        seq0: u32,
        pos_v: u32,
    ) -> Position {
        Position {
            pcounter,
            pdcounter,
            pbcounter,
            seq_last,
            seq0,
            pos: pos_v,
            ..Default::default()
        }
    }

    fn range(from: PacketPos, to: PacketPos, upper_cutoff: bool) -> PacketRange {
        PacketRange {
            from,
            to,
            upper_cutoff,
        }
    }

    fn p(mode: PosMode, v: u32) -> PacketPos {
        PacketPos { mode, pos: v }
    }

    #[test]
    fn pos_get_modes_and_wrapping() {
        let t = pos(7, 3, 100, 5000, 1000, 5003);
        assert_eq!(pos_get(Some(&t), PosMode::N), 7);
        assert_eq!(pos_get(Some(&t), PosMode::D), 3);
        assert_eq!(pos_get(Some(&t), PosMode::B), 100);
        assert_eq!(pos_get(Some(&t), PosMode::S), 4000); // 5000-1000
        assert_eq!(pos_get(Some(&t), PosMode::P), 4003); // 5003-1000
        assert_eq!(pos_get(None, PosMode::N), 0);
        // u32 wrapping parity: seq_last < seq0 wraps, then widens.
        let wrapped = pos(0, 0, 0, 10, 0xFFFF_FFF0, 10);
        assert_eq!(pos_get(Some(&wrapped), PosMode::S), 26); // 10 - (-16)
    }

    #[test]
    fn pos_overflow_only_s_p_modes() {
        let mut t = pos(0, 0, 0, 0, 0, 0);
        t.rseq_over_2g = true;
        assert!(pos_overflow(Some(&t), PosMode::S));
        assert!(pos_overflow(Some(&t), PosMode::P));
        assert!(!pos_overflow(Some(&t), PosMode::N));
        assert!(!pos_overflow(None, PosMode::S));
        let t2 = pos(0, 0, 0, 0, 0, 0);
        assert!(!pos_overflow(Some(&t2), PosMode::S));
    }

    #[test]
    fn from_bound_semantics() {
        let t = pos(10, 0, 0, 0, 0, 0);
        // x → false even with a position.
        assert!(!check_pos_from(
            Some(&t),
            &range(p(PosMode::X, 0), p(PosMode::A, 0), false)
        ));
        // a → true always.
        assert!(check_pos_from(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::A, 0), false)
        ));
        assert!(check_pos_from(
            None,
            &range(p(PosMode::A, 0), p(PosMode::A, 0), false)
        ));
        // n10: pcounter 10 >= 10 → true; n11 → false.
        assert!(check_pos_from(
            Some(&t),
            &range(p(PosMode::N, 10), p(PosMode::A, 0), false)
        ));
        assert!(!check_pos_from(
            Some(&t),
            &range(p(PosMode::N, 11), p(PosMode::A, 0), false)
        ));
        // missing position with a bounded mode → false.
        assert!(!check_pos_from(
            None,
            &range(p(PosMode::N, 1), p(PosMode::A, 0), false)
        ));
        // overflow mode → false despite a position.
        let mut over = pos(100, 0, 0, 0, 0, 0);
        over.rseq_over_2g = true;
        assert!(!check_pos_from(
            Some(&over),
            &range(p(PosMode::S, 1), p(PosMode::A, 0), false)
        ));
    }

    #[test]
    fn to_bound_exclusive_vs_inclusive() {
        let t = pos(10, 0, 0, 0, 0, 0);
        // '<' cutoff marker: upper_cutoff=true → equality EXCLUDED.
        let excl = range(p(PosMode::A, 0), p(PosMode::N, 10), true);
        assert!(!check_pos_to(Some(&t), &excl));
        // '-' marker: upper_cutoff=false → equality included.
        let incl = range(p(PosMode::A, 0), p(PosMode::N, 10), false);
        assert!(check_pos_to(Some(&t), &incl));
        // below the bound → true in both.
        assert!(check_pos_to(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::N, 11), true)
        ));
        // x bound → false.
        assert!(!check_pos_to(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::X, 0), false)
        ));
    }

    #[test]
    fn cutoff_asymmetry_with_missing_position() {
        let bounded = range(p(PosMode::N, 1), p(PosMode::N, 5), false);
        // pos present and in range → no cutoff.
        let t = pos(3, 0, 0, 0, 0, 0);
        assert!(!check_pos_cutoff(Some(&t), &bounded));
        // pos present beyond the upper bound → cutoff.
        let t2 = pos(9, 0, 0, 0, 0, 0);
        assert!(check_pos_cutoff(Some(&t2), &bounded));
        // missing position with an 'a' upper bound: to=true, so
        // cutoff = !to || !from = false || !false... from 'a' →
        // check_pos_from(None,'a')=true → cutoff false.
        let always_to = range(p(PosMode::A, 0), p(PosMode::A, 0), false);
        assert!(!check_pos_cutoff(None, &always_to));
        // missing position with 'x' to-bound: to=false → cutoff.
        let never_to = range(p(PosMode::A, 0), p(PosMode::X, 0), false);
        assert!(check_pos_cutoff(None, &never_to));
    }

    #[test]
    fn range_check_combines_bounds() {
        let t = pos(3, 0, 0, 0, 0, 0);
        let r = range(p(PosMode::N, 1), p(PosMode::N, 5), true);
        assert!(check_pos_range(Some(&t), &r));
        let r2 = range(p(PosMode::N, 4), p(PosMode::N, 5), true);
        assert!(!check_pos_range(Some(&t), &r2));
    }

    #[test]
    fn verdict_aggregate_table() {
        // PASS + nothing → PASS (flags kept).
        assert_eq!(verdict_aggregate(VERDICT_PASS, VERDICT_PASS), VERDICT_PASS);
        // PASS + MODIFY → MODIFY.
        assert_eq!(
            verdict_aggregate(VERDICT_PASS, VERDICT_MODIFY),
            VERDICT_MODIFY
        );
        // MODIFY + MODIFY → MODIFY.
        assert_eq!(
            verdict_aggregate(VERDICT_MODIFY, VERDICT_MODIFY),
            VERDICT_MODIFY
        );
        // DROP wins over everything.
        assert_eq!(
            verdict_aggregate(VERDICT_MODIFY, VERDICT_DROP),
            VERDICT_DROP
        );
        assert_eq!(verdict_aggregate(VERDICT_PASS, VERDICT_DROP), VERDICT_DROP);
        // DROP + MODIFY → DROP (v2 action only upgrades PASS).
        assert_eq!(
            verdict_aggregate(VERDICT_DROP, VERDICT_MODIFY),
            VERDICT_DROP
        );
        // v1 flags survive (NOCSUM), v2 PRESERVE_NEXT is OR-ed in.
        assert_eq!(
            verdict_aggregate(
                VERDICT_MODIFY | VERDICT_NOCSUM,
                VERDICT_PASS | VERDICT_PRESERVE_NEXT
            ),
            VERDICT_MODIFY | VERDICT_NOCSUM | VERDICT_PRESERVE_NEXT
        );
        // v2 without action change keeps v1's action.
        assert_eq!(
            verdict_aggregate(VERDICT_DROP | VERDICT_NOCSUM, VERDICT_PRESERVE_NEXT),
            VERDICT_DROP | VERDICT_NOCSUM | VERDICT_PRESERVE_NEXT
        );
    }

    #[test]
    fn lua_verdict_validation() {
        assert!(is_valid_lua_verdict(VERDICT_PASS));
        assert!(is_valid_lua_verdict(VERDICT_MODIFY | VERDICT_PRESERVE_NEXT)); // 5 ≤ 7
        assert!(!is_valid_lua_verdict(VERDICT_NOCSUM)); // 8 > 7
        assert!(!is_valid_lua_verdict(VERDICT_DROP | VERDICT_NOCSUM)); // 10
    }

    #[test]
    fn instance_naming_parity() {
        assert_eq!(desync_instance("tcpseg", 2, 1), "tcpseg_2_1");
        assert_eq!(desync_instance("fake", 0, 12), "fake_0_12");
    }

    #[test]
    fn payload_match_delegates_to_l7() {
        // The delegation is the 10a surface (L7PMask::matches_payload);
        // a smoke check that the helper routes through it.
        assert!(l7_payload_match(L7Payload::Unknown, L7PMask::ALL));
        assert!(!l7_payload_match(
            L7Payload::Unknown,
            L7PMask(1 << (L7Payload::TlsClientHello as u8))
        ));
    }

    // -- profile matching (10e-единца 4b(i)) -------------------------------

    use crate::dissect::IpAddrView;
    use crate::filters::PortFilter;
    use crate::l7::{L7Mask, L7Proto};
    use crate::lists::ListSource;
    use crate::sources::ListRegistry;

    fn v4(octets: [u8; 4]) -> IpAddrView {
        IpAddrView::V4(octets)
    }

    fn md(l3proto: u8) -> DpMatchData<'static> {
        DpMatchData {
            l3proto,
            ip: Some(v4([10, 0, 0, 1])),
            ipr: None,
            hostname: None,
            b_no_subdom: false,
            l7proto: L7Proto::Unknown,
            fwmark: 0,
            port: 443,
            icmp_type: 0,
            icmp_code: 0,
            process_name: None,
        }
    }

    #[test]
    fn dp_match_default_profile_matches() {
        // No filters at all: L3 both families (filter_defaults), L4 no
        // filter → match, no hostlists/ipsets → win.
        let dp = DesyncProfile::default();
        let m = md(L3PROTO_TCP);
        assert!(dp_match(&dp, &m, &ProfileLists::default()));
    }

    #[test]
    fn dp_match_l3_family_filter() {
        let dp = DesyncProfile {
            b_filter_l3: true,
            filter_ipv4: true,
            filter_ipv6: false,
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let mut m4 = md(L3PROTO_TCP);
        m4.ip = Some(v4([10, 0, 0, 1]));
        assert!(dp_match(&dp, &m4, &lists));
        let mut m6 = md(L3PROTO_TCP);
        m6.ip = Some(IpAddrView::V6([0u8; 16]));
        assert!(!dp_match(&dp, &m6, &lists));
    }

    #[test]
    fn dp_match_l4_deny_if_empty_parity() {
        // filter_defaults: a configured TCP filter makes the empty UDP
        // category deny (and a non-matching TCP port rejects).
        let dp = DesyncProfile {
            pf_tcp: vec![PortFilter::parse("443").unwrap()],
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let mut t443 = md(L3PROTO_TCP);
        t443.port = 443;
        assert!(dp_match(&dp, &t443, &lists));
        let mut t80 = md(L3PROTO_TCP);
        t80.port = 80;
        assert!(!dp_match(&dp, &t80, &lists));
        let mut u53 = md(L3PROTO_UDP);
        u53.port = 53;
        assert!(!dp_match(&dp, &u53, &lists));
    }

    #[test]
    fn dp_match_l4_no_filter_matches_all_categories() {
        // No L4 filter at all → every empty category matches.
        let dp = DesyncProfile::default();
        let lists = ProfileLists::default();
        let mut u = md(L3PROTO_UDP);
        u.port = 5353;
        assert!(dp_match(&dp, &u, &lists));
        let mut i = md(L3PROTO_ICMP);
        i.icmp_type = 8;
        assert!(dp_match(&dp, &i, &lists));
        let mut g = md(47); // GRE → ipp category
        g.l3proto = 47;
        assert!(dp_match(&dp, &g, &lists));
    }

    #[test]
    fn dp_match_l7_filter() {
        let dp = DesyncProfile {
            filter_l7: L7Mask::parse_list("--filter-l7", "tls").unwrap(),
            b_filter_l7: true,
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let mut tls = md(L3PROTO_TCP);
        tls.l7proto = L7Proto::Tls;
        assert!(dp_match(&dp, &tls, &lists));
        let mut http = md(L3PROTO_TCP);
        http.l7proto = L7Proto::Http;
        assert!(!dp_match(&dp, &http, &lists));
    }

    #[test]
    fn dp_match_applist_filter() {
        let chrome = vec!["chrome.exe".to_owned(), "firefox.exe".to_owned()];
        // fast path: filter_applist non-empty + no process_name → reject.
        let lists = ProfileLists {
            applists: &[chrome.as_slice()],
            ..Default::default()
        };
        let dp = DesyncProfile {
            filter_applist: vec!["browsers".to_owned()],
            ..Default::default()
        };
        assert!(!dp_match(&dp, &md(L3PROTO_TCP), &lists));
        // process in list, neg=false → match.
        let mut m = md(L3PROTO_TCP);
        m.process_name = Some("chrome.exe");
        assert!(dp_match(&dp, &m, &lists));
        // process not in list, neg=false → reject.
        let mut m2 = md(L3PROTO_TCP);
        m2.process_name = Some("calc.exe");
        assert!(!dp_match(&dp, &m2, &lists));
        // neg=true flips: in list → reject, not in list → match.
        let dp_neg = DesyncProfile {
            filter_applist: vec!["browsers".to_owned()],
            filter_applist_neg: Some(true),
            ..Default::default()
        };
        assert!(!dp_match(&dp_neg, &m, &lists));
        assert!(dp_match(&dp_neg, &m2, &lists));
    }

    #[test]
    fn dp_match_app_status_filter() {
        // filter_app_status=known requires a process name.
        let dp = DesyncProfile {
            filter_app_status: crate::profile::AppStatus::Known,
            ..Default::default()
        };
        let lists = ProfileLists::default();
        assert!(!dp_match(&dp, &md(L3PROTO_TCP), &lists)); // no process
        let mut m = md(L3PROTO_TCP);
        m.process_name = Some("chrome.exe");
        assert!(dp_match(&dp, &m, &lists));
        // filter_app_status=unknown rejects a known process.
        let dp2 = DesyncProfile {
            filter_app_status: crate::profile::AppStatus::Unknown,
            ..Default::default()
        };
        assert!(!dp_match(&dp2, &m, &lists));
        assert!(dp_match(&dp2, &md(L3PROTO_TCP), &lists)); // no process ok
    }

    #[test]
    fn dp_match_hostlist_auto_win_and_gate() {
        let dp = DesyncProfile {
            hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
            ..Default::default()
        };
        let lists = ProfileLists::default();
        // auto + known hostname → wins (gate 2).
        let mut m = md(L3PROTO_TCP);
        m.hostname = Some("example.com");
        assert!(dp_match(&dp, &m, &lists));
        // auto + no hostname → the auto hostlist counts as a filter
        // (hostlists_empty=false) and the hostname gate fails → reject.
        let mut m2 = md(L3PROTO_TCP);
        m2.hostname = None;
        assert!(!dp_match(&dp, &m2, &lists));
    }

    #[test]
    fn dp_match_hostlist_check() {
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["example.com".to_owned()]);
        let dp = DesyncProfile {
            hl_collection: vec![ListSource::File("hl.txt".to_owned())],
            ..Default::default()
        };
        let lists = ProfileLists {
            hl_include: &[include],
            ..Default::default()
        };
        // suffix match against the include list.
        let mut m = md(L3PROTO_TCP);
        m.hostname = Some("www.example.com");
        assert!(dp_match(&dp, &m, &lists));
        // not in the list → reject.
        let mut m2 = md(L3PROTO_TCP);
        m2.hostname = Some("other.org");
        assert!(!dp_match(&dp, &m2, &lists));
        // no hostname + hostlists present → reject (gate 1).
        let mut m3 = md(L3PROTO_TCP);
        m3.hostname = None;
        assert!(!dp_match(&dp, &m3, &lists));
    }

    #[test]
    fn dp_match_ipset_check() {
        let reg = ListRegistry::new();
        let (set, bad) = reg.register_inline_ipset(&["10.0.0.0/24".to_owned()]);
        assert!(bad.is_empty());
        let dp = DesyncProfile {
            ips_collection: vec![ListSource::File("ips.txt".to_owned())],
            ..Default::default()
        };
        let lists = ProfileLists {
            ips_include: &[set],
            ..Default::default()
        };
        let mut m = md(L3PROTO_TCP);
        m.ip = Some(v4([10, 0, 0, 5]));
        assert!(dp_match(&dp, &m, &lists));
        let mut m2 = md(L3PROTO_TCP);
        m2.ip = Some(v4([192, 168, 1, 1]));
        assert!(!dp_match(&dp, &m2, &lists));
    }

    #[test]
    fn dp_match_hostlist_exclude_beats_include() {
        // D-g14 верификация: приоритет Исключений в выборе профиля
        // (паритет hostlist.c:278-286 — исключения проверяются
        // ПЕРВЫМИ: совпадение проигрывает профиль независимо от
        // включения).
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["example.com".to_owned()]);
        let exclude = reg.register_inline_hostlist(&["secure.example.com".to_owned()]);
        let dp = DesyncProfile {
            hl_collection: vec![ListSource::File("hl.txt".to_owned())],
            ..Default::default()
        };
        let lists = ProfileLists {
            hl_include: &[include],
            hl_exclude: &[exclude],
            ..Default::default()
        };
        // только включение → побеждает.
        let mut m = md(L3PROTO_TCP);
        m.hostname = Some("www.example.com");
        assert!(dp_match(&dp, &m, &lists));
        // ОБА списка совпадают → исключение побеждает (паритет:
        // список исключений никогда не уступает совпадению
        // включения).
        let mut m2 = md(L3PROTO_TCP);
        m2.hostname = Some("secure.example.com");
        assert!(!dp_match(&dp, &m2, &lists));
    }

    #[test]
    fn dp_match_ipset_exclude_beats_include_original_and_reversed() {
        // D-g14 верификация: приоритет исключений ipset — исключение
        // срабатывает на ОРИГИНАЛЬНОМ и на ОБРАТНОМ адресе (паритет
        // ipset.c:244-255: цикл исключений внутри каждого обхода
        // коллекции проверяет ipv4/ipv6 и ipv4r/ipv6r).
        let reg = ListRegistry::new();
        let (include, bad) = reg.register_inline_ipset(&["10.0.0.0/24".to_owned()]);
        assert!(bad.is_empty());
        let (exclude, bad) = reg.register_inline_ipset(&["172.16.0.0/16".to_owned()]);
        assert!(bad.is_empty());
        let dp = DesyncProfile {
            ips_collection: vec![ListSource::File("ips.txt".to_owned())],
            ..Default::default()
        };
        let lists = ProfileLists {
            ips_include: &[include],
            ips_exclude: &[exclude],
            ..Default::default()
        };
        // только включение (оригинал) → побеждает.
        let mut m = md(L3PROTO_TCP);
        m.ip = Some(v4([10, 0, 0, 5]));
        assert!(dp_match(&dp, &m, &lists));
        // исключение на ОРИГИНАЛЕ (включение на обратном) →
        // проигрыш (исключения ПЕРВЫЕ).
        let mut m2 = md(L3PROTO_TCP);
        m2.ip = Some(v4([172, 16, 0, 9]));
        m2.ipr = Some(v4([10, 0, 0, 5]));
        assert!(!dp_match(&dp, &m2, &lists));
        // исключение только на ОБРАТНОМ → проигрыш (двойной обход).
        let mut m3 = md(L3PROTO_TCP);
        m3.ip = Some(v4([10, 0, 0, 5]));
        m3.ipr = Some(v4([172, 16, 0, 9]));
        assert!(!dp_match(&dp, &m3, &lists));
    }

    #[test]
    fn dp_find_first_match_wins() {
        let dp0 = DesyncProfile {
            n: 0,
            pf_tcp: vec![PortFilter::parse("443").unwrap()],
            ..Default::default()
        };
        let dp1 = DesyncProfile {
            n: 1,
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let entries = [
            ProfileEntry {
                profile: &dp0,
                lists,
            },
            ProfileEntry {
                profile: &dp1,
                lists,
            },
        ];
        // TCP 443 → profile 0 (first match in list order).
        let mut m = md(L3PROTO_TCP);
        m.port = 443;
        assert_eq!(dp_find(&entries, &m).unwrap().n, 0);
        // TCP 80 → profile 0 rejects (pf_tcp), profile 1 matches.
        let mut m80 = md(L3PROTO_TCP);
        m80.port = 80;
        assert_eq!(dp_find(&entries, &m80).unwrap().n, 1);
    }

    // -- play-prolog primitives (10e-единца 4b-ii) -------------------------

    /// Minimal valid IPv4/TCP packet (20+20 bytes, no payload) with the
    /// given endpoints/ports.
    fn v4_tcp_pkt(sport: u16, dport: u16, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // version 4, ihl 5
        p[2..4].copy_from_slice(&40u16.to_be_bytes()); // total length
        p[8] = 64; // ttl
        p[9] = 6; // IPPROTO_TCP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 5 << 4; // data offset
        p
    }

    #[test]
    fn setup_direction_target_selection() {
        let pkt = v4_tcp_pkt(1111, 443, [10, 0, 0, 1], [10, 0, 0, 2]);
        let dis = Dissect::parse(&pkt, false);
        // forward (client→server), client mode: target = dst:443.
        assert_eq!(
            setup_direction(&dis, false, false),
            (Some(v4([10, 0, 0, 2])), 443)
        );
        // reverse (server→client), client mode: target = src:1111.
        assert_eq!(
            setup_direction(&dis, true, false),
            (Some(v4([10, 0, 0, 1])), 1111)
        );
        // server mode flips ONLY the port selection (`^ server`):
        // forward → dst ip but src port.
        assert_eq!(
            setup_direction(&dis, false, true),
            (Some(v4([10, 0, 0, 2])), 1111)
        );
        // reverse + server → src ip, dst port.
        assert_eq!(
            setup_direction(&dis, true, true),
            (Some(v4([10, 0, 0, 1])), 443)
        );
    }

    #[test]
    fn ttl46_reads_ttl() {
        let pkt = v4_tcp_pkt(1, 2, [10, 0, 0, 1], [10, 0, 0, 2]);
        let dis = Dissect::parse(&pkt, false);
        assert_eq!(ttl46(&dis), 64);
    }

    #[test]
    fn ipcache_hostname_roundtrip() {
        let mut cache = IpCache::new();
        let addr = v4([10, 0, 0, 1]);
        // disabled cache → get returns None, put is a complete no-op
        // (parity: the reference returns before touching the cache).
        assert_eq!(ipcache_get_hostname(&cache, addr, false), None);
        ipcache_put_hostname(&mut cache, addr, "example.com", false, false, 100);
        assert!(cache.find(addr, None).is_none());
        // enabled: put then get.
        ipcache_put_hostname(&mut cache, addr, "example.com", false, true, 100);
        assert_eq!(
            ipcache_get_hostname(&cache, addr, true),
            Some(("example.com", false))
        );
        // differing hostname overwrites; identical is a no-op (last
        // touch still refreshes).
        ipcache_put_hostname(&mut cache, addr, "other.org", true, true, 200);
        assert_eq!(
            ipcache_get_hostname(&cache, addr, true),
            Some(("other.org", true))
        );
        let item = cache.find(addr, None).unwrap();
        assert_eq!(item.last, 200);
    }

    #[test]
    fn ipcache_ttl_push_pull() {
        let mut cache = IpCache::new();
        let addr = v4([10, 0, 0, 1]);
        let mut track = Track::fresh();
        // push: track has incoming_ttl → cache item ttl updated.
        track.incoming_ttl = 55;
        ipcache_update_ttl(&mut cache, &mut track, addr, None, false, 100);
        assert_eq!(cache.find(addr, None).unwrap().ttl, 55);
        // pull: a fresh track with no ttl pulls the cached value.
        let mut track2 = Track::fresh();
        ipcache_update_ttl(&mut cache, &mut track2, addr, None, false, 100);
        assert_eq!(track2.incoming_ttl, 55);
        // server mode → no-op both ways.
        let mut track3 = Track::fresh();
        ipcache_update_ttl(&mut cache, &mut track3, addr, None, true, 100);
        assert_eq!(track3.incoming_ttl, 0);
        // get_ttl: only when the track has none.
        let mut track4 = Track::fresh();
        track4.incoming_ttl = 7; // already set → get_ttl is a no-op
        ipcache_get_ttl(&cache, &mut track4, addr, None, false);
        assert_eq!(track4.incoming_ttl, 7);
        let mut track5 = Track::fresh();
        ipcache_get_ttl(&cache, &mut track5, addr, None, false);
        assert_eq!(track5.incoming_ttl, 55);
    }

    // -- UDP-1(c): DNS-фид -------------------------------------------------

    /// Конструктор DNS-сообщения: заголовок (QR=1) + счётчики +
    /// секции вопросов/ответов.
    fn dns_msg(qd: u16, an: u16, questions: &[u8], answers: &[u8]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80];
        m.extend_from_slice(&qd.to_be_bytes());
        m.extend_from_slice(&an.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        m.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        m.extend_from_slice(questions);
        m.extend_from_slice(answers);
        m
    }

    /// Вопрос: метки + корневая метка + QTYPE + QCLASS IN.
    fn dns_question(labels: &[&str], typ: u16) -> Vec<u8> {
        let mut q = Vec::new();
        for l in labels {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&typ.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        q
    }

    /// Запись ответа: указатель 0xC00C (на вопрос по офсету 12) +
    /// TYPE + CLASS IN + TTL + RDLENGTH + RDATA.
    fn dns_answer_ptr(typ: u16, rdata: &[u8]) -> Vec<u8> {
        let mut a = vec![0xC0, 0x0C];
        a.extend_from_slice(&typ.to_be_bytes());
        a.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        a.extend_from_slice(&300u32.to_be_bytes()); // TTL
        a.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        a.extend_from_slice(rdata);
        a
    }

    #[test]
    fn dns_extract_name_parity() {
        // реальное имя: 3www6google3com0
        let msg = dns_question(&["www", "google", "com"], 1);
        let mut name = Vec::new();
        let end = dns_extract_name(&msg, 0, &mut name).unwrap();
        assert_eq!(std::str::from_utf8(&name).unwrap(), "www.google.com");
        assert_eq!(end, 16); // 4+7+4+1 (паритет p+1)

        // верхний регистр → нижний (tolower ASCII)
        let mut upper = vec![3];
        upper.extend_from_slice(b"WWW");
        upper.push(0);
        let mut name2 = Vec::new();
        assert!(dns_extract_name(&upper, 0, &mut name2).is_some());
        assert_eq!(name2, b"www");

        // указатель: 0xC000 → цель офсет 0; возврат a+2 (:1793)
        let mut ptr_msg = msg.clone();
        ptr_msg.push(0xC0);
        ptr_msg.push(0x00);
        let mut name3 = Vec::new();
        let end3 = dns_extract_name(&ptr_msg, msg.len(), &mut name3).unwrap();
        assert_eq!(std::str::from_utf8(&name3).unwrap(), "www.google.com");
        assert_eq!(end3, msg.len() + 2);

        // указатель вне сообщения → None (:1778)
        let far = [0xC0, 0xFF];
        let mut name4 = Vec::new();
        assert!(dns_extract_name(&far, 0, &mut name4).is_none());

        // одинокий 0xC0 (a+1 >= e) → None (:1769)
        let lone = [0xC0];
        let mut name5 = Vec::new();
        assert!(dns_extract_name(&lone, 0, &mut name5).is_none());

        // pos == len → None (граница: паритет-эквивалент NULL)
        let mut name6 = Vec::new();
        assert!(dns_extract_name(&msg, msg.len(), &mut name6).is_none());

        // смешанный ptr+real: метка с 0xC0-битом после реальной → None
        // (:1787)
        let mixed = [3, b'w', b'w', b'w', 0xC2, b'a', b'b'];
        let mut name7 = Vec::new();
        assert!(dns_extract_name(&mixed, 0, &mut name7).is_none());

        // метка заявляет больше, чем осталось в сообщении → None (:1787)
        let short_label = [63];
        let mut name8 = Vec::new();
        assert!(dns_extract_name(&short_label, 0, &mut name8).is_none());

        // пустое имя (корневая метка) → успех, пустой вектор, end = 1
        let root = [0x00, 0xAB];
        let mut name9 = Vec::new();
        let end9 = dns_extract_name(&root, 0, &mut name9).unwrap();
        assert!(name9.is_empty());
        assert_eq!(end9, 1);

        // ёмкость (гейт :1787 консервативен: `>=`): 3 метки по 63 —
        // влезает (191 = 3*63 + 2 точки); 4-я метка → None
        let mk = |n: usize| {
            let mut v = Vec::new();
            for _ in 0..n {
                v.push(63);
                v.extend(std::iter::repeat_n(b'a', 63));
            }
            v.push(0);
            v
        };
        let mut name10 = Vec::new();
        assert!(dns_extract_name(&mk(4), 0, &mut name10).is_none());
        let big3 = mk(3);
        let mut name11 = Vec::new();
        let end11 = dns_extract_name(&big3, 0, &mut name11).unwrap();
        assert_eq!(name11.len(), 191);
        assert_eq!(end11, big3.len()); // корень на big3.len()-1; p+1
    }

    #[test]
    fn dns_skip_name_parity() {
        // корневая метка — конец (:1808-1812); паритет пропускает
        // ровно 1 байт (нулевую метку), остаток — за именем
        let mut cur: &[u8] = &[0, 0xAB];
        assert!(dns_skip_name(&mut cur));
        assert_eq!(cur, &[0xAB]);
        // указатель — конец (:1802-1806)
        let mut cur2: &[u8] = &[0xC0, 0x0C, 0xAB];
        assert!(dns_skip_name(&mut cur2));
        assert_eq!(cur2, &[0xAB]);
        // метка + корень
        let mut cur3: &[u8] = b"\x03www\x00rest";
        assert!(dns_skip_name(&mut cur3));
        assert_eq!(cur3, b"rest");
        // смешанное: метка, затем указатель (:1797-1798)
        let mut cur4: &[u8] = b"\x03www\xc0\x0c";
        assert!(dns_skip_name(&mut cur4));
        assert!(cur4.is_empty());
        // len < 2 → false (:1801)
        let mut cur5: &[u8] = &[0xC0];
        assert!(!dns_skip_name(&mut cur5));
        // метка переполняет len → false (:1814)
        let mut cur6: &[u8] = &[0x3F, b'a'];
        assert!(!dns_skip_name(&mut cur6));
    }

    #[test]
    fn feed_dns_response_parity() {
        let q = dns_question(&["www", "google", "com"], 1);
        let a_rec = dns_answer_ptr(1, &[1, 2, 3, 4]);
        let msg = dns_msg(1, 1, &q, &a_rec);

        // A-запись → кэш; паритет :1881 (hostname_is_ip = false) +
        // инъекция часов (now = 100)
        let mut cache = IpCache::new();
        assert!(feed_dns_response(&mut cache, true, 100, &msg));
        assert_eq!(
            ipcache_get_hostname(&cache, IpAddrView::V4([1, 2, 3, 4]), true),
            Some(("www.google.com", false))
        );
        let item = cache.find(IpAddrView::V4([1, 2, 3, 4]), None).unwrap();
        assert!(!item.hostname_is_ip);
        assert_eq!(item.last, 100);

        // AAAA-запись → кэш (:1883-1888)
        let aaaa = dns_answer_ptr(28, &[0xAA; 16]);
        let msg6 = dns_msg(1, 1, &q, &aaaa);
        let mut cache6 = IpCache::new();
        assert!(feed_dns_response(&mut cache6, true, 100, &msg6));
        assert_eq!(
            ipcache_get_hostname(&cache6, IpAddrView::V6([0xAA; 16]), true),
            Some(("www.google.com", false))
        );

        // cache_hostname=false → no-op с успехом (:1823)
        let mut cache_off = IpCache::new();
        assert!(feed_dns_response(&mut cache_off, false, 100, &msg));
        assert!(cache_off.is_empty());

        // QR=0 → false (:1833)
        let mut noqr = msg.clone();
        noqr[2] = 0x01;
        assert!(!feed_dns_response(&mut cache, true, 100, &noqr));

        // len < 12 → false (:1833)
        assert!(!feed_dns_response(&mut cache, true, 100, &msg[..11]));

        // qcount=0 → false (:1835)
        let mut q0 = msg.clone();
        q0[4] = 0;
        q0[5] = 0;
        assert!(!feed_dns_response(&mut cache, true, 100, &q0));

        // acount=0 → false (:1838-1842)
        let mut a0 = msg.clone();
        a0[6] = 0;
        a0[7] = 0;
        assert!(!feed_dns_response(&mut cache, true, 100, &a0));

        // тип запроса MX (15) — не A/AAAA → false (:1853-1857)
        let q_mx = dns_question(&["www", "google", "com"], 15);
        let msg_mx = dns_msg(1, 1, &q_mx, &a_rec);
        assert!(!feed_dns_response(&mut cache, true, 100, &msg_mx));

        // QCLASS != IN → false (:1850)
        let mut q_cls = q.clone();
        let qlen = q.len();
        q_cls[qlen - 1] = 0x03; // низший байт класса
        let msg_cls = dns_msg(1, 1, &q_cls, &a_rec);
        assert!(!feed_dns_response(&mut cache, true, 100, &msg_cls));

        // мульти-запрос с именами → false (:1846)
        let q2 = dns_question(&["example", "com"], 1);
        let mut qs = q.clone();
        qs.extend_from_slice(&q2);
        let msg_mq = dns_msg(2, 1, &qs, &a_rec);
        assert!(!feed_dns_response(&mut cache, true, 100, &msg_mq));

        // корневой вопрос (пустое имя) → после цикла :1865 false
        let q_root = [0x00, 0x00, 0x01, 0x00, 0x01]; // корень + тип 1 + класс 1
        let msg_root = dns_msg(1, 1, &q_root, &a_rec);
        assert!(!feed_dns_response(&mut cache, true, 100, &msg_root));

        // имя вопроса через указатель вне сообщения → false (:1778 через
        // :1848)
        let q_far = [0xC0, 0xFF, 0x00, 0x01, 0x00, 0x01];
        let msg_far = dns_msg(1, 1, &q_far, &a_rec);
        assert!(!feed_dns_response(&mut cache, true, 100, &msg_far));

        // ответ: класс != IN → запись пропущена, true (:1872)
        let mut a_cls2 = dns_answer_ptr(1, &[9, 9, 9, 9]);
        a_cls2[5] = 0x02; // CLASS != IN
        let msg_ans_cls = dns_msg(1, 1, &q, &a_cls2);
        let mut cache2 = IpCache::new();
        assert!(feed_dns_response(&mut cache2, true, 100, &msg_ans_cls));
        assert!(cache2.is_empty());

        // ответ: тип TXT (16), IN → пропуск по умолчанию, true
        // (:1889-1890)
        let a_txt = dns_answer_ptr(16, &[1, 2, 3, 4]);
        let msg_txt = dns_msg(1, 1, &q, &a_txt);
        let mut cache3 = IpCache::new();
        assert!(feed_dns_response(&mut cache3, true, 100, &msg_txt));
        assert!(cache3.is_empty());

        // A с dlen != 4 → пропуск (:1878)
        let a_bad_dlen = dns_answer_ptr(1, &[1, 2, 3]);
        let msg_bad = dns_msg(1, 1, &q, &a_bad_dlen);
        let mut cache4 = IpCache::new();
        assert!(feed_dns_response(&mut cache4, true, 100, &msg_bad));
        assert!(cache4.is_empty());

        // AAAA с dlen != 16 → пропуск (:1884)
        let a_bad6 = dns_answer_ptr(28, &[0xAA; 4]);
        let msg_bad6 = dns_msg(1, 1, &q, &a_bad6);
        let mut cache5 = IpCache::new();
        assert!(feed_dns_response(&mut cache5, true, 100, &msg_bad6));
        assert!(cache5.is_empty());

        // усечённый фикс-заголовок ответа → false (:1869)
        let msg_trunc = dns_msg(1, 1, &q, &[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert!(!feed_dns_response(&mut cache, true, 100, &msg_trunc));

        // dlen превышает остаток → false (:1871)
        let mut a_big = dns_answer_ptr(1, &[1, 2, 3, 4]);
        a_big[11] = 0x40; // RDLENGTH = 64 > остаток
        let msg_big = dns_msg(1, 1, &q, &a_big);
        assert!(!feed_dns_response(&mut cache, true, 100, &msg_big));

        // имя ответа РЕАЛЬНЫМИ метками (не указатель)
        let mut ans_real = Vec::new();
        for label in ["www", "google", "com"] {
            ans_real.push(label.len() as u8);
            ans_real.extend_from_slice(label.as_bytes());
        }
        ans_real.push(0); // корень
        ans_real.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        ans_real.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        ans_real.extend_from_slice(&300u32.to_be_bytes()); // TTL
        ans_real.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        ans_real.extend_from_slice(&[5, 6, 7, 8]);
        let msg_real = dns_msg(1, 1, &q, &ans_real);
        let mut cache7 = IpCache::new();
        assert!(feed_dns_response(&mut cache7, true, 100, &msg_real));
        assert_eq!(
            ipcache_get_hostname(&cache7, IpAddrView::V4([5, 6, 7, 8]), true),
            Some(("www.google.com", false))
        );

        // два ответа (A + AAAA) — учёт смещений :1893
        let two = [a_rec.as_slice(), aaaa.as_slice()].concat();
        let msg_two = dns_msg(1, 2, &q, &two);
        let mut cache8 = IpCache::new();
        assert!(feed_dns_response(&mut cache8, true, 100, &msg_two));
        assert_eq!(
            ipcache_get_hostname(&cache8, IpAddrView::V4([1, 2, 3, 4]), true),
            Some(("www.google.com", false))
        );
        assert_eq!(
            ipcache_get_hostname(&cache8, IpAddrView::V6([0xAA; 16]), true),
            Some(("www.google.com", false))
        );
    }

    // -- UDP-1(d): process_udp_fail + UDP-лэйн оркестрация -------------

    use crate::quic::tests::{build_initial, varint_encode};

    /// QUIC-фикстуры билдера: версия 1 (драфт 34), dcid/scid по 8
    /// байт, токен 50 байт — ПADDING до гейта `is_quic_initial`
    /// (protocol.rs:1219: пакет >= 128 байт): заголовок 80 байт,
    /// минимум открытого текста 48 байт.
    const QUIC_VER: u32 = 1;
    const QUIC_DCID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    const QUIC_SCID: [u8; 8] = [9, 10, 11, 12, 13, 14, 15, 16];
    const QUIC_TOKEN: [u8; 50] = [0x55; 50];

    /// Зашифрованный QUIC Initial (алгоритм эталона — `build_initial`;
    /// pkn=0, pkn_len=4).
    fn quic_initial(plaintext: &[u8]) -> Vec<u8> {
        build_initial(
            QUIC_VER,
            &QUIC_DCID,
            &QUIC_SCID,
            &QUIC_TOKEN,
            plaintext,
            0,
            4,
        )
    }

    /// IPv4/UDP-пакет с произвольным пейлоадом (20+8+n).
    fn v4_udp_payload(
        sport: u16,
        dport: u16,
        src: [u8; 4],
        dst: [u8; 4],
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 28 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64; // ttl
        p[9] = 17; // IPPROTO_UDP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    /// TLS ClientHello BODY (БЕЗ TLS-заголовка записи — CRYPTO-фрейм
    /// несёт handshake-сообщение) с SNI-расширением (зеркало
    /// protocol.rs tests::tls_ch_with_sni минус record header).
    fn tls_ch_body_sni(host: &[u8]) -> Vec<u8> {
        let name_list_len = (3 + host.len()) as u16;
        let mut value = Vec::new();
        value.extend_from_slice(&name_list_len.to_be_bytes());
        value.push(0x00); // server name type: host_name
        value.extend_from_slice(&(host.len() as u16).to_be_bytes());
        value.extend_from_slice(host);
        let mut ext = vec![0x00, 0x00]; // extension type: SNI
        ext.extend_from_slice(&(value.len() as u16).to_be_bytes());
        ext.extend_from_slice(&value);
        let mut hs = vec![0x01]; // handshake type: ClientHello
        hs.extend_from_slice(&[0x00, 0x00, 0x00]); // len24 placeholder
        hs.extend_from_slice(&[0x03, 0x03]); // version
        hs.extend_from_slice(&[0xAA; 32]); // random
        hs.push(0x00); // sid_len = 0
        hs.extend_from_slice(&2u16.to_be_bytes()); // cipher suites length
        hs.extend_from_slice(&[0xC0, 0x2F]); // one suite
        hs.push(0x01); // compression methods length
        hs.push(0x00); // null compression
        hs.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        let hs_len = hs.len() - 4;
        hs[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
        hs
    }

    /// CRYPTO-фрейм: `[6][offset varint][len varint][данные]`.
    fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
        let mut f = vec![6];
        f.extend_from_slice(&varint_encode(offset));
        f.extend_from_slice(&varint_encode(data.len() as u64));
        f.extend_from_slice(data);
        f
    }

    /// Трек под гейты `process_udp_fail` (hostname + ah_check) с
    /// заданными счётчиками позиций.
    fn udp_fail_track(pcounter_client: u64, pcounter_server: u64) -> Track {
        let mut tr = Track::fresh();
        tr.hostname = Some("udp.example".to_owned());
        tr.hostname_ah_check = true;
        tr.positions.client.pcounter = pcounter_client;
        tr.positions.server.pcounter = pcounter_server;
        tr
    }

    /// Обвязка лэйн-вызова: стандартные параметры + дефраг-скретч
    /// (профиль разрешён вручную в `mk_ps` — пролог-фикстуры).
    fn run_udp_play<'a, 'p, 'x, S>(
        ps: PlayState<'a, 'p>,
        replay_piece_count: usize,
        dis: &Dissect<'_>,
        ipcache: &mut IpCache,
        cache_hostname: bool,
        defrag: &'x mut [u8],
        sink: &mut S,
    ) -> UdpPlayResult<'a, 'p, 'x>
    where
        S: RawSink + ?Sized,
    {
        udp_packet_play(
            ps,
            replay_piece_count,
            0,
            None,
            None,
            dis,
            &PlayParams::default(),
            ipcache,
            cache_hostname,
            100,
            defrag,
            sink,
        )
    }

    #[test]
    fn process_udp_fail_gates() {
        // parity :560-562: серверный режим / нет имени / ah_check
        // выключен / детект финализован / udp_out == 0 — все гейты
        // закрывают обработку.
        let dp = DesyncProfile::default(); // udp_out = 4 (дефолт)
        let lists = ProfileLists::default();
        let mut pool = HostFailPool::new();

        let mut tr = udp_fail_track(100, 100);
        assert!(
            process_udp_fail(true, &mut tr, &dp, None, &mut pool, &lists, now_t(), 0).is_none()
        );
        assert!(!tr.failure_detect_finalized);

        let mut tr = udp_fail_track(100, 100);
        tr.hostname = None;
        assert!(
            process_udp_fail(false, &mut tr, &dp, None, &mut pool, &lists, now_t(), 0).is_none()
        );

        let mut tr = udp_fail_track(100, 100);
        tr.hostname_ah_check = false;
        assert!(
            process_udp_fail(false, &mut tr, &dp, None, &mut pool, &lists, now_t(), 0).is_none()
        );

        let mut tr = udp_fail_track(100, 100);
        tr.failure_detect_finalized = true;
        assert!(
            process_udp_fail(false, &mut tr, &dp, None, &mut pool, &lists, now_t(), 0).is_none()
        );

        // udp_out = 0 → гейт закрыт даже при достигнутых порогах.
        let dp0 = DesyncProfile {
            hostlist_auto_udp_out: Some(0),
            ..Default::default()
        };
        let mut tr = udp_fail_track(100, 100);
        assert!(
            process_udp_fail(false, &mut tr, &dp0, None, &mut pool, &lists, now_t(), 0).is_none()
        );
        assert!(!tr.failure_detect_finalized);
    }

    #[test]
    fn process_udp_fail_success_branch() {
        // parity :568-574: server pcounter > udp_in → успех:
        // детект финализируется, счётчик сбрасывается.
        let dp = DesyncProfile::default(); // udp_in = 1, udp_out = 4
        let lists = ProfileLists::default();
        let mut pool = HostFailPool::new();
        // пре-сид: счётчик существует — сброс должен его убрать.
        pool.note_fail("udp.example", now_t(), 60, 3);
        assert!(pool.counter_of("udp.example").is_some());

        // tpos = None → fallback на трек-позиции (:566); server 2 > 1.
        let mut tr = udp_fail_track(0, 2);
        let out = process_udp_fail(false, &mut tr, &dp, None, &mut pool, &lists, now_t(), 0);
        assert!(out.is_none());
        assert!(tr.failure_detect_finalized);
        assert_eq!(pool.counter_of("udp.example"), None); // сброс (:574)
    }

    #[test]
    fn process_udp_fail_failure_branch() {
        // parity :576-586: client pcounter >= udp_out → провал:
        // детект финализируется, счётчик растёт.
        use crate::sources::ListRegistry;
        let dp = DesyncProfile::default(); // udp_out = 4
        // ПУСТОЙ include-список — «старая совместимость» (matched,
        // sources.rs:526) → Duplicate; для Add нужен список без хоста.
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["other.org".to_owned()]);
        let lists = ProfileLists {
            hl_include: std::slice::from_ref(&include),
            ..Default::default()
        };
        let mut pool = HostFailPool::new();

        // первый провал: порог 3 (дефолт) не достигнут → Counted.
        let mut tr = udp_fail_track(4, 0);
        let out = process_udp_fail(false, &mut tr, &dp, None, &mut pool, &lists, now_t(), 0);
        assert!(matches!(out, Some(AutoHostlistOutcome::Counted { .. })));
        assert!(tr.failure_detect_finalized);

        // пред-сид до порога → третий провал даёт Add (хост не в
        // списке).
        let mut pool2 = HostFailPool::new();
        pool2.note_fail("udp.example", now_t(), 60, 3);
        pool2.note_fail("udp.example", now_t(), 60, 3);
        let mut tr2 = udp_fail_track(4, 0);
        let out2 = process_udp_fail(false, &mut tr2, &dp, None, &mut pool2, &lists, now_t(), 0);
        assert!(matches!(out2, Some(AutoHostlistOutcome::Add { .. })));
        // счётчик удалён на пороге (parity :511).
        assert_eq!(pool2.counter_of("udp.example"), None);
    }

    #[test]
    fn process_udp_fail_neither_branch() {
        // parity :568/:576: ни один порог не достигнут → детект
        // остаётся открытым.
        let dp = DesyncProfile::default();
        let lists = ProfileLists::default();
        let mut pool = HostFailPool::new();
        let mut tr = udp_fail_track(3, 1); // 1 > 1 нет; 3 >= 4 нет
        let out = process_udp_fail(false, &mut tr, &dp, None, &mut pool, &lists, now_t(), 0);
        assert!(out.is_none());
        assert!(!tr.failure_detect_finalized);
        assert_eq!(pool.counter_of("udp.example"), None);
    }

    #[test]
    fn process_udp_fail_tpos_explicit() {
        // parity :566: явный tpos приоритетнее трек-позиций.
        let dp = DesyncProfile::default();
        let lists = ProfileLists::default();
        let mut pool = HostFailPool::new();
        // трек: счётчики нулевые; явный tpos: client 5 >= 4 → провал.
        let tpos = Positions {
            client: Position {
                pcounter: 5,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut tr = udp_fail_track(0, 0);
        let out = process_udp_fail(
            false,
            &mut tr,
            &dp,
            Some(&tpos),
            &mut pool,
            &lists,
            now_t(),
            0,
        );
        assert!(matches!(out, Some(AutoHostlistOutcome::Counted { .. })));
        assert!(tr.failure_detect_finalized);
    }

    #[test]
    fn process_udp_fail_signed_compare() {
        // parity :568/:576: C-приведение `uint64_t > int` — знаковое
        // расширение: udp_in = -1 → u64::MAX → ветка успеха
        // недостижима; ветка провала (>=) работает.
        let dp = DesyncProfile {
            hostlist_auto_udp_in: Some(-1),
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let mut pool = HostFailPool::new();
        let mut tr = udp_fail_track(0, u64::MAX / 2);
        // успех недостижим (server > u64::MAX — лоно); провал:
        // client 0 >= 4 — нет → обе ветки закрыты.
        let out = process_udp_fail(false, &mut tr, &dp, None, &mut pool, &lists, now_t(), 0);
        assert!(out.is_none());
        assert!(!tr.failure_detect_finalized);
        // client 4 >= 4 → провал срабатывает.
        let mut tr2 = udp_fail_track(4, u64::MAX / 2);
        let out2 = process_udp_fail(false, &mut tr2, &dp, None, &mut pool, &lists, now_t(), 0);
        assert!(matches!(out2, Some(AutoHostlistOutcome::Counted { .. })));
    }

    #[test]
    fn udp_play_empty_payload_skips_block() {
        // parity :1916: пустой пейлоад → весь блок QUIC/DNS пропускается.
        let dp = DesyncProfile::default();
        let pkt = v4_udp_pkt(1111, 443, C_SRC, C_DST);
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        let res = run_udp_play(ps, 0, &dis, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(!res.reasm_replay);
        match res.continuation {
            UdpContinuation::Rediscover { ps, decrypt } => {
                assert!(decrypt.is_none());
                assert_eq!(ps.l7payload, L7Payload::Unknown);
            }
            UdpContinuation::Drop => panic!("empty payload must not drop"),
        }
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn udp_play_quic_no_track_extracts_hello() {
        // parity :1998-2004: трека нет → reasm-гейты закрыты →
        // извлечение хеллоу: срез дефрага + хост из SNI.
        let dp = DesyncProfile::default();
        let ch = tls_ch_body_sni(b"www.example.com");
        let plaintext = crypto_frame(0, &ch);
        let pkt = v4_udp_payload(1111, 443, C_SRC, C_DST, &quic_initial(&plaintext));
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        let res = run_udp_play(ps, 0, &dis, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(!res.reasm_replay);
        match res.continuation {
            UdpContinuation::Rediscover { ps, decrypt } => {
                // срез = тело хеллоу (паритет :2001-2002).
                assert_eq!(decrypt, Some(ch.as_slice()));
                assert_eq!(ps.host, "www.example.com");
                assert_eq!(ps.l7payload, L7Payload::QuicInitial);
                assert_eq!(ps.l7proto, L7Proto::Quic);
            }
            UdpContinuation::Drop => panic!("trackless QUIC must not drop"),
        }
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn udp_play_quic_track_partial_ch_delays() {
        // parity :2006-2026: частичное покрытие фрагментов + трек →
        // сессия реасма + очередь + RAW DROP (без триггера).
        let dp = DesyncProfile::default();
        let ch = tls_ch_body_sni(b"www.example.com");
        // фрагмент со смещением 8 → покрытие НЕ с нуля → bFull=false.
        let plaintext = crypto_frame(8, &ch[8..]);
        let pkt = v4_udp_payload(1111, 443, C_SRC, C_DST, &quic_initial(&plaintext));
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let mut track = Track::fresh();
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let res = run_udp_play(ps, 0, &dis, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(!res.reasm_replay);
        assert!(matches!(res.continuation, UdpContinuation::Drop));
        // сессия запущена (:2011-2016) + пакет в очереди (:2017).
        assert!(!track.reasm_client.is_empty());
        assert_eq!(track.delayed.count(), 1);
        // RAW DROP — ничего не инжектировано (дренаж — уровень
        // пайплайна, решение 5).
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn udp_play_quic_track_full_ch_two_packets_drains() {
        // parity :1958-1995 + решение 5: два пакета — первый (частичный
        // CH) запускает сессию, второй (полное покрытие, bReqFull)
        // ставит очередь и триггерит дренаж (reasm_replay = true).
        let dp = DesyncProfile::default();
        let ch = tls_ch_body_sni(b"www.example.com");
        let split = 40;
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let mut track = Track::fresh();

        // пакет 1: CRYPTO-фрагмент [0..split) — partial CH.
        let pkt1 = v4_udp_payload(
            1111,
            443,
            C_SRC,
            C_DST,
            &quic_initial(&crypto_frame(0, &ch[..split])),
        );
        let dis1 = Dissect::parse(&pkt1, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let res1 = run_udp_play(ps, 0, &dis1, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(matches!(res1.continuation, UdpContinuation::Drop));
        assert!(!res1.reasm_replay); // partial — сессия продолжается
        assert_eq!(track.delayed.count(), 1);
        let present_after_1 = track.reasm_client.size_present();

        // пакет 2: CRYPTO-фрагмент [split..len) — полное покрытие.
        let pkt2 = v4_udp_payload(
            1111,
            443,
            C_SRC,
            C_DST,
            &quic_initial(&crypto_frame(split as u64, &ch[split..])),
        );
        let dis2 = Dissect::parse(&pkt2, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let res2 = run_udp_play(ps, 0, &dis2, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(matches!(res2.continuation, UdpContinuation::Drop));
        assert!(res2.reasm_replay); // bReqFull → триггер дренажа
        assert_eq!(track.delayed.count(), 2);
        // фид (:1944) расширил сессию вторым фрагментом.
        assert!(track.reasm_client.size_present() > present_after_1);
        // RAW DROP — дренаж (replay_queue + fin) делает пайплайн.
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn udp_play_quic_replay_extracts_from_session() {
        // дивергенция 1 (replay): `ps.ctrack` в эталоне NULL →
        // reasm-гейты (:1969) и фид (:1940) закрыты; clean — из
        // сессии (:1927-1931); извлечение хеллоу (:1998-2004)
        // достижимо.
        let dp = DesyncProfile::default();
        let ch = tls_ch_body_sni(b"www.example.com");
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let mut track = Track::fresh();
        // сессия с полным хеллоу (предыдущая реальная сборка).
        assert!(reasm_client_start(
            &mut track,
            L3PROTO_UDP,
            L7Payload::QuicInitial,
            UDP_MAX_REASM,
            UDP_MAX_REASM,
            &crypto_frame(0, &ch),
        ));

        let pkt = v4_udp_payload(
            1111,
            443,
            C_SRC,
            C_DST,
            &quic_initial(&crypto_frame(0, &ch)),
        );
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let res = run_udp_play(ps, 1, &dis, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(!res.reasm_replay);
        match res.continuation {
            UdpContinuation::Rediscover { ps, decrypt } => {
                assert_eq!(decrypt, Some(ch.as_slice()));
                assert_eq!(ps.host, "www.example.com");
            }
            UdpContinuation::Drop => panic!("replay must not drop"),
        }
        // сессия НЕ тронута (реплей не фидит).
        assert_eq!(track.delayed.count(), 0);
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn udp_play_quic_decrypt_failure_cancels() {
        // parity :2037-2041: дешифровка провалилась →
        // quic_reasm_cancel (сессия чиста, очередь слита).
        let dp = DesyncProfile::default();
        let ch = tls_ch_body_sni(b"www.example.com");
        let mut pkt = v4_udp_payload(
            1111,
            443,
            C_SRC,
            C_DST,
            &quic_initial(&crypto_frame(0, &ch)),
        );
        // порча шифротекста: заголовок 80 + pn 4 = офсет 84.
        pkt[84] ^= 0xFF;
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let mut track = Track::fresh();
        // предыдущее состояние: сессия + отложенный пакет.
        assert!(reasm_client_start(
            &mut track,
            L3PROTO_UDP,
            L7Payload::QuicInitial,
            UDP_MAX_REASM,
            UDP_MAX_REASM,
            &crypto_frame(0, &ch),
        ));
        assert!(track.delayed.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &pkt,
            0,
            None,
            false,
        )));

        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let res = run_udp_play(ps, 0, &dis, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(!res.reasm_replay);
        assert!(matches!(
            res.continuation,
            UdpContinuation::Rediscover { .. }
        ));
        // cancel: сессия чиста, очередь слита в sink.
        assert!(track.reasm_client.is_empty());
        assert!(track.delayed.is_empty());
        assert_eq!(sink.sent.len(), 1);
    }

    #[test]
    fn udp_play_quic_has_space_gate() {
        // parity :1942/:1950: сессия почти заполнена → ReasmHasSpace
        // проваливается → ранний выход на метку (без фида).
        let dp = DesyncProfile::default();
        let ch = tls_ch_body_sni(b"www.example.com");
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let mut track = Track::fresh();
        // сессия: занят 16384 - 10 байт.
        let big = vec![0xAAu8; UDP_MAX_REASM - 10];
        assert!(reasm_client_start(
            &mut track,
            L3PROTO_UDP,
            L7Payload::QuicInitial,
            UDP_MAX_REASM,
            UDP_MAX_REASM,
            &big,
        ));
        assert_eq!(track.reasm_client.size_present(), UDP_MAX_REASM - 10);

        let pkt = v4_udp_payload(
            1111,
            443,
            C_SRC,
            C_DST,
            &quic_initial(&crypto_frame(0, &ch)),
        );
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let res = run_udp_play(ps, 0, &dis, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(!res.reasm_replay);
        assert!(matches!(
            res.continuation,
            UdpContinuation::Rediscover { .. }
        ));
        // сессия НЕ тронута (ранний выход до дефрага).
        assert_eq!(track.reasm_client.size_present(), UDP_MAX_REASM - 10);
        assert!(track.delayed.is_empty());
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn udp_play_reverse_skips_quic_block() {
        // parity :1920:QUIC-блок — только FORWARD; обратное
        // направление: проба срабатывает, оркестрация пропускается.
        let dp = DesyncProfile::default();
        let ch = tls_ch_body_sni(b"www.example.com");
        let pkt = v4_udp_payload(
            443,
            1111,
            C_DST,
            C_SRC,
            &quic_initial(&crypto_frame(0, &ch)),
        );
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let mut track = Track::fresh();
        let ps = mk_ps(true, &dp, Some(&mut track), L7Payload::Unknown);
        let res = run_udp_play(ps, 0, &dis, &mut ipcache, false, &mut defrag, &mut sink);
        assert!(!res.reasm_replay);
        match res.continuation {
            UdpContinuation::Rediscover { ps, decrypt } => {
                assert!(decrypt.is_none());
                // проба (:1918) срабатывает независимо от направления.
                assert_eq!(ps.l7payload, L7Payload::QuicInitial);
            }
            UdpContinuation::Drop => panic!("reverse must not drop"),
        }
        // сессия не создавалась, очередь пуста.
        assert!(track.reasm_client.is_empty());
        assert!(track.delayed.is_empty());
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn udp_play_dns_feed() {
        // parity :2045-2046: DNS-ответ → фид в ipcache (БЕЗ гейта
        // направления; полный пейлоад пакета).
        let dp = DesyncProfile::default();
        let q = dns_question(&["www", "example", "com"], 1);
        let a_rec = dns_answer_ptr(1, &[93, 184, 216, 34]);
        let msg = dns_msg(1, 1, &q, &a_rec);
        let pkt = v4_udp_payload(1111, 443, C_SRC, C_DST, &msg);
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut defrag = [0u8; UDP_MAX_REASM];
        let mut sink = MockSink::default();
        let ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        let res = run_udp_play(ps, 0, &dis, &mut ipcache, true, &mut defrag, &mut sink);
        assert!(matches!(
            res.continuation,
            UdpContinuation::Rediscover { .. }
        ));
        // проба классифицировала ответ...
        match res.continuation {
            UdpContinuation::Rediscover { ps, .. } => {
                assert_eq!(ps.l7payload, L7Payload::DnsResponse);
                assert_eq!(ps.l7proto, L7Proto::Dns);
            }
            UdpContinuation::Drop => panic!("DNS must not drop"),
        }
        // ...и фид наполнил кэш (A-запись → имя по RDATA-адресу).
        assert_eq!(
            ipcache_get_hostname(&ipcache, IpAddrView::V4([93, 184, 216, 34]), true),
            Some(("www.example.com", false))
        );
    }

    // -- play prolog (10e-единца 4b-ii-b) ------------------------------

    /// IPv4/TCP packet with explicit flags and payload.
    fn v4_tcp_pkt2(
        sport: u16,
        dport: u16,
        src: [u8; 4],
        dst: [u8; 4],
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut p = vec![0u8; 40 + payload.len()];
        p[0] = 0x45; // version 4, ihl 5
        let total = (40 + payload.len()) as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[8] = 64; // ttl
        p[9] = 6; // IPPROTO_TCP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 5 << 4; // data offset
        p[33] = flags;
        p[40..].copy_from_slice(payload);
        p
    }

    const TH_SYN: u8 = 0x02;
    const TH_ACK: u8 = 0x10;
    const TH_PSH: u8 = 0x08;

    /// Client/server endpoints shared by the prolog tests.
    const C_SRC: [u8; 4] = [10, 0, 0, 1];
    const C_DST: [u8; 4] = [10, 0, 0, 2];

    fn prolog_params() -> PrologParams {
        PrologParams {
            cache_hostname: true,
            now_boot: 100,
            ..Default::default()
        }
    }

    #[test]
    fn play_prolog_invalid_family_bails() {
        // parity :1290: no family (parse failure) → the prolog fails.
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let pkt = vec![0xFFu8; 40];
        let dis = Dissect::parse(&pkt, false);
        assert!(
            play_prolog(
                &mut pool,
                &entries,
                &mut cache,
                &prolog_params(),
                &dis,
                None,
                false,
                None,
                None,
                0
            )
            .is_none()
        );
    }

    #[test]
    fn play_prolog_real_mode_syn() {
        // Forward SYN: feed creates the track, direction forward,
        // default profile resolves, verdict PASS, dp cache written.
        let dp0 = DesyncProfile {
            n: 7,
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp0,
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert_eq!(ps.verdict, VERDICT_PASS); // parity :1287
        assert!(!ps.b_reverse);
        assert!(!ps.b_reverse_fixed);
        assert_eq!(ps.sdip, Some(v4(C_DST)));
        assert_eq!(ps.sdport, 443);
        assert_eq!(ps.l7payload, L7Payload::Empty); // SYN: no payload
        // parity :1349 + conntrack.c:115: свежий трек = L7_UNKNOWN.
        assert_eq!(ps.l7proto, L7Proto::Unknown);
        assert_eq!(ps.dp.n, 7);
        assert!(ps.tpos.is_some()); // parity :1393 fallback
        assert_eq!(ps.tpos.unwrap().t_last, 100);
        assert!(ps.host.is_empty());
        // track state written through the slot.
        {
            let tr = ps.track.as_ref().unwrap();
            assert_eq!(tr.dp_index, Some(0)); // parity :1372-1373
            assert_eq!(tr.incoming_ttl, 0); // forward → get_ttl, cache empty
        }
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn play_prolog_reverse_data_ttl_flow() {
        // SYN (forward) then a reverse data packet: feed hits the
        // swapped key → bReverse → bReverseFixed → incoming_ttl from
        // ttl46 + update_ttl into the cache keyed by ifin.
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let syn = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis_syn = Dissect::parse(&syn, false);
        play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis_syn,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        // reverse data packet (server→client).
        let data = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_ACK | TH_PSH, b"reply");
        let dis = Dissect::parse(&data, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert!(ps.b_reverse);
        assert!(ps.b_reverse_fixed); // true ^ false (server)
        assert_eq!(ps.sdip, Some(v4(C_DST))); // reverse target = packet src (server)
        assert_eq!(ps.sdport, 443); // sport of the reverse packet
        assert_eq!(ps.l7payload, L7Payload::Unknown); // payload present
        {
            let tr = ps.track.as_ref().unwrap();
            assert_eq!(tr.incoming_ttl, 64); // parity :1384
        }
        // update_ttl pushed the TTL under the ifin key.
        assert_eq!(cache.find(v4(C_DST), Some("eth0")).unwrap().ttl, 64);
    }

    #[test]
    fn play_prolog_replay_forward_uses_track_cache() {
        // Real-mode forward data first (fills the dp cache), then the
        // SAME packet in replay mode: double search hits forward, the
        // cached profile/l7proto are reused, host stays empty.
        let dp0 = DesyncProfile {
            n: 7,
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp0,
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let syn = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis_syn = Dissect::parse(&syn, false);
        play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis_syn,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        let data = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, b"req");
        let dis = Dissect::parse(&data, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis,
            None,
            true, // replay
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert!(!ps.b_reverse);
        assert!(!ps.b_reverse_fixed);
        assert_eq!(ps.dp.n, 7); // cache hit (parity :1320-1322)
        // parity :1319 + conntrack.c:115: трек создан feed-ем (свежий
        // = L7_UNKNOWN), зондов не было → значение трека скопировано.
        assert_eq!(ps.l7proto, L7Proto::Unknown);
        assert!(ps.host.is_empty());
    }

    #[test]
    fn play_prolog_replay_reverse_bails() {
        // parity :1310-1311: a reverse hit never replays.
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        // anchor a track via a forward SYN.
        let syn = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis_syn = Dissect::parse(&syn, false);
        play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis_syn,
            None,
            false,
            None,
            None,
            0,
        )
        .unwrap();
        // replay a REVERSE packet → double search hits the swapped key.
        let data = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_ACK, b"x");
        let dis = Dissect::parse(&data, false);
        assert!(
            play_prolog(
                &mut pool,
                &entries,
                &mut cache,
                &prolog_params(),
                &dis,
                None,
                true,
                None,
                None,
                0
            )
            .is_none()
        );
    }

    #[test]
    fn play_prolog_ctrack_disable_direction_guess() {
        // parity :1342: no track → direction guessed by interface
        // names (ifin set, ifout empty → reverse).
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let params = PrologParams {
            ctrack_disable: true,
            ..prolog_params()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &params,
            &dis,
            None,
            false,
            Some("eth0"),
            None,
            0,
        )
        .unwrap();
        assert!(ps.b_reverse);
        assert!(ps.b_reverse_fixed);
        assert!(ps.track.is_none());
        assert!(ps.tpos.is_none()); // no track, no caller tpos
        assert_eq!(pool.len(), 0); // feed never ran
        // no interfaces at all → forward.
        let pkt2 = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis2 = Dissect::parse(&pkt2, false);
        let ps2 = play_prolog(
            &mut pool, &entries, &mut cache, &params, &dis2, None, false, None, None, 0,
        )
        .unwrap();
        assert!(!ps2.b_reverse);
        assert!(!ps2.b_reverse_fixed);
    }

    #[test]
    fn play_prolog_server_mode_ttl() {
        // server=true: bReverseFixed flips for forward packets; the
        // ttl46 capture still runs, but update_ttl no-ops in server
        // mode (parity :839-840).
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let params = PrologParams {
            server: true,
            ..prolog_params()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &params,
            &dis,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert!(!ps.b_reverse);
        assert!(ps.b_reverse_fixed); // false ^ true
        {
            let tr = ps.track.as_ref().unwrap();
            assert_eq!(tr.incoming_ttl, 64); // parity :1384 (not server-gated)
        }
        assert_eq!(cache.len(), 0); // update_ttl no-op in server mode
    }

    #[test]
    fn play_prolog_ipcache_hostname_pull() {
        // parity :1360-1369: forward direction, track without a
        // hostname → pull from the IP cache (target = dst) into both
        // the play state and the track. The SYN prolog does the pull;
        // the follow-up data packet must NOT re-pull (the track
        // already carries the hostname).
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        ipcache_put_hostname(&mut cache, v4(C_DST), "cached.example", false, true, 50);
        // SYN prolog: forward, no track hostname → pull.
        let syn = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis_syn = Dissect::parse(&syn, false);
        let ps_syn = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis_syn,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert_eq!(ps_syn.host, "cached.example");
        {
            let tr = ps_syn.track.as_ref().unwrap();
            assert_eq!(tr.hostname.as_deref(), Some("cached.example"));
            assert!(!tr.hostname_is_ip);
        }
        // data prolog: the track has the hostname → no re-pull, host
        // stays empty (parity: the buffer is filled only on pull).
        let data = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, b"req");
        let dis = Dissect::parse(&data, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert!(ps.host.is_empty());
        assert_eq!(
            ps.track.as_ref().unwrap().hostname.as_deref(),
            Some("cached.example")
        );
    }

    #[test]
    fn pass_verdict_shield_windows_surface() {
        // Windows build: ct_new_postnat_fix always DROPs → the shield
        // is the identity (the Linux workaround is not transcribed).
        assert_eq!(ct_new_postnat_fix(), VERDICT_DROP);
        assert_eq!(pass_verdict(false, VERDICT_DROP), VERDICT_DROP);
        assert_eq!(pass_verdict(true, VERDICT_DROP), VERDICT_DROP);
        assert_eq!(pass_verdict(false, VERDICT_MODIFY), VERDICT_MODIFY);
        assert_eq!(pass_verdict(false, VERDICT_PASS), VERDICT_PASS);
        assert_eq!(pass_verdict(true, VERDICT_MASK), VERDICT_MASK);
    }

    // -- reasm/delayed orchestration primitives (10e-единца 4c(i)) --------

    use crate::checksum::{csum_partial, from64to16};
    use crate::packet_queue::RawPacket;

    /// Mock injection sink (parity `rawsend` capture).
    #[derive(Default)]
    struct MockSink {
        sent: Vec<(IpAddrView, u32, Option<String>, Vec<u8>)>,
        fail: bool,
    }

    impl RawSink for MockSink {
        fn rawsend(
            &mut self,
            dst: IpAddrView,
            fwmark: u32,
            ifout: Option<&str>,
            data: &[u8],
        ) -> bool {
            self.sent
                .push((dst, fwmark, ifout.map(str::to_owned), data.to_vec()));
            !self.fail
        }
    }

    fn now_t() -> SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000)
    }

    /// Minimal valid IPv4/UDP packet (20+8 bytes).
    fn v4_udp_pkt(sport: u16, dport: u16, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes()); // udp len
        p
    }

    /// A track inside the retransmission tracking (parity the
    /// `hostname_ah_check` gate + an in-window established client
    /// position; `is_retransmission` true: `uppos_prev - pos == 0`).
    fn retrans_track() -> Track {
        Track {
            hostname_ah_check: true,
            hostname: Some("bad.example".to_owned()),
            positions: Positions {
                state: ConnState::Established,
                client: Position {
                    seq0: 1000,
                    seq_last: 1000,
                    uppos_prev: 1000,
                    pos: 1000,
                    ..Default::default()
                },
                server: Position {
                    winsize: 8192,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Verification identity for the injected RST: pseudo-header
    /// (reversed addresses) + segment fold to all-ones.
    fn tcp_rst_validates(pkt: &[u8]) -> bool {
        let src: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst: [u8; 4] = pkt[16..20].try_into().unwrap();
        let mut acc: u64 = 0;
        for w in src.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        for w in dst.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        acc += 6 + 20;
        acc += csum_partial(&pkt[20..40]) as u64;
        from64to16(acc) == 0xFFFF
    }

    #[test]
    fn seq_within_parity_ranges() {
        // plain interval (helpers.c:309 first shape)
        assert!(seq_within(1050, 1000, 1100));
        assert!(seq_within(1000, 1000, 1100));
        assert!(seq_within(1100, 1000, 1100));
        assert!(!seq_within(1101, 1000, 1100));
        assert!(!seq_within(999, 1000, 1100));
        // wrapping interval (second shape: s2 < s1)
        assert!(seq_within(0xFFFF_FFF5, 0xFFFF_FFF0, 0x0000_0010));
        assert!(seq_within(0x0000_0005, 0xFFFF_FFF0, 0x0000_0010));
        assert!(!seq_within(0x8000_0000, 0xFFFF_FFF0, 0x0000_0010));
        // degenerate s1 == s2
        assert!(seq_within(5, 5, 5));
        assert!(!seq_within(6, 5, 5));
    }

    #[test]
    fn is_retransmission_bit31_parity() {
        let mk = |uppos_prev: u32| Position {
            pos: 1000,
            uppos_prev,
            ..Default::default()
        };
        // diff 0 -> bit31 clear -> retransmission
        assert!(is_retransmission(&mk(1000)));
        // diff < 2^31 -> clear
        assert!(is_retransmission(&mk(1000u32.wrapping_add(0x7FFF_FFFF))));
        // diff == 2^31 -> bit set -> NOT a retransmission
        assert!(!is_retransmission(&mk(1000u32.wrapping_add(0x8000_0000))));
        // backward seq -> wrapping diff has bit31 set
        assert!(!is_retransmission(&mk(999)));
    }

    #[test]
    fn ctrack_stop_retrans_counter_gate() {
        // parity desync.c:389-393: the STOP write happens ONLY while
        // the autohostlist check is active.
        let mut ctrack = Track::fresh();
        ctrack.req_retrans_counter = 5;
        ctrack_stop_retrans_counter(&mut ctrack);
        assert_eq!(ctrack.req_retrans_counter, 5); // gate closed
        ctrack.hostname_ah_check = true;
        ctrack_stop_retrans_counter(&mut ctrack);
        assert_eq!(ctrack.req_retrans_counter, RETRANS_COUNTER_STOP);
    }

    #[test]
    fn reverse_ip_tcp_swap_parity() {
        // v4: swap + checksum fix (parity darkmagic.c:634-649)
        let mut l3 = vec![0u8; 20];
        l3[0] = 0x45;
        l3[12..16].copy_from_slice(&[1, 2, 3, 4]);
        l3[16..20].copy_from_slice(&[5, 6, 7, 8]);
        reverse_ip(&mut l3);
        assert_eq!(&l3[12..16], &[5, 6, 7, 8]);
        assert_eq!(&l3[16..20], &[1, 2, 3, 4]);
        assert_eq!(csum_partial(&l3), 0xFFFF); // fixed checksum validates
        // v6: swap only (parity :643-648)
        let mut l3_6 = vec![0u8; 40];
        l3_6[8..24].copy_from_slice(&[9u8; 16]);
        l3_6[24..40].copy_from_slice(&[8u8; 16]);
        reverse_ip(&mut l3_6);
        assert_eq!(&l3_6[8..24], &[8u8; 16]);
        assert_eq!(&l3_6[24..40], &[9u8; 16]);
        // tcp: ports + seq/ack swap (parity :650-659)
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1111u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1111_2222u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&0x3333_4444u32.to_be_bytes());
        reverse_tcp(&mut tcp);
        assert_eq!(u16::from_be_bytes([tcp[0], tcp[1]]), 443);
        assert_eq!(u16::from_be_bytes([tcp[2], tcp[3]]), 1111);
        assert_eq!(
            u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
            0x3333_4444
        );
        assert_eq!(
            u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
            0x1111_2222
        );
    }

    #[test]
    fn reasm_start_size_gate() {
        let mut reasm = Reassemble::default();
        // parity :604: sz > szMax -> false, the session stays cleared
        assert!(!reasm_start(
            &mut reasm,
            100,
            100_000,
            TCP_MAX_REASM,
            b"data"
        ));
        assert!(reasm.is_empty());
        // fits -> true, the payload fed (parity :606-610)
        assert!(reasm_start(
            &mut reasm,
            100,
            10,
            TCP_MAX_REASM,
            b"0123456789"
        ));
        assert_eq!(reasm.size(), 10);
        assert_eq!(reasm.size_present(), 10);
        assert!(reasm.is_full());
        // a fresh start clears the previous session (parity :603);
        // the fed payload advances the session seq (reasm.rs parity)
        assert!(reasm_start(&mut reasm, 200, 4, TCP_MAX_REASM, b"abcd"));
        assert_eq!(reasm.seq(), 204);
        assert_eq!(reasm.bytes(), b"abcd");
    }

    #[test]
    fn reasm_client_start_window_gate() {
        let mut ctrack = Track::fresh();
        // parity :623: known server window (pcounter != 0) smaller
        // than the expected reasm size -> cancel BEFORE recording.
        ctrack.positions.server.pcounter = 1;
        ctrack.positions.server.winsize_calc = 100;
        assert!(!reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::TlsClientHello,
            200,
            TCP_MAX_REASM,
            b"x"
        ));
        assert_eq!(ctrack.reasm_client_payload, L7Payload::Unknown);
        // pcounter == 0 (window unknown) -> the gate is skipped.
        ctrack.positions.server.pcounter = 0;
        ctrack.positions.client.seq_last = 500;
        assert!(reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::TlsClientHello,
            200,
            TCP_MAX_REASM,
            b"x"
        ));
        assert_eq!(ctrack.reasm_client_payload, L7Payload::TlsClientHello);
        // parity :633 TCP seq choice — the fed byte advanced seq to
        // 501 (reasm.rs parity).
        assert_eq!(ctrack.reasm_client.seq(), 501);
    }

    #[test]
    fn reasm_client_feed_gap_clears_and_flushes() {
        let mut sink = MockSink::default();
        let mut ctrack = Track::fresh();
        ctrack.positions.client.seq_last = 100;
        // session: sz=100 @ seq=100, 50 bytes fed by the start — the
        // session advances to seq=150 / present=50.
        assert!(reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::HttpReq,
            100,
            TCP_MAX_REASM,
            &[0u8; 50]
        ));
        // something delayed — the failed feed must flush it (parity :648)
        assert!(ctrack.delayed.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            Some("eth1"),
            &[7u8; 4],
            0,
            None,
            false
        )));
        // parity :635-652: a forward jump opens a gap -> the session
        // FAILS -> clear + send_delayed.
        ctrack.positions.client.seq_last = 200; // dseq = 50 < REASM_MAX_NEG
        assert!(!reasm_client_feed(
            &mut ctrack,
            L3PROTO_TCP,
            b"data",
            &mut sink
        ));
        assert!(ctrack.reasm_client.is_empty());
        assert!(ctrack.delayed.is_empty());
        assert_eq!(sink.sent.len(), 1);
        // an EMPTY session feeds nothing (parity :637 emptiness gate)
        ctrack.positions.client.seq_last = 300;
        assert!(!reasm_client_feed(
            &mut ctrack,
            L3PROTO_TCP,
            b"data",
            &mut sink
        ));
        assert_eq!(sink.sent.len(), 1); // nothing new flushed
    }

    #[test]
    fn reasm_client_feed_in_order_advances() {
        let mut sink = MockSink::default();
        let mut ctrack = Track::fresh();
        ctrack.positions.client.seq_last = 100;
        assert!(reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::HttpReq,
            100,
            TCP_MAX_REASM,
            &[0u8; 50]
        ));
        // in-order continuation at the advanced session seq.
        ctrack.positions.client.seq_last = 150;
        assert!(reasm_client_feed(
            &mut ctrack,
            L3PROTO_TCP,
            &[1u8; 50],
            &mut sink
        ));
        assert_eq!(ctrack.reasm_client.size_present(), 100);
        assert!(ctrack.reasm_client.is_full());
        assert!(sink.sent.is_empty()); // no flush on success
    }

    #[test]
    fn reasm_client_stop_resets_and_flushes() {
        let mut sink = MockSink::default();
        let mut ctrack = Track::fresh();
        ctrack.positions.client.seq_last = 100;
        assert!(reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::TlsClientHello,
            10,
            TCP_MAX_REASM,
            b"0123456789"
        ));
        ctrack.delayed.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[3u8; 2],
            0,
            None,
            false,
        ));
        // parity :658-670: clear + payload reset + ALWAYS flush
        reasm_client_fin(&mut ctrack, &mut sink);
        assert!(ctrack.reasm_client.is_empty());
        assert_eq!(ctrack.reasm_client_payload, L7Payload::Unknown);
        assert!(ctrack.delayed.is_empty());
        assert_eq!(sink.sent.len(), 1);
        // an empty session still flushes (parity :668 placement)
        reasm_client_cancel(&mut ctrack, &mut sink);
        assert_eq!(sink.sent.len(), 1);
    }

    #[test]
    fn auto_hostlist_retrans_gates() {
        let dp = DesyncProfile::default();
        let pkt = v4_udp_pkt(1111, 443, C_SRC, C_DST); // proto != TCP
        let dis = Dissect::parse(&pkt, false);
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        // parity :421: the check inactive -> no tracking
        let mut ctrack = retrans_track();
        ctrack.hostname_ah_check = false;
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        // finalized -> no tracking
        let mut ctrack = retrans_track();
        ctrack.failure_detect_finalized = true;
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        // STOP sentinel -> no tracking
        let mut ctrack = retrans_track();
        ctrack.req_retrans_counter = RETRANS_COUNTER_STOP;
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        // an armed track counts (UDP: no window branch, parity :423)
        let mut ctrack = retrans_track();
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        assert_eq!(ctrack.req_retrans_counter, 1);
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn auto_hostlist_retrans_window_exit() {
        // parity :425-431: a TCP seq outside the retrans window stops
        // the tracking and RESETS the fail counter.
        let dp = DesyncProfile::default(); // maxseq default 32768
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ctrack = retrans_track();
        ctrack.positions.client.seq0 = 0xFFFF_FFF0;
        ctrack.positions.client.seq_last = 0x8000_0000; // outside
        let mut pool = HostFailPool::new();
        pool.note_fail("bad.example", now_t(), 60, 5);
        let mut sink = MockSink::default();
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        assert!(ctrack.failure_detect_finalized);
        assert_eq!(ctrack.req_retrans_counter, RETRANS_COUNTER_STOP);
        assert_eq!(pool.counter_of("bad.example"), None); // reset
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn auto_hostlist_retrans_not_retransmission() {
        // parity :433-434: in-window but NOT a retransmission -> the
        // counter stays untouched.
        let dp = DesyncProfile::default();
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ctrack = retrans_track();
        // bit31 of (uppos_prev - pos) set -> not a retransmission
        ctrack.positions.client.uppos_prev = 1000u32.wrapping_add(0x8000_0000);
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        assert_eq!(ctrack.req_retrans_counter, 0);
        assert!(!ctrack.failure_detect_finalized);
    }

    #[test]
    fn auto_hostlist_retrans_threshold_rst_v4() {
        // parity :436-485: the threshold fires — stop + finalize +
        // the RST injection (retrans_reset default true).
        let dp = DesyncProfile::default();
        let mut pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, b"hello");
        // observable seq/ack for the swap check
        pkt[24..28].copy_from_slice(&0x1111_2222u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&0x3333_4444u32.to_be_bytes());
        let dis = Dissect::parse(&pkt, false);
        let mut ctrack = retrans_track();
        ctrack.req_retrans_counter = 1; // threshold 2 -> fires now
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        assert!(auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            2,
            v4(C_DST),
            Some("eth1"),
            &mut pool,
            &mut sink
        ));
        assert!(ctrack.failure_detect_finalized);
        assert_eq!(ctrack.req_retrans_counter, RETRANS_COUNTER_STOP);
        // the RST went out (parity :483: fwmark 0, result ignored)
        assert_eq!(sink.sent.len(), 1);
        let (dst, fwmark, ifout, rp) = &sink.sent[0];
        assert_eq!(*dst, v4(C_DST));
        assert_eq!(*fwmark, 0);
        assert_eq!(ifout.as_deref(), Some("eth1"));
        assert_eq!(rp.len(), 40); // 20 ip + 20 tcp
        // IP: hl=5, len=40, id=0, addresses reversed
        assert_eq!(rp[0] & 0x0F, 5);
        assert_eq!(u16::from_be_bytes([rp[2], rp[3]]), 40);
        assert_eq!(u16::from_be_bytes([rp[4], rp[5]]), 0);
        assert_eq!(&rp[12..16], &C_DST);
        assert_eq!(&rp[16..20], &C_SRC);
        assert_eq!(csum_partial(&rp[..20]), 0xFFFF); // checksum fixed
        // TCP: ports/seq/ack swapped, off=5, RST, win=8192
        assert_eq!(u16::from_be_bytes([rp[20], rp[21]]), 443);
        assert_eq!(u16::from_be_bytes([rp[22], rp[23]]), 1111);
        assert_eq!(
            u32::from_be_bytes([rp[24], rp[25], rp[26], rp[27]]),
            0x3333_4444
        );
        assert_eq!(
            u32::from_be_bytes([rp[28], rp[29], rp[30], rp[31]]),
            0x1111_2222
        );
        assert_eq!(rp[32] & 0x0F, 5);
        assert_eq!(rp[33], 0x04); // TH_RST
        assert_eq!(u16::from_be_bytes([rp[34], rp[35]]), 8192);
        assert!(tcp_rst_validates(rp));
    }

    #[test]
    fn auto_hostlist_retrans_no_rst_when_reset_disabled() {
        // parity :442: hostlist_auto_retrans_reset=false -> the
        // threshold fires WITHOUT the RST.
        let dp = DesyncProfile {
            hostlist_auto_retrans_reset: Some(false),
            ..Default::default()
        };
        let pkt = v4_udp_pkt(1111, 443, C_SRC, C_DST); // non-TCP: no RST anyway
        let dis = Dissect::parse(&pkt, false);
        let mut ctrack = retrans_track();
        ctrack.req_retrans_counter = 2;
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        assert!(auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn auto_hostlist_failed_outcomes() {
        use crate::sources::ListRegistry;
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["other.org".to_owned()]);
        let exclude = reg.register_inline_hostlist(&["excluded.org".to_owned()]);
        let dp = DesyncProfile::default(); // fail_threshold default 3
        let lists_add = ProfileLists {
            hl_include: std::slice::from_ref(&include),
            ..Default::default()
        };
        // below the threshold -> Counted (10g-13: host/profile/
        // counter — паритет desync.c:506)
        let mut pool = HostFailPool::new();
        assert_eq!(
            auto_hostlist_failed(&mut pool, &dp, "bad.example", false, &lists_add, now_t(), 7),
            AutoHostlistOutcome::Counted {
                host: "bad.example".to_owned(),
                profile: 7,
                counter: 1,
            }
        );
        assert_eq!(pool.counter_of("bad.example"), Some(1));
        // threshold reached, host unmatched -> Add (counter 3)
        auto_hostlist_failed(&mut pool, &dp, "bad.example", false, &lists_add, now_t(), 7);
        assert_eq!(
            auto_hostlist_failed(&mut pool, &dp, "bad.example", false, &lists_add, now_t(), 7),
            AutoHostlistOutcome::Add {
                host: "bad.example".to_owned(),
                profile: 7,
                counter: 3,
            }
        );
        // the counter was REMOVED at the threshold (parity :511)
        assert_eq!(pool.counter_of("bad.example"), None);
        // threshold reached, host already matched -> Duplicate
        let include2 = reg.register_inline_hostlist(&["bad.example".to_owned()]);
        let lists_dup = ProfileLists {
            hl_include: &[include2],
            ..Default::default()
        };
        let mut pool2 = HostFailPool::new();
        for counter in 1..=2 {
            assert_eq!(
                auto_hostlist_failed(
                    &mut pool2,
                    &dp,
                    "bad.example",
                    false,
                    &lists_dup,
                    now_t(),
                    7
                ),
                AutoHostlistOutcome::Counted {
                    host: "bad.example".to_owned(),
                    profile: 7,
                    counter,
                }
            );
        }
        assert_eq!(
            auto_hostlist_failed(
                &mut pool2,
                &dp,
                "bad.example",
                false,
                &lists_dup,
                now_t(),
                7
            ),
            AutoHostlistOutcome::Duplicate {
                host: "bad.example".to_owned(),
                profile: 7,
                counter: 3,
            }
        );
        // threshold reached, host excluded -> Duplicate
        let lists_exc = ProfileLists {
            hl_exclude: &[exclude],
            ..Default::default()
        };
        let mut pool3 = HostFailPool::new();
        for _ in 0..2 {
            auto_hostlist_failed(
                &mut pool3,
                &dp,
                "excluded.org",
                false,
                &lists_exc,
                now_t(),
                7,
            );
        }
        assert_eq!(
            auto_hostlist_failed(
                &mut pool3,
                &dp,
                "excluded.org",
                false,
                &lists_exc,
                now_t(),
                7
            ),
            AutoHostlistOutcome::Duplicate {
                host: "excluded.org".to_owned(),
                profile: 7,
                counter: 3,
            }
        );
    }

    #[test]
    fn process_retrans_fail_gates_and_chain() {
        use crate::sources::ListRegistry;
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["other.org".to_owned()]);
        let lists = ProfileLists {
            hl_include: &[include],
            ..Default::default()
        };
        let dp = DesyncProfile::default();
        let pkt = v4_udp_pkt(1111, 443, C_SRC, C_DST);
        let dis = Dissect::parse(&pkt, false);
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        // parity :548: server mode -> no autohostlists
        let mut ctrack = retrans_track();
        assert!(
            process_retrans_fail(
                true,
                &mut ctrack,
                Some(&dp),
                &mut pool,
                &lists,
                &dis,
                v4(C_DST),
                None,
                &mut sink,
                now_t(),
                0
            )
            .is_none()
        );
        // parity :552: no dp -> no-op
        assert!(
            process_retrans_fail(
                false,
                &mut ctrack,
                None,
                &mut pool,
                &lists,
                &dis,
                v4(C_DST),
                None,
                &mut sink,
                now_t(),
                0
            )
            .is_none()
        );
        // parity :552: no hostname -> no-op
        let mut ctrack2 = retrans_track();
        ctrack2.hostname = None;
        assert!(
            process_retrans_fail(
                false,
                &mut ctrack2,
                Some(&dp),
                &mut pool,
                &lists,
                &dis,
                v4(C_DST),
                None,
                &mut sink,
                now_t(),
                0
            )
            .is_none()
        );
        // full chain: threshold fires -> the fail pool counts (the
        // first failure is below the fail threshold -> Counted)
        let mut ctrack3 = retrans_track();
        ctrack3.req_retrans_counter = 2; // retrans threshold default 3
        assert!(matches!(
            process_retrans_fail(
                false,
                &mut ctrack3,
                Some(&dp),
                &mut pool,
                &lists,
                &dis,
                v4(C_DST),
                None,
                &mut sink,
                now_t(),
                0
            ),
            Some(AutoHostlistOutcome::Counted { .. })
        ));
        assert_eq!(pool.counter_of("bad.example"), Some(1));
    }

    #[test]
    fn replay_queue_offsets_and_verdicts() {
        let mut sink = MockSink::default();
        let mut q = RawPacketQueue::new(64);
        // two TCP packets with tpos snapshots: seq_last 1000, 1500
        let tpos1 = Positions {
            ipproto: L3PROTO_TCP,
            client: Position {
                seq_last: 1000,
                ..Default::default()
            },
            ..Default::default()
        };
        let tpos2 = Positions {
            ipproto: L3PROTO_TCP,
            client: Position {
                seq_last: 1500,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            7,
            8,
            Some("eth0"),
            Some("eth1"),
            &[1u8; 10],
            4,
            Some(tpos1),
            false
        )));
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            7,
            8,
            Some("eth0"),
            Some("eth1"),
            &[2u8; 10],
            4,
            Some(tpos2),
            false
        )));
        let mut mod_buf = [0u8; 64];
        let mut seen_offsets = Vec::new();
        let mut vi = 0usize;
        let verdicts = [VERDICT_MODIFY, VERDICT_PASS];
        let b = replay_queue(
            &mut sink,
            &mut q,
            |i, _count, offset, _fwmark_orig, _ifin, _ifout, _tpos, _packet, mb, _sk| {
                seen_offsets.push((i, offset));
                let v = verdicts[vi];
                vi += 1;
                if v == VERDICT_MODIFY {
                    mb[..5].copy_from_slice(b"MOD55");
                    (v, 5)
                } else {
                    (v, 0)
                }
            },
            &mut mod_buf,
        );
        assert!(b);
        // parity :2344-2351: i=0 seeds seq0 (offset stays 0);
        // i=1 measures `seq_last - seq0` = 500.
        assert_eq!(seen_offsets, vec![(0, 0), (1, 500)]);
        // MODIFY sends the mod bytes with rp.fwmark (parity :2360);
        // PASS replays the original (parity :2364).
        assert_eq!(sink.sent.len(), 2);
        assert_eq!(&sink.sent[0].3[..5], b"MOD55");
        assert_eq!(sink.sent[0].1, 8); // fwmark, NOT fwmark_orig
        assert_eq!(sink.sent[1].3, vec![2u8; 10]);
        assert!(q.is_empty());
    }

    #[test]
    fn replay_queue_non_seq_offsets_and_drop() {
        let mut sink = MockSink::default();
        let mut q = RawPacketQueue::new(64);
        // no tpos -> the offset accumulates len_payload (parity :2371)
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[1u8; 6],
            4,
            None,
            false
        )));
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[2u8; 8],
            6,
            None,
            false
        )));
        let mut mod_buf = [0u8; 64];
        let mut seen_offsets = Vec::new();
        let b = replay_queue(
            &mut sink,
            &mut q,
            |_i, _count, offset, _fo, _fi, _fo2, _tpos, _packet, _mb, _sk| {
                seen_offsets.push(offset);
                // first packet DROPs, second PASSes
                if seen_offsets.len() == 1 {
                    (VERDICT_DROP, 0)
                } else {
                    (VERDICT_PASS, 0)
                }
            },
            &mut mod_buf,
        );
        assert!(b);
        // i=0: offset 0 (then += 4); i=1: offset 4
        assert_eq!(seen_offsets, vec![0, 4]);
        // DROP sends nothing; PASS replays the original
        assert_eq!(sink.sent.len(), 1);
        assert_eq!(sink.sent[0].3, vec![2u8; 8]);
    }

    #[test]
    fn replay_queue_aggregates_failures_without_short_circuit() {
        // parity :2341 `b &= rawsend_rp(rp)` — every packet is
        // attempted even after a failure.
        let mut sink = MockSink {
            fail: true,
            ..Default::default()
        };
        let mut q = RawPacketQueue::new(64);
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[1u8; 4],
            0,
            None,
            false
        )));
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[2u8; 4],
            0,
            None,
            false
        )));
        let mut mod_buf = [0u8; 64];
        let mut attempts = 0usize;
        let b = replay_queue(
            &mut sink,
            &mut q,
            |_i, _count, _offset, _fo, _fi, _fo2, _tpos, _packet, _mb, _sk| {
                attempts += 1;
                (VERDICT_PASS, 0)
            },
            &mut mod_buf,
        );
        assert!(!b);
        assert_eq!(attempts, 2); // both attempted
        assert_eq!(sink.sent.len(), 2);
        assert!(q.is_empty());
    }

    // -- TCP play orchestration (10e-единца 4c(iii)) ------------------------

    use crate::conntrack::RAW_PACKET_QUEUE_DELAYED_MAX;

    /// Minimal TLS ClientHello record (full, с SNI-расширением) —
    /// зеркало фикстуры protocol.rs tests::tls_ch_with_sni (та
    /// тест-приватна). Wire-раскладка handshake-тела: type(1) +
    /// len24(3) + version(2) + random(32) + sid_len(1)=0 + cs_len(2)=2
    /// + suites(2) + cm_len(1)=1 + method(1) + ext_len(2) + SNI-ext.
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
        // ExtensionsLength = 4 (type+len заголовок экстипа) + значение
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

    /// Minimal TLS ServerHello RECORD — только заголовочные гейты
    /// partial-режима (референс-гейты protocol.c:500-535).
    fn tls_sh_record() -> Vec<u8> {
        let mut sh = vec![0x16, 0x03, 0x01, 0x00, 0x10]; // record header
        sh.push(0x02); // handshake type: ServerHello
        sh.extend_from_slice(&[0x00, 0x00, 0x0C]); // len24
        sh.extend_from_slice(&[0x03, 0x03]); // version
        sh
    }

    /// Валидный MTProto-initial фикстур (зеркалит protocol.rs
    /// tests::is_mtproto_parity): ключ data[8..40], счётчик/IV
    /// data[40..56] (iv+3), проверяемые байты data[56..60].
    fn mtproto_fixture() -> Vec<u8> {
        use aes::Aes256;
        use cipher::{BlockEncrypt, KeyInit};
        let key = [0x42u8; 32];
        let mut ctr = [0x07u8; 16];
        ctr[15] = 0x0A; // parity: ctr_add(iv, 3)
        let enc = <Aes256 as KeyInit>::new_from_slice(&key).unwrap();
        let mut block: cipher::Block<Aes256> = ctr.into();
        enc.encrypt_block(&mut block);
        let mut data = vec![0u8; 64];
        data[8..40].copy_from_slice(&key);
        data[40..56].copy_from_slice(&[0x07u8; 16]);
        for i in 0..4 {
            data[56 + i] = block[8 + i] ^ 0xEF;
        }
        data
    }

    /// Forward-направленный трек: established, клиентская позиция
    /// ВНЕ ретрансмиссии (`uppos_prev = pos - 1` → бит31 установлен),
    /// `ipproto = TCP` для offset-счётчика replay. `dp_index` —
    /// инвариант пролога (track ⇒ профиль найден), тесты обходят
    /// пролог вручную, поэтому инвариант восстанавливается здесь.
    fn fwd_track(seq_last: u32) -> Track {
        let mut tr = Track::fresh();
        tr.positions.ipproto = L3PROTO_TCP;
        tr.positions.state = ConnState::Established;
        tr.positions.client.seq0 = seq_last.wrapping_sub(1);
        tr.positions.client.seq_last = seq_last;
        tr.positions.client.pos = seq_last;
        tr.positions.client.uppos_prev = seq_last.wrapping_sub(1);
        tr.dp_index = Some(0);
        tr
    }

    /// Ручной play state (пролог — отдельная единица, 4b-ii-b).
    /// 6д(iii-a): два времени жизни — `'a` (профиль) и `'p` (продольная
    /// ссылка трека); фикстуры инстанцируют их разными параметрами.
    fn mk_ps<'a, 'p>(
        b_reverse: bool,
        dp: &'a DesyncProfile,
        track: Option<&'p mut Track>,
        l7payload: L7Payload,
    ) -> PlayState<'a, 'p> {
        PlayState {
            verdict: VERDICT_PASS,
            b_reverse,
            b_reverse_fixed: b_reverse,
            sdip: None,
            sdport: 0,
            host: String::new(),
            l7proto: L7Proto::Unknown,
            l7payload,
            fwmark: 0,
            dp,
            // ручной пролог в обход реального: индекс профиля = 0
            // (инвариант «dp найден ⇒ индекс разрешён»).
            dp_index: Some(0),
            tpos: None,
            track,
            // плей-фикстуры: ключ не разрешается (пролог — отдельная
            // единица); драйвер-фикстуры выставляют его явно.
            track_key: None,
        }
    }

    /// Стандартная обвязка оркестрации: одна запись профиля, интерфейсы
    /// и часы фиксированы.
    #[allow(clippy::too_many_arguments)]
    fn run_play<'a, 'p, 'd, S>(
        ps: PlayState<'a, 'p>,
        replay_piece_count: usize,
        fwmark: u32,
        dis: &Dissect<'d>,
        dp: &'a DesyncProfile,
        params: &PlayParams,
        pools: &mut [HostFailPool],
        purge: &mut [u64],
        sink: &mut S,
    ) -> TcpPlayResult<'a, 'p, 'd>
    where
        S: RawSink + ?Sized,
    {
        let entries = [ProfileEntry {
            profile: dp,
            lists: ProfileLists::default(),
        }];
        tcp_packet_play(
            ps,
            replay_piece_count,
            fwmark,
            Some("eth0"),
            None,
            dis,
            params,
            &entries,
            pools,
            purge,
            now_t(),
            sink,
        )
    }

    /// Состояние границы, извлечённое из результата (потребляет
    /// `TcpPlayResult` — заём track завершён, трек можно inspected).
    struct PlayView {
        is_drop: bool,
        /// 6д(ii): триггер диссча отложенной очереди на уровне
        /// пайплайна (решение 2 дизайна).
        reasm_replay: bool,
        l7payload: L7Payload,
        l7proto: L7Proto,
        host: String,
        rdata: Vec<u8>,
        auto_hostlist: Option<AutoHostlistOutcome>,
    }

    fn view(res: TcpPlayResult<'_, '_, '_>) -> PlayView {
        let auto = res.auto_hostlist;
        let reasm_replay = res.reasm_replay;
        match res.continuation {
            TcpContinuation::Drop => PlayView {
                is_drop: true,
                reasm_replay,
                l7payload: L7Payload::Unknown,
                l7proto: L7Proto::Unknown,
                host: String::new(),
                rdata: Vec::new(),
                auto_hostlist: auto,
            },
            TcpContinuation::Rediscover { ps, rdata } => PlayView {
                is_drop: false,
                reasm_replay,
                l7payload: ps.l7payload,
                l7proto: ps.l7proto,
                host: ps.host,
                rdata: rdata.as_bytes().to_vec(),
                auto_hostlist: auto,
            },
        }
    }

    #[test]
    fn tcp_play_reverse_probe_detects_server_hello() {
        let dp = DesyncProfile::default();
        // свежий трек = L7_UNKNOWN (parity conntrack.c:115) — гейт
        // обратной записи desync.c:40 открыт без ручных подменов.
        let mut track = Track::fresh();
        // reverse: server → client.
        let pkt = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_ACK, &tls_sh_record());
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(true, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::TlsServerHello);
        assert_eq!(v.l7proto, L7Proto::Tls);
        assert!(v.host.is_empty());
        // reverse-ветка зондирует ПАКЕТНЫЙ пейлоад.
        assert_eq!(v.rdata, dis.payload());
        // обратная запись в трек (parity desync.c:41-43).
        assert_eq!(track.l7proto, L7Proto::Tls);
        assert!(sink.sent.is_empty());
        assert!(v.auto_hostlist.is_none());
    }

    #[test]
    fn tcp_play_reverse_auto_hostlist_rst_fails() {
        let dp = DesyncProfile::default(); // incoming_maxseq → 4096
        let mut track = Track::fresh();
        track.hostname_ah_check = true;
        track.hostname = Some("bad.example".to_owned());
        track.dp_index = Some(0);
        track.positions.server.seq0 = 1000;
        track.positions.server.seq_last = 1001; // rseq = 1, в окне
        // RST, пустой пейлоад (HTTP-гейт требует непустой).
        let pkt = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_RST, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(true, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        // счётчик увеличен (порог 3 по умолчанию → Counted).
        assert_eq!(pools[0].counter_of("bad.example"), Some(1));
        assert!(track.failure_detect_finalized);
        assert!(matches!(
            v.auto_hostlist,
            Some(AutoHostlistOutcome::Counted { .. })
        ));
    }

    #[test]
    fn tcp_play_reverse_auto_hostlist_redirect_heuristic() {
        let dp = DesyncProfile::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let mk = |seq_last: u32| {
            let mut track = Track::fresh();
            track.hostname_ah_check = true;
            track.hostname = Some("bad.example".to_owned());
            track.dp_index = Some(0);
            track.positions.server.seq0 = 1000;
            track.positions.server.seq_last = seq_last;
            track
        };
        // 302 на ДРУГОЙ домен → DPI-редирект → fail.
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://other.example/\r\n\r\n";
        let pkt = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_ACK, redirect);
        let dis = Dissect::parse(&pkt, false);
        let mut track = mk(1001);
        let ps = mk_ps(true, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(pools[0].counter_of("bad.example"), Some(1));
        assert!(track.failure_detect_finalized);
        // 302 на ТОТ ЖЕ домен → не редирект → счётчика нет, окно открыто.
        let same = b"HTTP/1.1 302 Found\r\nLocation: http://bad.example/x\r\n\r\n";
        let pkt2 = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_ACK, same);
        let dis2 = Dissect::parse(&pkt2, false);
        let mut track2 = mk(1001);
        let ps2 = mk_ps(true, &dp, Some(&mut track2), L7Payload::Unknown);
        let mut sink2 = MockSink::default();
        let v2 = view(run_play(
            ps2,
            0,
            0,
            &dis2,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink2,
        ));
        assert!(!v2.is_drop);
        assert_eq!(pools[0].counter_of("bad.example"), Some(1)); // без изменений
        assert!(!track2.failure_detect_finalized);
        assert!(v2.auto_hostlist.is_none());
    }

    #[test]
    fn tcp_play_reverse_auto_hostlist_window_exceeded_resets() {
        let dp = DesyncProfile::default();
        let mut track = Track::fresh();
        track.hostname_ah_check = true;
        track.hostname = Some("bad.example".to_owned());
        track.dp_index = Some(0);
        track.positions.server.seq0 = 1000;
        // вне окна: 5000 > 4096.
        track.positions.server.seq_last = 6000;
        let pkt = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_RST, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(true, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        // предыстория: счётчик уже есть — сброс должен его удалить.
        pools[0].note_fail("bad.example", now_t(), 60, 10);
        let mut purge = [0u64];
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(pools[0].counter_of("bad.example"), None);
        assert!(track.failure_detect_finalized);
        assert!(v.auto_hostlist.is_none());
    }

    #[test]
    fn tcp_play_reverse_auto_hostlist_server_mode_skips() {
        let dp = DesyncProfile::default();
        let mut track = Track::fresh();
        track.hostname_ah_check = true;
        track.hostname = Some("bad.example".to_owned());
        track.dp_index = Some(0);
        track.positions.server.seq0 = 1000;
        track.positions.server.seq_last = 1001;
        let pkt = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_RST, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(true, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let params = PlayParams {
            server: true,
            ..Default::default()
        };
        let v = view(run_play(
            ps, 0, 0, &dis, &dp, &params, &mut pools, &mut purge, &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(pools[0].counter_of("bad.example"), None);
        assert!(!track.failure_detect_finalized);
    }

    #[test]
    fn tcp_play_forward_full_tls_ch_extracts_host() {
        let dp = DesyncProfile::default();
        let mut track = fwd_track(1000);
        let ch = tls_ch_with_sni(b"example.com");
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, &ch);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::TlsClientHello);
        // FULL-запись → сессия НЕ стартует, хост извлечён из SNI.
        assert_eq!(v.host, "example.com");
        assert!(track.reasm_client.is_empty());
        assert_eq!(track.delayed.count(), 0);
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn tcp_play_forward_partial_ch_starts_reasm_and_drops() {
        let dp = DesyncProfile::default();
        let mut track = fwd_track(1000);
        let ch = tls_ch_with_sni(b"example.com");
        // первый кусок: заголовки целы, тело урезано.
        let chunk1 = &ch[..20];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, chunk1);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let params = PlayParams {
            desync_fwmark: 0x22,
            ..Default::default()
        };
        let v = view(run_play(
            ps, 0, 0x11, &dis, &dp, &params, &mut pools, &mut purge, &mut sink,
        ));
        assert!(v.is_drop); // parity :1695 — RAW DROP
        // сессия запущена: ожидаемый размер = полная запись, принято 20.
        assert!(!track.reasm_client.is_empty());
        assert_eq!(track.reasm_client.size(), ch.len());
        assert_eq!(track.reasm_client.size_present(), 20);
        assert_eq!(track.reasm_client_payload, L7Payload::TlsClientHello);
        // пакет в отложенной очереди — поля паритета :1680.
        assert_eq!(track.delayed.count(), 1);
        let rp = track.delayed.dequeue().unwrap();
        assert_eq!(rp.dst, v4(C_DST));
        assert_eq!(rp.fwmark_orig, 0x11);
        assert_eq!(rp.fwmark, 0x11 | 0x22);
        assert_eq!(rp.ifin.as_deref(), Some("eth0"));
        assert_eq!(rp.ifout, None);
        assert_eq!(rp.len_payload, 20);
        assert_eq!(rp.packet, pkt);
        assert_eq!(rp.tpos.as_ref().map(|t| t.ipproto), Some(L3PROTO_TCP));
        assert_eq!(rp.tpos.as_ref().map(|t| t.client.seq_last), Some(1000));
        assert!(!rp.server_side);
        assert!(sink.sent.is_empty()); // не полная — replay нет
    }

    #[test]
    fn tcp_play_forward_ch_reasm_completes_reports_replay_and_drops() {
        let dp = DesyncProfile::default();
        let mut track = fwd_track(1000);
        let ch = tls_ch_with_sni(b"example.com");
        let chunk1 = &ch[..20];
        let chunk2 = &ch[20..];
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        // вызов 1: partial → сессия + очередь + DROP.
        let pkt1 = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, chunk1);
        let dis1 = Dissect::parse(&pkt1, false);
        let ps1 = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let v1 = view(run_play(
            ps1,
            0,
            0,
            &dis1,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(v1.is_drop);
        assert!(!v1.reasm_replay);
        // позиции продвинуты пайплайном (здесь — вручную): seq +20.
        track.positions.client.seq_last = 1020;
        track.positions.client.pos = 1020;
        track.positions.client.uppos_prev = 1019;
        // вызов 2: хвост → сессия полная → RAW DROP + триггер диссча
        // (6д(ii) решение 2: инлайн-replay/фин перенесены на уровень
        // пайплайна — диссч покрывается тестами pipeline.rs).
        let pkt2 = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, chunk2);
        let dis2 = Dissect::parse(&pkt2, false);
        let ps2 = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let v2 = view(run_play(
            ps2,
            0,
            0,
            &dis2,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(v2.is_drop);
        assert!(v2.reasm_replay);
        // сессия полная, очередь НЕ дренирована, fin НЕ вызван,
        // в sink ничего не отправлено (диссч — забота пайплайна).
        assert!(track.reasm_client.is_full());
        assert_eq!(track.delayed.count(), 2);
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn tcp_play_forward_reasm_payload_disable_skips_reasm() {
        let dp = DesyncProfile::default();
        let mut track = fwd_track(1000);
        // «врущая» длину записи: референс-гейт полноты вернёт false,
        // но SNI в байтах присутствует.
        let mut ch = tls_ch_with_sni(b"example.com");
        let claimed = (ch.len() + 30) as u16;
        ch[3..5].copy_from_slice(&claimed.to_be_bytes());
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, &ch);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let params = PlayParams {
            reasm_payload_disable: L7PMask(1u64 << L7Payload::TlsClientHello as u64),
            ..Default::default()
        };
        let v = view(run_play(
            ps, 0, 0, &dis, &dp, &params, &mut pools, &mut purge, &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::TlsClientHello);
        // гейт :1667 закрыт → ни сессии, ни очереди; хост извлечён.
        assert!(track.reasm_client.is_empty());
        assert_eq!(track.delayed.count(), 0);
        assert_eq!(v.host, "example.com");
    }

    #[test]
    fn tcp_play_forward_http_req_extracts_host() {
        let dp = DesyncProfile::default();
        let req = b"GET / HTTP/1.1\r\nHost: Example.COM\r\n\r\n";
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, req);
        let dis = Dissect::parse(&pkt, false);
        // трек отсутствует (untracked) — проба с ctrack=None.
        let ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::HttpReq);
        assert_eq!(v.l7proto, L7Proto::Http);
        // извлечение lowercased (parity protocol.c:356).
        assert_eq!(v.host, "example.com");
    }

    #[test]
    fn tcp_play_forward_queue_full_cancels_and_rediscovers() {
        let dp = DesyncProfile::default();
        let mut track = fwd_track(1000);
        // очередь заполнена до лимита.
        for _ in 0..RAW_PACKET_QUEUE_DELAYED_MAX {
            track.delayed.push(RawPacket::new(
                v4(C_DST),
                0,
                0,
                None,
                None,
                b"filler",
                5,
                None,
                false,
            ));
        }
        let ch = tls_ch_with_sni(b"example.com");
        let chunk1 = &ch[..20];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, chunk1);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        // parity :1684-1688: reasm_cancel_rediscover.
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::Unknown);
        assert_eq!(v.rdata, chunk1); // выбор сброшен на пакетный пейлоад
        // отмена: сессия очищена, тип сброшен, очередь слита через sink.
        assert!(track.reasm_client.is_empty());
        assert_eq!(track.reasm_client_payload, L7Payload::Unknown);
        assert_eq!(sink.sent.len(), RAW_PACKET_QUEUE_DELAYED_MAX);
    }

    #[test]
    fn tcp_play_forward_server_window_gate_skips_start() {
        let dp = DesyncProfile::default();
        let mut track = fwd_track(1000);
        // окно сервера меньше ожидаемого размера reasm.
        track.positions.server.pcounter = 1;
        track.positions.server.winsize_calc = 10;
        let ch = tls_ch_with_sni(b"example.com");
        let chunk1 = &ch[..20];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, chunk1);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        // parity :1675: goto rediscover — l7payload остаётся CH,
        // хост НЕ извлечён, сессия пуста.
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::TlsClientHello);
        assert!(v.host.is_empty());
        assert!(track.reasm_client.is_empty());
        assert_eq!(track.reasm_client_payload, L7Payload::Unknown);
        assert_eq!(track.delayed.count(), 0);
    }

    #[test]
    fn tcp_play_forward_replay_mode_uses_reasm_buffer() {
        let dp = DesyncProfile::default();
        let mut track = fwd_track(1000);
        // заполненная CH-сессия в треке replay.
        let ch = tls_ch_with_sni(b"replay.example");
        let mut reasm = Reassemble::new(ch.len(), 1000);
        assert!(reasm.feed(1000, &ch));
        track.reasm_client = reasm;
        track.reasm_client_payload = L7Payload::TlsClientHello;
        // произвольный middle-кусок (пробой НЕ проходит — сессия непуста).
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"middle");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let v = view(run_play(
            ps,
            1, // replay_piece_count != 0 → replay-режим
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::TlsClientHello);
        // хост из SNAPSHOT-буфера сессии (не из пакетного пейлоада).
        assert_eq!(v.host, "replay.example");
        assert_eq!(v.rdata, ch);
        // ctrack-гейты пропущены: сессия не тронута, очереди нет.
        assert_eq!(track.reasm_client.size_present(), ch.len());
        assert_eq!(track.delayed.count(), 0);
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn tcp_play_syn_and_empty_payload_gates() {
        let dp = DesyncProfile::default();
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        // SYN с CH-пейлоадом — ветки пропускаются.
        let mut track = fwd_track(1000);
        let ch = tls_ch_with_sni(b"example.com");
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &ch);
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Empty);
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::Empty);
        assert!(v.host.is_empty());
        // пустой пейлоад (ACK) — тоже пропуск.
        let pkt2 = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, &[]);
        let dis2 = Dissect::parse(&pkt2, false);
        let ps2 = mk_ps(false, &dp, None, L7Payload::Empty);
        let v2 = view(run_play(
            ps2,
            0,
            0,
            &dis2,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v2.is_drop);
        assert_eq!(v2.l7payload, L7Payload::Empty);
    }

    #[test]
    fn tcp_play_forward_mtproto_first_data_packet_gate() {
        let dp = DesyncProfile::default();
        let fixture = mtproto_fixture();
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        // дельта == 1 → MTProto-проба выполняется.
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, &fixture);
        let dis = Dissect::parse(&pkt, false);
        let mut track = Track::fresh();
        track.dp_index = Some(0); // инвариант пролога
        let tpos = Positions {
            ipproto: L3PROTO_TCP,
            client: Position {
                seq0: 1000,
                seq_last: 1001,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        ps.tpos = Some(tpos);
        let v = view(run_play(
            ps,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink,
        ));
        assert!(!v.is_drop);
        assert_eq!(v.l7payload, L7Payload::MtprotoInitial);
        assert_eq!(v.l7proto, L7Proto::Mtproto);
        // дельта == 2 → проба НЕ выполняется (статический гейт :1649).
        let tpos2 = Positions {
            ipproto: L3PROTO_TCP,
            client: Position {
                seq0: 1000,
                seq_last: 1002,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut track2 = Track::fresh();
        track2.dp_index = Some(0); // инвариант пролога
        let mut ps2 = mk_ps(false, &dp, Some(&mut track2), L7Payload::Unknown);
        ps2.tpos = Some(tpos2);
        let mut sink2 = MockSink::default();
        let v2 = view(run_play(
            ps2,
            0,
            0,
            &dis,
            &dp,
            &PlayParams::default(),
            &mut pools,
            &mut purge,
            &mut sink2,
        ));
        assert!(!v2.is_drop);
        assert_eq!(v2.l7payload, L7Payload::Unknown);
    }

    #[test]
    fn host_fail_pool_purge_rate_limited_parity() {
        let mut pool = HostFailPool::new();
        let mut last = [0u64];
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(900);
        // expire = 960 < now (1000) → просроченная запись.
        pool.note_fail("x.com", old, 60, 10);
        host_fail_pool_purge_rate_limited(&mut pool, &mut last[0], 100, now_t());
        assert!(pool.is_empty());
        assert_eq!(last[0], 100);
        // тот же boot-секунд → БЕЗ purge.
        pool.note_fail("y.com", old, 60, 10);
        host_fail_pool_purge_rate_limited(&mut pool, &mut last[0], 100, now_t());
        assert_eq!(pool.len(), 1);
        assert_eq!(last[0], 100);
        // следующая boot-секунда → purge.
        host_fail_pool_purge_rate_limited(&mut pool, &mut last[0], 101, now_t());
        assert!(pool.is_empty());
        assert_eq!(last[0], 101);
    }

    #[test]
    fn tcp_play_purge_binding_real_mode() {
        // parity :1377 (отсрочка 4b-ii-b): real-режим + трек с
        // dp_index → rate-limited purge привязан к boot-часам.
        let dp = DesyncProfile::default();
        let mut track = Track::fresh();
        track.dp_index = Some(0);
        // пустой пейлоад — ветки пропускаются, виден только purge.
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, &[]);
        let dis = Dissect::parse(&pkt, false);
        let mut sink = MockSink::default();
        let mut pools = [HostFailPool::new()];
        let mut purge = [0u64];
        let params = PlayParams {
            now_boot: 100,
            ..Default::default()
        };
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(900);
        pools[0].note_fail("x.com", old, 60, 10);
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Empty);
        let v = view(run_play(
            ps, 0, 0, &dis, &dp, &params, &mut pools, &mut purge, &mut sink,
        ));
        assert!(!v.is_drop);
        assert!(pools[0].is_empty()); // purge выполнен
        assert_eq!(purge[0], 100);
        // повторная запись + тот же boot-секунд → БЕЗ purge.
        pools[0].note_fail("y.com", old, 60, 10);
        let ps2 = mk_ps(false, &dp, Some(&mut track), L7Payload::Empty);
        let v2 = view(run_play(
            ps2, 0, 0, &dis, &dp, &params, &mut pools, &mut purge, &mut sink,
        ));
        assert!(!v2.is_drop);
        assert_eq!(pools[0].len(), 1);
        assert_eq!(purge[0], 100);
    }

    // -----------------------------------------------------------------------
    // 10e-единца 4d: dp_changed / dp_rediscovery / tcp_packet_tail.
    // -----------------------------------------------------------------------

    #[test]
    fn dp_changed_clears_cutoff_and_check_caches() {
        let mut tr = Track::fresh();
        tr.b_lua_in_cutoff = true;
        tr.b_lua_out_cutoff = true;
        tr.b_check_done = true;
        tr.hostname_ah_check = true;
        // Кэши результата проверки НЕ очищаются (parity :1256 —
        // цепочное присваивание покрывает только bCheckDone/
        // hostname_ah_check).
        tr.b_check_result = true;
        tr.b_check_excluded = true;
        dp_changed(Some(&mut tr));
        assert!(!tr.b_lua_in_cutoff);
        assert!(!tr.b_lua_out_cutoff);
        assert!(!tr.b_check_done);
        assert!(!tr.hostname_ah_check);
        assert!(tr.b_check_result);
        assert!(tr.b_check_excluded);
        // None-трек — no-op (parity-щит `ctrack &&`).
        dp_changed(None);
    }

    #[test]
    fn dp_rediscovery_l7_discovery_reruns_profile_search() {
        // B (TLS-фильтр) — первый в списке, A (дефолт) — второй. До
        // обнаружения (l7proto=Unknown) выигрывает только A; после
        // записи Tls зондом (parity :40-41) повторный поиск
        // переключается на B → указатели различаются → dp_changed
        // очищает кэши.
        let dp_b = DesyncProfile {
            n: 2,
            filter_l7: L7Mask(1 << L7Proto::Tls as u8),
            ..Default::default()
        };
        let dp_a = DesyncProfile {
            n: 1,
            ..Default::default()
        };
        let entries = [
            ProfileEntry {
                profile: &dp_b,
                lists: ProfileLists::default(),
            },
            ProfileEntry {
                profile: &dp_a,
                lists: ProfileLists::default(),
            },
        ];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut track = Track::fresh();
        track.l7proto = L7Proto::Tls; // запись зонда (parity :40-41)
        track.b_check_done = true; // dp_changed должен очистить
        let mut ps = mk_ps(false, &dp_a, Some(&mut track), L7Payload::Unknown);
        ps.l7proto = L7Proto::Tls; // пролог скопировал из трека
        ps.dp_index = Some(1); // пролог разрешил A (индекс 1)
        assert!(dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            None,
        ));
        assert_eq!(ps.dp.n, 2); // переключено на B
        assert_eq!(ps.dp_index, Some(0));
        drop(ps); // заём на track освобождён
        assert!(track.l7proto_discovered);
        assert_eq!(track.dp_index, Some(0)); // write-back (parity :1458-1459)
        assert!(!track.b_check_done); // dp_changed очистил (:1461-1465)
    }

    #[test]
    fn dp_rediscovery_failed_research_nulls_track_cache() {
        // Единственный профиль — Http-фильтр; обнаруженный l7=Tls
        // сужает совпадение → dp_find проваливается. Parity
        // :1458-1460: кэш трека обнуляется ДО раннего возврата.
        let dp = DesyncProfile {
            n: 3,
            filter_l7: L7Mask(1 << L7Proto::Http as u8),
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists::default(),
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut track = Track::fresh();
        track.l7proto = L7Proto::Tls;
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        ps.l7proto = L7Proto::Tls;
        assert!(!dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            None,
        ));
        drop(ps);
        assert_eq!(track.dp_index, None); // parity :1459 (NULL write-back)
        assert!(track.l7proto_discovered);
    }

    #[test]
    fn dp_rediscovery_hostname_discovery_and_change() {
        let dp = DesyncProfile::default();
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists::default(),
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();

        // A: обнаружение — на треке хоста нет, ps.host задан.
        let mut track = Track::fresh();
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        ps.sdip = Some(v4(C_DST));
        ps.host = "example.com".to_owned();
        assert!(dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            true,
            100,
            None,
        ));
        drop(ps);
        assert_eq!(track.hostname.as_deref(), Some("example.com"));
        assert!(!track.hostname_is_ip);

        // B: смена — старый хост на треке, новый в ps.host: детект
        // смены очищает кэши, затем обнаружение кэширует новый.
        let mut track = Track::fresh();
        track.hostname = Some("old.example".to_owned());
        track.b_check_done = true;
        track.hostname_ah_check = true;
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        ps.sdip = Some(v4(C_DST));
        ps.host = "new.example".to_owned();
        assert!(dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            true,
            200,
            None,
        ));
        drop(ps);
        assert_eq!(track.hostname.as_deref(), Some("new.example"));
        // b_check_done очищен детектом смены; повторной проверки нет
        // (hostlist_auto у профиля отсутствует).
        assert!(!track.b_check_done);

        // C: хост-литерал IP → hostname_is_ip (strip_host_to_ip).
        let mut track = Track::fresh();
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        ps.host = "1.2.3.4".to_owned();
        assert!(dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            false,
            300,
            None,
        ));
        drop(ps);
        assert_eq!(track.hostname.as_deref(), Some("1.2.3.4"));
        assert!(track.hostname_is_ip);
    }

    #[test]
    fn dp_rediscovery_negative_check_cache_vetoes() {
        // Негативный кэш (:1511-1515): проверка НЕ выполняется
        // (bCheckDone=true), veto → false.
        let dp = DesyncProfile {
            hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists::default(),
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut track = Track::fresh();
        track.hostname = Some("bad.example".to_owned());
        track.b_check_done = true;
        track.b_check_result = false;
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        assert!(!dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            None,
        ));
    }

    #[test]
    fn dp_rediscovery_hostlist_positive_stops_retrans() {
        let dp = DesyncProfile {
            n: 5,
            hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
            ..Default::default()
        };
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["example.com".to_owned()]);
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists {
                hl_include: &[include],
                ..Default::default()
            },
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false); // proto = TCP
        let mut ipcache = IpCache::new();
        let mut track = Track::fresh();
        track.hostname = Some("example.com".to_owned());
        track.hostname_ah_check = true; // armed → STOP при позитиве
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        assert!(dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            None,
        ));
        drop(ps);
        assert!(track.b_check_done);
        assert!(track.b_check_result);
        assert!(!track.b_check_excluded);
        // Позитив (:1494-1497): TCP → ctrack_stop_retrans_counter —
        // внутренний гейт hostname_ah_check открыт → STOP.
        assert_eq!(track.req_retrans_counter, RETRANS_COUNTER_STOP);
    }

    #[test]
    fn dp_rediscovery_hostlist_negative_sets_ah_check_and_vetoes() {
        let dp = DesyncProfile {
            hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
            ..Default::default()
        };
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["example.com".to_owned()]);
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists {
                hl_include: &[include],
                ..Default::default()
            },
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut track = Track::fresh();
        track.hostname = Some("other.org".to_owned()); // вне списка
        track.hostname_ah_check = false;
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        assert!(!dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            None,
        )); // veto
        drop(ps);
        assert!(track.b_check_done);
        assert!(!track.b_check_result);
        assert!(!track.b_check_excluded);
        // Негатив (:1501): hostname_ah_check = !excluded = true →
        // счётчик ретрансмиссий НЕ останавливается.
        assert!(track.hostname_ah_check);
        assert_eq!(track.req_retrans_counter, 0);
    }

    #[test]
    fn dp_rediscovery_excempt_counts_as_exclude() {
        use crate::sources::register_auto_hostlist;
        // AUTO-список с excempt-записью: "!secret.com" → excluded.
        let path = std::env::temp_dir().join(format!(
            "aeris-dpi-10e-4d-excempt-{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, b"!secret.com\npublic.com\n").expect("fixture write");
        let mut reg = ListRegistry::new();
        let auto = register_auto_hostlist(&mut reg, path.to_str().unwrap()).expect("register");
        let dp = DesyncProfile {
            hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists {
                hl_include: &[auto],
                ..Default::default()
            },
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut track = Track::fresh();
        track.hostname = Some("secret.com".to_owned());
        track.hostname_ah_check = true;
        let mut ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        assert!(!dp_rediscovery(
            &mut ps,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            None,
        )); // veto
        drop(ps);
        std::fs::remove_file(&path).ok();
        assert!(track.b_check_done);
        assert!(!track.b_check_result);
        assert!(track.b_check_excluded); // excempt в AUTO = exclude
        // (:1501-1503): ah_check = !excluded = false; STOP-вызов
        // проходит, но внутренний гейт hostname_ah_check закрыт →
        // счётчик не тронут (трекинг уже неактивен).
        assert!(!track.hostname_ah_check);
        assert_eq!(track.req_retrans_counter, 0);
    }

    #[test]
    fn tcp_packet_tail_drop_is_raw_verdict() {
        let dp = DesyncProfile::default();
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists::default(),
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut sink = MockSink::default();
        let v = tcp_packet_tail(
            TcpContinuation::Drop,
            false,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            &mut sink,
            |_ps, _data| panic!("desync() не должен выполняться для Drop"),
        );
        // parity :1695: RAW DROP — щит обходится.
        assert_eq!(v, VERDICT_DROP);
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn tcp_packet_tail_rediscover_runs_desync_and_shields() {
        let dp = DesyncProfile::default();
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists::default(),
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut sink = MockSink::default();
        let data = [7u8; 3];
        let mut track = Track::fresh();
        // PASS проходит: desync() оставил пакет нетронутым; rdata
        // доставлен исполнителю.
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let mut seen = 0u8;
        let v = tcp_packet_tail(
            TcpContinuation::Rediscover {
                ps,
                rdata: Rdata::Packet(&data),
            },
            false,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            &mut sink,
            |_ps, received| {
                seen = received.first().copied().unwrap_or(0);
                VERDICT_PASS
            },
        );
        assert_eq!(v, VERDICT_PASS); // pass_verdict(false, PASS) = PASS
        assert_eq!(seen, 7);
        // FORWARD DROP → щит маршрутизирует через ct_new_postnat_fix
        // → Windows-тождество (D-36) → DROP. REVERSE DROP → щит
        // обходится (!b_reverse_fixed ложно) → DROP; на Windows-
        // поверхности пути сходятся (тождество щита).
        let mut track2 = Track::fresh();
        let ps2 = mk_ps(false, &dp, Some(&mut track2), L7Payload::Unknown);
        let v2 = tcp_packet_tail(
            TcpContinuation::Rediscover {
                ps: ps2,
                rdata: Rdata::Reasm(vec![]),
            },
            false,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            &mut sink,
            |_ps, _data| VERDICT_DROP,
        );
        assert_eq!(v2, VERDICT_DROP);
        let mut track3 = Track::fresh();
        let ps3 = mk_ps(true, &dp, Some(&mut track3), L7Payload::Unknown);
        let v3 = tcp_packet_tail(
            TcpContinuation::Rediscover {
                ps: ps3,
                rdata: Rdata::Reasm(vec![]),
            },
            false,
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            &mut sink,
            |_ps, _data| VERDICT_DROP,
        );
        assert_eq!(v3, VERDICT_DROP);
    }

    #[test]
    fn tcp_packet_tail_failed_rediscovery_cancels_reasm_and_passes() {
        // Негативный кэш → veto в dp_rediscovery → хвост :1717-1719:
        // отмена reasm-сессии + сброс отложенной очереди в sink +
        // вердикт пролога (PASS).
        let dp = DesyncProfile {
            hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists::default(),
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut sink = MockSink::default();
        let mut track = Track::fresh();
        track.hostname = Some("bad.example".to_owned());
        track.b_check_done = true;
        track.b_check_result = false;
        assert!(reasm_client_start(
            &mut track,
            L3PROTO_TCP,
            L7Payload::TlsClientHello,
            10,
            TCP_MAX_REASM,
            b"0123456789"
        ));
        track.delayed.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[3u8; 2],
            0,
            None,
            false,
        ));
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let data = [9u8; 2];
        let v = tcp_packet_tail(
            TcpContinuation::Rediscover {
                ps,
                rdata: Rdata::Packet(&data),
            },
            false, // real-режим → отмена выполняется
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            &mut sink,
            |_ps, _data| panic!("desync() не должен выполняться после провала"),
        );
        assert_eq!(v, VERDICT_PASS); // вердикт пролога (:1287)
        assert!(track.reasm_client.is_empty());
        assert_eq!(track.reasm_client_payload, L7Payload::Unknown);
        assert!(track.delayed.is_empty());
        assert_eq!(sink.sent.len(), 1); // отложенный пакет сброшен
    }

    #[test]
    fn tcp_packet_tail_replay_failure_skips_reasm_cancel() {
        // Тот же veto, но b_replay=true: слот хранит replay-трек —
        // референс отменяет ps.ctrack (NULL в replay), поэтому
        // сессия ВЫЖИВАЕТ (гейт !b_replay, дивергенция 3).
        let dp = DesyncProfile {
            hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp,
            lists: ProfileLists::default(),
        }];
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ipcache = IpCache::new();
        let mut sink = MockSink::default();
        let mut track = Track::fresh();
        track.hostname = Some("bad.example".to_owned());
        track.b_check_done = true;
        track.b_check_result = false;
        assert!(reasm_client_start(
            &mut track,
            L3PROTO_TCP,
            L7Payload::TlsClientHello,
            10,
            TCP_MAX_REASM,
            b"0123456789"
        ));
        track.delayed.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[3u8; 2],
            0,
            None,
            false,
        ));
        let ps = mk_ps(false, &dp, Some(&mut track), L7Payload::Unknown);
        let data = [9u8; 2];
        let v = tcp_packet_tail(
            TcpContinuation::Rediscover {
                ps,
                rdata: Rdata::Packet(&data),
            },
            true, // replay
            &dis,
            &entries,
            &mut ipcache,
            false,
            100,
            &mut sink,
            |_ps, _data| panic!("desync() не должен выполняться после провала"),
        );
        assert_eq!(v, VERDICT_PASS);
        assert!(!track.reasm_client.is_empty()); // сессия выжила
        assert_eq!(track.delayed.count(), 1); // без сброса
        assert!(sink.sent.is_empty());
    }

    // -----------------------------------------------------------------------
    // 10e-единца 6а: драйвер desync() — тесты.
    // -----------------------------------------------------------------------

    use crate::ranges::RANGE_ALWAYS;

    /// Запись [`DesyncArgs`] (структура не переживает вызов — алайфтаймы).
    #[derive(Debug, PartialEq, Eq)]
    struct ArgsRecord {
        profile_n: u32,
        b_incoming: bool,
        fwmark: u32,
        sdport: u16,
        replay_piece_count: usize,
        pos_pcounter: Option<u64>,
        rpos_pcounter: Option<u64>,
        rdata_len: usize,
        has_track: bool,
    }

    /// Мок-бэкенд: очередь вердиктов + инъекция ошибки/отмены/реконструкции.
    #[derive(Default)]
    struct MockDesync {
        prepared: Option<ArgsRecord>,
        calls: Vec<(String, u32)>,
        verdicts: Vec<u8>,
        err_at: Option<usize>,
        cancel_after: Option<usize>,
        reconstruct_len: Option<usize>,
        preserve_next_seen: Option<bool>,
    }

    impl DesyncBackend for MockDesync {
        fn prepare_args(&mut self, args: &DesyncArgs<'_, '_>) {
            self.prepared = Some(ArgsRecord {
                profile_n: args.dp.n,
                b_incoming: args.b_incoming,
                fwmark: args.fwmark,
                sdport: args.sdport,
                replay_piece_count: args.replay_piece_count,
                pos_pcounter: args.pos.map(|p| p.pcounter),
                rpos_pcounter: args.rpos.map(|p| p.pcounter),
                rdata_len: args.rdata.len(),
                has_track: args.track.is_some(),
            });
        }

        fn call_technique(
            &mut self,
            call: &LuaDesyncCall,
            _instance: &str,
            func_n: u32,
        ) -> Result<u8, DpiError> {
            self.calls.push((call.func.clone(), func_n));
            let idx = self.calls.len() - 1;
            if self.err_at == Some(idx) {
                return Err(DpiError::InvalidValue {
                    option: "--lua-desync",
                    value: call.func.clone(),
                    reason: "mock call error",
                });
            }
            Ok(self.verdicts.get(idx).copied().unwrap_or(VERDICT_PASS))
        }

        fn cancel_requested(&self) -> bool {
            self.cancel_after.is_some_and(|n| self.calls.len() >= n)
        }

        fn reconstruct_modifying(
            &mut self,
            mod_buf: &mut [u8],
            preserve_next: bool,
        ) -> Option<usize> {
            self.preserve_next_seen = Some(preserve_next);
            let _ = mod_buf;
            self.reconstruct_len
        }
    }

    /// Техника с явными диапазонами (без аргументов, payload=ALL).
    fn technique(func: &str, range_in: PacketRange, range_out: PacketRange) -> LuaDesyncCall {
        LuaDesyncCall {
            func: func.to_owned(),
            args: Vec::new(),
            payload_type: L7PMask::ALL,
            range_in,
            range_out,
        }
    }

    fn positions_with_pc(client_pc: u64, server_pc: u64) -> Positions {
        Positions {
            client: Position {
                pcounter: client_pc,
                ..Default::default()
            },
            server: Position {
                pcounter: server_pc,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// 6д(iii-a) фикстура драйвера: держатель с подготовленным треком
    /// под ключом (`insert_track_for_test`). Трекless-случай —
    /// пустой держатель (драйвер ходит с `track_key = None`).
    fn driver_binding(key: Option<ConnKey>, tr: Option<Track>) -> ConntrackHandle {
        let h: ConntrackHandle = std::default::Default::default();
        if let (Some(key), Some(tr)) = (key, tr) {
            h.borrow_mut().pool.insert_track_for_test(key, tr);
        }
        h
    }

    /// Пустые пайплайн-хендлы (сервер-режим выключен, без replay).
    fn mk_handles<'a>(buf: &'a mut [u8]) -> DesyncHandles<'a> {
        DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: buf,
            mod_len: 0,
        }
    }

    #[test]
    fn lua_desync_run_cutoff_fast_path() {
        // :961-975: флаг направления → PASS без касания бэкенда.
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", RANGE_ALWAYS, RANGE_ALWAYS)],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        // 6д(iii-a): трек живёт в пуле под ключом, play state — без
        // продольной ссылки (ключ выставляется явно).
        let mut track = Track::fresh();
        track.b_lua_in_cutoff = true;
        let key = ConnKey::extract(&dis).unwrap();
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        ps.track_key = Some(key);
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        // IN-направление + IN-флаг → PASS.
        assert_eq!(
            lua_desync_run(
                &mut mock,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding
            ),
            VERDICT_PASS
        );
        // 10g-14б: ранний выход НЕ атрибутируется (техника не вызвана).
        assert!(!handles.applied, "cutoff early exit must not apply");
        // OUT-направление + IN-флаг → НЕ быстрый путь (OUT-флаг не ставлен)
        // → техники вызываются (диапазоны ALWAYS).
        handles.applied = false;
        let v = lua_desync_run(
            &mut mock,
            DesyncRun::from_ps(&ps),
            &dis,
            false,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS);
        assert_eq!(mock.calls.len(), 1);
        assert!(mock.prepared.is_some());
        // 10g-14б: факт вызова техники — сигнал атрибуции.
        assert!(handles.applied, "technique invocation sets applied");
    }

    #[test]
    fn lua_desync_run_empty_profile_passes() {
        // :981/:1191-1192: нет Lua-функций → PASS, бэкенд не тронут.
        let dp = DesyncProfile {
            n: 1,
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        let binding = driver_binding(None, None);
        assert_eq!(
            lua_desync_run(
                &mut mock,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding
            ),
            VERDICT_PASS
        );
        assert!(mock.prepared.is_none());
        assert!(mock.calls.is_empty());
        // 10g-14б: пустой funclist → ни одного применения (атрибуция чиста).
        assert!(!handles.applied);
    }

    #[test]
    fn lua_desync_run_all_voluntary_cutoff_writes_flag() {
        // :1005-1006 + :1025-1030: все техники добровольно отключены →
        // запись флага направления, PASS, без вызовов.
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![
                technique("a", RANGE_ALWAYS, RANGE_ALWAYS),
                technique("b", RANGE_ALWAYS, RANGE_ALWAYS),
            ],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut track = Track::fresh();
        // Имена инстансов: desync_instance(func, dp_n, func_n) = "{func}_{n}_{k}".
        track.lua_instance_cutoff.set("a_1_1", 1, true, true);
        track.lua_instance_cutoff.set("b_1_2", 1, true, true);
        let key = ConnKey::extract(&dis).unwrap();
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        ps.track_key = Some(key);
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        assert_eq!(
            lua_desync_run(
                &mut mock,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding
            ),
            VERDICT_PASS
        );
        let guard = binding.borrow();
        let tr = guard.pool.track(&key).unwrap();
        assert!(tr.b_lua_in_cutoff); // :1029
        assert!(!tr.b_lua_out_cutoff);
        assert!(mock.calls.is_empty());
        assert!(mock.prepared.is_none()); // таблица аргументов не строилась
    }

    #[test]
    fn lua_desync_run_position_cutoff_and_mixed_chain() {
        // :1007-1021: позиционный cutoff (позиция ВЫШЕ верхней границы) +
        // смешанная цепочка: первая техника cutoff, вторая — нет →
        // cutoff_all=false → вызовы состоялись (в pass 2 первая
        // техника пропускается по диапазону :1086).
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![
                // Выше текущей позиции (pcounter=10) → cutoff.
                technique(
                    "a",
                    range(p(PosMode::N, 100), p(PosMode::N, 200), true),
                    RANGE_ALWAYS,
                ),
                technique("b", RANGE_ALWAYS, RANGE_ALWAYS),
            ],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        let binding = driver_binding(None, None);
        let v = lua_desync_run(
            &mut mock,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS); // обе вернули PASS
        // b_incoming=true → range_in: техника "a" вне диапазона (пропуск
        // в pass 2), техника "b" ALWAYS → вызов.
        assert_eq!(mock.calls, vec![("b".to_owned(), 2u32)]);
    }

    #[test]
    fn lua_desync_run_unwanted_payload_skips_calls() {
        // :1000-1001 + :1031-1032: ни одна техника не хочет payload
        // пакета → без вызовов, PASS, флаги НЕ пишутся.
        let mut tech = technique("a", RANGE_ALWAYS, RANGE_ALWAYS);
        tech.payload_type = L7PMask(1 << L7Payload::TlsClientHello as u8);
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![tech],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let track = Track::fresh();
        let key = ConnKey::extract(&dis).unwrap();
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        ps.track_key = Some(key);
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        assert_eq!(
            lua_desync_run(
                &mut mock,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding
            ),
            VERDICT_PASS
        );
        assert!(mock.calls.is_empty());
        assert!(!binding.borrow().pool.track(&key).unwrap().b_lua_in_cutoff);
    }

    #[test]
    fn lua_desync_run_http_req_payload_gate_matches_reference_scenario() {
        // 10g-36 (триаж (б)): контрольное воспроизведение сценария
        // WSSIZE-главной секции — профиль из трёх техник: TLS-fake
        // (payload=tls_client_hello), HTTP-fake (payload=http_req) и
        // multisplit (payload=tls_client_hello,http_req). WHY: живая
        // реф-лента показывала ровно эту картину гейтинга — на TLS-
        // пакетах fake_2_2 (http_req) ОТВЕРГАЕТСЯ фильтром (×332
        // «does not satisfy filter», desync.c:1145), а fake_2_1 и
        // multisplit_2_3 вызываются (×332 каждый). Движок обязан
        // повторять гейт на ЛЮБОМ payload (D-57): обе ветки ниже.
        let mut tls_tech = technique("fake_tls", RANGE_ALWAYS, RANGE_ALWAYS);
        tls_tech.payload_type = L7PMask(1 << L7Payload::TlsClientHello as u8);
        let mut http_tech = technique("fake_http", RANGE_ALWAYS, RANGE_ALWAYS);
        http_tech.payload_type = L7PMask(1 << L7Payload::HttpReq as u8);
        let mut both_tech = technique("multisplit", RANGE_ALWAYS, RANGE_ALWAYS);
        both_tech.payload_type =
            L7PMask((1 << L7Payload::TlsClientHello as u8) | (1 << L7Payload::HttpReq as u8));
        let dp = DesyncProfile {
            n: 2,
            lua_desync: vec![tls_tech, http_tech, both_tech],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let binding = driver_binding(None, None);

        // Ветва 1: HTTP-запрос → TLS-техника ОТВЕРГНУТА, HTTP-fake и
        // multisplit ВЫЗВАНЫ (func_n — паритет :1080, 1-based).
        let mut ps = mk_ps(false, &dp, None, L7Payload::HttpReq);
        ps.tpos = Some(positions_with_pc(10, 20));
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        assert_eq!(
            lua_desync_run(
                &mut mock,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding
            ),
            VERDICT_PASS
        );
        assert_eq!(
            mock.calls,
            vec![
                ("fake_http".to_owned(), 2u32),
                ("multisplit".to_owned(), 3u32)
            ],
            "HTTP payload: TLS-fake должен быть отсеян фильтром"
        );

        // Ветва 2: TLS-пакет → зеркальная картина (паритет реф-ленты:
        // fake_2_1 + multisplit вызваны, fake_2_2 отвергнут).
        let mut ps = mk_ps(false, &dp, None, L7Payload::TlsClientHello);
        ps.tpos = Some(positions_with_pc(10, 20));
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        assert_eq!(
            lua_desync_run(
                &mut mock,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding
            ),
            VERDICT_PASS
        );
        assert_eq!(
            mock.calls,
            vec![
                ("fake_tls".to_owned(), 1u32),
                ("multisplit".to_owned(), 3u32)
            ],
            "TLS payload: HTTP-fake должен быть отсеян фильтром"
        );
    }

    #[test]
    fn lua_desync_run_verdict_aggregation_and_instance_names() {
        // :1131: агрегация PASS→MODIFY→DROP = DROP; имена инстансов и
        // func_n — паритет :996/:1080.
        let dp = DesyncProfile {
            n: 7,
            lua_desync: vec![
                technique("a", RANGE_ALWAYS, RANGE_ALWAYS),
                technique("b", RANGE_ALWAYS, RANGE_ALWAYS),
            ],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync {
            verdicts: vec![VERDICT_MODIFY, VERDICT_DROP],
            ..Default::default()
        };
        let binding = driver_binding(None, None);
        let v = lua_desync_run(
            &mut mock,
            DesyncRun::from_ps(&ps),
            &dis,
            false,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_DROP); // DROP сильнее MODIFY
        // func_n: 1-based, по порядку обхода.
        assert_eq!(
            mock.calls,
            vec![("a".to_owned(), 1u32), ("b".to_owned(), 2u32)]
        );
        // Reconструкция НЕ запускалась (вердикт не MODIFY).
        assert!(mock.preserve_next_seen.is_none());
    }

    #[test]
    fn lua_desync_run_cancel_breaks_loop() {
        // :1156: execution_plan_cancel после первого вызова → обрыв.
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![
                technique("a", RANGE_ALWAYS, RANGE_ALWAYS),
                technique("b", RANGE_ALWAYS, RANGE_ALWAYS),
                technique("c", RANGE_ALWAYS, RANGE_ALWAYS),
            ],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync {
            cancel_after: Some(1),
            ..Default::default()
        };
        let binding = driver_binding(None, None);
        let v = lua_desync_run(
            &mut mock,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS);
        assert_eq!(mock.calls.len(), 1); // "b"/"c" пропущены
    }

    #[test]
    fn lua_desync_run_call_error_passes_unmodified() {
        // :1197-1201: ошибка вызова → PASS (даже если вердикт в очереди DROP).
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", RANGE_ALWAYS, RANGE_ALWAYS)],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync {
            verdicts: vec![VERDICT_DROP],
            err_at: Some(0),
            ..Default::default()
        };
        let binding = driver_binding(None, None);
        assert_eq!(
            lua_desync_run(
                &mut mock,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding
            ),
            VERDICT_PASS
        );
    }

    #[test]
    fn lua_desync_run_modify_reconstruct_branches() {
        // :1161-1189: MODIFY → реконструкция; успех → NOCSUM + mod_len;
        // провал → PASS. PRESERVE_NEXT уходит в бэкенд (:1177).
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", RANGE_ALWAYS, RANGE_ALWAYS)],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);

        // Успех.
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync {
            verdicts: vec![VERDICT_MODIFY | VERDICT_PRESERVE_NEXT],
            reconstruct_len: Some(5),
            ..Default::default()
        };
        let binding = driver_binding(None, None);
        let v = lua_desync_run(
            &mut mock,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        // Агрегация сохраняет PRESERVE_NEXT (:1131/:196), реконструкция
        // добавляет NOCSUM (:1187): 1|4|8.
        assert_eq!(v, VERDICT_MODIFY | VERDICT_PRESERVE_NEXT | VERDICT_NOCSUM);
        assert_eq!(handles.mod_len, 5);
        assert_eq!(mock.preserve_next_seen, Some(true)); // :1177

        // Провал реконструкции → PASS (:1179-1184).
        let mut ps2 = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps2.tpos = Some(positions_with_pc(10, 20));
        let mut buf2 = [0u8; 8];
        let mut handles2 = mk_handles(&mut buf2);
        let mut mock2 = MockDesync {
            verdicts: vec![VERDICT_MODIFY],
            ..Default::default() // reconstruct_len = None (провал)
        };
        let binding2 = driver_binding(None, None);
        assert_eq!(
            lua_desync_run(
                &mut mock2,
                DesyncRun::from_ps(&ps2),
                &dis,
                true,
                &mut handles2,
                b"",
                &binding2
            ),
            VERDICT_PASS
        );
        assert_eq!(handles2.mod_len, 0); // не обновлён
    }

    #[test]
    fn lua_desync_run_direction_selection_and_args_record() {
        // :976-977: (bIncoming ^ server) выбирает pos/rpos; запись
        // аргументов — паритет полей таблицы (:1036-1074).
        let dp = DesyncProfile {
            n: 3,
            lua_desync: vec![technique("a", RANGE_ALWAYS, RANGE_ALWAYS)],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);

        // (b_incoming=false, server=false) → pos=client, rpos=server.
        let track_a = Track::fresh();
        let key_a = ConnKey::extract(&dis).unwrap();
        let binding_a = driver_binding(Some(key_a), Some(track_a));
        let mut ps = mk_ps(false, &dp, None, L7Payload::TlsClientHello);
        ps.tpos = Some(positions_with_pc(10, 20));
        ps.fwmark = 0xABCD;
        ps.sdport = 443;
        ps.track_key = Some(key_a);
        let mut buf = [0u8; 8];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 1,
            replay_piece_count: 2,
            reasm_offset: 99,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut mock = MockDesync::default();
        lua_desync_run(
            &mut mock,
            DesyncRun::from_ps(&ps),
            &dis,
            false,
            &mut handles,
            b"12345",
            &binding_a,
        );
        assert_eq!(
            mock.prepared,
            Some(ArgsRecord {
                profile_n: 3,
                b_incoming: false,
                fwmark: 0xABCD,
                sdport: 443,
                replay_piece_count: 2,
                pos_pcounter: Some(10),  // client
                rpos_pcounter: Some(20), // server
                rdata_len: 5,
                has_track: true,
            })
        );

        // (b_incoming=true, server=true) → то же выборка: 1^1=0 →
        // pos=client.
        let track2 = Track::fresh();
        let key2 = ConnKey::extract(&dis).unwrap();
        let binding2 = driver_binding(Some(key2), Some(track2));
        let mut ps2 = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps2.tpos = Some(positions_with_pc(10, 20));
        ps2.track_key = Some(key2);
        let mut handles2 = DesyncHandles {
            applied: false,
            server: true,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut mock2 = MockDesync::default();
        lua_desync_run(
            &mut mock2,
            DesyncRun::from_ps(&ps2),
            &dis,
            true,
            &mut handles2,
            b"",
            &binding2,
        );
        assert_eq!(mock2.prepared.as_ref().unwrap().pos_pcounter, Some(10));
        assert_eq!(mock2.prepared.as_ref().unwrap().rpos_pcounter, Some(20));
    }

    #[test]
    fn lua_desync_run_pass2_voluntary_cutoff_skips_later_technique() {
        // :1083: добровольный cutoff, установленный для ПОСЛЕДНЕЙ техники
        // (эмуляция вызова instance_cutoff предыдущей), пропускает её
        // в pass 2; pass 1 при этом не затрагивает cutoff_all
        // (первая техника не cutoff → цепочка уже закрыта :1020-1021).
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![
                technique("a", RANGE_ALWAYS, RANGE_ALWAYS),
                technique("b", RANGE_ALWAYS, RANGE_ALWAYS),
            ],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut track = Track::fresh();
        track.lua_instance_cutoff.set("b_1_2", 1, false, true); // только IN
        let key = ConnKey::extract(&dis).unwrap();
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = Some(positions_with_pc(10, 20));
        ps.track_key = Some(key);
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        lua_desync_run(
            &mut mock,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        // Вызвана только "a": "b" добровольно отключена (IN-направление).
        assert_eq!(mock.calls, vec![("a".to_owned(), 1u32)]);
        // Флаг направления НЕ записан (cutoff_all=false — цепочка открыта).
        assert!(!binding.borrow().pool.track(&key).unwrap().b_lua_in_cutoff);
    }

    #[test]
    fn lua_desync_run_trackless_runs_without_cutoff_writes() {
        // Нет трека: instance_cutoff_check=false (гейт ctx->ctrack),
        // запись флага пропускаается (:1028), вызовы состоялись.
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", RANGE_ALWAYS, RANGE_ALWAYS)],
            ..Default::default()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(false, &dp, None, L7Payload::Unknown);
        ps.tpos = None; // нет ни tpos, ни трека → pos=NULL (:976)
        let mut buf = [0u8; 8];
        let mut handles = mk_handles(&mut buf);
        let mut mock = MockDesync::default();
        let binding = driver_binding(None, None);
        let v = lua_desync_run(
            &mut mock,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS);
        assert_eq!(mock.calls.len(), 1);
        assert!(!mock.prepared.as_ref().unwrap().has_track);
        assert_eq!(mock.prepared.as_ref().unwrap().pos_pcounter, None);
    }
}
