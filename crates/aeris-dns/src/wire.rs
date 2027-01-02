//! DNS wire format (RFC 1035 subset sufficient for stage 7): query
//! encode + response parse with name-compression pointers, typed errors,
//! fail-closed on any structural defect.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

/// DNS query type (subset needed for stage 7 resolution, fake-ip tests
/// and off-path DNSSEC fetching (P3-B): DS/DNSKEY queries carry the DO
/// bit and are issued by the resolver wiring, never parsed into
/// [`Record`] — answer parsing stays at the resolution subset).
///
/// AUD-T2-11: прикладное подмножество расширено до покрытия реле
/// (TXT/MX/SRV/PTR/SVCB — эталон `ServeMsg` не гейтует типы,
/// relay.go:88-109): эти типы до резолва НЕ отказывают.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Qtype {
    /// A record (IPv4).
    A = 1,
    /// CNAME.
    Cname = 5,
    /// PTR record (RFC 1035 §3.3.12) — domain name.
    Ptr = 12,
    /// MX record (RFC 1035 §3.3.3) — preference + exchange.
    Mx = 15,
    /// TXT record (RFC 1035 §3.3.14) — character-strings.
    Txt = 16,
    /// AAAA record (IPv6).
    Aaaa = 28,
    /// SRV record (RFC 2782) — priority + weight + port + target.
    Srv = 33,
    /// DS record (delegation signer) — off-path DNSSEC fetching only.
    Ds = 43,
    /// DNSKEY record — off-path DNSSEC fetching only.
    Dnskey = 48,
    /// SVCB record (RFC 9460) — RDATA идентична HTTPS; answers parse
    /// into [`RecordData::Svcb`] (тот же [`HttpsRecord`]).
    Svcb = 64,
    /// HTTPS record (RFC 9460) — ECH config resolution (A4.4); answers
    /// parse into [`RecordData::Https`] (SVCB resolution subset).
    Https = 65,
}

impl Qtype {
    /// Map a wire type number to [`Qtype`]; `None` for type numbers
    /// outside the modeled subset (callers fail closed).
    pub fn from_u16(rtype: u16) -> Option<Qtype> {
        match rtype {
            1 => Some(Qtype::A),
            5 => Some(Qtype::Cname),
            12 => Some(Qtype::Ptr),
            15 => Some(Qtype::Mx),
            16 => Some(Qtype::Txt),
            28 => Some(Qtype::Aaaa),
            33 => Some(Qtype::Srv),
            43 => Some(Qtype::Ds),
            48 => Some(Qtype::Dnskey),
            64 => Some(Qtype::Svcb),
            65 => Some(Qtype::Https),
            _ => None,
        }
    }
}

/// HTTPS/SVCB record (RFC 9460), resolution subset for ECH (A4.4):
/// priority + target + the `ech` parameter (SVCB key 5, raw
/// ECHConfigList bytes). Other SVCB parameters — AUD-T2-11: НЕ
/// отбрасываются при разборе, а сохраняются в [`HttpsRecord::params`]
/// (перекодирование без потерь: аудиторская форма «HTTPS с
/// `alpn=h2` теряла семь байт параметра»); structural defects in the
/// RDATA fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsRecord {
    /// SVCB priority (RFC 9460 §3.2.1).
    pub priority: u16,
    /// Target hostname (compression pointers resolved, dot-terminated
    /// as emitted by [`read_name`]).
    pub target: String,
    /// `ech` parameter value (SVCB key 5) — the raw ECHConfigList
    /// bytes (RFC 9460 §8.3 / draft-ietf-tls-esni); `None` when the
    /// record carries no ECH config.
    pub ech: Option<Vec<u8>>,
    /// Other SVCB parameters (AUD-T2-11): ключ + СЫРЫЕ байты значения
    /// (включая префикс длины — RFC 9460 §3.2.3) в исходном порядке;
    /// `ech` (ключ 5) — отдельное поле, здесь НЕ дублируется.
    /// Повторяющиеся ключи сохраняются как есть (перекодирование
    /// без потерь); семантика параметров — территория потребителя.
    pub params: Vec<(u16, Vec<u8>)>,
}

/// One parsed answer record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// IPv6 address.
    Aaaa(Ipv6Addr),
    /// Canonical name (compression pointers already resolved).
    Cname(String),
    /// PTR name (RFC 1035 §3.3.12; AUD-T2-11) — compression pointers
    /// resolved, как [`RecordData::Cname`].
    Ptr(String),
    /// MX record (RFC 1035 §3.3.3; AUD-T2-11): preference + exchange
    /// name.
    Mx {
        /// Routing preference (lower = preferred).
        preference: u16,
        /// Mail exchange name.
        exchange: String,
    },
    /// TXT character-strings (RFC 1035 §3.3.14; AUD-T2-11) —
    /// байт-точно (перекодирование без потерь: длина строки — 1
    /// байт, парсер даёт строки ≤255).
    Txt(Vec<Vec<u8>>),
    /// SRV record (RFC 2782; AUD-T2-11): priority + weight + port +
    /// target name.
    Srv {
        /// Priority.
        priority: u16,
        /// Weight.
        weight: u16,
        /// Port.
        port: u16,
        /// Target name.
        target: String,
    },
    /// SVCB record (RFC 9460; AUD-T2-11) — RDATA идентична HTTPS,
    /// тот же [`HttpsRecord`].
    Svcb(HttpsRecord),
    /// HTTPS/SVCB record (RFC 9460), ECH resolution subset (A4.4).
    Https(HttpsRecord),
}

/// One answer-section record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Owner name (decompressed).
    pub name: String,
    /// Record type.
    pub qtype: Qtype,
    /// TTL in seconds.
    pub ttl: u32,
    /// Payload.
    pub data: RecordData,
}

/// Parsed DNS response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResponse {
    /// Transaction id (echoed from the query).
    pub id: u16,
    /// RCODE (0 = NOERROR).
    pub rcode: u8,
    /// TC bit (RFC 1035 §4.1.1): the response was truncated and the
    /// client MUST retry over TCP (mihomo `dns/client.go` parity: the
    /// UDP schema retries on TC=1).
    pub truncated: bool,
    /// Answer-section records.
    pub answers: Vec<Record>,
}

/// Wire-level defects (fail-closed: never guess a broken message).
#[derive(Debug, Error)]
pub enum DnsWireError {
    /// Message shorter than the fixed header.
    #[error("dns: short header ({0} bytes)")]
    ShortHeader(usize),
    /// Question section truncated.
    #[error("dns: truncated question section")]
    TruncatedQuestion,
    /// Answer RR failed to parse (type/class/rdlen/name).
    #[error("dns: malformed answer record")]
    MalformedRecord,
    /// Name-compression pointer loop (fail-closed guard, RFC 1035 §6.1).
    #[error("dns: name pointer loop")]
    PointerLoop,
    /// Unsupported query type requested at encode time.
    #[error("dns: unsupported qtype for encode")]
    UnsupportedQtype,
    /// AUD-T2-25: (qtype, RDATA) пары не соответствуют друг другу —
    /// например, qtype=HTTPS с адресным RDATA (аудиторская форма
    /// «Type 65 с четырьмя октетами адреса»). Некорректная пара
    /// отказывает на кодировании, а не уходит клиенту мусором.
    #[error("dns: record type/RDATA mismatch (type {0:?})")]
    RecordTypeMismatch(Qtype),
    /// The message carries QR=1 — a response, never a query (этап 12,
    /// срез 12-10-ii: the hijack relay parses the QUERY direction; a
    /// response-shaped message at the query entry fails closed).
    #[error("dns: message is not a query (QR set)")]
    NotAQuery,
    /// QDCOUNT=0 at the query entry — a question-less message (этап
    /// 12, срез 12-10-ii: RFC 1035 §4.1.1 requires one question for a
    /// query; fail closed).
    #[error("dns: query carries no question")]
    EmptyQuestion,
}

/// Encode a query requesting DNSSEC records: EDNS0 OPT with the DO bit
/// set (RFC 6891 §6.1.3, flags bit 15), advertised UDP payload size
/// 1232 bytes (RFC 6891 recommendation). No ECS option.
pub fn encode_query_do(id: u16, name: &str, qtype: Qtype) -> Result<Vec<u8>, DnsWireError> {
    let mut out = Vec::with_capacity(12 + name.len() + 4 + 11);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    // Root name: a single zero-length label (RFC 1035 §3.1) — needed for
    // off-path DNSKEY fetches of the root zone (P3-B). Any other name is
    // encoded label-wise; empty labels are rejected.
    if name == "." {
        out.push(0);
    } else {
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsWireError::MalformedRecord);
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }
    out.extend_from_slice(&(qtype as u16).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    out[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
    // OPT pseudo-record: root name, type 41, CLASS = payload size 1232,
    // RDLEN = 0, TTL carries the DO flag in its low 16 bits: 0x00008000
    // (RFC 6891 FLAGS field; empirically confirmed against dns.google and
    // 1.1.1.1 on 23.12 — the 0x00800000 placement yields empty answers).
    out.push(0); // root name
    out.extend_from_slice(&41u16.to_be_bytes()); // OPT type
    out.extend_from_slice(&1232u16.to_be_bytes()); // CLASS = payload size
    out.extend_from_slice(&0x0000_8000u32.to_be_bytes()); // TTL = DO flag
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLEN
    Ok(out)
}

/// Encode a DNS query message (RFC 1035, one question, no EDNS).
pub fn encode_query(id: u16, name: &str, qtype: Qtype) -> Result<Vec<u8>, DnsWireError> {
    encode_query_inner(id, name, qtype, None)
}

/// Plain-DNS query parity with the reference stack: miekg/dns
/// `D.Client{UDPSize: 4096}` (mihomo `dns/client.go`) advertises an
/// EDNS0 OPT record with a 4096-byte UDP payload so large answers
/// (DNSSEC, TXT bundles) fit in one datagram instead of forcing the
/// TC=1 → TCP retry path. No DO bit, no options.
pub fn encode_query_plain(id: u16, name: &str, qtype: Qtype) -> Result<Vec<u8>, DnsWireError> {
    let mut out = encode_query_inner(id, name, qtype, None)?;
    out[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
    // OPT pseudo-record: root name, type 41, CLASS = requested UDP
    // payload size, TTL = 0 (no flags), RDLEN = 0.
    out.push(0); // root name
    out.extend_from_slice(&41u16.to_be_bytes()); // OPT type
    out.extend_from_slice(&4096u16.to_be_bytes()); // CLASS = payload size
    out.extend_from_slice(&0u32.to_be_bytes()); // TTL (no EDNS flags)
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLEN
    Ok(out)
}

/// Synthesize the response for an `rcode://` endpoint (mihomo
/// `dns/rcode.go` parity): echo the query message with QR set and the
/// requested RCODE in the flags low nibble; question and any additional
/// section (e.g. the EDNS0 OPT of a plain query) pass through
/// unchanged, answer/authority counts stay as sent. Pure function —
/// no network involved.
pub fn encode_rcode_response(query: &[u8], rcode: u8) -> Result<Vec<u8>, DnsWireError> {
    if query.len() < 12 {
        return Err(DnsWireError::ShortHeader(query.len()));
    }
    if rcode > 0x0F {
        return Err(DnsWireError::MalformedRecord);
    }
    let mut out = query.to_vec();
    out[2] |= 0x80; // QR = response
    out[3] = rcode; // AA/TC clear, RCODE = requested
    Ok(out)
}

/// Encode a query with an EDNS Client Subnet option (RFC 7871 §6,
/// ECS option code 8, family 1 / IPv4). `prefix_len` is the truncated
/// address length advertised to the server (0..=32). Mihomo/Clash use
/// ECS for CDN-aware routing; servers ignore it gracefully.
pub fn encode_query_ecs(
    id: u16,
    name: &str,
    qtype: Qtype,
    addr: std::net::Ipv4Addr,
    prefix_len: u8,
) -> Result<Vec<u8>, DnsWireError> {
    if prefix_len > 32 {
        return Err(DnsWireError::MalformedRecord);
    }
    encode_query_inner(id, name, qtype, Some((addr, prefix_len)))
}

fn encode_query_inner(
    id: u16,
    name: &str,
    qtype: Qtype,
    ecs: Option<(std::net::Ipv4Addr, u8)>,
) -> Result<Vec<u8>, DnsWireError> {
    let mut out = Vec::with_capacity(12 + name.len() + 4);
    out.extend_from_slice(&id.to_be_bytes());
    // Standard query, recursion desired, no error.
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 8]); // counts below patched after question
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    // Name labels; the root name is a single zero-length label
    // (RFC 1035 §3.1), needed for root-zone DNSKEY fetches (P3-B).
    if name == "." {
        out.push(0);
    } else {
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsWireError::MalformedRecord);
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0); // root label
    }
    out.extend_from_slice(&(qtype as u16).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    if let Some((addr, prefix_len)) = ecs {
        // OPT pseudo-record (RFC 6891): root name, type 41,
        // CLASS = requested prefix length, TTL = 0, RDLEN = option len.
        let mut opt = Vec::with_capacity(12);
        opt.extend_from_slice(&8u16.to_be_bytes()); // option code ECS
        opt.extend_from_slice(&8u16.to_be_bytes()); // option length (below)
        opt.extend_from_slice(&1u16.to_be_bytes()); // family 1 (IPv4)
        opt.push(prefix_len); // source prefix length
        opt.push(0); // scope prefix length
        opt.extend_from_slice(&addr.octets());
        out.push(0); // root name
        out.extend_from_slice(&41u16.to_be_bytes()); // OPT type
        out.extend_from_slice(&(prefix_len as u16).to_be_bytes()); // CLASS = subnet size
        out.extend_from_slice(&0u32.to_be_bytes()); // TTL
        out.extend_from_slice(&(opt.len() as u16).to_be_bytes());
        out.extend_from_slice(&opt);
        out[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
    }
    Ok(out)
}

/// Read a domain name starting at `pos`, following compression pointers.
/// Returns the decompressed name and the position after the name as it
/// appears in the message (i.e. past the first label sequence, pointers
/// consumed mid-stream are allowed by the format).
pub(crate) fn read_name(msg: &[u8], mut pos: usize) -> Result<(String, usize), DnsWireError> {
    let mut out = String::new();
    let mut jumps = 0usize;
    let mut end_pos = pos;
    let mut first = true;
    loop {
        if pos >= msg.len() {
            return Err(DnsWireError::TruncatedQuestion);
        }
        let len = msg[pos] as usize;
        if len == 0 {
            pos += 1;
            if first {
                end_pos = pos;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer: next 6 bits + next byte = offset.
            if pos + 1 >= msg.len() {
                return Err(DnsWireError::TruncatedQuestion);
            }
            let offset = ((len & 0x3F) << 8) | msg[pos + 1] as usize;
            if offset >= msg.len() {
                return Err(DnsWireError::MalformedRecord);
            }
            jumps += 1;
            if jumps > 32 {
                return Err(DnsWireError::PointerLoop);
            }
            if first {
                // End position is right after the 2-byte pointer pair,
                // NOT after the followed offset (RFC 1035 §6.1.2).
                end_pos = pos + 2;
            }
            pos = offset;
            continue;
        }
        if len > 63 {
            return Err(DnsWireError::MalformedRecord);
        }
        if pos + 1 + len > msg.len() {
            return Err(DnsWireError::TruncatedQuestion);
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(&msg[pos + 1..pos + 1 + len]));
        pos += 1 + len;
        first = false;
    }
    if out.is_empty() {
        return Err(DnsWireError::MalformedRecord);
    }
    Ok((out, end_pos.max(pos)))
}

/// Parse SVCB/HTTPS RDATA (RFC 9460 §3.2): priority (BE16) + target
/// name (compression pointers allowed) + SVCB parameter loop
/// (key BE16, length BE16, value). The `ech` parameter (key 5) is
/// extracted as raw bytes; other parameters are skipped. Structural
/// defects (truncated priority/target/parameter) fail closed.
///
/// `pos` is the RDATA start; `end` is the exclusive RDATA end (the
/// caller has already bounds-checked `pos + rdlen <= msg.len()`).
fn parse_svcb_rdata(msg: &[u8], pos: usize, end: usize) -> Result<HttpsRecord, DnsWireError> {
    if pos + 2 > end {
        return Err(DnsWireError::MalformedRecord);
    }
    let priority = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    let mut pos = pos + 2;
    // Target name (RFC 9460 §3.2.1): a bare root label is the owner
    // alias "."; read_name rejects empty names, so handle it locally.
    // Any other target is a normal name — compression pointers allowed
    // (they may reference any offset in the message, so name parsing
    // stays message-bounded; strictness comes from the `next > end`
    // check below, which rejects uncompressed labels straddling the
    // RDATA end and pointer pairs truncated by it).
    let (target, next) = if pos < end && msg[pos] == 0 {
        (".".to_string(), pos + 1)
    } else {
        read_name(msg, pos)?
    };
    if next > end {
        return Err(DnsWireError::MalformedRecord);
    }
    pos = next;
    let mut ech = None;
    // AUD-T2-11: прочие параметры — дословно (ключ + сырые байты
    // значения с префиксом длины) в исходном порядке; `ech` (ключ 5)
    // — отдельное поле (потребитель ECH), здесь НЕ дублируется.
    let mut params: Vec<(u16, Vec<u8>)> = Vec::new();
    while pos < end {
        if pos + 4 > end {
            return Err(DnsWireError::MalformedRecord);
        }
        let key = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let len = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        pos += 4;
        if pos + len > end {
            return Err(DnsWireError::MalformedRecord);
        }
        if key == 5 {
            ech = Some(msg[pos..pos + len].to_vec());
        } else {
            params.push((key, msg[pos..pos + len].to_vec()));
        }
        pos += len;
    }
    Ok(HttpsRecord {
        priority,
        target,
        ech,
        params,
    })
}

/// [`read_name`] с легальной root-меткой: голый `0x00` — имя «.»
/// (RFC 1035 §3.1); [`read_name`] пустое имя отвергает, а корневые
/// MX-exchange/SRV-target/PTR легальны (паритет локальной обработки
/// target в [`parse_svcb_rdata`]).
fn read_name_or_root(msg: &[u8], pos: usize) -> Result<(String, usize), DnsWireError> {
    if pos < msg.len() && msg[pos] == 0 {
        return Ok((".".to_string(), pos + 1));
    }
    read_name(msg, pos)
}

/// Parse a DNS response message (header + question + answers).
pub fn parse_response(msg: &[u8]) -> Result<DnsResponse, DnsWireError> {
    if msg.len() < 12 {
        return Err(DnsWireError::ShortHeader(msg.len()));
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let rcode = msg[3] & 0x0F;
    // TC bit lives in the flags low byte (msg[2]), bit 0x02 (RFC 1035
    // §4.1.1). Surfed so the orchestrator can retry truncated UDP
    // answers over TCP (mihomo client.go parity).
    let truncated = msg[2] & 0x02 != 0;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);

    // Skip the question section.
    let mut pos = 12;
    let (_, next) = read_name(msg, pos)?;
    pos = next + 4; // QTYPE + QCLASS
    if pos > msg.len() {
        return Err(DnsWireError::TruncatedQuestion);
    }

    let mut answers = Vec::with_capacity(ancount as usize);
    for _ in 0..ancount {
        let (name, p) = read_name(msg, pos)?;
        pos = p;
        if pos + 10 > msg.len() {
            return Err(DnsWireError::MalformedRecord);
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let ttl = u32::from_be_bytes([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            return Err(DnsWireError::MalformedRecord);
        }
        let data = match rtype {
            1 if rdlen == 4 => RecordData::A(Ipv4Addr::new(
                msg[pos],
                msg[pos + 1],
                msg[pos + 2],
                msg[pos + 3],
            )),
            28 if rdlen == 16 => {
                let bytes: [u8; 16] = msg[pos..pos + 16]
                    .try_into()
                    .expect("rdlen == 16 checked above");
                RecordData::Aaaa(Ipv6Addr::from(bytes))
            }
            5 => {
                let (cname, _) = read_name(msg, pos)?;
                RecordData::Cname(cname)
            }
            // AUD-T2-11: прикладное подмножество реле (TXT/MX/SRV/
            // PTR/SVCB) — парсится (эталон ServeMsg не гейтует типы).
            12 => {
                let (ptr, _) = read_name_or_root(msg, pos)?;
                RecordData::Ptr(ptr)
            }
            15 if rdlen >= 2 => {
                let preference = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
                let (exchange, _) = read_name_or_root(msg, pos + 2)?;
                RecordData::Mx {
                    preference,
                    exchange,
                }
            }
            16 => {
                // TXT (RFC 1035 §3.3.14): character-strings
                // (длина-префикс, 1 байт); байт-точно.
                let txt_end = pos + rdlen;
                let mut strings: Vec<Vec<u8>> = Vec::new();
                let mut p = pos;
                while p < txt_end {
                    if p + 1 > txt_end {
                        return Err(DnsWireError::MalformedRecord);
                    }
                    let len = msg[p] as usize;
                    p += 1;
                    if p + len > txt_end {
                        return Err(DnsWireError::MalformedRecord);
                    }
                    strings.push(msg[p..p + len].to_vec());
                    p += len;
                }
                RecordData::Txt(strings)
            }
            33 if rdlen >= 6 => {
                let priority = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
                let weight = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
                let port = u16::from_be_bytes([msg[pos + 4], msg[pos + 5]]);
                let (target, _) = read_name_or_root(msg, pos + 6)?;
                RecordData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            64 => RecordData::Svcb(parse_svcb_rdata(msg, pos, pos + rdlen)?),
            65 => RecordData::Https(parse_svcb_rdata(msg, pos, pos + rdlen)?),
            _ => {
                // Unknown type: keep the record only if harmless? No —
                // fail-closed per D-36 would reject the whole message;
                // instead we skip it but surface nothing (answers with
                // other types are not used by stage 7 resolution).
                pos += rdlen;
                continue;
            }
        };
        answers.push(Record {
            name,
            qtype: match rtype {
                1 => Qtype::A,
                5 => Qtype::Cname,
                12 => Qtype::Ptr,
                15 => Qtype::Mx,
                16 => Qtype::Txt,
                33 => Qtype::Srv,
                64 => Qtype::Svcb,
                65 => Qtype::Https,
                // The only remaining reachable type at this point is
                // 28 (the data match above skipped every other rtype).
                _ => Qtype::Aaaa,
            },
            ttl,
            data,
        });
        pos += rdlen;
    }

    Ok(DnsResponse {
        id,
        rcode,
        truncated,
        answers,
    })
}

/// Does the question section of `msg` echo `(name, qtype)`?
///
/// Audit DNS-SEC-1 verification helper (RFC 5452 §11 defense in depth):
/// a response whose question does not match the query we sent is a
/// spoofing indicator and MUST NOT be accepted. Name comparison is
/// case-insensitive (DNS labels, RFC 1035 §2.3.3); both sides are
/// label-form without a trailing root dot (what [`encode_query`] and
/// [`read_name`] produce). `QDCOUNT == 0` never matches.
pub(crate) fn question_matches(msg: &[u8], name: &str, qtype: Qtype) -> Result<bool, DnsWireError> {
    if msg.len() < 12 {
        return Err(DnsWireError::ShortHeader(msg.len()));
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return Ok(false);
    }
    let (qname, next) = read_name(msg, 12)?;
    if next + 4 > msg.len() {
        return Err(DnsWireError::TruncatedQuestion);
    }
    let qtype_wire = u16::from_be_bytes([msg[next], msg[next + 1]]);
    Ok(qname.eq_ignore_ascii_case(name) && qtype_wire == qtype as u16)
}

/// Convenience: first A record as an IPv4 address.
pub fn first_a(resp: &DnsResponse) -> Option<Ipv4Addr> {
    resp.answers.iter().find_map(|r| match &r.data {
        RecordData::A(ip) => Some(*ip),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// the query direction + the relay response encoding (этап 12, срез
// 12-10-ii — the dns-hijack relay surfaces; the `parse_response`
// siblings)
// ---------------------------------------------------------------------------

/// The parsed DNS query (the hijack-relay entry — the
/// [`parse_response`] sibling for the QUERY direction; этап 12, срез
/// 12-10-ii). The wire format stays in this crate's territory (the
/// module docs): the relay machine (aeris-core `dns_relay`) consumes
/// this surface — NEVER re-implements the wire format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    /// The transaction id (the response echoes it — RFC 1035 §4.1.1).
    pub id: u16,
    /// The queried name (label-form, compression pointers resolved —
    /// the [`read_name`] form: no trailing root dot).
    pub name: String,
    /// The wire qtype number (the relay decides the subset — a typed
    /// [`Qtype`] would silently drop the unmodeled types; the relay
    /// refuses them honestly instead).
    pub qtype: u16,
    /// The wire qclass number (IN=1 in practice; carried verbatim —
    /// the relay never guesses a class).
    pub qclass: u16,
}

/// Parse a DNS query message (header + question; этап 12, срез
/// 12-10-ii — the [`parse_response`] sibling). Fail-closed on any
/// structural defect (the house discipline: never guess a broken
/// message): a short header, a QR=1 message (a response, never a
/// query), QDCOUNT=0, a truncated question or a bad name all refuse
/// with the typed error — the diagnostics NEVER carry the message
/// bytes (AGENTS §2).
pub fn parse_query(msg: &[u8]) -> Result<DnsQuery, DnsWireError> {
    if msg.len() < 12 {
        return Err(DnsWireError::ShortHeader(msg.len()));
    }
    if msg[2] & 0x80 != 0 {
        return Err(DnsWireError::NotAQuery);
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return Err(DnsWireError::EmptyQuestion);
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let (name, next) = read_name(msg, 12)?;
    if next + 4 > msg.len() {
        return Err(DnsWireError::TruncatedQuestion);
    }
    let qtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
    let qclass = u16::from_be_bytes([msg[next + 2], msg[next + 3]]);
    Ok(DnsQuery {
        id,
        name,
        qtype,
        qclass,
    })
}

/// Пропустить имя, начиная с `pos`: конец кодирования имени — root
/// (pos+1) ИЛИ пара указателя (pos+2); метки обходятся, указатели
/// ведутся для валидации (дефект → `None`). [`read_name`] НЕ
/// используется: он отказывает root-метку (владелец OPT — root,
/// RFC 6891 §6.1.2), а его `end_pos` хрупок для частичного
/// сжатия (метки+указатель) — обходу нужна строгая арифметика
/// позиций. `None` — структурный дефект.
fn skip_name(msg: &[u8], pos: usize) -> Option<usize> {
    let mut walk = pos;
    let mut end: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        if walk >= msg.len() {
            return None;
        }
        let len = msg[walk] as usize;
        if len == 0 {
            // Root-метка — конец кодирования имени.
            return Some(end.unwrap_or(walk + 1));
        }
        if len & 0xC0 == 0xC0 {
            // Указатель: кодирование текущего имени заканчивается
            // парой (RFC 1035 §6.1.2); цель ведётся для валидации.
            if end.is_none() {
                end = Some(walk + 2);
            }
            if walk + 1 >= msg.len() {
                return None;
            }
            let offset = ((len & 0x3F) << 8) | msg[walk + 1] as usize;
            if offset >= msg.len() {
                return None;
            }
            jumps += 1;
            if jumps > 32 {
                return None; // петля указателей — дефект
            }
            walk = offset;
            continue;
        }
        if len > 63 {
            return None;
        }
        walk = walk.checked_add(1)?.checked_add(len)?;
        if walk > msg.len() {
            return None;
        }
    }
}

/// Пропустить одну ресурсную запись, начиная с `pos`: имя + фикс
/// 10 байт (TYPE/CLASS/TTL/RDLEN) + RDATA. `None` — структурный
/// дефект (хелпер обхода [`advertised_udp_size`]).
fn skip_record(msg: &[u8], pos: usize) -> Option<usize> {
    let next = skip_name(msg, pos)?;
    let fixed_end = next.checked_add(10)?; // TYPE(2)+CLASS(2)+TTL(4)+RDLEN(2)
    if fixed_end > msg.len() {
        return None;
    }
    let rdlen = u16::from_be_bytes([msg[next + 8], msg[next + 9]]) as usize;
    let end = fixed_end.checked_add(rdlen)?;
    if end > msg.len() {
        return None;
    }
    Some(end)
}

/// The EDNS(0) UDP payload size advertised by the query sender
/// (AUD-T2-10; паритет mihomo `RequestUDPSize` — `relay.go:20-27`).
///
/// Scans the ADDITIONAL section for an OPT pseudo-record (type 41):
/// the payload size rides in the RR CLASS field (RFC 6891 §6.1.2).
/// `None` — «не анонсировано»: ARCOUNT=0, OPT отсутствует ИЛИ обход
/// наткнулся на структурный дефект. Size-подсказка — оптимизация,
/// НЕ идентичность (в отличие от секции вопроса): дефект здесь НЕ
/// отклоняет запрос — вызывающая сторона деградирует до пола 512
/// (политика реле), никогда до дропа.
///
/// Предусловие: байты, которые [`parse_query`] уже принял (QR=0,
/// вопрос цел); на чужой форме обход читает сообщение как придётся —
/// результат всё равно `Option` (паник нет). Заметка: собственный
/// ECS-энкодер Aeris (`encode_query_ecs`) кладёт длину префикса в
/// OPT CLASS (историческая форма, ≤32) — такой анонс читается как
/// <512 и зажимается полом RFC 6891 §6.1.2 на стороне политики.
pub fn advertised_udp_size(query: &[u8]) -> Option<u16> {
    if query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;

    // Секция вопроса: имя + QTYPE + QCLASS на запись.
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_name(query, pos)?.checked_add(4)?;
        if pos > query.len() {
            return None;
        }
    }
    // Ответ + авторитет: обход записей (в запросе обычно пусты).
    for _ in 0..ancount + nscount {
        pos = skip_record(query, pos)?;
    }
    // ADDITIONAL: первая OPT-запись побеждает (RFC 6891 — их может
    // быть не более одной).
    for _ in 0..arcount {
        let next = skip_name(query, pos)?;
        let fixed_end = next.checked_add(10)?; // TYPE(2)+CLASS(2)+TTL(4)+RDLEN(2)
        if fixed_end > query.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rclass = u16::from_be_bytes([query[next + 2], query[next + 3]]);
        if rtype == 41 {
            return Some(rclass); // OPT CLASS = UDP payload size
        }
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        pos = fixed_end.checked_add(rdlen)?;
        if pos > query.len() {
            return None;
        }
    }
    None
}

/// Encode the relay response for a hijacked query (этап 12, срез
/// 12-10-ii — mihomo `relayDnsPacket` parity: the internal resolver
/// answer rides BACK into the captured connection/packet). The
/// discipline:
///
/// - the transaction id ECHOES the query (NEVER [`DnsResponse::id`] —
///   the synthetic layers answer with id 0; the hijack transaction
///   identity is the client's);
/// - the question section echoes the ORIGINAL query bytes verbatim
///   (the transaction shape stays the client's);
/// - the flags carry QR=1 + the echoed RD bit + the answer rcode/TC;
/// - the answers encode label-wise (NO compression — an optimization,
///   not an identity; clients accept uncompressed owner names);
/// - fail-closed on any structural defect; diagnostics never carry
///   the message bytes.
///
/// The UDP-size discipline (AUD-T2-10) lives in
/// [`encode_response_udp`]: THIS entry is the unlimited form (TCP
/// relay parity — `RelayDnsConn` зовёт с `maxSize=0`).
pub fn encode_response(query: &[u8], resp: &DnsResponse) -> Result<Vec<u8>, DnsWireError> {
    encode_response_impl(query, resp, None)
}

/// UDP-size-limited encoding of the relay response (AUD-T2-10;
/// паритет mihomo `relayDnsPacket` + `Truncate` — `relay.go:101-108`).
///
/// `max_size` — потолок байт DATAGRAMMY payload (политика живёт в
/// aeris-core `dns_relay`: EDNS-анонс клиента — или 512 без OPT,
/// [`advertised_udp_size`] — под жёстким потолком реле
/// `SAFE_DNS_PACKET_SIZE`). Полный ответ, не помещающийся в
/// потолок, ОТБРАСЫВАЕТ ХВОСТ записей (с хвоста — деградация формы,
/// НЕ идентичность: паритет `Truncate`), и TC выставляется
/// (RFC 1035 §4.1.1 — клиент повторит по TCP).
///
/// Floor обещания: если заголовок+вопрос сами не помещаются в
/// `max_size`, отбрасывать нечего — сообщение остаётся минимальной
/// формы с TC=1 (эталонный `Truncate` тоже трогает только записи).
///
/// All other disciplines of [`encode_response`] apply verbatim.
pub fn encode_response_udp(
    query: &[u8],
    resp: &DnsResponse,
    max_size: usize,
) -> Result<Vec<u8>, DnsWireError> {
    encode_response_impl(query, resp, Some(max_size))
}

fn encode_response_impl(
    query: &[u8],
    resp: &DnsResponse,
    max_size: Option<usize>,
) -> Result<Vec<u8>, DnsWireError> {
    if query.len() < 12 {
        return Err(DnsWireError::ShortHeader(query.len()));
    }
    if resp.rcode > 0x0F {
        return Err(DnsWireError::MalformedRecord);
    }
    if resp.answers.len() > u16::MAX as usize {
        return Err(DnsWireError::MalformedRecord);
    }
    // Question section: validate + locate the raw echo span.
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return Err(DnsWireError::EmptyQuestion);
    }
    let (_, next) = read_name(query, 12)?;
    if next + 4 > query.len() {
        return Err(DnsWireError::TruncatedQuestion);
    }
    let question_end = next + 4;

    let mut out = Vec::with_capacity(query.len() + 64);
    out.extend_from_slice(&query[0..2]); // the transaction id echo
    let rd = query[2] & 0x01;
    out.push(0x80 | rd); // QR + RD; TC зашивается ниже (по факту отбрасывания)
    out.push(resp.rcode);
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT — зашивается ниже
    out.extend_from_slice(&[0u8; 4]); // NSCOUNT = ARCOUNT = 0
    out.extend_from_slice(&query[12..question_end]);

    // Ответы: поштучно; под лимитом хвост, не помещающийся в
    // потолок, отбрасывается (TC — зашивается ниже).
    let mut truncated = resp.truncated;
    let mut kept = 0usize;
    for record in &resp.answers {
        let before = out.len();
        encode_record(&mut out, record)?;
        if max_size.is_some_and(|max| out.len() > max) {
            out.truncate(before);
            truncated = true;
            break;
        }
        kept += 1;
    }
    out[6..8].copy_from_slice(&(kept as u16).to_be_bytes());
    if truncated {
        out[2] |= 0x02;
    }
    Ok(out)
}

/// Encode one label-wise name (the root label class — the same form
/// as [`encode_query_inner`]; empty/over-long labels refuse).
fn encode_name(out: &mut Vec<u8>, name: &str) -> Result<(), DnsWireError> {
    if name == "." {
        out.push(0);
        return Ok(());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsWireError::MalformedRecord);
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Encode one answer record (name + type/class/ttl/rdlength + RDATA;
/// подмножество модели — A/AAAA/CNAME/PTR/MX/TXT/SRV/SVCB/HTTPS;
/// AUD-T2-11). AUD-T2-25: пара (qtype, RDATA) проверяется строго —
/// легитимная пара кодируется, несоответствие (например, qtype=HTTPS
/// с адресным RDATA) отказывает с [`DnsWireError::RecordTypeMismatch`],
/// а не кодируется мусором; Ds/Dnskey вне набора ответа →
/// [`DnsWireError::UnsupportedQtype`].
fn encode_record(out: &mut Vec<u8>, record: &Record) -> Result<(), DnsWireError> {
    encode_name(out, &record.name)?;
    // AUD-T2-25: строгая пара (qtype, RDATA) — fail-closed на
    // несоответствии (поля Record независимы; согласованность
    // обеспечивает каждый производитель, гейт — последний рубеж).
    // Аудиторская форма «Type 65 с четырьмя октетами адреса»
    // отказывает ЗДЕСЬ, а не уходит клиенту мусором.
    let rtype = match (record.qtype, &record.data) {
        (Qtype::A, RecordData::A(_)) => 1u16,
        (Qtype::Cname, RecordData::Cname(_)) => 5,
        (Qtype::Ptr, RecordData::Ptr(_)) => 12,
        (Qtype::Mx, RecordData::Mx { .. }) => 15,
        (Qtype::Txt, RecordData::Txt(_)) => 16,
        (Qtype::Aaaa, RecordData::Aaaa(_)) => 28,
        (Qtype::Srv, RecordData::Srv { .. }) => 33,
        (Qtype::Svcb, RecordData::Svcb(_)) => 64,
        (Qtype::Https, RecordData::Https(_)) => 65,
        // Ds/Dnskey — вне набора ответа (только off-path DNSSEC
        // fetching); исторический контракт отказа сохранён.
        (Qtype::Ds, _) | (Qtype::Dnskey, _) => return Err(DnsWireError::UnsupportedQtype),
        (qtype, _) => return Err(DnsWireError::RecordTypeMismatch(qtype)),
    };
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
    out.extend_from_slice(&record.ttl.to_be_bytes());
    // The RDATA into a scratch (rdlength precedes the payload).
    let mut rdata = Vec::new();
    match &record.data {
        RecordData::A(ip) => rdata.extend_from_slice(&ip.octets()),
        RecordData::Aaaa(ip) => rdata.extend_from_slice(&ip.octets()),
        RecordData::Cname(name) => encode_name(&mut rdata, name)?,
        RecordData::Ptr(name) => encode_name(&mut rdata, name)?,
        RecordData::Mx {
            preference,
            exchange,
        } => {
            rdata.extend_from_slice(&preference.to_be_bytes());
            encode_name(&mut rdata, exchange)?;
        }
        RecordData::Txt(strings) => {
            // AUD-T2-11: длина character-string — 1 байт
            // (RFC 1035 §3.3.14); строки >255 байт отказывают
            // (парсер таких не порождает — round-trip безопасен).
            for s in strings {
                let len = u8::try_from(s.len()).map_err(|_| DnsWireError::MalformedRecord)?;
                rdata.push(len);
                rdata.extend_from_slice(s);
            }
        }
        RecordData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            rdata.extend_from_slice(&priority.to_be_bytes());
            rdata.extend_from_slice(&weight.to_be_bytes());
            rdata.extend_from_slice(&port.to_be_bytes());
            encode_name(&mut rdata, target)?;
        }
        RecordData::Svcb(h) | RecordData::Https(h) => {
            rdata.extend_from_slice(&h.priority.to_be_bytes());
            encode_name(&mut rdata, &h.target)?;
            if let Some(ech) = &h.ech {
                let ech_len =
                    u16::try_from(ech.len()).map_err(|_| DnsWireError::MalformedRecord)?;
                rdata.extend_from_slice(&5u16.to_be_bytes()); // SVCB key 5 (ech)
                rdata.extend_from_slice(&ech_len.to_be_bytes());
                rdata.extend_from_slice(ech);
            }
            // AUD-T2-11: прочие параметры — дословно (ключ + длина +
            // сырые значение; перекодирование без потерь).
            for (key, value) in &h.params {
                rdata.extend_from_slice(&key.to_be_bytes());
                let value_len =
                    u16::try_from(value.len()).map_err(|_| DnsWireError::MalformedRecord)?;
                rdata.extend_from_slice(&value_len.to_be_bytes());
                rdata.extend_from_slice(value);
            }
        }
    }
    let rdlen = u16::try_from(rdata.len()).map_err(|_| DnsWireError::MalformedRecord)?;
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&rdata);
    Ok(())
}

/// Convenience: first AAAA record.
pub fn first_aaaa(resp: &DnsResponse) -> Option<Ipv6Addr> {
    resp.answers.iter().find_map(|r| match &r.data {
        RecordData::Aaaa(ip) => Some(*ip),
        _ => None,
    })
}

/// Convenience: resolve to an `IpAddr` (A preferred).
pub fn first_addr(resp: &DnsResponse) -> Option<IpAddr> {
    first_a(resp)
        .map(IpAddr::V4)
        .or_else(|| first_aaaa(resp).map(IpAddr::V6))
}

/// Convenience: first HTTPS record carrying an `ech` parameter (A4.4 —
/// ECH config resolution; mihomo `dns/resolver.go` ResolveECH answer
/// loop: first `*dns.HTTPS` with `*dns.SVCBECHConfig` wins).
pub fn first_ech(resp: &DnsResponse) -> Option<Vec<u8>> {
    resp.answers.iter().find_map(|r| match &r.data {
        RecordData::Https(h) => h.ech.clone(),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qtype_from_u16_maps_modeled_subset() {
        // P3-B: DS/DNSKEY exist for off-path fetching; anything else
        // outside the modeled subset fails closed (None).
        assert_eq!(Qtype::from_u16(1), Some(Qtype::A));
        assert_eq!(Qtype::from_u16(5), Some(Qtype::Cname));
        // AUD-T2-11: прикладное подмножество реле.
        assert_eq!(Qtype::from_u16(12), Some(Qtype::Ptr));
        assert_eq!(Qtype::from_u16(15), Some(Qtype::Mx));
        assert_eq!(Qtype::from_u16(16), Some(Qtype::Txt));
        assert_eq!(Qtype::from_u16(28), Some(Qtype::Aaaa));
        assert_eq!(Qtype::from_u16(33), Some(Qtype::Srv));
        assert_eq!(Qtype::from_u16(43), Some(Qtype::Ds));
        assert_eq!(Qtype::from_u16(48), Some(Qtype::Dnskey));
        assert_eq!(Qtype::from_u16(64), Some(Qtype::Svcb));
        assert_eq!(Qtype::from_u16(2), None);
        assert_eq!(Qtype::from_u16(35), None, "NAPTR — вне модели");
        assert_eq!(Qtype::from_u16(255), None);
        // Wire values are stable (RFC 1035 / RFC 4034 / RFC 2538).
        assert_eq!(Qtype::Ds as u16, 43);
        assert_eq!(Qtype::Dnskey as u16, 48);
    }

    #[test]
    fn mismatched_type_rdata_pair_refuses_encoding() {
        // AUD-T2-25 (аудиторская форма): qtype=HTTPS с адресным
        // RDATA — некорректная пара («Type 65 + четыре октета
        // адреса») отказывает на кодировании, а не уходит клиенту.
        let query = encode_query(0x1234, "example.test", Qtype::Https).expect("query");
        let resp = DnsResponse {
            id: 0x1234,
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "example.test".to_owned(),
                qtype: Qtype::Https,
                ttl: 60,
                data: RecordData::A(Ipv4Addr::new(192, 0, 2, 42)),
            }],
        };
        assert!(matches!(
            encode_response(&query, &resp),
            Err(DnsWireError::RecordTypeMismatch(Qtype::Https))
        ));
        // Корректная пара кодируется (страж регрессии).
        let query_a = encode_query(0x1234, "example.test", Qtype::A).expect("query");
        let ok = DnsResponse {
            id: 0x1234,
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "example.test".to_owned(),
                qtype: Qtype::A,
                ttl: 60,
                data: RecordData::A(Ipv4Addr::new(192, 0, 2, 42)),
            }],
        };
        assert!(encode_response(&query_a, &ok).is_ok());
    }

    #[test]
    fn ecs_query_carries_opt_record() {
        let q = encode_query_ecs(
            0x1234,
            "www.example.com",
            Qtype::A,
            std::net::Ipv4Addr::new(203, 0, 113, 7),
            24,
        )
        .expect("encode");
        // ARCOUNT = 1.
        assert_eq!(u16::from_be_bytes([q[10], q[11]]), 1);
        // OPT type 41 present in additional section; ECS option code 8.
        assert!(q.windows(2).any(|w| w == [0x00, 0x29]));
        assert!(q.windows(2).any(|w| w == [0x00, 0x08]));
        // Source address bytes carried untruncated (24-bit prefix advertised).
        assert!(q.windows(4).any(|w| w == [203, 0, 113, 7]));
        // Plain query must NOT carry an OPT record.
        let plain = encode_query(0x1234, "www.example.com", Qtype::A).expect("plain");
        assert_eq!(u16::from_be_bytes([plain[10], plain[11]]), 0);
    }

    #[test]
    fn ecs_prefix_over_32_fail_closed() {
        assert!(
            encode_query_ecs(1, "x.example", Qtype::A, std::net::Ipv4Addr::LOCALHOST, 33).is_err()
        );
    }

    #[test]
    fn query_encode_shape() {
        let msg = encode_query(0x1234, "www.youtube.com", Qtype::A).expect("encode");
        assert!(msg.len() >= 17);
        assert_eq!(&msg[0..2], &[0x12, 0x34]); // id
        assert_eq!(u16::from_be_bytes([msg[4], msg[5]]), 1); // QDCOUNT
        // Question name labels present.
        let text = String::from_utf8_lossy(&msg);
        assert!(text.contains("www") && text.contains("youtube"));
        // QTYPE=A at the end.
        assert_eq!(&msg[msg.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);
    }

    /// Hand-built response: header + question + one A record with a
    /// compression pointer for the owner name.
    fn build_response() -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&[0xAB, 0xCD]); // id
        m.extend_from_slice(&[0x81, 0x80]); // flags: QR, RA
        m.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        m.extend_from_slice(&[0x00, 0x01]); // ANCOUNT=1
        m.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        // Question: www.youtube.com A IN (uncompressed).
        m.push(3);
        m.extend_from_slice(b"www");
        m.push(7);
        m.extend_from_slice(b"youtube");
        m.push(3);
        m.extend_from_slice(b"com");
        m.push(0);
        m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // Answer: pointer to question name (0xC00C), type A, class IN,
        // ttl 300, rdlen 4, 93.184.216.34.
        m.extend_from_slice(&[0xC0, 0x0C]);
        m.extend_from_slice(&[0x00, 0x01]); // TYPE = A
        m.extend_from_slice(&[0x00, 0x01]); // CLASS = IN
        m.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]); // ttl 300
        m.extend_from_slice(&[0x00, 0x04]); // rdlen
        m.extend_from_slice(&[93, 184, 216, 34]);
        m
    }

    #[test]
    fn response_parse_with_pointer() {
        let resp = parse_response(&build_response()).expect("parse");
        assert_eq!(resp.id, 0xABCD);
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.answers.len(), 1);
        let r = &resp.answers[0];
        assert_eq!(r.name, "www.youtube.com");
        assert_eq!(r.ttl, 300);
        assert_eq!(r.data, RecordData::A(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(first_a(&resp), Some(Ipv4Addr::new(93, 184, 216, 34)));
    }

    #[test]
    fn short_header_rejected() {
        assert!(matches!(
            parse_response(&[0x00; 8]),
            Err(DnsWireError::ShortHeader(_))
        ));
    }

    #[test]
    fn truncated_answer_rejected() {
        let mut m = build_response();
        m.truncate(m.len() - 2); // rdlen claims 4 but payload cut
        assert!(parse_response(&m).is_err());
    }

    #[test]
    fn pointer_loop_guard() {
        // Self-referencing pointer: 0xC0 pointing at itself.
        let mut m = Vec::new();
        m.extend_from_slice(&[0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0]);
        m.push(0xC0);
        m.push(0x0C);
        m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert!(parse_response(&m).is_err());
    }

    #[test]
    fn roundtrip_query_decode_question() {
        // A response echoing the question must parse the name back.
        let q = encode_query(0x4242, "ipleak.net", Qtype::Aaaa).expect("encode");
        let mut resp = q.clone();
        resp[2] |= 0x80; // QR flag
        resp[6..8].copy_from_slice(&[0, 0]); // no answers
        let parsed = parse_response(&resp).expect("parse question echo");
        assert_eq!(parsed.id, 0x4242);
        assert!(parsed.answers.is_empty());
    }

    #[test]
    fn question_matches_verifies_echo() {
        // Audit DNS-SEC-1 helper: the echoed question must match the
        // queried name/qtype; anything else is a spoofing indicator.
        let q = encode_query(0x1234, "www.example", Qtype::A).expect("encode");
        // Echoed question matches (the query wire itself carries the
        // question section at the same offset as any response).
        assert!(question_matches(&q, "www.example", Qtype::A).expect("match"));
        // DNS labels are case-insensitive.
        assert!(question_matches(&q, "WWW.Example", Qtype::A).expect("case"));
        // A different qtype or name does not match.
        assert!(!question_matches(&q, "www.example", Qtype::Aaaa).expect("qtype"));
        assert!(!question_matches(&q, "evil.example", Qtype::A).expect("name"));
        // QDCOUNT = 0 never matches.
        let mut no_q = q.clone();
        no_q[4] = 0;
        no_q[5] = 0;
        assert!(!question_matches(&no_q, "www.example", Qtype::A).expect("qdcount"));
        // Short message: typed wire defect, never a guess.
        assert!(matches!(
            question_matches(&[0u8; 4], "www.example", Qtype::A),
            Err(DnsWireError::ShortHeader(_))
        ));
    }

    #[test]
    fn plain_query_carries_edns0_4096() {
        // Parity with miekg UDPSize 4096 (mihomo dns/client.go).
        let q = encode_query_plain(0x9999, "www.example.com", Qtype::A).expect("encode");
        assert_eq!(u16::from_be_bytes([q[10], q[11]]), 1); // ARCOUNT = 1
        // OPT pseudo-record tail (11 bytes): root, type 41, class 4096,
        // ttl 0, rdlen 0.
        let tail = &q[q.len() - 11..];
        assert_eq!(tail[0], 0); // root name
        assert_eq!(u16::from_be_bytes([tail[1], tail[2]]), 41); // OPT type
        assert_eq!(u16::from_be_bytes([tail[3], tail[4]]), 4096); // payload size
        assert_eq!(u32::from_be_bytes([tail[5], tail[6], tail[7], tail[8]]), 0); // no flags
        assert_eq!(u16::from_be_bytes([tail[9], tail[10]]), 0); // RDLEN
        // Question section untouched vs encode_query (ARCOUNT differs
        // by design: the plain query carries the OPT record; plain ends
        // exactly at the question end, so the slice bounds align).
        let plain = encode_query(0x9999, "www.example.com", Qtype::A).expect("plain");
        assert_eq!(&q[..10], &plain[..10]);
        assert_eq!(&q[12..plain.len()], &plain[12..]);
    }

    #[test]
    fn tc_bit_surfaced_on_parse() {
        let mut m = build_response();
        m[2] |= 0x02; // TC = 1
        let resp = parse_response(&m).expect("parse");
        assert!(resp.truncated);
        // Baseline fixture has TC clear.
        assert!(!parse_response(&build_response()).expect("parse").truncated);
    }

    #[test]
    fn rcode_response_synthesis_all_values() {
        // mihomo dns/rcode.go parity: six supported values.
        let cases: [(&str, u8); 6] = [
            ("success", 0),
            ("format_error", 1),
            ("server_failure", 2),
            ("name_error", 3),
            ("not_implemented", 4),
            ("refused", 5),
        ];
        let q = encode_query_plain(0x7777, "www.example.com", Qtype::A).expect("encode");
        for (_, code) in cases {
            let synth = encode_rcode_response(&q, code).expect("synth");
            let parsed = parse_response(&synth).expect("parse synth");
            assert_eq!(parsed.rcode, code);
            assert!(parsed.answers.is_empty());
            assert_eq!(parsed.id, 0x7777);
            // QR set, question echoed (name survives round-trip).
            assert!(synth[2] & 0x80 != 0);
        }
    }

    #[test]
    fn rcode_response_fail_closed() {
        let q = encode_query(0x1111, "x.example", Qtype::A).expect("encode");
        // Short input rejected.
        assert!(matches!(
            encode_rcode_response(&[0u8; 8], 0),
            Err(DnsWireError::ShortHeader(_))
        ));
        // RCODE above the 4-bit field rejected.
        assert!(encode_rcode_response(&q, 16).is_err());
    }

    // ---- A4.4: HTTPS/SVCB (ECH resolution) — oracle-a44 vectors ----
    //
    // Vectors generated by handoff-A44/oracle-a44 (miekg/dns v1.1.63 —
    // the exact pin of mihomo af0c8cd6) and hardcoded after verbatim
    // pack/unpack round-trip cross-check (D-54).

    fn hx(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() / 2);
        for i in (0..s.len()).step_by(2) {
            out.push(u8::from_str_radix(&s[i..i + 2], 16).expect("hex"));
        }
        out
    }

    /// V1: ech.example. HTTPS, priority 0, root target (owner alias),
    /// NO parameters.
    const V1: &str = "97b30100000100010000000003656368076578616d706c65000041000103656368076578616d706c6500004100010000003c0003000000";
    /// V2: svc.example. HTTPS, priority 1, target svc.example., one ech
    /// param (32 bytes 00..1f).
    const V2: &str = "ca9a0100000100010000000003737663076578616d706c65000041000103737663076578616d706c6500004100010000003c0033000103737663076578616d706c650000050020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// V3: multi.example. HTTPS, priority 65001, target target.example.,
    /// alpn=h3 + port=443 + ech=aabbccdd (non-ech params skipped).
    const V3: &str = "39e501000001000100000000056d756c7469076578616d706c650000410001056d756c7469076578616d706c6500004100010000003c0027fde906746172676574076578616d706c6500000100030268330003000201bb00050004aabbccdd";
    /// V5: hint.example. HTTPS, priority 0, ipv4hint + local key 65001,
    /// NO ech param.
    const V5: &str = "2d48010000010001000000000468696e74076578616d706c6500004100010468696e74076578616d706c6500004100010000003c002200000468696e74076578616d706c6500000400080102030405060708fde900020102";
    /// V1c: V1 with the answer owner name compression-pointered (0xC00C).
    const V1C: &str =
        "dd120100000100010000000003656368076578616d706c650000410001c00c004100010000003c0003000000";
    /// V2c: V2 with compressed owner and 16-byte ech value.
    const V2C: &str = "eddc0100000100010000000003737663076578616d706c650000410001c00c004100010000003c0023000103737663076578616d706c650000050010000102030405060708090a0b0c0d0e0f";

    #[test]
    fn qtype_https_wire_mapping() {
        assert_eq!(Qtype::from_u16(65), Some(Qtype::Https));
        assert_eq!(Qtype::Https as u16, 65);
        // AUD-T2-11: SVCB (64) — RDATA идентична HTTPS, теперь в
        // модели (прикладное подмножество реле).
        assert_eq!(Qtype::from_u16(64), Some(Qtype::Svcb));
        assert_eq!(Qtype::Svcb as u16, 64);
        // Прочие типы вне модели — по-прежнему fail-closed.
        assert_eq!(Qtype::from_u16(66), None);
    }

    #[test]
    fn oracle_https_vectors_parse() {
        // V1: root target (owner alias), no params.
        let r = parse_response(&hx(V1)).expect("parse V1");
        assert_eq!(r.id, 0x97b3);
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].qtype, Qtype::Https);
        match &r.answers[0].data {
            RecordData::Https(h) => {
                assert_eq!(h.priority, 0);
                assert_eq!(h.target, ".");
                assert_eq!(h.ech, None);
            }
            other => panic!("expected Https, got {other:?}"),
        }
        assert_eq!(first_ech(&r), None);

        // V2: single ech param.
        let r = parse_response(&hx(V2)).expect("parse V2");
        match &r.answers[0].data {
            RecordData::Https(h) => {
                assert_eq!(h.priority, 1);
                // read_name convention: labels joined with '.', no
                // trailing dot (stage 7 semantics, pre-A4.4).
                assert_eq!(h.target, "svc.example");
                assert_eq!(
                    h.ech,
                    Some(hx(
                        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                    ))
                );
            }
            other => panic!("expected Https, got {other:?}"),
        }
        assert_eq!(first_ech(&r).map(|e| e.len()), Some(32));

        // V3: multi-param record — alpn/port skipped, ech extracted.
        let r = parse_response(&hx(V3)).expect("parse V3");
        match &r.answers[0].data {
            RecordData::Https(h) => {
                assert_eq!(h.priority, 65001);
                assert_eq!(h.target, "target.example");
                assert_eq!(h.ech, Some(hx("aabbccdd")));
            }
            other => panic!("expected Https, got {other:?}"),
        }

        // V5: ipv4hint + local key, no ech.
        let r = parse_response(&hx(V5)).expect("parse V5");
        match &r.answers[0].data {
            RecordData::Https(h) => {
                assert_eq!(h.priority, 0);
                assert_eq!(h.target, "hint.example");
                assert_eq!(h.ech, None);
            }
            other => panic!("expected Https, got {other:?}"),
        }
    }

    #[test]
    fn oracle_https_compressed_owner_parses() {
        // V1c: answer owner is a compression pointer to the question
        // name; read_name resolves it, RDATA identical to V1.
        let r = parse_response(&hx(V1C)).expect("parse V1c");
        assert_eq!(r.answers[0].name, "ech.example");
        match &r.answers[0].data {
            RecordData::Https(h) => {
                assert_eq!(h.priority, 0);
                assert_eq!(h.target, ".");
                assert_eq!(h.ech, None);
            }
            other => panic!("expected Https, got {other:?}"),
        }

        // V2c: compressed owner + 16-byte ech.
        let r = parse_response(&hx(V2C)).expect("parse V2c");
        match &r.answers[0].data {
            RecordData::Https(h) => {
                assert_eq!(h.priority, 1);
                assert_eq!(h.target, "svc.example");
                assert_eq!(h.ech, Some(hx("000102030405060708090a0b0c0d0e0f")));
            }
            other => panic!("expected Https, got {other:?}"),
        }
        assert_eq!(first_ech(&r).map(|e| e.len()), Some(16));
    }

    /// Hand-built message: header + question (svc.example HTTPS) + the
    /// given HTTPS answer RDATA sections (each preceded by a 0xC00C
    /// owner pointer, type 65, class IN, ttl 60).
    fn build_https_message(rdatas: &[&[u8]]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&[0xAB, 0xCD]); // id
        m.extend_from_slice(&[0x81, 0x80]); // QR, RA
        m.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        m.extend_from_slice(&(rdatas.len() as u16).to_be_bytes());
        m.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NSCOUNT, ARCOUNT
        // Question: svc.example HTTPS IN.
        m.push(3);
        m.extend_from_slice(b"svc");
        m.push(7);
        m.extend_from_slice(b"example");
        m.push(0);
        m.extend_from_slice(&[0x00, 0x41, 0x00, 0x01]);
        for rd in rdatas {
            m.extend_from_slice(&[0xC0, 0x0C]); // owner pointer
            m.extend_from_slice(&[0x00, 0x41]); // type HTTPS
            m.extend_from_slice(&[0x00, 0x01]); // class IN
            m.extend_from_slice(&60u32.to_be_bytes()); // ttl
            m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            m.extend_from_slice(rd);
        }
        m
    }

    #[test]
    fn first_ech_skips_records_without_ech() {
        // mihomo answer loop: the first HTTPS record CARRYING ech wins;
        // earlier records without the param are skipped.
        let no_ech: &[u8] = &[0x00, 0x00, 0x00]; // priority 0, root target
        // priority 0 + root target + key 5, len 2, value dead (9 bytes).
        let with_ech: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0xDE, 0xAD];
        let m = build_https_message(&[no_ech, with_ech]);
        let r = parse_response(&m).expect("parse");
        assert_eq!(r.answers.len(), 2);
        assert_eq!(first_ech(&r), Some(vec![0xDE, 0xAD]));
    }

    #[test]
    fn svcb_structural_defects_fail_closed() {
        // Priority truncated (rdlen 1 < 2 bytes).
        let m = build_https_message(&[&[0x00]]);
        assert!(matches!(
            parse_response(&m),
            Err(DnsWireError::MalformedRecord)
        ));

        // Uncompressed target label straddling the RDATA end: the
        // label claims 3 bytes but RDATA stops after 1. A SECOND
        // record follows, so the message has bytes beyond the RDATA —
        // the parser must reject on the RDATA boundary (next > end),
        // not consume the next section's bytes.
        let filler: &[u8] = &[0x00, 0x00, 0x00]; // valid no-ech record
        let m = build_https_message(&[&[0x00, 0x00, 0x03, 0x61, 0x62], filler]);
        assert!(parse_response(&m).is_err());

        // Parameter length overruns RDATA (key 5, len 100, no value).
        let m = build_https_message(&[&[0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x64]]);
        assert!(matches!(
            parse_response(&m),
            Err(DnsWireError::MalformedRecord)
        ));

        // Parameter key/len pair truncated (2 bytes left).
        let m = build_https_message(&[&[0x00, 0x00, 0x00, 0x00, 0x00, 0x05]]);
        assert!(parse_response(&m).is_err());
    }

    #[test]
    fn svcb_target_pointer_within_rdata_ok() {
        // Target given as a compression pointer to the question name
        // (valid RFC 1035 §6.1.2 usage inside RDATA): priority 0 +
        // pointer 0xC00C + ech param.
        let rdata: &[u8] = &[
            0x00, 0x01, // priority 1
            0xC0, 0x0C, // target → question name
            0x00, 0x05, 0x00, 0x02, 0xBE, 0xEF, // ech=bef
        ];
        let m = build_https_message(&[rdata]);
        let r = parse_response(&m).expect("parse pointer target");
        match &r.answers[0].data {
            RecordData::Https(h) => {
                assert_eq!(h.priority, 1);
                assert_eq!(h.target, "svc.example");
                assert_eq!(h.ech, Some(vec![0xBE, 0xEF]));
            }
            other => panic!("expected Https, got {other:?}"),
        }
    }

    #[test]
    fn https_query_encodes_type_65() {
        // The ECH question itself: qtype 65 on the wire. Walk the
        // question labels from offset 12 to the root terminator, then
        // read QTYPE + QCLASS.
        let q = encode_query_plain(0x4242, "svc.example", Qtype::Https).expect("encode");
        let mut pos = 12;
        while q[pos] != 0 {
            pos += 1 + q[pos] as usize;
        }
        // q[pos] == 0: root label terminator.
        assert_eq!(&q[pos + 1..pos + 5], &[0x00, 0x41, 0x00, 0x01]); // QTYPE=65, QCLASS=IN
    }

    // ===== этап 12, срез 12-10-ii: the query direction + the relay
    // response encoding (dns-hijack relay surfaces) =====

    #[test]
    fn query_parse_roundtrips_the_encoded_query() {
        // encode→parse круг (оракул формы): заголовок + вопрос.
        let msg = encode_query(0x1234, "www.example.com", Qtype::A).expect("encode");
        let q = parse_query(&msg).expect("parse");
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.name, "www.example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1, "QCLASS = IN");
        // The EDNS-carrying plain query parses the same (the OPT
        // record rides AFTER the question — the parser never reads it).
        let plain = encode_query_plain(0x4321, "example.com", Qtype::Aaaa).expect("encode");
        let q = parse_query(&plain).expect("parse");
        assert_eq!(q.id, 0x4321);
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, 28);
    }

    #[test]
    fn query_parse_fail_closed_on_structural_defects() {
        // Битые байты — типизированная ошибка БЕЗ значений сообщения.
        assert!(matches!(
            parse_query(&[0x00; 8]),
            Err(DnsWireError::ShortHeader(8))
        ));
        // QR=1 — ответ, никогда не запрос.
        let resp_shape = build_response();
        let err = parse_query(&resp_shape).expect_err("QR set refuses");
        assert!(matches!(err, DnsWireError::NotAQuery));
        // QDCOUNT=0 — вопрос отсутствует.
        let mut no_question = encode_query(0x0001, "example.com", Qtype::A).expect("encode");
        no_question[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(matches!(
            parse_query(&no_question),
            Err(DnsWireError::EmptyQuestion)
        ));
        // Обрезанный вопрос.
        let mut truncated = encode_query(0x0001, "www.example.com", Qtype::A).expect("encode");
        truncated.truncate(truncated.len() - 2);
        assert!(parse_query(&truncated).is_err());
    }

    #[test]
    fn encode_response_roundtrips_through_parse_response() {
        // Оракул формы: encode_response(query, resp) → parse_response
        // восстанавливает id (ЭХО запроса), rcode и ответы.
        let query = encode_query(0xABCD, "www.youtube.com", Qtype::A).expect("encode");
        let resp = DnsResponse {
            id: 0, // synthetic-слои отвечают id=0 — реле эхоит ID ЗАПРОСА
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "www.youtube.com".to_owned(),
                qtype: Qtype::A,
                ttl: 300,
                data: RecordData::A(Ipv4Addr::new(93, 184, 216, 34)),
            }],
        };
        let encoded = encode_response(&query, &resp).expect("encode");
        let parsed = parse_response(&encoded).expect("parse");
        assert_eq!(parsed.id, 0xABCD, "the transaction id echoes the QUERY");
        assert_eq!(parsed.rcode, 0);
        assert!(!parsed.truncated);
        assert_eq!(parsed.answers, resp.answers);
        // RD-бит эхоится (запрос несёт RD=1).
        assert_eq!(encoded[2] & 0x81, 0x81, "QR + RD");
    }

    #[test]
    fn encode_response_covers_the_record_subset() {
        // AAAA/CNAME/HTTPS(r с ech) — адресный+именный+SVCB набор
        // (AUD-T2-11: полный прикладной набор — см.
        // modeled_relay_types_round_trip_through_encode_decode).
        let query = encode_query(0x0102, "svc.example", Qtype::Https).expect("encode");
        let resp = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: true, // TC-бит живёт в заголовке
            answers: vec![
                Record {
                    name: "svc.example".to_owned(),
                    qtype: Qtype::Aaaa,
                    ttl: 60,
                    data: RecordData::Aaaa(Ipv6Addr::LOCALHOST),
                },
                Record {
                    name: "svc.example".to_owned(),
                    qtype: Qtype::Cname,
                    ttl: 60,
                    data: RecordData::Cname("cdn.example".to_owned()),
                },
                Record {
                    name: "svc.example".to_owned(),
                    qtype: Qtype::Https,
                    ttl: 60,
                    data: RecordData::Https(HttpsRecord {
                        priority: 1,
                        target: "svc.example".to_owned(),
                        ech: Some(vec![0xBE, 0xEF]),
                        params: Vec::new(),
                    }),
                },
            ],
        };
        let encoded = encode_response(&query, &resp).expect("encode");
        let parsed = parse_response(&encoded).expect("parse");
        assert!(parsed.truncated, "TC rides the flags");
        assert_eq!(parsed.answers, resp.answers);
    }

    #[test]
    fn encode_response_fail_closed_on_bad_names() {
        // Пустая метка — отказ (диагностика БЕЗ значения).
        let query = encode_query(0x0001, "example.com", Qtype::A).expect("encode");
        let resp = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "bad..name".to_owned(),
                qtype: Qtype::A,
                ttl: 0,
                data: RecordData::A(Ipv4Addr::LOCALHOST),
            }],
        };
        assert!(matches!(
            encode_response(&query, &resp),
            Err(DnsWireError::MalformedRecord)
        ));
        // Короткий «запрос» — ShortHeader.
        assert!(matches!(
            encode_response(&[0x00; 8], &resp),
            Err(DnsWireError::ShortHeader(8))
        ));
    }

    // ===== AUD-T2-10: EDNS-анонс запроса + UDP-лимит реле =====

    #[test]
    fn advertised_udp_size_reads_the_opt_record() {
        // Без OPT — анонс отсутствует (пол 512 на стороне политики).
        let plain = encode_query(0x1234, "www.example.com", Qtype::A).expect("encode");
        assert_eq!(advertised_udp_size(&plain), None);
        // encode_query_plain: OPT CLASS=4096 (miekg UDPSize-паритет).
        let big = encode_query_plain(0x1234, "www.example.com", Qtype::A).expect("encode");
        assert_eq!(advertised_udp_size(&big), Some(4096));
        // encode_query_do: OPT CLASS=1232 (DO-бит в TTL не читается).
        let doq = encode_query_do(0x1234, "www.example.com", Qtype::A).expect("encode");
        assert_eq!(advertised_udp_size(&doq), Some(1232));
        // ECS-форма Aeris: CLASS = длина префикса (<512) — читается
        // КАК ЕСТЬ (wire — территория формата); зажим полом живёт в
        // политике вызывающей стороны.
        let ecs = encode_query_ecs(0x1234, "www.example.com", Qtype::A, Ipv4Addr::LOCALHOST, 24)
            .expect("encode");
        assert_eq!(advertised_udp_size(&ecs), Some(24));
    }

    #[test]
    fn advertised_udp_size_walks_the_sections_and_degrades() {
        // Обход пропускает запись ответа и находит OPT в ADDITIONAL
        // (счётчики заголовка — источник истины).
        let mut msg = encode_query(0x0001, "example.com", Qtype::A).expect("encode");
        msg[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        msg.extend_from_slice(&[0xC0, 0x0C]); // pointer на имя вопроса
        msg.extend_from_slice(&[0x00, 0x01]); // TYPE A
        msg.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        msg.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]); // TTL 300
        msg.extend_from_slice(&[0x00, 0x04]); // RDLEN 4
        msg.extend_from_slice(&[198, 51, 100, 1]); // RDATA A
        msg[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
        msg.push(0); // OPT: root
        msg.extend_from_slice(&41u16.to_be_bytes()); // TYPE 41
        msg.extend_from_slice(&1232u16.to_be_bytes()); // CLASS = payload
        msg.extend_from_slice(&0u32.to_be_bytes()); // TTL
        msg.extend_from_slice(&0u16.to_be_bytes()); // RDLEN
        assert_eq!(advertised_udp_size(&msg), Some(1232));
        // ARCOUNT=1, но секция отсутствует — деградация в None
        // (НЕ паника; политика опустится до пола 512).
        let mut broken = encode_query(0x0001, "example.com", Qtype::A).expect("encode");
        broken[10..12].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(advertised_udp_size(&broken), None);
        // Короткий буфер — None.
        assert_eq!(advertised_udp_size(&[0x00; 8]), None);
    }

    #[test]
    fn encode_response_udp_truncates_to_the_limit_with_tc() {
        // Форма аудита (AUD-T2-10): 96 A-записей + потолок 512 —
        // хвост отбрасывается, TC выставляется, ответ помещается.
        let query = encode_query(0xABCD, "www.example.com", Qtype::A).expect("encode");
        let resp = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers: (0..96u8)
                .map(|i| Record {
                    name: "www.example.com".to_owned(),
                    qtype: Qtype::A,
                    ttl: 300,
                    data: RecordData::A(Ipv4Addr::new(198, 51, 100, i)),
                })
                .collect(),
        };
        // Без лимита — полная форма (оракул сравнения).
        let full = encode_response(&query, &resp).expect("encode");
        assert!(full.len() > 512, "96 A-записей не помещаются в 512");
        let limited = encode_response_udp(&query, &resp, 512).expect("encode");
        assert!(limited.len() <= 512, "потолок соблюдён");
        let parsed = parse_response(&limited).expect("parse");
        assert!(parsed.truncated, "TC по размеру");
        assert_eq!(parsed.id, 0xABCD, "ID эхоится и под лимитом");
        assert!(
            !parsed.answers.is_empty(),
            "сколько влезло — столько и осталось"
        );
        assert!(parsed.answers.len() < 96, "хвост отброшен");
        // Потолок выше ответа — форма ТОЖДЕСТВЕННА encode_response.
        let roomy = encode_response_udp(&query, &resp, usize::MAX).expect("encode");
        assert_eq!(roomy, full);
        // TC ответа-источника (upstream ответил усечённым) сохраняется,
        // когда лимит не срабатывает.
        let resp_tc = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: true,
            answers: vec![Record {
                name: "www.example.com".to_owned(),
                qtype: Qtype::A,
                ttl: 300,
                data: RecordData::A(Ipv4Addr::LOCALHOST),
            }],
        };
        let kept_tc = encode_response_udp(&query, &resp_tc, 512).expect("encode");
        let parsed = parse_response(&kept_tc).expect("parse");
        assert!(parsed.truncated, "TC источника цел");
        assert_eq!(parsed.answers.len(), 1);
    }

    #[test]
    fn encode_response_udp_floor_is_the_minimal_message() {
        // Потолок ниже заголовка+вопроса: отбрасывать нечего —
        // минимальная форма + TC=1 (эталонный Truncate трогает
        // только записи; лимит — обещание про записи).
        let query = encode_query(0xABCD, "www.example.com", Qtype::A).expect("encode");
        let resp = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "www.example.com".to_owned(),
                qtype: Qtype::A,
                ttl: 300,
                data: RecordData::A(Ipv4Addr::LOCALHOST),
            }],
        };
        let floor = encode_response_udp(&query, &resp, 12).expect("encode");
        let parsed = parse_response(&floor).expect("parse");
        assert!(parsed.truncated);
        assert!(
            parsed.answers.is_empty(),
            "запись не помещается — отброшена"
        );
        assert_eq!(parsed.id, 0xABCD, "ID/вопрос целы");
    }

    // ===== AUD-T2-11: прикладное подмножество реле (TXT/MX/SRV/
    // PTR/SVCB) + сохранение SvcParams =====

    #[test]
    fn modeled_relay_types_round_trip_through_encode_decode() {
        // AUD-T2-11: TXT/MX/SRV/PTR/SVCB — круг encode→parse (форма
        // реле: запись доезжает до клиента без потерь). TXT —
        // байт-точно (пустая строка + произвольные октеты).
        let query = encode_query(0x0123, "example.test", Qtype::Txt).expect("encode");
        let resp = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers: vec![
                Record {
                    name: "example.test".to_owned(),
                    qtype: Qtype::Ptr,
                    ttl: 60,
                    data: RecordData::Ptr("example.test".to_owned()),
                },
                Record {
                    name: "example.test".to_owned(),
                    qtype: Qtype::Mx,
                    ttl: 60,
                    data: RecordData::Mx {
                        preference: 10,
                        exchange: "mail.example.test".to_owned(),
                    },
                },
                Record {
                    name: "example.test".to_owned(),
                    qtype: Qtype::Txt,
                    ttl: 60,
                    data: RecordData::Txt(vec![
                        b"v=spf1 -all".to_vec(),
                        vec![],           // пустой character-string — легален
                        vec![0xFF, 0x00], // произвольные байты
                    ]),
                },
                Record {
                    name: "example.test".to_owned(),
                    qtype: Qtype::Srv,
                    ttl: 60,
                    data: RecordData::Srv {
                        priority: 1,
                        weight: 2,
                        port: 8443,
                        target: "svc.example.test".to_owned(),
                    },
                },
                Record {
                    name: "example.test".to_owned(),
                    qtype: Qtype::Svcb,
                    ttl: 60,
                    data: RecordData::Svcb(HttpsRecord {
                        priority: 1,
                        target: "svc.example.test".to_owned(),
                        ech: None,
                        params: vec![(2, vec![0x02, b'h', b'2'])],
                    }),
                },
            ],
        };
        let encoded = encode_response(&query, &resp).expect("encode");
        let parsed = parse_response(&encoded).expect("parse");
        assert_eq!(parsed.answers, resp.answers, "форма дословна");
    }

    #[test]
    fn svcb_params_survive_the_parse_encode_round_trip() {
        // AUD-T2-11 (форма аудита «HTTPS с alpn=h2 потерял семь байт
        // параметра после parse→encode»): upstream-запись с параметром
        // alpn=h2 — parse→encode сохраняет параметр дословно.
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0xAB, 0xCD]); // id
        msg.extend_from_slice(&[0x81, 0x80]); // QR + RA
        msg.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        msg.extend_from_slice(&[0x00, 0x01]); // ANCOUNT=1
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        // Вопрос: svc.example HTTPS IN.
        msg.push(3);
        msg.extend_from_slice(b"svc");
        msg.push(7);
        msg.extend_from_slice(b"example");
        msg.push(3);
        msg.extend_from_slice(b"com");
        msg.push(0);
        msg.extend_from_slice(&[0x00, 0x41, 0x00, 0x01]); // QTYPE=65, QCLASS=IN
        // Ответ: owner — pointer на вопрос (0xC00C), TYPE 65, TTL 60.
        msg.extend_from_slice(&[0xC0, 0x0C]);
        msg.extend_from_slice(&[0x00, 0x41]); // TYPE HTTPS
        msg.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        msg.extend_from_slice(&60u32.to_be_bytes()); // TTL
        // RDATA: priority 1 + target "svc.example" + параметр
        // alpn=h2 (ключ 2; значение 0x02 'h' '2' — 7 байт с ключом/
        // длиной: 2 + 2 + 3).
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // priority
        rdata.push(3);
        rdata.extend_from_slice(b"svc");
        rdata.push(7);
        rdata.extend_from_slice(b"example");
        rdata.push(3);
        rdata.extend_from_slice(b"com");
        rdata.push(0);
        rdata.extend_from_slice(&[0x00, 0x02]); // SVCB key 2 (alpn)
        rdata.extend_from_slice(&[0x00, 0x03]); // длина значения 3
        rdata.extend_from_slice(&[0x02, b'h', b'2']); // h2
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rdata);
        // parse → encode → parse: параметры дословно.
        let parsed = parse_response(&msg).expect("parse");
        assert_eq!(parsed.answers.len(), 1);
        let resp = DnsResponse {
            id: parsed.id,
            rcode: parsed.rcode,
            truncated: parsed.truncated,
            answers: parsed.answers.clone(),
        };
        let reencoded = encode_response(&msg, &resp).expect("encode");
        let reparsed = parse_response(&reencoded).expect("re-parse");
        assert_eq!(reparsed.answers, resp.answers, "форма без потерь");
        let RecordData::Https(h) = &reparsed.answers[0].data else {
            panic!("HTTPS-запись");
        };
        assert_eq!(h.ech, None);
        assert_eq!(h.params, vec![(2u16, vec![0x02u8, b'h', b'2'])]);
    }

    #[test]
    fn strict_pairs_cover_the_new_types() {
        // Дисциплина T2-25 распространяется на новые типы:
        // несоответствие пары — RecordTypeMismatch; Ds/Dnskey —
        // UnsupportedQtype (вне набора ответа).
        let query = encode_query(0x0001, "example.com", Qtype::A).expect("encode");
        let mismatch = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "example.com".to_owned(),
                qtype: Qtype::Txt,
                ttl: 60,
                data: RecordData::A(Ipv4Addr::LOCALHOST),
            }],
        };
        assert!(matches!(
            encode_response(&query, &mismatch),
            Err(DnsWireError::RecordTypeMismatch(Qtype::Txt))
        ));
        let dnskey = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "example.com".to_owned(),
                qtype: Qtype::Dnskey,
                ttl: 60,
                data: RecordData::Ptr("example.com".to_owned()),
            }],
        };
        assert!(matches!(
            encode_response(&query, &dnskey),
            Err(DnsWireError::UnsupportedQtype)
        ));
    }

    // ===== M-38 / D-52 волна 1 — фаззинг-сиды wire-парсеров =====
    //
    // Детерминированные в-тестовые корпуса (без новых зависимостей —
    // DEPENDENCY-POLICY). Дисциплина: НИКАКИХ паник на враждебном
    // входе; отказ — типизированный (fail-closed); диагностика без
    // байт сообщения.

    /// Детерминированный PRNG (xorshift64*) — фиксированный сид, без
    /// зависимостей (зеркало корпусов `aeris-ipc::codec`).
    struct Rng(u64);

    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_byte(&mut self) -> u8 {
            (self.next_u64() >> 32) as u8
        }
    }

    /// Валидная пара «запрос-ответ» для корпусов (реальные encode-формы).
    fn valid_query_response_pair() -> (Vec<u8>, Vec<u8>) {
        let query = encode_query(0x1234, "www.example.com", Qtype::A).expect("encode query");
        let resp = DnsResponse {
            id: 0x1234,
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "www.example.com".to_string(),
                qtype: Qtype::A,
                ttl: 300,
                data: RecordData::A(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            }],
        };
        let response = encode_response(&query, &resp).expect("encode response");
        (query, response)
    }

    /// Случайный корпус: произвольные байты — оба парсера без паник;
    /// отказ типизирован (диагностика «dns: ...», без байт входа).
    #[test]
    fn fuzz_seed_random_corpus_never_panics() {
        let mut rng = Rng(0x0D35_E0D3_77B5_9C21);
        for len in [0usize, 1, 2, 5, 12, 13, 20, 64, 256] {
            for _ in 0..64 {
                let corpus: Vec<u8> = (0..len).map(|_| rng.next_byte()).collect();
                for result in [
                    parse_response(&corpus).map(|_| ()),
                    parse_query(&corpus).map(|_| ()),
                ] {
                    if let Err(error) = result {
                        let text = error.to_string();
                        assert!(
                            text.starts_with("dns: "),
                            "типизированная диагностика: {text}"
                        );
                    }
                }
            }
        }
    }

    /// Обрезанный корпус: все префиксы валидных запроса/ответа — без
    /// паник; отказ типизирован.
    #[test]
    fn fuzz_seed_truncated_valid_messages_never_panics() {
        let (query, response) = valid_query_response_pair();
        for msg in [&query, &response] {
            for end in 0..msg.len() {
                for result in [
                    parse_response(&msg[..end]).map(|_| ()),
                    parse_query(&msg[..end]).map(|_| ()),
                ] {
                    if let Err(error) = result {
                        assert!(error.to_string().starts_with("dns: "));
                    }
                }
            }
        }
        // Контроль: полная форма остаётся валидной (корпус не сломал парсер).
        assert!(parse_query(&query).is_ok());
        assert!(parse_response(&response).is_ok());
    }

    /// Указатель на себя (pointer loop): ответный owner — 2-байтовый
    /// указатель на собственную позицию; guard `jumps > 32` отклоняет
    /// типизированно, без бесконечного цикла/паники.
    #[test]
    fn fuzz_seed_self_pointer_fails_closed() {
        // Header: QR=1, QDCOUNT=1, ANCOUNT=1.
        let mut msg: Vec<u8> = vec![
            0x12, 0x34, // id
            0x80, 0x00, // flags: QR=1
            0x00, 0x01, // QDCOUNT
            0x00, 0x01, // ANCOUNT
            0x00, 0x00, 0x00, 0x00, // NSCOUNT/ARCOUNT
        ];
        // Question: метка «a» + root + QTYPE/QCLASS.
        msg.extend_from_slice(&[0x01, b'a', 0x00, 0x00, 0x01, 0x00, 0x01]);
        // Owner ответа — указатель на себя: позиция 19, смещение 19.
        let pointer_pos = msg.len();
        msg.extend_from_slice(&[0xC0, pointer_pos as u8]);
        assert_eq!(pointer_pos, 19);
        assert!(matches!(
            parse_response(&msg),
            Err(DnsWireError::PointerLoop)
        ));
    }

    /// Указатель вне сообщения: смещение ≥ длины — типизированный отказ
    /// (MalformedRecord), без паник.
    #[test]
    fn fuzz_seed_pointer_outside_message_fails_closed() {
        let mut msg: Vec<u8> = vec![
            0x12, 0x34, 0x80, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        msg.extend_from_slice(&[0x01, b'a', 0x00, 0x00, 0x01, 0x00, 0x01]);
        // 0xC0 0xFF → смещение 255 ≥ длины сообщения.
        msg.extend_from_slice(&[0xC0, 0xFF]);
        assert!(matches!(
            parse_response(&msg),
            Err(DnsWireError::MalformedRecord)
        ));
    }

    /// Граница длины метки 63/64 (RFC 1035 §2.3.4): метка 63 байта —
    /// валидна; 64 байта — типизированный отказ.
    #[test]
    fn fuzz_seed_label_length_boundary_63_64() {
        let header = [
            0x12u8, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let tail = [0x00u8, 0x01, 0x00, 0x01]; // QTYPE=A, QCLASS=IN
        // 63-байтовая метка — принимается.
        let mut ok_msg = header.to_vec();
        ok_msg.push(63);
        ok_msg.extend(std::iter::repeat_n(b'a', 63));
        ok_msg.push(0x00); // root
        ok_msg.extend_from_slice(&tail);
        let parsed = parse_query(&ok_msg).expect("метка 63 — валидна");
        assert_eq!(parsed.name.len(), 63);
        assert!(parsed.name.chars().all(|c| c == 'a'));
        // 64-байтовая метка — отклоняется типизированно.
        let mut bad_msg = header.to_vec();
        bad_msg.push(64);
        bad_msg.extend(std::iter::repeat_n(b'a', 64));
        bad_msg.push(0x00);
        bad_msg.extend_from_slice(&tail);
        assert!(matches!(
            parse_query(&bad_msg),
            Err(DnsWireError::MalformedRecord)
        ));
    }
}
