//! Этап 12 (срез 12-10-ii) — `dns_relay`: the dns-hijack relay
//! machine (байтовый реле-конвейер поверх шва резолвера).
//!
//! # Shape (12-10 PROJECT — референс-факт 4: mihomo
//! `sing_tun/dns.go` + `component/resolver/relay.go`)
//!
//! The reference relay НЕ диалит наружу — отдаёт запрос ВНУТРЕННЕМУ
//! резолверу в процессе и пишет ответ обратно в захваченное
//! соединение/пакет. Паритетная машина:
//!
//! 1. **UDP-даттограммы** ([`DnsRelay::accept_datagram`]): парс
//!    запроса (`aeris_dns::parse_query` — wire-территория крейта) →
//!    резолв через шов [`RelayResolver`] (D-54) → кодирование ответа
//!    (`aeris_dns::encode_response`); при провале резолва — rcode
//!    `ServerFailure` (паритет `SetRcode(msg, ServerFailure)` —
//!    `relay.go:96-98`); UDP-лимит `SafeDnsPacketSize`=2048
//!    (паритет `relay.go:18`);
//! 2. **TCP-поток** ([`DnsRelay::serve_tcp`]): длина-префикс
//!    (2 байта BE — RFC 1035 §4.2.2) + цикл сообщений до EOF; одно
//!    сообщение-провал НЕ рвёт соединение (счётчики — честная
//!    атрибуция);
//! 3. **Счётчики** ([`DnsRelayCounters`]): relayed / failed /
//!    unsupported / unparseable / oversized (дисциплина «честная
//!    атрибуция без скрытых дропов» — AGENTS §2; прецедент
//!    dns_pipeline-счётчиков).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **`dns.enable` — НЕ гейт реле** (референс-факт 3: единственное
//!   потребление `dns.enable` в mihomo — Linux iptables DNS-redirect,
//!   `executor.go:506-510`; TUN-реле ставится БЕЗУСЛОВНО при
//!   включённом TUN-листенере + совпадении назначения со списком
//!   `tun.dns-hijack`). Формулировка `dns_pipeline.rs:78-83`
//!   («решение установки rides этап-12 рантайм-проводку») —
//!   уточняется: решение = TUN-листенер + список, НЕ `dns.enable`.
//! - **Живая привязка к TUN-пути — стадия 4** (реле-машина
//!   тестируется in-process с фейковыми соединениями — решение 1
//!   PROJECT 12-10); соккетный слушатель + применение таймаутов —
//!   там же (константы паритета задекларированы здесь).
//! - **Prod-адаптер [`RelayResolver`] — стадия 4**: шов принимает
//!   (имя, qtype) → [`DnsResponse`]; продакшн-реализация
//!   ([`OrchestratedResolver`](aeris_dns::OrchestratedResolver) +
//!   план) — территория dns_runtime-фабрики с живым слушателем.
//! - **Fake-IP reverse (PTR) — стадия 4**: таблица живёт в
//!   пайплайне/host-feed (11-2c); автономная машина без пайплайна
//!   PTR-запросы НЕ обслуживает — честный отказ
//!   `ServerFailure` (задокументированная граница, НЕ скрытый
//!   fallback).
//! - **Подмножество типов**: A/AAAA/CNAME/HTTPS (покрытие
//!   [`RecordData`](aeris_dns::RecordData)); DS/DNSKEY —
//!   off-path DNSSEC-запросы (не прикладные), прочие типы —
//!   `ServerFailure` + счётчик `unsupported`.
//! - No new external dependencies (только `aeris-dns` + std).

use std::io::{Read, Write};

use aeris_dns::{DnsResponse, Qtype};

// ---------------------------------------------------------------------------
// parity constants (референс-факт 4)
// ---------------------------------------------------------------------------

/// The UDP packet bound (mihomo `SafeDnsPacketSize` — `relay.go:18`;
/// паритет: больше — не принимаем, счётчик `oversized`).
pub const SAFE_DNS_PACKET_SIZE: usize = 2048;

/// The TCP read timeout (mihomo `DefaultDnsReadTimeout` = 10с —
/// `relay.go:15`). The APPLICATION rides the socket listener
/// (стадия 4 — живая привязка к TUN-пути); константа задекларирована
/// здесь как паритетный факт.
pub const DNS_READ_TIMEOUT_SECS: u64 = 10;

/// The relay timeout (mihomo `DefaultDnsRelayTimeout` = 5с —
/// `relay.go:16`; та же граница применения).
pub const DNS_RELAY_TIMEOUT_SECS: u64 = 5;

/// The rcode of the internal-server failure (DNS rcode 2 —
/// `ServerFailure`; паритет `SetRcode(msg, D.RcodeServerFailure)` —
/// `relay.go:96-98`).
const RCODE_SERVER_FAILURE: u8 = 2;

// ---------------------------------------------------------------------------
// the resolver seam (D-54)
// ---------------------------------------------------------------------------

/// The relay resolver seam (D-54): the internal-resolver boundary the
/// reference relay hands the query to (`relayDnsPacket` →
/// `ServeMsg`). Prod — [`OrchestratedResolver`](aeris_dns::OrchestratedResolver)
/// + план (стадия 4 — Territories выше); тесты rides фейк.
pub trait RelayResolver {
    /// Resolve one name over one qtype (синхронный сервис — паритет
    /// `ServeMsg`; ошибки — отрисованный текст, НИКОГДА значения
    /// входного запроса beyond the name itself).
    fn resolve(&mut self, name: &str, qtype: Qtype) -> Result<DnsResponse, String>;
}

// ---------------------------------------------------------------------------
// the error surface (TCP-фрейминг)
// ---------------------------------------------------------------------------

/// The TCP serve error surface (типизированный; диагностика БЕЗ
/// байтов потока — AGENTS §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsRelayError {
    /// The stream ended mid-message (a partial length-prefixed
    /// frame — RFC 1035 §4.2.2).
    TruncatedFrame,
    /// The underlying transport failed (отрисованный текст).
    Transport(String),
}

impl std::fmt::Display for DnsRelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TruncatedFrame => f.write_str("dns relay: the tcp stream ended mid-message"),
            Self::Transport(reason) => write!(f, "dns relay: the transport failed: {reason}"),
        }
    }
}

impl std::error::Error for DnsRelayError {}

// ---------------------------------------------------------------------------
// the counters
// ---------------------------------------------------------------------------

/// The relay counters (честная атрибуция — каждый дроп/провал
/// виден; скрытые дропы недопустимы, AGENTS §2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsRelayCounters {
    /// Datagrams/messages relayed through the resolver (успешный
    /// ответ записан).
    pub relayed: u64,
    /// Resolver/encoder провалы — `ServerFailure` ответ записан.
    pub failed: u64,
    /// qtype вне подмножества реле — `ServerFailure` (задокументированная
    /// граница: DS/DNSKEY off-path, PTR — стадия 4).
    pub unsupported: u64,
    /// Неразобранные сообщения (заголовок/вопрос) — ЧЕСТНЫЙ ДРОП
    /// (паритет: miekg/dns не декодирует — `SetRcode` некуда
    /// применить; заголовок короче 12 байт — нечего эхоить).
    pub unparseable: u64,
    /// Даттограммы сверх `SAFE_DNS_PACKET_SIZE` — дроп на приёме.
    pub oversized: u64,
}

// ---------------------------------------------------------------------------
// the relay machine
// ---------------------------------------------------------------------------

/// The dns-hijack relay machine (срез 12-10-ii): UDP-даттограммы +
/// TCP-фрейминг поверх шва [`RelayResolver`]; состояние — только
/// счётчики (машина НЕ держит сокетов — слушатель/живая привязка
/// стадия 4).
#[derive(Clone, Debug)]
pub struct DnsRelay<R: RelayResolver> {
    resolver: R,
    counters: DnsRelayCounters,
}

impl<R: RelayResolver> DnsRelay<R> {
    /// A fresh machine over the injected resolver seam (D-54).
    #[must_use]
    pub fn new(resolver: R) -> Self {
        Self {
            resolver,
            counters: DnsRelayCounters::default(),
        }
    }

    /// The counters snapshot (честная атрибуция — драйвер/диагностика
    /// читают после цикла).
    #[must_use]
    pub fn counters(&self) -> &DnsRelayCounters {
        &self.counters
    }

    /// The resolver seam (стадия 4, срез 12-14-ii — живой объём:
    /// слот [`crate::dns_runtime::DnsRelaySlot`] читает резолвер для
    /// purge-поверхностей и fake-IP reverse; машина сокетов по-прежнему
    /// НЕ держит — слушатель/таймауты — граница под-среза iii).
    #[must_use]
    pub fn resolver_mut(&mut self) -> &mut R {
        &mut self.resolver
    }

    /// One UDP datagram through the relay (паритет `relayDnsPacket`:
    /// декод → `ServeMsg` → запись ответа обратно; при провале —
    /// `SetRcode(ServerFailure)`). `None` — честный дроп
    /// (счётчики объясняют какой).
    pub fn accept_datagram(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        if bytes.len() > SAFE_DNS_PACKET_SIZE {
            self.counters.oversized += 1;
            return None;
        }
        let query = match aeris_dns::parse_query(bytes) {
            Ok(query) => query,
            Err(_) => {
                // Честный дроп: заголовок/вопрос не разобрать —
                // эхоить нечего (паритет: декод-провал miekg/dns).
                self.counters.unparseable += 1;
                return None;
            }
        };
        // Подмножество реле (задокументированная граница): A/AAAA/
        // CNAME/HTTPS — покрытие RecordData; DS/DNSKEY off-path,
        // прочие типы (PTR — стадия 4) — ServerFailure.
        let qtype = match Qtype::from_u16(query.qtype) {
            Some(qtype)
                if matches!(qtype, Qtype::A | Qtype::Aaaa | Qtype::Cname | Qtype::Https) =>
            {
                qtype
            }
            _ => {
                self.counters.unsupported += 1;
                return self.server_failure(bytes);
            }
        };
        match self.resolver.resolve(&query.name, qtype) {
            Ok(response) => match aeris_dns::encode_response(bytes, &response) {
                Ok(encoded) => {
                    self.counters.relayed += 1;
                    Some(encoded)
                }
                Err(_) => {
                    // OUR encoder не смог записать ответ — честный
                    // провал (паритетного класса в эталоне нет:
                    // mihomo кодирует свой ответ сам).
                    self.counters.failed += 1;
                    self.server_failure(bytes)
                }
            },
            Err(_) => {
                self.counters.failed += 1;
                self.server_failure(bytes)
            }
        }
    }

    /// One TCP stream (паритет `RelayDnsConn`: длина-префикс
    /// (2 байта BE — RFC 1035 §4.2.2) + цикл сообщений до EOF;
    /// таймауты чтения/реле — `DNS_READ_TIMEOUT_SECS`/
    /// `DNS_RELAY_TIMEOUT_SECS`, применение — стадия 4). Одно
    /// сообщение-провал НЕ рвёт соединение (честная атрибуция
    /// счётчиками); обрыв фрейма/транспорта — типизированная ошибка.
    pub fn serve_tcp<Rd: Read, Wr: Write>(
        &mut self,
        reader: &mut Rd,
        writer: &mut Wr,
    ) -> Result<(), DnsRelayError> {
        loop {
            let mut len = [0u8; 2];
            match read_exact_or_eof(reader, &mut len)? {
                ReadOutcome::Eof => return Ok(()),
                ReadOutcome::Partial => return Err(DnsRelayError::TruncatedFrame),
                ReadOutcome::Complete => {}
            }
            let len = u16::from_be_bytes(len) as usize;
            let mut payload = vec![0u8; len];
            if len > 0 {
                match read_exact_or_eof(reader, &mut payload)? {
                    ReadOutcome::Eof | ReadOutcome::Partial => {
                        return Err(DnsRelayError::TruncatedFrame);
                    }
                    ReadOutcome::Complete => {}
                }
            }
            if let Some(response) = self.accept_datagram(&payload) {
                let mut frame = Vec::with_capacity(2 + response.len());
                frame.extend_from_slice(&(response.len() as u16).to_be_bytes());
                frame.extend_from_slice(&response);
                writer
                    .write_all(&frame)
                    .map_err(|error| DnsRelayError::Transport(error.to_string()))?;
            }
            writer
                .flush()
                .map_err(|error| DnsRelayError::Transport(error.to_string()))?;
        }
    }

    /// The `ServerFailure` echo (паритет `SetRcode(msg,
    /// RcodeServerFailure)` — `relay.go:96-98`): сырой эхо запроса с
    /// QR + rcode 2; заголовок короче 12 байт — нечего эхоить (честный
    /// дроп — но этот путь уже за счётчиком разбора).
    fn server_failure(&self, query: &[u8]) -> Option<Vec<u8>> {
        aeris_dns::encode_rcode_response(query, RCODE_SERVER_FAILURE).ok()
    }
}

/// The read outcome (EOF vs частичный фрейм — честное различение).
enum ReadOutcome {
    Complete,
    Eof,
    Partial,
}

/// `read_exact` с честным различением чистого EOF (0 байт на старте
/// сообщения) и обрыва посередине.
fn read_exact_or_eof<Rd: Read>(
    reader: &mut Rd,
    buf: &mut [u8],
) -> Result<ReadOutcome, DnsRelayError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Ok(if filled == 0 {
                    ReadOutcome::Eof
                } else {
                    ReadOutcome::Partial
                });
            }
            Ok(n) => filled += n,
            Err(error) => return Err(DnsRelayError::Transport(error.to_string())),
        }
    }
    Ok(ReadOutcome::Complete)
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_dns::{Record, RecordData};
    use std::io::Cursor;

    /// The fake resolver seam (D-54): «example.com» → A-запись;
    /// прочие имена — провал (проверка `ServerFailure`-паритета).
    #[derive(Default)]
    struct FakeResolver;

    impl RelayResolver for FakeResolver {
        fn resolve(&mut self, name: &str, qtype: Qtype) -> Result<DnsResponse, String> {
            if name == "example.com" {
                return Ok(DnsResponse {
                    id: 0,
                    rcode: 0,
                    truncated: false,
                    answers: vec![Record {
                        name: "example.com".to_owned(),
                        qtype,
                        ttl: 300,
                        data: match qtype {
                            Qtype::A => RecordData::A(std::net::Ipv4Addr::new(93, 184, 216, 34)),
                            Qtype::Aaaa => RecordData::Aaaa(std::net::Ipv6Addr::LOCALHOST),
                            other => {
                                return Err(format!("the fake resolves A/AAAA only: {other:?}"));
                            }
                        },
                    }],
                });
            }
            Err("synthetic resolver failure".to_owned())
        }
    }

    fn machine() -> DnsRelay<FakeResolver> {
        DnsRelay::new(FakeResolver)
    }

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        aeris_dns::encode_query(0xABCD, name, Qtype::from_u16(qtype).expect("modeled"))
            .expect("encode")
    }

    #[test]
    fn datagram_relays_through_the_resolver() {
        // Паритет relayDnsPacket: успех → ответ с ЭХО-id запроса и
        // записанными ответами; счётчик relayed.
        let mut relay = machine();
        let response = relay
            .accept_datagram(&query("example.com", 1))
            .expect("relayed");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert_eq!(parsed.id, 0xABCD, "the transaction id echoes the query");
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(relay.counters().relayed, 1);
        assert_eq!(relay.counters().failed, 0);
    }

    #[test]
    fn resolver_failure_writes_server_failure() {
        // Паритет SetRcode(msg, ServerFailure) — relay.go:96-98.
        let mut relay = machine();
        let response = relay
            .accept_datagram(&query("other.com", 1))
            .expect("failure rides");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert_eq!(parsed.rcode, 2, "ServerFailure");
        assert_eq!(parsed.id, 0xABCD);
        assert_eq!(relay.counters().failed, 1);
    }

    #[test]
    fn unsupported_qtype_refuses_with_server_failure() {
        // Задокументированная граница: PTR (12) вне подмножества —
        // ServerFailure + счётчик (fake-IP reverse — стадия 4).
        let mut relay = machine();
        let ptr_query = aeris_dns::encode_query(0x0001, "example.com", Qtype::A).expect("encode");
        // qtype подменяем на 12 (PTR) в хвосте вопроса.
        let mut ptr_query = ptr_query;
        let pos = ptr_query.len() - 4;
        ptr_query[pos..pos + 2].copy_from_slice(&12u16.to_be_bytes());
        let response = relay.accept_datagram(&ptr_query).expect("failure rides");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert_eq!(parsed.rcode, 2);
        assert_eq!(relay.counters().unsupported, 1);
    }

    #[test]
    fn unparseable_and_oversized_datagrams_drop_honestly() {
        // Честные дропы со счётчиками (скрытые дропы недопустимы).
        let mut relay = machine();
        assert!(relay.accept_datagram(&[0x00; 8]).is_none(), "short header");
        assert!(
            relay
                .accept_datagram(&query("example.com", 1)[0..10])
                .is_none()
        );
        // QR=1 — ответ, не запрос.
        let response_shaped = {
            let mut m = query("example.com", 1);
            m[2] |= 0x80;
            m
        };
        assert!(relay.accept_datagram(&response_shaped).is_none());
        // Сверх лимита — 2049 байт (валиный вопрос +.padding).
        let mut big = query("example.com", 1);
        big.resize(SAFE_DNS_PACKET_SIZE + 1, 0);
        assert!(relay.accept_datagram(&big).is_none(), "oversized");
        assert_eq!(relay.counters().unparseable, 3);
        assert_eq!(relay.counters().oversized, 1);
        // Граница: РОВНО 2048 — принимается (валиный вопрос + хвост).
        let mut edge = query("example.com", 1);
        edge.resize(SAFE_DNS_PACKET_SIZE, 0);
        assert!(
            relay.accept_datagram(&edge).is_some(),
            "the bound is inclusive"
        );
    }

    #[test]
    fn tcp_streams_framed_messages_until_eof() {
        // Паритет RelayDnsConn: длина-префикс (2 байта BE) + цикл до
        // EOF; два сообщения → два framed-ответа.
        let mut relay = machine();
        let q1 = query("example.com", 1);
        let q2 = query("example.com", 1);
        let mut input = Vec::new();
        for q in [&q1, &q2] {
            input.extend_from_slice(&(q.len() as u16).to_be_bytes());
            input.extend_from_slice(q);
        }
        let mut reader = Cursor::new(input);
        let mut writer = Vec::new();
        relay
            .serve_tcp(&mut reader, &mut writer)
            .expect("clean eof");
        // Разбор выходных фреймов (writer — сам Vec).
        let out = writer;
        assert!(!out.is_empty());
        let mut pos = 0usize;
        let mut frames = 0usize;
        while pos < out.len() {
            let len = u16::from_be_bytes([out[pos], out[pos + 1]]) as usize;
            pos += 2;
            let parsed = aeris_dns::parse_response(&out[pos..pos + len]).expect("parse");
            assert_eq!(parsed.id, 0xABCD);
            pos += len;
            frames += 1;
        }
        assert_eq!(frames, 2);
        assert_eq!(relay.counters().relayed, 2);
    }

    #[test]
    fn tcp_partial_frame_is_a_typed_error() {
        // Обрыв посередине фрейма — типизированная ошибка (диагностика
        // БЕЗ байтов потока).
        let mut relay = machine();
        let q = query("example.com", 1);
        let mut input = vec![0x00, (q.len() as u16 >> 8) as u8];
        input.extend_from_slice(&q[..q.len() - 1]); // хвост украден
        let mut reader = Cursor::new(input);
        let mut writer = Vec::new();
        let err = relay
            .serve_tcp(&mut reader, &mut writer)
            .expect_err("truncated");
        assert_eq!(err, DnsRelayError::TruncatedFrame);
        // Чистый EOF (пустой поток) — успешный выход.
        let mut relay = machine();
        let mut reader = Cursor::new(Vec::new());
        let mut writer = Vec::new();
        relay
            .serve_tcp(&mut reader, &mut writer)
            .expect("eof is clean");
    }

    #[test]
    fn failed_message_does_not_break_the_stream() {
        // Провал ОДНОГО сообщения (резолвер отказал) НЕ рвёт
        // TCP-соединение — честная атрибуция счётчиками.
        let mut relay = machine();
        let bad = query("other.com", 1);
        let good = query("example.com", 1);
        let mut input = Vec::new();
        for q in [&bad, &good] {
            input.extend_from_slice(&(q.len() as u16).to_be_bytes());
            input.extend_from_slice(q);
        }
        let mut reader = Cursor::new(input);
        let mut writer = Vec::new();
        relay
            .serve_tcp(&mut reader, &mut writer)
            .expect("the stream lives");
        assert_eq!(relay.counters().failed, 1);
        assert_eq!(relay.counters().relayed, 1);
    }
}
