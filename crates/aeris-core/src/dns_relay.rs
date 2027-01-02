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
//!    (`aeris_dns::encode_response_udp`); при провале резолва —
//!    rcode `ServerFailure` (паритет `SetRcode(msg, ServerFailure)` —
//!    `relay.go:96-98`); UDP-лимиты: ПРИЁМ — `SafeDnsPacketSize`=2048
//!    (паритет `relay.go:18`), ОТВЕТ (AUD-T2-10) — EDNS-анонс клиента
//!    (или 512 без OPT) под жёстким потолком 2048; не помещается —
//!    хвост записей отбрасывается + TC (паритет `relay.go:101-108`);
//! 2. **TCP-поток** ([`DnsRelay::serve_tcp`]): длина-префикс
//!    (2 байта BE — RFC 1035 §4.2.2) + цикл сообщений до EOF; одно
//!    сообщение-провал НЕ рвёт соединение (счётчики — честная
//!    атрибуция). Грамматику фрайминга держит [`TcpFraming`] (срез
//!    12-14-iii): ЕДИНСТВЕННЫЙ грамматический источник для сокет-
//!    петли и pump-грида TUN-сессии (AGENTS §3 — без дублирования);
//!    длина-префикс сверх [`SAFE_DNS_PACKET_SIZE`] — паритет `break`
//!    (mihomo `RelayDnsConn:45-47` — [`DnsRelayError::OversizedFrame`]);
//! 3. **Счётчики** ([`DnsRelayCounters`]): relayed / failed /
//!    unsupported / unparseable / oversized (дисциплина «честная
//!    атрибуция без скрытых дропов» — AGENTS §2; прецедент
//!    dns_pipeline-счётчиков).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **`dns.enable` — НЕ гейт классификации/установки шва, но гейт
//!   обслуживания** (AUD-T2-04): шов ставится БЕЗУСЛОВНО при
//!   включённом TUN-листенере + совпадении назначения со списком
//!   `tun.dns-hijack` (`ShouldHijackDns` — `sing_tun/dns.go:21-28`,
//!   `dns.enable` не читает); НО при `dns.enable: false` эталон
//!   обнуляет `DefaultService` (`executor.go:238-246`) → `ServeMsg`
//!   даёт `ErrIPNotFound` (`service.go:16-21`) → реле эхоит
//!   `ServerFailure` (`relay.go:94-98`). Аналог — [`DnsRelay::
//!   new_disabled`]: машина жива (классификация + честный дроп
//!   неразобранного), резолвер НЕ консумируется. Прежняя
//!   формулировка «НЕ гейт реле — единственное потребление
//!   `dns.enable` — iptables-листнер, `executor.go:506-510» —
//!   ОТМЕНЕНА находкой AUD-T2-04: потребление #2 — `updateDNS`.
//! - **Живая привязка к TUN-пути — стадия 4** (реле-машина
//!   тестируется in-process с фейковыми соединениями — решение 1
//!   PROJECT 12-10); соккетный слушатель + применение таймаутов —
//!   там же (константы паритета задекларированы здесь).
//! - **Prod-адаптер [`RelayResolver`] — стадия 4**: шов принимает
//!   (имя, qtype) → [`DnsResponse`]; продакшн-реализация
//!   ([`OrchestratedResolver`](aeris_dns::OrchestratedResolver) +
//!   план) — территория dns_runtime-фабрики с живым слушателем.
//! - **PTR — ДВЕ РАЗНЫЕ вещи (AUD-T2-11)**: (a) reverse-метаданные
//!   fake-IP таблицы (`FindHostByIP`, `dns/enhancer.go:92-112`) —
//!   потребляются ТОЛЬКО `preHandleMetadata`
//!   (`tunnel/tunnel.go:296-315`) = метаданные соединения; аналог
//!   у Aeris живёт как хост-фид (11-2c, `ResolverHostLookup`) — это
//!   НЕ DNS-запрос и граница НЕ тронута; (b) ОБЫЧНЫЙ upstream
//!   PTR-запрос клиента — эталон `ServeMsg` (`service.go:17-38`)
//!   НЕ гейтует типы,PTR уходит в реальную цепь (паритетная ветка
//!   с TXT/MX/SRV/SVCB). Прежний отказ «qtype 12 → `unsupported`»
//!   был ЧРЕЗМЕРНЫМ применением границы (a) к (b) — ОТМЕНЁН
//!   находкой AUD-T2-11.
//! - **Подмножество типов (AUD-T2-11)**: весь модельный набор
//!   [`RecordData`](aeris_dns::RecordData) — A/AAAA/CNAME/PTR/MX/
//!   TXT/SRV/SVCB/HTTPS (эталон не гейтует прикладные типы);
//!   DS/DNSKEY — off-path DNSSEC-запросы (не прикладные, вне
//!   набора ответа), типы ВНЕ модели `Qtype` — `ServerFailure` +
//!   счётчик `unsupported`.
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
/// `relay.go:15`). Граница применения закреплена разведкой среза
/// 12-14-iii: эталон кладёт дедлайн на сокет-слушателя; в машине
/// сокетов НЕТ по построению, а транспортные дедлайны УЖЕ применены
/// внутри aeris-dns (`transports.rs:38` — IO_TIMEOUT 8с; DoQ/DoH-3);
/// в pump-гриде жизненный цикл TCP DNS-сессии (и висящего
/// partial-фрейма) регулирует реестр терминатора (sweep
/// idle-горизонт — референсная грамматика профиля 15s/15s/1024:
/// «never idle-killed early (parity)»). Константа — паритетный факт.
pub const DNS_READ_TIMEOUT_SECS: u64 = 10;

/// The relay timeout (mihomo `DefaultDnsRelayTimeout` = 5с —
/// `relay.go:16`; та же граница применения: контекст `ServeMsg`
/// сокет-слушателя. Синхронный ин-процесс резолв из pump-грида
/// блокирует луп на всё время резолва — верхняя граница: сумма
/// IO_TIMEOUT по цепи транспортов; задокументированное допущение
/// среза 12-14-iii).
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
    /// The length prefix exceeds the packet bound
    /// ([`SAFE_DNS_PACKET_SIZE`]): паритет `break` (mihomo
    /// `RelayDnsConn:45-47`) — поток закрывается (срез 12-14-iii —
    /// паритетная правка: раньше длина до 64KB читалась целиком,
    /// а машинный дроп атрибутировался уже внутри машины).
    OversizedFrame,
    /// The underlying transport failed (отрисованный текст).
    Transport(String),
}

impl std::fmt::Display for DnsRelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TruncatedFrame => f.write_str("dns relay: the tcp stream ended mid-message"),
            Self::OversizedFrame => {
                f.write_str("dns relay: the tcp length prefix exceeds the packet bound")
            }
            Self::Transport(reason) => write!(f, "dns relay: the transport failed: {reason}"),
        }
    }
}

impl std::error::Error for DnsRelayError {}

// ---------------------------------------------------------------------------
// the TCP framing grammar (стадия 4, срез 12-14-iii)
// ---------------------------------------------------------------------------

/// The framing failure (типизированный — AGENTS §4): единственный
/// провал грамматики — длина-префикс сверх [`SAFE_DNS_PACKET_SIZE`]
/// (диагностика БЕЗ байтов потока — AGENTS §2). Обрыв хвоста
/// выражает [`TcpFraming::finish`] (логический вердикт), НЕ ошибка.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpFramingError {
    /// Длина-префикс сверх [`SAFE_DNS_PACKET_SIZE`]: накопленный
    /// хвост сброшен, поток закрывается (паритет `break` — mihomo
    /// `RelayDnsConn:45-47`).
    Oversized,
}

/// The per-connection framing state (стадия 4, срез 12-14-iii):
/// накопление длина-префикса (2 байта BE — RFC 1035 §4.2.2) между
/// сообщениями. ЕДИНСТВЕННЫЙ грамматический источник (AGENTS §3 —
/// без дублирования) для ОБОИХ потребителей: сокет-петля
/// [`DnsRelay::serve_tcp`] и pump-грид TUN-сессии (`tun_pipeline` —
/// локальные TCP DNS-сессии поверх сессийного реестра).
#[derive(Clone, Debug, Default)]
pub struct TcpFraming {
    buffer: Vec<u8>,
}

impl TcpFraming {
    /// Кусок потока в состояние; ЗАВЕРШЕННЫЕ сообщения едут наружу
    /// (в порядке следования). Partial-хвост остаётся в буфере
    /// (ожидается продолжение). `Err(Oversized)` — длина-префикс
    /// сверх [`SAFE_DNS_PACKET_SIZE`]: буфер сброшен, поток
    /// закрывается (паритет `break`).
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, TcpFramingError> {
        self.buffer.extend_from_slice(chunk);
        let mut messages = Vec::new();
        loop {
            if self.buffer.len() < 2 {
                return Ok(messages);
            }
            let len = u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize;
            if len > SAFE_DNS_PACKET_SIZE {
                self.buffer.clear();
                return Err(TcpFramingError::Oversized);
            }
            if self.buffer.len() < 2 + len {
                return Ok(messages);
            }
            messages.push(self.buffer[2..2 + len].to_vec());
            self.buffer.drain(..2 + len);
        }
    }

    /// Закрытие потока: `true` — чистый EOF (буфер пуст), `false` —
    /// обрыв фрейма (хвост короче заявленной длины).
    pub fn finish(&self) -> bool {
        self.buffer.is_empty()
    }
}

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
    /// qtype вне модельного набора реле — `ServerFailure` (AUD-T2-11:
    /// подмножество = весь модельный [`Qtype`] кроме DS/DNSKEY off-path;
    /// типы ВНЕ модели — `Qtype::from_u16` → None — честный отказ).
    pub unsupported: u64,
    /// Неразобранные сообщения (заголовок/вопрос) — ЧЕСТНЫЙ ДРОП
    /// (паритет: miekg/dns не декодирует — `SetRcode` некуда
    /// применить; заголовок короче 12 байт — нечего эхоить).
    pub unparseable: u64,
    /// Даттограммы сверх `SAFE_DNS_PACKET_SIZE` — дроп на приёме.
    pub oversized: u64,
    /// Запросы, принятые при `dns.enable: false` (AUD-T2-04): парс
    /// состоялся → `ServerFailure`-эхо БЕЗ консумации резолвера
    /// (паритет `executor.go:238-246` → `service.go:16-21` →
    /// `relay.go:94-98` — сервис обнулён, `ServeMsg` отказывает);
    /// честная атрибуция «реле живо, обслуживание выключено».
    pub disabled: u64,
}

// ---------------------------------------------------------------------------
// the relay machine
// ---------------------------------------------------------------------------

/// The dns-hijack relay machine (срез 12-10-ii): UDP-даттограммы +
/// TCP-фрейминг поверх шва [`RelayResolver`]; состояние — счётчики +
/// SERVICE-гейт `dns.enable` (AUD-T2-04) (машина НЕ держит сокетов —
/// слушатель/живая привязка стадия 4).
#[derive(Clone, Debug)]
pub struct DnsRelay<R: RelayResolver> {
    resolver: R,
    /// The `dns.enable` SERVICE gate (AUD-T2-04): шов/классификация
    /// живы БЕЗУСЛОВНО (`ShouldHijackDns` — `sing_tun/dns.go:21-28`
    /// гейт не читает), но при `false` эталон обнуляет
    /// `DefaultService` (`executor.go:238-246`) → `ServeMsg`
    /// отказывает (`service.go:16-21`) → реле эхоит `ServerFailure`
    /// (`relay.go:94-98`). [`Self::new_disabled`] — это состояние.
    enabled: bool,
    counters: DnsRelayCounters,
}

impl<R: RelayResolver> DnsRelay<R> {
    /// A fresh machine over the injected resolver seam (D-54),
    /// `dns.enable: true` (обслуживание включено).
    #[must_use]
    pub fn new(resolver: R) -> Self {
        Self {
            resolver,
            enabled: true,
            counters: DnsRelayCounters::default(),
        }
    }

    /// A fresh machine with the SERVICE gate OFF (AUD-T2-04 — паритет
    /// `executor.go:238-246` + `service.go:16-21` + `relay.go:94-98`):
    /// шов жив (классификация hijack — [`super::DnsRelay`] ставится
    /// безусловно), НО резолвер НЕ консумируется — разобранный запрос
    /// получает честный `ServerFailure`-эхо (счётчик `disabled`);
    /// неразобранное — честный дроп (паритет: декод-провал).
    #[must_use]
    pub fn new_disabled(resolver: R) -> Self {
        Self {
            resolver,
            enabled: false,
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

    /// Replace the resolver seam KEEPING the counters (этап 12, срез
    /// 12-15 — recovery-ребинд: честная атрибуция НЕПРЕРЫВНА —
    /// счётчики не в retention-списке 11-5, но обнулять их на каждом
    /// сетевом событии — операционная регрессия отчётности драйвера).
    /// The SERVICE gate (AUD-T2-04) НЕ сбрасывается: ребинд пересобирает
    /// носитель над тем же документом сессии — `dns.enable` от события
    /// НЕ меняется.
    pub fn replace_resolver(&mut self, next: R) {
        self.resolver = next;
    }

    /// One UDP datagram through the relay (паритет `relayDnsPacket`:
    /// декод → `ServeMsg` → запись ответа обратно; при провале —
    /// `SetRcode(ServerFailure)`). `None` — честный дроп
    /// (счётчики объясняют какой).
    ///
    /// AUD-T2-10 (паритет `relay.go:18-26,101-108`): UDP-ответ
    /// ограничивается EDNS-анонсом клиента (`aeris_dns::
    /// advertised_udp_size` — OPT CLASS; без OPT — 512,
    /// `D.MinMsgSize`), жёсткий потолок — [`SAFE_DNS_PACKET_SIZE`];
    /// RFC 6891 §6.1.2: анонс < 512 трактуется как 512. Не
    /// помещается — хвост записей отбрасывается + TC (клиент
    /// повторит по TCP). TCP-путь ([`Self::serve_tcp`]) лимит НЕ
    /// несёт (паритет `RelayDnsConn`: `maxSize=0`).
    pub fn accept_datagram(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let advertised = aeris_dns::advertised_udp_size(bytes);
        // Без OPT — пол 512 (паритет D.MinMsgSize); анонс <512 —
        // зажим полом (RFC 6891 §6.1.2).
        let requested = advertised.unwrap_or(512).max(512);
        let limit = SAFE_DNS_PACKET_SIZE.min(usize::from(requested));
        self.relay_message(bytes, Some(limit))
    }

    /// The shared relay core (паритет `relayDnsPacket`): декод →
    /// SERVICE-гейт → подмножество qtype → резолв → кодирование.
    /// `udp_limit: Some(n)` — потолок UDP-ответа (AUD-T2-10);
    /// `None` — без лимита (TCP-путь: `RelayDnsConn` зовёт с
    /// `maxSize=0`).
    fn relay_message(&mut self, bytes: &[u8], udp_limit: Option<usize>) -> Option<Vec<u8>> {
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
        // AUD-T2-04 (паритет `executor.go:238-246` → `service.go:16-21`
        // → `relay.go:94-98`): сервис ВЫКЛЮЧЕН — резолвер НЕ
        // консумируется вовсе; разобранный запрос получает честный
        // `ServerFailure`-эхо (классификация/шов живы — гейт
        // обслуживания, НЕ установки). Проверка ДО подмножества
        // qtype: при выключенном сервисе эталон отказывает на LЮБОМ
        // типе (ServeMsg — единая точка отказа).
        if !self.enabled {
            self.counters.disabled += 1;
            return self.server_failure(bytes);
        }
        // AUD-T2-11 (паритет `service.go:17-38`: ServeMsg НЕ гейтует
        // типы — всё с вопросом уходит в цепь): подмножество реле =
        // ВЕСЬ модельный набор [`Qtype`] (A/AAAA/CNAME/PTR/MX/TXT/
        // SRV/SVCB/HTTPS — покрытие [`RecordData`]); DS/DNSKEY —
        // off-path DNSSEC-запросы (вне набора ответа), типы ВНЕ
        // модели (`Qtype::from_u16` → None) — `ServerFailure`.
        let qtype = match Qtype::from_u16(query.qtype) {
            Some(qtype)
                if matches!(
                    qtype,
                    Qtype::A
                        | Qtype::Aaaa
                        | Qtype::Cname
                        | Qtype::Ptr
                        | Qtype::Mx
                        | Qtype::Txt
                        | Qtype::Srv
                        | Qtype::Svcb
                        | Qtype::Https
                ) =>
            {
                qtype
            }
            _ => {
                self.counters.unsupported += 1;
                return self.server_failure(bytes);
            }
        };
        match self.resolver.resolve(&query.name, qtype) {
            Ok(response) => {
                // AUD-T2-10: UDP-путь — лимит EDNS-анонса; TCP-путь —
                // полная форма (паритет `RelayDnsConn`: maxSize=0).
                let encoded = match udp_limit {
                    Some(limit) => aeris_dns::encode_response_udp(bytes, &response, limit),
                    None => aeris_dns::encode_response(bytes, &response),
                };
                match encoded {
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
                }
            }
            Err(_) => {
                self.counters.failed += 1;
                self.server_failure(bytes)
            }
        }
    }

    /// One TCP stream (паритет `RelayDnsConn`: длина-префикс
    /// (2 байта BE — RFC 1035 §4.2.2) + цикл сообщений до EOF;
    /// грамматика — [`TcpFraming`], общая с pump-гридом (срез
    /// 12-14-iii)). Одно сообщение-провал НЕ рвёт соединение
    /// (честная атрибуция счётчиками); обрыв фрейма —
    /// [`DnsRelayError::TruncatedFrame`], длина-префикс сверх
    /// границы — [`DnsRelayError::OversizedFrame`] (паритет
    /// `break`). Таймауты чтения/реле — граница применения:
    /// [`DNS_READ_TIMEOUT_SECS`]/[`DNS_RELAY_TIMEOUT_SECS`].
    pub fn serve_tcp<Rd: Read, Wr: Write>(
        &mut self,
        reader: &mut Rd,
        writer: &mut Wr,
    ) -> Result<(), DnsRelayError> {
        let mut framing = TcpFraming::default();
        let mut chunk = [0u8; SAFE_DNS_PACKET_SIZE];
        loop {
            let read = match reader.read(&mut chunk) {
                Ok(0) => break, // EOF — вердикт выносит `finish`.
                Ok(n) => n,
                Err(error) => return Err(DnsRelayError::Transport(error.to_string())),
            };
            let messages = match framing.push(&chunk[..read]) {
                Ok(messages) => messages,
                Err(TcpFramingError::Oversized) => return Err(DnsRelayError::OversizedFrame),
            };
            for message in messages {
                // TCP-путь БЕЗ UDP-лимита (паритет `RelayDnsConn`:
                // maxSize=0 — TC/усечение только для UDP, AUD-T2-10).
                if let Some(response) = self.relay_message(&message, None) {
                    let mut frame = Vec::with_capacity(2 + response.len());
                    frame.extend_from_slice(&(response.len() as u16).to_be_bytes());
                    frame.extend_from_slice(&response);
                    writer
                        .write_all(&frame)
                        .map_err(|error| DnsRelayError::Transport(error.to_string()))?;
                }
            }
            writer
                .flush()
                .map_err(|error| DnsRelayError::Transport(error.to_string()))?;
        }
        if framing.finish() {
            Ok(())
        } else {
            Err(DnsRelayError::TruncatedFrame)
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

    /// Резолвер-заглушка с «толстым» ответом (форма аудита
    /// AUD-T2-10: 96 A-записей — заведомо сверх 512-пола).
    #[derive(Default)]
    struct FatResolver;

    impl RelayResolver for FatResolver {
        fn resolve(&mut self, name: &str, _qtype: Qtype) -> Result<DnsResponse, String> {
            if name == "example.com" {
                let answers = (0..96u8)
                    .map(|i| Record {
                        name: "example.com".to_owned(),
                        qtype: Qtype::A,
                        ttl: 300,
                        data: RecordData::A(std::net::Ipv4Addr::new(198, 51, 100, i)),
                    })
                    .collect();
                return Ok(DnsResponse {
                    id: 0,
                    rcode: 0,
                    truncated: false,
                    answers,
                });
            }
            Err("the fat resolver answers example.com only".to_owned())
        }
    }

    /// Запрос с OPT-анонсом (CLASS = размер payload) — для проверки
    /// политики лимита реле (AUD-T2-10).
    fn query_with_opt(name: &str, qtype: u16, payload_size: u16) -> Vec<u8> {
        let mut msg = query(name, qtype);
        msg[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
        // OPT: root + TYPE 41 + CLASS + TTL 0 + RDLEN 0.
        msg.push(0);
        msg.extend_from_slice(&41u16.to_be_bytes());
        msg.extend_from_slice(&payload_size.to_be_bytes());
        msg.extend_from_slice(&0u32.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg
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
    fn disabled_machine_echoes_server_failure_without_consuming() {
        // AUD-T2-04 паритет (executor.go:238-246 → service.go:16-21
        // → relay.go:94-98): `dns.enable: false` — резолвер НЕ
        // консумируется («example.com» включённая машина разрешила бы
        // УСПЕШНО); разобранный запрос → честный ServerFailure-эхо +
        // счётчик `disabled`. Ребинд (replace_resolver) гейт НЕ
        // сбрасывает.
        let mut relay = DnsRelay::new_disabled(FakeResolver);
        let response = relay
            .accept_datagram(&query("example.com", 1))
            .expect("failure rides");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert_eq!(parsed.rcode, 2, "the service is off — SERVFAIL");
        assert_eq!(parsed.id, 0xABCD, "the transaction id echoes");
        assert!(parsed.answers.is_empty(), "the resolver never ran");
        assert_eq!(relay.counters().disabled, 1);
        assert_eq!(relay.counters().relayed, 0);
        assert_eq!(relay.counters().failed, 0, "не провал резолва — гейт");
        // Ребинд носителя: гейт обслуживания НЕ сбрасывается.
        relay.replace_resolver(FakeResolver);
        assert!(relay.accept_datagram(&query("example.com", 1)).is_some());
        assert_eq!(relay.counters().disabled, 2, "the gate survived rebind");
    }

    #[test]
    fn disabled_machine_keeps_the_honest_drops() {
        // Гейт обслуживания НЕ отменяет честные дропы грамматики:
        // неразобранное/сверхлимита — по-прежнему дроп со своими
        // счётчиками (паритет: декод-провал — эхоить нечего).
        let mut relay = DnsRelay::new_disabled(FakeResolver);
        assert!(relay.accept_datagram(&[0x00; 8]).is_none());
        let mut big = query("example.com", 1);
        big.resize(SAFE_DNS_PACKET_SIZE + 1, 0);
        assert!(relay.accept_datagram(&big).is_none());
        assert_eq!(relay.counters().unparseable, 1);
        assert_eq!(relay.counters().oversized, 1);
        assert_eq!(relay.counters().disabled, 0, "не принят — не эхоен");
    }

    #[test]
    fn disabled_tcp_path_echoes_server_failure() {
        // TCP-путь (делегат relay_message) под гейтом: framed
        // SERVFAIL-ответ, соединение НЕ рвётся (паритет: одно
        // сообщение-провал не закрывает RelayDnsConn).
        let mut relay = DnsRelay::new_disabled(FakeResolver);
        let q = query("example.com", 1);
        let mut input = Vec::new();
        input.extend_from_slice(&(q.len() as u16).to_be_bytes());
        input.extend_from_slice(&q);
        let mut reader = Cursor::new(input);
        let mut writer = Vec::new();
        relay
            .serve_tcp(&mut reader, &mut writer)
            .expect("clean eof");
        let out = writer;
        assert_eq!(out.len(), 2 + q.len(), "one framed SERVFAIL echo");
        let len = u16::from_be_bytes([out[0], out[1]]) as usize;
        let parsed = aeris_dns::parse_response(&out[2..2 + len]).expect("parse");
        assert_eq!(parsed.rcode, 2);
        assert_eq!(relay.counters().disabled, 1);
    }

    #[test]
    fn unsupported_qtype_refuses_with_server_failure() {
        // AUD-T2-11: подмножество реле = ВЕСЬ модельный набор Qtype
        // (эталон `ServeMsg` не гейтует прикладные типы —
        // service.go:17-38). Тип ВНЕ модели `Qtype` (здесь NAPTR=35)
        // — ЧЕСТНЫЙ отказ `unsupported` + ServerFailure (прежняя
        // PTR-ветка ОТМЕНЕНА: обычный upstream PTR теперь разрешён,
        // см. module-doc «PTR — ДВЕ РАЗНЫЕ вещи»).
        let mut relay = machine();
        let naptr_query = aeris_dns::encode_query(0x0001, "example.com", Qtype::A).expect("encode");
        // qtype подменяем на 35 (NAPTR — вне модели Qtype) в хвосте
        // вопроса.
        let mut naptr_query = naptr_query;
        let pos = naptr_query.len() - 4;
        naptr_query[pos..pos + 2].copy_from_slice(&35u16.to_be_bytes());
        let response = relay.accept_datagram(&naptr_query).expect("failure rides");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert_eq!(parsed.rcode, 2);
        assert_eq!(relay.counters().unsupported, 1);
    }

    /// Stub-резолвер, отвечающий записями модельного набора (AUD-T2-11:
    /// прикладные типы доходят до резолва — не отбиваются реле).
    #[derive(Default)]
    struct TypedResolver;

    impl RelayResolver for TypedResolver {
        fn resolve(&mut self, name: &str, qtype: Qtype) -> Result<DnsResponse, String> {
            if name != "example.com" {
                return Err("the typed resolver answers example.com only".to_owned());
            }
            let data = match qtype {
                Qtype::Ptr => RecordData::Ptr("example.com".to_owned()),
                Qtype::Mx => RecordData::Mx {
                    preference: 10,
                    exchange: "mail.example.com".to_owned(),
                },
                Qtype::Txt => RecordData::Txt(vec![b"v=spf1".to_vec(), vec![0x00]]),
                Qtype::Srv => RecordData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 8443,
                    target: "svc.example.com".to_owned(),
                },
                Qtype::Svcb => RecordData::Svcb(aeris_dns::wire::HttpsRecord {
                    priority: 1,
                    target: "svc.example.com".to_owned(),
                    ech: None,
                    // AUD-T2-11: alpn=h2 — семь байт параметра
                    // (ключ 2 + длина 2 + значение 0x02 'h' '2').
                    params: vec![(2, vec![0x02, b'h', b'2'])],
                }),
                other => return Err(format!("the typed resolver does not model {other:?}")),
            };
            Ok(DnsResponse {
                id: 0,
                rcode: 0,
                truncated: false,
                answers: vec![Record {
                    name: "example.com".to_owned(),
                    qtype,
                    ttl: 300,
                    data,
                }],
            })
        }
    }

    #[test]
    fn modeled_qtypes_reach_the_resolver_without_unsupported() {
        // AUD-T2-11 приёмка (офлайн-модель аудита «TXT не вызвал
        // заглушку и получил SERVFAIL»): TXT/MX/SRV/PTR/SVCB —
        // резолвер ВЫЗВАН, ответ записан, счётчик `unsupported` НОЛЬ.
        let mut relay = DnsRelay::new(TypedResolver);
        for qtype in [Qtype::Txt, Qtype::Mx, Qtype::Srv, Qtype::Ptr, Qtype::Svcb] {
            let q = aeris_dns::encode_query(0xABCD, "example.com", qtype).expect("encode");
            let response = relay
                .accept_datagram(&q)
                .unwrap_or_else(|| panic!("qtype {qtype:?} должен быть разрелен"));
            let parsed = aeris_dns::parse_response(&response).expect("parse");
            assert_eq!(parsed.rcode, 0, "qtype {qtype:?}: NOERROR");
            assert_eq!(parsed.answers.len(), 1, "qtype {qtype:?}: одна запись");
            assert_eq!(
                parsed.answers[0].qtype, qtype,
                "qtype {qtype:?}: форма сохранена"
            );
        }
        assert_eq!(relay.counters().unsupported, 0, "гейт типов не сработал");
        assert_eq!(relay.counters().relayed, 5);
    }

    #[test]
    fn svcb_params_survive_the_relay_round_trip() {
        // AUD-T2-11 (форма аудита «HTTPS с alpn=h2 потерял семь байт
        // параметра после parse→encode»): SVCB-параметр доезжает до
        // клиента дословно.
        let mut relay = DnsRelay::new(TypedResolver);
        let q = aeris_dns::encode_query(0xABCD, "example.com", Qtype::Svcb).expect("encode");
        let response = relay.accept_datagram(&q).expect("relayed");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        let RecordData::Svcb(h) = &parsed.answers[0].data else {
            panic!("SVCB-запись");
        };
        assert_eq!(h.params, vec![(2u16, vec![0x02u8, b'h', b'2'])]);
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

    // ===== AUD-T2-10: UDP-лимит ответа реле (EDNS-анонс / 512 / TC) =====

    #[test]
    fn udp_response_falls_back_to_512_without_opt() {
        // AUD-T2-10 приёмка (офлайн-модель аудита): запрос БЕЗ OPT +
        // толстый ответ → пол 512, TC, хвост отброшен; ответ записан
        // (счётчик relayed — деградация формы НЕ провал).
        let mut relay = DnsRelay::new(FatResolver);
        let response = relay
            .accept_datagram(&query("example.com", 1))
            .expect("relayed");
        assert!(response.len() <= 512, "пол 512 без OPT");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert!(parsed.truncated, "TC по размеру");
        assert!(
            !parsed.answers.is_empty(),
            "сколько влезло — столько и осталось"
        );
        assert!(parsed.answers.len() < 96, "хвост отброшен");
        assert_eq!(relay.counters().relayed, 1);
        assert_eq!(relay.counters().failed, 0);
    }

    #[test]
    fn udp_response_follows_the_advertised_size_and_the_hard_cap() {
        // Анонс 1232 → потолок 1232 (меньше жёсткого 2048).
        let mut relay = DnsRelay::new(FatResolver);
        let response = relay
            .accept_datagram(&query_with_opt("example.com", 1, 1232))
            .expect("relayed");
        assert!(response.len() <= 1232, "анонс 1232 соблюдён");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert!(parsed.truncated);
        // Анонс 4096 → жёсткий потолок SAFE_DNS_PACKET_SIZE (96
        // записей в 2048 всё равно не помещаются → TC).
        let mut relay = DnsRelay::new(FatResolver);
        let plain = aeris_dns::encode_query_plain(0xABCD, "example.com", Qtype::A).expect("encode");
        let response = relay.accept_datagram(&plain).expect("relayed");
        assert!(response.len() <= SAFE_DNS_PACKET_SIZE, "жёсткий потолок");
        assert!(
            aeris_dns::parse_response(&response)
                .expect("parse")
                .truncated,
            "96 записей в 2048 не помещаются"
        );
    }

    #[test]
    fn udp_response_clamps_small_advertisements_to_512() {
        // RFC 6891 §6.1.2: анонс < 512 трактуется как 512 (зажим —
        // политика реле, НЕ wire-парсер).
        let mut relay = DnsRelay::new(FatResolver);
        let response = relay
            .accept_datagram(&query_with_opt("example.com", 1, 300))
            .expect("relayed");
        assert!(response.len() <= 512, "анонс 300 → пол 512");
        assert!(
            aeris_dns::parse_response(&response)
                .expect("parse")
                .truncated
        );
    }

    #[test]
    fn small_responses_pass_under_the_limit_without_tc() {
        // Ответ, помещающийся в лимит, — БЕЗ TC (форма не тронута).
        let mut relay = machine(); // FakeResolver — одна A-запись
        let response = relay
            .accept_datagram(&query("example.com", 1))
            .expect("relayed");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert!(!parsed.truncated);
        assert_eq!(parsed.answers.len(), 1);
    }

    #[test]
    fn tcp_path_carries_no_udp_limit() {
        // TCP-путь (паритет RelayDnsConn: maxSize=0): толстый ответ
        // НЕ усечается — TC отсутствует, все 96 записей доезжают.
        let mut relay = DnsRelay::new(FatResolver);
        let q = query("example.com", 1);
        let mut input = Vec::new();
        input.extend_from_slice(&(q.len() as u16).to_be_bytes());
        input.extend_from_slice(&q);
        let mut reader = Cursor::new(input);
        let mut writer = Vec::new();
        relay
            .serve_tcp(&mut reader, &mut writer)
            .expect("clean eof");
        let out = writer;
        assert!(out.len() >= 2, "один framed-ответ");
        let len = u16::from_be_bytes([out[0], out[1]]) as usize;
        assert_eq!(len, out.len() - 2);
        let parsed = aeris_dns::parse_response(&out[2..]).expect("parse");
        assert!(!parsed.truncated, "TCP не режет по UDP-лимиту");
        assert_eq!(parsed.answers.len(), 96, "полная форма доехала");
        assert_eq!(relay.counters().relayed, 1);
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
        // Префикс строится ЦЕЛИКОМ (2 байта BE): старая форма
        // писала только старший байт — для длины <256 получался
        // [0x00, 0x00] (длина 0), и тест проходил СЛУЧАЙНО (пустое
        // сообщение + мусорный префикс из тела запроса). Дефект
        // вскрыла паритетная правка Oversized-закрытия (12-14-iii).
        let mut input = vec![(q.len() >> 8) as u8, (q.len() & 0xFF) as u8];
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

    #[test]
    fn tcp_framing_grammar_accumulates_and_finishes() {
        // Грамматика [`TcpFraming`] — единственный источник для
        // обоих потребителей (срез 12-14-iii): накопление по
        // частям, готовое сообщение, чистый EOF/обрыв, длина-
        // префикс сверх границы — Oversized.
        let q = query("example.com", 1);
        let mut stream = Vec::new();
        stream.extend_from_slice(&(q.len() as u16).to_be_bytes());
        stream.extend_from_slice(&q);
        let mut framing = TcpFraming::default();
        // Первый кусок — сообщение ещё не собралось (хвост в
        // буфере).
        let half = stream.len() / 2;
        assert!(framing.push(&stream[..half]).expect("ok").is_empty());
        // Продолжение — сообщение собралось полностью.
        let messages = framing.push(&stream[half..]).expect("ok");
        assert_eq!(messages, vec![q]);
        // Чистый EOF после полного сообщения.
        assert!(framing.finish());
        // Обрыв хвоста — нечистый вердикт закрытия.
        let mut broken = TcpFraming::default();
        broken.push(&stream[..3]).expect("ok");
        assert!(!broken.finish(), "the tail is a broken frame");
        // Длина-префикс сверх границы — Oversized (буфер сброшен;
        // решение принимается по префиксу — payload не нужен).
        let mut oversized = TcpFraming::default();
        let bad_prefix = [0x10, 0x00]; // 4096 > SAFE_DNS_PACKET_SIZE
        assert_eq!(oversized.push(&bad_prefix), Err(TcpFramingError::Oversized));
    }

    #[test]
    fn tcp_oversized_prefix_closes_the_stream() {
        // Паритет `break` (mihomo `RelayDnsConn:45-47`): длина-
        // префикс сверх SAFE_DNS_PACKET_SIZE — поток закрывается
        // типизированной ошибкой (паритетная правка 12-14-iii:
        // ранее аллокация до 64KB + машинный дроп).
        let mut relay = machine();
        let mut input = vec![0x10, 0x00]; // 4096 > 2048
        input.extend_from_slice(&[0u8; 64]);
        let mut reader = Cursor::new(input);
        let mut writer = Vec::new();
        let err = relay
            .serve_tcp(&mut reader, &mut writer)
            .expect_err("oversized");
        assert_eq!(err, DnsRelayError::OversizedFrame);
        assert!(writer.is_empty(), "nothing was written back");
    }
}
