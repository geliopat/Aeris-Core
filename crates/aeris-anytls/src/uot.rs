//! UoT v2 (UDP-over-TCP) поверх стрима AnyTLS.
//!
//! Wire-формат (крест-сверка `metacubex/sing@v0.5.9 common/uot` @
//! `protocol.go`/`conn.go`/`lazy.go` + mihomo `adapter/outbound/anytls.go`
//! `ListenPacketContext`):
//!
//! 1. **Стрим-назначение**: `CreateProxy(uot.RequestDestination(2))` —
//!    первый PSH стрима = магический FQDN `sp.v2.udp-over-tcp.arpa`
//!    (порт 0; Socksaddr-семейство) — сервер определяет UoT-стрим по
//!    нему ([`crate::addr::UOT_V2_MAGIC`]).
//! 2. **Ленивый запрос** (первая отправка): `IsConnect(1B) +
//!    Socksaddr(реальное назначение)` PREPEND'ится к первому
//!    датаграмм-блоку (семантика `LazyClientConn.Write`:
//!    `WriteVectorised([request, payload])` — одна запись).
//! 3. **Датаграммы**: `AddrParser.AddrPort(dest) + u16 BE len + payload`,
//!    где AddrParser — ДРУГОЕ семейство байтов адреса (`0x00` IPv4 /
//!    `0x01` IPv6 / `0x02` FQDN; [`crate::addr::FamilyScheme::Uot`]).
//!
//! mihomo использует `IsConnect=false` (адрес в каждой датаграмме) —
//! паритет сохранён; `IsConnect=true` (фиксированное назначение, без
//! адресного префикса) поддержан кодек-уровнем.
//!
//! # Отклонения от mihomo (документированы)
//!
//! * Payload > 0xFFFF: mihomo `binary.Write(uint16(len(p)))` УСЕЧАЕТ
//!   длину (повреждённая датаграмма); мы — fail-closed ошибка
//!   ([`ErrorKind::InvalidFrame`]). UDP-датаграммы > 64KB не существуют
//!   (IP-фрагментация), так что путь недостижим для корректного вызова.
//! * Чтение: склейка фрагментов PSH-кадров (сервер фрагментирует крупные
//!   датаграммы через `writeDataFrame`); mihomo читает поток посимвольно
//!   через `io.ReadFull` — эквивалентно.

use crate::addr::{Address, FamilyScheme, MAX_ADDRESS_LEN};
use crate::session::AnytlsStream;
use crate::{Error, ErrorKind, Result};

/// UoT-стрим: датаграммы через AnyTLS-стрим с ленивым запросом назначения.
///
/// Lifecycle (mihomo `uot.NewLazyConn`): назначение стрима — магический
/// FQDN; реальное назначение — в ленивом запросе при первой [`UdpStream::send`].
pub struct UdpStream {
    stream: AnytlsStream,
    /// Ленивый запрос: `IsConnect(1B) + Socksaddr(destination)`.
    request: Vec<u8>,
    request_written: bool,
    /// `IsConnect=true` — назначение фиксировано (без адресного префикса
    /// датаграмм); mihomo использует `false`.
    is_connect: bool,
}

impl UdpStream {
    /// Конструктор (через [`crate::AnytlsClient::create_udp_stream`]).
    ///
    /// Fail-closed: невалидное назначение (домен > 255 байт и т.п.) —
    /// ошибка, а не паника.
    pub(crate) fn new(
        stream: AnytlsStream,
        destination: &Address,
        is_connect: bool,
    ) -> Result<Self> {
        // Request: IsConnect(1B) + Socksaddr(destination)
        // (mihomo uot.EncodeRequest; Socksaddr-семейство — как адрес
        // стрима, НЕ AddrParser).
        let mut request = Vec::with_capacity(1 + MAX_ADDRESS_LEN);
        request.push(u8::from(is_connect));
        let addr_bytes = destination.to_bytes(FamilyScheme::Socksaddr)?;
        request.extend_from_slice(&addr_bytes);
        Ok(Self {
            stream,
            request,
            request_written: false,
            is_connect,
        })
    }

    /// StreamId внутреннего стрима (диагностика).
    #[must_use]
    pub fn stream_id(&self) -> u32 {
        self.stream.id()
    }

    /// seq сессии (диагностика/пул).
    #[must_use]
    pub fn session_seq(&self) -> u64 {
        self.stream.session_seq()
    }

    /// Отправить датаграмму (первый вызов PREPEND'ит ленивый запрос —
    /// одна запись, семантика `LazyClientConn.Write`).
    ///
    /// `dest` — адрес датаграммы (используется при `IsConnect=false`;
    /// при `true` — фиксированное назначение, `dest` игнорируется).
    pub async fn send(&mut self, dest: &Address, payload: &[u8]) -> Result<()> {
        // Fail-closed вместо усечения mihomo (см. доку модуля).
        if payload.len() > u16::MAX as usize {
            return Err(Error::with_context(
                ErrorKind::InvalidFrame,
                "udp payload exceeds u16",
                payload.len().to_string(),
            ));
        }
        let mut buf = Vec::with_capacity(self.request.len() + MAX_ADDRESS_LEN + 2 + payload.len());
        if !self.request_written {
            buf.extend_from_slice(&self.request);
            self.request_written = true;
        }
        if !self.is_connect {
            // APPEND (не `dest.encode(&mut buf, ..)` — encode пишет с
            // нулевого смещения и затёр бы ленивый запрос; поймано
            // стенд-интеропа D-47: сервер читал тег адреса как байт IP).
            let addr_bytes = dest.to_bytes(FamilyScheme::Uot)?;
            buf.extend_from_slice(&addr_bytes);
        }
        buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        buf.extend_from_slice(payload);
        self.stream.write(&buf).await
    }

    /// Принять датаграмму: адрес + payload (склейка фрагментов PSH —
    /// внутри [`AnytlsStream::read_exact`]).
    pub async fn recv(&mut self) -> Result<(Address, Vec<u8>)> {
        // 1. Байт семейства адреса (AddrParser).
        let mut family = [0u8; 1];
        self.stream.read_exact(&mut family).await?;
        // 2. Полная длина адреса (зависит от семейства).
        let total = match family[0] {
            0x00 => 1 + 4 + 2,  // IPv4
            0x01 => 1 + 16 + 2, // IPv6
            0x02 => {
                // FQDN: u8-длина + имя + порт.
                let mut len_byte = [0u8; 1];
                self.stream.read_exact(&mut len_byte).await?;
                1 + 1 + len_byte[0] as usize + 2
            }
            other => {
                return Err(Error::with_context(
                    ErrorKind::InvalidFrame,
                    "unknown uot address family byte",
                    format!("{other:#04x}"),
                ));
            }
        };
        let mut addr_bytes = vec![0u8; total];
        addr_bytes[0] = family[0];
        self.stream.read_exact(&mut addr_bytes[1..]).await?;
        let (addr, n) = Address::decode(&addr_bytes, FamilyScheme::Uot)?;
        debug_assert_eq!(n, total);
        // 3. u16 BE длина + payload.
        let mut len_be = [0u8; 2];
        self.stream.read_exact(&mut len_be).await?;
        let len = u16::from_be_bytes(len_be) as usize;
        let mut payload = vec![0u8; len];
        self.stream.read_exact(&mut payload).await?;
        Ok((addr, payload))
    }

    /// Закрыть стрим (FIN + пул-событие; идемпотентен).
    pub async fn close(&mut self) -> Result<()> {
        self.stream.close().await
    }
}

impl std::fmt::Debug for UdpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpStream")
            .field("stream_id", &self.stream.id())
            .field("session_seq", &self.stream.session_seq())
            .field("request_written", &self.request_written)
            .field("is_connect", &self.is_connect)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Tests: байтовый формат запроса/датаграмм (оркл-векторы uot)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::UOT_V2_MAGIC;

    #[test]
    fn request_encoding_matches_sing_uot() {
        // mihomo adapter: uot.Request{Destination: dest} (IsConnect=false
        // по умолчанию) → EncodeRequest = [0x00][Socksaddr(dest)].
        let dest = Address::domain("dns.example", 5353).unwrap();
        let stream_dummy = make_test_stream();
        let uot = UdpStream::new(stream_dummy, &dest, false).unwrap();
        // Точная проверка: первый байт — IsConnect, далее Socksaddr-адрес.
        assert_eq!(uot.request[0], 0x00); // IsConnect=false
        assert_eq!(uot.request[1], 0x03); // Socksaddr FQDN-тег
        // Socksaddr(dest) == то, что пишет mihomo SocksaddrSerializer.
        let socksaddr = dest.to_bytes(FamilyScheme::Socksaddr).unwrap();
        assert_eq!(&uot.request[1..], &socksaddr[..]);
    }

    #[test]
    fn is_connect_request_prefix() {
        let dest = Address::ipv4([10, 0, 0, 1], 53);
        let stream_dummy = make_test_stream();
        let uot = UdpStream::new(stream_dummy, &dest, true).unwrap();
        assert_eq!(uot.request[0], 0x01); // IsConnect=true
        assert_eq!(uot.request[1], 0x01); // Socksaddr IPv4-тег
    }

    #[test]
    fn invalid_destination_rejected() {
        // Fail-closed: домен > 255 байт — ошибка конструктора.
        let dest = Address::Domain {
            name: vec![b'a'; 256],
            port: 53,
        };
        let stream_dummy = make_test_stream();
        assert!(UdpStream::new(stream_dummy, &dest, false).is_err());
    }

    /// Тестовый стрим без транспорта (только для конструктора UdpStream;
    /// send/recv не вызываются в этих тестах).
    fn make_test_stream() -> AnytlsStream {
        make_test_stream_with_rx().0
    }

    /// Дренаж команд `open_stream` (SYN + SetBuffering) до первой DATA.
    async fn drain_until_data(
        rx: &mut tokio::sync::mpsc::Receiver<crate::session::WriteCmd>,
    ) -> Vec<u8> {
        use crate::session::WriteCmd;
        loop {
            match rx.recv().await {
                Some(WriteCmd::Data { data, .. }) => return data,
                Some(_) => continue, // SYN / SetBuffering
                None => panic!("канал команд закрыт до DATA"),
            }
        }
    }

    /// Тестовый стрим + канал команд writer'у (байтовые ассерты `send`).
    fn make_test_stream_with_rx() -> (
        AnytlsStream,
        tokio::sync::mpsc::Receiver<crate::session::WriteCmd>,
    ) {
        // AnytlsStream неконструируем извне крейта (приватные поля) —
        // тесты конструктора живут внутри сессии; здесь — обход через
        // минимальную сессию.
        use crate::padding::PaddingScheme;
        use crate::session::SessionInner;
        use tokio::sync::mpsc;
        // Bounded-каналы с прод-потолками (AGENTS §4).
        let (write_tx, write_rx) = mpsc::channel(crate::session::WRITE_QUEUE_CAPACITY);
        let (events_tx, _events_rx) = mpsc::channel(crate::session::EVENT_QUEUE_CAPACITY);
        let scheme = std::sync::Arc::new(tokio::sync::RwLock::new(std::sync::Arc::new(
            PaddingScheme::default_scheme().unwrap(),
        )));
        let inner = std::sync::Arc::new(SessionInner::new(
            1,
            write_tx,
            events_tx,
            scheme,
            std::time::Duration::from_secs(5),
        ));
        let session = crate::session::Session::new(inner);
        (session.open_stream().unwrap(), write_rx)
    }

    /// Байтовый расклад `send` (Исправление D-47: `dest.encode(&mut buf)`
    /// писал с нулевого смещения и затирал ленивый запрос — стенд-сервер
    /// читал тег адреса как байт IP «127»). Первая отправка:
    /// `[IsConnect][Socksaddr(dest)][UotAddr(dest)][u16 len][payload]`;
    /// вторая — без ленивого запроса.
    #[tokio::test]
    async fn send_byte_layout_appends_not_overwrites() {
        let dest = Address::ipv4([127, 0, 0, 1], 61106);
        let payload = b"aeris-uot-send-layout";
        let (stream, mut write_rx) = make_test_stream_with_rx();
        let mut uot = UdpStream::new(stream, &dest, false).unwrap();

        // 1-я отправка: ленивый запрос + адрес датаграммы + длина + payload.
        uot.send(&dest, payload).await.unwrap();
        let data = drain_until_data(&mut write_rx).await;
        let mut expect = vec![0x00u8]; // IsConnect=false
        expect.extend_from_slice(&dest.to_bytes(FamilyScheme::Socksaddr).unwrap());
        expect.extend_from_slice(&dest.to_bytes(FamilyScheme::Uot).unwrap());
        expect.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        expect.extend_from_slice(payload);
        assert_eq!(data, expect, "расклад первой отправки");

        // 2-я отправка: ленивый запрос уже записан — только датаграмма.
        uot.send(&dest, payload).await.unwrap();
        let data = drain_until_data(&mut write_rx).await;
        let mut expect = Vec::new();
        expect.extend_from_slice(&dest.to_bytes(FamilyScheme::Uot).unwrap());
        expect.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        expect.extend_from_slice(payload);
        assert_eq!(data, expect, "расклад второй отправки");
    }

    /// `IsConnect=true`: префикс 0x01, адрес датаграммы НЕ пишется.
    #[tokio::test]
    async fn send_byte_layout_is_connect() {
        let dest = Address::ipv4([10, 0, 0, 1], 53);
        let (stream, mut write_rx) = make_test_stream_with_rx();
        let mut uot = UdpStream::new(stream, &dest, true).unwrap();
        uot.send(&dest, b"x").await.unwrap();
        let data = drain_until_data(&mut write_rx).await;
        let mut expect = vec![0x01u8]; // IsConnect=true
        expect.extend_from_slice(&dest.to_bytes(FamilyScheme::Socksaddr).unwrap());
        // БЕЗ Uot-адреса (фиксированное назначение).
        expect.extend_from_slice(&1u16.to_be_bytes());
        expect.extend_from_slice(b"x");
        assert_eq!(data, expect, "расклад IsConnect=true");
    }

    #[test]
    fn magic_destination_unchanged() {
        // Стрим-назначение UoT v2 (используется create_udp_stream).
        let dest = crate::addr::uot_request_destination();
        assert_eq!(dest.port(), 0);
        match &dest {
            Address::Domain { name, .. } => assert_eq!(name, UOT_V2_MAGIC.as_bytes()),
            _ => panic!("expected domain"),
        }
    }
}
