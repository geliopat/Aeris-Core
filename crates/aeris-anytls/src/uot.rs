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

    /// Принять датаграммы: адрес + payload (склейка фрагментов PSH —
    /// внутри [`AnytlsStream::read_exact`]).
    pub async fn recv(&mut self) -> Result<(Address, Vec<u8>)> {
        // 1. Байт семейства адреса (AddrParser).
        let mut family = [0u8; 1];
        self.stream.read_exact(&mut family).await?;
        // 2. Wire-адрес (размер зависит от семейства). Байт длины FQDN —
        //    ЧАСТЬ wire-адреса (симметрично `to_bytes(Uot)`: отправка
        //    пишет `[0x02][len][name][port]`; приём восстанавливает его —
        //    иначе декодер примет первый байт имени за длину).
        let addr_bytes: Vec<u8> = match family[0] {
            0x00 => {
                // IPv4: family + 4 байт адреса + порт.
                let mut b = vec![0u8; 1 + 4 + 2];
                b[0] = family[0];
                self.stream.read_exact(&mut b[1..]).await?;
                b
            }
            0x01 => {
                // IPv6: family + 16 байт адреса + порт.
                let mut b = vec![0u8; 1 + 16 + 2];
                b[0] = family[0];
                self.stream.read_exact(&mut b[1..]).await?;
                b
            }
            0x02 => {
                // FQDN: u8-длина + имя + порт.
                let mut len_byte = [0u8; 1];
                self.stream.read_exact(&mut len_byte).await?;
                let mut b = vec![0u8; 1 + 1 + len_byte[0] as usize + 2];
                b[0] = family[0];
                b[1] = len_byte[0];
                self.stream.read_exact(&mut b[2..]).await?;
                b
            }
            other => {
                return Err(Error::with_context(
                    ErrorKind::InvalidFrame,
                    "unknown uot address family byte",
                    format!("{other:#04x}"),
                ));
            }
        };
        let (addr, n) = Address::decode(&addr_bytes, FamilyScheme::Uot)?;
        debug_assert_eq!(n, addr_bytes.len());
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
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<crate::session::WriteCmd>,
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
        tokio::sync::mpsc::UnboundedReceiver<crate::session::WriteCmd>,
    ) {
        // AnytlsStream неконструируем извне крейта (приватные поля) —
        // тесты конструктора живут внутри сессии; здесь — обход через
        // минимальную сессию.
        use crate::padding::PaddingScheme;
        use crate::session::SessionInner;
        use tokio::sync::mpsc;
        let (write_tx, write_rx) = mpsc::unbounded_channel();
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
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

    // -----------------------------------------------------------------------
    // D-54 б3 с2: recv-декод (семейства/усечения), отказы send, close/Debug.
    // Конвенция: сессия поверх скриптованного сервера, схема stop=0
    // (чистые кадры); датаграмм-блоки шлются PSH-кадрами после регистрации
    // стрима.
    // -----------------------------------------------------------------------

    use crate::tls_harness::{client_session, frame_bytes, server_config, spawn_scripted_server};
    use crate::wire::Command;
    use std::time::Duration;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn scheme_no_padding() -> crate::padding::PaddingScheme {
        crate::padding::PaddingScheme::parse(b"stop=0").expect("stop=0 валиден")
    }

    /// Сессия + UdpStream (стрим зарегистрирован; кадрами шлём PSH sid'а).
    async fn uot_with_server() -> (
        crate::tls_harness::ScriptedServer,
        crate::tls_harness::LocalSession,
        UdpStream,
    ) {
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(&scripted.server, scheme_no_padding(), 1, TEST_TIMEOUT).await;
        let stream = ls.session.open_stream().unwrap();
        let sid = stream.id();
        let dest = Address::domain("assoc.test", 53).unwrap();
        let uot = UdpStream::new(stream, &dest, false).unwrap();
        assert_eq!(uot.stream_id(), sid);
        assert_eq!(uot.session_seq(), 1);
        (scripted, ls, uot)
    }

    async fn recv_timeout(uot: &mut UdpStream) -> crate::Result<(Address, Vec<u8>)> {
        tokio::time::timeout(TEST_TIMEOUT, uot.recv())
            .await
            .expect("recv вовремя")
    }

    #[tokio::test]
    async fn recv_ipv4_datagram() {
        let (scripted, ls, mut uot) = uot_with_server().await;
        // [0x00][127.0.0.1][61106 BE][len BE][payload].
        let payload = b"ping";
        let mut block = vec![0x00u8, 127, 0, 0, 1];
        block.extend_from_slice(&61106u16.to_be_bytes());
        block.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        block.extend_from_slice(payload);
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &block))
            .unwrap();
        let (addr, got) = recv_timeout(&mut uot).await.unwrap();
        assert_eq!(addr, Address::ipv4([127, 0, 0, 1], 61106));
        assert_eq!(got, payload);
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_ipv6_datagram() {
        let (scripted, ls, mut uot) = uot_with_server().await;
        // 2001:0db8::1 — 16 байт (8 слов BE).
        let ip = [0x2001u16, 0x0db8, 0, 0, 0, 0, 0, 1]
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect::<Vec<u8>>();
        assert_eq!(ip.len(), 16);
        let mut block = vec![0x01u8];
        block.extend_from_slice(&ip);
        block.extend_from_slice(&53u16.to_be_bytes());
        block.extend_from_slice(&1u16.to_be_bytes());
        block.push(0xAB);
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &block))
            .unwrap();
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&ip);
        let (addr, got) = recv_timeout(&mut uot).await.unwrap();
        assert_eq!(addr, Address::ipv6(octets, 53));
        assert_eq!(got, b"\xAB");
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_fqdn_datagram() {
        let (scripted, ls, mut uot) = uot_with_server().await;
        let name = b"udp.example";
        let payload = b"query-bytes";
        let mut block = vec![0x02u8, name.len() as u8];
        block.extend_from_slice(name);
        block.extend_from_slice(&5353u16.to_be_bytes());
        block.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        block.extend_from_slice(payload);
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &block))
            .unwrap();
        let (addr, got) = recv_timeout(&mut uot).await.unwrap();
        assert_eq!(
            addr,
            Address::Domain {
                name: name.to_vec(),
                port: 5353
            }
        );
        assert_eq!(got, payload);
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_glues_fragments_across_psh_frames() {
        // Сервер фрагментирует крупную датаграмму (writeDataFrame):
        // read_exact склеивает PSH-фрагменты.
        let (scripted, ls, mut uot) = uot_with_server().await;
        let payload = vec![0x5Au8; 300];
        let mut block = vec![0x00u8, 10, 1, 2, 3];
        block.extend_from_slice(&1234u16.to_be_bytes());
        block.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        block.extend_from_slice(&payload);
        // Разрыв посередине payload.
        let cut = 1 + 4 + 2 + 2 + 100;
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &block[..cut]))
            .unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &block[cut..]))
            .unwrap();
        let (addr, got) = recv_timeout(&mut uot).await.unwrap();
        assert_eq!(addr, Address::ipv4([10, 1, 2, 3], 1234));
        assert_eq!(got, payload);
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_two_datagrams_back_to_back() {
        // Две датаграммы в ОДНОМ PSH-кадре + вторая в следующем.
        let (scripted, ls, mut uot) = uot_with_server().await;
        let mut block = Vec::new();
        let dgrams: [([u8; 4], Vec<u8>); 2] = [
            ([9, 9, 9, 9], b"first".to_vec()),
            ([8, 8, 8, 8], b"second".to_vec()),
        ];
        for (ip, msg) in dgrams {
            block.push(0x00);
            block.extend_from_slice(&ip);
            block.extend_from_slice(&53u16.to_be_bytes());
            block.extend_from_slice(&(msg.len() as u16).to_be_bytes());
            block.extend_from_slice(&msg);
        }
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &block))
            .unwrap();
        let (addr1, p1) = recv_timeout(&mut uot).await.unwrap();
        assert_eq!(addr1, Address::ipv4([9, 9, 9, 9], 53));
        assert_eq!(p1, b"first");
        let (addr2, p2) = recv_timeout(&mut uot).await.unwrap();
        assert_eq!(addr2, Address::ipv4([8, 8, 8, 8], 53));
        assert_eq!(p2, b"second");
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_unknown_family_byte_fails_closed() {
        // Байт семейства вне {0x00,0x01,0x02} → InvalidFrame (поток не
        // десинхронизирован молча).
        let (scripted, ls, mut uot) = uot_with_server().await;
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &[0x07u8]))
            .unwrap();
        let err = recv_timeout(&mut uot).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
        assert_eq!(err.detail(), "unknown uot address family byte");
        assert_eq!(err.context(), Some("0x07"));
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_truncated_block_kills_session() {
        // FQDN-длина обещает 200 байт имени, пир шлёт 3 и рвёт
        // соединение → сессия мертва → ошибка чтения стрима.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(&scripted.server, scheme_no_padding(), 1, TEST_TIMEOUT).await;
        let stream = ls.session.open_stream().unwrap();
        let dest = Address::domain("assoc.test", 53).unwrap();
        let mut uot = UdpStream::new(stream, &dest, false).unwrap();
        let mut block = vec![0x02u8, 200];
        block.extend_from_slice(b"abc");
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &block))
            .unwrap();
        drop(scripted.script_tx); // handler завершится → соединение закрыто.
        let err = recv_timeout(&mut uot).await.unwrap_err();
        // Сессия мертва (обрыв транспорта) — ошибка чтения стрима.
        assert!(
            ls.session.is_closed() || err.kind() == ErrorKind::Closed,
            "обрыв зафиксирован: {:?}",
            err.kind()
        );
    }

    #[tokio::test]
    async fn send_payload_over_u16_fails_closed() {
        // Отклонение от mihomo (документировано): mihomo УСЕЧАЕТ длину
        // (повреждённая датаграмма); мы — ошибка.
        let (stream, mut write_rx) = make_test_stream_with_rx();
        let dest = Address::ipv4([127, 0, 0, 1], 53);
        let mut uot = UdpStream::new(stream, &dest, false).unwrap();
        let payload = vec![0u8; u16::MAX as usize + 1];
        let err = uot.send(&dest, &payload).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
        assert_eq!(err.detail(), "udp payload exceeds u16");
        let ctx = payload.len().to_string();
        assert_eq!(err.context(), Some(ctx.as_str()));
        // Канал команд НЕ загрязнён DATA-кадром (контрольные команды
        // open_stream — SYN/SetBuffering — drained).
        let mut cmds = Vec::new();
        while let Ok(cmd) = write_rx.try_recv() {
            cmds.push(cmd);
        }
        assert!(
            cmds.iter()
                .all(|c| !matches!(c, crate::session::WriteCmd::Data { .. })),
            "DATA-кадра не было"
        );
        // Граница: РОВНО u16::MAX — валидно.
        let payload = vec![0u8; u16::MAX as usize];
        uot.send(&dest, &payload).await.unwrap();
        let _ = drain_until_data(&mut write_rx).await;
    }

    #[tokio::test]
    async fn send_invalid_dest_fails_closed() {
        // Домен > 255 байт (прямой вариант) → ошибка кодирования адреса.
        let (stream, _write_rx) = make_test_stream_with_rx();
        let dest = Address::ipv4([127, 0, 0, 1], 53);
        let mut uot = UdpStream::new(stream, &dest, false).unwrap();
        let bad = Address::Domain {
            name: vec![b'a'; 256],
            port: 53,
        };
        let err = uot.send(&bad, b"x").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidAddress);
    }

    #[tokio::test]
    async fn close_sends_fin_and_is_idempotent() {
        // close стрима: FIN на проводе (после SYN из буфера packet 1);
        // повторный close — идемпотентен (без нового FIN).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(&scripted.server, scheme_no_padding(), 1, TEST_TIMEOUT).await;
        let stream = ls.session.open_stream().unwrap();
        let sid = stream.id();
        let dest = Address::domain("assoc.test", 53).unwrap();
        let mut uot = UdpStream::new(stream, &dest, false).unwrap();
        uot.close().await.unwrap();
        let (cmd, _, _) = next_frame_obs(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Syn);
        let (cmd, fin_sid, _) = next_frame_obs(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Fin);
        assert_eq!(fin_sid, sid);
        // Повторный close: без паники, без дополнительного FIN.
        uot.close().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            scripted.obs_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        ls.session.close();
    }

    async fn next_frame_obs(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<(Command, u32, Vec<u8>)>,
    ) -> (Command, u32, Vec<u8>) {
        tokio::time::timeout(TEST_TIMEOUT, rx.recv())
            .await
            .expect("кадр вовремя")
            .expect("канал жив")
    }

    #[tokio::test]
    async fn udp_stream_debug_format() {
        let (_scripted, _ls, uot) = uot_with_server().await;
        let dbg = format!("{uot:?}");
        assert!(dbg.contains("UdpStream"));
        assert!(dbg.contains("stream_id: 1"));
        assert!(dbg.contains("session_seq: 1"));
        assert!(dbg.contains("request_written: false"));
        assert!(dbg.contains("is_connect: false"));
    }
}
