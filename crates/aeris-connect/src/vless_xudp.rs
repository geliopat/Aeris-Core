//! VLESS XUDP-сессия (срез 12-44 P2 — паритет mihomo
//! `vless.go:389-398` + `transport/vless/conn.go:84-115` + sugar
//! `vless.go:476-487`): UDP-путь vless-ноды с XUDP-энкодингом.
//!
//! # Wire-семантика (эталон)
//!
//! 1. **Заголовок**: VLESS-запрос с `Command::Mux` (3) и БЕЗ адреса
//!    (Mux-флаг = `NetWork == UDP && xudp`, vless.go:460; Mux →
//!    командный байт 3, адрес НЕ пишется — transport/vless/conn.go:
//!    84-115). Цели датаграмм едут В ФРЕЙМАХ, не в заголовке.
//! 2. **Фреймы** (sing-vmess v0.2.5 грамматика — кодек верифицирован
//!    оркл-тестами `aeris-vmess::xudp`, НОЛЬ дублирования): первый
//!    фрейм клиента — StatusNew с `AddrPort(dst)` + опц. globalID(8);
//!    последующие — StatusKeep с `AddrPort(dst)`; серверные фреймы —
//!    `decode_server_frame` (адрес источника мосту НЕ нужен: сессия =
//!    один поток TUN).
//! 3. **globalID** (vless.go:390-393): 8 байт = maphash от
//!    source-адреса; невалидный источник → ВСЕ НУЛИ → поле опущено
//!    (`encode_first_frame`-семантика). Аэрис-мост не протакивает
//!    source-адрес в UDP-диал → ВСЕГДА нулевой (документированная
//!    аппроксимация: поле опущено = семантика «источник невалиден»).
//!
//! # Границы
//!
//! - `packet-addr`-ветка sugar'а (`packetaddr`/`packet`) —
//!   ОТДЕЛЬНЫЙ трек (консумпция packetaddr-фрейминга); вызывающая
//!   сторона гейтит ДО этого пути (честный `Unsupported` —
//!   [`crate::connect_node_xudp`]).
//! - Ответный заголовок — ленивый (прецедент [`connect_over_udp`]:
//!   сервер батчит его с первым body-данным).
//! - Vision-фрейминг — ТОЛЬКО TCP-сессия (прецедент
//!   `connect_over_udp`); Mux-заголовок несёт ПУСТОЙ addons.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

use aeris_vmess::xudp::{self, FrameEvent};

/// Размер чтения серверного потока (прецедент
/// [`aeris_vmess::READ_CHUNK_SIZE`] — тот же класс грамматики).
const READ_CHUNK_SIZE: usize = aeris_vmess::READ_CHUNK_SIZE;

/// Установленная VLESS **XUDP**-сессия: Mux-заголовок отправлен,
/// датаграммы едут XUDP-фреймами.Mirror-структура
/// [`aeris_vless::client::VlessUdpSession`] (split-половины —
/// дисциплина C.7d4b мостов).
pub struct VlessXudpSession<S> {
    reader: VlessXudpReadHalf<S>,
    writer: VlessXudpWriteHalf<S>,
}

/// Read-половина XUDP-сессии: ленивый ответный заголовок + буфер
/// серверных фреймов (дисциплина парсинга `VmessXudpSession::recv` —
/// накопительный буфер, Truncated → дочитка).
pub struct VlessXudpReadHalf<S> {
    stream: ReadHalf<S>,
    /// `true`, пока ответный заголовок НЕ прочитан (ленивый
    /// consumption — прецедент VlessUdpReadHalf).
    response_pending: bool,
    stream_buf: Vec<u8>,
    stream_pos: usize,
    eof: bool,
}

/// Write-половина XUDP-сессии: цели фреймов фиксированы при
/// установке (сессия = один поток TUN: один таргет).
pub struct VlessXudpWriteHalf<S> {
    stream: WriteHalf<S>,
    dest_port: u16,
    dest: aeris_vmess::address::Address,
    global_id: [u8; 8],
    /// `false`, пока первый фрейм НЕ записан (StatusNew → StatusKeep).
    first_written: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessXudpSession<S> {
    /// Отправить одну датаграмму (первая — StatusNew, далее
    /// StatusKeep).
    pub async fn send_datagram(&mut self, payload: &[u8]) -> Result<(), XudpError> {
        self.writer.send_datagram(payload).await
    }

    /// Принять одну датаграмму в `buf` (длина ответа).
    pub async fn recv_datagram(&mut self, buf: &mut [u8]) -> Result<usize, XudpError> {
        self.reader.recv_datagram(buf).await
    }

    /// Split-половины (дисциплина C.7d4b — мост гонит половины
    /// разными задачами).
    #[must_use]
    pub fn split(self) -> (VlessXudpReadHalf<S>, VlessXudpWriteHalf<S>) {
        (self.reader, self.writer)
    }
}

/// Ошибка XUDP-сессии (дисциплина: значения профиля НЕ в текст —
/// классы грамматик/состояния).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XudpError(String);

impl XudpError {
    /// Текст ошибки (статические классы — значений НЕТ).
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for XudpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the vless xudp session: {}", self.0)
    }
}

impl std::error::Error for XudpError {}

impl From<aeris_vless::Error> for XudpError {
    fn from(error: aeris_vless::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<aeris_vmess::Error> for XudpError {
    fn from(error: aeris_vmess::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<io::Error> for XudpError {
    fn from(error: io::Error) -> Self {
        Self(error.to_string())
    }
}

/// Conversion: `aeris_vless::Address` → `aeris_vmess::address::
/// Address` (одна и та же port-first грамматика сериализации —
/// адресные блоки совпадают побайтово; конверсия — типологическая,
/// НОЛЬ дублирования сериализаторов).
fn to_vmess_address(address: &aeris_vless::Address) -> aeris_vmess::address::Address {
    match address {
        aeris_vless::Address::Ipv4(ip) => aeris_vmess::address::Address::V4(*ip),
        aeris_vless::Address::Ipv6(ip) => aeris_vmess::address::Address::V6(*ip),
        aeris_vless::Address::Domain(domain) => {
            aeris_vmess::address::Address::Domain(domain.as_bytes().to_vec())
        }
    }
}

/// Установить XUDP-сессию поверх готового стрима: Mux-заголовок
/// (Command 3, БЕЗ адреса) → split-половины. `dest`/`dest_port` —
/// таргет датаграмм (едет В ПЕРВОМ ФРЕЙМЕ); `global_id` — нулевой →
/// поле опущено (семантика эталона «источник невалиден»).
///
/// Ответный заголовок НЕ читается здесь (ленивая дисциплина —
/// прецедент `connect_over_udp`).
pub async fn connect_over_xudp<S>(
    stream: S,
    account_id: &[u8; 16],
    dest_port: u16,
    dest: &aeris_vless::Address,
    global_id: [u8; 8],
) -> Result<VlessXudpSession<S>, XudpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Mux-заголовок: командный байт 3, адрес НЕ пишется (кодек
    // `aeris_vless` уже поддерживает Mux: has_address() == false).
    let request = aeris_vless::RequestHeader {
        command: aeris_vless::Command::Mux,
        address: None,
        // Vision — ТОЛЬКО TCP-сессия (прецедент connect_over_udp);
        // эталонный Mux-заголовок несёт addons по Flow, но
        // UDP-путь Vision не имеет.
        addons: aeris_vless::Addons::default(),
    };
    let mut header = Vec::new();
    aeris_vless::encode_request_header(account_id, 0, &request, &mut header)?;

    let mut stream = stream;
    stream.write_all(&header).await?;
    stream.flush().await?;

    let (read_stream, write_stream) = tokio::io::split(stream);
    Ok(VlessXudpSession {
        reader: VlessXudpReadHalf {
            stream: read_stream,
            response_pending: true,
            stream_buf: Vec::new(),
            stream_pos: 0,
            eof: false,
        },
        writer: VlessXudpWriteHalf {
            stream: write_stream,
            dest_port,
            dest: to_vmess_address(dest),
            global_id,
            first_written: false,
        },
    })
}

impl<S: AsyncRead + Unpin> VlessXudpReadHalf<S> {
    /// Принять одну датаграмму в `buf`. Первый вызов ЛЕНИВО
    /// консумит ответный заголовок; затем — цикл парсинга
    /// серверных фреймов из накопительного буфера (прецедент
    /// `VmessXudpSession::recv`): Truncated → дочитка, End → ошибка
    /// сессии, Skipped → пропуск.
    pub async fn recv_datagram(&mut self, buf: &mut [u8]) -> Result<usize, XudpError> {
        if self.response_pending {
            aeris_vless::client::read_response_header(&mut self.stream).await?;
            self.response_pending = false;
        }
        loop {
            // Парсинг из накопленного буфера.
            loop {
                if self.stream_pos >= self.stream_buf.len() {
                    break;
                }
                match xudp::decode_server_frame(&self.stream_buf, self.stream_pos) {
                    Ok((consumed, FrameEvent::Datagram { payload, .. })) => {
                        self.stream_pos += consumed;
                        if payload.is_empty() {
                            return Err(XudpError("zero-length xudp datagram".to_owned()));
                        }
                        if payload.len() > buf.len() {
                            return Err(XudpError(
                                "xudp datagram exceeds receive buffer".to_owned(),
                            ));
                        }
                        buf[..payload.len()].copy_from_slice(&payload);
                        self.compact();
                        return Ok(payload.len());
                    }
                    Ok((consumed, FrameEvent::End)) => {
                        self.stream_pos += consumed;
                        self.eof = true;
                        self.compact();
                        return Err(XudpError("xudp session ended".to_owned()));
                    }
                    Ok((consumed, FrameEvent::Skipped)) => {
                        self.stream_pos += consumed;
                    }
                    Err(error) if error.kind() == aeris_vmess::ErrorKind::Truncated => break,
                    Err(error) => return Err(error.into()),
                }
            }
            if self.eof {
                return Err(XudpError("xudp session closed".to_owned()));
            }
            let mut raw = vec![0u8; READ_CHUNK_SIZE];
            let read = self.stream.read(&mut raw).await?;
            if read == 0 {
                self.eof = true;
                continue;
            }
            self.stream_buf.extend_from_slice(&raw[..read]);
        }
    }

    fn compact(&mut self) {
        if self.stream_pos > 0 {
            self.stream_buf.drain(..self.stream_pos);
            self.stream_pos = 0;
        }
    }
}

impl<S: AsyncWrite + Unpin> VlessXudpWriteHalf<S> {
    /// Отправить одну датаграмму XUDP-фреймом (первая — StatusNew с
    /// globalID, далее StatusKeep). Пустой payload / непоместимый в
    /// u16 — отказ кодека (дисциплина VlessUdpWriteHalf).
    pub async fn send_datagram(&mut self, payload: &[u8]) -> Result<(), XudpError> {
        let frame = if self.first_written {
            xudp::encode_keep_frame(self.dest_port, &self.dest, payload)?
        } else {
            xudp::encode_first_frame(self.dest_port, &self.dest, &self.global_id, payload)?
        };
        self.first_written = true;
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    /// Тестовый аккаунт (не секрет; фиксирован для детерминизма).
    const ACCOUNT: [u8; 16] = [0x11; 16];

    fn dest() -> aeris_vless::Address {
        aeris_vless::Address::Ipv4([203, 0, 113, 2])
    }

    /// accumulate-дескидчик запросного заголовка (ленивая дисциплина
    /// фикстур — публичный кодек `aeris_vless`).
    async fn peer_read_request(peer: &mut DuplexStream) -> aeris_vless::RequestHeader {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            match aeris_vless::decode_request_header(&buf, 0) {
                Ok((header, _port, consumed)) => {
                    assert_eq!(consumed, buf.len(), "no body may precede the header");
                    return header;
                }
                Err(err) if err.kind() == "unexpected-eof" => {
                    let n = peer.read(&mut tmp).await.expect("peer read");
                    assert_ne!(n, 0, "peer closed before the header");
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) => panic!("peer decode failed: {err}"),
            }
        }
    }

    /// Серверный фрейм по документированной грамматике (фикстура —
    /// ручная сборка ОДНОГО фрейма; прод-грамматика — публичный
    /// `decode_server_frame`, дублирования прод-кода НЕТ).
    fn server_frame(port: u16, src: &aeris_vmess::address::Address, payload: &[u8]) -> Vec<u8> {
        let mut addrport = Vec::new();
        aeris_vmess::address::write_addrport(&mut addrport, port, src);
        let mut out = Vec::new();
        out.extend_from_slice(&((5 + addrport.len()) as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // session ID
        out.push(2); // status: Keep
        out.push(1); // option: data
        out.push(2); // network: udp
        out.extend_from_slice(&addrport);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Пустой ответный заголовок (версия 0 + нулевая длина addons) —
    /// фикстура публичного кодека.
    fn empty_response() -> Vec<u8> {
        let mut header = Vec::new();
        aeris_vless::encode_response_header(
            &aeris_vless::ResponseHeader {
                addons: aeris_vless::Addons::default(),
            },
            &mut header,
        )
        .expect("encode response");
        header
    }

    #[tokio::test]
    async fn mux_header_has_no_address_and_frames_carry_the_destination() {
        let (client, mut peer) = duplex(64 * 1024);
        let mut session = connect_over_xudp(client, &ACCOUNT, 443, &dest(), [0u8; 8])
            .await
            .expect("connect");

        // 1) Заголовок: Command::Mux, БЕЗ адреса (паритет
        //    transport/vless/conn.go:101-102).
        let header = peer_read_request(&mut peer).await;
        assert_eq!(header.command, aeris_vless::Command::Mux);
        assert!(header.address.is_none(), "Mux-заголовок НЕ несёт адрес");

        // 2) Первая датаграмма → StatusNew-фрейм с адресом цели;
        //    нулевой globalID → поле опущено. Длина фрейма:
        //    2(len) + 5(hdr) + 7(addrport: port+type+ipv4) + 0(gid)
        //    + 2(len) + 5(payload) = 21 байт.
        session.send_datagram(b"hello").await.expect("send");
        let mut frame = Vec::new();
        while frame.len() < 21 {
            let mut tmp = [0u8; 64];
            let n = peer.read(&mut tmp).await.expect("peer read");
            assert_ne!(n, 0, "peer closed mid-frame");
            frame.extend_from_slice(&tmp[..n]);
        }
        // Поле длины = headerLen-4 = (2+5+7+0+2)-4 = 12.
        assert_eq!(u16::from_be_bytes([frame[0], frame[1]]), 12);
        assert_eq!(frame[4], aeris_vmess::STATUS_NEW, "первый фрейм — New");
        assert_eq!(frame[5], aeris_vmess::OPTION_DATA);
        assert_eq!(frame[6], aeris_vmess::NETWORK_UDP);
        // AddrPort: порт 443 (BE), тип 1 (IPv4), адрес.
        assert_eq!(u16::from_be_bytes([frame[7], frame[8]]), 443);
        assert_eq!(frame[9], 1);
        assert_eq!(&frame[10..14], &[203, 0, 113, 2]);
        // Нулевого globalID-поля НЕТ: длина payload-префикса = 5.
        assert_eq!(u16::from_be_bytes([frame[14], frame[15]]), 5);
        assert_eq!(&frame[16..21], b"hello");

        // 3) Серверный ответ: ленивый ответный заголовок + фрейм.
        let src = aeris_vmess::address::Address::V4([198, 51, 100, 7]);
        let mut server_bytes = empty_response();
        server_bytes.extend_from_slice(&server_frame(443, &src, b"world"));
        peer.write_all(&server_bytes).await.expect("server write");
        let mut buf = [0u8; 64];
        let n = session.recv_datagram(&mut buf).await.expect("recv");
        assert_eq!(&buf[..n], b"world");

        // 4) Вторая датаграмма → StatusKeep (адрес цели — в фрейме).
        session.send_datagram(b"again").await.expect("send2");
        let mut keep = Vec::new();
        while keep.len() < 21 {
            let mut tmp = [0u8; 64];
            let n = peer.read(&mut tmp).await.expect("peer read");
            assert_ne!(n, 0, "peer closed mid-frame");
            keep.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(keep[4], aeris_vmess::STATUS_KEEP, "далее — Keep");
        assert_eq!(&keep[16..21], b"again");
    }

    #[tokio::test]
    async fn nonzero_global_id_rides_the_first_frame() {
        let (client, mut peer) = duplex(64 * 1024);
        let gid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut session = connect_over_xudp(client, &ACCOUNT, 443, &dest(), gid)
            .await
            .expect("connect");
        // Заголовок Mux consumption-ится фикстурой (иначе байты
        // заголовка остаются в потоке и сбивают раскладку фрейма).
        let header = peer_read_request(&mut peer).await;
        assert_eq!(header.command, aeris_vless::Command::Mux);
        session.send_datagram(b"q").await.expect("send");
        // Длина: 2 + 5 + 7 + 8(gid) + 2 + 1 = 25 байт.
        let mut frame = Vec::new();
        while frame.len() < 25 {
            let mut tmp = [0u8; 64];
            let n = peer.read(&mut tmp).await.expect("peer read");
            assert_ne!(n, 0, "peer closed mid-frame");
            frame.extend_from_slice(&tmp[..n]);
        }
        // Поле длины = headerLen-4 = (2+5+7+8+2)-4 = 20.
        assert_eq!(u16::from_be_bytes([frame[0], frame[1]]), 20);
        assert_eq!(&frame[14..22], &gid, "globalID едет в первом фрейме");
        assert_eq!(u16::from_be_bytes([frame[22], frame[23]]), 1);
        assert_eq!(frame[24], b"q"[0]);
    }

    #[tokio::test]
    async fn session_end_frame_closes_the_session() {
        let (client, mut peer) = duplex(64 * 1024);
        let mut session = connect_over_xudp(client, &ACCOUNT, 443, &dest(), [0u8; 8])
            .await
            .expect("connect");
        // Сервер шлёт ответный заголовок + StatusEnd-фрейм.
        let mut server_bytes = empty_response();
        // StatusEnd: длина-поле = 5+0? — грамматики из docs: тот же
        // заголовок фрейма со статусом End (3) и БЕЗ данных.
        server_bytes.extend_from_slice(&[
            5u16.to_be_bytes()[0],
            5u16.to_be_bytes()[1],
            0,
            0, // session ID
            3, // status: End
            0, // option: нет данных
            2, // network: udp
        ]);
        peer.write_all(&server_bytes).await.expect("server write");
        let mut buf = [0u8; 64];
        let err = session.recv_datagram(&mut buf).await.unwrap_err();
        assert!(err.message().contains("ended") || err.message().contains("closed"));
    }
}
