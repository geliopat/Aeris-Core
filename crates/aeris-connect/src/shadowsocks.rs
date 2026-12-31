//! Shadowsocks классический — диспетчерский срез (парити-программа A2).
//!
//! Проводит проверенный [`aeris_shadowsocks_core`] кодек (реестр T1 AEAD
//! ×5 + T2 потоки ×11, включая расширение владельца `RC4` (:5517);
//! двойной оркл 26.12 — Go stdlib + форк metacubex/chacha ≡
//! независимый Python; журнал A2) в слой connect:
//! `ShadowsocksNodeSpec` (fail-closed разбор полей из одного декодированного
//! значения `proxies[]` JSON; метод + KDF-ключ разбираются eagerly) →
//! DNS resolve → сырой транспорт (TCP-стрим / UDP-датаграммный сокет) →
//! типизированная сессия.
//!
//! # Транспортная поверхность
//!
//! * **TCP** — сессия едет по сырому стриму транспорта: классический SS
//!   несёт собственное шифрование (AEAD/потоки), TLS-слоя НЕТ (паритет
//!   референса, который никогда не заворачивает legacy SS в TLS;
//!   `plugin`/obfs-добавки отвергаются ниже).
//! * **UDP** (`udp: true` на карточке) — привязанный датаграммный сокет
//!   на соединение; каждая исходящая датаграмма кодируется с фиксированной
//!   целью соединения (кодек БЕЗСОСТОЯТЕЛЕН на датаграмму — паритет
//!   Xray `EncodePacket` ≡ sing-shadowsocks2 `clientPacketConn` ≡ mihomo
//!   `Pack`).
//!
//! Fail-closed по всему остальному:
//!
//! * Методы ss2022 (`2022-blake3-*`) — реестр кодека отвергает на разборе
//!   ([`ConnectError::Shadowsocks`]); ss2022 остаётся на своём срезе
//!   (P1 slice C — `shadowsocks2022`).
//! * Отложенные семейства T3 (17 mihomo-only экзотов — решение владельца
//!   :5519-5522, задокументированное расхождение, PARITY строка 28) —
//!   `Error::CipherNotSupported` от кодека, surfaced на разборе.
//! * `DUMMY` — [`ConnectError::Unsupported`] на разборе (внутренний
//!   passthrough без addr-семантики сессий; кодека отвергает и в
//!   `TcpSession`/`UdpSession` — defense in depth).
//! * Mihomo-добавки — `plugin`/`plugin-opts` (obfs/v2ray-plugin),
//!   `udp-over-tcp` (UOT) — [`ConnectError::Unsupported`] (расхождение
//!   задокументировано; UOT-отложен, PARITY строка 28).
//! * `network` отличный от `tcp` — [`ConnectError::Unsupported`]
//!   (aeris-config уже отвергает `network` на ss-карточках; defense in
//!   depth, та же дисциплина, что у срезов ss2022/Trojan).
//!
//! # Mihomo-маппинг полей (ShadowSocksOption, af0c8cd6)
//!
//! * `cipher` → имя метода (UPPER + алiасы `PickCipher` + реестр T1/T2;
//!   кодек резолвит точные имена, иначе fail-closed).
//! * `password` → вход KDF: ОБЫЧНАЯ строка (классическая SS-спека —
//!   MD5-цепь по сырым байтам; БЕЗ base64/multi-PSK-синтаксиса ss2022);
//!   секрет — никогда не логируется, никогда не попадает в диагностику.
//! * `server` / `port` → идентичность узла (перепроверяются здесь;
//!   aeris-config валидировал форму).
//! * `udp` → узел принимает UDP-соединения на привязанном
//!   датаграммном сокете.
//!
//! # Гигиена секретов
//!
//! Пароль и KDF-ключ — секретный материал: разбираются eagerly при
//! построении спеки и используются сессиями, но никогда не логируются и
//! никогда не включаются в диагностику ошибок (AGENTS §2, SPECIFICATION
//! §7; в ошибках — только пути полей; `Debug` спеки редуцирует).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use aeris_shadowsocks_core::{Addr, AddrPort, Cipher, Method, UdpSession};
use aeris_transport::{Transport, UdpConnection};

use crate::{ConnectError, NodeResolver, TargetSpec};

// ---------------------------------------------------------------------------
// Сессийные тайп-алиасы поверх сырого стрима транспорта
// ---------------------------------------------------------------------------

/// TCP-стрим-сессия (addr-прелюдия ПЕРВЫМ write-направлением поверх
/// [`aeris_shadowsocks_core::SsStream`]; чтение — чистый поток БЕЗ addr).
/// Стрим — сырой хендл транспорта: классический SS не имеет TLS-слоя.
pub type ShadowsocksTcpSession =
    aeris_shadowsocks_core::TcpSession<aeris_transport::TcpStreamHandle>;

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// Типизированное описание одного узла классического Shadowsocks,
/// достаточное для установления сессии. Строится из валидированного
/// конфига вызывающей стороной; этот слой не ревалидирует схему конфига
/// (это работа `aeris-config`), но перепроверяет формы полей fail-closed
/// (defense in depth, прецедент `NodeSpec`) И разбирает метод + KDF-ключ
/// eagerly, так что невалидная карточка падает при построении спеки, а не
/// при первом connect.
#[derive(Clone)]
pub struct ShadowsocksNodeSpec {
    /// Разобранный eagerly метод + KDF-ключ (источник сессионного
    /// материала; редуцирует).
    cipher: Cipher,
    /// Хост сервера узла: IPv4/IPv6-литерал или домен, резолвящийся при
    /// connect.
    pub server: String,
    /// Порт сервера узла.
    pub port: u16,
    /// `udp`: узел принимает UDP-соединения.
    pub udp: bool,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`].
    pub dial: crate::basic_dial::DialOptions,
    /// Назначение, запрашиваемое через прокси.
    pub target: TargetSpec,
}

impl std::fmt::Debug for ShadowsocksNodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Редуцируется: KDF-ключ — секретный материал (AGENTS §2); виден
        // только метод (константа реестра — не секрет).
        f.debug_struct("ShadowsocksNodeSpec")
            .field("method", &self.cipher.method())
            .field("server", &self.server)
            .field("port", &self.port)
            .field("udp", &self.udp)
            .field("dial", &self.dial)
            .field("target", &self.target)
            .finish()
    }
}

impl ShadowsocksNodeSpec {
    /// Построить [`ShadowsocksNodeSpec`] из одного уже декодированного
    /// значения `proxies[]` JSON (как выдаёт
    /// `aeris-config::ConfigDocument::proxies`). Назначение `target`
    /// supplied вызывающей стороной — маршрутизация отдельная
    /// забота от идентичности узла.
    ///
    /// Fail-closed в рамках скоупа этого среза (см. модуль-док):
    /// `DUMMY`, не-`tcp` `network`, obfs/plugin-добавка, UOT, отсутствующие/
    /// пустые `cipher`/`password` или метод вне реестра T1+T2 (включая
    /// ss2022 и отложенные семейства T3) отвергаются, а не тихо
    /// понижается.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Имя метода (Mihomo называет поле SS-метода `cipher`): обязательно
        // непустая строка. Набор значений валидирует кодек ниже.
        let cipher_name = obj
            .get("cipher")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].cipher"))?;
        if cipher_name.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].cipher"));
        }

        // Пароль: обязательная непустая ОБЫЧНАЯ строка (классическая
        // SS-спека — KDF/MD5-цепь по сырым байтам пароля; БЕЗ
        // base64/multi-PSK-синтаксиса ss2022; пустой пароль падает
        // fail-closed как сигнал misconfiguration — дисциплина срезов
        // ss2022/Trojan).
        let password = obj
            .get("password")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].password"))?;
        if password.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].password"));
        }

        // Идентичность сервера (перепроверяется здесь; aeris-config
        // валидировал форму).
        let server = obj
            .get("server")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].server"))?;
        let port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or(ConnectError::InvalidField("proxies[].port"))?;

        // Network: только `tcp` имеет проверенный connect-путь на этом
        // срезе (aeris-config уже отвергает `network` на ss-карточках;
        // defense in depth).
        if let Some(network) = obj.get("network").and_then(serde_json::Value::as_str)
            && network != "tcp"
        {
            return Err(ConnectError::Unsupported("network"));
        }

        // obfs/plugin-добавка (Mihomo `plugin`: obfs/v2ray-plugin; решение
        // принимает переключатель, `plugin-opts` инертен без него —
        // семантика референса).
        if let Some(plugin) = obj.get("plugin").and_then(serde_json::Value::as_str)
            && !plugin.is_empty()
        {
            return Err(ConnectError::Unsupported("plugin (obfs)"));
        }

        // A1: REALITY-композиция обслуживается ТОЛЬКО срезом ss2022
        // (Xray-паритет: REALITY — dialer-level обёртка,
        // `proxy/shadowsocks/client.go:70`). Legacy-SS отвергает блок
        // fail-closed (граница A2-среза — задокументированное
        // расхождение: Xray поддерживает legacy SS через generic
        // `streamSettings`; молчаливый игнор блока запрещён —
        // дисциплина «отклонять, а не тихо понижать»).
        if let Some(value) = obj.get("reality-opts")
            && !value.is_null()
        {
            return Err(ConnectError::Unsupported("reality-opts (legacy ss)"));
        }

        // UDP-over-TCP: возможность вне скоупа кодека этого среза
        // (отложена; расхождение задокументировано — PARITY строка 28).
        match obj.get("udp-over-tcp") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Bool(true)) => {
                return Err(ConnectError::Unsupported("udp-over-tcp"));
            }
            Some(serde_json::Value::Bool(false)) => {}
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp-over-tcp")),
        }

        // `udp` (отсутствует/null → false, строгий тип bool).
        let udp = match obj.get("udp") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp")),
        };

        // Eager-разбор метода + KDF (падение при построении спеки, а не при
        // первом connect): отвергает методы ss2022, отложенные семейства T3
        // (решение владельца :5519-5522) и неизвестные имена.
        let cipher = Cipher::pick(cipher_name, password).map_err(ConnectError::Shadowsocks)?;
        // DUMMY: внутренний passthrough без addr-семантики сессий —
        // отвергается ЗДЕСЬ (кодек отвергает и в TcpSession/UdpSession —
        // defense in depth; падение при построении спеки).
        if matches!(cipher.method(), Method::Dummy) {
            return Err(ConnectError::Unsupported(
                "DUMMY cipher (no session addr semantics)",
            ));
        }

        // C7 12-40c: нодный BasicOption (пять ключей диал-опций — слабые
        // формы эталона; матрица консумпции — [`crate::basic_dial`]).
        let dial = crate::basic_dial::DialOptions::from_proxy(obj)?;

        Ok(Self {
            cipher,
            server: server.to_owned(),
            port,
            udp,
            dial,
            target,
        })
    }

    /// Разрешённый кодек-шифр (метод + KDF-ключ, разобранный eagerly).
    pub(crate) fn cipher(&self) -> &Cipher {
        &self.cipher
    }
}

// ---------------------------------------------------------------------------
// Маппинг назначения
// ---------------------------------------------------------------------------

/// Представить хост назначения как SS addrport классической спеки
/// (семья-байт ПЕРВЫЙ, порт ПОСЛЕДНИЙ — SOCKS5-стиль). Длина домена
/// перепроверяется здесь (1..=255) ради понятной connect-ошибки; кодек
/// валидирует при кодировании.
fn ss_target_addr_port(target: &TargetSpec) -> Result<AddrPort, ConnectError> {
    let addr = if let Ok(ipv4) = target.host.parse::<std::net::Ipv4Addr>() {
        Addr::Ipv4(ipv4.octets())
    } else if let Ok(ipv6) = target.host.parse::<std::net::Ipv6Addr>() {
        Addr::Ipv6(ipv6.octets())
    } else {
        if target.host.is_empty() || target.host.len() > u8::MAX as usize {
            return Err(ConnectError::InvalidTarget);
        }
        Addr::Domain(target.host.clone())
    };
    Ok(AddrPort::new(addr, target.port))
}

// ---------------------------------------------------------------------------
// Connect-пути (сырой транспорт; БЕЗ TLS — протокол несёт собственное
// шифрование)
// ---------------------------------------------------------------------------

/// Установить TCP-сессию классического Shadowsocks к `spec` через
/// `transport`.
///
/// Поток: target addrport → resolve → транспортный TCP connect (dual-stack,
/// адрес за адресом) → addr-прелюдия СРАЗУ ([`TcpSession::init`] — паритет
/// `DialConn`/`writeRequest(nil)`: заголовок при dial-е) поверх СЫРОГО
/// стрима (без TLS-апгрейда: классический SS несёт собственное
/// шифрование, паритет референса). Протокольный отказ на достижимом
/// адресе авторитетен (без cross-family retry), как в `connect_node`.
///
/// `node_resolver` (M-16а): шов резолва нод-эндпоинтов — тот же профиль,
/// что у `connect_node` (`None` — системный путь).
///
/// Сессия владеет стримом; вызывающая сторона читает/пишет байты цели
/// через неё (прелюдия — внутренняя деталь протокола, в длинах записи
/// не видна).
pub async fn connect_shadowsocks(
    spec: &ShadowsocksNodeSpec,
    transport: &Transport,
    node_resolver: Option<&NodeResolver>,
) -> Result<ShadowsocksTcpSession, ConnectError> {
    let dest = ss_target_addr_port(&spec.target)?;
    // M-16а: шов нодного резолвера (паритет `connect_node` —
    // `resolve_server_with`: литерал → шов → система).
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    // C7 12-40c/12-40d: привязка интерфейса + tfo (единый хелпер
    // `connect_transport_stream`; учёт capacity/таймаутов транспорта
    // одинаков).
    let bind_index = crate::basic_dial::resolve_bind_index(&spec.dial)?;
    // 12-43c N2: гонка/серийный диал адресов (гейт `tcp-concurrent`);
    // прелюдия СРАЗУ после победителя (паритет `DialConn`: заголовок
    // при dial-е; идемпотентна).
    let stream =
        crate::basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
            let transport = transport.clone();
            let dial = spec.dial.clone();
            async move {
                crate::basic_dial::connect_transport_stream(&transport, addr, &dial, bind_index)
                    .await
                    .map_err(ConnectError::Transport)
            }
        })
        .await?;
    let mut session = aeris_shadowsocks_core::TcpSession::new(
        spec.cipher().clone(),
        aeris_shadowsocks_core::OsRng,
        stream,
        dest.clone(),
    )
    .map_err(ConnectError::Shadowsocks)?;
    session.init().await.map_err(ConnectError::Shadowsocks)?;
    Ok(session)
}

/// Привязанное UDP-соединение классического Shadowsocks: один
/// датаграммный сокет + один кодек, обслуживающий фиксированную цель
/// соединения (семантика ассоциации Mihomo — каждая исходящая
/// датаграмма несёт цель спеки).
///
/// Кодек БЕЗСОСТОЯТЕЛЕН на датаграмму (соль/IV + нулевой нонс AEAD —
/// случайны на каждую): параллельные датаграммы не требуют
/// сериализации. Достижимость не доказывается рукопожатием (UDP —
/// connectionless): отправка к недостижимому пиру отражается как
/// отсутствие ответа у вызывающей стороны, а не как ошибка connect.
pub struct ShadowsocksUdpConnection {
    session: UdpSession,
    socket: UdpConnection,
    peer: SocketAddr,
    dest: AddrPort,
}

impl ShadowsocksUdpConnection {
    /// Адрес пира (сервер узла), куда это соединение отправляет.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// Локальный адрес сокета (диагностика/тесты).
    pub fn local_addr(&self) -> std::result::Result<SocketAddr, aeris_transport::Error> {
        self.socket.local_addr()
    }

    /// Закодировать и отправить одну датаграмму к фиксированной цели
    /// соединения.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), ConnectError> {
        let wire = self
            .session
            .encode(&self.dest, payload, &mut aeris_shadowsocks_core::OsRng)
            .map_err(ConnectError::Shadowsocks)?;
        self.socket
            .send_to(&wire, self.peer)
            .await
            .map_err(ConnectError::Transport)?;
        Ok(())
    }

    /// Принять одну датаграмму с привязанного сокета, декодировать её
    /// через кодек (тег AEAD / свежий поток на каждую датаграмму) и
    /// скопировать payload в `buf`. Возвращает эхо-назначение и длину
    /// payload. `buf` должен быть не меньше 65535 байт (предел
    /// IP/UDP — wire-датаграмма влезает в `buf` по конструкции
    /// `recv_from`).
    pub async fn recv(&mut self, buf: &mut [u8]) -> Result<(AddrPort, usize), ConnectError> {
        let (len, _from) = self
            .socket
            .recv_from(buf)
            .await
            .map_err(ConnectError::Transport)?;
        // Адрес источника не гейтится: подделанный пакет не пройдёт
        // верификацию AEAD кодека без ключа (гейт И есть декод).
        let (dest, payload) = self
            .session
            .decode(&buf[..len])
            .map_err(ConnectError::Shadowsocks)?;
        if payload.len() > buf.len() {
            // Недостижимо: декод извлекает payload из полученной
            // датаграммы, которая влезла в `buf` по конструкции
            // recv_from.
            return Err(ConnectError::Shadowsocks(
                aeris_shadowsocks_core::Error::OversizePacket,
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((dest, payload.len()))
    }
}

/// UDP-половины расщеплённого [`ShadowsocksUdpConnection`] (M-16а —
/// паритет-программа: TUN-мост требует конкурентных направлений
/// датаграмм БЕЗ сериализации). Сплит-безопасность: кодек
/// БЕЗСОСТОЯТЕЛЕН на датаграмму (соль/IV + нулевой нонс AEAD —
/// случайны на каждую) — общая часть только `Arc`-сокет (методы
/// `send_to`/`recv_from` берут `&self`).
pub struct ShadowsocksUdpSendHalf {
    conn: Arc<UdpConnection>,
    session: Arc<UdpSession>,
    dest: AddrPort,
    peer: SocketAddr,
}

/// Receive-половина (см. [`ShadowsocksUdpSendHalf`]).
pub struct ShadowsocksUdpRecvHalf {
    conn: Arc<UdpConnection>,
    session: Arc<UdpSession>,
}

impl ShadowsocksUdpConnection {
    /// Расщепить соединение на НЕЗАВИСИМые send/recv-половины
    /// (M-16а): сессия-владелец передаётся мосту TUN-пайплайна.
    #[must_use]
    pub fn split(self) -> (ShadowsocksUdpSendHalf, ShadowsocksUdpRecvHalf) {
        let conn = Arc::new(self.socket);
        let session = Arc::new(self.session);
        (
            ShadowsocksUdpSendHalf {
                conn: Arc::clone(&conn),
                session: Arc::clone(&session),
                dest: self.dest,
                peer: self.peer,
            },
            ShadowsocksUdpRecvHalf { conn, session },
        )
    }
}

impl ShadowsocksUdpSendHalf {
    /// Закодировать и отправить одну датаграмму к фиксированной цели
    /// соединения (семантика [`ShadowsocksUdpConnection::send`]).
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), ConnectError> {
        let wire = self
            .session
            .encode(&self.dest, payload, &mut aeris_shadowsocks_core::OsRng)
            .map_err(ConnectError::Shadowsocks)?;
        self.conn
            .send_to(&wire, self.peer)
            .await
            .map_err(ConnectError::Transport)?;
        Ok(())
    }
}

impl ShadowsocksUdpRecvHalf {
    /// Принять одну датаграмму (семантика [`ShadowsocksUdpConnection::recv`]):
    /// декод через кодек + эхо-назначение. Возвращает эхо-назначение и
    /// длину payload. `buf` — не меньше 65535 байт (предел IP/UDP).
    pub async fn recv(&mut self, buf: &mut [u8]) -> Result<(AddrPort, usize), ConnectError> {
        let (len, _from) = self
            .conn
            .recv_from(buf)
            .await
            .map_err(ConnectError::Transport)?;
        let (dest, payload) = self
            .session
            .decode(&buf[..len])
            .map_err(ConnectError::Shadowsocks)?;
        if payload.len() > buf.len() {
            // Недостижимо: декод извлекает payload из полученной
            // датаграммы, которая влезла в `buf` по конструкции
            // recv_from.
            return Err(ConnectError::Shadowsocks(
                aeris_shadowsocks_core::Error::OversizePacket,
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((dest, payload.len()))
    }
}

/// Установить UDP-соединение классического Shadowsocks к `spec` через
/// `transport`: требует флаг `udp` узла, привязывает датаграммный сокет
/// совпадающего семейства и создаёт кодек-сессию.
///
/// Поток: target addrport → resolve → bind (dual-stack, адрес за
/// адресом) → кодек. В отличие от TCP-пути здесь нет рукопожатия,
/// доказывающего достижимость (UDP — connectionless); соединение
/// коммитится на первом успешном bind — см. [`ShadowsocksUdpConnection`].
pub async fn connect_shadowsocks_udp(
    spec: &ShadowsocksNodeSpec,
    transport: &Transport,
    node_resolver: Option<&NodeResolver>,
) -> Result<ShadowsocksUdpConnection, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP connection requires udp: true",
        ));
    }
    let dest = ss_target_addr_port(&spec.target)?;
    // M-16а: шов нодного резолвера (тот же профиль, что у TCP-пути).
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        // Привязать локальный сокет совпадающего семейства (wildcard,
        // эфемерный порт — адрес пира несётся в каждой датаграмме).
        // UDP-привязка интерфейса — документированный разрыв C7.
        let local = match addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = match transport.bind_udp(local).await {
            Ok(socket) => socket,
            Err(err) => {
                last_err = Some(ConnectError::Transport(err));
                continue;
            }
        };
        let session = UdpSession::new(spec.cipher().clone()).map_err(ConnectError::Shadowsocks)?;
        return Ok(ShadowsocksUdpConnection {
            session,
            socket,
            peer: addr,
            dest,
        });
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

// ---------------------------------------------------------------------------
// Тесты (валидация формы конфига; сеть не требуется — зеркало тестов
// shadowsocks2022.rs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target() -> TargetSpec {
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        }
    }

    fn ss_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("cipher".into(), json!("aes-256-gcm"));
        map.insert("password".into(), json!("node-secret"));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(8388));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn minimal_spec_parses() {
        let spec = ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 8388);
        assert!(!spec.udp);
        assert_eq!(
            spec.cipher().method(),
            Method::Aead(aeris_shadowsocks_core::AeadMethod::Aes256Gcm)
        );
        assert_eq!(spec.cipher().key_len(), 32);
    }

    #[test]
    fn t1_t2_registry_and_aliases_parse() {
        // Реестр T1+T2 + алiасы PickCipher (строчные/UPPER-формы
        // sing-shadowsocks2/mihomo) — всё парсится eagerly.
        for name in [
            "AEAD_AES_128_GCM",
            "aes-192-gcm",
            "AES-256-GCM",
            "AEAD_CHACHA20_POLY1305",
            "xchacha20-ietf-poly1305",
            "aes-128-ctr",
            "AES-256-CFB",
            "rc4-md5",
            "RC4",
            "chacha20-ietf",
            "chacha20",
            "XCHACHA20",
        ] {
            let spec =
                ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "cipher": name })), target())
                    .expect("parse");
            assert_ne!(spec.cipher().method(), Method::Dummy, "{name}");
        }
    }

    #[test]
    fn ss2022_methods_rejected_at_parse() {
        // ss2022 остаётся на своём срезе (P1 slice C): реестр legacy-
        // кодека отвергает имена 2022-методов fail-closed.
        for name in ["2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"] {
            let err =
                ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "cipher": name })), target())
                    .unwrap_err();
            assert!(matches!(err, ConnectError::Shadowsocks(_)), "{name}");
        }
    }

    #[test]
    fn a1_reality_opts_rejected_legacy_ss() {
        // A1: REALITY-композиция обслуживается ТОЛЬКО срезом ss2022
        // (Xray-паритет: REALITY — dialer-level обёртка,
        // `proxy/shadowsocks/client.go:70`). Legacy-SS отвергает блок
        // fail-closed (граница A2-среза; молчаливый игнор запрещён).
        let err = ShadowsocksNodeSpec::from_proxy_json(
            &ss_json(json!({ "reality-opts": { "public-key": "x" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Unsupported("reality-opts (legacy ss)")
        ));
        // Null-блок — не запрос фичи (нулевое значение Go): инертен.
        ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "reality-opts": null })), target())
            .expect("null reality-opts is inert");
    }

    #[test]
    fn deferred_t3_families_rejected_at_parse() {
        // Решение владельца :5519-5522 (задокументированное расхождение):
        // 17 mihomo-only экзотов — fail-closed на разборе спеки.
        for name in [
            "aes-256-gcm-siv",
            "chacha8-ietf-poly1305",
            "aegis-256",
            "lea-128-gcm",
            "ascon128a",
        ] {
            let err =
                ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "cipher": name })), target())
                    .unwrap_err();
            assert!(matches!(err, ConnectError::Shadowsocks(_)), "{name}");
        }
    }

    #[test]
    fn dummy_rejected_at_parse() {
        // DUMMY — внутренний passthrough без addr-семантики сессий.
        let err =
            ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "cipher": "dummy" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
    }

    #[test]
    fn debug_is_redacted() {
        let spec = ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({})), target()).expect("ok");
        let text = format!("{spec:?}");
        // Пароль (и его KDF-следы) никогда не попадают в диагностику.
        assert!(!text.contains("node-secret"), "password leaked: {text}");
        assert!(text.contains("node.example"));
    }

    #[test]
    fn udp_flag_strict() {
        let spec = ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "udp": true })), target())
            .expect("ok");
        assert!(spec.udp);
        let err = ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "udp": "yes" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn cipher_and_password_required_nonempty() {
        let err = ShadowsocksNodeSpec::from_proxy_json(
            &json!({
                "server": "n", "port": 8388
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let err = ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "cipher": "" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn plugin_rejected_when_nonempty() {
        for plugin in ["obfs", "v2ray-plugin"] {
            let err = ShadowsocksNodeSpec::from_proxy_json(
                &ss_json(json!({ "plugin": plugin, "plugin-opts": { "mode": "http" } })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::Unsupported(_)),
                "plugin={plugin}"
            );
        }
        // Инертно: пустая строка plugin, отсутствие plugin вообще
        // (plugin-opts сам по себе инертен — решение референса
        // принимает `plugin`).
        ShadowsocksNodeSpec::from_proxy_json(
            &ss_json(json!({ "plugin": "", "plugin-opts": { "mode": "http" } })),
            target(),
        )
        .expect("empty plugin inert");
        ShadowsocksNodeSpec::from_proxy_json(
            &ss_json(json!({ "plugin-opts": { "mode": "http" } })),
            target(),
        )
        .expect("plugin-opts without plugin inert");
    }

    #[test]
    fn udp_over_tcp_rejected_when_enabled() {
        let err = ShadowsocksNodeSpec::from_proxy_json(
            &ss_json(json!({ "udp-over-tcp": true })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Инертен при явном отключении; неверный тип — fail-closed.
        ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "udp-over-tcp": false })), target())
            .expect("uot disabled inert");
        let err = ShadowsocksNodeSpec::from_proxy_json(
            &ss_json(json!({ "udp-over-tcp": "yes" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn non_tcp_network_rejected() {
        for net in ["ws", "h2", "grpc", "quic"] {
            let err =
                ShadowsocksNodeSpec::from_proxy_json(&ss_json(json!({ "network": net })), target())
                    .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "network={net}");
        }
    }

    #[test]
    fn maps_target_hosts_to_addrs() {
        let v4 = ss_target_addr_port(&TargetSpec {
            host: "93.184.216.34".to_owned(),
            port: 443,
        })
        .expect("ipv4");
        assert_eq!(v4.addr(), &Addr::Ipv4([93, 184, 216, 34]));
        let v6 = ss_target_addr_port(&TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        })
        .expect("ipv6");
        assert_eq!(
            v6.addr(),
            &Addr::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        let domain = ss_target_addr_port(&TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        })
        .expect("domain");
        assert_eq!(domain.addr(), &Addr::Domain("example.com".to_owned()));
        // Пустой хост и слишком длинные домены — fail-closed на диспатче.
        assert!(matches!(
            ss_target_addr_port(&TargetSpec {
                host: String::new(),
                port: 80
            }),
            Err(ConnectError::InvalidTarget)
        ));
        assert!(matches!(
            ss_target_addr_port(&TargetSpec {
                host: "a".repeat(256),
                port: 80
            }),
            Err(ConnectError::InvalidTarget)
        ));
    }
}
