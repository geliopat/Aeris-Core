//! Клиент-пул sing-mux (clean-room порт).
//!
//! # Parity target
//!
//! `metacubex/sing-mux@v0.3.12/client.go`:
//! - `NewClient:51-82` — дефолты: `minStreams=8` при обоих нулевых
//!   лимитах (`:65-67`), `TCPTimeout=5s` (`:68-70`); имя протокола:
//!   `""`/`h2mux` → h2mux, `smux`, `yamux`, иначе — ошибка
//!   ЗАГРУЗКИ (`:71-80`; в Aeris гейт уже отклонил неизвестное
//!   имя, `aeris-config` C8);
//! - `offer:150-190` — вытеснение закрытых сессий; выбор сессии
//!   `MinBy(CanTakeNewRequest, NumStreams)`; `NumStreams==0` →
//!   она; `max_connections>0`: `len>=max_connections ||
//!   numStreams<min_streams` → она, иначе новая; иначе
//!   `max_streams>0 && numStreams<max_streams` → она, иначе новая;
//!   brutal-ветка (`:166-171`) — см. «Brutal» ниже;
//! - `offerNew:192-228` — диал с дедлайном `TCPTimeout` на
//!   PLACEHOLDER-адрес (`protocol.go:27-30`); обёртки:
//!   `protocolConn` (переговорный заголовок) → `paddingConn`
//!   (падинг, если включён) — порядок OUTER padding;
//! - `openStream:121-148` — ретрай ×2 (offer + session.Open),
//!   ошибка последнего витка.
//!
//! # Brutal (отложено)
//!
//! `brutalExchange:230-254` + `SetBrutalOptions` — на Windows
//! эталон также не может применить режим (`SetBrutalOptions` —
//! ошибка, `brutal_stub.go`/платформенные файлы): BW-обмен
//! выполняется, но режим НЕ включается. Aeris-порт откладывает
//! обмен до отдельного среза: пул [`ClientOptions::brutal`] НЕ
//! применяет (поля сохранены для паритета конфига); слой
//! connect (12-41c) выдаёт предупреждение ноды — скрытая
//! инертность недопустима (AEONS).
//!
//! # Статистика / only-tcp
//!
//! `statistic` в эталоне оборачивает стримы сборщиком метрик
//! (`DialContext` — mihomo-сторона); в Aeris счётчики ведёт
//! транспорт ноды — ключ инертен (документировано в
//! CONFIGURATION §3). `only-tcp` — решение connect-слоя (UDP мимо
//! мультиплексора, паритет mihomo `adapter/singmux.go`), в пул не
//! передается.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use crate::h2mux::H2MuxSession;
use crate::negotiation::NegotiatedStream;
use crate::padding::PaddedStream;
use crate::protocol::{
    PROTOCOL_H2MUX, PROTOCOL_SMUX, PROTOCOL_YAMUX, Protocol, Request, VERSION0, VERSION1,
    random_padding_len,
};
use crate::session::{BoxStreamFuture, BoxedStream, Session, Stream};
use crate::smux::SmuxSession;
use crate::yamux::YamuxSession;

/// Дефолтный `minStreams` при обоих нулевых лимитах
/// (паритет `client.go:65-67`).
const DEFAULT_MIN_STREAMS: usize = 8;
/// Дефолтный `TCPTimeout` (паритет `client.go:68-70`).
const DEFAULT_TCP_TIMEOUT: Duration = Duration::from_secs(5);

/// Число попыток открытия стрима (паритет `client.go:127`).
const OPEN_ATTEMPTS: usize = 2;

/// Brutal-опции ноды (паритет `client.go:45-49`; отложено —
/// док модуля).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrutalOptions {
    /// Включён ли режим.
    pub enabled: bool,
    /// Исходящая полоса (бит/с; грамматика `StringToBps` —
    /// connect-слой).
    pub send_bps: u64,
    /// Входящая полоса (бит/с).
    pub receive_bps: u64,
}

/// Опции клиента (паритет `client.go:33-43` без `Dialer`/`Logger`:
/// диал — фабрика вызывающей стороны, логирование — дом ноды).
#[derive(Clone, Debug)]
pub struct ClientOptions {
    /// Протокол сессии.
    pub protocol: Protocol,
    ///Maximum соединений (0 — не ограничен).
    pub max_connections: usize,
    ///Порог стримов для новой сессии.
    pub min_streams: usize,
    ///Maximum стримов на сессию (0 — не ограничен).
    pub max_streams: usize,
    ///Паддинг переговорного заголовка + первых 16 кадров.
    pub padding: bool,
    /// Дедлайн диала underlying-соединения (дефолт 5s).
    pub tcp_timeout: Duration,
    /// Brutal-опции (отложены — док модуля).
    pub brutal: BrutalOptions,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            protocol: Protocol::H2Mux, // паритет: "" → h2mux.
            max_connections: 0,
            min_streams: 0,
            max_streams: 0,
            padding: false,
            tcp_timeout: Duration::ZERO, // 0 → дефолт 5s.
            brutal: BrutalOptions::default(),
        }
    }
}

/// Фабрика underlying-соединения: дедлайн паритета
/// `TCPTimeout` (`client.go:193-195`); адрес — PLACEHOLDER
/// (вызывающая сторона диалит `SESSION_PLACEHOLDER_DOMAIN:
/// SESSION_PLACEHOLDER_PORT` через транспорт ноды).
/// Output будущей — `io::Result<Box<dyn Stream>>` (зашит в
/// [`BoxStreamFuture`]).
pub type ConnFactory<'a> = &'a (dyn Fn(Duration) -> BoxStreamFuture<'static> + Send + Sync);

/// Клиент-пул sing-mux (паритет `Client`).
pub struct Client {
    protocol: Protocol,
    max_connections: usize,
    min_streams: usize,
    max_streams: usize,
    padding: bool,
    tcp_timeout: Duration,
    /// Brutal-режим отложен (док модуля): флаг для диагностики
    /// connect-слоя.
    brutal_deferred: bool,
    sessions: Mutex<Vec<Arc<dyn Session>>>,
    factory: ConnFactory<'static>,
}

impl Client {
    /// Собрать пул: дефолты паритета (`client.go:62-70`).
    ///
    /// Все три протокола (`smux`/`yamux`/`h2mux`) реализованы —
    /// отказов нет; сигнатура `io::Result` сохранена для паритета
    /// API (вызывающие стороны мапят ошибку; резерв под будущие
    /// валидации конфига).
    pub fn new(factory: ConnFactory<'static>, options: ClientOptions) -> io::Result<Client> {
        let (max_connections, min_streams, max_streams) =
            if options.max_streams == 0 && options.max_connections == 0 {
                (0, DEFAULT_MIN_STREAMS, 0)
            } else {
                (
                    options.max_connections,
                    options.min_streams,
                    options.max_streams,
                )
            };
        let tcp_timeout = if options.tcp_timeout.is_zero() {
            DEFAULT_TCP_TIMEOUT
        } else {
            options.tcp_timeout
        };
        Ok(Client {
            protocol: options.protocol,
            max_connections,
            min_streams,
            max_streams,
            padding: options.padding,
            tcp_timeout,
            brutal_deferred: options.brutal.enabled,
            sessions: Mutex::new(Vec::new()),
            factory,
        })
    }

    /// Brutal-режим запрошен, но отложен (док модуля): connect-
    /// слой выдаёт предупреждение ноды.
    #[must_use]
    pub const fn brutal_deferred(&self) -> bool {
        self.brutal_deferred
    }

    /// Открыть стрим (паритет `openStream:121-148`: ретрай ×2).
    pub async fn open_stream(&self) -> io::Result<Box<dyn Stream>> {
        let mut last_error = None;
        for _ in 0..OPEN_ATTEMPTS {
            match self.offer().await {
                Ok(session) => match session.open().await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = Some(error),
                },
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "the pool refused the stream")
        }))
    }

    /// Закрыть все сессии (паритет `Reset:256-263`).
    pub async fn reset(&self) {
        let mut sessions = self.sessions.lock().await;
        for session in sessions.drain(..) {
            session.close();
        }
    }

    /// Выбор сессии (паритет `offer:150-190`).
    async fn offer(&self) -> io::Result<Arc<dyn Session>> {
        // 1. Вытеснение закрытых сессий (паритет :154-165).
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|session| {
            if session.is_closed() {
                session.close();
                false
            } else {
                true
            }
        });
        // 2. MinBy(CanTakeNewRequest, NumStreams) (:172).
        let best: Option<Arc<dyn Session>> = sessions
            .iter()
            .filter(|session| session.can_take_new_request())
            .min_by_key(|session| session.num_streams())
            .cloned();
        let Some(session) = best else {
            // Лок СНИМАЕТСЯ до диала: `offer_new` сам берёт
            // `sessions` под пуш (tokio-мьютекс не перезаходим).
            drop(sessions);
            return self.offer_new().await;
        };
        // 3. Пороги (:176-189).
        let num_streams = session.num_streams();
        if num_streams == 0 {
            return Ok(session);
        }
        if self.max_connections > 0 {
            if sessions.len() >= self.max_connections || num_streams < self.min_streams {
                return Ok(session);
            }
        } else if self.max_streams > 0 && num_streams < self.max_streams {
            return Ok(session);
        }
        // Ослабить удержание лога на время асинхронного диала.
        drop(sessions);
        self.offer_new().await
    }

    /// Новая сессия (паритет `offerNew:192-228`).
    async fn offer_new(&self) -> io::Result<Arc<dyn Session>> {
        // Дедлайн TCPTimeout на диал (:193-195) — фабрика
        // получает дедлайн и применяет его на своём сайте.
        let conn = BoxedStream::new((self.factory)(self.tcp_timeout).await?);
        // Переговорный заголовок (:199-209): версия 1 только
        // с паддингом (паритет :200-204).
        let version = if self.padding { VERSION1 } else { VERSION0 };
        let protocol_id = match self.protocol {
            Protocol::Smux => PROTOCOL_SMUX,
            Protocol::Yamux => PROTOCOL_YAMUX,
            Protocol::H2Mux => PROTOCOL_H2MUX,
        };
        let request = Request {
            version,
            protocol: protocol_id,
            padding: self.padding,
        };
        let padding_len = if self.padding {
            random_padding_len()
        } else {
            0
        };
        let prefix = request.prefix(padding_len);
        // Порядок обёрток (:205-212): protocolConn → paddingConn
        // (падинг СНАРУЖИ: его кадры несут в себе в т.ч.
        // переговорный заголовок).
        let negotiated = NegotiatedStream::new(conn, prefix);
        let conn: Box<dyn Stream> = if self.padding {
            Box::new(PaddedStream::new(negotiated))
        } else {
            Box::new(negotiated)
        };
        // Сессия протокола (паритет newClientSession
        // session.go:23-46); h2mux: дедлайн хендшейка 200 —
        // `TCPTimeout` (паритет `Open(tcpTimeout)`).
        let session: Arc<dyn Session> = match self.protocol {
            Protocol::Smux => Arc::new(SmuxSession::client(conn)),
            Protocol::Yamux => Arc::new(YamuxSession::client(conn)),
            Protocol::H2Mux => Arc::new(H2MuxSession::client(conn, self.tcp_timeout)),
        };
        // Brutal-обмен (:218-225) отложен (док модуля).
        self.sessions.lock().await.push(Arc::clone(&session));
        Ok(session)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // Сессии закрываются при дропе пула (паритет Close —
        // вызывающая сторона обычно зовёт reset() явно).
        let sessions = self.sessions.get_mut();
        for session in sessions.drain(..) {
            session.close();
        }
    }
}
