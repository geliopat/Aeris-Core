//! WebSocket-транспорт (RFC 6455) для Aeris (PROTO-02, P2 срез H).
//!
//! Транспортная обёртка поверх уже установленного TCP+TLS-стрима: HTTP
//! Upgrade-хендшейк → дуплекс-поток. Реализует три формы, которые
//! mihomo `af0c8cd6` выражает через `network: ws` / `network: http`:
//!
//! * **WebSocket** (`network: ws`) — кадры RFC 6455 (бинарные, маскированные
//!   клиентом) после `101 Switching Protocols`;
//! * **HTTPUpgrade** (`network: ws` + `ws-opts.v2ray-http-upgrade`) — тот же
//!   Upgrade-хендшейк без `Sec-WebSocket-Key`, затем **сырой** дуплекс
//!   (без WS-фрейминга);
//! * (plain `network: http` — отдельный модуль `aeris-connect`, не здесь:
//!   это не WebSocket-фрейминг.)
//!
//! Wire-семантика — чистая комната по D-26: наблюдение mihomo
//! `transport/vmess/websocket.go` @ `af0c8cd6` (тайбрейкер клиентской
//! семантики) + RFC 6455. Код эталонов не переносится.
//!
//! # Архитектура
//!
//! ```text
//! TCP+TLS (владеет вызывающая сторона: готовый AsyncRead+Write стрим S)
//!   → [`upgrade`] (HTTP GET Upgrade-запрос → валидация 101-ответа)
//!     → [`WsStream`] (кадры RFC 6455) | [`RawStream`] (сырой passthrough,
//!       v2ray-http-upgrade)
//! ```
//!
//! [`upgrade`] выполняет хендшейк и возвращает [`Upgraded`] — enum,
//! делегирующий [`tokio::io::AsyncRead`] / [`tokio::io::AsyncWrite`], чтобы
//! его можно было передать в сессию протокола (VMess/Trojan/VLESS) без
//! знания о форме транспорта.
//!
//! # Модули
//!
//! * [`frame`] — кодек кадров RFC 6455 (заголовок, длина, маскирование,
//!   control-кадры, сборка фрагментированного сообщения).
//! * [`handshake`] — сборка Upgrade-запроса + парсинг/валидация 101-ответа
//!   (с сохранением «хвоста» байтов после заголовков).
//! * [`stream`] — [`WsStream`] (фрейминг) и [`RawStream`] (сырой режим).
//!
//! # Отклонения / ограничения (задокументированы)
//!
//! * **0-RTT early data** (`ws-opts.max-early-data`): mihomo откладывает
//!   хендшейк до первого Write и встраивает первые байты (base64url) в path
//!   / заголовок. Ленивая прокладка — отдельный фап-коммит этого среза;
//!   [`upgrade`] при `max_early_data > 0` отказывает fail-closed
//!   ([`Error::EarlyDataUnsupported`]), а не молча downgrade-ит.
//! * **Sec-WebSocket-Accept**: mihomo сверяет accept-хедер только на уровне
//!   DEBUG; Aeris валидирует его **всегда** (fail-closed, RFC 6455 §1.3) —
//!   более строгая позиция.
//! * **Порядок/состав заголовков запроса**: побайтовый паритет с Go
//!   `http.Request.Write` (форк `metacubex/http`): start-line → `Host` →
//!   `User-Agent` → остальные заголовки, отсортированные по нормализованному
//!   ключу. `User-Agent` — семантика Go: дефолт `Go-http-client/1.1`,
//!   переопределяется `ws-opts.headers`, пустое значение опускает заголовок.
//!   GET без тела не даёт `Content-Length` (`shouldSendContentLength`=false).
//!   * **Канониклизация ключей**: как `Header.Set`/`Add` →
//!     `textproto.CanonicalMIMEHeaderKey` (первая буква и буквы после `-`
//!     вверх, остальные вниз). В том числе управляемые Sec-ключи пишутся в
//!     каноническом регистре mihomo — `Sec-Websocket-Key`/`Sec-Websocket-
//!     Version` (нижняя `s` в `WebSocket`: она не после дефиса), а не
//!     «красивый» литерал `Sec-WebSocket-Key`. Регистр сверен эмпирически.
//!   * **Строже Go (fail-closed)**: ключи заголовков вне набора токена
//!     RFC 9110 (пробел, `:`, управляющие, не-ASCII) и пробелы в пути/Host
//!     отклоняются явной ошибкой; Go оставляет такие ключи как есть и
//!     `writeSubset` молча их теряет, а путь/Host экранирует/санитизирует.
//!   * **Значения заголовков**: управляющие байты (`< 0x20` / `0x7f`,
//!     включая `\r`/`\n`) отклоняются явной ошибкой — защита от инъекции в
//!     заголовочную строку; Go вместо этого санитизирует (перенос строки →
//!     пробел). Дополнительно Go обрезает ведущие/хвостовые пробелы значения
//!     (`textproto.TrimString`), а Aeris сохраняет значение как есть —
//!     косметическое отклонение (пробелы по краям редки в конфиге и на разбор
//!     заголовка сервером не влияют).

#![forbid(unsafe_code)]

pub mod frame;
mod handshake;
mod stream;

pub use handshake::{read_upgrade_response, write_upgrade_request};
pub use stream::{RawStream, WsStream};

use std::io;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Ошибки WebSocket-транспорта. Диагностика несёт пути полей / коды статуса,
/// никогда — секреты (Sec-WebSocket-Key не логируется).
#[derive(Debug)]
pub enum Error {
    /// Ошибка нижележащего TCP+TLS стрима.
    Io(io::Error),
    /// Отказ CSPRNG (ключ/маска) — fail-closed.
    Csprng,
    /// `ws-opts.path` не удалось разобрать (пустой/некорректный URL).
    InvalidPath,
    /// CR/LF/управляющие символы в заголовке (защита от инъекций в запрос).
    InvalidHeader(&'static str),
    /// Сервер ответил не `101 Switching Protocols`.
    UnexpectedStatus(u16),
    /// Ответ 101, но отсутствует/неверен `Connection: upgrade` или
    /// `Upgrade: websocket` (значения статичны — без утечек).
    BadUpgradeHeaders(&'static str),
    /// `Sec-WebSocket-Accept` не совпал с вычисленным (RFC 6455 §1.3).
    BadAccept,
    /// Кадр повреждён / недопустим (RSV, маска, длина) — статичный detail.
    Frame(&'static str),
    /// Кадр превышает допустимый потолок (защита от раздувания памяти).
    FrameTooLarge,
    /// 0-RTT early data (`max-early-data > 0`) ещё не поддержан (фап среза H).
    EarlyDataUnsupported,
    /// Соединение закрыто пиром (close-кадр или EOF).
    Closed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "websocket io: {err}"),
            Self::Csprng => f.write_str("websocket: CSPRNG failure"),
            Self::InvalidPath => f.write_str("websocket: invalid upgrade path"),
            Self::InvalidHeader(what) => write!(f, "websocket: invalid header: {what}"),
            Self::UnexpectedStatus(code) => write!(f, "websocket: unexpected status {code}"),
            Self::BadUpgradeHeaders(what) => {
                write!(f, "websocket: bad upgrade headers: {what}")
            }
            Self::BadAccept => f.write_str("websocket: Sec-WebSocket-Accept mismatch"),
            Self::Frame(what) => write!(f, "websocket: invalid frame: {what}"),
            Self::FrameTooLarge => f.write_str("websocket: frame exceeds size limit"),
            Self::EarlyDataUnsupported => {
                f.write_str("websocket: 0-RTT early data (max-early-data) not yet supported")
            }
            Self::Closed => f.write_str("websocket: connection closed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Обратная конверсия для `tokio::io` poll-функций (которые возвращают
/// `std::io::Error`). Custom-ошибка вкладывается как custom payload с
/// `ErrorKind::Other`; `Display` сохраняется для диагностики.
impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        io::Error::other(err)
    }
}

/// Параметры Upgrade-хендшейка (маппинг из `ws-opts` mihomo выполняется
/// вызывающей стороной — этот крейт не знает о конфиге).
#[derive(Clone, Debug, Default)]
pub struct UpgradeOptions {
    /// Хост для заголовка `Host` по умолчанию (хост узла, без порта). Порт
    /// на проводе не используется: Go `request.Host` = хост без порта, а
    /// строка запроса содержит только путь (семантика mihomo
    /// `streamWebsocketConn`).
    pub host: String,
    /// Путь запроса (может содержать query). Префикс `/` добавляется при
    /// отсутствии (семантика mihomo `streamWebsocketConn`).
    pub path: String,
    /// Дополнительные HTTP-заголовки (`ws-opts.headers`). Запись `Host`
    /// переопределяет заголовок Host (и исключается из общего набора —
    /// семантика Go `request.Header.Del("Host")`).
    pub headers: Vec<(String, String)>,
    /// Максимум байт early data, вкладываемых в хендшейк (0 = выкл).
    /// Пока не поддержан: [`upgrade`] отказывает при `> 0`.
    pub max_early_data: usize,
    /// Имя заголовка для early data (None/пусто = в path).
    pub early_data_header_name: Option<String>,
    /// v2ray-http-upgrade: опустить `Sec-WebSocket-Key/Version` и вернуть
    /// сырой дуплекс после 101 (без WS-фрейминга).
    pub v2ray_http_upgrade: bool,
    /// Fast-open вариант (принят для паритета проксирования; ленивая прокладка
    /// — забота вызывающей стороны, см. шапку модуля).
    pub v2ray_http_upgrade_fast_open: bool,
}

/// Результат [`upgrade`]: дуплекс-поток после хендшейка.
#[derive(Debug)]
pub enum Upgraded<S> {
    /// WebSocket-фрейминг (стандартный `network: ws`).
    WebSocket(WsStream<S>),
    /// Сырой passthrough после 101 (v2ray-http-upgrade).
    Raw(RawStream<S>),
}

impl<S> Upgraded<S> {
    /// Borrow the inner stream (for shutdown/ownership).
    pub fn inner(&self) -> &S {
        match self {
            Self::WebSocket(ws) => ws.inner(),
            Self::Raw(raw) => raw.inner(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Upgraded<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WebSocket(ws) => std::pin::Pin::new(ws).poll_read(cx, buf),
            Self::Raw(raw) => std::pin::Pin::new(raw).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Upgraded<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::WebSocket(ws) => std::pin::Pin::new(ws).poll_write(cx, buf),
            Self::Raw(raw) => std::pin::Pin::new(raw).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WebSocket(ws) => std::pin::Pin::new(ws).poll_flush(cx),
            Self::Raw(raw) => std::pin::Pin::new(raw).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WebSocket(ws) => std::pin::Pin::new(ws).poll_shutdown(cx),
            Self::Raw(raw) => std::pin::Pin::new(raw).poll_shutdown(cx),
        }
    }
}

/// Поток с допустимым размером WS-кадра/сообщения (защита от раздувания
/// памяти при повреждённом/враждебном пире). Потолок 16 MiB — с запасом над
/// типичными чанками прокси-туннеля.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Выполнить WebSocket/HTTPUpgrade-хендшейк поверх готового стрима `stream`
/// (обычно TCP+TLS) и вернуть дуплекс-поток.
///
///_flow_: собрать GET Upgrade-запрос (из [`UpgradeOptions`]) → записать в
/// `stream` → прочитать/валидировать 101-ответ (сохранив «хвост» байтов после
/// заголовков) → собрать [`WsStream`] (фрейминг) либо [`RawStream`]
/// (v2ray-http-upgrade).
///
/// # Errors
///
/// [`Error::EarlyDataUnsupported`] при `max_early_data > 0` (фап среза H);
/// [`Error::UnexpectedStatus`] / [`Error::BadUpgradeHeaders`] /
/// [`Error::BadAccept`] для неверного ответа; [`Error::Io`] для ошибок
/// стрима; [`Error::InvalidPath`] для неразборчивого пути.
pub async fn upgrade<S>(stream: S, opts: &UpgradeOptions) -> Result<Upgraded<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if opts.max_early_data > 0 {
        // Ленивая 0-RTT прокладка — отдельный фап-коммит среза H; fail-closed
        // вместо молчаливого downgrade (AGENTS §2).
        return Err(Error::EarlyDataUnsupported);
    }

    let mut stream = stream;
    // 1. Записать GET Upgrade-запрос; получить сгенерированный
    //    Sec-WebSocket-Key (для валидации accept; None у http-upgrade).
    let sec_key = write_upgrade_request(&mut stream, opts).await?;
    // 2. Прочитать/валидировать 101-ответ; «хвост» байтов после заголовков.
    let leftover = read_upgrade_response(&mut stream, opts, sec_key.as_deref()).await?;
    // 3. Собрать дуплекс-поток.
    if opts.v2ray_http_upgrade {
        Ok(Upgraded::Raw(RawStream::new(stream, leftover)))
    } else {
        Ok(Upgraded::WebSocket(WsStream::new(stream, leftover)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_covers_variants() {
        assert!(!Error::Csprng.to_string().is_empty());
        assert!(Error::UnexpectedStatus(403).to_string().contains("403"));
        assert!(Error::EarlyDataUnsupported.to_string().contains("0-RTT"));
    }

    #[test]
    fn upgraded_options_default() {
        let o = UpgradeOptions::default();
        assert_eq!(o.max_early_data, 0);
        assert!(!o.v2ray_http_upgrade);
    }
}
