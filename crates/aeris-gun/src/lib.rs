//! GUN transport — Mihomo `network: grpc` (PROTO-02, P2 срез I).
//!
//! # Provenance (D-26)
//!
//! Clean-room паритет [`mihomo` `transport/gun/gun.go` @ `af0c8cd6`]
//! (Qv2ray/gun-lite lineage, MIT — код не копировался; поведенческая
//! спецификация выведена из оркл-исходников и зафиксирована в тестах).
//! Проводной формат совместим с серверной реализацией Xray-core
//! [`transport/internet/grpc`] @ `cb0b20e` (grpc-go сервер, `Hunk`
//! protobuf): каждый чанк туннеля оборачивается в
//! `Hunk { bytes data = 1; }` (тег `0x0A` = field 1, wire type 2)
//! поверх стандартного gRPC-префикса (5 байт: compressed-flag +
//! BE32 длина сообщения).
//!
//! # Wire-спецификация (оркл)
//!
//! - HTTP/2-only: POST-запрос `/{serviceName}/Tun` (дефолт-сервис
//!   `GunService`; имя, начинающееся с `/`, — кастомный путь как есть),
//!   заголовки `Content-Type: application/grpc` + `User-Agent:
//!   grpc-go/1.36.0` (переопределяются). mihomo-форк net/http запрещает
//!   откат на HTTP/1.1; здесь это гарантировано самим h2-стеком.
//! - Фрейминг записи (на каждый `Write` вызывающего):
//!   `0x00` (compressed-flag) + BE32(`1 + uvarint_len(len) + len`) +
//!   `0x0A` + uvarint(`len`) + данные.
//! - Чтение: симметричный разбор (6-байтный заголовок → uvarint →
//!   тело), частичные чтения допустимы (паритет `gun.Conn.read`).
//! - `PingInterval` (сек, 0 = выкл): в mihomo — периодический h2-PING
//!   (keepalive). **Известный разрыв частичной верности**: h2-крейт не
//!   экспонирует публичный API отправки PING; поле принято и
//!   провалидировано на уровне конфигурации, рантайм-отправка не
//!   осуществляется (прецедент документированных разрывов: каденция
//!   окна Firefox в `aeris-xhttp-transport`). Сервер (Xray/grpc-go)
//!   PING-keepalive не требует.
//!
//! # Отклонения от оркл (fail-closed, D-35)
//!
//! - `Host` (`:authority`) пустой → [`Error::InvalidConfig`] (у mihomo
//!   trojan-ветки SNI может быть пуст — тогда `:authority` пуст/бит;
//!   Aeris отклоняет конфигурацию вместо неопределённого поведения).
//! - Статус ответа проверяется (`:status == 200`, иначе
//!   [`Error::UnexpectedStatus`]); `gun.Conn` статус игнорирует.
//! - Длина чанка ограничена [`MAX_HUNK_PAYLOAD`]; uvarint-переполнение
//!   и мусорные заголовки → [`Error::InvalidFrame`] (оркл не валидирует).
//! - Усечённый чанк на EOF → [`Error::InvalidFrame`] (оркл маскирует под
//!   EOF).
//! - Кастомный путь не экранируется (паритет `ServiceNameToPath`);
//!   невалидные URI-символы → [`Error::InvalidConfig`] (оркл-костыль
//!   `Opaque` в Go сохраняет сырые байты; Aeris требует валидный URI).
//!
//! # Модель соединения
//!
//! Соединение на диал (1 h2-коннект + 1 стрим): пулинг mihomo
//! (`max-connections`/`min-streams`/`max-streams`) требует разделяемого
//! клиента на уровне адаптера — в архитектуре Aeris (диал на сессию)
//! поля принимаются и валидируются, рантайм-пулинг отложен (см.
//! PARITY/STATUS среза I). Драйв h2-соединения — инлайн в
//! `poll_read`/`poll_write` (прецедент `h2_exchange_inline`: стрим не
//! требует `'static`/`Send`).

#![forbid(unsafe_code)]

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Дефолтное имя gRPC-сервиса (оркл `gun.Transport.Dial`).
pub const DEFAULT_SERVICE_NAME: &str = "GunService";
/// Дефолтный User-Agent (оркл `gun.defaultHeader`).
pub const DEFAULT_USER_AGENT: &str = "grpc-go/1.36.0";
/// Потолок длины одного чанка (узел разбора, fail-closed; оркл потолка
/// не имеет — отклонение задокументировано в модульном доке).
pub const MAX_HUNK_PAYLOAD: usize = 64 << 20;

/// Параметры GUN-подключения (оркл `gun.Config` + дефолты `Dial`).
#[derive(Clone, Debug, Default)]
pub struct GunConfig {
    /// Имя сервиса (`""` → [`DEFAULT_SERVICE_NAME`]); значение,
    /// начинающееся с `/`, — кастомный путь как есть
    /// (оркл `ServiceNameToPath`).
    pub service_name: String,
    /// User-Agent (`""` → [`DEFAULT_USER_AGENT`]).
    pub user_agent: String,
    /// `:authority` запроса (оркл `gun.Config.Host`: vless/vmess —
    /// `servername ?? host:port`, trojan — `sni`). Пустое значение —
    /// [`Error::InvalidConfig`] (отклонение, см. модульный док).
    pub host: String,
    /// Период h2-PING-keepalive в секундах (`0` = выкл). Принят для
    /// паритета конфигурации; рантайм-отправка не осуществляется
    /// (известный разрыв частичной верности, см. модульный док).
    pub ping_interval_secs: u32,
}

/// Путь запроса из имени сервиса (оркл `gun.ServiceNameToPath`:
/// дефолт-сервис при пустом имени; кастомный путь — значение с `/`
/// как есть, без экранирования — паритет mihomo).
pub fn service_name_to_path(service_name: &str) -> String {
    if service_name.starts_with('/') {
        return service_name.to_owned();
    }
    let name = if service_name.is_empty() {
        DEFAULT_SERVICE_NAME
    } else {
        service_name
    };
    format!("/{name}/Tun")
}

/// Ошибка GUN-транспорта.
#[derive(Debug)]
pub enum Error {
    /// Ошибка h2-хендшейка (предисловие/SETTINGS).
    Handshake(h2::Error),
    /// Ошибка h2-слоя в рантайме (фреймы/поток/соединение).
    H2(h2::Error),
    /// Невалидная конфигурация (пустой `host`, невалидный путь/UA).
    InvalidConfig(&'static str),
    /// Ответ сервера с `:status != 200` (отклонение от оркл: `gun.Conn`
    /// статус не проверяет; Aeris fail-closed).
    UnexpectedStatus(u16),
    /// Битый GUN-фрейминг (флаг/тег/длина/переполнение/усечение).
    InvalidFrame(&'static str),
    /// Соединение закрыто до конца стрима.
    ConnectionClosed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handshake(_) => write!(f, "gun: h2 handshake failed"),
            Self::H2(_) => write!(f, "gun: h2 stream error"),
            Self::InvalidConfig(what) => write!(f, "gun: invalid config: {what}"),
            Self::UnexpectedStatus(code) => write!(f, "gun: unexpected HTTP status {code}"),
            Self::InvalidFrame(what) => write!(f, "gun: invalid frame: {what}"),
            Self::ConnectionClosed => write!(f, "gun: connection closed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Handshake(e) | Self::H2(e) => Some(e),
            _ => None,
        }
    }
}

impl Error {
    fn into_io(self) -> std::io::Error {
        std::io::Error::other(self)
    }
}

/// Длина uvarint в байтах (оркл `gun.UVarintLen`).
fn uvarint_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Записать uvarint (Little Endian base-128, как `binary.PutUvarint`).
fn write_uvarint(buf: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        buf.push((value as u8) | 0x80);
        value >>= 7;
    }
    buf.push(value as u8);
}

/// Разобрать uvarint из начала `buf`. `None` — невалидно (переполнение
/// при длине более 10 байт / не-каноничная форма / сдвиг вне `usize`);
/// `Some(None)` — неполные данные (нужно больше байт);
/// `Some(Some((v, len)))` — разобрано (значение, длина в байтах).
fn read_uvarint(buf: &[u8]) -> Option<Option<(usize, usize)>> {
    if buf.is_empty() {
        // Нет ни одного байта — просто неполные данные.
        return Some(None);
    }
    let mut value: usize = 0;
    for (i, &byte) in buf.iter().enumerate() {
        if i >= 10 {
            // Переполнение: uvarint длиннее 10 байт невалиден.
            return None;
        }
        let digit = (byte & 0x7F) as usize;
        // J (D-54 б3 с1): `?`-ветка защитная — страж выше ограничивает i <= 9,
        // поэтому сдвиг <= 63 < 64 и на 64-битных целях checked_shl не
        // отбрасывает (отказ только при сдвиге >= разрядности); ветка
        // достижима лишь на 32-битных платформах (вне целевых).
        let shifted = digit.checked_shl(7 * i as u32)?;
        if byte & 0x80 == 0 {
            if i > 0 && digit == 0 && buf[..i].iter().all(|&b| b & 0x80 != 0) {
                // Не-каноничный uvarint с ведущим нулём — отклоняем
                // (fail-closed; оркл такое принимает молча).
                return None;
            }
            return Some(Some((value | shifted, i + 1)));
        }
        value |= shifted;
    }
    // 10 байт без терминатора — переполнение; короче — неполные данные.
    if buf.len() >= 10 { None } else { Some(None) }
}

/// Результат разбора одного чанка из накопленных байт.
#[derive(Debug)]
enum Decode {
    ///Needed: нужно больше байт (заголовок/uvarint/тело).
    Incomplete,
    /// Чанк разобран: тело в индексах `raw[body_start..body_end]`;
    /// `total` — полная длина разобранной записи (для дренажа `raw`).
    Complete {
        body_start: usize,
        body_end: usize,
        total: usize,
    },
    /// Битый фрейминг (описание для [`Error::InvalidFrame`]).
    Invalid(&'static str),
}

/// Разобрать заголовок+тело чанка из `raw` (инкрементально: вызывающий
/// дополняет `raw` мере прихода h2 DATA-фреймов).
fn decode_hunk(raw: &[u8]) -> Decode {
    if raw.is_empty() {
        return Decode::Incomplete;
    }
    // Байт 0: compressed-flag (оркл читает, не валидирует; мы — нет,
    // сжатие в GUN не используется).
    if raw[0] != 0x00 {
        return Decode::Invalid("compressed flag must be 0x00");
    }
    if raw.len() < 6 {
        return Decode::Incomplete;
    }
    // Байт 5: тег protobuf-поля 1 (field 1, wire type 2 = LEN).
    if raw[5] != 0x0A {
        return Decode::Invalid("expected protobuf tag 0x0A (Hunk.data)");
    }
    let declared_len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    // uvarint длины тела после тега.
    let Some(parsed) = read_uvarint(&raw[6..]) else {
        return Decode::Invalid("uvarint overflow");
    };
    let Some((body_len, var_len)) = parsed else {
        return Decode::Incomplete;
    };
    if body_len > MAX_HUNK_PAYLOAD {
        return Decode::Invalid("chunk length exceeds limit");
    }
    let total = 6 + var_len + body_len;
    if raw.len() < total {
        return Decode::Incomplete;
    }
    //_cross-check: BE32-длина = размер protobuf-сообщения = 1 (тег) +
    // uvarint + тело (оркл не сверяет; мы — fail-closed).
    if declared_len != 1 + var_len + body_len {
        return Decode::Invalid("declared length mismatch");
    }
    Decode::Complete {
        body_start: 6 + var_len,
        body_end: total,
        total,
    }
}

/// Сформировать GUN-фрейм для `data` (оркл `gun.Conn.Write`):
/// `0x00` + BE32(1 + uvarint_len + len) + `0x0A` + uvarint(len) + данные.
/// BE32-каст — паритет Go `uint32(1+varLen+dataLen)` (сжатие при
/// недостижимых для туннеля длинах > 4 GiB).
fn encode_hunk(data: &[u8]) -> Bytes {
    let data_len = data.len();
    let var_len = uvarint_len(data_len);
    let declared = 1usize + var_len + data_len;
    let mut frame = Vec::with_capacity(6 + var_len + data_len);
    frame.push(0x00);
    frame.extend_from_slice(&(declared as u32).to_be_bytes());
    frame.push(0x0A);
    write_uvarint(&mut frame, data_len);
    frame.extend_from_slice(data);
    Bytes::from(frame)
}

/// Дуплекс-стрим GUN поверх одного h2-стрима (паритет `gun.Conn`:
/// `Read`/`Write`/`Close` + дедлайны; дедлайны — забота вызывающей
/// стороны, как и в рантайме Aeris).
///
/// h2-соединение драйвится инлайн: каждый `poll_*` дополнительно
/// продвигает [`h2::client::Connection`] (обработка WINDOW_UPDATE/
/// фреймов), поэтому стрим не требует фоновой задачи и `'static`.
pub struct GunStream<S> {
    send: h2::SendStream<Bytes>,
    /// Отложенный заголовок ответа (оркл: `RoundTrip` лениво, на первом
    /// `Read`). `None` после проверки.
    head: Option<h2::client::ResponseFuture>,
    /// Тело ответа после проверки заголовка.
    recv: Option<h2::RecvStream>,
    connection: h2::client::Connection<S>,
    connection_done: bool,
    /// Ошибка завершения соединения (для диагностики последующих
    /// операций; `None` — чистое завершение).
    connection_err: Option<h2::Error>,
    /// Не-разобранные байты (h2 DATA-фреймы в агрегате).
    raw: Vec<u8>,
    /// Разобранный чанк, ожидающий выгрузки в(buf).
    payload: Vec<u8>,
    payload_off: usize,
}

// Ручной Debug: derive потребовал бы `S: Debug`, а
// `h2::client::Connection<S>: Debug` тянет за собой
// `S: AsyncRead + AsyncWrite` — печатаем только состояние стрима.
impl<S> fmt::Debug for GunStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GunStream")
            .field("connection_done", &self.connection_done)
            .field("payload_off", &self.payload_off)
            .field("raw_len", &self.raw.len())
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> GunStream<S> {
    /// Продвинуть h2-соединение на один poll (инлайн-драйв).
    /// `true` — соединение завершено.
    fn drive_connection(&mut self, cx: &mut Context<'_>) -> bool {
        if self.connection_done {
            return true;
        }
        match Pin::new(&mut self.connection).poll(cx) {
            Poll::Ready(Ok(())) => {
                self.connection_done = true;
                true
            }
            Poll::Ready(Err(err)) => {
                self.connection_done = true;
                self.connection_err = Some(err);
                true
            }
            Poll::Pending => false,
        }
    }

    /// Ошибка (fail-closed) для операций после завершения соединения:
    /// сохранённая ошибка h2-слоя, либо чистое завершение.
    fn closed_error(&mut self) -> Error {
        match self.connection_err.take() {
            Some(err) => Error::H2(err),
            None => Error::ConnectionClosed,
        }
    }

    /// Дождаться заголовка ответа (ленивая фаза первого `Read`) и
    /// проверить статус (fail-closed; отклонение от оркл).
    fn poll_head(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let Some(head) = self.head.as_mut() else {
            // Заголовок уже обработан.
            return Poll::Ready(Ok(()));
        };
        match Pin::new(head).poll(cx) {
            Poll::Ready(Ok(response)) => {
                let status = response.status().as_u16();
                if status != 200 {
                    return Poll::Ready(Err(Error::UnexpectedStatus(status)));
                }
                self.recv = Some(response.into_body());
                self.head = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                self.head = None;
                Poll::Ready(Err(Error::H2(err)))
            }
            Poll::Pending => {
                if self.drive_connection(cx) {
                    // Соединение умерло до заголовка — fail-closed.
                    Poll::Ready(Err(self.closed_error()))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    /// Выгрузить накопленный чанк в `buf` (частичная выгрузка допустима —
    /// паритет `gun.Conn.read`).
    fn drain_payload(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let available = self.payload.len() - self.payload_off;
        if available == 0 {
            return false;
        }
        let n = available.min(buf.remaining());
        buf.put_slice(&self.payload[self.payload_off..self.payload_off + n]);
        self.payload_off += n;
        if self.payload_off == self.payload.len() {
            self.payload.clear();
            self.payload_off = 0;
        }
        true
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for GunStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Нулевая ёмкость буфера — валидный холостой read (прецедент
        // RawStream, срез H); состояние не трогаем.
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // 1. Ленивый заголовок ответа (паритет gun: RoundTrip на первом
        //    Read; статус проверяется — fail-closed).
        match this.poll_head(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err.into_io())),
            Poll::Pending => return Poll::Pending,
        }
        // 2. Наполнение buf: накопленный чанк → разбор следующего чанка
        //    из raw (инкрементально, с инлайн-драйвом соединения).
        loop {
            if this.drain_payload(buf) {
                return Poll::Ready(Ok(()));
            }
            match decode_hunk(&this.raw) {
                Decode::Complete {
                    body_start,
                    body_end,
                    total,
                    ..
                } => {
                    this.payload = this.raw[body_start..body_end].to_vec();
                    this.payload_off = 0;
                    this.raw.drain(..total);
                    // Цикл: сразу выгрузим разобранное выше.
                }
                Decode::Incomplete => {
                    // Нужны данные: читаем h2 DATA-фреймы.
                    // J (D-54): `recv` может быть `None` только до обработки
                    // головы, но `poll_head` с `Ok` гарантированно выставляет
                    // `recv = Some` — ветка защитная (недостижима).
                    let Some(recv) = this.recv.as_mut() else {
                        return Poll::Ready(Err(this.closed_error().into_io()));
                    };
                    match recv.poll_data(cx) {
                        Poll::Ready(Some(Ok(chunk))) => {
                            // h2-дисциплина flow control: приложение
                            // ОБЯЗАНО выразить `release_capacity` после
                            // потребления фрейма (share.rs:145-193) —
                            // иначе окно сервера не восстанавливается и
                            // передача встаёт после исчерпания стартового
                            // окна (65535). Возврат при приёмы (не при
                            // выгрузке): буферы `raw`/`payload`
                            // ограничены `MAX_HUNK_PAYLOAD` + активностью
                            // вызывающего; проактивный возврат не ведёт к
                            // неограниченному буферу (потребление
                            // `poll_data` возможно только пока вызывающий
                            // читает).
                            let len = chunk.len();
                            this.raw.extend_from_slice(&chunk);
                            // J (D-54): нарушение учёта ёмкости недостижимо
                            // в корректном h2-стеке (возврат ≤ потреблённого)
                            // — ветка защитная (fail-closed).
                            if let Err(err) = recv.flow_control().release_capacity(len) {
                                return Poll::Ready(Err(Error::H2(err).into_io()));
                            }
                            // Цикл: повторный разбор.
                        }
                        Poll::Ready(Some(Err(err))) => {
                            return Poll::Ready(Err(Error::H2(err).into_io()));
                        }
                        Poll::Ready(None) => {
                            // EOF стрима: чистый, если raw пуст;
                            // усечённый чанк — ошибка (отклонение от
                            // оркл, который маскирует под EOF).
                            if !this.raw.is_empty() {
                                return Poll::Ready(Err(Error::InvalidFrame(
                                    "truncated chunk at EOF",
                                )
                                .into_io()));
                            }
                            return Poll::Ready(Ok(())); // EOF (0 байт).
                        }
                        Poll::Pending => {
                            if this.drive_connection(cx) {
                                // Соединение завершено, но poll_data ещё
                                // Pending — недостижимое состояние;
                                // fail-closed.
                                return Poll::Ready(Err(this.closed_error().into_io()));
                            }
                            return Poll::Pending;
                        }
                    }
                }
                Decode::Invalid(what) => {
                    return Poll::Ready(Err(Error::InvalidFrame(what).into_io()));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for GunStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.connection_done {
            return Poll::Ready(Err(this.closed_error().into_io()));
        }
        // Оркл `gun.Conn.Write`: каждый Write = один GUN-фрейм; буфер
        // h2 (неограниченный) принимает данные, флеш — инлайн-драйвом
        // соединения (гарантий wire-флеша у оркл нет — паритет).
        match this.send.send_data(encode_hunk(buf), false) {
            Ok(()) => {}
            Err(err) => {
                // Ошибка отправки: стрим/соединение закрыты.
                // J (D-54): между проверкой `connection_done` выше и
                // `send_data` состояние соединения не меняется (драйва нет)
                // — ветка `true` защитная (перепроверка).
                let mapped = if this.connection_done {
                    this.closed_error()
                } else {
                    Error::H2(err)
                };
                return Poll::Ready(Err(mapped.into_io()));
            }
        }
        // Best-effort флеш (один прогон драйва; паритет pipe-буферизации
        // оркл).
        this.drive_connection(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.drive_connection(cx);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Полу-закрытие: EOS на пустом DATA (чистый конец запроса;
        // grpc-сервер завершает обработчик по EOF).
        if !this.connection_done {
            let _ = this.send.send_data(Bytes::new(), true);
            this.drive_connection(cx);
        }
        Poll::Ready(Ok(()))
    }
}

/// Установить GUN-соединение: h2-хендшейк + POST-голова запроса
/// (паритет `gun.Transport.Dial` + `gun.Conn` с ленивым `Init`).
///
/// Заголовок ответа НЕ ожидается здесь (ленивая фаза первого
/// [`AsyncRead`] — паритет оркл: `RoundTrip` выполняется на первом
/// `Read`). Ошибки хендшейка/постановки запроса — немедленные.
pub async fn gun_connect<S>(stream: S, config: &GunConfig) -> Result<GunStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Fail-closed: пустой :authority — неопределённое поведение оркл
    // (trojan-ветка без SNI); отклоняем конфигурацию.
    if config.host.is_empty() {
        return Err(Error::InvalidConfig("host (:authority) must not be empty"));
    }
    let path = service_name_to_path(&config.service_name);
    // Валидный URI-путь (отклонение от Opaque-костыля оркл — см. док).
    let uri = http::uri::Builder::new()
        .scheme(http::uri::Scheme::HTTPS)
        .authority(
            config
                .host
                .parse::<http::uri::Authority>()
                .map_err(|_| Error::InvalidConfig("host (:authority)"))?,
        )
        .path_and_query(
            path.parse::<http::uri::PathAndQuery>()
                .map_err(|_| Error::InvalidConfig("service path"))?,
        )
        // J (D-54): валиные scheme+authority+path всегда собираются в Uri —
        // ветка защитная (fail-closed).
        .build()
        .map_err(|_| Error::InvalidConfig("request uri"))?;

    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    let user_agent = if config.user_agent.is_empty() {
        DEFAULT_USER_AGENT
    } else {
        &config.user_agent
    };
    headers.insert(
        http::header::USER_AGENT,
        http::HeaderValue::from_str(user_agent).map_err(|_| Error::InvalidConfig("user-agent"))?,
    );

    // SETTINGS-набор: стоковые дефолты h2 + push disabled (оркл-форк
    // Go-стека тоже запрещает push; откат на HTTP/1.1 невозможен by
    // construction h2). Точная сигнатура SETTINGS Go-форка mihomo —
    // предмет частичной верности, не wire-совместимости (серверу
    // безразлично; задокументировано в STATUS среза I).
    let mut builder = h2::client::Builder::new();
    builder.enable_push(false);
    let (mut send_request, connection) =
        builder.handshake(stream).await.map_err(Error::Handshake)?;

    // J (D-54): POST + валидный Uri + тело `()` всегда собираются —
    // ветка защитная (fail-closed).
    let mut request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .body(())
        .map_err(|_| Error::InvalidConfig("request"))?;
    *request.headers_mut() = headers;

    // J (D-54): send_request сразу после успешного хендшейка не
    // отбрасывает — ветка защитная (fail-closed).
    let (head, send) = send_request
        .send_request(request, false)
        .map_err(Error::H2)?;

    Ok(GunStream {
        send,
        head: Some(head),
        recv: None,
        connection,
        connection_done: false,
        connection_err: None,
        raw: Vec::new(),
        payload: Vec::new(),
        payload_off: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_to_path_parity() {
        // Оркл gun.ServiceNameToPath + дефолт Dial.
        assert_eq!(service_name_to_path(""), "/GunService/Tun");
        assert_eq!(service_name_to_path("GunService"), "/GunService/Tun");
        assert_eq!(service_name_to_path("example"), "/example/Tun");
        // Кастомный путь (начинается с `/`) — как есть.
        assert_eq!(service_name_to_path("/custom/path"), "/custom/path");
        assert_eq!(service_name_to_path("/"), "/");
    }

    #[test]
    fn uvarint_len_parity() {
        assert_eq!(uvarint_len(0), 1);
        assert_eq!(uvarint_len(1), 1);
        assert_eq!(uvarint_len(127), 1);
        assert_eq!(uvarint_len(128), 2);
        assert_eq!(uvarint_len(16383), 2);
        assert_eq!(uvarint_len(16384), 3);
    }

    #[test]
    fn uvarint_roundtrip() {
        for value in [0usize, 1, 127, 128, 300, 16383, 16384, u32::MAX as usize] {
            let mut buf = Vec::new();
            write_uvarint(&mut buf, value);
            assert_eq!(buf.len(), uvarint_len(value));
            assert_eq!(read_uvarint(&buf), Some(Some((value, buf.len()))));
        }
    }

    #[test]
    fn uvarint_incomplete_and_invalid() {
        // Пустой срез — неполные данные.
        assert_eq!(read_uvarint(&[]), Some(None));
        // Неполные данные: терминатор не встречен.
        assert_eq!(read_uvarint(&[0x80]), Some(None));
        assert_eq!(read_uvarint(&[0x80, 0x80]), Some(None));
        // Переполнение: > 10 байт.
        let mut overflow = vec![0x80; 11];
        overflow[10] = 0x01;
        assert_eq!(read_uvarint(&overflow), None);
        // Не-каноничный ведущий ноль — отклоняем (fail-closed).
        assert_eq!(read_uvarint(&[0x80, 0x00]), None);
    }

    #[test]
    fn uvarint_ten_continuations_without_terminator() {
        // 10 продолжений без терминатора: цикл завершается, длина
        // >= 10 — невалидно (D-54 б3 с1: ветка None в конце функции).
        // Наблюдение (отчёт среза): 10-байтовый uvarint с высоким
        // последним байтом (>= 0x02) НЕ отклоняется — checked_shl не
        // детектит потерю битов, значение оборачивается в usize;
        // downstream-ограничение MAX_HUNK_PAYLOAD отскает обёрнутую
        // длину (fail-closed).
        assert_eq!(read_uvarint(&[0x80; 10]), None);
    }

    #[tokio::test]
    async fn gun_connect_rejects_invalid_user_agent() {
        // Невалидный User-Agent (управляющий символ) — http::HeaderValue
        // отбрасывает; ошибка конфигурации ДО h2-хендшейка, стрим не
        // трогается (D-54 б3 с1: map_err-ветка вставки UA-заголовка).
        let (client, _server) = tokio::io::duplex(64);
        let config = GunConfig {
            host: "example.com".into(),
            user_agent: "bad\nvalue".into(),
            ..Default::default()
        };
        assert!(matches!(
            gun_connect(client, &config).await,
            Err(Error::InvalidConfig("user-agent"))
        ));
    }

    #[test]
    fn encode_hunk_vectors() {
        // "abc" → 00 | BE32(1+1+3=5) | 0A | 03 | 'a' 'b' 'c'
        // (оркл gun.go:137-144: BE32 = 1 тег + varlen + тело).
        let frame = encode_hunk(b"abc");
        assert_eq!(
            &frame[..],
            &[0x00, 0x00, 0x00, 0x00, 0x05, 0x0A, 0x03, b'a', b'b', b'c']
        );
        // Пустое тело: BE32 = 1+1+0 = 2.
        let frame = encode_hunk(b"");
        assert_eq!(&frame[..], &[0x00, 0x00, 0x00, 0x00, 0x02, 0x0A, 0x00]);
        // 200-байтный payload: varlen = 2, BE32 = 1+2+200 = 203.
        let data = vec![0xAB; 200];
        let frame = encode_hunk(&data);
        assert_eq!(frame[0], 0x00);
        assert_eq!(
            u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize,
            203
        );
        assert_eq!(frame[5], 0x0A);
        assert_eq!(frame[6], 200u8 & 0x7F | 0x80); // 200 = 0xC8 → uvarint C8 01
        assert_eq!(frame[7], 0x01);
        assert_eq!(&frame[8..], &data[..]);
    }

    #[test]
    fn decode_hunk_roundtrip_and_errors() {
        // Валидный чанк.
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x05, 0x0A, 0x03]);
        raw.extend_from_slice(b"abc");
        match decode_hunk(&raw) {
            Decode::Complete {
                body_start,
                body_end,
                total,
                ..
            } => {
                assert_eq!(&raw[body_start..body_end], b"abc");
                assert_eq!(total, raw.len());
            }
            other => panic!("expected Complete, got {other:?}"),
        }
        // Неполный заголовок.
        assert!(matches!(decode_hunk(&[0x00, 0x00]), Decode::Incomplete));
        // Неполный uvarint.
        let mut raw = vec![0x00, 0, 0, 0, 5, 0x0A, 0x80];
        assert!(matches!(decode_hunk(&raw), Decode::Incomplete));
        // Неполное тело.
        raw.clear();
        raw.extend_from_slice(&[0x00, 0, 0, 0, 5, 0x0A, 0x03, b'a']);
        assert!(matches!(decode_hunk(&raw), Decode::Incomplete));
        // Битый флаг.
        let raw = vec![0x01, 0, 0, 0, 2, 0x0A, 0x00];
        assert!(matches!(decode_hunk(&raw), Decode::Invalid(_)));
        // Битый тег.
        let raw = vec![0x00, 0, 0, 0, 2, 0x0B, 0x00];
        assert!(matches!(decode_hunk(&raw), Decode::Invalid(_)));
        // Рассогласование BE32-длины.
        let raw = vec![0x00, 0, 0, 0, 9, 0x0A, 0x00];
        assert!(matches!(decode_hunk(&raw), Decode::Invalid(_)));
        // Переполнение длины.
        let mut raw = vec![0x00, 0, 0, 0, 2, 0x0A];
        raw.extend_from_slice(&[0xFF; 10]);
        raw.push(0x7F);
        assert!(matches!(decode_hunk(&raw), Decode::Invalid(_)));
    }

    #[test]
    fn gun_config_defaults() {
        let config = GunConfig::default();
        assert_eq!(config.service_name, "");
        assert_eq!(config.user_agent, "");
        assert_eq!(config.ping_interval_secs, 0);
    }

    // =====================================================================
    // D-54 батч 3 срез 1: Display/source всех вариантов + лимит длины чанка.
    // =====================================================================

    #[tokio::test]
    async fn error_display_and_source() {
        use tokio::io::AsyncWriteExt as _;

        // Handshake: мусорный стрим → отказ h2-хендшейка (до всякого
        // запроса). Ключ валиден — доходит до хендшейка.
        let config = GunConfig {
            host: "example.invalid".to_owned(),
            ..Default::default()
        };
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(b"garbage-not-h2-preface").await.unwrap();
        drop(server); // EOF: хендшейк не завершится.
        let handshake_err = gun_connect(client, &config).await.unwrap_err();
        assert!(
            matches!(handshake_err, Error::Handshake(_)),
            "ожидался Handshake, получено: {handshake_err:?}"
        );
        assert_eq!(handshake_err.to_string(), "gun: h2 handshake failed");
        assert!(std::error::Error::source(&handshake_err).is_some());

        // H2: второй мусорный хендшейк — извлекаем h2::Error для ветки
        // рантайм-ошибки (Display/source строкятся отдельно).
        let (mut client2, server2) = tokio::io::duplex(1024);
        client2.write_all(b"more-garbage-here").await.unwrap();
        drop(server2);
        let h2_err = match gun_connect(client2, &config).await.unwrap_err() {
            Error::Handshake(e) => e,
            other => panic!("ожидался Handshake, получено: {other:?}"),
        };
        let runtime_err = Error::H2(h2_err);
        assert_eq!(runtime_err.to_string(), "gun: h2 stream error");
        assert!(std::error::Error::source(&runtime_err).is_some());

        // Остальные варианты: конструируются напрямую.
        assert_eq!(
            Error::InvalidConfig("x").to_string(),
            "gun: invalid config: x"
        );
        assert_eq!(
            Error::UnexpectedStatus(503).to_string(),
            "gun: unexpected HTTP status 503"
        );
        assert_eq!(
            Error::InvalidFrame("f").to_string(),
            "gun: invalid frame: f"
        );
        assert_eq!(
            Error::ConnectionClosed.to_string(),
            "gun: connection closed"
        );
        // source() → None для не-h2 вариантов.
        assert!(std::error::Error::source(&Error::InvalidConfig("x")).is_none());
        assert!(std::error::Error::source(&Error::UnexpectedStatus(404)).is_none());
        assert!(std::error::Error::source(&Error::InvalidFrame("f")).is_none());
        assert!(std::error::Error::source(&Error::ConnectionClosed).is_none());
    }

    #[test]
    fn decode_hunk_chunk_length_exceeds_limit() {
        // Длина тела выше MAX_HUNK_PAYLOAD → отклонение ДО сверки
        // объявленной длины (fail-closed; оркл потолка не имеет).
        let mut raw = vec![0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x0A];
        write_uvarint(&mut raw, MAX_HUNK_PAYLOAD + 1);
        match decode_hunk(&raw) {
            Decode::Invalid(what) => {
                assert_eq!(what, "chunk length exceeds limit");
            }
            other => panic!("ожидался Invalid, получено: {other:?}"),
        }
    }
}
