//! Дуплекс-стримы WebSocket-транспорта: [`WsStream`] (кадры RFC 6455) и
//! [`RawStream`] (сырой passthrough для v2ray-http-upgrade).
//!
//! Оба реализуют [`tokio::io::AsyncRead`] / [`AsyncWrite`] / `Unpin`, чтобы
//! [`crate::Upgraded`] можно было передать в сессию протокола.
//!
//! # Write-сторона (почему state-машина)
//!
//! `poll_write` кодирует `buf` в **один** бинарный кадр (семантика mihomo
//! `Write`: один `Write` = один кадр) и выталкивает кадр в `inner`. Крупный
//! кадр может не помещаться в send-buffer сокета → `inner` возвращает
//! `Pending`; `write_all` повторит `poll_write` с тем же `buf`. Чтобы не
//! закодировать кадр дважды, остаток кадра хранится в `frame_buf`/`frame_pos`:
//! пустой `frame_buf` на входе ⟹ свежий `buf` (кодируем), иначе — продолжаем
//! выталкивание остатка. `ctrl_buf` (pong на ping) выталкивается **перед**
//! следующим кадром (порядок control-кадров).
//!
//! # Read-сторона
//!
//! Сообщения собираются из кадров (реассемблинг фрагментов RFC 6455 §5.4);
//! control-кадры обрабатываются по пути (ping→pong в `ctrl_buf`, close→EOF).
//! «Хвост» байтов после хендшейка (`leftover`) — первые байты `recv_buf`.
//!
//! # Отклонение (задокументировано)
//!
//! На **входящий** close-кадр эхо-кадр не отправляется (mihomo/gobwas эхоит);
//! закрывающий кадр отправляется только на явный [`AsyncWrite::poll_shutdown`].
//! Пинг
//! обрабатывается (pong ставится в очередь и уходит при следующем write/flush).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::frame::{self, FrameHeader};
use crate::{Error, MAX_FRAME_LEN};

/// Размер чанка чтения из `inner`.
const READ_CHUNK: usize = 8192;

// ---------------------------------------------------------------------------
// WsStream (фрейминг)
// ---------------------------------------------------------------------------

/// WebSocket-дуплекс-поток (кадры RFC 6455) поверх готового стрима `S`.
#[derive(Debug)]
pub struct WsStream<S> {
    inner: S,
    // --- read side ---
    recv_buf: Vec<u8>,
    recv_pos: usize,
    msg_buf: Vec<u8>,
    msg_pos: usize,
    closed: bool,
    // --- write side ---
    frame_buf: Vec<u8>,
    frame_pos: usize,
    ctrl_buf: Vec<u8>,
    ctrl_pos: usize,
    close_sent: bool,
}

impl<S> WsStream<S> {
    /// Создать стрим; `leftover` — байты после заголовков хендшейка (первые
    /// байты потока).
    pub(crate) fn new(inner: S, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            recv_buf: leftover,
            recv_pos: 0,
            msg_buf: Vec::new(),
            msg_pos: 0,
            closed: false,
            frame_buf: Vec::new(),
            frame_pos: 0,
            ctrl_buf: Vec::new(),
            ctrl_pos: 0,
            close_sent: false,
        }
    }

    /// Borrow внутреннего стрима (для владения/shutdown вызывающей стороной).
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Сбросить потреблённый префикс `recv_buf`, чтобы он не рос без bound.
    fn compact_recv(&mut self) {
        if self.recv_pos == self.recv_buf.len() {
            self.recv_buf.clear();
            self.recv_pos = 0;
        } else if self.recv_pos >= 4096 {
            self.recv_buf.drain(..self.recv_pos);
            self.recv_pos = 0;
        }
    }

    /// Попытаться разобрать **один** кадр из `recv_buf`.
    ///
    /// * `Ok(None)` — байт пока не хватает (нужно читать ещё);
    /// * `Ok(Some((hdr, payload)))` — кадр разобран, payload размаскирован,
    ///   `recv_pos` продвинут;
    /// * `Err` — повреждённый кадр / превышение потолка.
    fn try_parse_frame(&mut self) -> Result<Option<(FrameHeader, Vec<u8>)>, Error> {
        let slice = &self.recv_buf[self.recv_pos..];
        let Some((hdr, hlen)) = frame::parse_header(slice)? else {
            return Ok(None);
        };
        if hdr.len > MAX_FRAME_LEN as u64 {
            return Err(Error::FrameTooLarge);
        }
        let fend = self
            .recv_pos
            .checked_add(hlen)
            .and_then(|s| s.checked_add(usize::try_from(hdr.len).ok()?))
            .ok_or(Error::FrameTooLarge)?;
        if self.recv_buf.len() < fend {
            return Ok(None); // payload ещё не дочитан
        }
        let mut payload = self.recv_buf[self.recv_pos + hlen..fend].to_vec();
        frame::unmask_in_place(&hdr, &mut payload);
        self.recv_pos = fend;
        self.compact_recv();
        Ok(Some((hdr, payload)))
    }

    /// Обработать data-кадр: наполнить `msg_buf`; вернуть `true`, если сообще-
    /// ние завершено (FIN).
    fn handle_data_frame(&mut self, hdr: &FrameHeader, payload: &[u8]) -> bool {
        if hdr.opcode == frame::OPCODE_CONTINUATION {
            self.msg_buf.extend_from_slice(payload);
            return hdr.fin;
        }
        // binary/text: начало сообщения (новый data-кадр посреди фрагментации
        // — протокольная ошибка; сбрасываем накопленное).
        self.msg_buf.clear();
        self.msg_buf.extend_from_slice(payload);
        hdr.fin
    }

    /// Обработать control-кадр: ping → pong в `ctrl_buf`; close → `closed`;
    /// pong/прочее → игнор.
    fn handle_control(&mut self, hdr: &FrameHeader, payload: &[u8]) {
        match hdr.opcode {
            frame::OPCODE_PING => {
                if let Ok(mask) = frame::random_mask_key() {
                    let mut pong = Vec::with_capacity(payload.len() + 14);
                    frame::encode_control(frame::OPCODE_PONG, payload, mask, &mut pong);
                    self.ctrl_buf.extend_from_slice(&pong);
                }
            }
            frame::OPCODE_CLOSE => {
                self.closed = true;
            }
            _ => {} // pong и прочие control — игнор
        }
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    /// Выталкивать `ctrl_buf`, затем `frame_buf` в `inner`. `Ok(())` — всё
    /// выталкиено; `Pending` — `inner` блокируется (остаток сохранён);
    /// `Err` — ошибка записи стрима (AUD-T3B-01: ошибка БОЛЬШЕ НЕ
    /// ГАСИТСЯ — паритет mihomo `WriteMessage` @
    /// transport/vmess/websocket.go:106-113: ошибка записи
    /// возвращает вызывающему; ранняя версия «чистила буфер и
    /// рапортовала успех» = тихая потеря данных приложения).
    fn flush_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.ctrl_pos < self.ctrl_buf.len() {
                let slice = &self.ctrl_buf[self.ctrl_pos..];
                match Pin::new(&mut self.inner).poll_write(cx, slice) {
                    Poll::Ready(Ok(n)) if n > 0 => {
                        self.ctrl_pos += n;
                        if self.ctrl_pos >= self.ctrl_buf.len() {
                            self.ctrl_buf.clear();
                            self.ctrl_pos = 0;
                        }
                    }
                    Poll::Ready(Ok(_)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    } // n == 0
                    Poll::Ready(Err(e)) => {
                        // AUD-T3B-01: ошибка честная (очистка —
                        // только от зацикливания, НЕ от молчания).
                        self.ctrl_buf.clear();
                        self.ctrl_pos = 0;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => return Poll::Pending,
                }
                continue;
            }
            if self.frame_pos < self.frame_buf.len() {
                let slice = &self.frame_buf[self.frame_pos..];
                match Pin::new(&mut self.inner).poll_write(cx, slice) {
                    Poll::Ready(Ok(n)) if n > 0 => {
                        self.frame_pos += n;
                        if self.frame_pos >= self.frame_buf.len() {
                            self.frame_buf.clear();
                            self.frame_pos = 0;
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Poll::Ready(Ok(_)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Err(e)) => {
                        // AUD-T3B-01: ошибка записи — вызывающему;
                        // буфер очищен только от зацикливания.
                        self.frame_buf.clear();
                        self.frame_pos = 0;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => return Poll::Pending,
                }
                continue;
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 1. Отдать уже собранные байты сообщения.
        if this.msg_pos < this.msg_buf.len() {
            let n = buf.remaining().min(this.msg_buf.len() - this.msg_pos);
            buf.put_slice(&this.msg_buf[this.msg_pos..this.msg_pos + n]);
            this.msg_pos += n;
            return Poll::Ready(Ok(()));
        }
        // 2. Собрать следующее сообщение из кадров. AUD-T3B-03:
        // ПУСТОЕ сообщение (нулевой бинарный кадр / пустой финальный
        // фрагмент) — ПОДАВЛЯЕТСЯ: сборка продолжается со следующего
        // кадра. `Ready(Ok(()))` с нулевой записанной ёмкостью —
        // семантика EOF для `AsyncRead`; потребитель (пайплайн
        // протокола) мог бы завершить поток раньше времени.
        // Паритет mihomo `websocketConn.Read` @
        // transport/vmess/websocket.go:73-84 — EOF сообщения
        // подавляется («maybe next frame still have data, so drop
        // it»); RFC 6455 §5.2/§5.5.1: нулевой кадр — валидный кадр,
        // НЕ конец соединения.
        this.msg_pos = 0;
        let mut tmp = [0u8; READ_CHUNK];
        loop {
            this.msg_buf.clear();
            // Внутренний цикл: собрать ОДНО сообщение.
            loop {
                if this.closed && this.msg_buf.is_empty() {
                    return Poll::Ready(Ok(())); // EOF после close/EOF
                }
                match this.try_parse_frame() {
                    Ok(None) => {
                        // Дочитать байт из inner.
                        let mut read_buf = ReadBuf::new(&mut tmp);
                        let n = {
                            let inner = Pin::new(&mut this.inner);
                            match inner.poll_read(cx, &mut read_buf) {
                                Poll::Ready(Ok(())) => read_buf.filled().len(),
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => return Poll::Pending,
                            }
                        };
                        if n == 0 {
                            this.closed = true; // EOF от пира
                            return Poll::Ready(Ok(()));
                        }
                        this.recv_buf.extend_from_slice(&tmp[..n]);
                    }
                    Ok(Some((hdr, payload))) => {
                        if hdr.is_control() {
                            this.handle_control(&hdr, &payload);
                            // continuum: разбирать следующий кадр.
                        } else if this.handle_data_frame(&hdr, &payload) {
                            break; // сообщение собрано
                        }
                    }
                    Err(e) => return Poll::Ready(Err(e.into())),
                }
            }
            //AUD-T3B-03: собранное сообщение НЕпусто → вызывающему;
            // пусто → подавлено, собирать следующее.
            if !this.msg_buf.is_empty() {
                break;
            }
        }
        // 3. Скопировать собранное сообщение вызывающему (гарантированно
        // непусто: пустые сообщения подавлены выше; EOF-выходы — ранние).
        let n = buf.remaining().min(this.msg_buf.len() - this.msg_pos);
        buf.put_slice(&this.msg_buf[this.msg_pos..this.msg_pos + n]);
        this.msg_pos += n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(Error::Closed.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Пустой frame_buf ⟹ свежий buf (кодируем); иначе — продолжение
        // выталкивания остатка (повтор write_all после Pending).
        if this.frame_buf.is_empty() && this.frame_pos == 0 {
            let mask = match frame::random_mask_key() {
                Ok(m) => m,
                Err(e) => return Poll::Ready(Err(e.into())),
            };
            this.frame_buf.clear();
            frame::encode_frame(true, frame::OPCODE_BINARY, buf, mask, &mut this.frame_buf);
            this.frame_pos = 0;
        }
        match this.flush_writes(cx) {
            // AUD-T3B-01: ошибка записи — вызывающему (паритет
            // `WriteMessage`): данные НЕ считаются отправленными.
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_writes(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Best-effort: выталкиваем остаток, шлём close-кадр, закрываем inner.
        let _ = this.flush_writes(cx);
        if !this.close_sent {
            this.close_sent = true;
            if let Ok(mask) = frame::random_mask_key() {
                let mut close = Vec::with_capacity(16);
                frame::encode_close(frame::CLOSE_NORMAL, b"", mask, &mut close);
                this.ctrl_buf = close;
                this.ctrl_pos = 0;
                let _ = this.flush_writes(cx);
            }
        }
        this.closed = true;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// RawStream (v2ray-http-upgrade: сырой passthrough после 101)
// ---------------------------------------------------------------------------

/// Сырой дуплекс-поток после HTTP Upgrade-хендшейка (v2ray-http-upgrade):
/// без WS-фрейминга, байты ходят как есть. `leftover` — байты после заголов-
/// ков хендшейка.
#[derive(Debug)]
pub struct RawStream<S> {
    inner: S,
    leftover: Vec<u8>,
    leftover_pos: usize,
}

impl<S> RawStream<S> {
    pub(crate) fn new(inner: S, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            leftover,
            leftover_pos: 0,
        }
    }

    /// Borrow внутреннего стрима.
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RawStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.leftover_pos < this.leftover.len() {
            let n = buf.remaining().min(this.leftover.len() - this.leftover_pos);
            buf.put_slice(&this.leftover[this.leftover_pos..this.leftover_pos + n]);
            this.leftover_pos += n;
            if this.leftover_pos >= this.leftover.len() {
                this.leftover.clear();
                this.leftover_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        // Внутреннее чтение ограничено ёмкостью вызывающего буфера: пир
        // может прислать больше байт, чем вызывающий готов принять (например,
        // `read_exact` по одному байту); лишнее не теряется — останется в
        // TCP/TLS-буфере пира и придёт следующим read.
        let remaining = buf.remaining();
        if remaining == 0 {
            // Валидный холостой read (нулевая ёмкость).
            return Poll::Ready(Ok(()));
        }
        let mut tmp = [0u8; READ_CHUNK];
        let n = {
            let mut read_buf = ReadBuf::new(&mut tmp[..remaining.min(READ_CHUNK)]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => read_buf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        buf.put_slice(&tmp[..n]);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RawStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Регрессия: пир прислал больше байт, чем ёмкость буфера вызывающего
    /// (`read_exact` по одному байту — паттерн разбора VLESS-заголовка
    /// ответа). Внутреннее чтение обязано быть ограничено `buf.remaining()`,
    /// иначе `put_slice` паникует.
    #[tokio::test]
    async fn raw_stream_read_clamped_to_caller_capacity() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"ABCDEFGHIJ").await.expect("write");
        let mut raw = RawStream::new(reader, Vec::new());

        // Буфер на 1 байт: ровно один байт, без паники.
        let mut one = [0u8; 1];
        let n = raw.read(&mut one).await.expect("read 1");
        assert_eq!(n, 1);
        assert_eq!(&one, b"A");

        // Остаток — следующим read (данные не потеряны).
        let mut rest = vec![0u8; 64];
        let n = raw.read(&mut rest).await.expect("read rest");
        assert_eq!(&rest[..n], b"BCDEFGHIJ");
    }

    /// Нулевая ёмкость — валидный холостой read (без паники, данные целы).
    #[tokio::test]
    async fn raw_stream_zero_capacity_read() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"XY").await.expect("write");
        let mut raw = RawStream::new(reader, Vec::new());
        let mut empty: [u8; 0] = [];
        let n = raw.read(&mut empty).await.expect("empty read");
        assert_eq!(n, 0);
        let mut buf = [0u8; 8];
        let n = raw.read(&mut buf).await.expect("read after empty");
        assert_eq!(&buf[..n], b"XY");
    }

    /// `leftover` при малом буфере вызывающего тоже ограничен ёмкостью;
    /// после исчерпания — EOF (пишущий конец дропнут).
    #[tokio::test]
    async fn raw_stream_leftover_clamped() {
        let (writer, reader) = tokio::io::duplex(64);
        drop(writer); // EOF после исчерпания leftover
        let mut raw = RawStream::new(reader, b"12345".to_vec());
        let mut one = [0u8; 1];
        let n = raw.read(&mut one).await.expect("read leftover 1");
        assert_eq!(n, 1);
        assert_eq!(&one, b"1");
        let mut buf = [0u8; 8];
        let n = raw.read(&mut buf).await.expect("read leftover rest");
        assert_eq!(&buf[..n], b"2345");
        let n = raw.read(&mut buf).await.expect("read eof");
        assert_eq!(n, 0);
    }

    /// AUD-T3B-01 регрессия: запись бинарного кадра в ЗАКРЫТЫЙ пир
    /// обязана вернуть ошибку вызывающему (паритет mihomo
    /// `WriteMessage` @ transport/vmess/websocket.go:106-113).
    /// Прежняя версия «чистила буфер и рапортовала `Ok(3)`» =
    /// ТИХАЯ потеря данных приложения (офлайн-модель аудита:
    /// `duplex`, второй конец закрыт после 101).
    #[tokio::test]
    async fn write_to_closed_peer_reports_the_error() {
        let (writer, reader) = tokio::io::duplex(64);
        drop(reader); // пир-конец закрыт → запись стрима отказывает.
        let mut stream = WsStream::new(writer, Vec::new());
        let err = stream
            .write(b"abc")
            .await
            .expect_err("запись в закрытый пир обязана отказать");
        // Вторая запись тоже отказывает честно (буфер очищен только
        // от зацикливания — состояние не «залипает» и не паникует).
        let err2 = stream
            .write(b"def")
            .await
            .expect_err("повторная запись тоже отказывает");
        let _ = (err, err2); // обе ошибки честные (не молчание).
        // Flush без остатка — честный успех (нечего выталкивать).
        stream.flush().await.expect("пустой flush — успех");
    }

    /// AUD-T3B-03 регрессия: пустой бинарный кадр (`82 00`) НЕ
    /// поверхности как EOF: следующий read отдаёт данные
    /// следующего кадра (офлайн-модель аудита: `82 00 82 01 41`,
    /// буфер 8 байт — прежнее поведение: первый read `Ok(0)`,
    /// потребитель мог завершить поток раньше времени).
    /// Паритет mihomo `websocketConn.Read` @
    /// transport/vmess/websocket.go:73-84 (подавление EOF
    /// сообщения).
    #[tokio::test]
    async fn empty_frame_is_suppressed_not_eof() {
        let (mut writer, reader) = tokio::io::duplex(64);
        // Пустой бинарный кадр + бинарный кадр "A" (без маски —
        // сторона чтения маска не требуется).
        writer
            .write_all(&[0x82, 0x00, 0x82, 0x01, 0x41])
            .await
            .expect("write");
        let mut stream = WsStream::new(reader, Vec::new());
        let mut buf = [0u8; 8];
        let n = stream.read(&mut buf).await.expect("read");
        assert_eq!(n, 1, "пустой кадр подавлён — данные дошли");
        assert_eq!(&buf[..n], b"A");
        // Дальше — EOF (пишущий конец дропнут).
        drop(writer);
        let n = stream.read(&mut buf).await.expect("read eof");
        assert_eq!(n, 0);
    }

    /// AUD-T3B-03: пустой кадр БЕЗ последующих данных — стрим
    /// ПЕНДИТ (ожидание), а НЕ рапортует EOF (пишущий конец жив).
    #[tokio::test]
    async fn empty_frame_without_follow_up_pends_not_eof() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(&[0x82, 0x00]).await.expect("write");
        let mut stream = WsStream::new(reader, Vec::new());
        let mut buf = [0u8; 8];
        let outcome =
            tokio::time::timeout(std::time::Duration::from_millis(50), stream.read(&mut buf)).await;
        assert!(outcome.is_err(), "пустой кадр не EOF — стрим ждёт данных");
        // Пир закрывает конец — стрим рапортует честный EOF.
        drop(writer);
        let n = stream.read(&mut buf).await.expect("read after close");
        assert_eq!(n, 0, "после закрытия пира — честный EOF");
    }

    /// AUD-T3B-03: пустой ЗАФРАГМЕНТИРОВАННЫЙ сообщение (нулевой
    /// финальный фрагмент) — также подавляется; непустая
    /// фрагментация (нулевой первый/последний фрагмент + данные)
    /// собирается корректно.
    #[tokio::test]
    async fn empty_fragmented_message_is_suppressed() {
        let (mut writer, reader) = tokio::io::duplex(64);
        // [binary fin=0 len=0][continuation fin=0 len=0][continuation
        // fin=1 len=0] — полностью пустое фрагментированное сообщение;
        // затем [binary fin=1 "B"] — непустое.
        writer
            .write_all(&[0x02, 0x00, 0x00, 0x00, 0x80, 0x00, 0x82, 0x01, 0x42])
            .await
            .expect("write");
        let mut stream = WsStream::new(reader, Vec::new());
        let mut buf = [0u8; 8];
        let n = stream.read(&mut buf).await.expect("read");
        assert_eq!(n, 1);
        assert_eq!(&buf[..n], b"B", "пустая фрагментация подавлена — 'B' дошёл");
    }
}
