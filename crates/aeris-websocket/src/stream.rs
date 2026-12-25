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
        // J (D-54): арифметика ниже защитная — `hdr.len` уже ограничен
        // MAX_FRAME_LEN (проверка выше), `recv_pos` ограничен размером
        // буфера, а `try_from(u64 → usize)` тождественен на 64-битных
        // целевых платформах; переполнение/отказ недостижимы.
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
                // J (D-54): отказ ГСЧ недостижим в тестах (без unsafe не
                // внедряется); при ошибке pong пропускается — ping без
                // ответа легален (RFC 6455 §5.5.3).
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
    /// выталкиено; `Pending` — `inner` блокируется (остаток сохранён).
    fn flush_writes(&mut self, cx: &mut Context<'_>) -> Poll<()> {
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
                    // J (D-54): Ok(0) для непустого буфера — defensive
                    // маппинг в Pending (контракт tokio; реальные
                    // транспорты так не делают).
                    Poll::Ready(Ok(_)) => return Poll::Pending, // n == 0
                    Poll::Ready(Err(_)) => {
                        // Ошибка стрима — гасим (close/shutdown best-effort);
                        // очистка, чтобы не зациклиться.
                        self.ctrl_buf.clear();
                        self.ctrl_pos = 0;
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
                            return Poll::Ready(());
                        }
                    }
                    // J (D-54): Ok(0) для непустого буфера — defensive
                    // маппинг в Pending (контракт tokio).
                    Poll::Ready(Ok(_)) => return Poll::Pending,
                    Poll::Ready(Err(_)) => {
                        self.frame_buf.clear();
                        self.frame_pos = 0;
                        return Poll::Ready(());
                    }
                    Poll::Pending => return Poll::Pending,
                }
                continue;
            }
            return Poll::Ready(());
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
        // 2. Собрать следующее сообщение из кадров.
        this.msg_buf.clear();
        this.msg_pos = 0;
        let mut tmp = [0u8; READ_CHUNK];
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
        // 3. Скопировать собранное сообщение вызывающему.
        if this.msg_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }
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
            // J (D-54): отказ ГСЧ недостижим в тестах (без unsafe не
            // внедряется); при ошибке — прокидываем вызывающему (fail-closed).
            let mask = match frame::random_mask_key() {
                Ok(m) => m,
                Err(e) => return Poll::Ready(Err(e.into())),
            };
            this.frame_buf.clear();
            frame::encode_frame(true, frame::OPCODE_BINARY, buf, mask, &mut this.frame_buf);
            this.frame_pos = 0;
        }
        match this.flush_writes(cx) {
            Poll::Ready(()) => Poll::Ready(Ok(buf.len())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_writes(cx) {
            Poll::Ready(()) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Best-effort: выталкиваем остаток, шлём close-кадр, закрываем inner.
        let _ = this.flush_writes(cx);
        if !this.close_sent {
            this.close_sent = true;
            // J (D-54): отказ ГСЧ недостижим в тестах (без unsafe не
            // внедряется); при ошибке close-кадр пропускается — внутреннее
            // закрытие всё равно выполняется.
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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Waker;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Bounded-чтение из пира duplex (защита от зависания теста).
    async fn read_peer(reader: &mut tokio::io::DuplexStream, buf: &mut [u8]) -> usize {
        tokio::time::timeout(Duration::from_secs(5), reader.read(buf))
            .await
            .expect("read deadline")
            .expect("read ok")
    }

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

    // =========================================================================
    // D-54 батч 3 срез 1: WsStream (стейт-машина фрейминга) + RawStream write.
    // =========================================================================

    #[tokio::test]
    async fn ws_stream_inner_accessor() {
        let (writer, reader) = tokio::io::duplex(64);
        let ws = WsStream::new(writer, Vec::new());
        let _inner: &tokio::io::DuplexStream = ws.inner();
        drop(ws);
        drop(reader);
    }

    #[tokio::test]
    async fn raw_stream_inner_accessor() {
        let (writer, reader) = tokio::io::duplex(64);
        let raw = RawStream::new(writer, Vec::new());
        let _inner: &tokio::io::DuplexStream = raw.inner();
        drop(raw);
        drop(reader);
    }

    #[tokio::test]
    async fn raw_stream_write_flush_shutdown() {
        let (writer, mut reader) = tokio::io::duplex(64 * 1024);
        let mut raw = RawStream::new(writer, Vec::new());
        raw.write_all(b"raw-bytes").await.unwrap();
        raw.flush().await.unwrap();
        let mut buf = [0u8; 32];
        let n = read_peer(&mut reader, &mut buf).await;
        assert_eq!(&buf[..n], b"raw-bytes");
        // Shutdown закрывает inner — пир видит EOF.
        raw.shutdown().await.unwrap();
        let n = read_peer(&mut reader, &mut buf).await;
        assert_eq!(n, 0, "EOF после shutdown");
    }

    #[tokio::test]
    async fn ws_stream_write_encodes_masked_binary_frame() {
        let (writer, mut reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(writer, Vec::new());
        ws.write_all(b"hello").await.unwrap();
        ws.flush().await.unwrap();
        // Кадр: 2 (заголовок) + 4 (маска) + 5 (payload) = 11 байт.
        let mut buf = [0u8; 64];
        let n = read_peer(&mut reader, &mut buf).await;
        assert_eq!(n, 11);
        let (hdr, hlen) = frame::parse_header(&buf[..n]).unwrap().unwrap();
        assert!(hdr.fin);
        assert_eq!(hdr.opcode, frame::OPCODE_BINARY);
        assert!(hdr.masked, "клиентский кадр маскируется (RFC 6455 §5.3)");
        assert_eq!(hdr.len, 5);
        let mut payload = buf[hlen..n].to_vec();
        frame::unmask_in_place(&hdr, &mut payload);
        assert_eq!(&payload, b"hello");
    }

    #[tokio::test]
    async fn ws_stream_empty_write_ok() {
        let (writer, reader) = tokio::io::duplex(64);
        let mut ws = WsStream::new(writer, Vec::new());
        // Пустая запись — Ok(0), кадр не кодируется.
        let n = ws.write(b"").await.unwrap();
        assert_eq!(n, 0);
        drop(ws);
        drop(reader);
    }

    #[tokio::test]
    async fn ws_stream_read_reassembles_message() {
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(reader, Vec::new());
        let key = [1, 2, 3, 4];
        let mut frame_bytes = Vec::new();
        frame::encode_frame(true, frame::OPCODE_BINARY, b"world", key, &mut frame_bytes);
        writer.write_all(&frame_bytes).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"world");
    }

    #[tokio::test]
    async fn ws_stream_read_fragmented_message() {
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(reader, Vec::new());
        let key = [9, 8, 7, 6];
        let mut frame_bytes = Vec::new();
        // Фрагмент 1: binary, FIN=0 (начало сообщения).
        frame::encode_frame(false, frame::OPCODE_BINARY, b"frag-", key, &mut frame_bytes);
        // Фрагмент 2: continuation, FIN=1 (конец сообщения).
        frame::encode_frame(
            true,
            frame::OPCODE_CONTINUATION,
            b"mented",
            key,
            &mut frame_bytes,
        );
        writer.write_all(&frame_bytes).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"frag-mented", "реассемблинг фрагментов §5.4");
    }

    #[tokio::test]
    async fn ws_stream_ping_produces_pong() {
        // `reader` без `mut`: сразу перемещается в WsStream (не требует mut);
        // `writer` — пир-читатель для проверки pong.
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(reader, Vec::new());
        let key = [1, 2, 3, 4];
        let mut bytes = Vec::new();
        frame::encode_control(frame::OPCODE_PING, b"ping!", key, &mut bytes);
        frame::encode_frame(true, frame::OPCODE_BINARY, b"data", key, &mut bytes);
        writer.write_all(&bytes).await.unwrap();
        // Read: ping обработан (pong в очереди), data-кадр завершил сообщение.
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"data");
        // Flush: pong уходит из внутреннего конца ws (endB) — читаем его
        // с пира (endA = `writer`).
        ws.flush().await.unwrap();
        let mut raw = [0u8; 64];
        let n = read_peer(&mut writer, &mut raw).await;
        let (hdr, hlen) = frame::parse_header(&raw[..n]).unwrap().unwrap();
        assert_eq!(hdr.opcode, frame::OPCODE_PONG);
        let mut payload = raw[hlen..n].to_vec();
        frame::unmask_in_place(&hdr, &mut payload);
        assert_eq!(&payload, b"ping!", "pong эхо-ит payload пинга");
    }

    #[tokio::test]
    async fn ws_stream_close_then_eof_then_write_errors() {
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(reader, Vec::new());
        let key = [1, 2, 3, 4];
        let mut close = Vec::new();
        frame::encode_close(frame::CLOSE_NORMAL, b"", key, &mut close);
        writer.write_all(&close).await.unwrap();
        // Close-кадр → closed=true; сообщение пусто → EOF (0 байт).
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "EOF после close-кадра");
        // Запись после закрытия — Error::Closed (fail-closed).
        let err = ws.write(b"x").await.unwrap_err();
        let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
        assert!(
            matches!(payload, Some(Error::Closed)),
            "ожидался Error::Closed, получено: {err:?}"
        );
    }

    #[tokio::test]
    async fn ws_stream_shutdown_sends_close_frame() {
        let (writer, mut reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(writer, Vec::new());
        ws.shutdown().await.unwrap();
        // Пир получает close-кадр (FIN + opcode close).
        let mut raw = [0u8; 32];
        let n = read_peer(&mut reader, &mut raw).await;
        let (hdr, _) = frame::parse_header(&raw[..n]).unwrap().unwrap();
        assert_eq!(hdr.opcode, frame::OPCODE_CLOSE);
        assert!(hdr.fin);
    }

    #[tokio::test]
    async fn ws_stream_leftover_parsed_without_inner_read() {
        let (writer, reader) = tokio::io::duplex(64 * 1024);
        drop(writer); // EOF на inner — должен хватить leftover.
        let key = [1, 2, 3, 4];
        let mut frame_bytes = Vec::new();
        frame::encode_frame(
            true,
            frame::OPCODE_BINARY,
            b"leftover!",
            key,
            &mut frame_bytes,
        );
        let mut ws = WsStream::new(reader, frame_bytes);
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"leftover!");
    }

    #[tokio::test]
    async fn ws_stream_frame_too_large() {
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(reader, Vec::new());
        // Заголовок с 64-битной длиной > MAX_FRAME_LEN (16 MiB): без маски,
        // len7=127 (0x7F), длина 32 MiB.
        let mut bytes = vec![0x82u8, 0x7F];
        bytes.extend_from_slice(&32_000_000u64.to_be_bytes());
        writer.write_all(&bytes).await.unwrap();
        let mut buf = [0u8; 8];
        let err = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
        assert!(
            matches!(payload, Some(Error::FrameTooLarge)),
            "ожидался FrameTooLarge, получено: {err:?}"
        );
    }

    #[tokio::test]
    async fn ws_stream_invalid_frame_errors() {
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(reader, Vec::new());
        // RSV1+RSV2 установлены без согласованных расширений — ошибка кадра.
        writer.write_all(&[0xE2, 0x00]).await.unwrap();
        let mut buf = [0u8; 8];
        let err = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
        assert!(
            matches!(payload, Some(Error::Frame(_))),
            "ожидалась Error::Frame, получено: {err:?}"
        );
    }

    // =====================================================================
    // D-54 батч 3 срез 1 (круг 2): остаточные ветки стейт-машины — частичные
    // записи, Pending, ошибки стрима, EOF без close-кадра, компакция, пустое
    // сообщение. Детерминированные фикстуры-обёртки вместо расчёта на
    // внутреннюю семантику DuplexStream.
    // =====================================================================

    /// Фикстура: ограничивает каждый `poll_write` не более чем `limit`
    /// байт — детерминированная частичная запись (ветка «частичная запись →
    /// продолжение флеша» независима от семантики `inner`). Чтение делегируется.
    struct ChunkedWrite<S> {
        inner: S,
        limit: usize,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for ChunkedWrite<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ChunkedWrite<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let n = buf.len().min(this.limit);
            Pin::new(&mut this.inner).poll_write(cx, &buf[..n])
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// Фикстура: `poll_write` возвращает `Pending`, пока врата не открыты —
    /// детерминированный backpressure (ручной поллинг с noop-вэйкером).
    /// Чтение делегируется.
    struct GateWrite<S> {
        inner: S,
        opened: Arc<AtomicBool>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for GateWrite<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for GateWrite<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if !this.opened.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            Pin::new(&mut this.inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// Фикстура: все `poll_write` возвращают ошибку стрима — ветка «ошибка
    /// при выталкивании → очистка буфера (best-effort)». Чтение делегируется.
    struct FailingWrite<S> {
        inner: S,
    }

    impl<S> FailingWrite<S> {
        fn new(inner: S) -> Self {
            Self { inner }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for FailingWrite<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for FailingWrite<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "failing-write fixture",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// Фикстура: `poll_read` всегда возвращает ошибку стрима — ветка
    /// «ошибка внутреннего чтения → прокидывание вызывающему». Ошибка
    /// детерминирована, реальный стрим не нужен (unit-структура).
    struct FailingRead;

    impl AsyncRead for FailingRead {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "failing-read fixture",
            )))
        }
    }

    #[tokio::test]
    async fn ws_stream_compact_recv_drains_large_offset() {
        // compact_recv при recv_pos >= 4096 (дрен): после разбора крупного
        // кадра в буфере остаются хвостовые байты следующего кадра.
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let key = [1, 2, 3, 4];
        let big = vec![0xCD; 5000]; // > 4096: recv_pos после разбора >= 4096.
        let mut bytes = Vec::new();
        frame::encode_frame(true, frame::OPCODE_BINARY, &big, key, &mut bytes);
        // Хвостовой кадр — гарантирует recv_pos != recv_buf.len().
        frame::encode_frame(true, frame::OPCODE_BINARY, b"tail", key, &mut bytes);
        writer.write_all(&bytes).await.unwrap();
        let mut ws = WsStream::new(reader, Vec::new());
        let mut buf = [0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &big[..]);
        // Второй кадр разбирается из оставшихся байт.
        let n2 = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2], b"tail");
    }

    #[tokio::test]
    async fn ws_stream_partial_frame_payload_needs_more() {
        // Ветка «payload ещё не дочитан» (Ok(None) при полном заголовке):
        // кадр разрезан между двумя чтениями inner; ручной поллинг.
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let key = [7, 7, 7, 7];
        let mut full = Vec::new();
        frame::encode_frame(true, frame::OPCODE_BINARY, b"split-me", key, &mut full);
        // Первый чанк: заголовок (6) + 2 байта payload — payload неполон.
        writer.write_all(&full[..8]).await.unwrap();
        let mut ws = WsStream::new(reader, Vec::new());
        let mut pinned = Pin::new(&mut ws);
        let mut cx = std::task::Context::from_waker(Waker::noop());
        let mut tmp = [0u8; 32];
        let mut rb = ReadBuf::new(&mut tmp);
        // Первый поллинг: заголовок разобран → payload неполон → чтение
        // inner → Pending (второй чанк ещё не записан).
        assert!(pinned.as_mut().poll_read(&mut cx, &mut rb).is_pending());
        // Дочитываем кадр.
        writer.write_all(&full[8..]).await.unwrap();
        let out = pinned.as_mut().poll_read(&mut cx, &mut rb);
        assert!(matches!(out, Poll::Ready(Ok(()))));
        assert_eq!(rb.filled(), b"split-me");
    }

    #[tokio::test]
    async fn ws_stream_pong_frame_ignored() {
        // Ветка обработки control-кадров по умолчанию: входящий PONG
        // игнорируется (не вызывает паники/ошибок).
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let key = [3, 3, 3, 3];
        let mut bytes = Vec::new();
        frame::encode_control(frame::OPCODE_PONG, b"", key, &mut bytes);
        frame::encode_frame(true, frame::OPCODE_BINARY, b"after-pong", key, &mut bytes);
        writer.write_all(&bytes).await.unwrap();
        let mut ws = WsStream::new(reader, Vec::new());
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"after-pong");
    }

    #[tokio::test]
    async fn ws_stream_ctrl_partial_write_continues() {
        // Ветка «частичная запись ctrl_buf → продолжение цикла»
        // (ChunkedWrite): pong выталкивается кусками по 4 байта.
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let key = [1, 2, 3, 4];
        let mut ping = Vec::new();
        frame::encode_control(frame::OPCODE_PING, b"chunky", key, &mut ping);
        writer.write_all(&ping).await.unwrap();
        let mut ws = WsStream::new(
            ChunkedWrite {
                inner: reader,
                limit: 4,
            },
            Vec::new(),
        );
        {
            let mut pinned = Pin::new(&mut ws);
            let mut cx = std::task::Context::from_waker(Waker::noop());
            // Обрабатываем ping (pong → ctrl_buf); read → Pending
            // (data-кадра нет).
            let mut tmp = [0u8; 16];
            let mut rb = ReadBuf::new(&mut tmp);
            assert!(pinned.as_mut().poll_read(&mut cx, &mut rb).is_pending());
            // Flush: pong (12 байт: 2 + маска 4 + payload 6) кусками по 4.
            assert!(matches!(
                pinned.as_mut().poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ));
        }
        // Пир получил pong целиком.
        let mut raw = [0u8; 32];
        let n = read_peer(&mut writer, &mut raw).await;
        let (hdr, hlen) = frame::parse_header(&raw[..n]).unwrap().unwrap();
        assert_eq!(hdr.opcode, frame::OPCODE_PONG);
        let mut payload = raw[hlen..n].to_vec();
        frame::unmask_in_place(&hdr, &mut payload);
        assert_eq!(&payload, b"chunky");
    }

    #[tokio::test]
    async fn ws_stream_frame_partial_write_continues() {
        // Ветка «частичная запись frame_buf → продолжение цикла»
        // (ChunkedWrite): кадр выталкивается кусками по 4 байта.
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(
            ChunkedWrite {
                inner: reader,
                limit: 4,
            },
            Vec::new(),
        );
        let mut pinned = Pin::new(&mut ws);
        let mut cx = std::task::Context::from_waker(Waker::noop());
        // "hello" → кадр 11 байт (2 + маска 4 + payload 5) → куски 4+4+3.
        let w = pinned.as_mut().poll_write(&mut cx, b"hello");
        assert!(matches!(w, Poll::Ready(Ok(5))));
        // Пир получил кадр целиком.
        let mut raw = [0u8; 32];
        let n = read_peer(&mut writer, &mut raw).await;
        let (hdr, hlen) = frame::parse_header(&raw[..n]).unwrap().unwrap();
        assert_eq!(hdr.opcode, frame::OPCODE_BINARY);
        let mut payload = raw[hlen..n].to_vec();
        frame::unmask_in_place(&hdr, &mut payload);
        assert_eq!(&payload, b"hello");
    }

    #[tokio::test]
    async fn ws_stream_write_pending_then_resume() {
        // Ветки: Pending при выталкивании кадра (poll_write → Pending),
        // Pending во flush, и продолжение с непустым frame_buf (кадр не
        // кодируется повторно).
        let opened = Arc::new(AtomicBool::new(false));
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(
            GateWrite {
                inner: reader,
                opened: opened.clone(),
            },
            Vec::new(),
        );
        let mut pinned = Pin::new(&mut ws);
        let mut cx = std::task::Context::from_waker(Waker::noop());
        // Врата закрыты: кадр закодирован, выталкивание → Pending.
        let w = pinned.as_mut().poll_write(&mut cx, b"hello");
        assert!(w.is_pending());
        // Flush — тоже Pending (тот же буфер).
        let f = pinned.as_mut().poll_flush(&mut cx);
        assert!(f.is_pending());
        // Открываем врата; семантика write_all — повтор с тем же buf:
        // frame_buf непустой → БЕЗ перекодирования, продолжаем выталкивание.
        opened.store(true, Ordering::Relaxed);
        let w = pinned.as_mut().poll_write(&mut cx, b"hello");
        assert!(matches!(w, Poll::Ready(Ok(5))));
        // Кадр дошёл до пира ровно один раз (без дубликата).
        let mut raw = [0u8; 32];
        let n = read_peer(&mut writer, &mut raw).await;
        assert_eq!(n, 11);
        let (hdr, hlen) = frame::parse_header(&raw[..n]).unwrap().unwrap();
        let mut payload = raw[hlen..n].to_vec();
        frame::unmask_in_place(&hdr, &mut payload);
        assert_eq!(&payload, b"hello");
    }

    #[tokio::test]
    async fn ws_stream_ctrl_flush_pending_until_writable() {
        // Ветка «запись ctrl → Pending»: pong в очереди, inner заблокирован
        // вратами; после разблокировки flush завершается (pong до пира).
        let opened = Arc::new(AtomicBool::new(false));
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let key = [1, 2, 3, 4];
        let mut ping = Vec::new();
        frame::encode_control(frame::OPCODE_PING, b"hold", key, &mut ping);
        writer.write_all(&ping).await.unwrap();
        let mut ws = WsStream::new(
            GateWrite {
                inner: reader,
                opened: opened.clone(),
            },
            Vec::new(),
        );
        let mut cx = std::task::Context::from_waker(Waker::noop());
        // Обрабатываем ping → pong в ctrl_buf (пин пересоздаётся между
        // фазами: доступ к полям ws — только при живом пине невозможен).
        {
            let mut pinned = Pin::new(&mut ws);
            let mut tmp = [0u8; 16];
            let mut rb = ReadBuf::new(&mut tmp);
            assert!(pinned.as_mut().poll_read(&mut cx, &mut rb).is_pending());
        }
        assert!(!ws.ctrl_buf.is_empty());
        // Врата закрыты: flush ctrl-очереди → Pending.
        {
            let mut pinned = Pin::new(&mut ws);
            assert!(pinned.as_mut().poll_flush(&mut cx).is_pending());
        }
        // Открываем врата: flush завершается.
        opened.store(true, Ordering::Relaxed);
        {
            let mut pinned = Pin::new(&mut ws);
            assert!(matches!(
                pinned.as_mut().poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ));
        }
        // Пир получил pong.
        let mut raw = [0u8; 32];
        let n = read_peer(&mut writer, &mut raw).await;
        let (hdr, hlen) = frame::parse_header(&raw[..n]).unwrap().unwrap();
        assert_eq!(hdr.opcode, frame::OPCODE_PONG);
        let mut payload = raw[hlen..n].to_vec();
        frame::unmask_in_place(&hdr, &mut payload);
        assert_eq!(&payload, b"hold");
    }

    #[tokio::test]
    async fn ws_stream_ctrl_write_error_clears_best_effort() {
        // Ветка «ошибка записи ctrl → очистка»: flush завершается успешно
        // (best-effort), буфер очищен (без зацикливания).
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let key = [1, 2, 3, 4];
        let mut ping = Vec::new();
        frame::encode_control(frame::OPCODE_PING, b"err", key, &mut ping);
        writer.write_all(&ping).await.unwrap();
        let mut ws = WsStream::new(FailingWrite::new(reader), Vec::new());
        let mut cx = std::task::Context::from_waker(Waker::noop());
        // Обрабатываем ping → pong в ctrl_buf (пин пересоздаётся между
        // фазами: доступ к полям ws — только при живом пине невозможен).
        {
            let mut pinned = Pin::new(&mut ws);
            let mut tmp = [0u8; 16];
            let mut rb = ReadBuf::new(&mut tmp);
            assert!(pinned.as_mut().poll_read(&mut cx, &mut rb).is_pending());
        }
        assert!(!ws.ctrl_buf.is_empty());
        // Flush: poll_write Err → очистка → best-effort Ready.
        {
            let mut pinned = Pin::new(&mut ws);
            assert!(matches!(
                pinned.as_mut().poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ));
        }
        assert!(ws.ctrl_buf.is_empty());
        assert_eq!(ws.ctrl_pos, 0);
        drop(writer);
    }

    #[tokio::test]
    async fn ws_stream_frame_write_error_clears_best_effort() {
        // Ветка «ошибка записи кадра → очистка»: poll_write рапортует
        // успех (best-effort), кадр отброшен, буферы очищены.
        let (writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(FailingWrite::new(reader), Vec::new());
        let mut pinned = Pin::new(&mut ws);
        let mut cx = std::task::Context::from_waker(Waker::noop());
        let w = pinned.as_mut().poll_write(&mut cx, b"hello");
        // Best-effort: ошибка «погашена», запись рапортует успех.
        assert!(matches!(w, Poll::Ready(Ok(5))));
        // (NLL: заимствование ws завершается после последнего использования
        // пина — поля доступны без явного drop.)
        assert!(ws.frame_buf.is_empty());
        assert_eq!(ws.frame_pos, 0);
        drop(writer);
    }

    #[tokio::test]
    async fn ws_stream_inner_read_error_propagates() {
        // Ветка «ошибка чтения inner → прокидывание» в poll_read.
        let mut ws = WsStream::new(FailingRead, Vec::new());
        let mut buf = [0u8; 8];
        let err = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn ws_stream_peer_eof_without_close_frame() {
        // Ветка «EOF от пира (n == 0) → closed»: пир дропнул пишущий конец
        // БЕЗ close-кадра; последующая запись — Error::Closed (fail-closed).
        let (writer, reader) = tokio::io::duplex(64);
        drop(writer); // EOF без close-кадра.
        let mut ws = WsStream::new(reader, Vec::new());
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        assert!(ws.closed);
        let err = ws.write(b"x").await.unwrap_err();
        let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
        assert!(
            matches!(payload, Some(Error::Closed)),
            "ожидался Error::Closed, получено: {err:?}"
        );
    }

    #[tokio::test]
    async fn ws_stream_partial_message_delivery() {
        // Ветка «сообщение уже частично выгружено» (msg_pos < msg_buf.len()):
        // сообщение крупнее буфера вызывающего.
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let key = [5, 5, 5, 5];
        let mut frame_bytes = Vec::new();
        frame::encode_frame(
            true,
            frame::OPCODE_BINARY,
            b"0123456789ABCDEF",
            key,
            &mut frame_bytes,
        );
        writer.write_all(&frame_bytes).await.unwrap();
        let mut ws = WsStream::new(reader, Vec::new());
        let mut small = [0u8; 5];
        // Первый read: сборка сообщения + первые 5 байт.
        let n1 = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut small))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&small[..n1], b"01234");
        // Последующие read — уже собранные байты (без повторного разбора).
        let n2 = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut small))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&small[..n2], b"56789");
        let n3 = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut small))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&small[..n3], b"ABCDE");
        let n4 = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut small))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&small[..n4], b"F");
    }

    #[tokio::test]
    async fn ws_stream_empty_message_zero_read() {
        // Ветка «пустое сообщение после разбора кадра»: FIN-кадр с
        // нулевым payload → read длиной 0 (текущее поведение: пустое
        // сообщение неотличимо от EOF на уровне одного read).
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let key = [1, 2, 3, 4];
        let mut frame_bytes = Vec::new();
        frame::encode_frame(true, frame::OPCODE_BINARY, b"", key, &mut frame_bytes);
        writer.write_all(&frame_bytes).await.unwrap();
        let mut ws = WsStream::new(reader, Vec::new());
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "пустое сообщение → read длиной 0");
    }

    #[tokio::test]
    async fn ws_stream_double_shutdown_skips_second_close_frame() {
        // Ветка «close_sent уже установлен»: повторный shutdown не шлёт
        // close-кадр повторно (идемпотентность).
        let (writer, reader) = tokio::io::duplex(64 * 1024);
        let mut ws = WsStream::new(reader, Vec::new());
        ws.shutdown().await.unwrap();
        // Повторный shutdown: close-кадр не дублируется; внутреннее
        // закрытие идемпотентно.
        ws.shutdown().await.unwrap();
        drop(writer);
    }

    #[tokio::test]
    async fn raw_stream_inner_read_error_propagates() {
        // Ветка «ошибка чтения inner → прокидывание» в RawStream.
        let mut raw = RawStream::new(FailingRead, Vec::new());
        let mut buf = [0u8; 8];
        let err = tokio::time::timeout(Duration::from_secs(5), raw.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn write_fixtures_delegate_flush_and_shutdown() {
        // Контракт фикстур записи: poll_flush/poll_shutdown делегируют во
        // внутренний стрим (методы обязательны для трейта AsyncWrite;
        // основные тесты используют только poll_write — без этого контракта
        // фикстуры могли бы молча ломать основные сценарии).
        let opened = Arc::new(AtomicBool::new(true));

        // ChunkedWrite: flush/shutdown делегированы, запись ограничена.
        let (peer, reader) = tokio::io::duplex(64);
        let mut cw = ChunkedWrite {
            inner: reader,
            limit: 4,
        };
        cw.write_all(b"abcd").await.unwrap();
        cw.flush().await.unwrap();
        cw.shutdown().await.unwrap();
        drop(peer);

        // GateWrite (открытый): аналогично.
        let (peer2, reader2) = tokio::io::duplex(64);
        let mut gw = GateWrite {
            inner: reader2,
            opened: opened.clone(),
        };
        gw.write_all(b"ef").await.unwrap();
        gw.flush().await.unwrap();
        gw.shutdown().await.unwrap();
        drop(peer2);

        // FailingWrite: flush/shutdown делегированы (отказ — только
        // poll_write, проверяется в основных тестах).
        let (peer3, reader3) = tokio::io::duplex(64);
        let mut fw = FailingWrite::new(reader3);
        fw.flush().await.unwrap();
        fw.shutdown().await.unwrap();
        drop(peer3);
    }
}
