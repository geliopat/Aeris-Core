//! [`V2Stream`] — app-data фрейминг-стрим после рукопожатия v2.
//!
//! Паритет mihomo `shadowConn` + `clientConn` (v2.go @ `af0c8cd6`:
//! 81-180):
//!
//! * **Запись**: ПЕРВАЯ запись = 8-байтный HMAC-префикс (сумма всего
//!   прочитанного за рукопожатие — [`crate::HashTee::into_parts`]) ‖
//!   payload, чанкится ВМЕСТЕ (паритет `clientConn.Write`:
//!   `prefixed = Sum ‖ p` → `shadowConn.Write(prefixed)`); далее —
//!   чистые записи. Каждая запись — TLS-заголовок 5 байт
//!   (тип 23, версия 3.3, BE16-длина) + payload; чанки ≤ 16384
//!   (`maxTLSPlaintext`); ПУСТАЯ запись — zero-длина запись
//!   (`writeRecord(nil)`, паритет `shadowConn.Write` ветка
//!   `total == 0`).
//! * **Чтение**: заголовок записи (частичный заголовок сохраняется
//!   между poll-вызовами — паритет `readHeaderOffset`); тип ≠ 23 →
//!   ошибка (паритет `unexpected TLS record type`); payload читается
//!   ОДНИМ вызовом, ограниченным длиной записи (`readLength =
//!   min(len(p), length)` — паритет); остаток записи — `readRemaining`
//!   (следующий вызов продолжает без заголовка).
//! * Zero-длина запись при чтении — ПРОПУСК (Go возвращает `(0, nil)`;
//!   у асинхронного вызывающего нет такого сигнала без фальшивого EOF
//!   — пропуск сохраняет поток данных; модуль-док lib.rs).

use std::{
    borrow::Cow,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Размер TLS-заголовка записи (паритет `tlsHeaderSize`).
const TLS_HEADER_SIZE: usize = 5;
/// Максимум plaintext-байт на запись (паритет `maxTLSPlaintext`).
const MAX_TLS_PLAINTEXT: usize = 16384;
/// Тип записи: application_data (паритет `applicationData`).
const RECORD_APP_DATA: u8 = 23;
/// Версия записи 3.3 (паритет `writeRecord`: header[1]=3, header[2]=3).
const RECORD_VERSION_MAJOR: u8 = 3;
const RECORD_VERSION_MINOR: u8 = 3;

/// App-data фрейминг-стрим v2 поверх «сырого» стрима (после
/// камуфляжного рукопожатия TLS-сессия НЕ используется: данные
/// идут открытым текстом в псевдо-TLS записях — паритет оркл).
///
/// [`AsyncRead`] + [`AsyncWrite`]; авто-`Unpin` при `Unpin` внутреннего
/// стрима (все поля Unpin).
pub struct V2Stream<S> {
    inner: S,
    /// 8-байтный HMAC-префикс ПЕРВОЙ записи (паритет
    /// `clientConn.hashConn`: `Some` до первой записи, затем `None`).
    first_write: Option<[u8; 8]>,

    // --- чтение (паритет shadowConn) ---
    /// Остаток текущей записи (паритет `readRemaining`).
    read_remaining: usize,
    /// Неполный заголовок между poll-вызовами (паритет
    /// `readHeader` + `readHeaderOffset`).
    read_header: [u8; TLS_HEADER_SIZE],
    read_header_offset: usize,
    /// AUD-T3A-03: длина payload СОБРАННОЙ записи между poll-
    /// вызовами. Если чтение тела вернуло `Pending`, заголовок уже
    /// собран и сброшен — следующий poll обязан продолжить ЧТЕНИЕ
    /// ТЕЛА (иначе тело будет истолковано как новый заголовок →
    /// `InvalidData`). `0` — записи не собрано (собирается заголовок)
    /// либо тело полностью прочитано.
    record_length: usize,
    /// Scratch для ограниченного чтения (запись меньше буфера
    /// вызывающего: паритет `p = p[:readRemaining]`-слайса).
    read_scratch: Vec<u8>,

    // --- запись (асинхронная адаптация shadowConn.Write) ---
    /// Отфреймингованные, но не довытолкнутые байты wire-потока.
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<S> V2Stream<S> {
    /// Новый стрим: внутренний стрим + префикс первой записи
    /// (паритет [`crate::HashTee::into_parts`] → `clientConn`).
    pub fn new(inner: S, first_write_prefix: [u8; 8]) -> Self {
        Self {
            inner,
            first_write: Some(first_write_prefix),
            read_remaining: 0,
            read_header: [0; TLS_HEADER_SIZE],
            read_header_offset: 0,
            record_length: 0,
            read_scratch: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    /// Довытолкнуть `out_buf` во внутренний стрим (паритет: Go
    /// `WriteTo` пишет записьЦЕЛИКОМ; асинхронно — бэкпрешин через
    /// `Pending`, порядок wire сохранён).
    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Прочитать ≤ `take` байт внутреннего стрима в буфер вызывающего
    /// (паритет одиночного `Conn.Read`, ограниченного записью).
    /// `take < remaining` вызывающего — ограниченное чтение через
    /// scratch (иначе следующий заголовок записи утечёт в payload).
    fn fill_from_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        take: usize,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin,
    {
        if take == buf.remaining() {
            // Прямо: вместимость не превышает запись.
            let before = buf.filled().len();
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.filled().len() - before)),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        } else {
            // Ограниченно: запись меньше буфера вызывающего.
            debug_assert!(take < buf.remaining());
            if self.read_scratch.len() < take {
                self.read_scratch.resize(take, 0);
            }
            let n = {
                let mut tmp = ReadBuf::new(&mut self.read_scratch[..take]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut tmp) {
                    Poll::Ready(Ok(())) => tmp.filled().len(),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            };
            buf.put_slice(&self.read_scratch[..n]);
            Poll::Ready(Ok(n))
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for V2Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let consumed = buf.len();
        let mut framed = false;
        loop {
            // 1. Дренаж outstanding-байтов (бэкпрешин: новый вход
            //    фреймингуется только при пустом out_buf).
            match this.drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            if framed {
                return Poll::Ready(Ok(consumed));
            }
            // 2. Фрейминг входа этого вызова. Первый вызов: префикс
            //    ‖ buf чанкится ВМЕСТЕ (паритет clientConn.Write).
            let payload: Cow<'_, [u8]> = match this.first_write.take() {
                Some(prefix) => {
                    let mut v = Vec::with_capacity(8 + buf.len());
                    v.extend_from_slice(&prefix);
                    v.extend_from_slice(buf);
                    Cow::Owned(v)
                }
                None => Cow::Borrowed(buf),
            };
            // 3. Чанкинг (паритет shadowConn.Write): пусто — одна
            //    zero-длина запись (`writeRecord(nil)`); иначе чанки
            //    ≤ MAX_TLS_PLAINTEXT с 5-байтовым заголовком.
            if payload.is_empty() {
                this.out_buf.extend_from_slice(&[
                    RECORD_APP_DATA,
                    RECORD_VERSION_MAJOR,
                    RECORD_VERSION_MINOR,
                    0,
                    0,
                ]);
            } else {
                let records = payload.len().div_ceil(MAX_TLS_PLAINTEXT);
                this.out_buf
                    .reserve(records * TLS_HEADER_SIZE + payload.len());
                for chunk in payload.chunks(MAX_TLS_PLAINTEXT) {
                    let len = u16::try_from(chunk.len())
                        .expect("чанк ≤ 16384 < 65536 (MAX_TLS_PLAINTEXT)");
                    this.out_buf.extend_from_slice(&[
                        RECORD_APP_DATA,
                        RECORD_VERSION_MAJOR,
                        RECORD_VERSION_MINOR,
                        (len >> 8) as u8,
                        (len & 0xff) as u8,
                    ]);
                    this.out_buf.extend_from_slice(chunk);
                }
            }
            framed = true;
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Дренаж остатка (паритет: Go Write синхронен — завершён до
        // возврата), затем flush внутреннего стрима.
        match this.drain_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Best-effort выталкивание остатка (прецедент WsStream/SsStream).
        let _ = this.drain_out(cx);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for V2Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            // Нарушение контракта вызывающего (пустой ReadBuf) —
            // no-op, НЕ EOF-сигнал.
            return Poll::Ready(Ok(()));
        }
        // 1. Остаток текущей записи (паритет shadowConn.Read ветка
        //    readRemaining: p = p[:readRemaining]; один Read).
        if this.read_remaining > 0 {
            let take = buf.remaining().min(this.read_remaining);
            return match this.fill_from_inner(cx, buf, take) {
                Poll::Ready(Ok(n)) => {
                    this.read_remaining -= n;
                    if this.read_remaining == 0 {
                        // AUD-T3A-03: остаток дочитан — запись
                        // завершена (иначе следующий poll пропустил бы
                        // заголовок следующей записи).
                        this.record_length = 0;
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            };
        }
        // 2. Заголовок записи (паритет io.ReadFull(header): частичный
        //    заголовок сохраняется между poll-вызовами).
        // AUD-T3A-03: `record_length > 0` — заголовок УЖЕ собран,
        // предыдущий poll завис на чтении тела (`Pending`): входим
        // прямо в чтение тела, НЕ пересобирая заголовок из байт
        // payload (иначе тело истолковывается как новый заголовок →
        // ложный `InvalidData`).
        if this.record_length == 0 {
            'assemble: loop {
                while this.read_header_offset < TLS_HEADER_SIZE {
                    let n = {
                        let mut tmp =
                            ReadBuf::new(&mut this.read_header[this.read_header_offset..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                            Poll::Ready(Ok(())) => tmp.filled().len(),
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    };
                    if n == 0 {
                        // EOF: частичный заголовок → UnexpectedEof
                        // (паритет io.ReadFull); пустое накопление →
                        // чистый EOF-сигнал (токio-маппинг io.EOF).
                        return Poll::Ready(if this.read_header_offset == 0 {
                            Ok(())
                        } else {
                            Err(unexpected_eof())
                        });
                    }
                    this.read_header_offset += n;
                }
                // Заголовок собран: проверка типа (паритет).
                if this.read_header[0] != RECORD_APP_DATA {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "shadow-tls: unexpected TLS record type: {}",
                            this.read_header[0]
                        ),
                    )));
                }
                let length =
                    u16::from_be_bytes([this.read_header[3], this.read_header[4]]) as usize;
                this.read_header_offset = 0;
                if length == 0 {
                    // Zero-длина запись — пропуск (модуль-док).
                    continue 'assemble;
                }
                this.record_length = length;
                break 'assemble;
            }
        }
        // 3. Payload: ОДИН Read, ограниченный длиной записи
        //    (паритет readLength = min(len(p), length)).
        // AUD-T3A-03: счётчик `record_length` — между poll-вызовами
        // (запись ещё не дочитана); `Pending` сохраняет его —
        // следующий poll продолжает тело. К этой ветке
        // `read_remaining == 0` (иначе сработала ветка остатка выше).
        let length = this.record_length;
        let take = buf.remaining().min(length);
        match this.fill_from_inner(cx, buf, take) {
            Poll::Ready(Ok(n)) => {
                this.read_remaining = length - n;
                if this.read_remaining == 0 {
                    // Запись дочитана — следующий вызов собирает
                    // новый заголовок.
                    this.record_length = 0;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn unexpected_eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "shadow-tls: truncated record header (peer closed mid-header)",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Тестовый префикс первой записи (значение — из юнитов
    /// HashTee; здесь важна структура, не крипто-значение).
    const PREFIX: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33];

    fn header(len: usize) -> [u8; TLS_HEADER_SIZE] {
        let len = u16::try_from(len).expect("тестовые длины < 65536");
        [
            RECORD_APP_DATA,
            RECORD_VERSION_MAJOR,
            RECORD_VERSION_MINOR,
            (len >> 8) as u8,
            (len & 0xff) as u8,
        ]
    }

    // --- запись: фрейминг (паритет wire-лейаута) ---

    /// Первая запись: префикс ‖ payload ОДНОЙ записью (чанк < 16384);
    /// последующие — без префикса; пустая запись — zero-заголовок.
    ///
    /// NOTE (урок A7-2): `write_all(&[])` у токio короткозамыкается —
    /// пустые записи проверяются ОДИНОЧНЫМ `write`.
    #[tokio::test]
    async fn write_framing_layout_and_prefix() {
        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        let mut stream = V2Stream::new(&mut writer, PREFIX);

        // Первая запись: 5 + 8 + 5 = 18 байт wire.
        // Одиночный `write` (НЕ `write_all`): паритет возврата
        // `clientConn.Write` = пользовательские байты.
        let n = stream.write(b"hello").await.expect("write 1");
        assert_eq!(n, 5, "возврат = пользовательские байты");
        let mut got = vec![0u8; 18];
        reader.read_exact(&mut got).await.expect("frame 1");
        let mut expect = header(13).to_vec();
        expect.extend_from_slice(&PREFIX);
        expect.extend_from_slice(b"hello");
        assert_eq!(got, expect, "первая запись = заголовок+префикс+payload");

        // Вторая: без префикса.
        let n = stream.write(b"world").await.expect("write 2");
        assert_eq!(n, 5);
        let mut got = vec![0u8; 10];
        reader.read_exact(&mut got).await.expect("frame 2");
        let mut expect = header(5).to_vec();
        expect.extend_from_slice(b"world");
        assert_eq!(got, expect, "вторая запись — без префикса");

        // Пустая запись: zero-длина запись (паритет writeRecord(nil)).
        let n = stream.write(b"").await.expect("empty write");
        assert_eq!(n, 0);
        let mut got = [0u8; TLS_HEADER_SIZE];
        reader.read_exact(&mut got).await.expect("frame 3");
        assert_eq!(got, header(0), "пустая запись — zero-заголовок");

        // Возврат счётчика: пользовательские байты (паритет
        // `return len(p)` — не байты wire).
        let n = stream.write(b"abc").await.expect("write 4");
        assert_eq!(n, 3);
    }

    /// Пустая ПЕРВАЯ запись: префикс 8 байт payload-ом записи
    /// (паритет clientConn.Write: `prefixed = Sum ‖ p`, p пуста;
    /// hashConn обнуляется — вторая пустая запись уже zero-заголовок).
    #[tokio::test]
    async fn empty_first_write_carries_prefix_only() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        let mut stream = V2Stream::new(&mut writer, PREFIX);
        let n = stream.write(b"").await.expect("empty first write");
        assert_eq!(n, 0);
        let mut got = vec![0u8; 13];
        reader.read_exact(&mut got).await.expect("prefix frame");
        let mut expect = header(8).to_vec();
        expect.extend_from_slice(&PREFIX);
        assert_eq!(got, expect);
        // Вторая пустая — zero-заголовок (префикс израсходован).
        let n = stream.write(b"").await.expect("empty second write");
        assert_eq!(n, 0);
        let mut got = [0u8; TLS_HEADER_SIZE];
        reader.read_exact(&mut got).await.expect("zero frame");
        assert_eq!(got, header(0));
    }

    /// Граница чанка: первая запись = префикс(8) ‖ 16385 → чанки
    /// 16384 (префикс + 16376) и 9 (хвост payload); ровно 16384 —
    /// одна запись без хвостовой пустой (паритет цикла
    /// `for len(p) > 0`).
    #[tokio::test]
    async fn write_chunk_boundary() {
        let (mut writer, mut reader) = tokio::io::duplex(4 * MAX_TLS_PLAINTEXT);
        let mut stream = V2Stream::new(&mut writer, [0u8; 8]);

        // 16385 байт: префикс 8 + 16385 = 16393 → чанки 16384 + 9.
        let payload = vec![0xAAu8; MAX_TLS_PLAINTEXT + 1];
        stream.write_all(&payload).await.expect("big write");
        let mut got = vec![0u8; 5 + 16384];
        reader.read_exact(&mut got).await.expect("chunk 1");
        assert_eq!(&got[..5], &header(16384));
        // Чанк 1 = префикс [0;8] + первые 16376 байт payload (0xAA).
        assert!(got[5..13].iter().all(|&b| b == 0x00), "префикс");
        assert!(got[13..].iter().all(|&b| b == 0xAA));
        // Хвост: 16393 - 16384 = 9 байт (остаток payload).
        let mut tail = vec![0u8; 5 + 9];
        reader.read_exact(&mut tail).await.expect("chunk 2");
        assert_eq!(&tail[..5], &header(9));
        assert!(tail[5..].iter().all(|&b| b == 0xAA));

        // Ровно 16384 (новый стрим, префикс 8 + 16376... нет: 8 +
        // 16384 = 16392 → чанки 16384 + 8): проверяем ГРАНИЦУ payload
        // без префикса — второй записью (префикс израсходован).
        let (mut writer2, mut reader2) = tokio::io::duplex(4 * MAX_TLS_PLAINTEXT);
        let mut stream2 = V2Stream::new(&mut writer2, [0u8; 8]);
        stream2.write_all(b"x").await.expect("consume prefix");
        let mut sink = vec![0u8; 14];
        reader2.read_exact(&mut sink).await.expect("prefix record");
        let exact = vec![0xBBu8; MAX_TLS_PLAINTEXT];
        stream2.write_all(&exact).await.expect("exact write");
        let mut got = vec![0u8; 5 + MAX_TLS_PLAINTEXT];
        reader2.read_exact(&mut got).await.expect("single record");
        assert_eq!(&got[..5], &header(16384));
        // Хвостовой пустой записи НЕТ (паритет цикла): следующий
        // read блокируется → timeout.
        let mut probe = [0u8; 1];
        let polled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            reader2.read(&mut probe),
        )
        .await;
        assert!(
            polled.is_err(),
            "хвостовой пустой записи не ожидается (паритет цикла оркл)"
        );
    }

    // --- чтение: фрейминг ---

    /// Чтение: заголовок срезается, payload выдаётся; остаток записи
    /// продолжает без заголовка (паритет readRemaining); большой
    /// буфер + малая запись → ограниченное чтение (scratch-путь).
    #[tokio::test]
    async fn read_strips_header_and_tracks_remaining() {
        // Пир шлёт: запись(100), запись(6) — «short!» ровно 6 байт.
        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&header(100));
        wire.extend(std::iter::repeat_n(0x11u8, 100));
        wire.extend_from_slice(&header(6));
        wire.extend_from_slice(b"short!");
        let (mut writer, reader) = tokio::io::duplex(512);
        writer.write_all(&wire).await.expect("wire");
        drop(writer); // EOF после данных.

        let mut stream = V2Stream::new(reader, PREFIX);

        // Чтение буфером 30: заголовок срезается, 30 байт payload.
        let mut small = [0u8; 30];
        stream.read_exact(&mut small).await.expect("read 1");
        assert!(small.iter().all(|&b| b == 0x11), "payload без заголовка");

        // Дочитываем остаток записи (70 — LIMITED-путь: 70 < 77) +
        // следующую запись (6).
        let mut rest = vec![0u8; 70 + 6];
        stream.read_exact(&mut rest).await.expect("read 2");
        assert!(rest[..70].iter().all(|&b| b == 0x11));
        assert_eq!(&rest[70..], b"short!");
    }

    /// AUD-T3A-03 регрессия: мок, который после полного заголовка
    /// возвращает `Pending` на ПЕРВОМ чтении тела (честный wake —
    /// задача переспрашивается), затем отдаёт байты тела.
    struct PendingBodyMock {
        wire: Vec<u8>,
        pos: usize,
        /// Заголовок уже отдан полностью.
        header_sent: bool,
        /// `Pending` на теле уже отдан.
        body_pending: bool,
    }

    impl PendingBodyMock {
        fn new(wire: Vec<u8>) -> Self {
            Self {
                wire,
                pos: 0,
                header_sent: false,
                body_pending: false,
            }
        }
    }

    impl AsyncRead for PendingBodyMock {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if !this.header_sent {
                // Заголовок: отдаём до TLS_HEADER_SIZE байт.
                let avail = (this.wire.len() - this.pos).min(TLS_HEADER_SIZE);
                let take = buf.remaining().min(avail);
                buf.put_slice(&this.wire[this.pos..this.pos + take]);
                this.pos += take;
                if this.pos >= TLS_HEADER_SIZE {
                    this.header_sent = true;
                }
                return Poll::Ready(Ok(()));
            }
            // Тело: первый вызов → Pending (с честным wake),
            // следующий — данные.
            if !this.body_pending {
                this.body_pending = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let take = buf.remaining().min(this.wire.len() - this.pos);
            buf.put_slice(&this.wire[this.pos..this.pos + take]);
            this.pos += take;
            Poll::Ready(Ok(()))
        }
    }

    /// AUD-T3A-03: корректный заголовок (длина 5), чтение тела
    /// возвращает `Pending` — следующий poll обязан продолжить
    /// чтение ТЕЛА. ДО фикса заголовок уже сброшен (`offset=0`), а
    /// счётчик записи не сохранялся: тело `ABCDE` трактовалось как
    /// новый заголовок → ложный `InvalidData` (запись #16 в
    /// офлайн-модели аудита).
    #[tokio::test]
    async fn pending_body_read_continues_the_body_not_a_new_header() {
        let mut wire = header(5).to_vec();
        wire.extend_from_slice(b"ABCDE");
        let mut stream = V2Stream::new(PendingBodyMock::new(wire), PREFIX);
        let mut buf = [0u8; 16];
        let n = stream
            .read(&mut buf)
            .await
            .expect("тело продолжается после Pending");
        assert_eq!(n, 5, "длина записи = 5");
        assert_eq!(&buf[..n], b"ABCDE", "байты ТЕЛА, не заголовка");
    }

    /// AUD-T3A-03 (дополнение): `Pending` на теле + последующие
    /// записи — состояние записи переживает `Pending` и НЕ
    /// блокирует следующий заголовок (запись дочитана → заголовок
    /// #2 читается корректно).
    #[tokio::test]
    async fn pending_body_does_not_stick_across_records() {
        // Мок: тело записи #1 — с Pending; затем полная запись #2
        // (заголовок+тело) без задержек.
        struct TwoRecordsMock {
            wire: Vec<u8>,
            pos: usize,
            stage: u8, // 0: заголовок #1, 1: тело #1 (Pending), 2+: данные
        }
        impl AsyncRead for TwoRecordsMock {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                match this.stage {
                    0 => {
                        let avail = (this.wire.len() - this.pos).min(TLS_HEADER_SIZE);
                        let take = buf.remaining().min(avail);
                        buf.put_slice(&this.wire[this.pos..this.pos + take]);
                        this.pos += take;
                        if this.pos >= TLS_HEADER_SIZE {
                            this.stage = 1;
                        }
                        Poll::Ready(Ok(()))
                    }
                    1 => {
                        this.stage = 2;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    _ => {
                        if this.pos >= this.wire.len() {
                            return Poll::Ready(Ok(())); // EOF
                        }
                        let take = buf.remaining().min(this.wire.len() - this.pos);
                        buf.put_slice(&this.wire[this.pos..this.pos + take]);
                        this.pos += take;
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }
        let mut wire = header(2).to_vec();
        wire.extend_from_slice(b"AB");
        wire.extend_from_slice(&header(3));
        wire.extend_from_slice(b"CDF");
        let mut stream = V2Stream::new(
            TwoRecordsMock {
                wire,
                pos: 0,
                stage: 0,
            },
            PREFIX,
        );
        // Запись #1: «AB» (переживает Pending).
        let mut first = [0u8; 8];
        let n = stream.read(&mut first).await.expect("record 1");
        assert_eq!(&first[..n], b"AB", "запись #1 — тело после Pending");
        // Запись #2: «CDF» (новый заголовок читается корректно).
        let mut second = [0u8; 8];
        let n = stream.read(&mut second).await.expect("record 2");
        assert_eq!(&second[..n], b"CDF", "запись #2 — следующий заголовок");
    }

    /// Заголовок не application_data → ошибка с паритет-сообщением.
    #[tokio::test]
    async fn read_rejects_non_app_data_record() {
        let mut wire = vec![22u8, 3, 3, 0, 5]; // handshake-тип.
        wire.extend_from_slice(b"abcde");
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(&wire).await.expect("wire");
        drop(writer);
        let mut stream = V2Stream::new(reader, PREFIX);
        let mut buf = [0u8; 16];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("unexpected TLS record type: 22"),
            "{err}"
        );
    }

    /// Обрыв внутри заголовка → UnexpectedEof; чистый EOF на границе
    /// → 0 заполненных (токio-маппинг; прецедент SsStream).
    #[tokio::test]
    async fn read_eof_semantics() {
        // Частичный заголовок (3 байта) + закрытие.
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(&[23, 3, 3]).await.expect("partial header");
        drop(writer); // EOF внутри заголовка.
        let mut stream = V2Stream::new(reader, PREFIX);
        let mut buf = [0u8; 16];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{err}");

        // Чистый EOF на границе записи.
        let (mut writer2, reader2) = tokio::io::duplex(64);
        let mut wire = header(4).to_vec();
        wire.extend_from_slice(b"abcd");
        writer2.write_all(&wire).await.expect("record");
        drop(writer2);
        let mut stream2 = V2Stream::new(reader2, PREFIX);
        let mut buf2 = [0u8; 4];
        stream2.read_exact(&mut buf2).await.expect("record");
        assert_eq!(&buf2, b"abcd");
        let n = stream2.read(&mut buf2).await.expect("eof");
        assert_eq!(n, 0, "чистый EOF — 0 заполненных");
    }

    /// Zero-длина запись при чтении — пропуск (следующая запись
    /// читается; фальшивого EOF нет).
    #[tokio::test]
    async fn read_skips_zero_length_records() {
        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&header(0));
        wire.extend_from_slice(&header(0));
        wire.extend_from_slice(&header(3));
        wire.extend_from_slice(b"abc");
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(&wire).await.expect("wire");
        drop(writer);
        let mut stream = V2Stream::new(reader, PREFIX);
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf[..3]).await.expect("after skips");
        assert_eq!(&buf[..3], b"abc");
    }

    /// Запись заявляет больше байт, чем пир прислал (усечение):
    /// частичная выдача записи, затем EOF — паритет Go
    /// (`shadowConn.Read` частичный `Read` + `io.EOF` на следующем
    /// вызове; зафиксировано диагностикой 26.12).
    #[tokio::test]
    async fn read_truncated_record_partial_then_eof() {
        let mut wire = header(10).to_vec();
        wire.extend_from_slice(b"abc"); // заявлено 10, прислано 3.
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(&wire).await.expect("wire");
        drop(writer);
        let mut stream = V2Stream::new(reader, PREFIX);
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.expect("partial");
        assert_eq!(n, 3, "частичная запись");
        assert_eq!(&buf[..3], b"abc");
        // Следующий вызов: остаток записи (7) при пустом внутреннем
        // стриме → EOF-сигнал (0 заполненных).
        let n2 = stream.read(&mut buf).await.expect("eof");
        assert_eq!(n2, 0);
    }

    /// Roundtrip через duplex: запись → пир-эхо → чтение (крупный
    /// объём: чанкинг + склейка + оба ограничения заголовка).
    ///
    /// Проводка: ОДИН duplex-дескриптор для эхо-задачи (читает
    /// записи клиента и пишет эхо ТЕМ ЖЕ дескриптором — данные
    /// возвращаются в `client_w`, который читает стрим); два
    /// дескриптора рассогласовали бы стороны (запись в `server_w`
    /// прибыла бы в неиспользуемый `client_r` — дедлок).
    #[tokio::test]
    async fn roundtrip_large_payload() {
        let (client_side, server_side) = tokio::io::duplex(4 * MAX_TLS_PLAINTEXT);
        let mut stream = V2Stream::new(client_side, PREFIX);
        // Пир-эхо: читает записи (заголовок + payload), пишет эхо
        // обратно ТЕМ ЖЕ дескриптором. ПЕРВАЯ запись — с серверной
        // семантики v2: 8-байтный HMAC-префикс ВЫЧИЗАЕТСЯ из её
        // payload (паритет серверной половины оркл: клиент получает
        // чистый payload без префикса).
        let echo = tokio::spawn(async move {
            let mut io = server_side;
            let mut first = true;
            loop {
                let mut hdr = [0u8; 5];
                if io.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                if hdr[0] != RECORD_APP_DATA {
                    break;
                }
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut payload = vec![0u8; len];
                if io.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let mut out_hdr = hdr;
                if first {
                    first = false;
                    if len < 8 {
                        break; // префикс не помещается — эхо невозможно.
                    }
                    let stripped = &payload[8..];
                    let new_len = u16::try_from(stripped.len()).expect("тестовые длины < 65536");
                    out_hdr[3] = (new_len >> 8) as u8;
                    out_hdr[4] = (new_len & 0xff) as u8;
                    if io.write_all(&out_hdr).await.is_err()
                        || io.write_all(stripped).await.is_err()
                    {
                        break;
                    }
                    continue;
                }
                if io.write_all(&out_hdr).await.is_err() || io.write_all(&payload).await.is_err() {
                    break;
                }
            }
        });
        let payload: Vec<u8> = (0u8..=255).cycle().take(40_000).collect();
        stream.write_all(&payload).await.expect("write");
        let mut got = vec![0u8; 40_000];
        stream.read_exact(&mut got).await.expect("read");
        assert_eq!(got, payload, "roundtrip байт-в-байт");
        drop(stream);
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), echo).await;
    }
}
