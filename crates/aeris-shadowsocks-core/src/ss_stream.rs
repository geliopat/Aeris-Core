//! Асинхронная обёртка потока [`SsStream`] — паритет mihomo
//! `shadowaead.Conn` / `shadowstream.Conn` @ `af0c8cd6` (ленивая
//! инициализация направлений, соль/IV на wire, фрейминг).
//!
//! # Паритет Conn-семантики
//!
//! * **Запись**: первый write → [`crate::Rng`] соль/IV →
//!   [`crate::Method::header_size`] байт на wire ПЕРВЫМ → шифрованный
//!   поток (паритет `initWriter`: `rand.Read(salt)` → `Write(salt)` →
//!   `Encrypter(salt)`).
//! * **Чтение**: первый read → соль/IV читается с wire ПЕРВЫМ →
//!   дешифровка (паритет `initReader`: `io.ReadFull(salt)` →
//!   `Decrypter(salt)`).
//! * Направления НЕЗАВИСИМЫ (паритет: `c.r` / `c.w` инициализируются
//!   раздельно).
//! * AEAD-ридер буферизует чанк, если вызывающий буфер меньше чанка
//!   (паритет `Reader.Read` ветка `r.buf`).
//! * EOF-семантика (паритет `io.ReadFull`): чистый EOF на границе
//!   кадра → EOF (0 заполненных); обрыв внутри кадра →
//!   `UnexpectedEof`.
//! * Пустая запись → snell-совместимый zero-чанк (паритет
//!   `Writer.Write` ветка `len(p) == 0`) — INCLUDING инициализацию
//!   направления.
//!
//! # Ошибки
//!
//! [`AsyncRead`] / [`AsyncWrite`] — канал `io::Error`; типизированные
//! [`crate::Error`] маппятся: [`crate::Error::ZeroChunk`] /
//! [`crate::Error::AuthenticationFailed`] → `InvalidData` (сообщение
//! сохранено), [`crate::Error::Io`] — как есть, прочее → `Other`.
//! Типизированный API (`Cipher::pick` и пр.) сохраняет [`crate::Error`].
//!
//! # Паттерн
//!
//! Внутренние буферы + flush-хелпер + poll-циклы — прецедент
//! `aeris_websocket::WsStream` (stream.rs @ воркспейс).

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::aead_stream::{self, AeadBox, LEN_FRAME_SIZE, PAYLOAD_SIZE_MASK, TAG_SIZE};
use crate::hkdf::hkdf_sha1;
use crate::stream_cipher::{Direction, StreamBox};
use crate::{Cipher, Error, Method, Rng};

/// Scratch-чанк чтения внутреннего стрима (макс. AEAD-кадр = 18 +
/// 16383 + 16 = 16417 B; 16 KiB — макс. кадр за 2 poll, приемлемо).
const READ_CHUNK: usize = 16 * 1024;

/// Прогресс poll-операции (внутренний хелпер).
enum Progress<T> {
    Done(T),
    Pending,
    Fail(io::Error),
}

/// Маппинг типизированной ошибки в `io::Error` (модуль-док).
fn io_err(e: Error) -> io::Error {
    match e {
        Error::Io(e) => e,
        Error::ZeroChunk | Error::AuthenticationFailed => {
            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
        }
        other => io::Error::other(other.to_string()),
    }
}

fn unexpected_eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "shadowsocks: truncated frame (peer closed mid-frame)",
    )
}

/// Асинхронная обёртка Shadowsocks classic-потока (паритет
/// `StreamConn`): [`AsyncRead`] + [`AsyncWrite`] над внутренним
/// стримом. [`Rng`] — инъекция случайности (продакшн [`crate::OsRng`];
/// юниты — детерминированный, прецедент aeris-shadowsocks2022).
pub struct SsStream<S, R = crate::OsRng> {
    cipher: Cipher,
    rng: R,
    inner: S,

    // --- направление записи (паритет Conn.w) ---
    write_ready: bool,
    /// AEAD-направление записи: (шифр, нонс семейства — 12/24 байта,
    /// старт нули; A2 обобщение).
    write_aead: Option<(AeadBox, Vec<u8>)>,
    write_stream: Option<StreamBox>,
    header_buf: Vec<u8>,
    header_pos: usize,
    frame_buf: Vec<u8>,
    frame_pos: usize,

    // --- направление чтения (паритет Conn.r) ---
    read_ready: bool,
    /// AEAD-направление чтения: (шифр, нонс семейства — 12/24 байта).
    read_aead: Option<(AeadBox, Vec<u8>)>,
    read_stream: Option<StreamBox>,
    raw_buf: Vec<u8>,
    need_data: Option<usize>,
    chunk_buf: Vec<u8>,
    chunk_pos: usize,
    eof: bool,
}

impl<S, R> SsStream<S, R> {
    /// Новая обёртка (вызывающая сторона — [`Cipher::wrap`] /
    /// [`Cipher::wrap_with`]).
    pub fn new(cipher: Cipher, rng: R, inner: S) -> Self {
        Self {
            cipher,
            rng,
            inner,
            write_ready: false,
            write_aead: None,
            write_stream: None,
            header_buf: Vec::new(),
            header_pos: 0,
            frame_buf: Vec::new(),
            frame_pos: 0,
            read_ready: false,
            read_aead: None,
            read_stream: None,
            raw_buf: Vec::new(),
            need_data: None,
            chunk_buf: Vec::new(),
            chunk_pos: 0,
            eof: false,
        }
    }
}

impl<S, R> SsStream<S, R>
where
    S: AsyncWrite + Unpin,
    R: Rng,
{
    // -------------------------------------------------------------------------
    // Write direction
    // -------------------------------------------------------------------------

    /// Инициализация направления записи (паритет `Conn.initWriter`:
    /// соль/IV через [`Rng`] → header_buf; AEAD/стрим-состояние).
    /// `DUMMY` — без заголовка (passthrough).
    fn init_write_direction(&mut self) -> Result<(), Error> {
        match self.cipher.method() {
            Method::Dummy => {
                self.write_ready = true;
                Ok(())
            }
            Method::Aead(m) => {
                let mut salt = vec![0u8; m.salt_size()];
                self.rng.fill_random(&mut salt)?;
                let subkey = hkdf_sha1(self.cipher.key(), &salt, b"ss-subkey", m.key_size());
                let aead = AeadBox::new(m, &subkey)?;
                let nonce = aead.zero_nonce();
                self.write_aead = Some((aead, nonce));
                self.header_buf = salt;
                self.write_ready = true;
                Ok(())
            }
            Method::Stream(m) => {
                let mut iv = vec![0u8; m.iv_size()];
                self.rng.fill_random(&mut iv)?;
                let stream = StreamBox::new(m, self.cipher.key(), &iv, Direction::Encrypt)?;
                self.write_stream = Some(stream);
                self.header_buf = iv;
                self.write_ready = true;
                Ok(())
            }
        }
    }

    /// Фрейминг payload в `frame_buf` (паритет `Writer.Write` /
    /// `shadowstream.Writer.Write`): AEAD — чанки ≤ 0x3FFF двойным
    /// seal; стрим — XOR копии; `DUMMY` — passthrough.
    fn frame_payload(&mut self, buf: &[u8]) -> Result<(), Error> {
        if let Some((aead, nonce)) = self.write_aead.as_mut() {
            for chunk in buf.chunks(PAYLOAD_SIZE_MASK) {
                aead_stream::seal_chunk(aead, nonce, chunk, &mut self.frame_buf)?;
            }
        } else if let Some(stream) = self.write_stream.as_mut() {
            self.frame_buf.extend_from_slice(buf);
            stream.xor(&mut self.frame_buf);
        } else {
            self.frame_buf.extend_from_slice(buf);
        }
        Ok(())
    }

    /// Выталкивание `header_buf`, затем `frame_buf` во внутренний
    /// стрим (порядок паритета Conn: соль/IV ПЕРВЫЙ).
    fn flush_writes(&mut self, cx: &mut Context<'_>) -> Progress<()> {
        loop {
            if self.header_pos < self.header_buf.len() {
                let slice = &self.header_buf[self.header_pos..];
                match Pin::new(&mut self.inner).poll_write(cx, slice) {
                    Poll::Ready(Ok(n)) if n > 0 => {
                        self.header_pos += n;
                        if self.header_pos >= self.header_buf.len() {
                            self.header_buf.clear();
                            self.header_pos = 0;
                        }
                    }
                    Poll::Ready(Ok(_)) => return Progress::Pending, // n == 0
                    Poll::Ready(Err(e)) => return Progress::Fail(e),
                    Poll::Pending => return Progress::Pending,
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
                            return Progress::Done(());
                        }
                    }
                    Poll::Ready(Ok(_)) => return Progress::Pending,
                    Poll::Ready(Err(e)) => return Progress::Fail(e),
                    Poll::Pending => return Progress::Pending,
                }
                continue;
            }
            return Progress::Done(());
        }
    }
}

impl<S, R> SsStream<S, R>
where
    S: AsyncRead + Unpin,
    R: Rng,
{
    // -------------------------------------------------------------------------
    // Read direction
    // -------------------------------------------------------------------------

    /// Конструкция дешифрующего состояния из прочитанного заголовка
    /// (паритет `Conn.initReader`: `Decrypter(salt)` /
    /// `Decrypter(iv)`).
    fn build_read_direction(&mut self, header: &[u8]) -> Result<(), Error> {
        match self.cipher.method() {
            Method::Dummy => {
                self.read_ready = true;
                Ok(())
            }
            Method::Aead(m) => {
                let subkey = hkdf_sha1(self.cipher.key(), header, b"ss-subkey", m.key_size());
                let aead = AeadBox::new(m, &subkey)?;
                let nonce = aead.zero_nonce();
                self.read_aead = Some((aead, nonce));
                self.read_ready = true;
                Ok(())
            }
            Method::Stream(m) => {
                let stream = StreamBox::new(m, self.cipher.key(), header, Direction::Decrypt)?;
                self.read_stream = Some(stream);
                self.read_ready = true;
                Ok(())
            }
        }
    }

    /// Дочитать байты внутреннего стрима в `raw_buf` до
    /// `need` байт (паритет `io.ReadFull`): EOF-семантика — чистый
    /// EOF при пустом накоплении → `Done(true)` (EOF-сигнал),
    /// обрыв частичного накопления → `UnexpectedEof`.
    fn fill_raw(&mut self, cx: &mut Context<'_>, need: usize) -> Progress<bool> {
        while self.raw_buf.len() < need {
            if self.eof {
                // Пир закрыт: чистое накопление пусто → EOF-сигнал;
                // частичное (паритет io.ReadFull: 0 < n < len →
                // ErrUnexpectedEOF).
                if self.raw_buf.is_empty() {
                    return Progress::Done(true);
                }
                return Progress::Fail(unexpected_eof());
            }
            let mut tmp = [0u8; READ_CHUNK];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Ready(Ok(())) => {
                    let n = tmp_buf.filled().len();
                    if n == 0 {
                        self.eof = true;
                        if self.raw_buf.is_empty() {
                            return Progress::Done(true); // чистый EOF
                        }
                        return Progress::Fail(unexpected_eof());
                    }
                    self.raw_buf.extend_from_slice(&tmp[..n]);
                }
                Poll::Ready(Err(e)) => return Progress::Fail(e),
                Poll::Pending => return Progress::Pending,
            }
        }
        Progress::Done(false)
    }

    /// Собрать один расшифрованный чанк в `chunk_buf` (AEAD; паритет
    /// `Reader.read` + буферизация `Reader.Read`).
    fn fill_aead_chunk(&mut self, cx: &mut Context<'_>) -> Progress<()> {
        loop {
            let have = self.raw_buf.len();
            let (frame_len, is_len) = match self.need_data {
                None => (LEN_FRAME_SIZE, true),
                Some(size) => (size + TAG_SIZE, false),
            };
            if have >= frame_len {
                let frame: Vec<u8> = self.raw_buf.drain(..frame_len).collect();
                let (aead, nonce) = self
                    .read_aead
                    .as_mut()
                    .expect("AEAD-направление инициализировано");
                if is_len {
                    match aead_stream::open_len_frame(aead, nonce, &frame) {
                        Ok(size) => {
                            // Паритет ErrZeroChunk (shadowaead
                            // stream.go:122-125): нулевой чанк —
                            // ОШИБКА, не EOF (читатель падает; пир
                            // пишет snell-кадр при пустом Write).
                            if size == 0 {
                                return Progress::Fail(io_err(Error::ZeroChunk));
                            }
                            self.need_data = Some(size);
                            continue;
                        }
                        Err(e) => return Progress::Fail(io_err(e)),
                    }
                }
                match aead_stream::open_data_frame(aead, nonce, &frame) {
                    Ok(plaintext) => {
                        self.need_data = None;
                        self.chunk_buf = plaintext;
                        self.chunk_pos = 0;
                        return Progress::Done(());
                    }
                    Err(e) => return Progress::Fail(io_err(e)),
                }
            }
            // Кадр неполный — дочитать из внутреннего стрима.
            match self.fill_raw(cx, frame_len) {
                Progress::Done(true) => {
                    // Чистый EOF на границе кадра (паритет:
                    // io.ReadFull 0 байт → io.EOF): chunk_buf пуст —
                    // вызывающий получит EOF (0 заполненных).
                    return Progress::Done(());
                }
                Progress::Done(false) => continue,
                Progress::Pending => return Progress::Pending,
                Progress::Fail(e) => return Progress::Fail(e),
            }
        }
    }
}

impl<S, R> AsyncWrite for SsStream<S, R>
where
    S: AsyncWrite + Unpin,
    R: Rng + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // 1. Инициализация направления (первый write — паритет
        //    Conn.Write: initWriter ленивая).
        if !this.write_ready
            && let Err(e) = this.init_write_direction()
        {
            return Poll::Ready(Err(io_err(e)));
        }
        // 2. Фрейминг (один раз на свежий вызов: frame_buf пуст).
        //    Пустая запись — snell-совместимый zero-чанк (паритет
        //    Writer.Write len(p)==0; INCLUDING после инициализации).
        if this.frame_buf.is_empty() && this.frame_pos == 0 {
            if buf.is_empty()
                && let Some((aead, nonce)) = this.write_aead.as_mut()
                && let Err(e) = aead_stream::seal_zero_chunk(aead, nonce, &mut this.frame_buf)
            {
                return Poll::Ready(Err(io_err(e)));
            }
            if !buf.is_empty()
                && let Err(e) = this.frame_payload(buf)
            {
                return Poll::Ready(Err(io_err(e)));
            }
        }
        // 3. Выталкивание (header → frame); completion → отчёт.
        match this.flush_writes(cx) {
            Progress::Done(()) => Poll::Ready(Ok(buf.len())),
            Progress::Pending => Poll::Pending,
            Progress::Fail(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_writes(cx) {
            Progress::Done(()) => Pin::new(&mut this.inner).poll_flush(cx),
            Progress::Pending => Poll::Pending,
            Progress::Fail(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Best-effort выталкивание остатка (прецедент WsStream).
        let _ = this.flush_writes(cx);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S, R> AsyncRead for SsStream<S, R>
where
    S: AsyncRead + Unpin,
    R: Rng + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 0. Выдать уже собранные байты чанка (паритет Reader буфера).
        if this.chunk_pos < this.chunk_buf.len() {
            let n = buf.remaining().min(this.chunk_buf.len() - this.chunk_pos);
            buf.put_slice(&this.chunk_buf[this.chunk_pos..this.chunk_pos + n]);
            this.chunk_pos += n;
            return Poll::Ready(Ok(()));
        }
        // 1. Инициализация направления чтения: заголовок с wire
        //    (паритет Conn.initReader; DUMMY — без заголовка).
        if !this.read_ready {
            let header_len = this.cipher.method().header_size();
            if header_len == 0 {
                this.read_ready = true;
            } else {
                match this.fill_raw(cx, header_len) {
                    Progress::Done(true) => return Poll::Ready(Ok(())), // чистый EOF
                    Progress::Done(false) => {
                        let header: Vec<u8> = this.raw_buf.drain(..header_len).collect();
                        if let Err(e) = this.build_read_direction(&header) {
                            return Poll::Ready(Err(io_err(e)));
                        }
                    }
                    Progress::Pending => return Poll::Pending,
                    Progress::Fail(e) => return Poll::Ready(Err(e)),
                }
            }
        }
        // 2. Чтение payload.
        match this.cipher.method() {
            Method::Dummy => {
                // Passthrough (паритет DUMMY-обёртки).
                let before = buf.filled().len();
                match Pin::new(&mut this.inner).poll_read(cx, buf) {
                    Poll::Ready(Ok(())) => {
                        if buf.filled().len() == before {
                            this.eof = true;
                        }
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
            Method::Stream(_) => {
                // 1) Сначала — остаток raw_buf (хвост после заголовка:
                //    fill_raw мог дочитать ПРЕДЫДУЩИМ poll-циклом
                //    больше, чем header_len). Keystream позиционно
                //    детерминирован — порядок XOR-вызовов сохранён
                //    (паритет фрагментации bufSize у Go, не
                //    wire-значимой).
                if !this.raw_buf.is_empty() {
                    let n = buf.remaining().min(this.raw_buf.len());
                    let mut slice: Vec<u8> = this.raw_buf.drain(..n).collect();
                    if let Some(stream) = this.read_stream.as_mut() {
                        stream.xor(&mut slice);
                    }
                    buf.put_slice(&slice);
                    return Poll::Ready(Ok(()));
                }
                // 2) raw_buf исчерпан — прямой чтение + XOR (паритет
                //    shadowstream Reader.Read: Read → XORKeyStream).
                let before = buf.filled().len();
                match Pin::new(&mut this.inner).poll_read(cx, buf) {
                    Poll::Ready(Ok(())) => {
                        let n = buf.filled().len() - before;
                        if n == 0 {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        if let Some(stream) = this.read_stream.as_mut() {
                            let end = before + n;
                            let slice = &mut buf.filled_mut()[before..end];
                            stream.xor(slice);
                        }
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
            Method::Aead(_) => {
                // Сборка чанка (паритет Reader.read + буферизация).
                match this.fill_aead_chunk(cx) {
                    Progress::Done(()) => {
                        if this.chunk_pos < this.chunk_buf.len() {
                            let n = buf.remaining().min(this.chunk_buf.len() - this.chunk_pos);
                            buf.put_slice(&this.chunk_buf[this.chunk_pos..this.chunk_pos + n]);
                            this.chunk_pos += n;
                        }
                        Poll::Ready(Ok(()))
                    }
                    Progress::Pending => Poll::Pending,
                    Progress::Fail(e) => Poll::Ready(Err(e)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cipher;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    /// Детерминированный Rng (прецедент FixedRng
    /// aeris-shadowsocks2022): байты 0, 1, 2, ... циклически от
    /// стартового смещения — соль/IV предсказуемы для wire-тестов.
    struct FixedRng(u8);

    impl Rng for FixedRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), Error> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = self.0.wrapping_add(i as u8);
            }
            Ok(())
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn cipher_for(name: &str) -> Cipher {
        Cipher::pick(name, "test-password").expect("метод поддерживается")
    }

    /// Roundtrip ВСЕХ семейств T1+T2 + DUMMY: запись → чтение
    /// (несколько write/read-вызовов — ленивая инициализация и
    /// фрейминг в обе стороны).
    #[tokio::test]
    async fn roundtrip_all_methods() {
        for name in [
            // T1 AEAD (5).
            "AEAD_AES_128_GCM",
            "AEAD_AES_192_GCM",
            "AEAD_AES_256_GCM",
            "AEAD_CHACHA20_POLY1305",
            "AEAD_XCHACHA20_POLY1305",
            // T2 стримы (10 + RC4-расширение).
            "AES-128-CTR",
            "AES-192-CTR",
            "AES-256-CTR",
            "AES-128-CFB",
            "AES-192-CFB",
            "AES-256-CFB",
            "RC4-MD5",
            "RC4",
            "CHACHA20-IETF",
            "CHACHA20",
            "XCHACHA20",
            "DUMMY",
        ] {
            let (client_inner, server_inner) = duplex(64 * 1024);
            let mut client = cipher_for(name).wrap_with(FixedRng(0), client_inner);
            let mut server = cipher_for(name).wrap_with(FixedRng(7), server_inner);

            // Запись: несколько вызовов (включая границы чанков).
            client.write_all(b"hello ").await.expect("write 1");
            client.write_all(b"world").await.expect("write 2");
            client.flush().await.expect("flush");

            // Чтение: по частям (буферизация чанка паритета).
            let mut got = vec![0u8; 6];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                server.read_exact(&mut got),
            )
            .await
            .expect("timeout")
            .expect("read 1");
            assert_eq!(&got, b"hello ", "{name}");
            let mut got = vec![0u8; 5];
            server.read_exact(&mut got).await.expect("read 2");
            assert_eq!(&got, b"world", "{name}");

            // Обратное направление.
            server.write_all(b"reply").await.expect("reply write");
            let mut got = vec![0u8; 5];
            client.read_exact(&mut got).await.expect("reply read");
            assert_eq!(&got, b"reply", "{name}");
        }
    }

    /// Payload через границу чанка 0x3FFF: 16383 + 1 байт (два
    /// AEAD-чанка) — целостность в обе стороны.
    #[tokio::test]
    async fn chunk_boundary_payload() {
        let (client_inner, server_inner) = duplex(256 * 1024);
        let mut client = cipher_for("AEAD_AES_128_GCM").wrap_with(FixedRng(0), client_inner);
        let mut server = cipher_for("AEAD_AES_128_GCM").wrap_with(FixedRng(0), server_inner);

        let payload: Vec<u8> = (0..PAYLOAD_SIZE_MASK + 1)
            .map(|i| (i % 251) as u8)
            .collect();
        client.write_all(&payload).await.expect("write");
        let mut got = vec![0u8; payload.len()];
        server.read_exact(&mut got).await.expect("read");
        assert_eq!(got, payload);
    }

    /// Wire-лейаут: соль ПЕРВЫХ N байт (FixedRng(0) → 00..N-1), затем
    /// кадры. Паритет-вектор: AEAD_AES_128_GCM, "hello" + "world" +
    /// пустая запись — НЕЗАВИСИМЫЕ Python-векторы (aead_stream тест).
    #[tokio::test]
    async fn wire_layout_salt_then_frames() {
        let (writer_inner, mut reader_end) = duplex(64 * 1024);
        let mut writer = cipher_for("AEAD_AES_128_GCM").wrap_with(FixedRng(0), writer_inner);

        writer.write_all(b"hello").await.expect("write 1");
        writer.write_all(b"world").await.expect("write 2");
        // Пустая запись — zero-чанк (snell-паритет). VAЖНО: токио-
        // `write_all` на пустом буфере короткозамыкается (poll_write
        // НЕ вызывается), поэтому poll_write вызывается напрямую
        // (паритет Go-вызова `conn.Write(nil)` у вызывающей стороны).
        std::future::poll_fn(|cx| Pin::new(&mut writer).poll_write(cx, &[]))
            .await
            .expect("empty write");
        writer.flush().await.expect("flush");
        writer.shutdown().await.expect("shutdown");

        // Salt = 00..0f (16 байт — SaltSize AES-128-GCM = max(16,16)).
        let mut salt = [0u8; 16];
        reader_end.read_exact(&mut salt).await.expect("salt");
        assert_eq!(hex(&salt), "000102030405060708090a0b0c0d0e0f");

        // Кадр длины чанка 1 (5) + кадр данных — НЕЗАВИСИМЫЕ векторы.
        let mut len_frame = [0u8; 18];
        reader_end.read_exact(&mut len_frame).await.expect("len1");
        assert_eq!(hex(&len_frame), "e8c5c92bc7672beaf66443ecc6aa8a67c084");
        let mut data_frame = [0u8; 5 + 16];
        reader_end.read_exact(&mut data_frame).await.expect("data1");
        assert_eq!(
            hex(&data_frame),
            "86b6ae9a8b09e6b5fb9bc3d6100acddfa9a601c7f5"
        );
        // Чанк 2.
        let mut len_frame = [0u8; 18];
        reader_end.read_exact(&mut len_frame).await.expect("len2");
        assert_eq!(hex(&len_frame), "7cba24bd7e3a76692e3b1902e634504fab8c");
        let mut data_frame = [0u8; 5 + 16];
        reader_end.read_exact(&mut data_frame).await.expect("data2");
        assert_eq!(
            hex(&data_frame),
            "24b6b834a829b51772f436bf48bbe2d28d340b93ad"
        );
        // Пустая запись — snell-кадр (nonce-состояние 04..).
        let mut empty_frame = [0u8; 18];
        reader_end
            .read_exact(&mut empty_frame)
            .await
            .expect("empty");
        assert_eq!(hex(&empty_frame), "89df43cf8d8b29a9fa4556d956d2e807cc65");
    }

    /// Stream-семейство: IV ПЕРВЫМ (16 для CTR), затем XOR-поток.
    #[tokio::test]
    async fn wire_layout_stream_iv_first() {
        let (writer_inner, mut reader_end) = duplex(64 * 1024);
        let mut writer = cipher_for("AES-128-CTR").wrap_with(FixedRng(0), writer_inner);
        writer.write_all(b"abc").await.expect("write");
        writer.flush().await.expect("flush");

        let mut iv = [0u8; 16];
        reader_end.read_exact(&mut iv).await.expect("iv");
        assert_eq!(hex(&iv), "000102030405060708090a0b0c0d0e0f");
        let mut ct = [0u8; 3];
        reader_end.read_exact(&mut ct).await.expect("ct");
        // XOR-поток от ключа KDF("test-password", 16) и IV 00..0f —
        // сверяется с независимым CTR-вектором stream_cipher (та же
        // ключ/IV-схема): здесь — структурная проверка (3 байта
        // изменены, не совпадают с plaintext).
        assert_ne!(&ct, b"abc");
    }

    /// Zero-чанк на чтении → ошибка [`crate::Error::ZeroChunk`]
    /// (паритет `ErrZeroChunk`): пир пишет соль + zero-кадр,
    /// читатель падает. Кадр строится детерминированно через
    /// [`AeadBox`] (независимость zero-кадра покрыта
    /// `aead_stream::independent_aead_framing_vectors`; здесь —
    /// поведение READ-пути).
    #[tokio::test]
    async fn read_zero_chunk_errors() {
        let (mut writer_inner, reader_inner) = duplex(64 * 1024);
        let mut reader = cipher_for("AEAD_AES_128_GCM").wrap_with(FixedRng(0), reader_inner);

        // Соль FixedRng(0) = 00..0f + zero-кадр при нулевом nonce.
        // VAЖНО: соль на wire и соль HKDF-субключя — ОДНА (иначе
        // читатель выведет другой субключ → authentication failed
        // вместо zero-чанка).
        let salt: Vec<u8> = (0..16u8).collect();
        let subkey = hkdf_sha1(
            cipher_for("AEAD_AES_128_GCM").key(),
            &salt,
            b"ss-subkey",
            16,
        );
        let aead = AeadBox::new(crate::AeadMethod::Aes128Gcm, &subkey).expect("AEAD");
        let mut wire = salt;
        let mut nonce = aead.zero_nonce();
        aead_stream::seal_zero_chunk(&aead, &mut nonce, &mut wire).expect("zero frame");
        writer_inner.write_all(&wire).await.expect("wire");
        drop(writer_inner); // чистый EOF после кадра

        let mut buf = [0u8; 8];
        let err = reader.read(&mut buf).await.unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "zero-чанк → InvalidData: {err}"
        );
        assert!(err.to_string().contains("zero chunk"), "{err}");
    }

    /// Подмена байта на wire → ошибка аутентификации (fail-closed).
    #[tokio::test]
    async fn read_tamper_fails() {
        let (client_inner, server_inner) = duplex(64 * 1024);
        let mut client = cipher_for("AEAD_AES_128_GCM").wrap_with(FixedRng(0), client_inner);
        // Сервер — с ДРУГИМ паролем (другой субключ): кадры не
        // аутентифицируются.
        let mut server = Cipher::pick("AEAD_AES_128_GCM", "other-password")
            .expect("pick")
            .wrap_with(FixedRng(0), server_inner);

        client.write_all(b"parity").await.expect("write");
        let mut buf = [0u8; 6];
        let err = server.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
    }

    /// DUMMY — чистый passthrough (байты на wire как есть).
    #[tokio::test]
    async fn dummy_passthrough() {
        let (client_inner, server_inner) = duplex(64 * 1024);
        let mut client = cipher_for("DUMMY").wrap_with(FixedRng(0), client_inner);
        let mut server = cipher_for("DUMMY").wrap_with(FixedRng(0), server_inner);

        client
            .write_all(b"raw-bytes-no-framing")
            .await
            .expect("write");
        let mut got = vec![0u8; 20];
        server.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"raw-bytes-no-framing");
    }

    /// Пустая запись после инициализации: zero-чанк на wire, но
    /// вызывающему — Ok(0) (паритет Writer.Write len(p)==0).
    #[tokio::test]
    async fn empty_write_zero_chunk_wire() {
        let (writer_inner, mut reader_end) = duplex(64 * 1024);
        let mut writer = cipher_for("AEAD_AES_128_GCM").wrap_with(FixedRng(0), writer_inner);

        let n = writer.write(&[]).await.expect("empty write");
        assert_eq!(n, 0, "вызывающему — 0 байт");
        writer.flush().await.expect("flush");
        // Закрыть пишущую половину (иначе read_to_end висит: EOF
        // приходит только при drop всех пишущих конечностей).
        drop(writer);

        // Salt + ровно один zero-кадр (18), больше ничего.
        let mut all = Vec::new();
        reader_end.read_to_end(&mut all).await.expect("read all");
        assert_eq!(all.len(), 16 + 18, "sоль + zero-кадр");
        assert_eq!(hex(&all[..16]), "000102030405060708090a0b0c0d0e0f");
    }
}
