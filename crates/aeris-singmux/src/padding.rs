//! Паддинг ПЕРВЫХ 16 кадров сессии (clean-room порт).
//!
//! # Parity target
//!
//! `metacubex/sing-mux@v0.3.12/padding.go`:
//! - `:16` — `kFirstPaddings = 16` (падингу ТОЛЬКО первые 16
//!   записей/кадров; далее — прозрачный путь);
//! - `:113-131` — запись: чанк ≤ 65535 байт; кадр
//!   `[u16 BE data_len][u16 BE pad_len][данные][pad_len байт]`;
//!   `pad_len = 256 + rand(0..512)` (`:115`); pad-БАЙТЫ — нули
//!   (`buffer.Extend` — `:122`);
//! - `:45-90` — чтение: заголовок кадра (4B), затем `data_len`
//!   байт данных и `padding_len` байт пропуска.
//!
//! # Отличия от эталона (задокументировано)
//!
//! 1. Эталон откладывает пропуск pad-байтов до СЛЕДУЮЩЕГО чтения
//!    (`readRemaining`/`paddingRemaining` — `:45-63`); здесь кадр
//!    раскладывается сразу (данные → буфер, паддинг →
//!    отбрасываются). Wire-поведение идентично (последовательность
//!    байт та же; различим только тайминг внутренних чтений —
//!    пиром не наблюдаемо).
//! 2. Partial-запись чанка драйвится ВНУТРИ poll_write (эталонный
//!    `Write` — блокирующий цикл): контракт `AsyncWrite` (счётчик
//!    байт ИСХОДНОГО buf) соблюдён — наружу уходит только
//!    завершённый чанк.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::protocol::random_padding_len;

/// `ready!`-эквивалент: Poll→значение или ранний возврат Pending.
macro_rules! ready {
    ($expr:expr) => {
        match $expr {
            Poll::Ready(value) => value,
            Poll::Pending => return Poll::Pending,
        }
    };
}

/// Maximum-размер чанка записи (паритет `padding.go:95-97`:
/// 65535).
const MAX_CHUNK: usize = 65535;

/// Число паддинг-кадров (паритет `kFirstPaddings` — `:16`).
const FIRST_PADDINGS: usize = 16;

/// Фаза чтения кадра паддинга.
#[derive(PartialEq)]
enum Phase {
    /// Готовка следующего кадра.
    Idle,
    /// Читаем 4-байтный заголовок.
    Header,
    /// Читаем тело кадра (данные + паддинг).
    Body,
}

/// Стрим с паддингом первых 16 кадров.
pub struct PaddedStream<S> {
    inner: S,
    /// Счётчик записанных паддинг-чанков (эталон `writePadding`).
    write_padding: usize,
    /// Счётчик прочитанных паддинг-кадров (эталон `readPadding`).
    read_padding: usize,
    /// Расшифрованные данные, ожидающие чтения.
    pending: Vec<u8>,
    /// Позиция в `pending`.
    pending_pos: usize,
    /// Фаза чтения.
    phase: Phase,
    /// Scratch чтения (заголовок / тело кадра).
    scratch: Vec<u8>,
    /// Позиция накопления в `scratch`.
    scratch_pos: usize,
    /// Доля `scratch`, уходящая в `pending` (фаза Body).
    body_data: usize,
    /// Склеенный паддинг-чанк записи.
    write_scratch: Vec<u8>,
    /// Позиция записи в `write_scratch`.
    write_scratch_pos: usize,
    /// Доля исходного buf, которую представляет текущий чанк.
    chunk_consumed: usize,
}

impl<S> PaddedStream<S> {
    /// Obёрнуть `inner` паддингом.
    #[must_use]
    pub const fn new(inner: S) -> Self {
        PaddedStream {
            inner,
            write_padding: 0,
            read_padding: 0,
            pending: Vec::new(),
            pending_pos: 0,
            phase: Phase::Idle,
            scratch: Vec::new(),
            scratch_pos: 0,
            body_data: 0,
            write_scratch: Vec::new(),
            write_scratch_pos: 0,
            chunk_consumed: 0,
        }
    }

    /// BORROW доступ к внутреннему стриму.
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    /// BORROW изменяемый доступ к внутреннему стриму.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PaddedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // 1. Данные готового кадра.
            if this.pending_pos < this.pending.len() {
                let available = this.pending.len() - this.pending_pos;
                let take = available.min(buf.remaining());
                buf.put_slice(&this.pending[this.pending_pos..this.pending_pos + take]);
                this.pending_pos += take;
                if this.pending_pos == this.pending.len() {
                    this.pending.clear();
                    this.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            // 2. Прозрачный путь: лимит кадров исчерпан И машинка
            //    кадров СВОБОДНА (AUD-T3B-04: фаза Header/Body —
            //    это тело УЖЕ собранного кадра; прежняя проверка
            //    срабатывала сразу после инкремента счётчика в
            //    заголовке 16-го кадра → тело (данные + PAD-нули)
            //    уходило в декодер мультиплексора как есть).
            if this.read_padding >= FIRST_PADDINGS && this.phase == Phase::Idle {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            // 3. Машинка кадра паддинга.
            match this.phase {
                Phase::Idle => {
                    this.phase = Phase::Header;
                    this.scratch.clear();
                    this.scratch.resize(4, 0);
                    this.scratch_pos = 0;
                }
                Phase::Header | Phase::Body => {
                    let target = if this.phase == Phase::Header {
                        4
                    } else {
                        this.scratch.len()
                    };
                    let slice = &mut this.scratch[this.scratch_pos..target];
                    let mut rb = ReadBuf::new(slice);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {
                            let read = rb.filled().len();
                            if read == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "the padded stream ended mid-frame",
                                )));
                            }
                            this.scratch_pos += read;
                        }
                    }
                    if this.scratch_pos < target {
                        continue;
                    }
                    if this.phase == Phase::Header {
                        // Заголовок готов: размер данных + паддинга.
                        let data_len =
                            u16::from_be_bytes([this.scratch[0], this.scratch[1]]) as usize;
                        let pad_len =
                            u16::from_be_bytes([this.scratch[2], this.scratch[3]]) as usize;
                        this.read_padding += 1;
                        this.scratch.clear();
                        this.scratch.resize(data_len + pad_len, 0);
                        this.scratch_pos = 0;
                        this.body_data = data_len;
                        this.phase = Phase::Body;
                    } else {
                        // Тело готово: данные → pending, паддинг
                        // отброшен.
                        this.pending = this.scratch[..this.body_data].to_vec();
                        this.pending_pos = 0;
                        this.scratch.clear();
                        this.scratch_pos = 0;
                        this.body_data = 0;
                        this.phase = Phase::Idle;
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PaddedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            // 1. Доработка незавершённого чанка (внутренний
            //    цикл — док модуля, отличие 2).
            if this.write_scratch_pos < this.write_scratch.len() {
                let written = ready!(
                    Pin::new(&mut this.inner)
                        .poll_write(cx, &this.write_scratch[this.write_scratch_pos..])
                )?;
                if written == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "the padded stream stopped mid-frame",
                    )));
                }
                this.write_scratch_pos += written;
                if this.write_scratch_pos >= this.write_scratch.len() {
                    let consumed = this.chunk_consumed;
                    this.write_scratch.clear();
                    this.write_scratch_pos = 0;
                    this.chunk_consumed = 0;
                    return Poll::Ready(Ok(consumed));
                }
                continue;
            }
            // 2. Прозрачный путь.
            if this.write_padding >= FIRST_PADDINGS {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            // 3. Следующий чанк: заголовок + данные + нулевой
            //    паддинг (паритет padding.go:113-131).
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let chunk_len = buf.len().min(MAX_CHUNK);
            let pad_len = usize::from(random_padding_len());
            let mut chunk = Vec::with_capacity(4 + chunk_len + pad_len);
            chunk.extend_from_slice(&(chunk_len as u16).to_be_bytes());
            chunk.extend_from_slice(&(pad_len as u16).to_be_bytes());
            chunk.extend_from_slice(&buf[..chunk_len]);
            chunk.resize(4 + chunk_len + pad_len, 0);
            this.write_padding += 1;
            this.chunk_consumed = chunk_len;
            this.write_scratch = chunk;
            this.write_scratch_pos = 0;
            // Цикл продолжается: чанк уйдёт записью (п.1).
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
