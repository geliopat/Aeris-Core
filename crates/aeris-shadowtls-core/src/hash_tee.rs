//! [`HashTee`] — tee-хеш адаптер чтения фазы рукопожатия v2.
//!
//! Паритет mihomo `hashReadConn` (v2.go @ `af0c8cd6`:19-37):
//! `bufio.NewReaderSize(io.TeeReader(conn, readHMAC), 16*1024)` —
//! HMAC-SHA1(password) по ВСЕМ байтам, прочитанным из соединения;
//! [`HashTee::into_parts`] — суммарное значение (паритет
//! `hashReadConn.Sum()` = `hmac.Sum(nil)[:8]`).
//!
//! Запись — passthrough: клиентская сторона НЕ хеширует записи
//! (оркл `hashWriteConn` v2.go:39-79 — серверная сторона,
//! `copyUntilHandshakeFinishedV2`).

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Tee-хеш адаптер чтения + passthrough записи (v2 фаза рукопожатия).
///
/// После рукопожатия — [`HashTee::into_parts`]: внутренний стрим +
/// первые 8 байт HMAC-суммы (префикс первой записи [`crate::V2Stream`]).
///
/// Асинхронная адаптация: Go буферизует 16 KiB (`bufio`) — HMAC
/// поточный, суммарное значение от фрагментации чанков не зависит
/// (хешируются ВСЕ прочитанные байты, порядок сохранён).
pub struct HashTee<S> {
    inner: S,
    hmac: aws_lc_rs::hmac::Context,
}

impl<S> HashTee<S> {
    /// Новый tee с ключом HMAC-SHA1 = байты пароля (паритет
    /// `hmac.New(sha1.New, []byte(password))`).
    pub fn new(inner: S, password: &str) -> Self {
        // SHA-1 — легаси-выбор протокола shadow-tls (паритет оркл
        // `sha1.New`); легаси-исключение aws-lc-rs ОСОЗНАННО
        // (паритет протокола, не рекомендация — прецедент
        // `aeris_shadowsocks_core::hkdf`).
        const ALG: aws_lc_rs::hmac::Algorithm = aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY;
        let key = aws_lc_rs::hmac::Key::new(ALG, password.as_bytes());
        Self {
            inner,
            hmac: aws_lc_rs::hmac::Context::with_key(&key),
        }
    }

    /// Разделение: внутренний стрим + префикс первой записи (первые
    /// 8 байт HMAC-суммы; паритет `Sum()[:8]` v2.go:35-37).
    pub fn into_parts(self) -> (S, [u8; 8]) {
        let Self { inner, hmac } = self;
        let tag = hmac.sign();
        // HMAC-SHA1 тег = 20 байт ≥ 8 (паритет среза `[:8]`).
        let prefix: [u8; 8] = tag.as_ref()[..8]
            .try_into()
            .expect("HMAC-SHA1 tag length (20) >= 8");
        (inner, prefix)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HashTee<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        // Хешируются ТОЛЬКО успешно прочитанные байты (паритет
        // TeeReader: хеш по факту чтения; `Pending`/`Err` — нечего
        // хешировать; EOF-конец (0 заполненных) — нечего хешировать).
        if let Poll::Ready(Ok(())) = &poll {
            let filled = buf.filled();
            if filled.len() > before {
                this.hmac.update(&filled[before..]);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HashTee<S> {
    // Passthrough: клиентские записи не хешируются (модуль-док).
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

    /// Векторы НЕЗАВИСИМОГО вычисления (Python stdlib `hmac`/
    /// `hashlib` HMAC-SHA1, сгенерированы 26.12): первые 8 байт
    /// суммарного значения по паролю-ключу.
    fn vectors() -> Vec<(&'static str, Vec<u8>, &'static str)> {
        vec![
            // (password, message, первые 8 байт HMAC-SHA1 hex).
            ("stand-pw", vec![], "d764ee8e552b77ca"),
            ("stand-pw", b"hello".to_vec(), "ab9a1ae01e9eb075"),
            ("stand-pw", b"hello world".to_vec(), "fe9bfd712bbad6c3"),
            (
                "stand-pw",
                (0u8..=255).cycle().take(1024).collect(),
                "ad723a1279d5747c",
            ),
            ("пароль-якорь", b"data".to_vec(), "b4c093b676aa7a49"),
        ]
    }

    /// Чтение через tee = хеш ВСЕГО прочитанного (паритет
    /// `Sum()[:8]`; данные сохраняются байт-в-байт).
    #[tokio::test]
    async fn tee_hashes_all_reads_independent_vectors() {
        for (password, message, expect) in vectors() {
            let mut tee = HashTee::new(FixedReader::new(&message), password);
            let mut out = vec![0u8; message.len()];
            if !message.is_empty() {
                tee.read_exact(&mut out).await.expect("read");
                assert_eq!(&out, &message[..], "данные сохранены");
            }
            let (_, prefix) = tee.into_parts();
            assert_eq!(hex(&prefix), expect, "пароль {password:?}");
        }
    }

    /// Суммарное значение НЕ зависит от фрагментации чтения (паритет
    /// Go bufio-16K против поальных чанков): 5+6 == 11 одним вызовом.
    #[tokio::test]
    async fn tee_chunk_fragmentation_invariant() {
        // Чанки 5 + 6 байт ("hello" + " world").
        let mut tee = HashTee::new(FixedReader::new(b"hello world"), "stand-pw");
        let mut small = [0u8; 5];
        tee.read_exact(&mut small).await.expect("chunk 1");
        let mut rest = [0u8; 6];
        tee.read_exact(&mut rest).await.expect("chunk 2");
        let (_, prefix) = tee.into_parts();
        assert_eq!(hex(&prefix), "fe9bfd712bbad6c3");
    }

    /// Записи — passthrough (клиентская сторона не хеширует записи:
    /// оркл `hashWriteConn` — серверная сторона).
    #[tokio::test]
    async fn writes_are_passthrough() {
        // Писатель: принимающая сторона читает и сравнивает.
        let (writer, mut reader) = tokio::io::duplex(64);
        let mut tee = HashTee::new(writer, "stand-pw");
        tee.write_all(b"client-hello").await.expect("write");
        drop(tee); // записи не хешируются — into_parts не вызываем.
        let mut got = vec![0u8; 12];
        reader.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"client-hello");
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Внутренний стрим с фиксированными байтами (одноразовое чтение).
    struct FixedReader<'a> {
        data: &'a [u8],
    }

    impl<'a> FixedReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data }
        }
    }

    impl tokio::io::AsyncRead for FixedReader<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let n = buf.remaining().min(this.data.len());
            buf.put_slice(&this.data[..n]);
            this.data = &this.data[n..];
            Poll::Ready(Ok(()))
        }
    }
}
