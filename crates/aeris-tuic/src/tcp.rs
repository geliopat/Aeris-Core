//! TCP-туннельная сессия над «голым» QUIC bidirectional-стримом (SPEC
//! §TCP relaying).
//!
//! Lifecycle (дословно по SPEC):
//!
//! 1. [`TcpSession::open`] открывает fresh bi-стрим и пишет Connect-кадр
//!    (`0x05 0x01` + адрес). Сервер НИКОГДА не отвечает (SPEC: «server will
//!    never respond, actually») — релей начинается сразу после заголовка,
//!    ждать нечего.
//! 2. [`TcpSession::read`] / [`TcpSession::write`] — прикладной релей.
//!
//! SPEC §Error Handling: стандартного ответа на ошибки НЕТ — поведение
//! implementation-defined (сервер может закрыть стрим/соединение или
//! проигнорировать команду). Отказ диала на стороне сервера surface'ится
//! закрытием стрима ДО передачи данных: [`TcpSession::read`] вернёт `Ok(0)`
//! (чистый finish) или [`ErrorKind::Closed`] (reset) — явного сообщения
//! ошибки, как в Hysteria2 (`DialFailed`), у TUIC нет.
//!
//! Cancel safety: чтение — через [`quinn::RecvStream::read`] (контракт
//! cancel-safe quinn).

use std::time::Duration;

use quinn::{RecvStream, SendStream, VarInt};

use crate::errmap::{map_conn_error, map_read_error, map_write_error};
use crate::wire::{self, Address};
use crate::{Error, ErrorKind, Result};

/// Код закрытия стрима сессии (TUIC не использует прикладные коды ошибок
/// стримов; 0 = no error).
const STREAM_CLOSE_CODE: VarInt = VarInt::from_u32(0);

/// TUIC TCP-сессия: один QUIC bi-стрим после Connect-заголовка.
#[derive(Debug)]
pub struct TcpSession {
    send: SendStream,
    recv: RecvStream,
}

impl TcpSession {
    /// Открыть сессию: bi-стрим + Connect-кадр (адрес).
    pub(crate) async fn open(
        conn: &quinn::Connection,
        addr: &Address,
        timeout: Duration,
    ) -> Result<Self> {
        let (mut send, recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "open stream timed out"))?
            .map_err(map_conn_error)?;

        // Connect-кадр: заголовок + адрес (единая запись — quinn без
        // userspace-буферизации).
        let mut header = Vec::with_capacity(2 + wire::MAX_ADDRESS_LEN);
        wire::encode_connect(addr, &mut header)?;
        tokio::time::timeout(timeout, send.write_all(&header))
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "write connect header timed out"))?
            .map_err(map_write_error)?;

        // SPEC: сервер не отвечает — релей начинается немедленно.
        Ok(Self { send, recv })
    }

    /// Прочитать данные туннеля в `buf`.
    ///
    /// `Ok(0)` — чистый finish сервера (EOF; в том числе сценарий отказа
    /// диала: сервер закрыл стрим до данных — SPEC §Error Handling).
    /// Cancel-safe.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self.recv.read(buf).await {
            Ok(Some(n)) => Ok(n),
            Ok(None) => Ok(0),
            Err(e) => Err(map_read_error(e)),
        }
    }

    /// Записать данные туннеля (flow-control aware).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        self.send.write_all(data).await.map_err(map_write_error)
    }

    /// Плавно закрыть сессию: FIN на отправке, stop на приёме.
    /// Идемпотентна; drop сессии также закрывает стримы (семантика quinn).
    pub fn close(&mut self) {
        let _ = self.send.finish();
        let _ = self.recv.stop(STREAM_CLOSE_CODE);
    }
}

// ---------------------------------------------------------------------------
// Unit-тесты: заголовок Connect на стриме (байты)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::wire::{self, Address, CommandTag};

    #[test]
    fn connect_frame_prefix() {
        let addr = Address::domain("echo.local", 61105).unwrap();
        let mut out = Vec::new();
        wire::encode_connect(&addr, &mut out).unwrap();
        assert_eq!(out[0], wire::VERSION);
        assert_eq!(CommandTag::from_u8(out[1]).unwrap(), CommandTag::Connect);
        // Домен: тег 0x00 + длина + имя + порт BE.
        assert_eq!(out[2], 0x00);
        assert_eq!(out[3], b"echo.local".len() as u8);
        assert_eq!(&out[4..4 + 10], b"echo.local");
        let p = 4 + 10;
        assert_eq!(u16::from_be_bytes([out[p], out[p + 1]]), 61105);
    }
}
