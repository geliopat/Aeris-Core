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
    ///
    /// M-16е: тело — [`tcp_body_read`] (единое; [`TcpReadHalf`]
    /// делегирует в него же — AGENTS §3).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tcp_body_read(&mut self.recv, buf).await
    }

    /// Записать данные туннеля (flow-control aware).
    ///
    /// M-16е: тело — [`tcp_body_write`] (единое; [`TcpWriteHalf`]
    /// делегирует в него же — AGENTS §3).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        tcp_body_write(&mut self.send, data).await
    }

    /// Плавно закрыть сессию: FIN на отправке, stop на приёме.
    /// Идемпотентна; drop сессии также закрывает стримы (семантика quinn).
    pub fn close(&mut self) {
        let _ = self.send.finish();
        let _ = self.recv.stop(STREAM_CLOSE_CODE);
    }

    /// Split the session into INDEPENDENT read/write halves (M-16е —
    /// паритет сплита `aeris-hysteria2`/`aeris-anytls`/`aeris-trojan`:
    /// TUN-мост требует конкурентных направлений туннеля без
    /// сериализации).
    ///
    /// [`TcpSession`] НЕ реализует `Drop` — разборка полей легальна.
    /// FIN-семантика полов — контракт quinn 0.11 (`SendStream::drop` →
    /// `finish()`; `RecvStream::drop` → `stop`): дроп write-половины
    /// шлёт FIN, дроп read-половины прекращает приём (запись живёт
    /// независимо).
    pub fn split(self) -> (TcpReadHalf, TcpWriteHalf) {
        let Self { send, recv } = self;
        (TcpReadHalf { recv }, TcpWriteHalf { send })
    }
}

/// Единое тело чтения туннеля (M-16е: сессия и read-половина сплита
/// делегируют в него же — AGENTS §3).
async fn tcp_body_read(recv: &mut RecvStream, buf: &mut [u8]) -> Result<usize> {
    match recv.read(buf).await {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Ok(0),
        Err(e) => Err(map_read_error(e)),
    }
}

/// Единое тело записи туннеля (M-16е: сессия и write-половина сплита
/// делегируют в него же — AGENTS §3).
async fn tcp_body_write(send: &mut SendStream, data: &[u8]) -> Result<()> {
    send.write_all(data).await.map_err(map_write_error)
}

// ---------------------------------------------------------------------------
// Split halves (M-16е — паритет-программа отложенных протоколов)
// ---------------------------------------------------------------------------

/// Read-половина сплита TCP-сессии (M-16е): приём байт туннеля. Drop —
/// `RecvStream::drop` → `stop` (приём прекращается; запись живёт
/// независимо — контракт quinn 0.11).
#[derive(Debug)]
pub struct TcpReadHalf {
    recv: RecvStream,
}

impl TcpReadHalf {
    /// Прочитать данные туннеля в `buf` (единое тело [`tcp_body_read`]).
    ///
    /// `Ok(0)` — чистый finish сервера (EOF). Cancel-safe.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tcp_body_read(&mut self.recv, buf).await
    }
}

/// Write-половина сплита TCP-сессии (M-16е): запись байт туннеля. Drop
/// — `SendStream::drop` → `finish()` → FIN (семантика quinn 0.11 —
/// проверено по исходникам крейта/библиотеки).
#[derive(Debug)]
pub struct TcpWriteHalf {
    send: SendStream,
}

impl TcpWriteHalf {
    /// Записать данные туннеля (единое тело [`tcp_body_write`]).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        tcp_body_write(&mut self.send, data).await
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
