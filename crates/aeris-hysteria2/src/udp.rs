//! Client-side UDP sessions (reference `core/client/udp.go` +
//! `core/internal/frag`).
//!
//! Architecture mirrors the reference:
//!
//! * [`UdpSessionManager`] — one per connection (created when the server
//!   enables UDP). Owns a dispatch task that reads raw QUIC datagrams,
//!   parses them ([`frame::decode_udp_message`]) and routes each message to
//!   the session registered under its `SessionID`. Unknown sessions are
//!   ignored; a full session channel drops the message (reference
//!   `udpMessageChanSize` = 1024, drop-on-full).
//! * [`UdpSession`] — per-client-session handle: sequential `SessionID`
//!   (starting at 1), its own [`Defragger`], synchronous `send` (quinn
//!   datagram semantics: unreliable, oldest-discarded queue) with automatic
//!   fragmentation under a fresh random `PacketID` when the datagram exceeds
//!   the peer's limit (reference `Send()`).
//!
//! Documented deviations (fail-closed / robustness, wire-identical for
//! well-behaved peers):
//!
//! * A malformed inbound datagram is DROPPED and the manager survives; the
//!   reference kills the manager on a parse error. Datagrams are unreliable
//!   by design, so surviving is strictly more robust.
//! * Empty outbound payloads are rejected locally; the reference sends them
//!   and the peer rejects them (`ParseUDPMessage` requires ≥1 data byte).
//! * `SessionID` allocation wraps at u32::MAX after ~4 billion sessions on
//!   one connection — not reachable in practice; the reference `nextID` is
//!   an unbounded Go int.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;

use crate::errmap::map_send_error;
use crate::frag::{self, Defragger};
use crate::frame::{self, MAX_MESSAGE_LENGTH, UdpMessage};
use crate::{Error, ErrorKind, OsRng, Result, Rng};

/// Per-session receive buffer (reference `udpMessageChanSize`).
const SESSION_CHANNEL_SIZE: usize = 1024;

// ---------------------------------------------------------------------------
// Send context (shared by sessions): connection + PacketID randomness
// ---------------------------------------------------------------------------

pub(crate) struct UdpSendContext {
    conn: quinn::Connection,
    /// `+ Send`: the manager is shared across tasks via `Arc`, so the boxed
    /// source must be thread-safe (the trait itself stays unbounded —
    /// ss2022 convention; the bound lives at the sharing site).
    rng: Mutex<Box<dyn Rng + Send>>,
    /// Mihomo `udp-mtu` (референс sing-quic `UdpMTU`): проактивный порог
    /// фрагментации (серилизованный размер сообщения). `None` = адаптивный
    /// путь (целое сообщение → `TooLarge` → фрагментация по лимиту пира).
    udp_mtu: Option<usize>,
}

impl UdpSendContext {
    /// Send one message with the reference `Send()` semantics: try the whole
    /// message first (PacketID=0); on `TooLarge`, re-send fragmented under a
    /// fresh random PacketID (1..=0xFFFF). A configured `udp_mtu` (Mihomo
    /// `udp-mtu`) fragments PROACTIVELY before the whole-message attempt
    /// (референс `packet.go:201-205`: payload > mtu − header ⇔ серилизованный
    /// размер > mtu).
    fn send_message(&self, msg: &UdpMessage) -> Result<()> {
        if msg.data.is_empty() {
            // Documented deviation: reject locally instead of letting the
            // peer reject the frame (ParseUDPMessage requires ≥1 data byte).
            return Err(Error::new(ErrorKind::InvalidFrame, "empty udp payload"));
        }
        if let Some(mtu) = proactive_mtu(msg.size(), self.udp_mtu) {
            return self.send_fragmented(msg, Some(mtu));
        }
        let buf = frame::encode_udp_message(msg)?;
        match self.conn.send_datagram(Bytes::from(buf)) {
            Ok(()) => Ok(()),
            Err(quinn::SendDatagramError::TooLarge) => self.send_fragmented(msg, None),
            Err(e) => Err(map_send_error(e)),
        }
    }

    /// Reference fragment path: fresh random PacketID, split to `configured`
    /// (проактивный порог) либо к ТЕКУЩЕМУ лимиту датаграмм пира
    /// (`max_datagram_size` tracks PMTU/peer limits). Fragment-отправка
    /// слишком большого фрагмента: референс `packet.go:206-213` — при
    /// `DatagramTooLarge` ре-фрагментация по лимиту из ошибки; здесь —
    /// повторный проход по адаптивному пути (`configured = None`).
    fn send_fragmented(&self, msg: &UdpMessage, configured: Option<usize>) -> Result<()> {
        let max = match configured {
            Some(mtu) => mtu,
            None => self
                .conn
                .max_datagram_size()
                .ok_or(Error::new(ErrorKind::Unsupported, "datagram size unknown"))?,
        };
        let mut frag_msg = msg.clone();
        frag_msg.packet_id = random_packet_id(&self.rng)?;
        let frags = frag::fragment(&frag_msg, max).ok_or(Error::new(
            ErrorKind::InvalidFrame,
            "message too large to fragment",
        ))?;
        for f in &frags {
            let buf = frame::encode_udp_message(f)?;
            match self.conn.send_datagram(Bytes::from(buf)) {
                Ok(()) => {}
                Err(quinn::SendDatagramError::TooLarge) if configured.is_some() => {
                    // Проактивный порог выше реального лимита пути —
                    // референс ре-фрагментирует по лимиту из ошибки.
                    return self.send_fragmented(msg, None);
                }
                Err(e) => return Err(map_send_error(e)),
            }
        }
        Ok(())
    }
}

/// Proactive fragmentation decision (референс `packet.go:201`:
/// `buffer.Len() > c.udpMTU - message.headerSize()` ⇔ серилизованный
/// размер сообщения > порога). `None` = целое сообщение.
fn proactive_mtu(msg_size: usize, configured: Option<usize>) -> Option<usize> {
    configured.filter(|mtu| msg_size > *mtu)
}

/// Reference `uint16(rand.Intn(0xFFFF)) + 1`: uniform over [1, 65535].
/// Rejection-sampled from CSPRNG bytes (unbiased; matches the reference
/// distribution exactly).
fn random_packet_id(rng: &Mutex<Box<dyn Rng + Send>>) -> Result<u16> {
    let mut rng = rng
        .lock()
        .map_err(|_| Error::new(ErrorKind::Io, "rng lock poisoned"))?;
    loop {
        let mut b = [0u8; 2];
        rng.fill_random(&mut b)?;
        let v = u16::from_be_bytes(b);
        if v < 65535 {
            return Ok(v + 1);
        }
        // v == 65535 rejected (1/65536 probability) — keeps uniformity.
    }
}

// ---------------------------------------------------------------------------
// Session manager
// ---------------------------------------------------------------------------

/// Per-connection UDP session manager (reference `udpSessionManager`).
pub struct UdpSessionManager {
    conn: quinn::Connection,
    sessions: Arc<Mutex<HashMap<u32, tokio::sync::mpsc::Sender<UdpMessage>>>>,
    next_id: AtomicU32,
    send_ctx: Arc<UdpSendContext>,
    dispatch_task: Option<tokio::task::JoinHandle<()>>,
}

impl UdpSessionManager {
    /// Spawn the manager with production randomness (OsRng). Requires a
    /// tokio runtime context (spawns the dispatch task, reference `go m.run()`).
    /// `udp_mtu` — проактивный порог фрагментации (Mihomo `udp-mtu`).
    pub(crate) fn spawn(conn: quinn::Connection, udp_mtu: Option<usize>) -> Arc<Self> {
        Self::spawn_with(conn, udp_mtu, Box::new(OsRng))
    }

    /// Spawn with an injected randomness source (tests).
    pub fn spawn_with(
        conn: quinn::Connection,
        udp_mtu: Option<usize>,
        rng: Box<dyn Rng + Send>,
    ) -> Arc<Self> {
        let sessions: Arc<Mutex<HashMap<u32, tokio::sync::mpsc::Sender<UdpMessage>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let dispatch_conn = conn.clone();
        let dispatch_sessions = sessions.clone();
        let task = tokio::spawn(async move {
            dispatch_loop(dispatch_conn, dispatch_sessions).await;
        });
        let send_ctx = Arc::new(UdpSendContext {
            // quinn::Connection — лёгкий Arc-хендл; клон для send-контекста.
            conn: conn.clone(),
            rng: Mutex::new(rng),
            udp_mtu,
        });
        Arc::new(Self {
            conn,
            sessions,
            next_id: AtomicU32::new(1),
            send_ctx,
            dispatch_task: Some(task),
        })
    }

    /// Register a new UDP session (reference `NewUDP()`): sequential
    /// SessionID starting at 1.
    pub fn new_session(&self) -> Result<UdpSession> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::mpsc::channel(SESSION_CHANNEL_SIZE);
        self.sessions
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "session map poisoned"))?
            .insert(id, tx);
        Ok(UdpSession {
            id,
            rx,
            defragger: Defragger::new(),
            sessions: self.sessions.clone(),
            send_ctx: self.send_ctx.clone(),
        })
    }

    /// Number of live sessions (reference `Count()`).
    pub fn session_count(&self) -> usize {
        self.sessions.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// The underlying QUIC connection (diagnostics).
    pub fn conn(&self) -> &quinn::Connection {
        &self.conn
    }
}

impl Drop for UdpSessionManager {
    fn drop(&mut self) {
        // Stop the dispatch task; dropping it releases the conn clone.
        if let Some(task) = self.dispatch_task.take() {
            task.abort();
        }
    }
}

impl std::fmt::Debug for UdpSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSessionManager")
            .field("sessions", &self.session_count())
            .finish_non_exhaustive()
    }
}

/// Dispatch loop: read datagrams → parse → route by SessionID (reference
/// `udpSessionManager.run` + `feed`).
async fn dispatch_loop(
    conn: quinn::Connection,
    sessions: Arc<Mutex<HashMap<u32, tokio::sync::mpsc::Sender<UdpMessage>>>>,
) {
    loop {
        let datagram = match conn.read_datagram().await {
            Ok(d) => d,
            // Connection lost/closed → manager stops (reference: return err).
            Err(_) => break,
        };
        // Malformed datagram → drop, survive (documented deviation).
        let msg = match frame::decode_udp_message(&datagram) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if let Ok(map) = sessions.lock()
            && let Some(tx) = map.get(&msg.session_id)
        {
            // Full channel → drop (reference drop-on-full semantics).
            let _ = tx.try_send(msg);
        }
        // Unknown session → ignore (reference).
    }
}

// ---------------------------------------------------------------------------
// Session handle
// ---------------------------------------------------------------------------

/// A received UDP payload and its destination address string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpRecv {
    /// Reassembled payload (never empty — frames require ≥1 data byte).
    pub data: Vec<u8>,
    /// Destination "host:port" string from the message header.
    pub addr: String,
}

/// One UDP session (reference `udpConn`): sequential SessionID, its own
/// defragmenter, synchronous send with auto-fragmentation.
pub struct UdpSession {
    id: u32,
    rx: tokio::sync::mpsc::Receiver<UdpMessage>,
    defragger: Defragger,
    sessions: Arc<Mutex<HashMap<u32, tokio::sync::mpsc::Sender<UdpMessage>>>>,
    send_ctx: Arc<UdpSendContext>,
}

impl UdpSession {
    /// Session identifier (u32, sequential from 1).
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Receive the next COMPLETE (defragmented) message. Blocks until one
    /// arrives or the session/connection closes (reference `Receive()`).
    pub async fn recv(&mut self) -> Result<UdpRecv> {
        loop {
            let msg = self
                .rx
                .recv()
                .await
                .ok_or(Error::new(ErrorKind::Closed, "udp session closed"))?;
            if let Some(df) = self.defragger.feed(&msg) {
                return Ok(UdpRecv {
                    data: df.data,
                    addr: df.addr,
                });
            }
            // Incomplete fragment set — wait for the rest.
        }
    }

    /// Send one UDP message to `addr` ("host:port"). Synchronous: quinn
    /// datagram send is non-blocking (unreliable, oldest-discarded queue —
    /// same semantics as the reference quic-go SendDatagram). Oversized
    /// messages fragment automatically under a fresh random PacketID.
    pub fn send(&mut self, data: &[u8], addr: &str) -> Result<()> {
        let addr_len = addr.len();
        if addr_len == 0 || addr_len > MAX_MESSAGE_LENGTH {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "address length out of range",
            ));
        }
        let msg = UdpMessage {
            session_id: self.id,
            packet_id: 0, // reference: unfragmented → PacketID 0
            frag_id: 0,
            frag_count: 1,
            addr: addr.to_owned(),
            data: data.to_vec(),
        };
        self.send_ctx.send_message(&msg)
    }

    /// Deregister the session (reference `Close()`). In-flight messages
    /// already queued remain receivable until the handle is dropped.
    pub fn close(self) {
        deregister(&self.sessions, self.id);
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        deregister(&self.sessions, self.id);
    }
}

impl std::fmt::Debug for UdpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSession").field("id", &self.id).finish()
    }
}

fn deregister(sessions: &Arc<Mutex<HashMap<u32, tokio::sync::mpsc::Sender<UdpMessage>>>>, id: u32) {
    if let Ok(mut map) = sessions.lock() {
        map.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::proactive_mtu;

    /// Референс `packet.go:201`: `buffer.Len() > c.udpMTU - headerSize()`
    /// ⇔ серилизованный размер > порога → проактивная фрагментация.
    #[test]
    fn proactive_mtu_decision() {
        // Порог не задан — всегда адаптивный путь (целое сообщение).
        assert_eq!(proactive_mtu(5000, None), None);
        // Задан порог: размер ≤ порога — целое сообщение.
        assert_eq!(proactive_mtu(1197, Some(1197)), None);
        assert_eq!(proactive_mtu(100, Some(1197)), None);
        // Размер > порога — проактивная фрагментация по порогу.
        // Граница: ровно порог+1 (сериализация = header + payload).
        assert_eq!(proactive_mtu(1198, Some(1197)), Some(1197));
        assert_eq!(proactive_mtu(5000, Some(1197)), Some(1197));
        // Нулевой порог задан — любое непустое сообщение фрагментируется
        // (валидация диапазона — на стороне диспетчера, крейт не молчит).
        assert_eq!(proactive_mtu(1, Some(0)), Some(0));
    }
}
