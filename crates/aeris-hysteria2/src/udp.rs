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
}

impl UdpSendContext {
    /// Send one message with the reference `Send()` semantics: try the whole
    /// message first (PacketID=0); on `TooLarge`, re-send fragmented under a
    /// fresh random PacketID (1..=0xFFFF).
    fn send_message(&self, msg: &UdpMessage) -> Result<()> {
        if msg.data.is_empty() {
            // Documented deviation: reject locally instead of letting the
            // peer reject the frame (ParseUDPMessage requires ≥1 data byte).
            return Err(Error::new(ErrorKind::InvalidFrame, "empty udp payload"));
        }
        let buf = frame::encode_udp_message(msg)?;
        match self.conn.send_datagram(Bytes::from(buf)) {
            Ok(()) => Ok(()),
            Err(quinn::SendDatagramError::TooLarge) => self.send_fragmented(msg),
            Err(e) => Err(map_send_error(e)),
        }
    }

    /// Reference fragment path: fresh random PacketID, split to the peer's
    /// CURRENT datagram limit (`max_datagram_size` tracks PMTU/peer limits).
    fn send_fragmented(&self, msg: &UdpMessage) -> Result<()> {
        // J (D-54 б3): ветка None недостижима — `send_fragmented` вызывается
        // лишь по `SendDatagramError::TooLarge`, который по устройству quinn
        // (datagrams.rs::send) означает, что `max_size()` был Some на момент
        // первого send; `max_datagram_size()` становится None только при
        // исчезновении транспортного параметра `max_datagram_frame_size` пира,
        // что посередине соединения невозможно. Защитный fail-closed страж.
        let max = self
            .conn
            .max_datagram_size()
            .ok_or(Error::new(ErrorKind::Unsupported, "datagram size unknown"))?;
        let mut frag_msg = msg.clone();
        frag_msg.packet_id = random_packet_id(&self.rng)?;
        let frags = frag::fragment(&frag_msg, max).ok_or(Error::new(
            ErrorKind::InvalidFrame,
            "message too large to fragment",
        ))?;
        for f in &frags {
            let buf = frame::encode_udp_message(f)?;
            self.conn
                .send_datagram(Bytes::from(buf))
                .map_err(map_send_error)?;
        }
        Ok(())
    }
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
    pub(crate) fn spawn(conn: quinn::Connection) -> Arc<Self> {
        Self::spawn_with(conn, Box::new(OsRng))
    }

    /// Spawn with an injected randomness source (tests).
    pub fn spawn_with(conn: quinn::Connection, rng: Box<dyn Rng + Send>) -> Arc<Self> {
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
    use super::*;
    use crate::test_harness::{self, LcgRng, SeqRng};
    use std::time::Duration;

    /// Rng, паникующий при fill_random — для отравления мьютекса.
    struct PanickingRng;

    impl Rng for PanickingRng {
        fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
            panic!("намеренная паника для отравления мьютекса");
        }
    }

    fn boxed(rng: impl Rng + Send + 'static) -> Mutex<Box<dyn Rng + Send>> {
        Mutex::new(Box::new(rng))
    }

    // --- random_packet_id ---

    #[test]
    fn random_packet_id_rejects_65535_then_returns_next() {
        // Первый рисунок [0xff,0xff] = 65535 → отбраковка; второй
        // [0x00,0x01] = 1 → возвращает 2 (детерминированно).
        let rng = boxed(SeqRng::new(&[&[0xff, 0xff], &[0x00, 0x01]]));
        assert_eq!(random_packet_id(&rng).unwrap(), 2);
    }

    #[test]
    fn random_packet_id_range_is_one_to_65535() {
        // v ∈ [0, 65534] → v+1 ∈ [1, 65535]; никогда 0, никогда > 65535.
        let rng = boxed(LcgRng(9));
        for _ in 0..2000 {
            let id = random_packet_id(&rng).unwrap();
            assert!((1..=65535).contains(&id), "id {id} вне [1, 65535]");
        }
    }

    #[test]
    fn random_packet_id_rng_lock_poisoned() {
        let rng = boxed(PanickingRng);
        // Паника под захватом мьютекса → отравление.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = rng.lock().unwrap();
            let _ = guard.fill_random(&mut [0u8; 2]);
        }));
        let err = random_packet_id(&rng).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "rng lock poisoned");
    }

    // --- send-валидация (синхронно, без сервера) ---

    #[tokio::test]
    async fn send_validates_payload_and_addr() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(16)));
        let mut session = manager.new_session().unwrap();
        // Пустой payload → InvalidFrame (отклонение: отказ локально).
        let err = session.send(b"", "127.0.0.1:80").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
        assert_eq!(err.detail(), "empty udp payload");
        // Пустой адрес → InvalidAddress.
        let err = session.send(b"x", "").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidAddress);
        assert_eq!(err.detail(), "address length out of range");
        // Адрес > MAX_MESSAGE_LENGTH → InvalidAddress.
        let long = "a".repeat(frame::MAX_MESSAGE_LENGTH + 1);
        let err = session.send(b"x", &long).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidAddress);
        drop(pair);
    }

    #[tokio::test]
    async fn send_fragment_impossible_message_rejected() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(17)));
        let mut session = manager.new_session().unwrap();
        let max = pair
            .client
            .max_datagram_size()
            .expect("поддержка датаграмм");
        // Адрес длиной MAX_ADDRESS_LENGTH → header_size = 8 + 2 + 2048 = 2058.
        // При max < 2058 фрагментация невозможна (header ≥ лимит) → fragment
        // возвращает None → "message too large to fragment".
        assert!(
            max < 2058,
            "предположение теста: max_datagram_size {max} < 2058 (loopback MTU)"
        );
        let long_addr = "a".repeat(frame::MAX_ADDRESS_LENGTH);
        let err = session.send(b"x", &long_addr).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
        assert_eq!(err.detail(), "message too large to fragment");
        drop(pair);
    }

    #[tokio::test]
    async fn send_unsupported_by_peer_when_server_disables_datagrams() {
        // Серверный транспорт: `datagram_receive_buffer_size(None)` → сервер
        // НЕ анонсирует `max_datagram_frame_size` → клиентский
        // `max_datagram_size()` = None → `send_datagram` →
        // UnsupportedByPeer → map_send_error → Unsupported (реальный
        // сценарий: сервер разрешил UDP-заголовком, но QUIC-датаграммы не
        // поддерживает).
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.datagram_receive_buffer_size(None);
        let pair =
            test_harness::quinn_pair_with_both(quinn::TransportConfig::default(), server_transport)
                .await;
        assert!(pair.client.max_datagram_size().is_none());
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(18)));
        let mut session = manager.new_session().unwrap();
        let err = session.send(b"x", "127.0.0.1:80").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        assert_eq!(err.detail(), "datagrams not supported by peer");
        drop(pair);
    }

    // --- сессии: id, count, deregister ---

    #[tokio::test]
    async fn session_ids_sequential_and_deregister() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(18)));
        let s1 = manager.new_session().unwrap();
        let s2 = manager.new_session().unwrap();
        assert_eq!((s1.id(), s2.id()), (1, 2), "id последовательны от 1");
        assert_eq!(manager.session_count(), 2);
        s1.close(); // consumes
        assert_eq!(manager.session_count(), 1, "close дерегистрирует");
        drop(s2); // Drop дерегистрирует
        assert_eq!(manager.session_count(), 0);
        // conn() — доступ к соединению.
        assert_eq!(
            manager.conn().remote_address(),
            pair.client.remote_address()
        );
        drop(pair);
    }

    #[tokio::test]
    async fn new_session_map_poisoned() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(19)));
        let sessions = manager.sessions.clone();
        // Паника под захватом карты сессий → отравление.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = sessions.lock().unwrap();
            panic!("отравление карты сессий");
        }));
        let err = manager.new_session().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "session map poisoned");
        // session_count при отравленной карте → 0 (ветка unwrap_or).
        assert_eq!(manager.session_count(), 0);
        drop(pair);
    }

    #[tokio::test]
    async fn recv_returns_closed_when_sender_removed() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(20)));
        let mut session = manager.new_session().unwrap();
        let id = session.id();
        // Sender удаляется из карты (канал закрывается) → recv() → Closed.
        manager.sessions.lock().unwrap().remove(&id);
        let err = tokio::time::timeout(Duration::from_secs(5), session.recv())
            .await
            .expect("recv завис")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "udp session closed");
        drop(pair);
    }

    // --- roundtrip ---

    #[tokio::test]
    async fn send_recv_roundtrip_unfragmented() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(21)));
        let mut session = manager.new_session().unwrap();
        assert_eq!(session.id(), 1);

        // Пир: читает датаграмм, проверяет, эхо-ответит тем же session_id.
        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            let d = server_conn.read_datagram().await.expect("датаграмм");
            let msg = frame::decode_udp_message(&d).expect("decode");
            assert_eq!(msg.session_id, 1);
            assert_eq!(msg.addr, "127.0.0.1:80");
            assert_eq!(msg.data, b"hello");
            let resp = frame::UdpMessage {
                session_id: 1,
                packet_id: 0,
                frag_id: 0,
                frag_count: 1,
                addr: "client-response".into(),
                data: b"world".to_vec(),
            };
            let buf = frame::encode_udp_message(&resp).unwrap();
            server_conn.send_datagram(Bytes::from(buf)).unwrap();
        });

        session.send(b"hello", "127.0.0.1:80").unwrap();
        let recv = tokio::time::timeout(Duration::from_secs(10), session.recv())
            .await
            .expect("recv timeout")
            .expect("recv ok");
        assert_eq!(recv.data, b"world");
        assert_eq!(recv.addr, "client-response");
        handle.await.unwrap();
        drop(pair);
    }

    #[tokio::test]
    async fn oversized_send_fragments_and_peer_reassembles() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(22)));
        let mut session = manager.new_session().unwrap();
        let max = pair
            .client
            .max_datagram_size()
            .expect("поддержка датаграмм");
        // Payload, заведомо требующий фрагментации (несколько датаграмм).
        let payload: Vec<u8> = (0..(max * 3)).map(|i| (i % 251) as u8).collect();

        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            let mut defrag = Defragger::new();
            loop {
                let d = server_conn.read_datagram().await.expect("датаграмм");
                let msg = frame::decode_udp_message(&d).expect("decode");
                assert_eq!(msg.session_id, 1);
                if let Some(full) = defrag.feed(&msg) {
                    return (full.data, full.addr);
                }
            }
        });

        session.send(&payload, "127.0.0.1:53").unwrap();
        let (data, addr) = tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("реассембли timeout")
            .expect("паника сервера");
        assert_eq!(data, payload, "дефрагментация вернула исходный payload");
        assert_eq!(addr, "127.0.0.1:53");
        drop(pair);
    }

    #[tokio::test]
    async fn dispatch_drops_malformed_and_unknown_session() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(23)));
        let mut session = manager.new_session().unwrap();
        assert_eq!(session.id(), 1);

        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            // (a) Битый датаграмм (< 8 байт) → decode ошибка → дроп, менеджер жив.
            server_conn
                .send_datagram(Bytes::from_static(&[1, 2, 3, 4]))
                .unwrap();
            // (b) Валидный, но неизвестная сессия (id=999) → игнор.
            let unknown = frame::UdpMessage {
                session_id: 999,
                packet_id: 0,
                frag_id: 0,
                frag_count: 1,
                addr: "x".into(),
                data: vec![0xee],
            };
            server_conn
                .send_datagram(Bytes::from(frame::encode_udp_message(&unknown).unwrap()))
                .unwrap();
            // (c) Валидный, сессия 1 → доставляется.
            let known = frame::UdpMessage {
                session_id: 1,
                packet_id: 0,
                frag_id: 0,
                frag_count: 1,
                addr: "y".into(),
                data: vec![0x42],
            };
            server_conn
                .send_datagram(Bytes::from(frame::encode_udp_message(&known).unwrap()))
                .unwrap();
        });

        let recv = tokio::time::timeout(Duration::from_secs(10), session.recv())
            .await
            .expect("timeout")
            .expect("валидный датаграмм должен быть доставлен");
        assert_eq!(recv.data, vec![0x42]);
        assert_eq!(recv.addr, "y");
        // Менеджер выжил (битый/неизвестный не убили его).
        assert_eq!(manager.session_count(), 1);
        handle.await.unwrap();
        drop(pair);
    }

    #[tokio::test]
    async fn debug_impls_show_structure() {
        let pair = test_harness::quinn_pair().await;
        let manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(24)));
        let session = manager.new_session().unwrap();
        let mgr_dbg = format!("{manager:?}");
        assert!(mgr_dbg.contains("sessions"), "{mgr_dbg}");
        let sess_dbg = format!("{session:?}");
        assert!(sess_dbg.contains("id"), "{sess_dbg}");
        drop(pair);
    }

    /// `dispatch_loop` завершается при закрытии соединения (udp.rs:220
    /// `Err(_) => break`): `read_datagram` после close возвращает ошибку,
    /// цикл выходит. Клон JoinHandle подтверждает, что задача именно
    /// завершилась (а не висела до abort менеджера).
    #[tokio::test]
    async fn dispatch_loop_exits_on_connection_close() {
        let pair = test_harness::quinn_pair().await;
        let mut manager = UdpSessionManager::spawn_with(pair.client.clone(), Box::new(LcgRng(31)));
        // Забираем хэндл из менеджера (Drop тогда не абортит задачу):
        // JoinHandle в этой версии tokio не Clone.
        let handle = Arc::get_mut(&mut manager)
            .expect("единственная сильная ссылка")
            .dispatch_task
            .take()
            .expect("dispatch task");
        // Закрытие соединения → read_datagram Err → break.
        pair.client.close(quinn::VarInt::from_u32(0), b"");
        // Задача обязана завершиться в bounded-время (иначе — зависание).
        let join = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("dispatch loop не завершился после close");
        assert!(join.is_ok(), "dispatch-задача завершилась штатно");
        drop(pair);
    }
}
