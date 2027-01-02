//! C.7d4b: the TUN bridge — the production [`ProxyDialer`] over the
//! async VLESS sessions (contract decisions 5-7 of the d4b slice).
//!
//! # Architecture
//!
//! The pipeline's dialer trait is synchronous (the pump grid is a
//! synchronous step); the VLESS sessions are async. The bridge spans
//! the two worlds with ONE session pair per flow direction-set:
//!
//! - [`VlessTunDialer`] resolves the proxy name to a node template
//!   ([`NodeSpec`]), overrides the target with the flow's destination
//!   (the dialer forms the target from the IP — `IpAddr::to_string`
//!   round-trips through `target_address`), and dials through
//!   [`aeris_connect::connect_node`] / [`aeris_connect::connect_node_udp`]
//!   with `Handle::block_on`.
//! - The session splits into its concurrent halves
//!   ([`aeris_vless::client::VlessSession::split`] — C.7d4b part A);
//!   an uplink task and a downlink task drive the halves.
//! - The tasks and the synchronous handles ride bounded queues: the
//!   uplink queue carries pipeline writes toward the proxy, the
//!   downlink queue carries proxy responses back. The handles are the
//!   trait products ([`BridgeTcpSession`] / [`BridgeUdpSession`]).
//!
//! # Semantics mapping (the contract decision 3 alignment)
//!
//! - `write_payload` / `send_payload`: `try_send` into the uplink
//!   queue. A FULL queue maps to `WouldBlock` (backpressure — the
//!   pipeline closes the session / evicts the path); a closed task
//!   maps to `BrokenPipe`.
//! - `read_response` / `recv_response`: `try_recv` from the downlink
//!   queue. `Empty` maps to `Ok(0)` — "nothing pending right now"
//!   (the C.7d4b decision 3 semantics BOTH the pipeline and the bridge
//!   share). `Disconnected` (the downlink task exited: EOF or write
//!   error) maps to `Err` — the pipeline closes the session / evicts
//!   the path. Queued messages survive the task exit: the pipeline
//!   drains the remaining responses before the close surfaces.
//!
//! # Shutdown discipline (RAII)
//!
//! Dropping a handle fires the shutdown broadcast: the downlink task's
//! blocked read cancels (safe — the session is being discarded, no
//! data loss), the uplink task ends, both halves drop and the
//! transport closes. The tasks also broadcast on their own exit paths
//! (uplink write error, downlink EOF) so the pair dies together
//! instead of lingering.
//!
//! # Boundaries (documented limitations)
//!
//! - C.7d4b decision 7: the synchronous dial methods run
//!   `Handle::block_on` — legal ONLY from a non-worker thread of the
//!   runtime (the d4a loop runs the pumps on a dedicated std::thread).
//!   Calling a bridge dial from a tokio worker thread would panic —
//!   the documented boundary, not a hidden fallback.
//! - The caller keeps the runtime alive for the dialer's lifetime (the
//!   composition owns both; the runtime must outlive the dialer).
//! - Downlink backpressure: the downlink task blocks on a FULL
//!   downlink queue (standard flow control — the unread proxy data
//!   buffers toward the server's TCP window). The pipeline's poll
//!   phase drains every cached session each step, so the stall is
//!   bounded by one step.
//! - UDP first-destination binding stays a PIPELINE concern (contract
//!   decision 6 — the `UdpFlowKey` cache dials once per flow); the
//!   dialer itself is stateless per dial.
//! - The composition from the config document (ConfigDocument →
//!   dialer, RuleChain/GroupSet assembly) is P3-E.
//!
//! # Task observability
//!
//! [`spawn_tcp_bridge`] / [`spawn_udp_bridge`] return the session plus
//! the named task join handles: the production dialer drops them (the
//! tasks detach), the tests await them for deterministic exit
//! observation.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use crate::node_pools::NodePoolRegistry;
use crate::tun_pipeline::{ProxyDialTarget, ProxyDialer, TcpProxySession, UdpProxySession};
use aeris_connect::{
    NodeSpec, SmuxDialer, SmuxTcpReadHalf, SmuxTcpWriteHalf, SmuxUdpReadHalf, SmuxUdpWriteHalf,
    TargetSpec, XhttpPool, connect_node, connect_node_carried, connect_node_udp,
    connect_node_udp_carried, connect_node_xudp, connect_node_xudp_carried,
};
use aeris_transport::Transport;
use aeris_vless::client::{VlessReadHalf, VlessUdpReadHalf, VlessUdpWriteHalf, VlessWriteHalf};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Handle;
use tokio::sync::{
    broadcast,
    mpsc::{self, Receiver, Sender, error::TryRecvError, error::TrySendError},
};
use tokio::task::JoinHandle;

/// The default per-direction queue depth (mirrors the pipeline caps —
/// 64 messages): the memory bound is depth × message size per session
/// per direction; the queues ride bounded channels (backpressure, not
/// unbounded buffering).
pub const DEFAULT_QUEUE_DEPTH: usize = 64;

/// The downlink read buffer of the TCP bridge tasks: pairs with the
/// pipeline's `TCP_READ_BUF` (64 KiB) — a response chunk never exceeds
/// the pipeline read buffer (the [`BridgeTcpSession::read_response`]
/// pairing is documented there).
const TCP_DOWNLINK_BUF: usize = 64 * 1024;

/// The downlink buffer of the UDP bridge tasks: the VLESS datagram
/// framing caps a datagram at `u16::MAX` (the codec refuses longer).
const UDP_DOWNLINK_BUF: usize = u16::MAX as usize;

/// The shared channel bundle a bridge session rides.
#[derive(Debug)]
struct BridgeHandles {
    /// Pipeline writes toward the proxy (the uplink task consumes).
    uplink_tx: Sender<Vec<u8>>,
    /// Proxy responses toward the pipeline (the downlink task produces).
    downlink_rx: Receiver<Vec<u8>>,
    /// The shutdown broadcast (the handle Drop fires it; the tasks
    /// also fire it on their own exit paths).
    shutdown_tx: broadcast::Sender<()>,
}

impl Drop for BridgeHandles {
    fn drop(&mut self) {
        // Wake both tasks: the downlink read cancels (safe — the
        // session is being discarded), the uplink ends (its sender
        // drops with the bundle anyway; the broadcast makes the wake
        // immediate even mid-write).
        let _ = self.shutdown_tx.send(());
    }
}

/// Map a full/closed uplink queue onto the io error kinds the pipeline
/// treats as session close (contract decision 3): `WouldBlock` is the
/// backpressure signal, `BrokenPipe` the dead-task signal.
fn map_try_send(err: TrySendError<Vec<u8>>) -> io::Error {
    match err {
        TrySendError::Full(_) => io::Error::new(
            io::ErrorKind::WouldBlock,
            "bridge uplink queue full (backpressure)",
        ),
        TrySendError::Closed(_) => {
            io::Error::new(io::ErrorKind::BrokenPipe, "bridge session closed")
        }
    }
}

/// Copy one queued message into the caller buffer; the pipeline pairs
/// its 64 KiB read buffer with the bridge downlink buffers (TCP:
/// `TCP_DOWNLINK_BUF`, UDP: datagrams ≤ `u16::MAX`) — truncation is
/// unreachable for the pipeline caller.
fn copy_message(msg: &[u8], buf: &mut [u8]) -> usize {
    debug_assert!(msg.len() <= buf.len(), "the buffer pairing holds");
    let n = msg.len().min(buf.len());
    buf[..n].copy_from_slice(&msg[..n]);
    n
}

// ---------------------------------------------------------------------------
// Обобщение полов мостовых задач (C8, срез 12-41d): тела задач
// сессионно-агностичны — половины VLESS-сессии и половины обёртки
// sing-mux реализуют одни и те же трейты. Boxed-будущие (НЕ RPITIT):
// дисциплина `tokio::select!` внутри задач и независимость сигнатур
// импл (дом решения оркестратора 12-41d).
// ---------------------------------------------------------------------------

/// Read-половина TCP-моста: одно чтение данных цели. Бокс-будущее
/// `Send` — дисциплина `Handle::spawn` мостовых задач.
/// Чтение мостовой половины (срез 12-50A P6: `pub(crate)` — обобщённый
/// фетч-провод `fetch_dialer` консумирует трейт наравне с мостовыми
/// задачами: обе половины-семейства (VLESS-сессия, smux-обёртка) его
/// реализуют).
pub(crate) trait BridgeTcpReader: Send + 'static {
    /// Прочитать до `buf.len()` байт (нативная семантика половины).
    fn bridge_read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;
}

/// Write-половина TCP-моста: одна частичная запись (луп задачи
/// дожимает до конца — дисциплина частичной записи C.7d4b).
/// Запись мостовой половины (срез 12-50A P6: `pub(crate)` — прецедент
/// [`BridgeTcpReader`]).
pub(crate) trait BridgeTcpWriter: Send + 'static {
    /// Записать фрагмент данных цели.
    fn bridge_write<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;
}

/// Read-половина UDP-моста: одна датаграмма.
pub(crate) trait BridgeUdpReader: Send + 'static {
    /// Принять одну датаграмму (фрейминг-семантика половины).
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;
}

/// Write-половина UDP-моста: одна датаграмма (атомарность —
/// владение половиной одной задачей).
pub(crate) trait BridgeUdpWriter: Send + 'static {
    /// Отправить одну датаграмму.
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
}

/// Копия датаграммы в буфер моста — общий хелпер контракта
/// [`BridgeUdpReader`] (обобщение пяти приватных копий диалеров
/// носителей: `vmess_dialer`/`trojan_dialer`/`anytls_dialer`/
/// `hysteria2_dialer`/`tuic_dialer` — срез фоллоу-аута 01.01,
/// гигиена AGENTS §3.3 «Не оставлять дублирующий код»).
/// Мост-контракт несёт ТОЛЬКО payload; датаграмма длиннее буфера
/// обрезается (граница моста — TUN-MTU, на порядок меньше потолков
/// UDP-сообщений носителей: VMess — 64 KiB, Trojan — 8192,
/// AnyTLS UoT — u16, Hysteria2/TUIC — датаграммы QUIC).
pub(crate) fn copy_datagram(datagram: &[u8], buf: &mut [u8]) -> usize {
    let n = datagram.len().min(buf.len());
    buf[..n].copy_from_slice(&datagram[..n]);
    n
}

impl<S> BridgeTcpReader for VlessReadHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.read(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

impl<S> BridgeTcpWriter for VlessWriteHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_write<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.write(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

impl<S> BridgeUdpReader for VlessUdpReadHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.recv_datagram(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

impl<S> BridgeUdpWriter for VlessUdpWriteHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send_datagram(payload)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

impl BridgeTcpReader for SmuxTcpReadHalf {
    fn bridge_read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(self.read(buf))
    }
}

impl BridgeTcpWriter for SmuxTcpWriteHalf {
    fn bridge_write<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(self.write(buf))
    }
}

impl BridgeUdpReader for SmuxUdpReadHalf {
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(self.recv_datagram(buf))
    }
}

impl BridgeUdpWriter for SmuxUdpWriteHalf {
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(self.send_datagram(payload))
    }
}

// XUDP-половины vless (срез 12-44 P2 — третий имплементатор наравне
// с VLESS/smux, дисциплина C8): одна датаграмма = один XUDP-фрейм.
impl<S> BridgeUdpReader for aeris_connect::vless_xudp::VlessXudpReadHalf<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.recv_datagram(buf)
                .await
                .map_err(|err| io::Error::other(err.message()))
        })
    }
}

impl<S> BridgeUdpWriter for aeris_connect::vless_xudp::VlessXudpWriteHalf<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send_datagram(payload)
                .await
                .map_err(|err| io::Error::other(err.message()))
        })
    }
}

/// Есть ли у ноды-шаблона АКТИВНЫЙ `smux`-блок (C8): прямые пути
/// идут через пул; каскадные пути — честный отказ (док модуля).
fn smux_active(spec: &NodeSpec) -> bool {
    spec.smux.as_ref().is_some_and(|options| options.enabled)
}

/// Общие задачи мостовой пары (взходящий путь:
/// очередь → запись сессии; нисходящий: чтение сессии → очередь) +
/// каналы + broadcast выключения. Половины — обобщённые трейты
/// ([`BridgeTcpReader`] / [`BridgeTcpWriter`]: половины VLESS-сессии
/// и половины обёртки sing-mux — C8). Владелец результатов решает,
/// что собрать из частей: [`BridgeTcpSession`] (синхронный хендл пайплайна)
/// или [`BridgeCarrierStream`](crate::carrier_stream) (асинхронный
/// каскадный стрим несущего — срез 12-40 C23c; мостовой сессии при
/// каскаде НЕТ — Drop-семантика [`BridgeHandles`] не возникает).
#[allow(clippy::type_complexity)]
fn bridge_task_pair<R, W>(
    handle: &Handle,
    reader: R,
    writer: W,
    queue_depth: usize,
) -> (
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
    broadcast::Sender<()>,
    JoinHandle<()>,
    JoinHandle<()>,
)
where
    R: BridgeTcpReader,
    W: BridgeTcpWriter,
{
    let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(queue_depth);
    let (downlink_tx, downlink_rx) = mpsc::channel::<Vec<u8>>(queue_depth);
    let (shutdown_tx, _) = broadcast::channel(1);

    // The uplink task: queue payloads toward the proxy write half.
    // (The task owns the ONLY receiver: its exit closes the channel —
    // the handle's next send surfaces BrokenPipe, no void writes.)
    let shutdown_tx_up = shutdown_tx.clone();
    let mut shutdown_rx_up = shutdown_tx.subscribe();
    let uplink_task = handle.spawn(async move {
        let mut writer = writer;
        let mut uplink_rx = uplink_rx;
        loop {
            tokio::select! {
                payload = uplink_rx.recv() => {
                    let Some(payload) = payload else { break };
                    // The partial-write discipline: advance by the
                    // returned byte count. `Ok(0)` on a nonempty buf
                    // would spin — treat it as a failure.
                    let mut off = 0;
                    let mut failed = false;
                    while off < payload.len() {
                        match writer.bridge_write(&payload[off..]).await {
                            Ok(0) => { failed = true; break; }
                            Ok(n) => off += n,
                            Err(_) => { failed = true; break; }
                        }
                    }
                    if failed {
                        // The session died: the post-loop broadcast
                        // wakes the downlink.
                        break;
                    }
                }
                // The handle dropped (or the peer task died): exit.
                _ = shutdown_rx_up.recv() => break,
            }
        }
        // Every exit path: the receiver drops with the task (the
        // handle's next send surfaces BrokenPipe) and the broadcast
        // wakes the downlink.
        let _ = shutdown_tx_up.send(());
    });

    // The downlink task: proxy responses toward the queue. A blocked
    // send on a FULL queue is the flow-control posture (the unread
    // proxy data buffers toward the server window); the send errors
    // when the handle drops (no stall past the handle's lifetime).
    let shutdown_tx_down = shutdown_tx.clone();
    let mut shutdown_rx_down = shutdown_tx.subscribe();
    let downlink_task = handle.spawn(async move {
        let mut reader = reader;
        let mut buf = vec![0u8; TCP_DOWNLINK_BUF];
        loop {
            tokio::select! {
                // The handle dropped: cancel the blocked read (safe —
                // the session is discarded, no data loss).
                _ = shutdown_rx_down.recv() => break,
                r = reader.bridge_read(&mut buf) => {
                    match r {
                        // EOF: the proxy closed the session.
                        Ok(0) => break,
                        Ok(n) => {
                            if downlink_tx.send(buf[..n].to_vec()).await.is_err() {
                                // The handle dropped mid-send.
                                break;
                            }
                        }
                        Err(_) => break, // the session died
                    }
                }
            }
        }
        // Every exit path: dropping `downlink_tx` surfaces the close
        // to the handle's next `try_recv` (after the queued messages
        // drain), and the broadcast wakes the uplink.
        drop(downlink_tx);
        let _ = shutdown_tx_down.send(());
    });

    (
        uplink_tx,
        downlink_rx,
        shutdown_tx,
        uplink_task,
        downlink_task,
    )
}

/// Spawn the TCP bridge task pair over an established session's split
/// halves (C.7d4b decision 5): the uplink task drives the write half
/// (the partial-write discipline — `VlessSession::write` advances by
/// the returned count), the downlink task drives the read half.
///
/// Returns the synchronous TCP handle plus the task join handles (the
/// production dialer drops them — the tasks detach; the tests await
/// them for deterministic exit observation).
pub(crate) fn spawn_tcp_bridge<R, W>(
    handle: &Handle,
    reader: R,
    writer: W,
    queue_depth: usize,
) -> (BridgeTcpSession, JoinHandle<()>, JoinHandle<()>)
where
    R: BridgeTcpReader,
    W: BridgeTcpWriter,
{
    let (uplink_tx, downlink_rx, shutdown_tx, uplink_task, downlink_task) =
        bridge_task_pair(handle, reader, writer, queue_depth);
    (
        BridgeTcpSession {
            handles: BridgeHandles {
                uplink_tx,
                downlink_rx,
                shutdown_tx,
            },
        },
        uplink_task,
        downlink_task,
    )
}

/// Каскадный стрим несущего vless (срез 12-40 C23c — каскад
/// `dialer-proxy`): ТЕ ЖЕ задачи моста (обобщённые трейты C8), но
/// владение очередей — в
/// [`BridgeCarrierStream`](crate::carrier_stream::BridgeCarrierStream)
/// (мостовой сессии нет — [`BridgeHandles`] не конструируется;
/// выключение задач гасит Drop каскадного стрима).
fn spawn_tcp_carrier<R, W>(
    handle: &Handle,
    reader: R,
    writer: W,
    queue_depth: usize,
) -> (
    crate::carrier_stream::BridgeCarrierStream,
    JoinHandle<()>,
    JoinHandle<()>,
)
where
    R: BridgeTcpReader,
    W: BridgeTcpWriter,
{
    let (uplink_tx, downlink_rx, shutdown_tx, uplink_task, downlink_task) =
        bridge_task_pair(handle, reader, writer, queue_depth);
    (
        crate::carrier_stream::BridgeCarrierStream::new(uplink_tx, downlink_rx, shutdown_tx),
        uplink_task,
        downlink_task,
    )
}

/// Spawn the UDP bridge task pair (the UDP mirror of
/// [`spawn_tcp_bridge`]): the uplink drives `send_datagram` (the
/// length-prefixed framing rides the half), the downlink drives
/// `recv_datagram` — one queued message per datagram (the boundaries
/// survive the queues). Половины — обобщённые трейты (C8: половины
/// обёртки sing-mux наравне с VLESS).
pub(crate) fn spawn_udp_bridge<R, W>(
    handle: &Handle,
    reader: R,
    writer: W,
    queue_depth: usize,
) -> (BridgeUdpSession, JoinHandle<()>, JoinHandle<()>)
where
    R: BridgeUdpReader,
    W: BridgeUdpWriter,
{
    let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(queue_depth);
    let (downlink_tx, downlink_rx) = mpsc::channel::<Vec<u8>>(queue_depth);
    let (shutdown_tx, _) = broadcast::channel(1);

    // The uplink task: queue datagrams toward the proxy write half.
    // (The single-receiver discipline — the TCP uplink mirror.)
    let shutdown_tx_up = shutdown_tx.clone();
    let mut shutdown_rx_up = shutdown_tx.subscribe();
    let uplink_task = handle.spawn(async move {
        let mut writer = writer;
        let mut uplink_rx = uplink_rx;
        loop {
            tokio::select! {
                payload = uplink_rx.recv() => {
                    let Some(payload) = payload else { break };
                    // A whole datagram per message (the framing is
                    // atomic inside the half). An empty payload is
                    // refused by the codec — fail-closed session death.
                    if writer.bridge_send_datagram(&payload).await.is_err() {
                        break;
                    }
                }
                _ = shutdown_rx_up.recv() => break,
            }
        }
        let _ = shutdown_tx_up.send(());
    });

    // The downlink task: one datagram per queued message.
    let shutdown_tx_down = shutdown_tx.clone();
    let mut shutdown_rx_down = shutdown_tx.subscribe();
    let downlink_task = handle.spawn(async move {
        let mut reader = reader;
        let mut buf = vec![0u8; UDP_DOWNLINK_BUF];
        loop {
            tokio::select! {
                _ = shutdown_rx_down.recv() => break,
                r = reader.bridge_recv_datagram(&mut buf) => {
                    match r {
                        Ok(n) => {
                            if downlink_tx
                                .send(buf[..n].to_vec())
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        // The datagram framing refuses zero-length /
                        // oversized payloads — any error closes.
                        Err(_) => break,
                    }
                }
            }
        }
        drop(downlink_tx);
        let _ = shutdown_tx_down.send(());
    });

    (
        BridgeUdpSession {
            handles: BridgeHandles {
                uplink_tx,
                downlink_rx,
                shutdown_tx,
            },
        },
        uplink_task,
        downlink_task,
    )
}

/// The synchronous TCP bridge handle (the [`ProxyDialer::Tcp`] product):
/// the pipeline writes/reads through the bounded queues; the trait
/// semantics ride the contract decision 3 alignment.
#[derive(Debug)]
pub struct BridgeTcpSession {
    handles: BridgeHandles,
}

impl TcpProxySession for BridgeTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        self.handles
            .uplink_tx
            .try_send(buf.to_vec())
            .map_err(map_try_send)
    }

    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.handles.downlink_rx.try_recv() {
            Ok(msg) => Ok(copy_message(&msg, buf)),
            // Nothing pending right now (the decision 3 semantics —
            // the pipeline poll phase drives the idle reads).
            Err(TryRecvError::Empty) => Ok(0),
            // The downlink task exited (EOF or write error): the
            // queued messages drained already; the session closes.
            Err(TryRecvError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "bridge session closed",
            )),
        }
    }
}

/// The synchronous UDP bridge handle (the [`ProxyDialer::Udp`]
/// product): one queued message per datagram (the boundaries survive).
#[derive(Debug)]
pub struct BridgeUdpSession {
    handles: BridgeHandles,
}

impl UdpProxySession for BridgeUdpSession {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        self.handles
            .uplink_tx
            .try_send(buf.to_vec())
            .map_err(map_try_send)
    }

    fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.handles.downlink_rx.try_recv() {
            Ok(msg) => Ok(copy_message(&msg, buf)),
            Err(TryRecvError::Empty) => Ok(0),
            Err(TryRecvError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "bridge path closed",
            )),
        }
    }
}

/// The production dialer (contract decision 5): proxy name → node
/// template → VLESS session → bridge task pair. The dialer holds the
/// runtime [`Handle`] (the composition owns the runtime and keeps it
/// alive — the documented boundary above) and dials through the
/// connect layer (`connect_node` / `connect_node_udp`). C8 (срез
/// 12-41d): ноды с активным `smux`-блоком диалются через нодный пул
/// sing-mux ([`SmuxDialer`]); каскадный путь + `smux` — КОНСУМИРУЕТСЯ
/// пулом цепочки (срез 12-50B; границы — док `aeris_connect::smux`).
pub struct VlessTunDialer {
    handle: Handle,
    /// The proxy-name → node-template map (the composition builds it
    /// from the config document — P3-E).
    nodes: HashMap<String, NodeSpec>,
    transport: Transport,
    tls: Arc<ClientConfig>,
    queue_depth: usize,
    /// Нодные пулы sing-mux (C8): ЛЕНИВАЯ сборка на имя ноды —
    /// underlying-фабрика привязана к шаблону ноды; лок реестра НЕ
    /// держится через точки ожидания (сборка синхронна); дисциплина
    /// гонки: `or_insert` сохраняет первый (проигравший пул дропается
    /// — `Client::drop` закрывает сессии).
    smux_pools: Mutex<HashMap<String, Arc<SmuxDialer>>>,
    /// Пер-нода TLS-конфиги (срез 12-43d P3/P4): ЛЕНИВАЯ сборка при
    /// АКТИВНЫХ TLS-переопределениях узла (trust/ech/shadow-tls —
    /// [`NodeSpec::tls_overrides_active`]); НЕактивный набор =
    /// общий [`VlessTunDialer::tls`] (нулевое изменение поведения).
    /// Дисциплина гонки — как у [`SmuxDialer`]-реестра: лок НЕ
    /// держится через точку ожидания (сборка асинхронна — ECH-резолв
    /// может диалиться); `or_insert` сохраняет первый.
    node_tls_cache: Mutex<HashMap<String, Arc<ClientConfig>>>,
    /// XMUX-пулы ног (паритет-фоллоу-ауты 4а+5б — mihomo `NewClient` @
    /// `vless.go:923`: клиент на outbound держит пул; 5б — решения
    /// владельца узлы 5/6: реестр ОБЩИЙ для всех потребителей
    /// генерации (TUN-мост + smux-фабрика/carrier + фетч + диагностика)
    /// — владение вызывающей стороны, ключ — имя ноды). ЛЕНИВАЯ
    /// сборка на имя ноды при АКТИВНОМ `xhttp-opts.reuse-settings`
    /// (`xhttp_reuse` — [`NodeSpec`]); дисциплина гонки — реестр
    /// ([`NodePoolRegistry`]: лок НЕ держится через точки ожидания —
    /// сборка асинхронна; `or_insert` сохраняет первый). `None` — пул
    /// не запрошен (ноги сессий — свежие исполнители).
    pools: Arc<NodePoolRegistry>,
    /// Шов резолва нод-эндпоинтов (M-15б-2б — паритет
    /// `ProxyServerHostResolver`): замыкание вызывающей стороны (строит
    /// `tun_direction` из `PolicyProxyResolver`); `None` — системный
    /// путь (DNS выключен / шов не поставлен). Консумируется ПРЯМЫМ
    /// vless-диалом + smux-пулами (включая несущее каскада); carried-
    /// путь нод-сервер НЕ резолвит (шов не нужен).
    node_resolver: Option<aeris_connect::NodeResolver>,
}

impl VlessTunDialer {
    /// Build the dialer over the runtime handle, the node templates,
    /// the transport boundary and the TLS configuration. The queue
    /// depth starts at [`DEFAULT_QUEUE_DEPTH`] (the
    /// [`VlessTunDialer::with_queue_depth`] builder adjusts it).
    ///
    /// `pools` — общий реестр пер-нодовых XMUX-пулов генерации
    /// (паритет-фоллоу-аут 5б — решения владельца узлы 5/6: ОДИН пул
    /// на ноду-идентичность для всех потребителей; владение —
    /// вызывающая сторона, [`NodePoolRegistry`]).
    pub fn new(
        handle: Handle,
        nodes: HashMap<String, NodeSpec>,
        transport: Transport,
        tls: Arc<ClientConfig>,
        node_resolver: Option<aeris_connect::NodeResolver>,
        pools: Arc<NodePoolRegistry>,
    ) -> Self {
        Self {
            handle,
            nodes,
            transport,
            tls,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            smux_pools: Mutex::new(HashMap::new()),
            node_tls_cache: Mutex::new(HashMap::new()),
            pools,
            node_resolver,
        }
    }

    /// The per-direction queue depth builder (the tests drive the
    /// backpressure mapping with a shallow depth).
    #[must_use]
    pub fn with_queue_depth(mut self, depth: usize) -> Self {
        self.queue_depth = depth;
        self
    }

    /// The node template with the flow-target override: the template's
    /// target is replaced by the flow's destination ([`ProxyDialTarget`]
    /// — AUD-T2-01: IP-литерал ИЛИ домен подтверждённого фейкового IP;
    /// `TargetSpec.host` принимает обе формы — док типа
    /// aeris-connect; неизвестное имя прокси — честный отказ).
    fn spec_for(
        &self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<NodeSpec> {
        let mut spec = self
            .nodes
            .get(proxy)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("unknown proxy: {proxy}")))?;
        spec.target = TargetSpec {
            host: target.target_host(),
            port: dst_port,
        };
        Ok(spec)
    }

    /// TLS-конфиг ноды (срез 12-43d P3/P4): активный набор
    /// TLS-переопределений узла (trust/ech/shadow-tls —
    /// [`NodeSpec::tls_overrides_active`]) → пер-нода конфиг
    /// [`aeris_connect::vless_client_tls`] (ЛЕНИВЫЙ кэш на имя прокси;
    /// параметры сборки — те же дефолты вызывающей стороны: профиль
    /// без shuffle; ECH-резолв выполняет свой `block_on` — НЕворкер-
    /// поток пампа, дом-граница решения 7). НЕактивный набор →
    /// общий [`Self::tls`] (нулевое изменение поведения).
    ///
    /// AUD-T3A-09: plaintext-нода (`tls: false` — CONFIGURATION
    /// дефолт) → общий [`Self::tls`] БЕЗ пер-нодовой сборки (диал-
    /// путь берёт сырой TCP; конфиг инертен).
    ///
    /// REALITY-композиция `ClientConfig` НЕ принимает (прецедент C6):
    /// на REALITY-ветвях поля НЕ распространяются (граница — доки
    /// полей спеки).
    ///
    /// # Errors
    /// Отказ билдера ([`aeris_connect::ConnectError`]: траст-стоп,
    /// ECH-резолв, сборка TLS); отравление кэша.
    fn tls_for(&self, proxy: &str, spec: &NodeSpec) -> io::Result<Arc<ClientConfig>> {
        // AUD-T3A-09: plaintext-нода (`tls: false` — CONFIGURATION
        // дефолт) — TLS-конфиг ИНЕРТЕН (диал-путь берёт сырой TCP;
        // паритет mihomo `streamTLSConn` @ `vless.go:308-339`):
        // пер-нодовая сборка НЕ выполняется (ECH-резолв/trust-поля —
        // лишняя работа; security-режимы без TLS отселены на разборе
        // спеки — «%s requires TLS»).
        if !spec.tls {
            return Ok(Arc::clone(&self.tls));
        }
        if !spec.tls_overrides_active() {
            return Ok(Arc::clone(&self.tls));
        }
        if let Some(cached) = self
            .node_tls_cache
            .lock()
            .map_err(|_| io::Error::other("the node TLS cache is poisoned"))?
            .get(proxy)
        {
            return Ok(Arc::clone(cached));
        }
        // Сборка ВНЕ лока (асинхронна — ECH-резолв может диалиться;
        // дисциплина гонки — как у smux-реестра).
        let built = self
            .handle
            .block_on(aeris_connect::vless_client_tls(spec, None, false))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let mut guard = self
            .node_tls_cache
            .lock()
            .map_err(|_| io::Error::other("the node TLS cache is poisoned"))?;
        // Дисциплина гонки: второй вставивший сохраняет ПЕРВЫЙ
        // (проигравший конфиг дропается здесь).
        Ok(Arc::clone(guard.entry(proxy.to_owned()).or_insert(built)))
    }

    /// XMUX-пул ноды (паритет-фоллоу-ауты 4а+5б — mihomo `NewClient` @
    /// `vless.go:923`): ЛЕНИВАЯ сборка на имя ноды при АКТИВНОМ
    /// `xhttp-opts.reuse-settings` ([`NodeSpec::xhttp_reuse`]);
    /// `None` — пул не запрошен (ноги сессий — свежие исполнители,
    /// дисциплина прежняя). Реестр — ОБЩИЙ ([`NodePoolRegistry`];
    /// решения владельца 01.01 узлы 5/6: один пул на ноду-
    /// идентичность для всех потребителей генерации — TUN-мост +
    /// smux-фабрика/carrier + фетч + диагностика); дисциплина гонки —
    /// реестр (сборка ВНЕ лока; `or_insert` сохраняет первый).
    /// Параметры сборки — тот же TLS, что [`Self::tls_for`] передаёт
    /// диалу (единый источник нодного TLS).
    ///
    /// # Errors
    /// Неизвестный прокси (TLS-путь); отказ сборки пула
    /// ([`aeris_connect::ConnectError`]); отравление реестра.
    fn xhttp_pool_for(&self, proxy: &str, spec: &NodeSpec) -> io::Result<Option<Arc<XhttpPool>>> {
        if spec.xhttp_reuse.is_none() {
            return Ok(None);
        }
        // TLS — ДО сборки (может диалиться ECH-резолвом: лок реестра
        // НЕ держится через точки ожидания — дисциплина реестра).
        let tls = self.tls_for(proxy, spec)?;
        self.handle
            .block_on(self.pools.get_or_build(proxy, || async move {
                // Здесь — всегда `Some` при активном `xhttp_reuse`
                // (инвариант разбора); ветка `None` — защитная.
                aeris_connect::xhttp_pool_for_node(spec, &tls).await
            }))
    }

    /// Нодный пул sing-mux (C8): ЛЕНИВАЯ сборка на имя ноды
    /// (underlying-фабрика привязана к шаблону ноды). Блок должен
    /// быть АКТИВЕН (дисциплина вызывающей стороны — прямые пути
    /// проверяют [`smux_active`] раньше).
    ///
    /// XMUX-пул ноды (паритет-фоллоу-аут 5б — решения владельца
    /// узлы 5/6): underlying-диалы фабрики едут пулом ноды — пул
    /// из ОБЩЕГО реестра ([`Self::xhttp_pool_for`]) параметром
    /// [`SmuxDialer::new`].
    ///
    /// # Errors
    /// Неизвестный прокси; блок не активен; отказ сборки пула
    /// ([`aeris_connect::ConnectError`]); отравление реестра.
    fn smux_dialer(&self, proxy: &str, spec: &NodeSpec) -> io::Result<Arc<SmuxDialer>> {
        let options = spec
            .smux
            .as_ref()
            .filter(|options| options.enabled)
            .ok_or_else(|| {
                io::Error::other(format!("proxy {proxy}: the smux block is not enabled"))
            })?
            .clone();
        // TLS-конфиг ноды (срез 12-43d P3/P4) — ДО лока реестра
        // (сборка может диалиться ECH-резолвом: лок НЕ держится через
        // точки ожидания — дисциплина C8).
        let tls = self.tls_for(proxy, spec)?;
        // XMUX-пул ноды — ДО лока реестра (та же дисциплина:
        // сборка может диалиться).
        let pool = self.xhttp_pool_for(proxy, spec)?;
        let mut guard = self
            .smux_pools
            .lock()
            .map_err(|_| io::Error::other("the smux pool registry is poisoned"))?;
        if let Some(existing) = guard.get(proxy) {
            return Ok(Arc::clone(existing));
        }
        let dialer = Arc::new(
            SmuxDialer::new(
                spec,
                &self.transport,
                &tls,
                &options,
                self.node_resolver.as_ref(),
                pool,
            )
            .map_err(|err| io::Error::other(err.to_string()))?,
        );
        // Дисциплина гонки: второй вставивший сохраняет ПЕРВЫЙ;
        // проигравший пул дропается здесь (Client::drop закрывает
        // сессии).
        Ok(Arc::clone(guard.entry(proxy.to_owned()).or_insert(dialer)))
    }

    /// Каскадный пул sing-mux (срез 12-50B P6): ВНЕШНЯЯ нода с
    /// активным `smux` поверх vless-несущего — пул, чья
    /// underlying-фабрика порождает НОВУЮ цепочку на каждую сессию
    /// ([`SmuxDialer::new_cascade`]; паритет: каждая mux-сессия =
    /// новый диал через цепочку). Реестр — тот же `smux_pools`
    /// (дисциплина C8), ключ — `cascade:{proxy}` (префикс: имя ноды
    /// может нести и ПРЯМОЙ пул — коллизий ключей нет).
    ///
    /// # Errors
    /// Неизвестный прокси/несущий; блок не активен; несущее СО
    /// СВОИМ активным `smux` (вложенный пул — НЕ консумируется,
    /// граница док-модуля `aeris_connect::smux`); отказ сборки пула;
    /// отравление реестра.
    fn cascade_smux_dialer(
        &self,
        proxy: &str,
        carrier: &str,
        spec: &NodeSpec,
    ) -> io::Result<Arc<SmuxDialer>> {
        let options = spec
            .smux
            .as_ref()
            .filter(|options| options.enabled)
            .ok_or_else(|| {
                io::Error::other(format!("proxy {proxy}: the smux block is not enabled"))
            })?
            .clone();
        let carrier_spec =
            self.nodes.get(carrier).cloned().ok_or_else(|| {
                io::Error::other(format!("unknown dialer-proxy carrier: {carrier}"))
            })?;
        // Граница (задокументирована, док `aeris_connect::smux`):
        // вложенный пул (несущее со своим `smux`) — НЕ консумируется
        // каскадной фабрикой; ЧЕСТНЫЙ отказ (AEONS).
        if smux_active(&carrier_spec) {
            return Err(io::Error::other(format!(
                "proxy {proxy}: the nested smux (carrier '{carrier}' with its own smux block) is not consumed by the cascade pool (slice 12-50B boundary)"
            )));
        }
        // TLS-конфиги обеих нод — ДО лока реестра (сборка может
        // диалиться ECH-резолвом: лок НЕ держится через точки
        // ожидания — дисциплина C8).
        let tls_outer = self.tls_for(proxy, spec)?;
        let tls_carrier = self.tls_for(carrier, &carrier_spec)?;
        // XMUX-пул НОДЫ-НЕСУЩЕГО (паритет-фоллоу-аут 5б — решение
        // владельца узлы 5/6: «carrier — реестр ноды-несущего») —
        // ДО лока реестра (та же дисциплина). PLAIN-диал несущего
        // едет пулом ноды-несущего; ВНЕШНЯЯ нода пул не консумирует
        // (её стек ложится на несущий поток — док `SmuxDialer::
        // new_cascade`).
        let pool_carrier = self.xhttp_pool_for(carrier, &carrier_spec)?;
        let key = format!("cascade:{proxy}");
        let mut guard = self
            .smux_pools
            .lock()
            .map_err(|_| io::Error::other("the smux pool registry is poisoned"))?;
        if let Some(existing) = guard.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let dialer = Arc::new(
            SmuxDialer::new_cascade(
                spec,
                &carrier_spec,
                &self.transport,
                &tls_outer,
                &tls_carrier,
                &options,
                self.node_resolver.as_ref(),
                pool_carrier,
            )
            .map_err(|err| io::Error::other(err.to_string()))?,
        );
        // Дисциплина гонки: второй вставивший сохраняет ПЕРВЫЙ.
        Ok(Arc::clone(guard.entry(key).or_insert(dialer)))
    }

    /// Применим ли каскадный smux паре (внешняя, несущее) —
    /// маршрутизация [`crate::carrier_dialer::CarrierDialer`]
    /// (срез 12-50B): `smux` внешней ноды АКТИВЕН + несущее —
    /// vless-нода без своего `smux` (граница вложенности — док
    /// `aeris_connect::smux`) + для `udp` — НЕ `only-tcp` (паритет
    /// `singmux.go:49-52`: `onlyTcp` → UDP-ассоциация в адаптер —
    /// carried-путь).
    #[must_use]
    pub fn cascade_smux_applicable(&self, proxy: &str, carrier: &str, udp: bool) -> bool {
        let Some(outer) = self.nodes.get(proxy) else {
            return false;
        };
        let Some(carrier_spec) = self.nodes.get(carrier) else {
            return false;
        };
        let Some(options) = outer.smux.as_ref().filter(|options| options.enabled) else {
            return false;
        };
        if udp && options.only_tcp {
            return false;
        }
        !smux_active(carrier_spec)
    }

    /// UDP-мост поверх каскадного пула (срез 12-50B) — UDP-стрим
    /// фреймится в mux-стрим цепочки (паритет
    /// `SingMux::ListenPacketContext` без `onlyTcp`).
    ///
    /// # Panics
    ///
    /// `block_on` — легален только из НЕворкер-потока (дом-граница
    /// решения 7: памп пайплайна — выделенный std::thread).
    pub fn dial_udp_cascade_smux(
        &self,
        proxy: &str,
        carrier: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeUdpSession> {
        let spec = self.spec_for(proxy, target, dst_port)?;
        let dialer = self.cascade_smux_dialer(proxy, carrier, &spec)?;
        let stream = self
            .handle
            .block_on(dialer.dial_udp(&spec.target))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = stream.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
        // Производственная дисциплина: задачи детачатся.
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// Каскадный TCP-диал ВНЕШНЕЙ ноды с `smux` (срез 12-50B):
    /// пул, чья underlying-фабрика порождает НОВУЮ цепочку
    /// (несущий + стек внешней ноды) на каждую сессию — паритет
    /// «каждая mux-сессия = новый диал через цепочку». REAL-цель
    /// едет в первом `StreamRequest` (топология док-модуля
    /// `aeris_connect::smux`).
    ///
    /// # Panics
    ///
    /// `block_on` — легален только из НЕворкер-потока (дом-граница
    /// решения 7: памп пайплайна — выделенный std::thread).
    pub fn dial_tcp_cascade_smux(
        &self,
        proxy: &str,
        carrier: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeTcpSession> {
        let spec = self.spec_for(proxy, target, dst_port)?;
        let dialer = self.cascade_smux_dialer(proxy, carrier, &spec)?;
        let stream = self
            .handle
            .block_on(dialer.dial_tcp(&spec.target))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = stream.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        // Производственная дисциплина: задачи детачатся.
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// UDP-мост поверх нодного пула sing-mux (C8) — общее тело
    /// [`ProxyDialer::dial_udp`] и [`Self::dial_udp_to`] (таргет
    /// уже выставлен вызывающим сторонам).
    ///
    /// # Panics
    ///
    /// `block_on` — легален только из НЕворкер-потока (дом-граница
    /// решения 7: памп пайплайна — выделенный std::thread).
    fn bridge_udp_smux(&self, proxy: &str, spec: &NodeSpec) -> io::Result<BridgeUdpSession> {
        let dialer = self.smux_dialer(proxy, spec)?;
        let stream = self
            .handle
            .block_on(dialer.dial_udp(&spec.target))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = stream.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
        // The production discipline: the tasks detach (the join
        // handles drop); the exit observation rides the tests.
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// UDP-диал несущего прокси с ЯВНЫМ таргетом «host:port»
    /// (срез 12-17-ii-b: каскад WG-эндпоинта через `dialer-proxy` —
    /// таргет туннеля = адрес WG-сервера, НЕ IP потока; форма
    /// [`Self::spec_for`] с адресной строкой узла). Fail-closed по
    /// имени (неизвестный носитель — отказ).
    ///
    /// # Panics
    ///
    /// `block_on` — легален только из НЕворкер-потока (дом-граница
    /// решения 7: памп пайплайна — выделенный std::thread).
    pub fn dial_udp_to(&self, proxy: &str, host: &str, port: u16) -> io::Result<BridgeUdpSession> {
        let mut spec = self
            .nodes
            .get(proxy)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("unknown proxy: {proxy}")))?;
        spec.target = TargetSpec {
            host: host.to_owned(),
            port,
        };
        // C8: нодный smux — UDP через пул, КРОМЕ `only-tcp` (паритет
        // `singmux.go:49-52`: ListenPacketContext с onlyTcp уходит в
        // адаптер ноды — фолбэк ниже).
        if spec
            .smux
            .as_ref()
            .is_some_and(|options| options.enabled && !options.only_tcp)
        {
            return self.bridge_udp_smux(proxy, &spec);
        }
        // C.7d4b decision 7: block_on from the non-worker pump thread.
        // TLS — пер-нода при активных переопределениях (12-43d P3/P4).
        let tls = self.tls_for(proxy, &spec)?;
        // XMUX-пул (паритет-фоллоу-ауты 4а+5б): ленивая пер-нодовая
        // сборка при активном `reuse-settings` (иначе `None`) — из
        // ОБЩЕГО реестра генерации (5б — все потребители делят пул).
        let pool = self.xhttp_pool_for(proxy, &spec)?;
        // 12-44 P2: XUDP-вердикт ноды (sugar разбора) → XUDP-путь
        // (Mux-заголовок + XUDP-фреймы); smux-приоритет выше
        // сохраняется (граница-док: эталон оборачивает XUDP-ноду
        // пулом — smux-консумпция P6).
        if spec.xudp {
            let session = self
                .handle
                .block_on(connect_node_xudp(
                    &spec,
                    &self.transport,
                    tls,
                    self.node_resolver.as_ref(),
                    pool,
                ))
                .map_err(|err| io::Error::other(err.to_string()))?;
            let (reader, writer) = session.split();
            let (bridge, uplink_task, downlink_task) =
                spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
            drop((uplink_task, downlink_task));
            return Ok(bridge);
        }
        let session = self
            .handle
            .block_on(connect_node_udp(
                &spec,
                &self.transport,
                tls,
                self.node_resolver.as_ref(),
                pool,
            ))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
        // The production discipline: the tasks detach (the join
        // handles drop); the exit observation rides the tests.
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// TCP-диал несущего прокси с ЯВНЫМ таргетом «host:port» —
    /// КАСКАДНЫЙ стрим (срез 12-40 C23c — каскад `dialer-proxy` для
    /// vless-носителя): таргет = адрес сервера ВНЕШНЕЙ ноды (паритет
    /// mihomo `base.go:212-215` — нижний `net.Conn` несущего
    /// диалится на эндпоинт внешней ноды). Продукт — асинхронная
    /// поверхность мостовых очередей
    /// ([`BridgeCarrierStream`](crate::carrier_stream)), поверх
    /// которого ложится протокольный стек внешней ноды.
    ///
    /// # Panics
    ///
    /// `block_on` — легален только из НЕворкер-потока (дом-граница
    /// решения 7: памп пайплайна — выделенный std::thread).
    pub fn dial_tcp_to_carrier(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> io::Result<crate::carrier_stream::BridgeCarrierStream> {
        let mut spec = self
            .nodes
            .get(proxy)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("unknown proxy: {proxy}")))?;
        spec.target = TargetSpec {
            host: host.to_owned(),
            port,
        };
        // C8-граница (срез 12-50B): несущее СО своим активным
        // `smux`-блоком — ЧЕСТНЫЙ отказ: вложенные пулы каскадной
        // фабрикой НЕ консумируются (граница док-модуля
        // `aeris_connect::smux`; снятие — отдельный подрез).
        // AEONS: тихая инертность недопустима.
        if smux_active(&spec) {
            return Err(io::Error::other(format!(
                "proxy {proxy}: the carrier with its own smux block is not consumed by the cascade factory (nested pools are a separate slice boundary)"
            )));
        }
        // C.7d4b decision 7: block_on from the non-worker pump thread.
        // TLS — пер-нода при активных переопределениях (12-43d P3/P4).
        let tls = self.tls_for(proxy, &spec)?;
        // XMUX-пул (паритет-фоллоу-ауты 4а+5б): ленивая пер-нодовая
        // сборка при активном `reuse-settings` (иначе `None`) — из
        // ОБЩЕГО реестра генерации (5б — все потребители делят пул).
        let pool = self.xhttp_pool_for(proxy, &spec)?;
        let session = self
            .handle
            .block_on(connect_node(
                &spec,
                &self.transport,
                tls,
                self.node_resolver.as_ref(),
                pool,
            ))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = session.split();
        let (carrier, uplink_task, downlink_task) =
            spawn_tcp_carrier(&self.handle, reader, writer, self.queue_depth);
        // производственная дисциплина: задачи детачатся (хендлы
        // падают); наблюдение выхода — за тестами.
        drop((uplink_task, downlink_task));
        Ok(carrier)
    }

    /// Есть ли нода-шаблон с таким именем (носитель vless).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.nodes.contains_key(proxy)
    }

    /// Эндпоинт ноды (сервер/порт шаблона) — для резолва адреса
    /// несущего каскада (срез 12-40 C23c).
    pub fn node_endpoint(&self, proxy: &str) -> io::Result<(String, u16)> {
        let spec = self
            .nodes
            .get(proxy)
            .ok_or_else(|| io::Error::other(format!("unknown proxy: {proxy}")))?;
        Ok((spec.server.clone(), spec.port))
    }

    /// Каскадный TCP-диал ВНЕШНЕЙ ноды поверх стрима несущего
    /// (срез 12-40 C23c): протокольный стек ноды (TLS + апгрейд +
    /// VLESS-заголовок) ложится на `carrier`
    /// ([`aeris_connect::connect_node_carried`] — паритет mihomo
    /// `base.go:212-215`), продукт — мостовая сессия пайплайна.
    ///
    /// # Panics
    ///
    /// `block_on` — легален только из НЕворкер-потока (дом-граница
    /// решения 7).
    pub fn dial_tcp_carried(
        &self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
        carrier: impl aeris_connect::CarriedStream,
    ) -> io::Result<BridgeTcpSession> {
        let spec = self.spec_for(proxy, target, dst_port)?;
        // C8-граница (срез 12-50B): внешний `smux` консумируется
        // каскадным пулом ([`Self::dial_tcp_cascade_smux`] —
        // маршрутизация `CarrierDialer`); отказ здесь — ЗАЩИТА В
        // ГЛУБИНУ (прямой вызов generic-карриед-метода с активным
        // `smux` — путь мимо пула; точка входа каскадного smux —
        // `dial_tcp_cascade_smux`).
        if smux_active(&spec) {
            return Err(io::Error::other(format!(
                "proxy {proxy}: the smux wrapper rides the cascade pool (dial_tcp_cascade_smux); the plain carried dial refuses the smux shape (defense in depth)"
            )));
        }
        // C.7d4b decision 7: block_on from the non-worker pump thread.
        // TLS — пер-нода при активных переопределениях (12-43d P3/P4).
        let tls = self.tls_for(proxy, &spec)?;
        let session = self
            .handle
            .block_on(connect_node_carried(&spec, carrier, tls))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// Каскадный UDP-диал ВНЕШНЕЙ ноды поверх стрима несущего
    /// (UDP-зеркало [`Self::dial_tcp_carried`]; UDP-ассоциация
    /// несётся поверх стрима несущего — паритет: нижний `net.Conn` —
    /// из `proxydialer`, сессия — поверх).
    ///
    /// # Panics
    ///
    /// `block_on` — легален только из НЕворкер-потока (дом-граница
    /// решения 7).
    pub fn dial_udp_carried(
        &self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
        carrier: impl aeris_connect::CarriedStream,
    ) -> io::Result<BridgeUdpSession> {
        let spec = self.spec_for(proxy, target, dst_port)?;
        // C8-граница (срез 12-50B): внешний `smux` консумируется
        // каскадным пулом ([`Self::dial_udp_cascade_smux`] —
        // маршрутизация `CarrierDialer`); ИСКЛЮЧЕНИЕ `only-tcp` —
        // UDP-ассоциация едет carried-путём (паритет
        // `singmux.go:49-52`: `ListenPacketContext` при `onlyTcp`
        // уходит в адаптер ноды). Отказ — только для НЕ-only-tcp
        // формы (защита в глубину: путовый путь — точка входа).
        if spec
            .smux
            .as_ref()
            .is_some_and(|options| options.enabled && !options.only_tcp)
        {
            return Err(io::Error::other(format!(
                "proxy {proxy}: the smux wrapper rides the cascade pool (dial_udp_cascade_smux); the carried path is the entry only for the only-tcp shape"
            )));
        }
        // C.7d4b decision 7: block_on from the non-worker pump thread.
        // TLS — пер-нода при активных переопределениях (12-43d P3/P4).
        let tls = self.tls_for(proxy, &spec)?;
        // 12-44 P2: XUDP-вердикт ноды → XUDP-путь поверх carried-
        // стрима (зеркало `dial_udp_to`; гейты — внутри).
        if spec.xudp {
            let session = self
                .handle
                .block_on(connect_node_xudp_carried(&spec, carrier, tls))
                .map_err(|err| io::Error::other(err.to_string()))?;
            let (reader, writer) = session.split();
            let (bridge, uplink_task, downlink_task) =
                spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
            drop((uplink_task, downlink_task));
            return Ok(bridge);
        }
        let session = self
            .handle
            .block_on(connect_node_udp_carried(&spec, carrier, tls))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

impl ProxyDialer for VlessTunDialer {
    type Tcp = BridgeTcpSession;
    type Udp = BridgeUdpSession;

    fn dial_tcp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeTcpSession> {
        let spec = self.spec_for(proxy, target, dst_port)?;
        // C8: нодный smux — прям TCP-путь через пул (REAL-цель едет
        // внутри StreamRequest; паритет `SingMux::DialContext`).
        if smux_active(&spec) {
            let dialer = self.smux_dialer(proxy, &spec)?;
            let stream = self
                .handle
                .block_on(dialer.dial_tcp(&spec.target))
                .map_err(|err| io::Error::other(err.to_string()))?;
            let (reader, writer) = stream.split();
            let (bridge, uplink_task, downlink_task) =
                spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
            // The production discipline: the tasks detach (the join
            // handles drop); the exit observation rides the tests.
            drop((uplink_task, downlink_task));
            return Ok(bridge);
        }
        // C.7d4b decision 7: block_on from the non-worker pump thread.
        // TLS — пер-нода при активных переопределениях (12-43d P3/P4).
        let tls = self.tls_for(proxy, &spec)?;
        // XMUX-пул (паритет-фоллоу-ауты 4а+5б): ленивая пер-нодовая
        // сборка при активном `reuse-settings` (иначе `None`) — из
        // ОБЩЕГО реестра генерации (5б — все потребители делят пул).
        let pool = self.xhttp_pool_for(proxy, &spec)?;
        let session = self
            .handle
            .block_on(connect_node(
                &spec,
                &self.transport,
                tls,
                self.node_resolver.as_ref(),
                pool,
            ))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        // The production discipline: the tasks detach (the join
        // handles drop); the exit observation rides the tests.
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeUdpSession> {
        let spec = self.spec_for(proxy, target, dst_port)?;
        // C8: нодный smux — UDP через пул, КРОМЕ `only-tcp` (паритет
        // `singmux.go:49-52`: ListenPacketContext с onlyTcp уходит в
        // адаптер ноды — фолбэк ниже).
        if spec
            .smux
            .as_ref()
            .is_some_and(|options| options.enabled && !options.only_tcp)
        {
            return self.bridge_udp_smux(proxy, &spec);
        }
        // C.7d4b decision 7: block_on from the non-worker pump thread.
        // TLS — пер-нода при активных переопределениях (12-43d P3/P4).
        let tls = self.tls_for(proxy, &spec)?;
        // XMUX-пул (паритет-фоллоу-ауты 4а+5б): ленивая пер-нодовая
        // сборка при активном `reuse-settings` (иначе `None`) — из
        // ОБЩЕГО реестра генерации (5б — все потребители делят пул).
        let pool = self.xhttp_pool_for(proxy, &spec)?;
        // 12-44 P2: XUDP-вердикт ноды (sugar разбора) → XUDP-путь
        // (Mux-заголовок + XUDP-фреймы); smux-приоритет выше
        // сохраняется (граница-док: эталон оборачивает XUDP-ноду
        // пулом — smux-консумпция P6).
        if spec.xudp {
            let session = self
                .handle
                .block_on(connect_node_xudp(
                    &spec,
                    &self.transport,
                    tls,
                    self.node_resolver.as_ref(),
                    pool,
                ))
                .map_err(|err| io::Error::other(err.to_string()))?;
            let (reader, writer) = session.split();
            let (bridge, uplink_task, downlink_task) =
                spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
            drop((uplink_task, downlink_task));
            return Ok(bridge);
        }
        let session = self
            .handle
            .block_on(connect_node_udp(
                &spec,
                &self.transport,
                tls,
                self.node_resolver.as_ref(),
                pool,
            ))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (reader, writer) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_vless::client::{VlessRequestConfig, VlessTarget, connect_over, connect_over_udp};
    use aeris_vless::{
        Addons, Address, Command, ResponseHeader, decode_request_header, encode_response_header,
    };
    use std::net::IpAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::sync::oneshot;

    /// The test account id (never secret material in tests; fixed for
    /// determinism).
    const ACCOUNT: [u8; 16] = [0x11; 16];

    /// The directed test target (documentation range).
    fn request_config() -> VlessRequestConfig {
        VlessRequestConfig {
            account_id: ACCOUNT,
            target: VlessTarget {
                address: Address::Ipv4([203, 0, 113, 2]),
                port: 443,
            },
            vision: false,
        }
    }

    /// Encode an empty-addons VLESS response header (version + zero
    /// length) — the same grammar fixture `aeris-vless`'s split tests
    /// use (the PUBLIC codec, no grammar duplication).
    fn encode_empty_response() -> Vec<u8> {
        let response = ResponseHeader {
            addons: Addons::default(),
        };
        let mut header = Vec::new();
        encode_response_header(&response, &mut header).expect("encode response");
        header
    }

    /// The shared bridge-contract helper: a datagram longer than the
    /// buffer truncates (the bridge boundary — TUN-MTU); a shorter one
    /// copies whole (the buffer tail stays untouched); an empty one is
    /// a zero-length no-op. (Generalization of the five private copies
    /// — follow-up slice 01.01, AGENTS §3.3.)
    #[test]
    fn copy_datagram_truncates_long_copies_short() {
        // The datagram is longer than the buffer — truncation.
        let long = [0xA5u8; 64];
        let mut buf = [0u8; 8];
        assert_eq!(copy_datagram(&long, &mut buf), 8);
        assert!(buf.iter().all(|&b| b == 0xA5));
        // The datagram is shorter than the buffer — full copy.
        let mut buf2 = [0xFFu8; 8];
        assert_eq!(copy_datagram(&[1, 2, 3], &mut buf2), 3);
        assert_eq!(buf2, [1, 2, 3, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        // An empty datagram — a no-op.
        let mut buf3 = [0x7u8; 4];
        assert_eq!(copy_datagram(&[], &mut buf3), 0);
        assert!(buf3.iter().all(|&b| b == 0x7));
    }

    /// Decode the VLESS request header from the peer side by
    /// accumulating bytes until the codec can decode them (the lazy
    /// fixture discipline through the PUBLIC codec).
    async fn peer_read_request(peer: &mut DuplexStream) -> aeris_vless::RequestHeader {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            match decode_request_header(&buf, 0) {
                Ok((header, _port, consumed)) => {
                    // The fixture never batches body data with the
                    // header; the leftover stays empty by construction.
                    assert!(consumed == buf.len(), "no body may precede the header");
                    return header;
                }
                Err(err) if err.kind() == "unexpected-eof" => {
                    let n = peer.read(&mut tmp).await.expect("peer read");
                    assert!(n > 0, "the client closed before the request header");
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) => panic!("request header decode failed: {err}"),
            }
        }
    }

    /// The TCP echo peer: request header in; response header ahead of
    /// the first body data (the reference batching posture); echo out
    /// until EOF.
    async fn tcp_echo_peer(mut peer: DuplexStream) {
        let header = peer_read_request(&mut peer).await;
        assert_eq!(header.command, Command::Tcp, "TCP command byte");
        peer.write_all(&encode_empty_response())
            .await
            .expect("peer response header");
        let mut buf = [0u8; 4096];
        loop {
            let n = peer.read(&mut buf).await.expect("peer echo read");
            if n == 0 {
                break;
            }
            peer.write_all(&buf[..n]).await.expect("peer echo write");
        }
    }

    /// The UDP echo peer: request header in; response header out; one
    /// datagram in, one datagram out (the lengths differ on purpose —
    /// the framing round-trips asymmetrically); keep-alive until the
    /// client halves drop.
    async fn udp_echo_peer(mut peer: DuplexStream) {
        let header = peer_read_request(&mut peer).await;
        assert_eq!(header.command, Command::Udp, "UDP command byte");
        peer.write_all(&encode_empty_response())
            .await
            .expect("peer response header");
        let mut len_bytes = [0u8; 2];
        peer.read_exact(&mut len_bytes)
            .await
            .expect("peer datagram len");
        let len = u16::from_be_bytes(len_bytes) as usize;
        let mut payload = vec![0u8; len];
        peer.read_exact(&mut payload)
            .await
            .expect("peer datagram body");
        assert_eq!(payload, b"query", "the datagram payload");
        let mut frame = Vec::with_capacity(b"answer".len() + 2);
        frame.extend_from_slice(&(b"answer".len() as u16).to_be_bytes());
        frame.extend_from_slice(b"answer");
        peer.write_all(&frame).await.expect("peer datagram out");
        let mut tmp = [0u8; 16];
        let _ = peer.read(&mut tmp).await;
    }

    /// The silent-peer fixture for the capacity tests: the peer
    /// completes the handshake (request in; the 2-byte response header
    /// out — inside the tiny buffer) and then goes silent, holding the
    /// stream until the returned close signal fires (the stream drops
    /// there — the peer close that errors the parked writes: tokio
    /// duplex semantics, a dropped peer errors pending writes with
    /// BrokenPipe).
    fn silent_peer_handshake(peer: DuplexStream, command: Command) -> oneshot::Sender<()> {
        let (close_tx, close_rx) = oneshot::channel();
        tokio::spawn(async move {
            let mut peer = peer;
            let header = peer_read_request(&mut peer).await;
            assert_eq!(header.command, command, "command byte");
            peer.write_all(&encode_empty_response())
                .await
                .expect("peer response header");
            // Silent until the test signals the close.
            let _ = close_rx.await;
        });
        close_tx
    }

    /// The bounded yield-poll for a bridge read: the tasks progress at
    /// the test's await points (the current-thread runtime); the bound
    /// keeps the test deterministic — no sleeps.
    async fn read_until_data(session: &mut BridgeTcpSession, buf: &mut [u8]) -> usize {
        for _ in 0..1000 {
            match session.read_response(buf) {
                Ok(0) => tokio::task::yield_now().await,
                Ok(n) => return n,
                Err(err) => panic!("the bridge read failed: {err}"),
            }
        }
        panic!("the bridge read stayed empty past the poll bound");
    }

    /// The UDP mirror of [`read_until_data`].
    async fn recv_until_data(session: &mut BridgeUdpSession, buf: &mut [u8]) -> usize {
        for _ in 0..1000 {
            match session.recv_response(buf) {
                Ok(0) => tokio::task::yield_now().await,
                Ok(n) => return n,
                Err(err) => panic!("the bridge recv failed: {err}"),
            }
        }
        panic!("the bridge recv stayed empty past the poll bound");
    }

    // ===== the TCP bridge =====

    #[tokio::test]
    async fn bridge_tcp_round_trip() {
        let (client_stream, peer_stream) = duplex(64 * 1024);
        let peer_task = tokio::spawn(tcp_echo_peer(peer_stream));
        let session = connect_over(client_stream, request_config())
            .await
            .expect("connect_over");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_tcp_bridge(&handle, reader, writer, DEFAULT_QUEUE_DEPTH);

        handles.write_payload(b"ping").expect("the uplink send");
        let mut buf = [0u8; 1024];
        let n = read_until_data(&mut handles, &mut buf).await;
        assert_eq!(&buf[..n], b"ping", "the echoed uplink");

        // The handle drop fires the shutdown: both tasks exit (the
        // joins resolve), both halves drop, the peer observes the EOF.
        drop(handles);
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        peer_task.await.expect("peer task");
    }

    #[tokio::test]
    async fn bridge_tcp_unsolicited_downlink_without_an_uplink() {
        // The idle pickup at the bridge level: the peer sends data
        // WITHOUT the client writing anything — the downlink surfaces
        // it (the pipeline poll phase drives exactly this case).
        let (client_stream, mut peer) = duplex(64 * 1024);
        let peer_task = tokio::spawn(async move {
            let header = peer_read_request(&mut peer).await;
            assert_eq!(header.command, Command::Tcp);
            let mut out = encode_empty_response();
            out.extend_from_slice(b"late");
            peer.write_all(&out).await.expect("peer unsolicited");
            // Keep the stream alive until the client halves drop.
            let mut tmp = [0u8; 16];
            let _ = peer.read(&mut tmp).await;
        });
        let session = connect_over(client_stream, request_config())
            .await
            .expect("connect_over");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_tcp_bridge(&handle, reader, writer, DEFAULT_QUEUE_DEPTH);

        let mut buf = [0u8; 1024];
        let n = read_until_data(&mut handles, &mut buf).await;
        assert_eq!(&buf[..n], b"late", "the unsolicited downlink");

        drop(handles);
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        peer_task.await.expect("peer task");
    }

    #[tokio::test]
    async fn bridge_tcp_eof_surfaces_as_error_after_the_queue_drains() {
        // Decision 3 mapping: the peer close rides the downlink task
        // exit; the queued response drains FIRST, then the handle
        // surfaces Err (the pipeline closes the session).
        let (client_stream, mut peer) = duplex(64 * 1024);
        let peer_task = tokio::spawn(async move {
            let header = peer_read_request(&mut peer).await;
            assert_eq!(header.command, Command::Tcp);
            let mut out = encode_empty_response();
            out.extend_from_slice(b"tail");
            peer.write_all(&out).await.expect("peer tail");
            // The stream drops here: the peer close.
        });
        let session = connect_over(client_stream, request_config())
            .await
            .expect("connect_over");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_tcp_bridge(&handle, reader, writer, DEFAULT_QUEUE_DEPTH);

        let mut buf = [0u8; 1024];
        let n = read_until_data(&mut handles, &mut buf).await;
        assert_eq!(&buf[..n], b"tail", "the queued response");
        // The downlink task observed the close and exited — the join
        // is deterministic (no polling needed).
        downlink_task.await.expect("downlink task");
        match handles.read_response(&mut buf) {
            Err(_) => {}
            Ok(other) => panic!("expected the closed signal, got {other} bytes"),
        }
        drop(handles);
        uplink_task.await.expect("uplink task");
        peer_task.await.expect("peer task");
    }

    #[tokio::test]
    async fn bridge_tcp_shutdown_drops_both_tasks_and_closes_the_stream() {
        // The RAII discipline: the handle drop cancels the blocked
        // downlink read, ends the uplink, drops both halves — the
        // peer observes the EOF (the join resolves deterministically).
        let (client_stream, mut peer) = duplex(64 * 1024);
        let peer_task = tokio::spawn(async move {
            let header = peer_read_request(&mut peer).await;
            assert_eq!(header.command, Command::Tcp);
            let mut tmp = [0u8; 16];
            let n = peer.read(&mut tmp).await.expect("peer read after shutdown");
            assert_eq!(n, 0, "the peer observes the session close");
        });
        let session = connect_over(client_stream, request_config())
            .await
            .expect("connect_over");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (handles, uplink_task, downlink_task) =
            spawn_tcp_bridge(&handle, reader, writer, DEFAULT_QUEUE_DEPTH);

        drop(handles);
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        peer_task.await.expect("peer task");
    }

    #[tokio::test]
    async fn bridge_tcp_parked_write_error_kills_the_pair() {
        // The uplink write-error branch, driven deterministically:
        // the silent peer + the tiny duplex buffer park the uplink
        // task on the oversized write (the partial-write loop
        // advances by the returned count — the 4-byte buffer takes
        // the first slice, then parks); the close signal drops the
        // peer, which errors the parked write (tokio duplex: a
        // dropped peer errors pending writes) — the pair dies, the
        // handle surfaces the close. (The yield bound gives the task
        // its scheduling turns; the park is forced by the buffer
        // capacity.)
        let (client_stream, peer) = duplex(4);
        let close_tx = silent_peer_handshake(peer, Command::Tcp);
        let session = connect_over(client_stream, request_config())
            .await
            .expect("connect_over");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_tcp_bridge(&handle, reader, writer, 1);

        handles
            .write_payload(&[0xABu8; 100])
            .expect("the queue accepted the payload");
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        // The peer close: the parked write errors, the pair dies.
        close_tx.send(()).expect("the close signal");
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        match handles.read_response(&mut [0u8; 16]) {
            Err(_) => {}
            Ok(other) => panic!("expected the closed signal, got {other} bytes"),
        }
        // The dead-task send mapping: the uplink receiver dropped
        // with the exited task — the next send surfaces BrokenPipe
        // (the pipeline's session-close signal, decision 3).
        match handles.write_payload(b"late") {
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::BrokenPipe),
            Ok(()) => panic!("expected the closed queue signal"),
        }
        drop(handles);
    }

    #[tokio::test]
    async fn bridge_tcp_backpressure_maps_to_would_block() {
        // The capacity argument: the silent peer + the tiny duplex
        // buffer park the uplink task on the first oversized write;
        // the queue (depth 1) then saturates — within depth+1 sends at
        // least one `WouldBlock` is forced (no timing assumption).
        let (client_stream, peer) = duplex(4);
        let close_tx = silent_peer_handshake(peer, Command::Tcp);
        let session = connect_over(client_stream, request_config())
            .await
            .expect("connect_over");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_tcp_bridge(&handle, reader, writer, 1);

        let payload = vec![0xABu8; 100]; // far beyond the 4-byte buffer
        let mut would_block = 0;
        for _ in 0..4 {
            match handles.write_payload(&payload) {
                Ok(()) => {}
                Err(err) => {
                    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
                    would_block += 1;
                }
            }
            tokio::task::yield_now().await;
        }
        assert!(would_block >= 1, "the queue saturation is forced");
        // Release: the close signal drops the peer — the uplink's
        // parked write errors and the task exits (the shutdown
        // broadcast alone cannot cancel it: the write future lives
        // inside the select branch body).
        drop(handles);
        close_tx.send(()).expect("the close signal");
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
    }

    #[tokio::test]
    async fn bridge_tcp_downlink_parked_send_errors_on_handle_drop() {
        // The downlink send-error path: the queue (depth 1)
        // saturates — the first chunk fills it, the second parks the
        // send inside the branch body; the handle drop drops the
        // receiver, which errors the parked send (the shutdown
        // broadcast cannot cancel it — it lives inside the body) —
        // the task exits on the send-error path. The yield gap
        // between the peer's writes keeps the chunks from
        // coalescing (the TCP stream has no message boundaries).
        let (client_stream, mut peer) = duplex(64 * 1024);
        let peer_task = tokio::spawn(async move {
            let header = peer_read_request(&mut peer).await;
            assert_eq!(header.command, Command::Tcp);
            peer.write_all(&encode_empty_response())
                .await
                .expect("peer response header");
            peer.write_all(b"one").await.expect("peer chunk1");
            // Yield gap: the downlink task consumes chunk1 (fills
            // the depth-1 queue) before chunk2 arrives.
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            peer.write_all(b"two").await.expect("peer chunk2");
            // Hold the stream until the client halves drop.
            let mut tmp = [0u8; 16];
            let _ = peer.read(&mut tmp).await;
        });
        let session = connect_over(client_stream, request_config())
            .await
            .expect("connect_over");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (handles, uplink_task, downlink_task) = spawn_tcp_bridge(&handle, reader, writer, 1);

        // Give the downlink task its turns to park on the saturated
        // send (chunk2 arrived; the queue holds chunk1).
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        // The handle drop: the receiver drops — the parked send errors.
        drop(handles);
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        peer_task.await.expect("peer task");
    }

    // ===== the UDP bridge =====

    #[tokio::test]
    async fn bridge_udp_round_trip() {
        let (client_stream, peer_stream) = duplex(64 * 1024);
        let peer_task = tokio::spawn(udp_echo_peer(peer_stream));
        let session = connect_over_udp(client_stream, request_config())
            .await
            .expect("connect_over_udp");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_udp_bridge(&handle, reader, writer, DEFAULT_QUEUE_DEPTH);

        handles.send_payload(b"query").expect("the uplink send");
        let mut buf = [0u8; 1024];
        let n = recv_until_data(&mut handles, &mut buf).await;
        assert_eq!(&buf[..n], b"answer", "the framed response datagram");

        drop(handles);
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        peer_task.await.expect("peer task");
    }

    #[tokio::test]
    async fn bridge_udp_parked_send_error_kills_the_pair() {
        // The UDP mirror of the parked-write test: the frame (2 + 100
        // bytes) far exceeds the 4-byte duplex buffer — the uplink
        // task parks mid-frame; the close signal drops the peer,
        // which errors the parked send — the pair dies, the handle
        // surfaces the close.
        let (client_stream, peer) = duplex(4);
        let close_tx = silent_peer_handshake(peer, Command::Udp);
        let session = connect_over_udp(client_stream, request_config())
            .await
            .expect("connect_over_udp");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_udp_bridge(&handle, reader, writer, 1);

        handles
            .send_payload(&[0xCDu8; 100])
            .expect("the queue accepted the datagram");
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        // The peer close: the parked send errors, the pair dies.
        close_tx.send(()).expect("the close signal");
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        match handles.recv_response(&mut [0u8; 16]) {
            Err(_) => {}
            Ok(other) => panic!("expected the closed signal, got {other} bytes"),
        }
        drop(handles);
    }

    #[tokio::test]
    async fn bridge_udp_backpressure_maps_to_would_block() {
        // The UDP mirror of the TCP capacity argument: the frame
        // (2 + 100 bytes) far exceeds the 4-byte duplex buffer — the
        // uplink task parks, the queue (depth 1) saturates.
        let (client_stream, peer) = duplex(4);
        let close_tx = silent_peer_handshake(peer, Command::Udp);
        let session = connect_over_udp(client_stream, request_config())
            .await
            .expect("connect_over_udp");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_udp_bridge(&handle, reader, writer, 1);

        let payload = vec![0xCDu8; 100];
        let mut would_block = 0;
        for _ in 0..4 {
            match handles.send_payload(&payload) {
                Ok(()) => {}
                Err(err) => {
                    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
                    would_block += 1;
                }
            }
            tokio::task::yield_now().await;
        }
        assert!(would_block >= 1, "the queue saturation is forced");
        // Release: the TCP backpressure mirror (the parked send needs
        // the peer close — the broadcast cannot cancel the branch body).
        drop(handles);
        close_tx.send(()).expect("the close signal");
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
    }

    #[tokio::test]
    async fn bridge_udp_downlink_parked_send_errors_on_handle_drop() {
        // The downlink send-error path (the UDP mirror): datagram
        // boundaries survive the queues — the first datagram fills
        // the depth-1 queue, the second parks the send inside the
        // branch body; the handle drop drops the receiver, which
        // errors the parked send — the task exits on the send-error
        // path. (No yield gap needed on the peer side: the datagram
        // framing keeps the boundaries — unlike the TCP stream.)
        let (client_stream, mut peer) = duplex(64 * 1024);
        let peer_task = tokio::spawn(async move {
            let header = peer_read_request(&mut peer).await;
            assert_eq!(header.command, Command::Udp);
            peer.write_all(&encode_empty_response())
                .await
                .expect("peer response header");
            // Two datagrams: the first fills the queue, the second
            // parks the downlink send.
            for payload in [b"one".to_vec(), b"two".to_vec()] {
                let mut frame = Vec::with_capacity(payload.len() + 2);
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(&payload);
                peer.write_all(&frame).await.expect("peer datagram");
            }
            // Hold the stream until the client halves drop.
            let mut tmp = [0u8; 16];
            let _ = peer.read(&mut tmp).await;
        });
        let session = connect_over_udp(client_stream, request_config())
            .await
            .expect("connect_over_udp");
        let (reader, writer) = session.split();
        let handle = tokio::runtime::Handle::current();
        let (handles, uplink_task, downlink_task) = spawn_udp_bridge(&handle, reader, writer, 1);

        // Give the downlink task its turns: it consumes the first
        // datagram (fills the queue) and parks on the second send.
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        // The handle drop: the receiver drops — the parked send errors.
        drop(handles);
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        peer_task.await.expect("peer task");
    }

    // ===== the dialer forms =====

    /// A full node template for the dialer forms (the field list
    /// mirrors the aeris-connect spec tests).
    fn test_spec(server: &str, port: u16) -> NodeSpec {
        NodeSpec {
            uuid: "11223344-5566-7788-9900-aabbccddeeff".to_owned(),
            server: server.to_owned(),
            port,
            tls: true,
            server_name: None,
            reality: None,
            network: aeris_connect::NodeNetwork::Tcp,
            vision: false,
            encryption: None,
            // 12-43 P1: нода заявляет UDP — UDP-тесты моста продолжают
            // проверять механику диала (отказ соединения), а не гейт.
            udp: true,
            xudp: false,
            packet_addr: false,
            fingerprint: None,
            ws_opts: None,
            http_opts: None,
            grpc_opts: None,
            h2_opts: None,
            mkcp_opts: None,
            xhttp_opts: None,
            xhttp_download: None,
            xhttp_reuse: None,
            alpn: None,
            dial: Default::default(),
            smux: None,
            ech: None,
            shadow_tls: None,
            trust: Default::default(),
            target: TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        }
    }

    /// The inert transport + TLS pair the dialer forms need (the forms
    /// fail closed before/within the dial — the values are never
    /// touched; empty root store: no handshake is possible).
    fn inert_transport_and_tls() -> (Transport, Arc<ClientConfig>) {
        let transport =
            Transport::new(aeris_transport::Settings::default()).expect("default settings");
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("safe default protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        (transport, tls)
    }

    /// The dialer construction rides a dedicated runtime (the sync
    /// dial methods run `block_on` — legal from a NON-worker thread:
    /// the test thread is external to the runtime workers — the
    /// decision 7 discipline).
    fn dialer_with(
        nodes: HashMap<String, NodeSpec>,
        depth: usize,
    ) -> (VlessTunDialer, tokio::runtime::Runtime) {
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let (transport, tls) = inert_transport_and_tls();
        let dialer = VlessTunDialer::new(
            rt.handle().clone(),
            nodes,
            transport,
            tls,
            None,
            Arc::new(crate::node_pools::NodePoolRegistry::new()),
        )
        .with_queue_depth(depth);
        (dialer, rt)
    }

    #[test]
    fn dialer_unknown_proxy_fails_closed() {
        let (mut dialer, _rt) = dialer_with(HashMap::new(), DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        assert!(
            dialer
                .dial_tcp("nope", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
        assert!(
            dialer
                .dial_udp("nope", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
    }

    #[test]
    fn dialer_refused_dial_fails_closed() {
        // Port 1 on the loopback refuses instantly (no listener): the
        // connect error surfaces through the io channel (the dial
        // fails BEFORE the TLS stage — the inert config is untouched).
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec("127.0.0.1", 1));
        let (mut dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        assert!(
            dialer
                .dial_tcp("p", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
        assert!(
            dialer
                .dial_udp("p", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
    }

    #[test]
    fn dialer_target_override_rides_the_flow_destination() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec("node.example", 443));
        let (dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        // IPv4 round-trips through IpAddr::to_string.
        let spec = dialer
            .spec_for(
                "p",
                &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2))),
                443,
            )
            .expect("spec");
        assert_eq!(spec.target.host, "203.0.113.2");
        assert_eq!(spec.target.port, 443);
        // IPv6 round-trips too (no brackets — FACT D5-8).
        let spec = dialer
            .spec_for(
                "p",
                &ProxyDialTarget::Ip(IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2001, 0x0db8, 0, 0, 0, 0, 0, 1,
                ))),
                80,
            )
            .expect("spec");
        assert_eq!(spec.target.host, "2001:db8::1");
        assert_eq!(spec.target.port, 80);
    }

    // ===== C8: нодная обёртка sing-mux (срез 12-41d) =====

    use std::time::Duration;

    use aeris_singmux::SmuxSession;
    use aeris_singmux::protocol::{
        ByteCursor, PROTOCOL_SMUX, STATUS_SUCCESS, VERSION1, decode_stream_request,
    };

    /// Нода-шаблон с `smux`-блоком (типизированная форма — парсинг
    /// слабых форм ответственность `aeris-connect`).
    fn test_spec_with_smux(server: &str, port: u16, only_tcp: bool) -> NodeSpec {
        let mut spec = test_spec(server, port);
        spec.smux = Some(aeris_connect::SmuxOptions {
            enabled: true,
            only_tcp,
            ..Default::default()
        });
        spec
    }

    #[test]
    fn dialer_smux_disabled_block_never_builds_the_pool() {
        let mut spec = test_spec("127.0.0.1", 1);
        spec.smux = Some(aeris_connect::SmuxOptions {
            enabled: false,
            ..Default::default()
        });
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), spec);
        let (mut dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        // Отказной диал падает fail-closed (прямой путь — без пула).
        assert!(
            dialer
                .dial_udp("p", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
        assert!(dialer.smux_pools.lock().expect("registry").is_empty());
    }

    #[test]
    fn dialer_smux_enabled_udp_builds_the_pool() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 1, false));
        let (mut dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        // Отказной underlying-диал пропагирует через пул — но сам
        // пул построен (реестр — одна запись на имя ноды).
        assert!(
            dialer
                .dial_udp("p", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
        assert_eq!(dialer.smux_pools.lock().expect("registry").len(), 1);
    }

    #[test]
    fn dialer_smux_only_tcp_falls_back_to_the_node_adapter() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 1, true));
        let (mut dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        // only-tcp: UDP мимо мультиплексора (паритет
        // `singmux.go:49-52`) — пул НЕ строится.
        assert!(
            dialer
                .dial_udp("p", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
        assert!(dialer.smux_pools.lock().expect("registry").is_empty());
    }

    #[test]
    fn dialer_smux_pool_reuse_is_name_keyed() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 1, false));
        let (dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let spec = dialer
            .spec_for(
                "p",
                &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                443,
            )
            .expect("spec");
        // Дисциплина гонки: вторая сборка возвращает ПЕРВУЮ
        // (`or_insert` сохраняет первый; реестр — на имя ноды).
        let first = dialer.smux_dialer("p", &spec).expect("pool");
        let second = dialer.smux_dialer("p", &spec).expect("pool");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(dialer.smux_pools.lock().expect("registry").len(), 1);
    }

    #[test]
    fn dialer_cascade_forms_refuse_smux_nodes() {
        // Границы КАСКАДНОЙ консумпции (срез 12-50B; AEONS: тихая
        // инертность недопустима): generic-карриед-методы — ЗАЩИТА
        // В ГЛУБИНУ (точка входа smux-каскада — путовые методы),
        // несущее со своим `smux` — отказ вложенности.
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 443, false));
        let (dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        // Несущее с активным `smux` (здесь же «p») — отказ.
        assert!(dialer.dial_tcp_to_carrier("p", "127.0.0.1", 443).is_err());
        // Generic-карриед-метод с активным `smux` — отказ (защита
        // в глубину: путовый путь — точка входа).
        let carrier = duplex(64 * 1024).0;
        assert!(
            dialer
                .dial_tcp_carried("p", &ProxyDialTarget::Ip(dst), 443, carrier)
                .is_err()
        );
        let carrier = duplex(64 * 1024).0;
        assert!(
            dialer
                .dial_udp_carried("p", &ProxyDialTarget::Ip(dst), 443, carrier)
                .is_err()
        );
    }

    // ===== каскадный smux (срез 12-50B P6) =====

    /// Каскадный пул строится на цепочный диал: пул — В реестре
    /// (ключ `cascade:{proxy}` — префикс от прямого), диал падает
    /// ЧЕСТНО на отказе цепочки (инертный транспорт: 127.0.0.1:1
    /// отклоняет), НЕ «not supported».
    #[test]
    fn dialer_cascade_smux_builds_the_pool_on_the_chain_dial() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 1, false));
        nodes.insert("c".to_owned(), test_spec("127.0.0.1", 1));
        let (dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        assert!(
            dialer
                .dial_tcp_cascade_smux("p", "c", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
        let registry = dialer.smux_pools.lock().expect("registry");
        assert_eq!(registry.len(), 1);
        assert!(registry.contains_key("cascade:p"));
    }

    /// UDP-вход каскадного пула: та же дисциплина (реестр + честный
    /// отказ цепочки; UDP-стрим фреймится в mux-стрим — паритет
    /// `ListenPacketContext`).
    #[test]
    fn dialer_cascade_smux_udp_rides_the_chain_pool() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 1, false));
        nodes.insert("c".to_owned(), test_spec("127.0.0.1", 1));
        let (dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        assert!(
            dialer
                .dial_udp_cascade_smux("p", "c", &ProxyDialTarget::Ip(dst), 443)
                .is_err()
        );
        assert!(
            dialer
                .smux_pools
                .lock()
                .expect("registry")
                .contains_key("cascade:p")
        );
    }

    /// Реестр каскадных пулов — name-keyed (дисциплина гонки C8:
    /// вторая сборка возвращает ПЕРВУЮ).
    #[test]
    fn dialer_cascade_smux_pool_reuse_is_name_keyed() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 1, false));
        nodes.insert("c".to_owned(), test_spec("127.0.0.1", 1));
        let (dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let spec = dialer
            .spec_for(
                "p",
                &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                443,
            )
            .expect("spec");
        let first = dialer
            .cascade_smux_dialer("p", "c", &spec)
            .expect("cascade pool");
        let second = dialer
            .cascade_smux_dialer("p", "c", &spec)
            .expect("cascade pool");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(dialer.smux_pools.lock().expect("registry").len(), 1);
    }

    /// Вложенность (несущее СО своим `smux`) — ЧЕСТНЫЙ отказ
    /// (граница док-модуля `aeris_connect::smux`); реестр пуст.
    #[test]
    fn dialer_cascade_smux_nested_carrier_refuses() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 1, false));
        nodes.insert("c".to_owned(), test_spec_with_smux("127.0.0.1", 1, false));
        let (dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        let err = dialer
            .dial_tcp_cascade_smux("p", "c", &ProxyDialTarget::Ip(dst), 443)
            .expect_err("вложенность отклоняется");
        assert!(
            err.to_string().contains("nested smux"),
            "форма отказа вложенности: {err}"
        );
        assert!(dialer.smux_pools.lock().expect("registry").is_empty());
    }

    /// Предикат маршрутизации `CarrierDialer`: внешний `smux` +
    /// vless-несущее без своего `smux`; `only-tcp` — UDP мимо пула
    /// (паритет `singmux.go:49-52`: carried-путь).
    #[test]
    fn dialer_cascade_smux_applicable_predicate() {
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), test_spec_with_smux("127.0.0.1", 1, false));
        nodes.insert(
            "tcp_only".to_owned(),
            test_spec_with_smux("127.0.0.1", 1, true),
        );
        nodes.insert("plain".to_owned(), test_spec("127.0.0.1", 1));
        nodes.insert("c".to_owned(), test_spec("127.0.0.1", 1));
        nodes.insert(
            "c_smux".to_owned(),
            test_spec_with_smux("127.0.0.1", 1, false),
        );
        let (dialer, _rt) = dialer_with(nodes, DEFAULT_QUEUE_DEPTH);
        // TCP-вход: пул применим.
        assert!(dialer.cascade_smux_applicable("p", "c", false));
        // UDP-вход: применим (не only-tcp).
        assert!(dialer.cascade_smux_applicable("p", "c", true));
        // only-tcp: UDP мимо пула (carried-путь).
        assert!(!dialer.cascade_smux_applicable("tcp_only", "c", true));
        assert!(dialer.cascade_smux_applicable("tcp_only", "c", false));
        // Внешняя нода без `smux` — НЕ применим.
        assert!(!dialer.cascade_smux_applicable("plain", "c", false));
        // Несущее со своим `smux` — НЕ применим (граница
        // вложенности — отказ существующим путём).
        assert!(!dialer.cascade_smux_applicable("p", "c_smux", false));
        // Несущее вне носителя — НЕ применим (честный отказ
        // существующим путём).
        assert!(!dialer.cascade_smux_applicable("p", "nope", false));
    }

    /// Фейк-сервер sing-mux (интероп C8): сессия поверх
    /// underlying-транспорта + грамматики обёртки
    /// `StreamRequest`/`StreamResponse` (ПУБЛИЧНЫЕ кодеки крейта —
    /// без дублирования грамматики); ассерт REAL-цели
    /// `StreamRequest` (доказательство паритета); TCP-эхо / UDP-
    /// фикс-ответ.
    async fn smux_echo_server(underlying: DuplexStream, udp: bool) {
        // Переговорный префикс пул-клиента (версия + протокол +
        // V1-паддинг): эталонный сервер читает его прежде чем
        // стартовать сессию (`protocolConn` ReadRequest) — здесь
        // честный паритет фейка (грамматика — док
        // `aeris_singmux::protocol`).
        let (mut read_half, write_half) = tokio::io::split(underlying);
        let mut head = [0u8; 2];
        read_half
            .read_exact(&mut head)
            .await
            .expect("negotiation head");
        assert_eq!(
            head[1], PROTOCOL_SMUX,
            "the fake server speaks smux (тестовый протокол)"
        );
        if head[0] == VERSION1 {
            let mut flag = [0u8; 1];
            read_half
                .read_exact(&mut flag)
                .await
                .expect("the padding flag");
            if flag[0] != 0 {
                let mut len = [0u8; 2];
                read_half
                    .read_exact(&mut len)
                    .await
                    .expect("the padding length");
                let mut pad = vec![0u8; u16::from_be_bytes(len) as usize];
                read_half
                    .read_exact(&mut pad)
                    .await
                    .expect("the padding body");
            }
        }
        let session = SmuxSession::server(tokio::io::join(read_half, write_half));
        let mut stream = session.accept().await.expect("the multiplex stream");
        // StreamRequest: аккумуляция до декодируемости (остаток —
        // первый батч данных — едет в эхо-луп).
        let mut pending = Vec::new();
        let mut tmp = [0u8; 256];
        let request = loop {
            let mut cursor = ByteCursor::new(&pending);
            match decode_stream_request(&mut cursor) {
                Ok(request) => {
                    let leftover = cursor.remainder().to_vec();
                    pending.clear();
                    pending.extend_from_slice(&leftover);
                    break request;
                }
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    let n = stream.read(&mut tmp).await.expect("peer read");
                    assert!(n > 0, "the client closed before the request");
                    pending.extend_from_slice(&tmp[..n]);
                }
                Err(err) => panic!("the stream request decode failed: {err}"),
            }
        };
        assert_eq!(request.udp, udp, "the StreamRequest network flag");
        assert_eq!(
            request.address,
            aeris_singmux::protocol::Address::V4(std::net::Ipv4Addr::new(203, 0, 113, 2)),
            "the REAL target of StreamRequest"
        );
        assert_eq!(request.port, Some(443), "the StreamRequest port");
        // StreamResponse: статус успеха (паритет clientConn Read).
        stream
            .write_all(&[STATUS_SUCCESS])
            .await
            .expect("peer response status");
        // Чтение с учётом остатка (первая запись клиента —
        // атомарный рекорд: запрос + данные).
        async fn read_pending<R>(
            pending: &mut Vec<u8>,
            stream: &mut R,
            out: &mut [u8],
        ) -> io::Result<()>
        where
            R: AsyncRead + Unpin,
        {
            let mut off = 0;
            while off < out.len() {
                if pending.is_empty() {
                    let n = stream.read(&mut out[off..]).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "the client closed",
                        ));
                    }
                    off += n;
                } else {
                    let n = (out.len() - off).min(pending.len());
                    out[off..off + n].copy_from_slice(&pending[..n]);
                    pending.drain(..n);
                    off += n;
                }
            }
            Ok(())
        }
        if udp {
            // Одна датаграмма (u16 BE длина + тело), один фикс-ответ.
            let mut len_bytes = [0u8; 2];
            read_pending(&mut pending, &mut stream, &mut len_bytes)
                .await
                .expect("peer datagram len");
            let len = u16::from_be_bytes(len_bytes) as usize;
            let mut payload = vec![0u8; len];
            read_pending(&mut pending, &mut stream, &mut payload)
                .await
                .expect("peer datagram body");
            assert_eq!(payload, b"query", "the datagram payload");
            let mut frame = Vec::with_capacity(b"answer".len() + 2);
            frame.extend_from_slice(&(b"answer".len() as u16).to_be_bytes());
            frame.extend_from_slice(b"answer");
            stream.write_all(&frame).await.expect("peer datagram out");
        } else {
            // TCP-эхо до EOF (первый батч — из остатка); смерть
            // сессии (Err) — закрытие (паритет FIN-дисциплины).
            let mut buf = [0u8; 4096];
            loop {
                if !pending.is_empty() {
                    let n = buf.len().min(pending.len());
                    buf[..n].copy_from_slice(&pending[..n]);
                    pending.drain(..n);
                    stream.write_all(&buf[..n]).await.expect("peer echo write");
                    continue;
                }
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        stream.write_all(&buf[..n]).await.expect("peer echo write");
                    }
                }
            }
        }
        // Держать стрим до закрытия клиента (FIN сессии — пул
        // `reset()`; EOF чтения — паритет FIN-дисциплины).
        let mut tail = [0u8; 16];
        let _ = stream.read(&mut tail).await;
    }

    /// Тестовый диалер обёртки: один underlying-эндпоинт (пул
    /// открывает одну сессию на диал); фейк-сервер спавнится рядом.
    fn smux_test_dialer(udp: bool) -> (SmuxDialer, JoinHandle<()>) {
        let (client_end, server_end) = duplex(64 * 1024);
        let peer_task = tokio::spawn(smux_echo_server(server_end, udp));
        let endpoints = Arc::new(Mutex::new(vec![client_end]));
        let factory =
            move |_deadline: Duration| -> aeris_singmux::session::BoxStreamFuture<'static> {
                let end = endpoints
                    .lock()
                    .expect("endpoints")
                    .pop()
                    .expect("one endpoint");
                Box::pin(
                    async move { Ok::<Box<dyn aeris_singmux::Stream>, io::Error>(Box::new(end)) },
                )
            };
        let dialer = SmuxDialer::with_factory(
            factory,
            &aeris_connect::SmuxOptions {
                protocol: aeris_connect::SmuxProtocol::Smux,
                ..Default::default()
            },
        )
        .expect("the smux dialer");
        (dialer, peer_task)
    }

    #[tokio::test]
    async fn bridge_tcp_smux_wrapper_round_trip() {
        // Полный стек C8: пул → обёртка clientConn (StreamRequest
        // REAL-целью ПЕРВОЙ записью, StreamResponse ПЕРВЫМ чтением)
        // → мостовые задачи (обобщённые трейты) → очередь пайплайна.
        let (dialer, peer_task) = smux_test_dialer(false);
        let target = TargetSpec {
            host: "203.0.113.2".to_owned(),
            port: 443,
        };
        let stream = dialer.dial_tcp(&target).await.expect("the smux dial");
        let (reader, writer) = stream.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_tcp_bridge(&handle, reader, writer, DEFAULT_QUEUE_DEPTH);

        handles.write_payload(b"ping").expect("the uplink send");
        let mut buf = [0u8; 1024];
        let n = read_until_data(&mut handles, &mut buf).await;
        assert_eq!(&buf[..n], b"ping", "the echoed uplink");

        drop(handles);
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        // Детерминированное закрытие пира: пул `reset()` шлёт FIN-
        // кадры (дроп мостовых полов FIN НЕ несёт — отличие 3 док-
        // модуля крейта: стрим-дроп возвращает токены).
        dialer.reset().await;
        peer_task.await.expect("peer task");
    }

    #[tokio::test]
    async fn bridge_udp_smux_wrapper_round_trip() {
        // UDP-зеркало: обёртка clientPacketConn (первая запись =
        // StreamRequest(UDP) + датаграмма u16 BE; далее —
        // датаграммы) поверх мостовых задач.
        let (dialer, peer_task) = smux_test_dialer(true);
        let target = TargetSpec {
            host: "203.0.113.2".to_owned(),
            port: 443,
        };
        let stream = dialer.dial_udp(&target).await.expect("the smux udp dial");
        let (reader, writer) = stream.split();
        let handle = tokio::runtime::Handle::current();
        let (mut handles, uplink_task, downlink_task) =
            spawn_udp_bridge(&handle, reader, writer, DEFAULT_QUEUE_DEPTH);

        handles.send_payload(b"query").expect("the uplink send");
        let mut buf = [0u8; 1024];
        let n = recv_until_data(&mut handles, &mut buf).await;
        assert_eq!(&buf[..n], b"answer", "the framed response datagram");

        drop(handles);
        uplink_task.await.expect("uplink task");
        downlink_task.await.expect("downlink task");
        // Детерминированное закрытие пира (FIN-кадры пула — TCP-
        // зеркало выше).
        dialer.reset().await;
        peer_task.await.expect("peer task");
    }
}
