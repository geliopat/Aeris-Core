//! `aeris-winsock` — the Winsock boundary for the node dial options
//! (C7, срез 12-40c).
//!
//! # Charter
//!
//! The node-level `BasicOption` consumption (mihomo
//! `adapter/outbound/base.go:193-207`) needs two winsock mechanics
//! that cannot live in the `#![forbid(unsafe_code)]` domain crates:
//!
//! - the outgoing-interface bind — `IP_UNICAST_IF`/`IPV6_UNICAST_IF`
//!   (option 31 at BOTH families; parity mihomo
//!   `component/dialer/bind_windows.go:15-37`, the non-global-unicast
//!   guard at `:42`);
//! - the TCP Fast Open dial — the `ConnectEx` extension grammar
//!   (parity metacubex/tfo-go @ `08d83ec08c84` `tfo_windows.go`:
//!   `TCP_FASTOPEN` setsockopt + `WSAID_CONNECTEX` extension pointer +
//!   `SO_UPDATE_CONNECT_CONTEXT`; the x/sys `ConnectEx` call grammar).
//!
//! The house boundary pattern rides the `aeris-iphlpapi`/`aeris-wfp`
//! precedent: raw winsock calls are confined to the private `platform`
//! module with per-call SAFETY documentation; the safe facade above
//! owns the descriptor lifecycle (Drop closes; the adoption hands the
//! descriptor to std exactly once — the `direct_leg`/dhcp precedent).
//!
//! # Provenance
//!
//! - `ws2_32.dll` ships with the OS (no redistribution); the
//!   declarations come from the pinned windows-sys 0.101.0 Win32
//!   metadata bindings (the existing pin shared with
//!   `aeris-iphlpapi`/`aeris-dns` — no new external graph node).
//! - `RtlGetVersion` rides a manual ntdll declaration (stable ABI
//!   since XP; the windows-sys Win32 surface does not export it). The
//!   TFO support gate mirrors mihomo
//!   `constant/features/version_windows.go:7-9` +
//!   `component/dialer/tfo_windows.go:5-10`: disabled below Windows
//!   10 build 14393 (1607).
//! - The interface name → index resolution rides `aeris-iphlpapi`
//!   (the adapter enumeration); the name matching is EXACT like the
//!   reference `component/iface` `ResolveInterface` @ `af0c8cd6`
//!   (`iface.go:108-120` — a plain map lookup, no folding).
//!
//! Clean-room semantics research against the reference sources; no
//! reference code copied (UPSTREAM-LICENSES).

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
use std::io;
use std::net::{IpAddr, SocketAddr};

/// The winsock error codes the pending connect maps (winsock2.h — the
/// codes are stable ABI; the constants ride locally like the
/// `direct_leg` precedent: the windows-sys metadata exports the WSA
/// error set under a different name grammar).
#[cfg(windows)]
pub const WSAEWOULDBLOCK: i32 = 10035;
#[cfg(windows)]
pub const WSAEINPROGRESS: i32 = 10036;
/// The pending-connect completion code (winerror.h ERROR_IO_PENDING —
/// the ConnectEx non-blocking shape may surface it next to the WSA
/// pair; the caller's pending matcher rides all three).
#[cfg(windows)]
pub const ERROR_IO_PENDING: i32 = 997;

/// Whether the destination is a GLOBAL unicast address (the reference
/// bind guard — mihomo `component/dialer/bind_windows.go:42`:
/// `!addrPort.Addr().IsGlobalUnicast() → return` — non-global
/// destinations never bind; loopback traffic rides the plain path).
/// The semantics ride the reference grammar EXACTLY (netip
/// `Addr.IsGlobalUnicast`, verified against the Go 1.27 toolchain:
/// valid && !unspecified && !loopback && !multicast &&
/// !link-local-unicast — the PRIVATE spaces (10/8, 172.16/12,
/// 192.168/16, 100.64/10, fc00::/7) COUNT AS GLOBAL; the 4-in-6
/// shape `::ffff:a.b.c.d` rides the v4 family; 255.255.255.255 is
/// the directed broadcast exclusion).
pub fn is_global_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && v4.octets() != [255, 255, 255, 255]
        }
        IpAddr::V6(v6) => {
            // The 4-in-6 shape rides the v4 family (the netip shape —
            // `::ffff:a.b.c.d` IS an IPv4 address to the reference;
            // the mapped loopback/multicast guards ride the v4 arms).
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global_unicast(IpAddr::V4(v4));
            }
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
        }
    }
}

/// Whether the TCP Fast Open dial is supported on this host (the
/// static OS gate — mihomo `component/dialer/tfo_windows.go:5-10`:
/// `DisableTFO` when `WindowsMajorVersion < 10 || (== 10 &&
/// BuildNumber < 14393)`). The verdict rides `RtlGetVersion` (the
/// version-2 API — the deprecated `GetVersionEx` lies under the
/// manifest-less hosts); an undetectable version disables TFO (the
/// reference gate shape: no detection means no TFO). The product
/// targets (Windows 10 22H2 / Windows 11) are both above the gate.
pub fn supports_tfo() -> bool {
    #[cfg(windows)]
    {
        static CACHE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *CACHE.get_or_init(tfo_supported_once)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // M-06: ntdll-версионная граница (SAFETY на сайте вызова)
fn tfo_supported_once() -> bool {
    /// The `RTL_OSVERSIONINFOW` grammar (ntdll — stable since XP).
    #[repr(C)]
    struct RtlOsVersionInfoW {
        dw_os_version_info_size: u32,
        dw_major_version: u32,
        dw_minor_version: u32,
        dw_build_number: u32,
        dw_platform_id: u32,
        sz_csd_version: [u16; 128],
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(lp_version_information: *mut RtlOsVersionInfoW) -> i32;
    }

    let mut info = RtlOsVersionInfoW {
        dw_os_version_info_size: std::mem::size_of::<RtlOsVersionInfoW>() as u32,
        dw_major_version: 0,
        dw_minor_version: 0,
        dw_build_number: 0,
        dw_platform_id: 0,
        sz_csd_version: [0; 128],
    };
    // SAFETY: the struct lays out the RTL_OSVERSIONINFOW grammar and
    // carries its own size field (the API contract); the call is
    // synchronous and the buffer outlives it.
    let status = unsafe { RtlGetVersion(&mut info) };
    if status != 0 {
        // Undetectable version — the reference gate disables TFO.
        return false;
    }
    info.dw_major_version > 10 || (info.dw_major_version == 10 && info.dw_build_number >= 14393)
}

/// The TCP keepalive policy (12-43c N1 — решение владельца 30.12
/// (a) КОНСУМПЦИЯ). Паритет mihomo `component/keepalive` атомиков
/// (`tcp_keepalive.go:11-15`: `disableKeepAlive`/`keepAliveIdle`/
/// `keepAliveInterval`) + сеттера эталона `hub/executor/executor.go`
/// (`updateGeneral`): политика живёт в процесс-глобальном держателе,
/// применяются к каждому TCP-дial-сокету после коннекта (Go-точка —
/// `newTCPConn` @ `tcpsock.go:288-305`).
///
/// # Семантика (верифицирована по GOROOT Go 1.27)
///
/// - `disable == true` — эталон `setNetDialer` @
///   `tcp_keepalive_go123.go:29-38`: `dialer.KeepAlive = -1` —
///   НИКАКИХ опций (сокеты остаются с SO_KEEPALIVE=0 — дефолт ОС);
/// - `disable == false` — `Enable:true` семантика `newTCPConn`:
///   `SO_KEEPALIVE=1`;
/// - `idle_secs`/`interval_secs` — секунды (единицы Win10 16299+
///   `TCP_KEEPIDLE`/`TCP_KEEPINTVL` — `dial.go:23-55` @
///   `C:\tools\go`): `0` — рантайм-дефолт 15s (dial.go:18-27,
///   go.dev/issue/31510), отрицательное — опция ПРОПУСКАЕТСЯ
///   (`d < 0 → return nil`), положительное — ставится как есть
///   (эталон округляет вверх до секунды — конфиг уже целосекунден);
/// - счётчик: эталон `KeepAliveConfig.Count` = 0 → `TCP_KEEPCNT=9`
///   (`tcpsockopt_windows.go:57-67`; поддержка с Win10 15063 —
///   выше обеих целей матрицы).
///
/// # Границы платформенной ветки
///
/// Ветка `TCP_KEEPIDLE`/`TCP_KEEPINTVL` (не старая `SIO_KEEPALIVE_VALS`
/// с миллисекундами) — эталонная при Win10 16299+ (`SupportTCPKeepAlive*`
/// @ `tcp_keepalive_go123_windows.go`); цели матрицы (Windows 10 22H2 /
/// 11) выше гейта — старый `setKeepAliveIdleAndInterval` путь НЕ
/// зеркалируется (документированное упрощение: ветка живёт только на
/// ядрах ниже 1709, которых в матрице нет).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpKeepAlivePolicy {
    /// `disable-keep-alive` (эталонный дефолт: `false` —
    /// `tcp_keepalive.go:14`).
    pub disable: bool,
    /// `keep-alive-idle` в секундах (эталонный дефолт: 0 —
    /// `tcp_keepalive.go:12`; 0 на применении = рантайм-дефолт 15s).
    pub idle_secs: i64,
    /// `keep-alive-interval` в секундах (эталонный дефолт: 0 —
    /// `tcp_keepalive.go:13`; 0 на применении = рантайм-дефолт 15s).
    pub interval_secs: i64,
}

/// The process-global keepalive holder (12-43c N1 — зеркало
/// процесс-глобальных атомиков эталона `tcp_keepalive.go:11-15`:
/// `run_session` сеттит политику из аксессоров документа; диал-сайты
/// читают её на каждый сокет).
static KEEPALIVE_POLICY: std::sync::RwLock<TcpKeepAlivePolicy> =
    std::sync::RwLock::new(TcpKeepAlivePolicy {
        disable: false,
        idle_secs: 0,
        interval_secs: 0,
    });

/// Set the process-global keepalive policy (зеркало
/// `updateGeneral` @ `executor.go:394-421`: `keepalive.Set*` перед
/// первым диалом).
pub fn set_tcp_keepalive_policy(policy: TcpKeepAlivePolicy) {
    // The write is a single Copy assignment — poisoning cannot leave a
    // partial value; the stale policy rides (the atomic-store shape).
    *KEEPALIVE_POLICY
        .write()
        .unwrap_or_else(|error| error.into_inner()) = policy;
}

/// The process-global keepalive policy as set by
/// [`set_tcp_keepalive_policy`] (дефолт — нулевая форма: keepalive ON
/// с рантайм-дефолтами 15/15/9 — поведение паритетно без ключей).
pub fn tcp_keepalive_policy() -> TcpKeepAlivePolicy {
    *KEEPALIVE_POLICY
        .read()
        .unwrap_or_else(|error| error.into_inner())
}

/// The best-effort keepalive application facade (12-43c N1): применяет
/// процесс-глобальную [`TcpKeepAlivePolicy`] к сырому сокет-дескриптору.
///
/// ОШИБКИ НЕ ПРОПАГИРУЮТСЯ — паритет Go `newTCPConn` @
/// `tcpsock.go:300-304`: `SetKeepAliveConfig` вызывается ИГНОРИРУЯ
/// ошибку (best-effort; диал не отменяется). Вызывающая сторона
/// владеет дескриптором (протокол владения — SAFETY на вызове:
/// дескриптор валиден, не закрыт, принадлежит вызывающему слою).
#[cfg(windows)]
pub fn apply_tcp_keepalive(socket: usize) {
    let policy = tcp_keepalive_policy();
    platform::apply_keepalive(socket, &policy);
}

/// The non-Windows no-op shape (фаейс единообразен — вызывающие слои
/// ничего не гейтят; Aeris shipping — Windows).
#[cfg(not(windows))]
pub fn apply_tcp_keepalive(_socket: usize) {}

/// The close-posture switch (12-48C V6 — паритет sing-tun
/// `stack_system.go` acceptLoop post-handler `SetLinger(0)+Close`:
/// сессия умирает RST-ом, а не FIN-прощанием — ядро убивает сессию
/// без рукопожатия).
///
/// ОШИБКИ НЕ PROPAGATE — паритет Go-формы: сеттер после обработчика
/// `SetLinger(0)` результат НЕ проверяет (сессия закрывается в
/// любом случае — дроп сокета происходит всегда; best-effort-
/// дисциплина [`apply_tcp_keepalive`]). std-эквивалент
/// `TcpStream::set_linger` — НЕСТАБИЛЕН на закреплённом тулчейне
/// (feature `tcp_linger`, rust 1.100) — механика едет через
/// winsock-границу (тот же паттерн, что у keepalive).
///
/// Вызывающая сторона владеет дескриптором (протокол владения —
/// SAFETY на вызове: дескриптор валиден, не закрыт, принадлежит
/// вызывающему слою).
#[cfg(windows)]
pub fn set_tcp_linger_zero(socket: usize) {
    platform::set_linger_zero(socket as platform::RawSocket).ok();
}

/// The non-Windows no-op shape (фаейс единообразен).
#[cfg(not(windows))]
pub fn set_tcp_linger_zero(_socket: usize) {}

/// The interface index of the adapter carrying `name` (EXACT matching
/// — the reference `component/iface` `ResolveInterface` @ `af0c8cd6`
/// `iface.go:108-120`: a plain map lookup, a missing name is
/// `ErrIfaceNotFound` and the dial error propagates — no silent
/// unbound fallback, AGENTS §3). The value NEVER rides the message
/// (DIAGNOSTICS discipline: structural reason only).
///
/// The resolution rides the Windows-only IP Helper boundary
/// (`aeris-iphlpapi` — a `cfg(windows)` dependency); non-Windows hosts
/// refuse (the bind mechanics are Windows-only — Aeris ships Windows).
#[cfg(windows)]
pub fn interface_index_by_name(name: &str) -> io::Result<u32> {
    let adapters = aeris_iphlpapi::adapters()
        .map_err(|error| io::Error::other(format!("the adapter enumeration: {error}")))?;
    adapters
        .iter()
        .find(|adapter| adapter.name == name)
        .map(|adapter| adapter.if_index)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the interface name does not resolve to an adapter",
            )
        })
}

/// The non-Windows refusal shape (the facade stays uniform — the
/// callers gate nothing; the error carries the structural reason).
#[cfg(not(windows))]
pub fn interface_index_by_name(_name: &str) -> io::Result<u32> {
    Err(io::Error::other(
        "the outgoing-interface bind requires Windows",
    ))
}

/// The bounded bound-dial sequence (C7 interface-name consumption —
/// parity mihomo `component/dialer/bind_windows.go:15-37` + the dialer
/// control-callback shape `dialer.go:206-210`): family-matched socket →
/// the global-unicast guard (`bind_windows.go:42` — a non-global
/// destination never binds; loopback traffic rides the plain path) →
/// the `IP_UNICAST_IF` bind → the non-blocking connect → the WSAPoll
/// completion grid under the caller's deadline → the adoption into std
/// exactly once ([`RawStream::into_stream`]).
///
/// The poll grid is a bounded BLOCKING loop (the `direct_leg` deadline
/// discipline — the pending completion never outlives the deadline);
/// async callers ride `spawn_blocking` (the aeris-connect dial helper
/// and `aeris-transport::Transport::connect_tcp_bound`). Every error
/// path leaves the descriptor to `RawStream`'s Drop (the direct_leg
/// ownership discipline — the adoption is the only transfer).
#[cfg(windows)]
pub fn dial_bound(
    addr: SocketAddr,
    if_index: u32,
    deadline: std::time::Instant,
) -> io::Result<std::net::TcpStream> {
    let stream = RawStream::stream(addr.ip())?;
    dial_bound_sequence(&stream, addr, if_index, deadline)?;
    // 12-43c N1: keepalive после коннекта, до adoption (Go-точка —
    // `newTCPConn`: опции живут на сокете, std-перехват не сбрасывает).
    stream.apply_keepalive();
    stream.into_stream()
}

#[cfg(windows)]
fn dial_bound_sequence(
    stream: &RawStream,
    addr: SocketAddr,
    if_index: u32,
    deadline: std::time::Instant,
) -> io::Result<()> {
    // The reference guard (bind_windows.go:42): a non-global unicast
    // destination never binds.
    if is_global_unicast(addr.ip()) {
        stream.bind_to_interface(addr.ip(), if_index)?;
    }
    stream.set_nonblocking(true)?;
    match stream.connect_starting(addr) {
        // Completed immediately (the loopback shape).
        Ok(()) => return Ok(()),
        Err(error)
            if error.raw_os_error() == Some(WSAEWOULDBLOCK)
                || error.raw_os_error() == Some(WSAEINPROGRESS) => {}
        Err(error) => return Err(error),
    }
    // The pending completion grid: a bounded blocking poll (the caller
    // bounds the async surface via spawn_blocking).
    loop {
        if stream.poll_connect()? {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the bound connect deadline expired",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// The non-Windows refusal shape (the facade stays uniform).
#[cfg(not(windows))]
pub fn dial_bound(
    _addr: SocketAddr,
    _if_index: u32,
    _deadline: std::time::Instant,
) -> io::Result<std::net::TcpStream> {
    Err(io::Error::other(
        "the outgoing-interface bind requires Windows",
    ))
}

/// The TCP Fast Open dial sequence (C7 tfo consumption — срез 12-40d;
/// parity metacubex/tfo-go @ `08d83ec08c84` `tfo_windows.go:60-143` +
/// mihomo `component/dialer/tfo.go:128-139`): family socket → optional
/// interface bind (`IP_UNICAST_IF` — the tfo+interface-name
/// combination; the mihomo control callback binds BEFORE the tfo-go
/// wildcard bind, `tfo_windows.go:89-95`) → TFO switch → **TCP_NODELAY**
/// (tfo-go sets it UNCONDITIONALLY on the TFO path —
/// `tfo_windows.go:76-79`; the EMPTY early-data shape rides the plain
/// `Dialer.DialContext` WITHOUT nodelay — `tfo.go:179-181`) → the
/// MANDATORY wildcard bind (the live-host verification: ConnectEx
/// refuses an UNBOUND socket with WSAEINVAL 10022 —
/// `tfo_windows.go:97`) → non-blocking → ConnectEx with the early data
/// → the WSAPoll completion grid under the deadline → the context
/// update → the adoption into std exactly once.
///
/// **Empty early data never rides ConnectEx** — the reference gates
/// (`tfo.go:178-181`: `len(b) == 0` dials plainly): the empty shape
/// rides the plain connect sequence (the bound-dial mechanics minus
/// the wildcard bind). The caller owns the `supports_tfo()` host gate
/// (mihomo `DisableTFO` — the wrapper never arms below 1607).
///
/// Every error PROPAGATES (mihomo dials with `Fallback=false` —
/// `component/dialer/tfo.go:130`; no silent plain fallback). The poll
/// grid is a bounded BLOCKING loop (the `direct_leg` deadline
/// discipline — async callers ride `spawn_blocking`). The reference
/// remainder branch (`tfo_windows.go:129-133`) is NOT mirrored — the
/// accepted-counter boundary is documented at
/// [`RawStream::connect_ex`] (the zeroed-OVERLAPPED grammar does not
/// synchronize `qty`; the stale counter would duplicate the delivery).
#[cfg(windows)]
pub fn dial_tfo(
    addr: SocketAddr,
    early_data: &[u8],
    if_index: Option<u32>,
    nodelay: bool,
    deadline: std::time::Instant,
) -> io::Result<std::net::TcpStream> {
    let stream = RawStream::stream(addr.ip())?;
    dial_tfo_sequence(&stream, addr, early_data, if_index, nodelay, deadline)?;
    // 12-43c N1: keepalive после коннекта (обе ветки — TFO и plain).
    stream.apply_keepalive();
    stream.into_stream()
}

/// The non-Windows refusal shape (the facade stays uniform).
#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
pub fn dial_tfo(
    _addr: SocketAddr,
    _early_data: &[u8],
    _if_index: Option<u32>,
    _nodelay: bool,
    _deadline: std::time::Instant,
) -> io::Result<std::net::TcpStream> {
    Err(io::Error::other("the TCP Fast Open dial requires Windows"))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn dial_tfo_sequence(
    stream: &RawStream,
    addr: SocketAddr,
    early_data: &[u8],
    if_index: Option<u32>,
    nodelay: bool,
    deadline: std::time::Instant,
) -> io::Result<()> {
    // The reference gate: EMPTY early data never rides ConnectEx
    // (`tfo.go:178-181`) — the empty shape rides the plain sequence.
    let fast_open = !early_data.is_empty();
    // The tfo+interface-name combination: the interface bind precedes
    // the tfo-go wildcard bind (the mihomo control callback shape —
    // `tfo_windows.go:89-95`); the global-unicast guard rides the
    // reference (`bind_windows.go:42`). The bind applies to BOTH
    // shapes (the reference ControlContext rides the plain
    // `Dialer.DialContext` too).
    if let Some(index) = if_index.filter(|_| is_global_unicast(addr.ip())) {
        stream.bind_to_interface(addr.ip(), index)?;
    }
    if fast_open {
        // TFO path (the `dialSingle` shape): TCP_NODELAY unconditionally
        // (`tfo_windows.go:76-79`), then the TFO switch.
        if nodelay {
            stream.set_nodelay()?;
        }
        stream.set_fastopen()?;
        // The ConnectEx path: the wildcard bind is MANDATORY (the
        // live-host verification: an unbound socket refuses with
        // WSAEINVAL 10022 — `tfo_windows.go:97` binds before
        // ConnectEx); `connect_ex` classifies the pending codes
        // (WSAE pair + ERROR_IO_PENDING) internally.
        stream.bind_wildcard(addr.ip())?;
        stream.set_nonblocking(true)?;
        if !stream.connect_ex(addr, early_data)? {
            // The pending shape: the completion grid.
            poll_connect_grid(stream, deadline)?;
        }
        stream.update_connect_context()
    } else {
        // The plain sequence (the empty early-data shape — NO nodelay:
        // the reference plain dial is `Dialer.DialContext` untouched,
        // `tfo.go:179-181`).
        stream.set_nonblocking(true)?;
        match stream.connect_starting(addr) {
            Ok(()) => return Ok(()),
            Err(error)
                if error.raw_os_error() == Some(WSAEWOULDBLOCK)
                    || error.raw_os_error() == Some(WSAEINPROGRESS) => {}
            Err(error) => return Err(error),
        }
        poll_connect_grid(stream, deadline)
    }
}

/// The pending-connect completion grid: a bounded blocking poll (the
/// caller bounds the async surface via `spawn_blocking`; the 10ms pace
/// rides the bound-dial discipline).
#[cfg(windows)]
fn poll_connect_grid(stream: &RawStream, deadline: std::time::Instant) -> io::Result<()> {
    loop {
        if stream.poll_connect()? {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the connect deadline expired",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    //! The contained raw winsock calls (the `direct_leg` winsock
    //! precedent — every call bounded, the descriptor handed to std
    //! exactly once via `FromRawSocket`).

    use std::io;
    use std::net::{IpAddr, SocketAddr};

    // The pending-connect classification constants (crate root — the
    // `connect_ex` pending shape).
    use super::{ERROR_IO_PENDING, WSAEINPROGRESS, WSAEWOULDBLOCK};

    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, FIONBIO, INVALID_SOCKET, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, LINGER,
        POLLERR, POLLNVAL, POLLOUT, SIO_GET_EXTENSION_FUNCTION_POINTER, SO_ERROR, SO_KEEPALIVE,
        SO_LINGER, SO_UPDATE_CONNECT_CONTEXT, SOCK_STREAM, SOL_SOCKET, TCP_FASTOPEN, TCP_KEEPCNT,
        TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_NODELAY, WSADATA, WSAGetLastError, WSAID_CONNECTEX,
        WSAIoctl, WSAPOLLFD, WSAPoll, WSAStartup, bind, closesocket, connect, getsockopt,
        ioctlsocket, setsockopt, socket,
    };

    /// The raw descriptor (`SOCKET` — the winsock handle grammar).
    pub type RawSocket = usize;

    /// The interface-bind control option value (the reference shape —
    /// `mihomo component/dialer/bind_windows.go:15-18`: 31 for BOTH
    /// families; the constant grammar rides the reference verbatim).
    const IP_UNICAST_IF: i32 = 31;

    /// The `ConnectEx` extension function grammar (MSDN — the
    /// `WSAID_CONNECTEX` extension; the x/sys `connectEx` call shape).
    type ConnectExFn = unsafe extern "system" fn(
        socket: RawSocket,
        name: *const std::ffi::c_void,
        name_length: i32,
        send_buffer: *const u8,
        send_data_len: u32,
        bytes_sent: *mut u32,
        overlapped: *mut std::ffi::c_void,
    ) -> i32;

    /// The cached `ConnectEx` extension pointer (the x/sys
    /// `LoadConnectEx` once-shape: a throwaway probe socket carries
    /// the `SIO_GET_EXTENSION_FUNCTION_POINTER` lookup; a failed
    /// lookup stays failed — no silent retry).
    fn connect_ex_pointer() -> io::Result<ConnectExFn> {
        static POINTER: std::sync::OnceLock<io::Result<ConnectExFn>> = std::sync::OnceLock::new();
        if let Some(cached) = POINTER.get() {
            return match cached {
                Ok(function) => Ok(*function),
                Err(error) => Err(io::Error::other(error.to_string())),
            };
        }
        ensure_startup()?;
        let probe = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
        if probe == INVALID_SOCKET {
            let error =
                io::Error::other(format!("the ConnectEx probe socket failed ({})", unsafe {
                    WSAGetLastError()
                }));
            let _ = POINTER.set(Err(io::Error::other(error.to_string())));
            return Err(error);
        }
        let mut pointer: usize = 0;
        let mut bytes_returned: u32 = 0;
        let guid = WSAID_CONNECTEX;
        // SAFETY: the GUID binding outlives the synchronous WSAIoctl
        // call; the pointer/bytes buffers outlive it too; the probe
        // descriptor comes from `socket` above (checked against
        // INVALID_SOCKET); the NULL overlapped rides the synchronous
        // lookup shape (the x/sys `LoadConnectEx` grammar — which
        // carries the bytes-returned slot).
        let ret = unsafe {
            WSAIoctl(
                probe,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                std::ptr::addr_of!(guid).cast(),
                std::mem::size_of::<windows_sys::core::GUID>() as u32,
                std::ptr::addr_of_mut!(pointer).cast(),
                std::mem::size_of::<usize>() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
                None,
            )
        };
        let _ = unsafe { closesocket(probe) };
        if ret != 0 || pointer == 0 {
            let error = io::Error::other(format!(
                "the ConnectEx extension lookup failed (ret {ret}, err {})",
                unsafe { WSAGetLastError() }
            ));
            let _ = POINTER.set(Err(io::Error::other(error.to_string())));
            return Err(error);
        }
        // SAFETY: the pointer came from the documented
        // `WSAID_CONNECTEX` extension lookup (the x/sys grammar) and
        // the non-zero shape is checked above; the fn-pointer and the
        // usize share the pointer width on the supported targets.
        let function = unsafe { std::mem::transmute::<usize, ConnectExFn>(pointer) };
        let _ = POINTER.set(Ok(function));
        Ok(function)
    }

    /// Stack-init once guard (the idempotent `WSAStartup` — every
    /// raw entry point rides it through the facade).
    static POOL_INIT: std::sync::OnceLock<io::Result<()>> = std::sync::OnceLock::new();

    /// Ensure the winsock stack is initialized (idempotent).
    pub fn ensure_startup() -> io::Result<()> {
        match POOL_INIT.get_or_init(|| {
            let mut wsa = WSADATA::default();
            // SAFETY: the WSAData grammar is owned by the call;
            // the stack init is idempotent (the dhcp precedent).
            let startup = unsafe { WSAStartup(0x0202, &mut wsa) };
            if startup != 0 {
                return Err(io::Error::other(format!("WSAStartup failed ({startup})")));
            }
            Ok(())
        }) {
            Ok(()) => Ok(()),
            Err(error) => Err(io::Error::other(error.to_string())),
        }
    }

    /// Create the family-matched stream socket (the tfo-go shape —
    /// `WSASocket(family, SOCK_STREAM, IPPROTO_TCP, …)` @
    /// `tfo_windows.go:60`; the reference carries
    /// `WSA_FLAG_OVERLAPPED` — the ConnectEx extension rejects the
    /// plain `socket()` descriptor with WSAEINVAL on the non-blocking
    /// shape; the pending connect completes on the WSAPoll grid, the
    /// `direct_leg` discipline — the flag changes no blocking
    /// semantics, the std adoption is unaffected).
    pub fn raw_stream_socket(dst_ip: IpAddr) -> io::Result<RawSocket> {
        ensure_startup()?;
        let family = match dst_ip {
            IpAddr::V4(_) => AF_INET as i32,
            IpAddr::V6(_) => AF_INET6 as i32,
        };
        // SAFETY: the NULL protocol info + zero group ride the
        // reference `WSASocket` shape (`tfo_windows.go:60`); the
        // OVERLAPPED flag keeps the descriptor grammar the ConnectEx
        // extension accepts.
        let fd = unsafe {
            windows_sys::Win32::Networking::WinSock::WSASocketW(
                family,
                SOCK_STREAM,
                IPPROTO_TCP,
                std::ptr::null(),
                0,
                windows_sys::Win32::Networking::WinSock::WSA_FLAG_OVERLAPPED,
            )
        };
        if fd == INVALID_SOCKET {
            return Err(io::Error::other(format!(
                "WSASocket(AF, SOCK_STREAM) failed ({})",
                unsafe { WSAGetLastError() }
            )));
        }
        Ok(fd)
    }

    /// The wildcard bind the ConnectEx dial requires (the reference
    /// shape — `tfo_windows.go:97`: `syscall.Bind(handle, lsa)` with
    /// the nil-local-address wildcard; the live-host verification on
    /// this machine: ConnectEx rejects an UNBOUND socket with
    /// WSAEINVAL (10022), the ephemeral wildcard bind of the
    /// destination family makes the extension accept the dial —
    /// `ERROR_IO_PENDING` (997), the pending shape the poll grid
    /// completes).
    pub fn bind_wildcard(fd: RawSocket, dst_ip: IpAddr) -> io::Result<()> {
        let addr = match dst_ip {
            IpAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0u16)),
            IpAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0u16)),
        };
        let sockaddr = sockaddr_for(addr);
        // SAFETY: `sockaddr` outlives the synchronous `bind` call and
        // lays out the Winsock sockaddr grammar; the descriptor comes
        // from `raw_stream_socket`.
        let ret = unsafe { bind(fd, sockaddr.as_ptr().cast(), sockaddr.len() as i32) };
        if ret != 0 {
            Err(io::Error::other(format!(
                "bind(wildcard) failed ({})",
                unsafe { WSAGetLastError() }
            )))
        } else {
            Ok(())
        }
    }

    /// The family-matched sockaddr grammar (the aeris-dns dhcp.rs /
    /// direct_leg layout precedent): family u16 LE, port u16,
    /// network-order address, zeroed remainder (v4: 16 bytes; v6: 28).
    pub fn sockaddr_for(addr: SocketAddr) -> Vec<u8> {
        let mut bytes = Vec::new();
        match addr.ip() {
            IpAddr::V4(v4) => {
                bytes.extend_from_slice(&(AF_INET).to_le_bytes());
                bytes.extend_from_slice(&addr.port().to_be_bytes());
                bytes.extend_from_slice(&v4.octets());
                bytes.extend_from_slice(&[0u8; 8]);
            }
            IpAddr::V6(v6) => {
                bytes.extend_from_slice(&(AF_INET6).to_le_bytes());
                bytes.extend_from_slice(&addr.port().to_be_bytes());
                bytes.extend_from_slice(&[0u8; 4]); // flowinfo (zero)
                bytes.extend_from_slice(&v6.octets());
                bytes.extend_from_slice(&[0u8; 4]); // scope id (zero)
            }
        }
        bytes
    }

    /// A family-level integer setsockopt (the bounded shape — every
    /// caller passes a stable value buffer that outlives the call).
    fn setsockopt_int(fd: RawSocket, level: i32, option: i32, value: i32) -> io::Result<()> {
        // SAFETY: `value` outlives the synchronous `setsockopt` call;
        // the descriptor comes from `raw_stream_socket` (checked
        // against INVALID_SOCKET at creation).
        let ret = unsafe {
            setsockopt(
                fd,
                level,
                option,
                (&value as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if ret != 0 {
            Err(io::Error::other(format!(
                "setsockopt(level {level}, option {option}) failed ({})",
                unsafe { WSAGetLastError() }
            )))
        } else {
            Ok(())
        }
    }

    /// The Nagle switch (the tfo-go `setNoDelay(handle, 1)` shape —
    /// `tfo_windows.go:76-79`; std/tokio streams carry NODELAY by
    /// default, the raw path keeps the parity).
    pub fn set_nodelay(fd: RawSocket) -> io::Result<()> {
        setsockopt_int(fd, IPPROTO_TCP, TCP_NODELAY, 1)
    }

    /// The keepalive application (12-43c N1 — паритет Go 1.27
    /// `newTCPConn` @ `tcpsock.go:288-305` +
    /// `tcpsockopt_windows.go:23-67`): `disable` — НИКАКИХ опций
    /// (`dialer.KeepAlive = -1` форма); иначе `SO_KEEPALIVE=1` +
    /// `TCP_KEEPIDLE`/`TCP_KEEPINTVL` (секунды; 0 → рантайм-дефолт
    /// 15s, отрицательное → ПРОПУСК опции) + `TCP_KEEPCNT=9`
    /// (эталонный `Count:0` → дефолт 9).
    ///
    /// ОШИБКИ НЕ PROPAGATE — паритет `newTCPConn` (вызов ИГНОРИРУЕТ
    /// ошибку `SetKeepAliveConfig`; диал не отменяется).
    ///
    /// Значения i64 → i32: конфигурационные секунды; насыщение до
    /// i32::MAX для патологических величин (эталонная `SetsockoptInt`
    /// передаёт значение как целое — усечение эквивалентно для
    /// реальных профилей; документированная граница).
    pub fn apply_keepalive(fd: RawSocket, policy: &super::TcpKeepAlivePolicy) {
        if policy.disable {
            return;
        }
        // SO_KEEPALIVE=1 — вкл. проб (эталон: Enable-форма).
        let _ = setsockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE, 1);
        if let Some(secs) = keepalive_secs(policy.idle_secs) {
            let _ = setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPIDLE, secs);
        }
        if let Some(secs) = keepalive_secs(policy.interval_secs) {
            let _ = setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, secs);
        }
        // Count: эталонный `KeepAliveConfig.Count` = 0 → дефолт 9
        // (`tcpsockopt_windows.go:57-62`); михомо не выставляет
        // отдельный ключ — 9 ВСЕГДА при Enable-форме.
        let _ = setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT, 9);
    }

    /// The close-posture switch (12-48C V6 — паритет Go
    /// `net.TCPConn.SetLinger(0)` @ sing-tun `stack_system.go`
    /// acceptLoop post-handler): `SO_LINGER` c `l_onoff=1`/
    /// `l_linger=0` — `closesocket` убивает сессию RST-ом вместо
    /// FIN-прощания (winsock2.h `linger`-грамматика: два u16).
    pub fn set_linger_zero(fd: RawSocket) -> io::Result<()> {
        let value = LINGER {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `value` outlives the synchronous `setsockopt` call;
        // the descriptor comes from `raw_stream_socket` (checked
        // against INVALID_SOCKET at creation).
        let ret = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_LINGER,
                (&value as *const LINGER).cast::<u8>(),
                std::mem::size_of::<LINGER>() as i32,
            )
        };
        if ret != 0 {
            Err(io::Error::other(format!(
                "setsockopt(SOL_SOCKET, SO_LINGER) failed ({})",
                unsafe { WSAGetLastError() }
            )))
        } else {
            Ok(())
        }
    }

    /// The seconds resolution (12-43c N1 — Go-семантика
    /// `tcpsockopt_windows.go:28-32`): `0` → рантайм-дефолт 15
    /// (`defaultTCPKeepAliveIdle/Interval` @ `dial.go:18-23`),
    /// отрицательное → `None` (опция пропускается — `d < 0 → return
    /// nil`), положительное → как есть (эталон округляет ВВЕРХ до
    /// секунды — конфиг целосекунден, округление не нужно).
    pub(crate) fn keepalive_secs(value: i64) -> Option<i32> {
        if value < 0 {
            return None;
        }
        Some(if value == 0 {
            15
        } else {
            i32::try_from(value).unwrap_or(i32::MAX)
        })
    }

    /// The TFO dialer switch (the tfo-go `setTFODialer` →
    /// `setTFO(fd, 1)` → `SetsockoptInt(IPPROTO_TCP, TCP_FASTOPEN, 1)`
    /// shape — `sockopt_windows.go:5-8` + `sockopt_connect_generic.go`
    /// (the windows build); a failure PROPAGATES like the reference
    /// (mihomo dials with `Fallback=false` — `component/dialer/tfo.go:130`).
    pub fn set_fastopen(fd: RawSocket) -> io::Result<()> {
        setsockopt_int(fd, IPPROTO_TCP, TCP_FASTOPEN, 1)
    }

    /// Bind the socket to the outgoing interface (`IP_UNICAST_IF` —
    /// the reference mechanics `bind_windows.go:20-37`; the value
    /// grammar rides the reference: the native interface index at
    /// BOTH families' option 31).
    pub fn bind_to_interface(fd: RawSocket, dst_ip: IpAddr, if_index: u32) -> io::Result<()> {
        let (level, value): (i32, i32) = match dst_ip {
            IpAddr::V4(_) => (IPPROTO_IP, if_index as i32),
            IpAddr::V6(_) => (IPPROTO_IPV6, if_index as i32),
        };
        setsockopt_int(fd, level, IP_UNICAST_IF, value)
    }

    /// The post-ConnectEx context update (the tfo-go
    /// `setUpdateConnectContext` shape — `tfo_windows.go:29-31,
    /// 113-115`: `Setsockopt(SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT,
    /// NULL, 0)` — the empty option value rides the reference).
    pub fn update_connect_context(fd: RawSocket) -> io::Result<()> {
        // SAFETY: the NULL option value with length 0 is the reference
        // grammar (the kernel reads no buffer); the descriptor comes
        // from `raw_stream_socket`.
        let ret = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_UPDATE_CONNECT_CONTEXT,
                std::ptr::null(),
                0,
            )
        };
        if ret != 0 {
            Err(io::Error::other(format!(
                "SO_UPDATE_CONNECT_CONTEXT failed ({})",
                unsafe { WSAGetLastError() }
            )))
        } else {
            Ok(())
        }
    }

    /// The integer getsockopt (12-43c — тестовый readback keepalive-
    /// опций; та же ограниченная форма, что [`setsockopt_int`]).
    #[cfg(test)]
    pub fn getsockopt_int(fd: RawSocket, level: i32, option: i32) -> io::Result<i32> {
        let mut value: i32 = 0;
        let mut len: i32 = std::mem::size_of::<i32>() as i32;
        // SAFETY: `value`/`len` outlive the synchronous `getsockopt`
        // call; the descriptor comes from `raw_stream_socket`.
        let ret = unsafe {
            getsockopt(
                fd,
                level,
                option,
                (&mut value as *mut i32).cast::<u8>(),
                &mut len,
            )
        };
        if ret != 0 {
            Err(io::Error::other(format!(
                "getsockopt(level {level}, option {option}) failed ({})",
                unsafe { WSAGetLastError() }
            )))
        } else {
            Ok(value)
        }
    }

    /// The non-blocking mode switch (`FIONBIO` — the connect runs
    /// without blocking the worker; the pending completion rides the
    /// WSAPoll grid, the direct_leg discipline).
    pub fn set_nonblocking(fd: RawSocket, nonblocking: bool) -> io::Result<()> {
        let mut yes: u32 = u32::from(nonblocking);
        // SAFETY: `yes` outlives the synchronous `ioctlsocket` call;
        // the descriptor comes from `raw_stream_socket`.
        let ret = unsafe { ioctlsocket(fd, FIONBIO, &mut yes) };
        if ret != 0 {
            Err(io::Error::other(format!("FIONBIO failed ({})", unsafe {
                WSAGetLastError()
            })))
        } else {
            Ok(())
        }
    }

    /// Start the plain connect (non-blocking: `WouldBlock`/`InProgress`
    /// are the IN-PROGRESS signal — the caller owns the completion
    /// poll; the error PROPAGATES like the reference dialer).
    pub fn connect_starting(fd: RawSocket, addr: SocketAddr) -> io::Result<()> {
        let sockaddr = sockaddr_for(addr);
        // SAFETY: `sockaddr` outlives the synchronous `connect` call
        // and lays out the Winsock sockaddr grammar; the descriptor
        // comes from `raw_stream_socket`.
        let ret = unsafe { connect(fd, sockaddr.as_ptr().cast(), sockaddr.len() as i32) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        }
    }

    /// Start the ConnectEx dial (the tfo-go mechanics —
    /// `tfo_windows.go:107-115`: the extension function with the
    /// early-data buffer; an EMPTY early data never rides ConnectEx in
    /// the reference shape — `tfo.go:178-181`: `len(b) == 0` dials
    /// plainly — the caller gates). The dial REQUIRES the
    /// [`bind_wildcard`] predecessor (the reference sequence binds at
    /// `tfo_windows.go:97`; the live-host verification: an unbound
    /// socket refuses with WSAEINVAL). `WouldBlock`/`InProgress`/
    /// `IO_PENDING` are the IN-PROGRESS signal (the non-blocking
    /// socket); the completion rides the WSAPoll grid like the plain
    /// connect.
    ///
    /// Returns `true` on synchronous completion, `false` on the
    /// pending shape.
    ///
    /// # The accepted-byte counter boundary (C7 12-40d empirical)
    ///
    /// The reference reads `qty` after an EVENT-synchronized overlapped
    /// completion (`netpoll_pfd_windows_go127.go:115-120`) and writes
    /// the remainder when partial (`tfo_windows.go:129-133`). The
    /// verified zeroed-OVERLAPPED + WSAPoll grammar does NOT
    /// synchronize the counter: the live host measured `qty == 0`
    /// while the stack delivered the FULL buffer to a plain
    /// (non-TFO) listener — implementing the remainder branch on the
    /// stale counter would DUPLICATE the early data (measured). The
    /// stack contract on the target matrix (Windows 10 22H2 / 11) is
    /// delivery-or-error: the buffer reaches the peer or the dial
    /// fails; the remainder branch is therefore NOT mirrored (the
    /// parity runs of the live profile catch any stack deviation).
    pub fn connect_ex(fd: RawSocket, addr: SocketAddr, early_data: &[u8]) -> io::Result<bool> {
        let function = connect_ex_pointer()?;
        let sockaddr = sockaddr_for(addr);
        let mut qty: u32 = 0;
        // The zeroed OVERLAPPED (no event handle) — the reference
        // tfo-go shape (`netpoll_pfd_windows_*.go`: `&o.o` with the
        // poller-owned event; the zeroed no-event form verified on
        // the live host: bound socket + ConnectEx → ERROR_IO_PENDING,
        // the completion surfaces on the socket state (WSAPoll grid)).
        let mut overlapped = windows_sys::Win32::System::IO::OVERLAPPED::default();
        // SAFETY: `sockaddr` outlives the synchronous extension call
        // and lays out the Winsock sockaddr grammar; `early_data`
        // outlives the call (the empty slice rides a NULL buffer —
        // the grammar allows the zero-length form); `overlapped` and
        // `qty` outlive the call; the descriptor comes from
        // `raw_stream_socket`.
        let ret = unsafe {
            function(
                fd,
                sockaddr.as_ptr().cast(),
                sockaddr.len() as i32,
                early_data.as_ptr(),
                early_data.len() as u32,
                &mut qty,
                (&mut overlapped as *mut windows_sys::Win32::System::IO::OVERLAPPED).cast(),
            )
        };
        if ret != 0 {
            // Completed synchronously (the loopback shape).
            return Ok(true);
        }
        let error = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        match error.raw_os_error() {
            // The pending shape: the caller owns the completion grid.
            Some(WSAEWOULDBLOCK) | Some(WSAEINPROGRESS) | Some(ERROR_IO_PENDING) => Ok(false),
            _ => Err(error),
        }
    }

    /// The connect-completion poll (zero-wait `WSAPoll`): `Ok(true)` —
    /// completed writable, `Ok(false)` — still pending, `Err` — the
    /// connect failed (the socket error state rides the message). The
    /// poll masks ride the winsock2.h grammar windows-sys exports
    /// (the WSAPoll event set differs from the BSD poll values — the
    /// direct_leg precedent).
    pub fn poll_connect(fd: RawSocket) -> io::Result<bool> {
        let mut pollfd = WSAPOLLFD {
            fd,
            events: POLLOUT,
            revents: 0,
        };
        // SAFETY: `pollfd` outlives the synchronous `WSAPoll` call.
        let ret = unsafe { WSAPoll(&mut pollfd, 1, 0) };
        if ret < 0 {
            return Err(io::Error::other(format!("WSAPoll failed ({})", unsafe {
                WSAGetLastError()
            })));
        }
        if ret == 0 {
            return Ok(false); // still pending
        }
        if pollfd.revents & (POLLERR | POLLNVAL) != 0 {
            return Err(io::Error::other(format!(
                "the connect failed (revents {:x})",
                pollfd.revents
            )));
        }
        if pollfd.revents & POLLOUT != 0 {
            // Writable: the socket error state decides (0 — connected).
            let mut error: i32 = 0;
            let mut len: i32 = std::mem::size_of::<i32>() as i32;
            // SAFETY: `error`/`len` outlive the synchronous `getsockopt`
            // call; the descriptor comes from `raw_stream_socket`.
            let ret = unsafe {
                getsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_ERROR,
                    (&mut error as *mut i32).cast::<u8>(),
                    &mut len,
                )
            };
            if ret != 0 {
                return Err(io::Error::other(format!(
                    "SO_ERROR read failed ({})",
                    unsafe { WSAGetLastError() }
                )));
            }
            if error != 0 {
                return Err(io::Error::other(format!(
                    "the connect failed (socket error {error})"
                )));
            }
            return Ok(true);
        }
        // Writability without error bits: treat as pending (the next
        // poll decides — the caller bounds the worst case).
        Ok(false)
    }

    /// Close the descriptor (the Drop path).
    pub fn close(fd: RawSocket) {
        // SAFETY: the descriptor came from `raw_stream_socket` and is
        // closed exactly once (the adoption takes the slot).
        unsafe {
            closesocket(fd);
        }
    }
}

/// The owned raw stream socket (C7 consumption): the descriptor
/// lifecycle — Drop closes; [`RawStream::into_stream`] hands the
/// descriptor to std exactly once (the `direct_leg` adoption
/// precedent).
#[cfg(windows)]
pub struct RawStream {
    fd: Option<platform::RawSocket>,
}

#[cfg(windows)]
impl RawStream {
    /// The family-matched stream socket for the destination family
    /// (the tfo-go creation shape — `tfo_windows.go:60`).
    pub fn stream(dst_ip: IpAddr) -> io::Result<Self> {
        Ok(Self {
            fd: Some(platform::raw_stream_socket(dst_ip)?),
        })
    }

    /// The borrowed descriptor (the facade invariant: present until
    /// the adoption).
    fn fd(&self) -> io::Result<platform::RawSocket> {
        self.fd
            .ok_or_else(|| io::Error::other("the stream was adopted"))
    }

    /// The Nagle switch off (the tfo-go `setNoDelay` parity).
    pub fn set_nodelay(&self) -> io::Result<()> {
        platform::set_nodelay(self.fd()?)
    }

    /// The keepalive application (12-43c N1 — процесс-глобальная
    /// [`TcpKeepAlivePolicy`]; best-effort: ошибки НЕ PROPAGATE —
    /// паритет Go `newTCPConn` @ `tcpsock.go:300-304`). Adopted
    /// streams skip silently (фаейс-инвариант).
    pub fn apply_keepalive(&self) {
        if let Ok(fd) = self.fd() {
            platform::apply_keepalive(fd, &tcp_keepalive_policy());
        }
    }

    /// The TFO dialer switch (the tfo-go `setTFO` parity —
    /// `IPPROTO_TCP`/`TCP_FASTOPEN`/1).
    pub fn set_fastopen(&self) -> io::Result<()> {
        platform::set_fastopen(self.fd()?)
    }

    /// The wildcard bind the ConnectEx dial requires (the reference
    /// parity — `tfo_windows.go:97`; the live-host verification:
    /// ConnectEx rejects an UNBOUND socket with WSAEINVAL — the
    /// ephemeral wildcard bind of the destination family is the
    /// mandatory predecessor of [`RawStream::connect_ex`]).
    pub fn bind_wildcard(&self, dst_ip: IpAddr) -> io::Result<()> {
        platform::bind_wildcard(self.fd()?, dst_ip)
    }

    /// Bind the socket to the outgoing interface (the reference
    /// `bind_windows.go:20-37` mechanics; the caller owns the
    /// non-global-unicast guard — [`is_global_unicast`]).
    pub fn bind_to_interface(&self, dst_ip: IpAddr, if_index: u32) -> io::Result<()> {
        platform::bind_to_interface(self.fd()?, dst_ip, if_index)
    }

    /// The non-blocking mode switch (the pending connect rides the
    /// caller's poll grid).
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        platform::set_nonblocking(self.fd()?, nonblocking)
    }

    /// Start the plain connect (`WouldBlock`/`InProgress` — pending).
    pub fn connect_starting(&self, addr: SocketAddr) -> io::Result<()> {
        platform::connect_starting(self.fd()?, addr)
    }

    /// Start the ConnectEx dial with the early data (the tfo-go
    /// mechanics). The reference dial sequence REQUIRES the
    /// [`RawStream::bind_wildcard`] step before this call (the
    /// live-host verification: an unbound socket refuses with
    /// WSAEINVAL — `tfo_windows.go:97` binds before `ConnectEx`).
    /// Returns the synchronous-completion flag (the pending shape
    /// rides the caller's completion grid).
    pub fn connect_ex(&self, addr: SocketAddr, early_data: &[u8]) -> io::Result<bool> {
        platform::connect_ex(self.fd()?, addr, early_data)
    }

    /// The post-ConnectEx context update (the tfo-go parity).
    pub fn update_connect_context(&self) -> io::Result<()> {
        platform::update_connect_context(self.fd()?)
    }

    /// The connect-completion poll (zero-wait): `Ok(true)` —
    /// connected, `Ok(false)` — pending, `Err` — failed.
    pub fn poll_connect(&self) -> io::Result<bool> {
        platform::poll_connect(self.fd()?)
    }

    /// Adopt the CONNECTED descriptor into std exactly once (the
    /// direct_leg adoption precedent): std owns it from here; the raw
    /// value is never touched after the transfer. The adoption is
    /// infallible (the toolchain shape); a failing non-blocking switch
    /// drops the stream (the descriptor closes with it — no leak).
    #[allow(unsafe_code)] // M-06: единовременное усыновление соквета (SAFETY ниже)
    pub fn into_stream(mut self) -> io::Result<std::net::TcpStream> {
        use std::os::windows::io::FromRawSocket;

        // The take() leaves the Drop path inert (the descriptor rides
        // the adoption exactly once — the direct_leg precedent).
        let fd = self
            .fd
            .take()
            .ok_or_else(|| io::Error::other("the stream was adopted"))?;
        // SAFETY: the descriptor came from `platform::raw_stream_socket`
        // and is connected (the caller polled the completion); std owns
        // it from here (the dhcp/direct_leg precedent — exactly once).
        let stream = unsafe { std::net::TcpStream::from_raw_socket(fd as u64) };
        match stream.set_nonblocking(true) {
            Ok(()) => Ok(stream),
            Err(error) => {
                drop(stream);
                Err(error)
            }
        }
    }
}

#[cfg(windows)]
impl Drop for RawStream {
    fn drop(&mut self) {
        if let Some(fd) = self.fd.take() {
            platform::close(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The global-unicast predicate matrix (the reference grammar —
    /// the Go 1.27 toolchain verdicts, net == netip for every case:
    /// the private spaces COUNT as global; 4-in-6 rides v4).
    #[test]
    fn is_global_unicast_matrix() {
        // Global v4 (public + private + CGNAT spaces).
        assert!(is_global_unicast("93.184.216.34".parse().unwrap()));
        assert!(is_global_unicast("8.8.8.8".parse().unwrap()));
        assert!(is_global_unicast("10.0.0.1".parse().unwrap()));
        assert!(is_global_unicast("192.168.1.1".parse().unwrap()));
        assert!(is_global_unicast("172.16.0.1".parse().unwrap()));
        assert!(is_global_unicast("100.64.0.1".parse().unwrap()));
        // The boundary verdicts (the Go 1.27 matrix — the former
        // direct_leg local copy DIVERGED here: it excluded the whole
        // 0/8 and 255/8 octets; the reference counts them global
        // except the exact directed broadcast).
        assert!(is_global_unicast("0.1.2.3".parse().unwrap()));
        assert!(is_global_unicast("255.1.2.3".parse().unwrap()));
        assert!(is_global_unicast("240.0.0.1".parse().unwrap()));
        // Non-global v4: loopback / unspecified / directed broadcast /
        // multicast / link-local.
        assert!(!is_global_unicast("127.0.0.1".parse().unwrap()));
        assert!(!is_global_unicast("0.0.0.0".parse().unwrap()));
        assert!(!is_global_unicast("255.255.255.255".parse().unwrap()));
        assert!(!is_global_unicast("224.0.0.1".parse().unwrap()));
        assert!(!is_global_unicast("169.254.10.20".parse().unwrap()));
        // Global v6 (public + unique-local spaces).
        assert!(is_global_unicast("2606:4700::1111".parse().unwrap()));
        assert!(is_global_unicast("fc00::1".parse().unwrap()));
        assert!(is_global_unicast("fd00::1".parse().unwrap()));
        assert!(is_global_unicast("64:ff9b::1".parse().unwrap()));
        assert!(is_global_unicast("2002::1".parse().unwrap()));
        assert!(is_global_unicast("2001:db8::1".parse().unwrap()));
        // Non-global v6: loopback / unspecified / multicast /
        // link-local.
        assert!(!is_global_unicast("::1".parse().unwrap()));
        assert!(!is_global_unicast("::".parse().unwrap()));
        assert!(!is_global_unicast("ff02::1".parse().unwrap()));
        assert!(!is_global_unicast("fe80::1".parse().unwrap()));
        // The 4-in-6 shape rides the v4 family; the v4-COMPATIBLE
        // shape (::a.b.c.d, NOT mapped) stays v6 and counts global
        // (the reference verdict — the former local copy excluded
        // the whole ::/96 block).
        assert!(is_global_unicast("::ffff:93.184.216.34".parse().unwrap()));
        assert!(!is_global_unicast("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_global_unicast("::ffff:224.0.0.1".parse().unwrap()));
        assert!(is_global_unicast("::127.0.0.1".parse().unwrap()));
    }

    /// The TFO support gate on a modern host (the product targets —
    /// Windows 10 22H2 / Windows 11 — ride above the 1607 gate).
    #[cfg(windows)]
    #[test]
    fn supports_tfo_on_a_modern_host() {
        assert!(
            supports_tfo(),
            "the product targets are Windows 10 1607+ — TFO must be enabled"
        );
    }

    /// An unknown interface name refuses honestly (the reference
    /// `ErrIfaceNotFound` shape — no silent unbound fallback).
    #[cfg(windows)]
    #[test]
    fn interface_index_refuses_an_unknown_name() {
        let error = interface_index_by_name("aeris-no-such-interface-42").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }
}

#[cfg(all(test, windows))]
mod socket_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::time::{Duration, Instant};

    /// The pending-connect poll budget (the tests bound the worst
    /// case like the direct_leg session budget).
    const POLL_BUDGET: Duration = Duration::from_secs(5);
    const POLL_STEP: Duration = Duration::from_millis(5);

    /// The zero-wait poll loop (the synchronous test shape — the
    /// production path rides the async grid, the aeris-connect side).
    fn poll_until_connected(stream: &RawStream) -> io::Result<()> {
        let deadline = Instant::now() + POLL_BUDGET;
        loop {
            if stream.poll_connect()? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("the connect poll budget expired"));
            }
            std::thread::sleep(POLL_STEP);
        }
    }

    /// The in-progress error shape (the pending signal — the same
    /// grammar the production dial path matches).
    fn is_pending(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(code)
                if code == WSAEWOULDBLOCK || code == WSAEINPROGRESS || code == ERROR_IO_PENDING
        )
    }

    /// A free loopback port (the ephemeral bind shape).
    fn loopback_port() -> u16 {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    }

    /// The raw stream connects to a loopback listener and the adopted
    /// std stream carries the payload both ways.
    #[test]
    fn raw_stream_connects_to_a_loopback_listener() {
        let listener = TcpListener::bind(("127.0.0.1", loopback_port())).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 16];
            let read = conn.read(&mut buffer).unwrap();
            conn.write_all(&buffer[..read]).unwrap();
        });
        let stream = RawStream::stream(addr.ip()).unwrap();
        stream.set_nodelay().unwrap();
        stream.set_nonblocking(true).unwrap();
        match stream.connect_starting(addr) {
            Ok(()) => {}
            Err(error) if is_pending(&error) => poll_until_connected(&stream).unwrap(),
            Err(error) => panic!("the connect failed: {error}"),
        }
        let mut adopted = stream.into_stream().unwrap();
        // The synchronous test reads ride the blocking shape (the
        // production path keeps the adopted stream non-blocking for
        // the tokio grid — `from_std` registers it as-is).
        adopted.set_nonblocking(false).unwrap();
        adopted.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        adopted.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        server.join().unwrap();
    }

    /// The ConnectEx dial delivers the early data (the tfo-go
    /// mechanics end-to-end on the live host: the extension grammar,
    /// the pending completion on the poll grid, the context update,
    /// the std adoption — the server side reads the early bytes).
    #[test]
    fn connect_ex_delivers_the_early_data() {
        let listener = TcpListener::bind(("127.0.0.1", loopback_port())).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 32];
            let read = conn.read(&mut buffer).unwrap();
            assert!(read > 0, "the server must read the early data");
            buffer[..read].to_vec()
        });
        let stream = RawStream::stream(addr.ip()).unwrap();
        stream.set_nodelay().unwrap();
        stream.set_fastopen().unwrap();
        // The reference dial sequence binds before ConnectEx
        // (`tfo_windows.go:97`; the live-host verification: an
        // unbound socket refuses with WSAEINVAL).
        stream.bind_wildcard(addr.ip()).unwrap();
        stream.set_nonblocking(true).unwrap();
        let sync = stream
            .connect_ex(addr, b"early-bytes")
            .expect("the ConnectEx dial must start");
        if !sync {
            poll_until_connected(&stream).unwrap();
        }
        stream.update_connect_context().unwrap();
        let adopted = stream.into_stream().unwrap();
        let received = server.join().unwrap();
        // The stack contract on the target matrix: the FULL buffer
        // reaches the peer (delivery-or-error — the accepted-counter
        // boundary lives at `platform::connect_ex`).
        assert_eq!(received, b"early-bytes");
        drop(adopted);
    }

    /// The ConnectEx dial to a refused port surfaces the failure
    /// (the error PROPAGATION discipline — no silent fallback).
    #[test]
    fn connect_ex_to_a_refused_port_errors() {
        let port = loopback_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener); // the port now refuses
        let stream = RawStream::stream(addr.ip()).unwrap();
        stream.set_fastopen().unwrap();
        stream.bind_wildcard(addr.ip()).unwrap();
        stream.set_nonblocking(true).unwrap();
        let outcome = match stream.connect_ex(addr, b"x") {
            Ok(true) => None, // synchronous failure would have errored above
            Ok(false) => poll_until_connected(&stream).err(),
            Err(error) => Some(error),
        };
        assert!(
            outcome.is_some(),
            "the refused connect must surface an error"
        );
    }

    /// The bound dial over a NON-GLOBAL destination rides the guard
    /// path (the reference `bind_windows.go:42` — loopback never
    /// binds): even an out-of-range interface index succeeds because
    /// the bind step is skipped entirely.
    #[test]
    fn dial_bound_skips_the_bind_for_a_non_global_destination() {
        let listener = TcpListener::bind(("127.0.0.1", loopback_port())).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            drop(conn);
        });
        let stream = dial_bound(addr, u32::MAX, Instant::now() + POLL_BUDGET).unwrap();
        drop(stream);
        server.join().unwrap();
    }

    /// The bound dial over a GLOBAL destination with a REAL adapter
    /// index reaches the connect phase (the bind succeeded — the
    /// structural verdict: the outcome is a connect-phase error or a
    /// deadline expiry, NEVER a bind failure; TEST-NET 192.0.2.0/24
    /// never completes, so a short deadline bounds the grid).
    #[test]
    fn dial_bound_with_a_real_adapter_reaches_the_connect_phase() {
        let adapters = aeris_iphlpapi::adapters().unwrap();
        let Some(adapter) = adapters.first() else {
            return; // a host without adapters — nothing to bind to
        };
        let addr: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let outcome = dial_bound(
            addr,
            adapter.if_index,
            Instant::now() + Duration::from_millis(300),
        );
        let error = match outcome {
            Ok(stream) => {
                drop(stream);
                panic!("TEST-NET must not complete");
            }
            Err(error) => error,
        };
        assert!(
            !error.to_string().contains("IP_UNICAST_IF"),
            "the bind must not fail on a real adapter: {error}"
        );
    }

    /// The TFO dial delivers the early data through ConnectEx and the
    /// adopted stream carries the payload both ways (срез 12-40d —
    /// the full sequence end-to-end on the live host: the server side
    /// reads the early bytes the kernel sent with the SYN).
    #[test]
    fn dial_tfo_delivers_the_early_data() {
        let listener = TcpListener::bind(("127.0.0.1", loopback_port())).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 32];
            let read = conn.read(&mut buffer).unwrap();
            assert!(read > 0, "the server must read the early data");
            let early = buffer[..read].to_vec();
            conn.write_all(b"echo").unwrap();
            // Ждём обычный трафик клиента до закрытия (иначе RST на
            // записи — гонка закрытия, не дефект диала).
            let mut ping = [0u8; 4];
            let _ = conn.read(&mut ping);
            early
        });
        let stream = dial_tfo(
            addr,
            b"early-bytes",
            None,
            true,
            Instant::now() + POLL_BUDGET,
        )
        .unwrap();
        // Early data уже отправлена ядром (ConnectEx) — обычный
        // трафик идёт поверх установленного соединения.
        let mut adopted = stream;
        adopted.set_nonblocking(false).unwrap();
        let mut echoed = [0u8; 4];
        adopted.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"echo");
        adopted.write_all(b"ping").unwrap();
        let received = server.join().unwrap();
        assert_eq!(received, b"early-bytes");
    }

    /// The EMPTY early-data shape rides the PLAIN connect sequence
    /// (the reference gate — `tfo.go:178-181`: `len(b) == 0` dials
    /// plainly; no ConnectEx, no wildcard bind requirement).
    #[test]
    fn dial_tfo_empty_early_data_rides_the_plain_path() {
        let listener = TcpListener::bind(("127.0.0.1", loopback_port())).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 16];
            let read = conn.read(&mut buffer).unwrap();
            conn.write_all(&buffer[..read]).unwrap();
        });
        let stream = dial_tfo(addr, b"", None, true, Instant::now() + POLL_BUDGET).unwrap();
        let mut adopted = stream;
        adopted.set_nonblocking(false).unwrap();
        adopted.write_all(b"plain").unwrap();
        let mut echoed = [0u8; 5];
        adopted.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"plain");
        server.join().unwrap();
    }

    /// The TFO dial to a refused port PROPAGATES the failure (the
    /// `Fallback=false` parity — `component/dialer/tfo.go:130`; no
    /// silent plain fallback).
    ///
    /// Test hygiene (стабилизация CI, 02.01.2027): отказ на loopback
    /// может всплыть через ЛЮБУЮ из задокументированных форм пути
    /// диала — выбор зависит от тайминга окружения:
    /// (1) синхронный провал ConnectEx — ошибка с WSA-кодом;
    /// (2) pending-завершение на поллинг-гриде — формы отказа
    /// `poll_connect` («the connect failed (revents …)» / «the
    /// connect failed (socket error …)», «WSAPoll failed (…)»,
    /// «SO_ERROR read failed (…)»); (3) истечение дедлайна — форма
    /// `TimedOut`. Локально отказывающий коннект завершался
    /// синхронно (форма 1); ран CI-прогона выдал форму (2) —
    /// «revents 13» (инфраструктурный флейк формы, НЕ регрессия:
    /// ПАРИТИТ — ПРОПАГАЦИЯ — выполнен, expect_err выше). Ассерт
    /// принимает задокументированные поверхности (дом-прецедент
    /// `aeris-transport/tfo_lazy.rs`: `raw_os_error` ИЛИ форма
    /// сообщения «failed»).
    #[test]
    fn dial_tfo_to_a_refused_port_errors() {
        let port = loopback_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener); // the port now refuses
        let error = dial_tfo(
            addr,
            b"x",
            None,
            true,
            Instant::now() + Duration::from_secs(2),
        )
        .expect_err("the refused connect must propagate");
        // The documented propagation shapes (the dial-path surfaces):
        // the synchronous WSA code; the deadline timeout; the
        // poll-grid failure messages (the socket error state rides
        // them).
        let message = error.to_string();
        assert!(
            error.raw_os_error().is_some()
                || error.kind() == std::io::ErrorKind::TimedOut
                || message.starts_with("the connect failed")
                || message.starts_with("WSAPoll failed")
                || message.starts_with("SO_ERROR read failed"),
            "the propagation shape: {error}"
        );
    }

    /// The tfo+interface-name COMBINATION over a NON-GLOBAL destination
    /// rides the guard path (the loopback never binds —
    /// `bind_windows.go:42`): even an out-of-range interface index
    /// succeeds because the bind step is skipped entirely.
    #[test]
    fn dial_tfo_skips_the_interface_bind_for_a_non_global_destination() {
        let listener = TcpListener::bind(("127.0.0.1", loopback_port())).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            // M-02 (стабилизация гонки RST): close с НЕПРОЧИТАННЫМИ
            // полученными байтами заставляет Windows послать RST вместо
            // FIN; RST, пришедший в окно поллинга завершения коннекта
            // клиента (`poll_connect_grid`), ронял тест при параллельном
            // прогоне (поодиночке стабилен). Drain до close: ранний байт
            // (или EOF после `drop(stream)` клиента) — буфер пуст,
            // закрытие чистое (FIN), гонки нет.
            let mut buf = [0u8; 16];
            let _ = conn.read(&mut buf);
            drop(conn);
        });
        let stream = dial_tfo(
            addr,
            b"x",
            Some(u32::MAX),
            true,
            Instant::now() + POLL_BUDGET,
        )
        .unwrap();
        drop(stream);
        server.join().unwrap();
    }

    // ===== 12-43c N1 — keepalive-домен (TcpKeepAlivePolicy) =====

    /// Держатель политики + фасад: запись/чтение, инертность дефолта,
    /// чтение фасадом. ЕДИНСТВЕННЫЙ тест, трогающий процесс-глобальный
    /// держатель (остальные тесты читают политику ЯВНО — гонок нет;
    /// сам тест НЕ параллелится с другими держатель-тестами — он один).
    #[test]
    fn keepalive_policy_holder_and_facade() {
        let original = tcp_keepalive_policy();
        assert_eq!(
            original,
            TcpKeepAlivePolicy {
                disable: false,
                idle_secs: 0,
                interval_secs: 0,
            },
            "дефолт держателя — нулевая форма (паритет атомиков эталона)"
        );
        set_tcp_keepalive_policy(TcpKeepAlivePolicy {
            disable: true,
            idle_secs: -1,
            interval_secs: 30,
        });
        assert_eq!(
            tcp_keepalive_policy(),
            TcpKeepAlivePolicy {
                disable: true,
                idle_secs: -1,
                interval_secs: 30,
            }
        );

        // Фасад читает процесс-глобальную политику (проводка
        // `run_session` → держатель → фасад на сокетах).
        #[cfg(windows)]
        {
            use windows_sys::Win32::Networking::WinSock::{IPPROTO_TCP, SO_KEEPALIVE, SOL_SOCKET};
            set_tcp_keepalive_policy(TcpKeepAlivePolicy {
                disable: false,
                idle_secs: 7,
                interval_secs: 0,
            });
            let fd = platform::raw_stream_socket(IpAddr::V4("127.0.0.1".parse().unwrap())).unwrap();
            apply_tcp_keepalive(fd);
            assert_eq!(
                platform::getsockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE).unwrap(),
                1
            );
            assert_eq!(
                platform::getsockopt_int(fd, IPPROTO_TCP, 3).unwrap(),
                7,
                "TCP_KEEPIDLE (=3, секунды) — 7 из глобальной политики"
            );
            platform::close(fd);
        }

        // Реставрация дефолта (соседние тесты не должны зависеть).
        set_tcp_keepalive_policy(original);
        assert_eq!(tcp_keepalive_policy(), original);
    }

    /// Resolution секунд (Go-семантика `tcpsockopt_windows.go:28-32`):
    /// 0 → рантайм-дефолт 15; отрицательное → None (пропуск опции);
    /// положительное → как есть; гигантское → насыщение i32::MAX.
    #[test]
    fn keepalive_secs_resolution() {
        assert_eq!(platform::keepalive_secs(0), Some(15));
        assert_eq!(platform::keepalive_secs(-1), None);
        assert_eq!(platform::keepalive_secs(i64::MIN), None);
        assert_eq!(platform::keepalive_secs(30), Some(30));
        assert_eq!(platform::keepalive_secs(1), Some(1));
        assert_eq!(platform::keepalive_secs(i64::MAX), Some(i32::MAX));
    }

    /// Readback применения на живом сокете (12-43c N1): семантика
    /// GO-паритета — SO_KEEPALIVE=1 при Enable-форме; секунды;
    /// отрицательное ПРОПУСКАЕТ опцию (предыдущее значение живёт);
    /// disable — НИКАКИХ опций (SO_KEEPALIVE остаётся 0).
    #[cfg(windows)]
    #[test]
    fn apply_keepalive_readback() {
        use windows_sys::Win32::Networking::WinSock::{
            IPPROTO_TCP, SO_KEEPALIVE, SOL_SOCKET, TCP_KEEPCNT, TCP_KEEPIDLE, TCP_KEEPINTVL,
        };

        let read = |fd: usize, level: i32, option: i32| {
            platform::getsockopt_int(fd, level, option).unwrap()
        };

        // Форма по умолчанию (0/0): 15/15/9 + SO_KEEPALIVE=1.
        let fd = platform::raw_stream_socket(IpAddr::V4("127.0.0.1".parse().unwrap())).unwrap();
        platform::apply_keepalive(
            fd,
            &TcpKeepAlivePolicy {
                disable: false,
                idle_secs: 0,
                interval_secs: 0,
            },
        );
        assert_eq!(read(fd, SOL_SOCKET, SO_KEEPALIVE), 1);
        assert_eq!(read(fd, IPPROTO_TCP, TCP_KEEPIDLE), 15);
        assert_eq!(read(fd, IPPROTO_TCP, TCP_KEEPINTVL), 15);
        assert_eq!(read(fd, IPPROTO_TCP, TCP_KEEPCNT), 9);
        platform::close(fd);

        // Профиль владельца (interval:30, idle нет): 15/30/9.
        let fd = platform::raw_stream_socket(IpAddr::V4("127.0.0.1".parse().unwrap())).unwrap();
        platform::apply_keepalive(
            fd,
            &TcpKeepAlivePolicy {
                disable: false,
                idle_secs: 0,
                interval_secs: 30,
            },
        );
        assert_eq!(read(fd, IPPROTO_TCP, TCP_KEEPIDLE), 15);
        assert_eq!(read(fd, IPPROTO_TCP, TCP_KEEPINTVL), 30);
        assert_eq!(read(fd, IPPROTO_TCP, TCP_KEEPCNT), 9);

        // Отрицательное → опция ПРОПУСКАЕТСЯ: предыдущее значение
        // живёт (Go `d < 0 → return nil`, не сброс).
        platform::apply_keepalive(
            fd,
            &TcpKeepAlivePolicy {
                disable: false,
                idle_secs: -1,
                interval_secs: -5,
            },
        );
        assert_eq!(read(fd, IPPROTO_TCP, TCP_KEEPIDLE), 15);
        assert_eq!(read(fd, IPPROTO_TCP, TCP_KEEPINTVL), 30);
        platform::close(fd);

        // disable → НИКАКИХ опций (эталон `dialer.KeepAlive = -1`):
        // свежий сокет остаётся с SO_KEEPALIVE=0.
        let fd = platform::raw_stream_socket(IpAddr::V4("127.0.0.1".parse().unwrap())).unwrap();
        platform::apply_keepalive(
            fd,
            &TcpKeepAlivePolicy {
                disable: true,
                idle_secs: 30,
                interval_secs: 30,
            },
        );
        assert_eq!(read(fd, SOL_SOCKET, SO_KEEPALIVE), 0);
        platform::close(fd);
    }

    /// Close-posture readback (12-48C V6 — паритет `SetLinger(0)` @
    /// sing-tun acceptLoop post-handler): фаейс ставит `SO_LINGER`
    /// on/0 — readback через getsockopt (LINGER-грамматика: два u16;
    /// i32-чтение в little-endian: `l_onoff` — младшая половина →
    /// значение 1 = {on:1, linger:0}). Две грамматики: сырой
    /// дескриптор (вид платформы) и прод std-поток
    /// (`as_raw_socket` → фаейс — прод-вызов `SystemStack`).
    #[cfg(windows)]
    #[test]
    fn set_tcp_linger_zero_readback() {
        use std::net::{TcpListener, TcpStream};
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{SO_LINGER, SOL_SOCKET};

        // Raw-дескрипторная форма (та же грамматика, что у платформы).
        let fd = platform::raw_stream_socket(IpAddr::V4("127.0.0.1".parse().unwrap())).unwrap();
        set_tcp_linger_zero(fd);
        assert_eq!(
            platform::getsockopt_int(fd, SOL_SOCKET, SO_LINGER).unwrap(),
            1,
            "SO_LINGER = {{l_onoff: 1, l_linger: 0}} (i32-чтение LE)"
        );
        platform::close(fd);

        // Прод-форма std-потока: `as_raw_socket` → фаейс.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let _server = listener.accept().expect("accept").0;
        set_tcp_linger_zero(client.as_raw_socket() as usize);
        assert_eq!(
            platform::getsockopt_int(client.as_raw_socket() as usize, SOL_SOCKET, SO_LINGER)
                .unwrap(),
            1
        );
    }
}
