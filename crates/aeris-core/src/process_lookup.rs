//! The process-identity lookup seam (срез 12-26 — паритет-фикс D1
//! глубокой проверки 30.12).
//!
//! # Why this module exists
//!
//! `Metadata.process_name`/`process_path` stayed `None` in production:
//! the `PROCESS-NAME`/`PROCESS-PATH` rules of a profile (8 groups of
//! the owner profile ride them) could never match — the reference
//! fills the fields through its platform process helper
//! (`component/process/process_windows.go`: `GetExtendedTcpTable`/
//! `GetExtendedUdpTable` → owning PID → `QueryFullProcessImageNameW`,
//! keyed on `(network, SrcIP, SrcPort)` — `tunnel.go` `FindProcess`
//! closure). Aeris closes the gap with an INJECTED seam: the pipeline
//! enriches the routing metadata before the rule match, gated on
//! [`aeris_routing::RuleChain::requires_process`] (a chain without
//! process rules NEVER pays the lookup — the default shape stays
//! untouched).
//!
//! # find-process-mode semantics (reference parity)
//!
//! The reference (`tunnel/tunnel.go:400-406` +
//! `component/process/find_process_mode.go`) distinguishes:
//! - `always` — the helper fires EAGERLY before the match;
//! - `strict` (the reference default — `tunnel.go:65`) — the helper
//!   fires LAZILY, once per connection, when a process rule asks;
//! - `off` — no lookup at all.
//!
//! Aeris enrichment rides ONE lazy point (before the match inside
//! [`crate::tun_pipeline` — `Pipeline::route`]): `always` and `strict`
//! collapse to the SAME observable behavior (the enrichment always
//! precedes the match — the eager/lazy split has nothing left to
//! distinguish). DOCUMENTED deviation; `off` is exact parity.
//!
//! # Caching (documented deviation)
//!
//! The reference performs NO cache: one fresh table scan per
//! connection. Aeris pumps route EVERY UDP datagram through
//! [`crate::tun_pipeline`] — a per-datagram full-table scan would be
//! unaffordable on busy flows — so [`WindowsProcessLookup`] carries a
//! bounded TTL cache keyed on `(network, src_ip, src_port)`: positive
//! AND negative results, short TTL, FIFO-by-age eviction at capacity.
//! The staleness window is bounded by the TTL (a port reused by a new
//! process resolves to the OLD identity for at most one TTL —
//! documented; the reference's per-connection freshness is unattainable
//! at the Aeris pump cadence).
//!
//! # Boundaries
//!
//! - Non-Windows platforms: [`NoProcessLookup`] answers `None` — the
//!   enrichment is honestly absent (the pipeline shape is unchanged).
//! - The lookup runs on the PUMP thread (synchronous Win32 calls —
//!   table scans are bounded by the OS table size; the cache absorbs
//!   the hot paths). No async, no worker thread.
//! - `PROCESS-*-REGEX`/`PROCESS-*-WILDCARD` types are inert
//!   `Unsupported` in Aeris — they do NOT raise
//!   `requires_process` (the reference fires its helper for them, but
//!   no Aeris matcher can consume the result).

#![allow(unsafe_code)] // M-06: boundary-модуль — SAFETY на каждый сайт
use std::net::IpAddr;

use aeris_routing::Network;

/// The reference process-mode vocabulary (`find-process-mode` config
/// key; `component/process/find_process_mode.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FindProcessMode {
    /// The reference default (`tunnel.go:65`): lazy per-connection
    /// lookup when a process rule asks.
    #[default]
    Strict,
    /// Eager lookup in the reference; collapses to [`Strict`](Self::Strict)
    /// in Aeris (the enrichment always precedes the match — module docs).
    Always,
    /// No lookup at all (exact parity).
    Off,
}

impl FindProcessMode {
    /// The case-insensitive config spelling (`always`/`off`/`strict` —
    /// the same approved set as `aeris_config` validation
    /// `enum_field_ci("find-process-mode", ...)`).
    #[must_use]
    pub fn from_spelling(spelling: &str) -> Option<Self> {
        match spelling.to_ascii_lowercase().as_str() {
            "always" => Some(Self::Always),
            "off" => Some(Self::Off),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }
}

/// One resolved process identity (reference `metadata.Process` +
/// `metadata.ProcessPath`: the base name and the full image path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// The base name of the image path (reference `filepath.Base`).
    pub name: String,
    /// The full image path.
    pub path: String,
}

/// The process-identity lookup seam (срез 12-26): the integration
/// layer injects the platform implementation; the pipeline gates the
/// lookup on [`aeris_routing::RuleChain::requires_process`] and the
/// `find-process-mode` spelling. `Send + Sync` — the seam rides the
/// pipeline as an `Arc`.
pub trait ProcessLookup: Send + Sync {
    /// The identity of the process owning the local socket
    /// `(network, src_ip, src_port)` — reference
    /// `FindProcessName(network, SrcIP, SrcPort)`. `None` — no owning
    /// socket found, or the identity refused (access error): the
    /// enrichment stays absent and the process rules never match
    /// (honest miss — the pipeline counters attribute it).
    fn find(&self, network: Network, src_ip: IpAddr, src_port: u16) -> Option<ProcessInfo>;
}

/// The honest absent form: every answer is `None` (non-Windows builds
/// and the offline tests — the pipeline shape without the injection is
/// unchanged, the 12-14/12-16 regression discipline).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoProcessLookup;

impl ProcessLookup for NoProcessLookup {
    fn find(&self, _network: Network, _src_ip: IpAddr, _src_port: u16) -> Option<ProcessInfo> {
        None
    }
}

// ---------------------------------------------------------------------------
// the Windows implementation
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod windows_impl {
    use super::ProcessInfo;
    use aeris_routing::Network;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    use super::ProcessLookup;

    /// The Win32 error codes the table calls surface (the first call
    /// with a zero buffer REFUSES with this code and reports the size —
    /// the standard two-phase protocol).
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;

    /// The cache TTL (documented deviation — module docs): the
    /// staleness window of a cached identity.
    const CACHE_TTL: Duration = Duration::from_secs(5);
    /// The cache capacity (FIFO-by-age eviction at the bound).
    const CACHE_CAPACITY: usize = 4096;

    /// The cache key: the reference lookup triple.
    type Key = (Network, IpAddr, u16);

    struct CacheEntry {
        at: Instant,
        info: Option<ProcessInfo>,
    }

    /// The platform lookup: socket tables → PID → image path, with the
    /// bounded TTL cache (module docs — documented deviation).
    #[derive(Default)]
    pub struct WindowsProcessLookup {
        cache: Mutex<HashMap<Key, CacheEntry>>,
    }

    impl WindowsProcessLookup {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        fn cached(&self, key: &Key) -> Option<Option<ProcessInfo>> {
            let cache = self.cache.lock().expect("process cache lock");
            let entry = cache.get(key)?;
            if entry.at.elapsed() >= CACHE_TTL {
                return None;
            }
            Some(entry.info.clone())
        }

        fn store(&self, key: Key, info: Option<ProcessInfo>) {
            let mut cache = self.cache.lock().expect("process cache lock");
            if cache.len() >= CACHE_CAPACITY {
                // FIFO-by-age: evict the oldest entry (the scan is
                // bounded by the capacity and rare).
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.at)
                    .map(|(key, _)| *key)
                {
                    cache.remove(&oldest);
                }
            }
            cache.insert(
                key,
                CacheEntry {
                    at: Instant::now(),
                    info,
                },
            );
        }

        fn resolve(&self, network: Network, src_ip: IpAddr, src_port: u16) -> Option<ProcessInfo> {
            let pid = match (network, src_ip) {
                (Network::Tcp, IpAddr::V4(_)) => find_pid(
                    // SAFETY: `find_pid` owns the two-step table buffer (required size
                    // first queried with a null pointer, then allocated to that
                    // size); the closure forwards buf/size/af unchanged to the
                    // synchronous OS table call, and the buffer outlives it.
                    &|buf, size, af| unsafe {
                        GetExtendedTcpTable(buf, size, 0, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
                    },
                    AF_INET,
                    |bytes, count, src, port| first_pid_v4_tcp(rows_of(bytes, count), src, port),
                    src_ip,
                    src_port,
                ),
                (Network::Tcp, IpAddr::V6(_)) => find_pid(
                    // SAFETY: `find_pid` owns the two-step table buffer (required size
                    // first queried with a null pointer, then allocated to that
                    // size); the closure forwards buf/size/af unchanged to the
                    // synchronous OS table call, and the buffer outlives it.
                    &|buf, size, af| unsafe {
                        GetExtendedTcpTable(buf, size, 0, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
                    },
                    AF_INET6,
                    |bytes, count, src, port| first_pid_v6_tcp(rows_of(bytes, count), src, port),
                    src_ip,
                    src_port,
                ),
                (Network::Udp, IpAddr::V4(_)) => find_pid(
                    // SAFETY: `find_pid` owns the two-step table buffer (required size
                    // first queried with a null pointer, then allocated to that
                    // size); the closure forwards buf/size/af unchanged to the
                    // synchronous OS table call, and the buffer outlives it.
                    &|buf, size, af| unsafe {
                        GetExtendedUdpTable(buf, size, 0, af, UDP_TABLE_OWNER_PID, 0)
                    },
                    AF_INET,
                    |bytes, count, src, port| first_pid_v4_udp(rows_of(bytes, count), src, port),
                    src_ip,
                    src_port,
                ),
                (Network::Udp, IpAddr::V6(_)) => find_pid(
                    // SAFETY: `find_pid` owns the two-step table buffer (required size
                    // first queried with a null pointer, then allocated to that
                    // size); the closure forwards buf/size/af unchanged to the
                    // synchronous OS table call, and the buffer outlives it.
                    &|buf, size, af| unsafe {
                        GetExtendedUdpTable(buf, size, 0, af, UDP_TABLE_OWNER_PID, 0)
                    },
                    AF_INET6,
                    |bytes, count, src, port| first_pid_v6_udp(rows_of(bytes, count), src, port),
                    src_ip,
                    src_port,
                ),
            }?;
            image_of(pid)
        }
    }

    impl ProcessLookup for WindowsProcessLookup {
        fn find(&self, network: Network, src_ip: IpAddr, src_port: u16) -> Option<ProcessInfo> {
            let key = (network, src_ip, src_port);
            if let Some(hit) = self.cached(&key) {
                return hit;
            }
            let info = self.resolve(network, src_ip, src_port);
            self.store(key, info.clone());
            info
        }
    }

    /// The two-phase table fetch: size probe → buffer → fill. The
    /// closure carries the family-specific API call.
    fn find_pid(
        fetch: &dyn Fn(*mut c_void, *mut u32, u32) -> u32,
        af: u32,
        scan: fn(&[u8], usize, IpAddr, u16) -> Option<u32>,
        src: IpAddr,
        port: u16,
    ) -> Option<u32> {
        let mut size: u32 = 0;
        let rc = fetch(std::ptr::null_mut(), &mut size, af);
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        let rc = fetch(buffer.as_mut_ptr() as *mut c_void, &mut size, af);
        if rc != 0 {
            return None;
        }
        // The header is `dwNumEntries: u32` — the row count rides
        // front (the MIB_*TABLE layouts); the scan functions interpret
        // the remainder.
        let count = u32::from_ne_bytes(buffer.get(0..4)?.try_into().ok()?) as usize;
        scan(&buffer[4..], count, src, port)
    }

    /// Casts the row region of a table buffer (the `count` header was
    /// already consumed by [`find_pid`]).
    #[must_use]
    fn rows_of<T>(bytes: &[u8], count: usize) -> &[T] {
        // SAFETY: the caller filled the buffer through the OS table
        // call (the rows are T-sized, count-bounded by the same call);
        // the slice length derives from the OS-reported entry count.
        unsafe { std::slice::from_raw_parts(bytes.as_ptr() as *const T, count) }
    }

    /// The port fields of the MIB rows carry the port in NETWORK byte
    /// order (the lower u16 of the u32 field).
    #[must_use]
    fn row_port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    pub(super) fn first_pid_v4_tcp(
        rows: &[MIB_TCPROW_OWNER_PID],
        src: IpAddr,
        port: u16,
    ) -> Option<u32> {
        let IpAddr::V4(src) = src else { return None };
        rows.iter()
            .find(|row| Ipv4Addr::from(row.dwLocalAddr) == src && row_port(row.dwLocalPort) == port)
            .map(|row| row.dwOwningPid)
    }

    pub(super) fn first_pid_v6_tcp(
        rows: &[MIB_TCP6ROW_OWNER_PID],
        src: IpAddr,
        port: u16,
    ) -> Option<u32> {
        let IpAddr::V6(src) = src else { return None };
        rows.iter()
            .find(|row| Ipv6Addr::from(row.ucLocalAddr) == src && row_port(row.dwLocalPort) == port)
            .map(|row| row.dwOwningPid)
    }

    pub(super) fn first_pid_v4_udp(
        rows: &[MIB_UDPROW_OWNER_PID],
        src: IpAddr,
        port: u16,
    ) -> Option<u32> {
        let IpAddr::V4(src) = src else { return None };
        rows.iter()
            .find(|row| Ipv4Addr::from(row.dwLocalAddr) == src && row_port(row.dwLocalPort) == port)
            .map(|row| row.dwOwningPid)
    }

    pub(super) fn first_pid_v6_udp(
        rows: &[MIB_UDP6ROW_OWNER_PID],
        src: IpAddr,
        port: u16,
    ) -> Option<u32> {
        let IpAddr::V6(src) = src else { return None };
        rows.iter()
            .find(|row| Ipv6Addr::from(row.ucLocalAddr) == src && row_port(row.dwLocalPort) == port)
            .map(|row| row.dwOwningPid)
    }

    /// The PID → image path leg (reference parity:
    /// `QueryFullProcessImageNameW` + `filepath.Base`).
    fn image_of(pid: u32) -> Option<ProcessInfo> {
        // SAFETY: `pid` rides from the OS owner-PID table above (a valid
        // socket-owning process); access is limited to
        // PROCESS_QUERY_LIMITED_INFORMATION; the result is null-checked
        // before use.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buffer = [0u16; 1024];
        let mut len = buffer.len() as u32;
        // SAFETY: `handle` is valid (null-checked above); `buffer` is 1024
        // UTF-16 units (ample for a path); `len` is the in/out length
        // parameter initialised to the buffer size.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) };
        // SAFETY: `handle` was opened by this function and is closed exactly
        // once here (sole owner; no double-close on any path).
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buffer[..len as usize]);
        let name = Path::new(&path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        Some(ProcessInfo { name, path })
    }
}

#[cfg(windows)]
pub use windows_impl::WindowsProcessLookup;

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_spelling_parity() {
        assert_eq!(
            FindProcessMode::from_spelling("always"),
            Some(FindProcessMode::Always)
        );
        assert_eq!(
            FindProcessMode::from_spelling("OFF"),
            Some(FindProcessMode::Off)
        );
        assert_eq!(
            FindProcessMode::from_spelling("Strict"),
            Some(FindProcessMode::Strict)
        );
        assert_eq!(FindProcessMode::from_spelling("nope"), None);
        // The reference default (tunnel.go:65).
        assert_eq!(FindProcessMode::default(), FindProcessMode::Strict);
    }

    #[test]
    fn absent_lookup_answers_none() {
        let lookup = NoProcessLookup;
        assert_eq!(
            lookup.find(Network::Tcp, "127.0.0.1".parse().unwrap(), 1234),
            None
        );
    }

    #[cfg(windows)]
    mod windows {
        use super::super::windows_impl::{first_pid_v4_tcp, first_pid_v4_udp};
        use super::*;
        use std::net::Ipv4Addr;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            MIB_TCPROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
        };

        fn udp_row(addr: Ipv4Addr, port: u16, pid: u32) -> MIB_UDPROW_OWNER_PID {
            MIB_UDPROW_OWNER_PID {
                dwLocalAddr: u32::from(addr),
                // NETWORK byte order (the MIB convention).
                dwLocalPort: port.to_be() as u32,
                dwOwningPid: pid,
            }
        }

        fn tcp_row(addr: Ipv4Addr, port: u16, pid: u32) -> MIB_TCPROW_OWNER_PID {
            // The windows-sys field order: dwState FIRST (the Win32
            // MIB_TCPROW_OWNER_PID layout).
            MIB_TCPROW_OWNER_PID {
                dwState: 0,
                dwLocalAddr: u32::from(addr),
                dwLocalPort: port.to_be() as u32,
                dwRemoteAddr: 0,
                dwRemotePort: 0,
                dwOwningPid: pid,
            }
        }

        #[test]
        fn row_scans_match_addr_and_port() {
            let udp = [
                udp_row([127, 0, 0, 1].into(), 5353, 111),
                udp_row([192, 168, 1, 10].into(), 51234, 222),
                udp_row([192, 168, 1, 10].into(), 443, 333),
            ];
            let src = IpAddr::V4([192, 168, 1, 10].into());
            assert_eq!(first_pid_v4_udp(&udp, src, 51234), Some(222));
            assert_eq!(first_pid_v4_udp(&udp, src, 443), Some(333));
            // No row for the port.
            assert_eq!(first_pid_v4_udp(&udp, src, 80), None);
            // The family mismatch never matches.
            assert_eq!(
                first_pid_v4_udp(&udp, "10.0.0.1".parse().unwrap(), 51234),
                None
            );

            let tcp = [
                tcp_row([10, 1, 1, 5].into(), 22, 444),
                tcp_row([10, 1, 1, 5].into(), 443, 555),
            ];
            let src10 = IpAddr::V4([10, 1, 1, 5].into());
            assert_eq!(first_pid_v4_tcp(&tcp, src10, 443), Some(555));
            assert_eq!(first_pid_v4_tcp(&tcp, src10, 22), Some(444));
            assert_eq!(first_pid_v4_tcp(&tcp, src, 443), None);
        }
    }
}
