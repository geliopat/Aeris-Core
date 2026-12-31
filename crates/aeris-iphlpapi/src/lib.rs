//! `aeris-iphlpapi` — IP Helper API FFI boundary (TUN lifecycle,
//! P3-C C.7d4).
//!
//! This crate is the dedicated FFI boundary for the Windows IP Helper
//! API (`iphlpapi.dll`), following the `aeris-wintun`/`aeris-wfp`/
//! `aeris-store` precedent: domain-agnostic (no tunnel, config, or
//! routing knowledge lives here — the interface enumeration results
//! ride the domain side: the AVTO name scan consumes them at device
//! start, the WFP plan consumes the interface index) so that the
//! domain crates keep their `#![forbid(unsafe_code)]` guarantee. Raw
//! `iphlpapi` calls are confined to the private `platform` module
//! with per-call SAFETY documentation.
//!
//! # Provenance and licensing
//!
//! - `iphlpapi.dll` is a Windows system component (no redistribution);
//!   the API declarations come from the pinned `windows-sys` 0.101.0
//!   Win32 metadata bindings (the existing pin shared with
//!   `aeris-dns`/`aeris-wfp` — no new external graph node).
//! - The call grammar mirrors the reference product shape (initial
//!   buffer sizing, overflow retry, bounded walk) researched
//!   clean-room; no reference code is copied (UPSTREAM-LICENSES).
//!
//! # Safety model
//!
//! - The adapter buffer is caller-owned stack memory for the duration
//!   of the synchronous call; every chain walk is bounds-checked and
//!   step-capped (a corrupted `Next` pointer cannot loop forever).
//! - String reads are NUL-bounded scans with a code-unit cap
//!   (an unterminated string cannot run away).
//!
//! # Surface (enumeration + configuration)
//!
//! - Enumeration ([`adapters`]) is readable without admin rights
//!   (the C.7d4a slice).
//! - Route-table probe ([`best_interface`], 12-12a-i source binding):
//!   the best interface index for a destination address
//!   (`GetBestInterfaceEx` — readable without admin rights; the
//!   exclusion/domain decisions stay on the domain side).
//! - Interface CONFIGURATION (addresses/DNS/NLMTU/routes via
//!   `iphlpapi`, the C.7d lifecycle slice's second half) joins with
//!   C.7d4c: [`set_unicast_address`], [`delete_unicast_address`],
//!   [`add_route`], [`delete_route`], [`set_interface_dns`],
//!   [`set_interface_nlmtu`]. Every configuration call requires admin
//!   rights — the live configuration gates are ELEVATED (d4c.2/
//!   d4c.3); the dev-host slice (d4c.1) carries the
//!   structural/validation tests.
//! - Interface-change NOTIFICATIONS ([`InterfaceChangeNotifier`],
//!   этап 12 срез 12-8a — сеть/восстановление): `NotifyIpInterfaceChange`
//!   регистрация + RAII-отписка (`CancelMibChangeNotify2`) + мост
//!   «колбэк → ограниченная очередь» со счётчиком переполнений;
//!   класс-словарь без MIB-деталей (потребитель ре-пробит —
//!   value-free дисциплина); регистрация не требует прав.
//!
//! The crate is Windows-only by design; on other targets it compiles
//! to a fail-closed stub.

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
#[cfg(windows)]
mod platform;

#[cfg(windows)]
pub use platform::{
    AdapterFullInfo, AdapterInfo, InterfaceChangeNotifier, IphlpapiError, TcpRowV4, TcpRowV6,
    UdpRowV4, UdpRowV6, UnicastAddrInfo, adapters, adapters_full, add_route, best_interface,
    delete_route, delete_unicast_address, process_image_path, set_interface_dns,
    set_interface_nlmtu, set_unicast_address, tcp_table_v4, tcp_table_v6, udp_table_v4,
    udp_table_v6,
};

/// Non-Windows targets: the fail-closed stub surface (Aeris ships
/// Windows 10 22H2 / Windows 11 x64 only).
#[cfg(not(windows))]
pub use platform_stub::{
    AdapterFullInfo, AdapterInfo, InterfaceChangeNotifier, IphlpapiError, TcpRowV4, TcpRowV6,
    UdpRowV4, UdpRowV6, UnicastAddrInfo, adapters, adapters_full, add_route, best_interface,
    delete_route, delete_unicast_address, process_image_path, set_interface_dns,
    set_interface_nlmtu, set_unicast_address, tcp_table_v4, tcp_table_v6, udp_table_v4,
    udp_table_v6,
};

#[cfg(not(windows))]
mod platform_stub {
    //! Non-Windows stub: every call refuses fail-closed (the domain
    //! crates never reach this path — Aeris targets Windows only).

    use std::net::IpAddr;

    /// One enumerated network adapter (same shape as the Windows
    /// surface; the stub never produces values).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AdapterInfo {
        /// Human-readable interface name.
        pub name: String,
        /// Adapter device name.
        pub adapter_name: String,
        /// Interface index (never zero for a real adapter).
        pub if_index: u32,
        /// Operational status is up.
        pub oper_up: bool,
    }

    /// One unicast address record (same shape as the Windows surface;
    /// the stub never produces values — 10g-5б get_ifaddrs parity).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UnicastAddrInfo {
        /// `sa_family` of the record's address.
        pub family: u16,
        /// Raw address bytes (4 v4 / 16 v6; empty otherwise).
        pub addr: Vec<u8>,
        /// `OnLinkPrefixLength` as reported by the API.
        pub prefix_len: u8,
    }

    /// Full adapter record (same shape as the Windows surface; the
    /// stub never produces values — 10g-5б get_ifaddrs parity).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AdapterFullInfo {
        /// Adapter device name (ANSI).
        pub guid: String,
        /// Physical address bytes (empty when absent).
        pub phys: Vec<u8>,
        /// Interface index.
        pub if_index: u32,
        /// IPv6 interface index.
        pub ipv6_if_index: u32,
        /// Adapter flags.
        pub flags: u32,
        /// Operational status is up.
        pub oper_up: bool,
        /// Interface MTU.
        pub mtu: u32,
        /// Interface type.
        pub if_type: u32,
        /// Transmit link speed (bps).
        pub speed_xmit: u64,
        /// Receive link speed (bps).
        pub speed_recv: u64,
        /// IPv4 metric.
        pub metric4: u32,
        /// IPv6 metric.
        pub metric6: u32,
        /// Connection type.
        pub connection_type: i32,
        /// Tunnel type.
        pub tunnel_type: i32,
        /// The unicast address chain.
        pub unicast: Vec<UnicastAddrInfo>,
    }

    /// Platform-level failure (no address details leaked into messages).
    /// The variant set mirrors the Windows surface so consumers match
    /// one grammar across targets.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
    pub enum IphlpapiError {
        /// The OS introspection/configuration API is unavailable on
        /// this target.
        #[error("platform: interface API unsupported on this target")]
        Unsupported,
        /// `GetAdaptersAddresses` failed (unreachable on the stub —
        /// the variant keeps the cross-target grammar exhaustive).
        #[error("platform: GetAdaptersAddresses failed (Win32 code {0})")]
        Api(i32),
        /// The buffer sizing loop made no progress (unreachable on the
        /// stub — the variant keeps the cross-target grammar
        /// exhaustive).
        #[error("platform: adapter buffer sizing failed")]
        Sizing,
        /// A prefix length is out of range for the address family.
        #[error("platform: prefix length out of range for the address family")]
        InvalidPrefix,
        /// `CreateUnicastIpAddressEntry` failed.
        #[error("platform: CreateUnicastIpAddressEntry failed (Win32 code {0})")]
        CreateUnicastAddress(i32),
        /// `DeleteUnicastIpAddressEntry` failed.
        #[error("platform: DeleteUnicastIpAddressEntry failed (Win32 code {0})")]
        DeleteUnicastAddress(i32),
        /// `CreateIpForwardEntry2` failed.
        #[error("platform: CreateIpForwardEntry2 failed (Win32 code {0})")]
        AddRoute(i32),
        /// `DeleteIpForwardEntry2` failed.
        #[error("platform: DeleteIpForwardEntry2 failed (Win32 code {0})")]
        DeleteRoute(i32),
        /// `SetInterfaceDnsSettings` failed.
        #[error("platform: SetInterfaceDnsSettings failed (Win32 code {0})")]
        SetDns(i32),
        /// The NLMTU update failed.
        #[error("platform: interface NLMTU update failed (Win32 code {0})")]
        SetNlmtu(i32),
        /// An interface identifier conversion failed.
        #[error("platform: interface identifier conversion failed (Win32 code {0})")]
        ConvertIdentifier(i32),
        /// `NotifyIpInterfaceChange` registration failed.
        #[error("platform: interface-change subscription failed (Win32 code {0})")]
        SubscribeInterfaceChange(i32),
        /// `GetBestInterfaceEx` failed (unreachable on the stub — the
        /// variant keeps the cross-target grammar exhaustive).
        #[error("platform: GetBestInterfaceEx failed (Win32 code {0})")]
        BestInterface(i32),
        /// The notification bridge capacity is zero.
        #[error("platform: interface-change bridge capacity must be positive")]
        InvalidCapacity,
    }

    /// The RAII interface-change notifier (12-8a). Non-Windows: the
    /// constructor always refuses fail-closed; the drain methods keep
    /// the cross-target grammar exhaustive.
    pub struct InterfaceChangeNotifier {
        _unconstructible: (),
    }

    impl InterfaceChangeNotifier {
        /// Registers the notification. Non-Windows: always refuses
        /// fail-closed.
        pub fn new(_capacity: usize) -> Result<Self, IphlpapiError> {
            Err(IphlpapiError::Unsupported)
        }

        /// Tries to receive one pending event (unreachable on the stub
        /// — the grammar keeps the exhaustive shape).
        pub fn try_recv(&self) -> Result<(), std::sync::mpsc::TryRecvError> {
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        }

        /// The honest overflow counter (always zero on the stub — the
        /// constructor never succeeds).
        #[must_use]
        pub fn overflowed_events(&self) -> usize {
            0
        }
    }

    /// Enumerate network adapters. Non-Windows: always refuses
    /// fail-closed.
    pub fn adapters() -> Result<Vec<AdapterInfo>, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// The best (route-table) interface index for a destination
    /// (12-12a-i source binding probe). Non-Windows: always refuses
    /// fail-closed.
    pub fn best_interface(_addr: IpAddr) -> Result<u32, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Full adapter enumeration with the unicast chain (10g-5б
    /// get_ifaddrs parity surface). Non-Windows: always refuses
    /// fail-closed (the Lua surface maps the error to nil — parity
    /// the reference's nil-on-failure shape).
    pub fn adapters_full() -> Result<Vec<AdapterFullInfo>, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Assign a unicast address. Non-Windows: always refuses
    /// fail-closed.
    pub fn set_unicast_address(
        _if_index: u32,
        _addr: IpAddr,
        _prefix_len: u8,
    ) -> Result<(), IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Remove a unicast address. Non-Windows: always refuses
    /// fail-closed.
    pub fn delete_unicast_address(
        _if_index: u32,
        _addr: IpAddr,
        _prefix_len: u8,
    ) -> Result<(), IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Add a route. Non-Windows: always refuses fail-closed.
    pub fn add_route(
        _destination: IpAddr,
        _prefix_len: u8,
        _next_hop: IpAddr,
        _if_index: u32,
        _metric: u32,
    ) -> Result<(), IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Remove a route. Non-Windows: always refuses fail-closed.
    pub fn delete_route(
        _destination: IpAddr,
        _prefix_len: u8,
        _next_hop: IpAddr,
        _if_index: u32,
    ) -> Result<(), IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Set the interface DNS servers. Non-Windows: always refuses
    /// fail-closed.
    pub fn set_interface_dns(_if_index: u32, _servers: &[IpAddr]) -> Result<(), IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Set the interface NLMTU. Non-Windows: always refuses fail-closed.
    pub fn set_interface_nlmtu(_if_index: u32, _nlmtu: u32) -> Result<(), IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// One TCP connection row, v4 (same shape as the Windows surface;
    /// the stub never produces values — 10g-6б applist live parity).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct TcpRowV4 {
        /// `dwState` (`MIB_TCP_STATE_*`).
        pub state: u32,
        /// `dwLocalAddr` (network order).
        pub local_addr: u32,
        /// `dwLocalPort` (network order).
        pub local_port: u32,
        /// `dwRemoteAddr` (network order).
        pub remote_addr: u32,
        /// `dwRemotePort` (network order).
        pub remote_port: u32,
        /// `dwOwningPid`.
        pub pid: u32,
    }

    /// One TCP connection row, v6 (same shape as the Windows surface;
    /// the stub never produces values — 10g-6б applist live parity).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct TcpRowV6 {
        /// `dwState` (`MIB_TCP_STATE_*`).
        pub state: u32,
        /// `ucLocalAddr` (16 network-order bytes).
        pub local_addr: [u8; 16],
        /// `dwLocalScopeId`.
        pub local_scope: u32,
        /// `dwLocalPort` (network order).
        pub local_port: u32,
        /// `ucRemoteAddr` (16 network-order bytes).
        pub remote_addr: [u8; 16],
        /// `dwRemoteScopeId`.
        pub remote_scope: u32,
        /// `dwRemotePort` (network order).
        pub remote_port: u32,
        /// `dwOwningPid`.
        pub pid: u32,
    }

    /// One UDP endpoint row, v4 (same shape as the Windows surface;
    /// the stub never produces values — 10g-6б applist live parity).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct UdpRowV4 {
        /// `dwLocalAddr` (network order).
        pub local_addr: u32,
        /// `dwLocalPort` (network order).
        pub local_port: u32,
        /// `dwOwningPid`.
        pub pid: u32,
    }

    /// One UDP endpoint row, v6 (same shape as the Windows surface;
    /// the stub never produces values — 10g-6б applist live parity).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct UdpRowV6 {
        /// `ucLocalAddr` (16 network-order bytes).
        pub local_addr: [u8; 16],
        /// `dwLocalScopeId`.
        pub local_scope: u32,
        /// `dwLocalPort` (network order).
        pub local_port: u32,
        /// `dwOwningPid`.
        pub pid: u32,
    }

    /// Snapshot the TCP connection table, v4. Non-Windows: always
    /// refuses fail-closed (the domain maps the error to «unknown»).
    pub fn tcp_table_v4() -> Result<Vec<TcpRowV4>, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Snapshot the TCP connection table, v6. Non-Windows: always
    /// refuses fail-closed.
    pub fn tcp_table_v6() -> Result<Vec<TcpRowV6>, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Snapshot the UDP endpoint table, v4. Non-Windows: always
    /// refuses fail-closed.
    pub fn udp_table_v4() -> Result<Vec<UdpRowV4>, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// Snapshot the UDP endpoint table, v6. Non-Windows: always
    /// refuses fail-closed.
    pub fn udp_table_v6() -> Result<Vec<UdpRowV6>, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }

    /// PID → the RAW image path. Non-Windows: always refuses
    /// fail-closed (the domain maps the error to «unknown»).
    pub fn process_image_path(_pid: u32) -> Result<Option<Vec<u16>>, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }
}
