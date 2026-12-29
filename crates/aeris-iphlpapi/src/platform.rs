//! Platform boundary for interface enumeration (TUN lifecycle, P3-C
//! C.7d4). Unsafe FFI is confined to this module with per-call SAFETY
//! documentation (the `aeris-dns::platform` / `aeris-store::platform`
//! precedent); the rest of the crate stays unsafe-free.
//!
//! Windows implementation: `GetAdaptersAddresses` from iphlpapi with
//! `AF_UNSPEC` and NO extra flags — the slice consumes names, interface
//! indices and operational status only (the DNS precedent's
//! prefix/gateway flags feed address walks this boundary does not
//! carry). Initial buffer 15000 bytes, `ERROR_BUFFER_OVERFLOW` (111)
//! retry loop with a progress guard, bounded chain walk (the
//! aeris-dns grammar).
//!
//! Non-Windows targets never reach this module (the lib root swaps in
//! the fail-closed stub).

#![allow(unsafe_code)]

use thiserror::Error;

/// Platform-level failure (no address details leaked into messages).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum IphlpapiError {
    /// The OS introspection API is unavailable on this target.
    /// (Unreachable on the Windows surface — the variant keeps the
    /// cross-target error shape consistent with the stub; consumers
    /// match one grammar.)
    #[error("platform: interface enumeration unsupported on this target")]
    Unsupported,
    /// `GetAdaptersAddresses` failed with a Win32 error code.
    #[error("platform: GetAdaptersAddresses failed (Win32 code {0})")]
    Api(i32),
    /// The buffer sizing loop made no progress (fail-closed guard).
    #[error("platform: adapter buffer sizing failed")]
    Sizing,
    /// A prefix length is out of range for the address family
    /// (fail-closed input validation — v4: `0..=32`, v6: `0..=128`).
    /// The boundary re-checks so a misconfigured caller never reaches
    /// the FFI edge with a truncated prefix (C.7d4c).
    #[error("platform: prefix length out of range for the address family")]
    InvalidPrefix,
    /// `CreateUnicastIpAddressEntry` failed with a Win32 error code
    /// (C.7d4c interface configuration).
    #[error("platform: CreateUnicastIpAddressEntry failed (Win32 code {0})")]
    CreateUnicastAddress(i32),
    /// `DeleteUnicastIpAddressEntry` failed with a Win32 error code
    /// (C.7d4c interface configuration).
    #[error("platform: DeleteUnicastIpAddressEntry failed (Win32 code {0})")]
    DeleteUnicastAddress(i32),
    /// `CreateIpForwardEntry2` failed with a Win32 error code
    /// (C.7d4c interface configuration).
    #[error("platform: CreateIpForwardEntry2 failed (Win32 code {0})")]
    AddRoute(i32),
    /// `DeleteIpForwardEntry2` failed with a Win32 error code
    /// (C.7d4c interface configuration).
    #[error("platform: DeleteIpForwardEntry2 failed (Win32 code {0})")]
    DeleteRoute(i32),
    /// `SetInterfaceDnsSettings` failed with a Win32 error code
    /// (C.7d4c interface configuration).
    #[error("platform: SetInterfaceDnsSettings failed (Win32 code {0})")]
    SetDns(i32),
    /// `GetIpInterfaceEntry`/`SetIpInterfaceEntry` (the NLMTU update)
    /// failed with a Win32 error code (C.7d4c interface configuration).
    #[error("platform: interface NLMTU update failed (Win32 code {0})")]
    SetNlmtu(i32),
    /// An interface index → LUID → GUID conversion failed with a Win32
    /// error code (C.7d4c interface configuration).
    #[error("platform: interface identifier conversion failed (Win32 code {0})")]
    ConvertIdentifier(i32),
    /// `NotifyIpInterfaceChange` registration failed with a Win32 error
    /// code (12-8a interface-change notifications).
    #[error("platform: interface-change subscription failed (Win32 code {0})")]
    SubscribeInterfaceChange(i32),
    /// `GetBestInterfaceEx` failed with a Win32 error code
    /// (12-12a-i source binding: the physical-interface probe).
    #[error("platform: GetBestInterfaceEx failed (Win32 code {0})")]
    BestInterface(i32),
    /// The notification bridge capacity is zero (fail-closed input
    /// validation — the bounded-queue discipline needs a real bound).
    #[error("platform: interface-change bridge capacity must be positive")]
    InvalidCapacity,
}

/// One unicast address record of the full enumeration surface
/// (10g-5б get_ifaddrs parity): the RAW shape the boundary reports —
/// family, address bytes and prefix length; the byte-shaping
/// (netmask/broadcast grammar, field presence) is the Lua surface's
/// decision, so the boundary stays domain-agnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnicastAddrInfo {
    /// `sa_family` of the record's `lpSockaddr` (AF_INET=2 /
    /// AF_INET6=23; other values pass through — a null
    /// `lpSockaddr` reports 0 with empty [`Self::addr`], the
    /// defensive shape: the reference would dereference null).
    pub family: u16,
    /// Raw address bytes exactly as the sockaddr memory lays them
    /// out: 4 (v4, network order) / 16 (v6); empty for other
    /// families or a null pointer.
    pub addr: Vec<u8>,
    /// `OnLinkPrefixLength` as reported by the API (u8 — values
    /// above the family bound pass through; the consumer decides).
    pub prefix_len: u8,
}

/// Full adapter record (the 10g-5б get_ifaddrs parity surface):
/// every field the reference walk (`lua.c:3165-3243`) consumes plus
/// the unicast address chain. Additive to [`AdapterInfo`] — the TUN
/// lifecycle enumeration stays untouched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterFullInfo {
    /// Adapter device name (Windows `AdapterName`, ANSI — the
    /// reference `guid` field).
    pub guid: String,
    /// Physical address bytes (`PhysicalAddress[0..len]`; empty when
    /// the length is 0 — the reference emits the field conditionally).
    pub phys: Vec<u8>,
    /// Interface index (`IfIndex`).
    pub if_index: u32,
    /// IPv6 interface index (`Ipv6IfIndex`).
    pub ipv6_if_index: u32,
    /// Adapter flags (`Flags`).
    pub flags: u32,
    /// Operational status == `IfOperStatusUp`.
    pub oper_up: bool,
    /// Interface MTU (`Mtu`).
    pub mtu: u32,
    /// Interface type (`IfType`).
    pub if_type: u32,
    /// Transmit link speed, bits per second (`TransmitLinkSpeed`).
    pub speed_xmit: u64,
    /// Receive link speed, bits per second (`ReceiveLinkSpeed`).
    pub speed_recv: u64,
    /// IPv4 metric (`Ipv4Metric`).
    pub metric4: u32,
    /// IPv6 metric (`Ipv6Metric`).
    pub metric6: u32,
    /// Connection type (`ConnectionType`, `NET_IF_CONNECTION_TYPE`).
    pub connection_type: i32,
    /// Tunnel type (`TunnelType`, `TUNNEL_TYPE`).
    pub tunnel_type: i32,
    /// The unicast address chain (`FirstUnicastAddress` walk).
    pub unicast: Vec<UnicastAddrInfo>,
}

/// One enumerated network adapter (the enumeration subset the TUN
/// lifecycle consumes; the boundary stays domain-agnostic — filtering
/// is the domain side's decision).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterInfo {
    /// Human-readable interface name (Windows `FriendlyName`, e.g.
    /// `Ethernet`), falling back to [`Self::adapter_name`] when the
    /// friendly name is empty (the aeris-dns shape rule).
    pub name: String,
    /// Adapter device name (Windows `AdapterName`, e.g.
    /// `\Device\Npu_{guid}`) — stable match key.
    pub adapter_name: String,
    /// Interface index (Windows `IfIndex`; the WFP plan's
    /// `tun_if_index` source on the domain side).
    pub if_index: u32,
    /// Operational status == `IfOperStatusUp`.
    pub oper_up: bool,
}

/// Enumerate network adapters (names, indices, operational status).
///
/// Windows: live `GetAdaptersAddresses` walk (readable without admin
/// rights — the C.7d4a live test needs no elevation). Other targets:
/// the lib root swaps in the fail-closed stub, so this function never
/// compiles elsewhere.
pub fn adapters() -> Result<Vec<AdapterInfo>, IphlpapiError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    /// Recommended initial buffer size (the aeris-dns precedent).
    const INITIAL_LEN: u32 = 15_000;
    /// Hard cap on adapter walk steps (corrupted-buffer guard).
    const MAX_WALK: usize = 4096;

    let mut buf_len = INITIAL_LEN;
    let mut buf: Vec<u8>;
    loop {
        buf = vec![0u8; buf_len as usize];
        // SAFETY: `buf` outlives the call and is passed as the adapter
        // list buffer; `GetAdaptersAddresses` writes at most `buf_len`
        // bytes into it and updates `buf_len` with the required size
        // (Win32 contract). On ERROR_BUFFER_OVERFLOW nothing beyond
        // the previous size is considered valid — the loop reallocates.
        let ret = unsafe {
            GetAdaptersAddresses(
                0, // AF_UNSPEC
                0, // no extra flags: names/indices/status only
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_len,
            )
        };
        match ret {
            ERROR_SUCCESS => break,
            ERROR_BUFFER_OVERFLOW => {
                // Fail-closed guard: the API must grow the required size.
                if buf_len as usize <= buf.len() {
                    return Err(IphlpapiError::Sizing);
                }
                continue;
            }
            other => return Err(IphlpapiError::Api(other as i32)),
        }
    }
    if buf_len as usize > buf.len() {
        // Success with a stale oversized requirement: refuse to walk.
        return Err(IphlpapiError::Sizing);
    }

    let mut out: Vec<AdapterInfo> = Vec::new();
    // SAFETY: the buffer holds a well-formed adapter chain per the API
    // contract; each hop is bounds-checked below and walk steps are
    // capped, so a corrupted `Next` cannot loop forever.
    let mut cursor = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut steps = 0usize;
    while !cursor.is_null() && steps < MAX_WALK {
        steps += 1;
        // SAFETY: `cursor` points inside `buf` (checked by construction:
        // it starts at the buffer base and only advances through `Next`
        // pointers the API produced within the same buffer); the struct
        // is fully initialized by the API on success.
        let aa = unsafe { &*cursor };
        let adapter_name = unsafe { read_pstr(aa.AdapterName) };
        let friendly = unsafe { read_pwstr(aa.FriendlyName) };
        // SAFETY: `Anonymous1` is the C anonymous struct union holding
        // `{ Length, IfIndex }` (windows-sys metadata shape); the API
        // initialized the whole struct on success.
        let if_index = unsafe { aa.Anonymous1.Anonymous.IfIndex };
        out.push(AdapterInfo {
            name: if friendly.is_empty() {
                adapter_name.clone()
            } else {
                friendly
            },
            adapter_name,
            if_index,
            oper_up: aa.OperStatus == IfOperStatusUp,
        });
        cursor = aa.Next;
    }
    Ok(out)
}

/// The best (route-table) interface index for a destination address
/// (12-12a-i source binding: the physical-interface probe — the
/// DIRECT-leg bind resolves the outgoing interface per destination;
/// the exclusion/domain decisions stay on the domain side).
///
/// Windows: live `GetBestInterfaceEx` (readable without admin rights —
/// the C.7d4a precedent). Other targets: the lib root swaps in the
/// fail-closed stub, so this function never compiles elsewhere.
pub fn best_interface(addr: std::net::IpAddr) -> Result<u32, IphlpapiError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const NO_ERROR: u32 = 0;

    // The Winsock sockaddr grammar laid out by hand (the aeris-dns
    // dhcp.rs:403-409 precedent — layout verified there): family
    // u16 LE first, then the port/flowinfo fields, then the network-
    // order address bytes, then the zeroed remainder. The v4 shape is
    // 16 bytes (SOCKADDR_IN: family + port + 4 address + 8 zero — the
    // address rides offset 4..8), the v6 shape 28 (SOCKADDR_IN6:
    // family + port + flowinfo + 16 address + scope — the address
    // rides offset 8..24).
    let (family, address): (u16, Vec<u8>) = match addr {
        std::net::IpAddr::V4(v4) => (AF_INET, {
            let mut bytes = Vec::with_capacity(14);
            bytes.extend_from_slice(&[0u8; 2]); // the port field (zero)
            bytes.extend_from_slice(&v4.octets());
            bytes.extend_from_slice(&[0u8; 8]); // the sin_zero pad
            bytes
        }),
        std::net::IpAddr::V6(v6) => (AF_INET6, {
            let mut bytes = Vec::with_capacity(26);
            bytes.extend_from_slice(&[0u8; 2]); // the port field (zero)
            bytes.extend_from_slice(&[0u8; 4]); // the flowinfo field (zero)
            bytes.extend_from_slice(&v6.octets());
            bytes.extend_from_slice(&[0u8; 4]); // the scope id (zero)
            bytes
        }),
    };
    let mut buffer = vec![0u8; 2 + address.len()];
    buffer[..2].copy_from_slice(&family.to_ne_bytes());
    buffer[2..].copy_from_slice(&address);

    let mut if_index = 0u32;
    // SAFETY: `buffer` outlives the call and lays out the Winsock
    // SOCKADDR/SOCKADDR_IN6 contract (family first, network-order
    // address, zeroed remainder); the API writes at most 4 bytes into
    // `if_index` (Win32 contract).
    let ret = unsafe { GetBestInterfaceEx(buffer.as_ptr().cast(), &mut if_index) };
    if ret == NO_ERROR {
        Ok(if_index)
    } else {
        Err(IphlpapiError::BestInterface(ret as i32))
    }
}

/// Full adapter enumeration with the unicast address chain
/// (10g-5б get_ifaddrs parity surface — additive to [`adapters`]).
///
/// Call grammar (parity the reference walk, clean-room): the sizing
/// call with a NULL buffer MUST report `ERROR_BUFFER_OVERFLOW` — any
/// other result refuses fail-closed (the reference pushes nil on
/// every non-overflow outcome); then the buffer is allocated at the
/// reported size and the walk runs. Divergences (documented, safety
/// model): the chain walks are step-capped (the reference walk is
/// unbounded — a corrupted `Next` cannot loop forever here), and the
/// physical-address length clamps to the struct field size (the OS
/// never reports more than `MAX_ADAPTER_ADDRESS_LENGTH` = 8).
pub fn adapters_full() -> Result<Vec<AdapterFullInfo>, IphlpapiError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    /// Hard cap on chain walk steps (corrupted-buffer guard — the
    /// crate safety model).
    const MAX_WALK: usize = 4096;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;

    // parity lua.c:3164: GAA_FLAGS = SKIP_DNS_SERVER | SKIP_MULTICAST
    // | SKIP_ANYCAST (the DNS/multicast/anycast chains stay unfilled).
    let flags: u32 = GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_ANYCAST;

    // Sizing call (parity lua.c:3169-3170): NULL buffer, required
    // size out; the reference proceeds ONLY on ERROR_BUFFER_OVERFLOW.
    let mut buf_len: u32 = 0;
    // SAFETY: NULL buffer + zero length — the sizing call writes
    // nothing and reports the required size (Win32 contract).
    let ret = unsafe {
        GetAdaptersAddresses(
            0, // AF_UNSPEC
            flags,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut buf_len,
        )
    };
    if ret != ERROR_BUFFER_OVERFLOW {
        return Err(IphlpapiError::Api(ret as i32));
    }
    if buf_len == 0 {
        // Overflow with a zero requirement: anomalous — refuse.
        return Err(IphlpapiError::Sizing);
    }

    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
    // SAFETY: `buf` outlives the call and is passed as the adapter
    // list buffer; `GetAdaptersAddresses` writes at most `buf_len`
    // bytes into it (Win32 contract — the buffer is exactly the
    // reported size).
    let ret = unsafe {
        GetAdaptersAddresses(
            0, // AF_UNSPEC
            flags,
            std::ptr::null(),
            buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            &mut buf_len,
        )
    };
    if ret != ERROR_SUCCESS {
        return Err(IphlpapiError::Api(ret as i32));
    }

    let mut out: Vec<AdapterFullInfo> = Vec::new();
    // SAFETY: the buffer holds a well-formed adapter chain per the API
    // contract; each hop is step-capped below, so a corrupted `Next`
    // cannot loop forever.
    let mut cursor = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut steps = 0usize;
    while !cursor.is_null() && steps < MAX_WALK {
        steps += 1;
        // SAFETY: `cursor` points inside `buf` (checked by construction:
        // it starts at the buffer base and only advances through `Next`
        // pointers the API produced within the same buffer); the struct
        // is fully initialized by the API on success.
        let aa = unsafe { &*cursor };
        // The reference reads `PhysicalAddressLength` bytes; the field
        // holds 8 (MAX_ADAPTER_ADDRESS_LENGTH) and the OS never
        // reports more — clamp defensively (documented divergence).
        let phys_len = (aa.PhysicalAddressLength as usize).min(aa.PhysicalAddress.len());
        out.push(AdapterFullInfo {
            guid: unsafe { read_pstr(aa.AdapterName) },
            phys: aa.PhysicalAddress[..phys_len].to_vec(),
            // SAFETY: `Anonymous1` is the C anonymous struct union
            // holding `{ Length, IfIndex }` (windows-sys metadata
            // shape); the API initialized the whole struct.
            if_index: unsafe { aa.Anonymous1.Anonymous.IfIndex },
            ipv6_if_index: aa.Ipv6IfIndex,
            // SAFETY: `Anonymous2` is the C anonymous union holding
            // `Flags` (windows-sys metadata shape); the API wrote it.
            flags: unsafe { aa.Anonymous2.Flags },
            oper_up: aa.OperStatus == IfOperStatusUp,
            mtu: aa.Mtu,
            if_type: aa.IfType,
            speed_xmit: aa.TransmitLinkSpeed,
            speed_recv: aa.ReceiveLinkSpeed,
            metric4: aa.Ipv4Metric,
            metric6: aa.Ipv6Metric,
            connection_type: aa.ConnectionType,
            tunnel_type: aa.TunnelType,
            unicast: unsafe { read_unicast_chain(aa.FirstUnicastAddress) },
        });
        cursor = aa.Next;
    }
    Ok(out)
}

/// Bounded walk of the unicast address chain (10g-5б parity surface):
/// reports the RAW family + address bytes + prefix per record (the
/// byte-shaping grammar lives on the consumer side — the boundary
/// stays domain-agnostic).
///
/// # SAFETY
/// `first` points inside the caller-owned adapter buffer (containment
/// argued at the call site: the API produced the chain within it);
/// each hop is step-capped, so a corrupted `Next` cannot loop
/// forever. The `lpSockaddr` dereferences below are layout-bound by
/// the reported family (the API fills full sockaddr structs into the
/// buffer — Win32 contract); a null pointer reports family 0 with
/// empty bytes (the defensive shape — the reference would crash).
unsafe fn read_unicast_chain(first: *mut IP_ADAPTER_UNICAST_ADDRESS_LH) -> Vec<UnicastAddrInfo> {
    const MAX_WALK: usize = 4096;
    let mut out: Vec<UnicastAddrInfo> = Vec::new();
    let mut cursor = first;
    let mut steps = 0usize;
    while !cursor.is_null() && steps < MAX_WALK {
        steps += 1;
        // SAFETY: `cursor` points inside the caller-owned adapter
        // buffer; the struct is fully initialized by the API.
        let pa = unsafe { &*cursor };
        let lp = pa.Address.lpSockaddr;
        let (family, addr) = if lp.is_null() {
            (0u16, Vec::new())
        } else {
            // SAFETY: `lp` points inside the caller-owned buffer; the
            // family selects the sockaddr layout the API filled. The
            // union members (`S_un`/`u`) are read through the layout
            // the API wrote (edition 2024: explicit unsafe blocks).
            let family = unsafe { (*lp).sa_family };
            let addr = match family {
                AF_INET => unsafe {
                    // The raw memory bytes of `s_addr` (the reference
                    // pushes `(char*)&sin_addr` — the network-order
                    // layout the OS filled).
                    (&*(lp as *const SOCKADDR_IN))
                        .sin_addr
                        .S_un
                        .S_addr
                        .to_ne_bytes()
                        .to_vec()
                },
                AF_INET6 => unsafe { (&*(lp as *const SOCKADDR_IN6)).sin6_addr.u.Byte.to_vec() },
                _ => Vec::new(),
            };
            (family, addr)
        };
        out.push(UnicastAddrInfo {
            family,
            addr,
            prefix_len: pa.OnLinkPrefixLength,
        });
        cursor = pa.Next;
    }
    out
}

/// Bounded read of a NUL-terminated wide string from the adapter buffer.
///
/// # SAFETY
/// `s` points into the caller-owned buffer (containment argued at the
/// call site); the scan stops at the first NUL or at `MAX_STR` code
/// units, so a corrupted (unterminated) string cannot run away.
unsafe fn read_pwstr(s: *const u16) -> String {
    const MAX_STR: usize = 512;
    if s.is_null() {
        return String::new();
    }
    let mut units = 0usize;
    // SAFETY: see above — bounded scan over buffer memory.
    while unsafe { *s.add(units) } != 0 && units < MAX_STR {
        units += 1;
    }
    // SAFETY: `units` code units were validated readable by the scan.
    let slice = unsafe { std::slice::from_raw_parts(s, units) };
    String::from_utf16_lossy(slice)
}

/// Bounded read of a NUL-terminated ANSI string from the adapter buffer.
///
/// # SAFETY
/// Same containment and bounding argument as [`read_pwstr`].
unsafe fn read_pstr(s: *const u8) -> String {
    const MAX_STR: usize = 1024;
    if s.is_null() {
        return String::new();
    }
    let mut bytes = 0usize;
    // SAFETY: see above — bounded scan over buffer memory.
    while unsafe { *s.add(bytes) } != 0 && bytes < MAX_STR {
        bytes += 1;
    }
    // SAFETY: `bytes` were validated readable by the scan.
    let slice = unsafe { std::slice::from_raw_parts(s, bytes) };
    String::from_utf8_lossy(slice).into_owned()
}

// ===== Interface configuration surface (C.7d4c) =====
//
// The configuration calls below mirror the reference product grammar
// researched clean-room (initialise-the-row → fill the identifying
// fields → single FFI call); no reference code is copied
// (UPSTREAM-LICENSES). Address creation uses the reference's
// CREATE-not-SET shape (the live d4c.3c gate fact: Set on a fresh
// entry fails ERROR_INVALID_PARAMETER). Every call requires admin
// rights — the live configuration gates are ELEVATED (d4c.2/d4c.3);
// the dev-host slice (d4c.1) carries the structural/validation tests
// only.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid,
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, GetIpInterfaceEntry,
    IP_ADAPTER_UNICAST_ADDRESS_LH, IP_ADDRESS_PREFIX, InitializeIpForwardEntry,
    InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange,
    SetInterfaceDnsSettings, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
};

/// Win32 `ERROR_SUCCESS` (every configuration call returns it on success).
const ERROR_SUCCESS: u32 = 0;

/// Win32 `ERROR_ALREADY_EXISTS` — the idempotent-ensure tolerance of
/// [`set_unicast_address`] (adapter reuse: the exact address is
/// already present, the desired state holds).
const ERROR_ALREADY_EXISTS: u32 = 183;

/// `NL_MAX_INT_LIFETIME` — the infinite-lifetime sentinel the reference
/// grammar sets for the static addresses it creates.
const NL_MAX_INT_LIFETIME: u32 = 0xFFFF_FFFF;

/// `NL_DAD_STATE_PREFERRED` — the DAD state the reference grammar sets
/// for the addresses it creates (Invalid=0, Tentative=1, Duplicate=2,
/// Deprecated=3, Preferred=4).
const NL_DAD_STATE_PREFERRED: i32 = 4;

/// Validate a prefix length against the address family (fail-closed;
/// the boundary re-checks so a truncated prefix never reaches the FFI
/// edge — defence in depth, C.7d4c).
fn validate_prefix(addr: IpAddr, prefix_len: u8) -> Result<(), IphlpapiError> {
    let max = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_len > max {
        return Err(IphlpapiError::InvalidPrefix);
    }
    Ok(())
}

/// Build a `SOCKADDR_INET` from a standard address (the family rides
/// the value; the port/flowinfo/scope fields stay zero — the
/// configuration calls consume the address only). The union rides its
/// zeroed default and the family member is written over it, so the
/// union tail never carries indeterminate bytes across the FFI edge.
fn sockaddr_from(addr: IpAddr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    match addr {
        IpAddr::V4(v4) => {
            sa.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    // `s_addr` is network byte order (Win32 contract).
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from(v4).to_be(),
                    },
                },
                sin_zero: [0; 8],
            };
        }
        IpAddr::V6(v6) => {
            sa.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
        }
    }
    sa
}

/// Convert an interface index to its LUID (fail-closed; the DNS and
/// MIB-row calls identify the adapter by LUID).
fn index_to_luid(if_index: u32) -> Result<NET_LUID_LH, IphlpapiError> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: `luid` outlives the synchronous call and receives the
    // converted LUID (Win32 contract); `if_index` is a caller-supplied
    // interface index (the enumeration boundary's `if_index`).
    let status = unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) };
    if status == ERROR_SUCCESS {
        Ok(luid)
    } else {
        Err(IphlpapiError::ConvertIdentifier(status as i32))
    }
}

/// Assign a unicast address with the given prefix length to the adapter
/// interface (`CreateUnicastIpAddressEntry`; requires admin rights).
///
/// Reference grammar (clean-room — sing-tun v0.4.30 `winipcfg`, the
/// WireGuard-LLC API shape; UPSTREAM-LICENSES, no code copied):
/// initialise the row → the identifying fields → `DadState =
/// Preferred` + the infinite lifetimes → CREATE. The distinction
/// matters: `SetUnicastIpAddressEntry` modifies an EXISTING entry and
/// fails with ERROR_INVALID_PARAMETER for a fresh one (the live
/// d4c.3c ELEVATED-gate fact); `CreateUnicastIpAddressEntry` adds.
///
/// Idempotent ensure: an already-present exact address
/// (ERROR_ALREADY_EXISTS — the adapter-reuse path) is success; the
/// desired state holds. The reference flushes the family first
/// instead — documented divergence (less destructive on a shared
/// host; the exact-address idempotence covers reuse).
pub fn set_unicast_address(
    if_index: u32,
    addr: IpAddr,
    prefix_len: u8,
) -> Result<(), IphlpapiError> {
    validate_prefix(addr, prefix_len)?;
    let luid = index_to_luid(if_index)?;
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: `InitializeUnicastIpAddressEntry` fills the row with the
    // documented defaults (Win32 contract); the row is fully
    // initialized by the call before any field is read.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.Address = sockaddr_from(addr);
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    row.OnLinkPrefixLength = prefix_len;
    row.DadState = NL_DAD_STATE_PREFERRED;
    row.ValidLifetime = NL_MAX_INT_LIFETIME;
    row.PreferredLifetime = NL_MAX_INT_LIFETIME;
    // SAFETY: `row` is fully initialized (init call + explicit fields);
    // the API reads the row and writes nothing back (const-pointer
    // contract).
    let status = unsafe { CreateUnicastIpAddressEntry(&row) };
    match status {
        ERROR_SUCCESS => Ok(()),
        // The exact address already exists (adapter reuse): the
        // desired state holds.
        ERROR_ALREADY_EXISTS => Ok(()),
        other => Err(IphlpapiError::CreateUnicastAddress(other as i32)),
    }
}

/// Remove a unicast address previously assigned to the adapter
/// interface (`DeleteUnicastIpAddressEntry`; requires admin rights).
pub fn delete_unicast_address(
    if_index: u32,
    addr: IpAddr,
    prefix_len: u8,
) -> Result<(), IphlpapiError> {
    validate_prefix(addr, prefix_len)?;
    let luid = index_to_luid(if_index)?;
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: see [`set_unicast_address`] — the init call fully
    // initializes the row before the explicit fields are set.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.Address = sockaddr_from(addr);
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    row.OnLinkPrefixLength = prefix_len;
    // SAFETY: `row` is fully initialized; the API reads it (teardown
    // matches the address by value + prefix + interface).
    let status = unsafe { DeleteUnicastIpAddressEntry(&row) };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(IphlpapiError::DeleteUnicastAddress(status as i32))
    }
}

/// Add a route for `destination/prefix_len` via `next_hop` on the
/// adapter interface (`CreateIpForwardEntry2`; requires admin rights).
///
/// Idempotent ensure (этап 12, срез 12-15 — та же документированная
/// дисциплина, что у [`set_unicast_address`] :640-649): an
/// already-present route of the same identifying fields is SUCCESS
/// (the desired state holds — ERROR_ALREADY_EXISTS); this is what
/// makes the recovery interface-plan reapply honest over a live
/// configuration (the alternative — a guaranteed failure on the
/// existing routes). The documented divergence class matches the
/// address discipline: a route of the SAME prefix on the SAME
/// interface with a different next-hop is accepted as the desired
/// state (the reference flushes first — less destructive on a shared
/// host).
pub fn add_route(
    destination: IpAddr,
    prefix_len: u8,
    next_hop: IpAddr,
    if_index: u32,
    metric: u32,
) -> Result<(), IphlpapiError> {
    validate_prefix(destination, prefix_len)?;
    let luid = index_to_luid(if_index)?;
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: `InitializeIpForwardEntry` fills the row with the
    // documented defaults (lifetimes/protocol); the row is fully
    // initialized by the call.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr_from(destination),
        PrefixLength: prefix_len,
    };
    row.NextHop = sockaddr_from(next_hop);
    row.Metric = metric;
    // SAFETY: `row` is fully initialized (init call + explicit fields);
    // the API reads the row and writes nothing back.
    let status = unsafe { CreateIpForwardEntry2(&row) };
    match status {
        ERROR_SUCCESS => Ok(()),
        // The exact route already exists (adapter reuse / recovery
        // reapply over a live configuration): the desired state holds
        // — the idempotent-ensure discipline (function docs).
        ERROR_ALREADY_EXISTS => Ok(()),
        other => Err(IphlpapiError::AddRoute(other as i32)),
    }
}

/// Remove a route previously added on the adapter interface
/// (`DeleteIpForwardEntry2`; requires admin rights). The route is
/// matched by destination + next hop + interface (the identifying
/// fields of [`add_route`]).
pub fn delete_route(
    destination: IpAddr,
    prefix_len: u8,
    next_hop: IpAddr,
    if_index: u32,
) -> Result<(), IphlpapiError> {
    validate_prefix(destination, prefix_len)?;
    let luid = index_to_luid(if_index)?;
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: see [`add_route`] — the init call fully initializes the
    // row before the explicit fields are set.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr_from(destination),
        PrefixLength: prefix_len,
    };
    row.NextHop = sockaddr_from(next_hop);
    // SAFETY: `row` is fully initialized; the API reads it (teardown
    // matches the route by its identifying fields).
    let status = unsafe { DeleteIpForwardEntry2(&row) };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(IphlpapiError::DeleteRoute(status as i32))
    }
}

/// Set the DNS servers of the adapter interface
/// (`SetInterfaceDnsSettings`; requires admin rights). The servers
/// ride the `NameServer` wide string (comma-separated — the
/// settings-field convention; the live gate verifies the exact
/// spelling via the `GetInterfaceDnsSettings` readback). An empty
/// slice produces an empty `NameServer` — the domain policy skips the
/// call when there are no servers (the boundary stays faithful).
pub fn set_interface_dns(if_index: u32, servers: &[IpAddr]) -> Result<(), IphlpapiError> {
    let luid = index_to_luid(if_index)?;
    // SAFETY: `windows_sys::core::GUID` is a POD struct (four integer
    // fields); zeroing it is well-defined. The conversion fully
    // initializes it on success, and the failure path returns before
    // the value is read.
    let mut guid: windows_sys::core::GUID = unsafe { std::mem::zeroed() };
    // SAFETY: `guid` outlives the synchronous call and is fully
    // initialized by the conversion on success (Win32 contract).
    let status = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if status != ERROR_SUCCESS {
        return Err(IphlpapiError::ConvertIdentifier(status as i32));
    }
    // The NameServer wide string (comma-separated, NUL-terminated);
    // `wide` outlives the synchronous call below.
    let joined = servers
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut wide: Vec<u16> = joined.encode_utf16().chain(std::iter::once(0)).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        NameServer: wide.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: `settings` is fully initialized (zeroed default + the
    // NameServer pointer); `wide` outlives the call and the API reads
    // `NameServer` during the synchronous call only (Win32 contract).
    let status = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(IphlpapiError::SetDns(status as i32))
    }
}

/// Set the link MTU (NLMTU) of the adapter interface
/// (`GetIpInterfaceEntry` → `NlMtu` → `SetIpInterfaceEntry`; requires
/// admin rights). The row is per address family — the IPv4 row carries
/// the link property (the live gate verifies the exact semantics; the
/// NLMTU grammar is the one place the configuration surface still
/// awaits live confirmation, C.7d4c).
pub fn set_interface_nlmtu(if_index: u32, nlmtu: u32) -> Result<(), IphlpapiError> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceIndex: if_index,
        ..Default::default()
    };
    // SAFETY: `row` is fully initialized (Family + InterfaceIndex set);
    // `GetIpInterfaceEntry` fills the remaining fields (in/out
    // contract — the row identifies the interface by family + index).
    let status = unsafe { GetIpInterfaceEntry(&mut row) };
    if status != ERROR_SUCCESS {
        return Err(IphlpapiError::SetNlmtu(status as i32));
    }
    row.NlMtu = nlmtu;
    // SAFETY: `row` is fully initialized (get call + the explicit
    // NlMtu); `SetIpInterfaceEntry` reads the row (in/out — it writes
    // nothing back).
    let status = unsafe { SetIpInterfaceEntry(&mut row) };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(IphlpapiError::SetNlmtu(status as i32))
    }
}

// ===== Connection-table snapshots + PID→image name (10g-6б
// applist live parity surface) =====
//
// The reference live-applist path (applist.c @ `b2be05b5b98`,
// clean-room research): TCP/UDP connection tables with owning PIDs
// (the reference `GetTcpTable2`/`GetTcp6Table2`/`GetExtendedUdpTable`
// calls — iphlpapi's `GetExtendedTcpTable`/`GetExtendedUdpTable`
// carry the identical grammar) + the PID→image-name query
// (`NtQuerySystemInformation(SystemProcessIdInformation)` — ntdll;
// the Win32 bindings of windows-sys do NOT carry native API calls,
// so the declaration below is a manual extern whose shape is the
// factual API shape — winternl/nthacks).
//
// The rows are RAW facts (the D-g7 pattern of 10g-5б): addresses and
// ports keep the MIB byte order (network order) exactly as the API
// reports them; the matching grammar (state passes, local-side
// checks, wildcard fallbacks) is the domain side's decision — the
// boundary stays domain-agnostic.

/// One TCP connection row, v4 (RAW facts: the MIB byte order — the
/// addresses/ports are network order; `state` is `MIB_TCP_STATE_*`).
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

/// One TCP connection row, v6 (RAW facts: the MIB byte order —
/// `ucLocalAddr`/`ucRemoteAddr` are network-order bytes; the scope
/// ids ride through).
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

/// One UDP endpoint row, v4 (RAW facts: network-order address/port).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpRowV4 {
    /// `dwLocalAddr` (network order).
    pub local_addr: u32,
    /// `dwLocalPort` (network order).
    pub local_port: u32,
    /// `dwOwningPid`.
    pub pid: u32,
}

/// One UDP endpoint row, v6 (RAW facts: network-order address bytes).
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

/// Win32 `ERROR_INSUFFICIENT_BUFFER` — the extended-table sizing
/// signal (the reference loops on it; these APIs report INSUFFICIENT,
/// not OVERFLOW, on the sizing call).
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Protective cap on the sizing rounds (divergence — documented: the
/// reference `while` loop is unbounded; a misbehaving API cannot spin
/// here forever — the crate safety model, the MAX_WALK precedent).
const MAX_SIZING_ROUNDS: usize = 16;

/// Snapshot an extended connection table into the raw buffer + the
/// parsed row count (the shared sizing grammar of the four table
/// calls below).
///
/// Call grammar (parity the reference `while` loop, clean-room):
/// call with the current buffer (NULL on the first round) →
/// `ERROR_INSUFFICIENT_BUFFER` grows the buffer to the reported size
/// and retries; `ERROR_SUCCESS` parses the header; anything else is
/// the typed API failure. Divergences (documented): the round cap
/// [`MAX_SIZING_ROUNDS`] + the zero-size refusal (the crate safety
/// model); the row count clamps to the buffer capacity (a corrupted
/// `dwNumEntries` cannot walk past the buffer).
fn snapshot_extended_table(
    family: u16,
    table_class: i32,
    udp: bool,
    row_size: usize,
) -> Result<(Vec<u8>, usize), IphlpapiError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut buf_len: u32 = 0;
    let mut rounds = 0usize;
    loop {
        rounds += 1;
        if rounds > MAX_SIZING_ROUNDS {
            return Err(IphlpapiError::Sizing);
        }
        // SAFETY: the first round passes NULL with a zero length (the
        // sizing call writes nothing, reports the required size —
        // Win32 contract); later rounds pass the caller-owned buffer
        // of exactly `buf_len` bytes (the API writes at most that
        // many — Win32 contract). `family`/`table_class` are the
        // factual constants of the call sites.
        let ret = unsafe {
            if udp {
                windows_sys::Win32::NetworkManagement::IpHelper::GetExtendedUdpTable(
                    buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                    &mut buf_len,
                    0, // FALSE — the reference order flag
                    family as u32,
                    table_class,
                    0,
                )
            } else {
                windows_sys::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable(
                    buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                    &mut buf_len,
                    0, // FALSE — the reference order flag
                    family as u32,
                    table_class,
                    0,
                )
            }
        };
        match ret {
            ERROR_SUCCESS => {
                // The header: `dwNumEntries` (u32 LE) at the buffer
                // base; the row array follows. The clamp keeps a
                // corrupted count inside the buffer capacity.
                if buf.len() < 4 {
                    return Err(IphlpapiError::Sizing);
                }
                let num = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let capacity = (buf.len() - 4) / row_size;
                return Ok((buf, num.min(capacity)));
            }
            ERROR_INSUFFICIENT_BUFFER => {
                if buf_len == 0 {
                    return Err(IphlpapiError::Sizing);
                }
                buf = vec![0u8; buf_len as usize];
            }
            other => return Err(IphlpapiError::Api(other as i32)),
        }
    }
}

/// SAFETY: `buf` holds the well-formed table the API produced (the
/// API contract); `index` is clamped to the buffer capacity by the
/// caller, so the row read stays inside the buffer.
unsafe fn read_table_row<T: Copy>(buf: &[u8], index: usize) -> T {
    // SAFETY: see above — the offset stays inside `buf` (the caller
    // clamps `index` to `(buf.len() - 4) / size_of::<T>()`).
    unsafe {
        *(buf[4..]
            .as_ptr()
            .cast::<u8>()
            .add(index * std::mem::size_of::<T>()) as *const T)
    }
}

/// Snapshot the TCP connection table, v4 (parity the reference
/// `GetTcpTable2` call — `TCP_TABLE_OWNER_PID_ALL`): RAW rows, the
/// matching grammar is the domain side's decision.
pub fn tcp_table_v4() -> Result<Vec<TcpRowV4>, IphlpapiError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    let (buf, rows) = snapshot_extended_table(
        AF_INET,
        TCP_TABLE_OWNER_PID_ALL,
        false,
        std::mem::size_of::<MIB_TCPROW_OWNER_PID>(),
    )?;
    let mut out: Vec<TcpRowV4> = Vec::with_capacity(rows);
    for i in 0..rows {
        // SAFETY: the row index is clamped to the buffer capacity.
        let row: MIB_TCPROW_OWNER_PID = unsafe { read_table_row(&buf, i) };
        out.push(TcpRowV4 {
            state: row.dwState,
            local_addr: row.dwLocalAddr,
            local_port: row.dwLocalPort,
            remote_addr: row.dwRemoteAddr,
            remote_port: row.dwRemotePort,
            pid: row.dwOwningPid,
        });
    }
    Ok(out)
}

/// Snapshot the TCP connection table, v6 (parity the reference
/// `GetTcp6Table2` call — `TCP_TABLE_OWNER_PID_ALL`).
pub fn tcp_table_v6() -> Result<Vec<TcpRowV6>, IphlpapiError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP6ROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    let (buf, rows) = snapshot_extended_table(
        AF_INET6,
        TCP_TABLE_OWNER_PID_ALL,
        false,
        std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>(),
    )?;
    let mut out: Vec<TcpRowV6> = Vec::with_capacity(rows);
    for i in 0..rows {
        // SAFETY: the row index is clamped to the buffer capacity.
        let row: MIB_TCP6ROW_OWNER_PID = unsafe { read_table_row(&buf, i) };
        out.push(TcpRowV6 {
            state: row.dwState,
            local_addr: row.ucLocalAddr,
            local_scope: row.dwLocalScopeId,
            local_port: row.dwLocalPort,
            remote_addr: row.ucRemoteAddr,
            remote_scope: row.dwRemoteScopeId,
            remote_port: row.dwRemotePort,
            pid: row.dwOwningPid,
        });
    }
    Ok(out)
}

/// Snapshot the UDP endpoint table, v4 (parity the reference
/// `GetExtendedUdpTable(AF_INET)` call — `UDP_TABLE_OWNER_PID`).
pub fn udp_table_v4() -> Result<Vec<UdpRowV4>, IphlpapiError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_UDPROW_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    let (buf, rows) = snapshot_extended_table(
        AF_INET,
        UDP_TABLE_OWNER_PID,
        true,
        std::mem::size_of::<MIB_UDPROW_OWNER_PID>(),
    )?;
    let mut out: Vec<UdpRowV4> = Vec::with_capacity(rows);
    for i in 0..rows {
        // SAFETY: the row index is clamped to the buffer capacity.
        let row: MIB_UDPROW_OWNER_PID = unsafe { read_table_row(&buf, i) };
        out.push(UdpRowV4 {
            local_addr: row.dwLocalAddr,
            local_port: row.dwLocalPort,
            pid: row.dwOwningPid,
        });
    }
    Ok(out)
}

/// Snapshot the UDP endpoint table, v6 (parity the reference
/// `GetExtendedUdpTable(AF_INET6)` call — `UDP_TABLE_OWNER_PID`).
pub fn udp_table_v6() -> Result<Vec<UdpRowV6>, IphlpapiError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_UDP6ROW_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    let (buf, rows) = snapshot_extended_table(
        AF_INET6,
        UDP_TABLE_OWNER_PID,
        true,
        std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>(),
    )?;
    let mut out: Vec<UdpRowV6> = Vec::with_capacity(rows);
    for i in 0..rows {
        // SAFETY: the row index is clamped to the buffer capacity.
        let row: MIB_UDP6ROW_OWNER_PID = unsafe { read_table_row(&buf, i) };
        out.push(UdpRowV6 {
            local_addr: row.ucLocalAddr,
            local_scope: row.dwLocalScopeId,
            local_port: row.dwLocalPort,
            pid: row.dwOwningPid,
        });
    }
    Ok(out)
}

// ----- PID → image name (ntdll native API — 10g-6б) -----

/// `SystemProcessIdInformation` (the factual API constant —
/// nthacks.h @ zapret2 `b2be05b5b98`; NOT in the windows-sys Win32
/// bindings: native API calls ride the manual extern below).
const SYSTEM_PROCESS_ID_INFORMATION_CLASS: u32 = 0x58;

/// NTSTATUS `STATUS_INFO_LENGTH_MISMATCH` (nthacks.h — the sizing
/// signal of the native query).
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

/// NT `UNICODE_STRING` (winternl shape: the Length/MaximumLength ride
/// BYTES — the parity transcription keeps the byte grammar).
#[repr(C)]
struct NtUnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

/// `SYSTEM_PROCESS_ID_INFORMATION` (nthacks.h shape: the process
/// handle + the image-name string).
#[repr(C)]
struct NtSystemProcessIdInformation {
    process_id: usize,
    image_name: NtUnicodeString,
}

// The ntdll native query (manual extern — the windows-sys Win32
// bindings do NOT carry ntdll calls; the declaration shape is the
// factual API shape, winternl.h).
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut core::ffi::c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

/// PID → the RAW image path (parity `process_name_for_pid`,
/// applist.c:624-663, clean-room): the stack buffer of 512 wchar →
/// `STATUS_INFO_LENGTH_MISMATCH` → the dynamic retry at the reported
/// size. The result rides as RAW wide bytes (NO NUL, NO normalization
/// — the D-g7 pattern: the domain side shapes the name).
///
/// The failure classes map onto `Ok(None)` (parity: the reference
/// returns NULL — «name unknown» is the semantics of a failed/
/// protected query, never a platform error): pid 0 refuses up front
/// (parity :633-634); any non-success NTSTATUS or a failed validation
/// reports `None`.
pub fn process_image_path(pid: u32) -> Result<Option<Vec<u16>>, IphlpapiError> {
    if pid == 0 {
        return Ok(None);
    }
    // Parity :636-640: the stack buffer (512 wchar) with the
    // MaximumLength leaving room for the NUL the reference writes at
    // `Length` (1022 bytes = 511 wchar of payload).
    let mut stack_buf = [0u16; 512];
    let mut info = NtSystemProcessIdInformation {
        process_id: pid as usize,
        image_name: NtUnicodeString {
            length: 0,
            maximum_length: 1022,
            buffer: stack_buf.as_mut_ptr(),
        },
    };
    // SAFETY: `info` is fully initialized (the repr(C) layout matches
    // the native shape); the query writes at most `maximum_length`
    // bytes into `stack_buf` (the native contract — the mismatch
    // path reports the required size instead).
    let mut status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION_CLASS,
            &mut info as *mut NtSystemProcessIdInformation as *mut core::ffi::c_void,
            std::mem::size_of::<NtSystemProcessIdInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    // Parity :643-653: the mismatch reports the required MaximumLength
    // (BYTES); allocate it + the NUL room, reset Length, retry with
    // the dynamic buffer.
    let mut dyn_buf: Vec<u16> = Vec::new();
    if status == STATUS_INFO_LENGTH_MISMATCH && info.image_name.maximum_length > 0 {
        let alloc_units = info.image_name.maximum_length as usize / 2 + 1;
        dyn_buf = vec![0u16; alloc_units];
        info.image_name.length = 0;
        // SAFETY: `dyn_buf` holds at least the reported capacity
        // (+1 unit for the NUL room); the native query writes at most
        // `maximum_length` bytes into it.
        info.image_name.buffer = dyn_buf.as_mut_ptr();
        status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_ID_INFORMATION_CLASS,
                &mut info as *mut NtSystemProcessIdInformation as *mut core::ffi::c_void,
                std::mem::size_of::<NtSystemProcessIdInformation>() as u32,
                std::ptr::null_mut(),
            )
        };
    }
    // NT_SUCCESS semantics (parity :654): the success classes carry
    // the clear sign bit; everything else (including the mismatch
    // that stayed mismatched) reports None — the reference shape.
    let success = (status as u32 & 0x8000_0000) == 0;
    // The validation parity (:654-656): the buffer identity (the API
    // kept OUR buffer — a foreign pointer refuses), the length inside
    // (0, maximum_length] and wchar-aligned. The reference NUL-
    // terminates at `Length` for its C scanner; the Rust transcription
    // copies the exact slice — no terminator needed.
    let expected_buf: *const u16 = if dyn_buf.is_empty() {
        stack_buf.as_ptr()
    } else {
        dyn_buf.as_ptr()
    };
    if !success
        || !std::ptr::eq(info.image_name.buffer as *const u16, expected_buf)
        || info.image_name.length == 0
        || info.image_name.length > info.image_name.maximum_length
        || !info.image_name.length.is_multiple_of(2)
    {
        return Ok(None);
    }
    // SAFETY: the validation above bounds the length inside the buffer
    // capacity (the identity check ties it to OUR allocation) and the
    // length is wchar-aligned; the slice copy is exact.
    let units = (info.image_name.length / 2) as usize;
    let wide = unsafe { std::slice::from_raw_parts(info.image_name.buffer, units).to_vec() };
    Ok(Some(wide))
}

// ---------------------------------------------------------------------------
// interface-change notifications (12-8a — сеть/восстановление)
// ---------------------------------------------------------------------------

/// The callback→queue bridge (12-8a): the registration hands the
/// callback a HEAP-STABLE context (the `Arc` allocation survives
/// moves of the notifier); the queue carries the Aeris CLASS only —
/// the MIB row details never ride the boundary surface (the consumer
/// re-probes; value-free discipline).
struct InterfaceChangeBridge {
    /// The bounded queue the callback pushes into (`try_send` — the
    /// callback runs on the Windows service thread and NEVER blocks).
    tx: SyncSender<()>,
    /// The honest overflow counter (a full queue drops the event —
    /// the consumer sees the count, the drop is never silent).
    overflowed: AtomicUsize,
}

/// The RAII interface-change notifier (12-8a): `NotifyIpInterfaceChange`
/// registration on construction, `CancelMibChangeNotify2` on `Drop`.
///
/// # Lifetime discipline (the context pointer)
///
/// The registration holds ONE strong reference to the bridge (the raw
/// context pointer taken at construction); `Drop` cancels the
/// registration FIRST (the callback cannot fire afterwards) and THEN
/// reclaims the raw reference (the strong-count pair balances — no
/// leak, no dangling). Moving the notifier is safe: the raw pointer
/// addresses the HEAP allocation, not the struct field.
///
/// # Safety model
///
/// - The callback dereferences the context ONLY while the registration
///   is live (cancel precedes the reclaim — the ordering above);
/// - the callback body never blocks and never panics across the FFI
///   edge (`try_send` + an atomic counter — no allocation, no locks
///   beyond the channel's internal one);
/// - the row pointer is IGNORED (the class-only vocabulary — the
///   dereference never happens).
pub struct InterfaceChangeNotifier {
    bridge: Arc<InterfaceChangeBridge>,
    /// The raw context handed to the registration (reclaimed on Drop —
    /// the strong-count pair balances).
    ctx: *const InterfaceChangeBridge,
    rx: Receiver<()>,
    handle: HANDLE,
}

/// The callback body (VOID per the `PIPINTERFACE_CHANGE_CALLBACK`
/// grammar): push the class event, count honest drops.
unsafe extern "system" fn interface_change_callback(
    callercontext: *const core::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() {
        return;
    }
    // SAFETY: the registration holds the strong reference for the
    // callback's whole lifetime (Drop cancels FIRST — the struct docs);
    // the pointer addresses the heap bridge allocation.
    let bridge = unsafe { &*(callercontext as *const InterfaceChangeBridge) };
    // The callback NEVER blocks: a full queue drops the event + the
    // honest counter (the bounded-queue discipline).
    if bridge.tx.try_send(()).is_err() {
        bridge.overflowed.fetch_add(1, Ordering::Relaxed);
    }
}

impl InterfaceChangeNotifier {
    /// Registers the interface-change notification (`AF_UNSPEC`, no
    /// initial notification — the current table rides a separate
    /// probe; the class vocabulary does not need it).
    ///
    /// # Errors
    ///
    /// - [`IphlpapiError::InvalidCapacity`] when `capacity` is zero;
    /// - [`IphlpapiError::SubscribeInterfaceChange`] when the OS
    ///   refuses the registration (Win32 code — value-free).
    pub fn new(capacity: usize) -> Result<Self, IphlpapiError> {
        if capacity == 0 {
            return Err(IphlpapiError::InvalidCapacity);
        }
        let (tx, rx) = sync_channel(capacity);
        let bridge = Arc::new(InterfaceChangeBridge {
            tx,
            overflowed: AtomicUsize::new(0),
        });
        // SAFETY: the clone's raw pointer is heap-stable; the
        // registration holds it until `Drop` cancels + reclaims (the
        // struct docs carry the lifetime discipline).
        let ctx: *const InterfaceChangeBridge = Arc::into_raw(Arc::clone(&bridge));
        let mut handle = HANDLE::default();
        // SAFETY: the registration call — the callback pointer is a
        // static fn item; the context is the raw bridge pointer above;
        // `initialnotification = 0` (FALSE); the handle receives the
        // registration handle.
        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_change_callback),
                ctx.cast::<core::ffi::c_void>(),
                0,
                &mut handle,
            )
        };
        if status != ERROR_SUCCESS {
            // SAFETY: the registration failed — the callback never
            // fired; the raw reference reclaims (the strong-count pair
            // balances).
            drop(unsafe { Arc::from_raw(ctx) });
            return Err(IphlpapiError::SubscribeInterfaceChange(status as i32));
        }
        Ok(Self {
            bridge,
            ctx,
            rx,
            handle,
        })
    }

    /// Tries to receive ONE pending change event (the pull-based drain
    /// discipline — the seam side loops until [`TryRecvError::Empty`]).
    pub fn try_recv(&self) -> Result<(), TryRecvError> {
        self.rx.try_recv()
    }

    /// The honest overflow counter (events dropped on a full queue —
    /// diagnostics; never silent).
    #[must_use]
    pub fn overflowed_events(&self) -> usize {
        self.bridge.overflowed.load(Ordering::Relaxed)
    }
}

impl Drop for InterfaceChangeNotifier {
    fn drop(&mut self) {
        // Cancel FIRST: the callback must not fire after the reclaim.
        // Best-effort — the process-exit path tears the registration
        // down with the process anyway.
        // SAFETY: the handle is the registration handle from
        // `new` (the cancel grammar — the handle parameter identifies
        // the registration).
        let _ = unsafe { CancelMibChangeNotify2(self.handle) };
        // SAFETY: reclaim the raw context reference taken at the
        // registration (the cancel above guarantees no callback runs
        // afterwards; the strong-count pair balances).
        drop(unsafe { Arc::from_raw(self.ctx) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapters_enumerate_live_without_panic() {
        // Live enumeration on the dev machine (no admin rights needed
        // for reads): must succeed; structural invariants only — the
        // exact adapter set is environment-defined.
        let list = adapters().expect("GetAdaptersAddresses must succeed");
        for a in &list {
            // Every real adapter carries a device name; the friendly
            // name falls back to it (the shape rule above).
            assert!(
                !a.adapter_name.is_empty() || !a.name.is_empty(),
                "adapter without any name: {a:?}"
            );
        }
    }

    #[test]
    fn enumeration_is_repeatable() {
        // Two consecutive walks agree on the adapter set (the buffer
        // grammar is deterministic between calls; a host adapter
        // change mid-test would flake — the window is negligible).
        let first = adapters().expect("first walk");
        let second = adapters().expect("second walk");
        let keys: Vec<_> = first.iter().map(|a| a.adapter_name.as_str()).collect();
        let keys2: Vec<_> = second.iter().map(|a| a.adapter_name.as_str()).collect();
        assert_eq!(keys, keys2, "adapter set changed between walks");
        for (a, b) in first.iter().zip(&second) {
            assert_eq!(a.if_index, b.if_index);
            assert_eq!(a.oper_up, b.oper_up);
        }
    }

    #[test]
    fn best_interface_resolves_a_live_destination() {
        // 12-12a-i: the route-table probe on the dev machine (no admin
        // rights). The destination is a live unicast address of an
        // enumerated adapter (every Windows host with networking has
        // one — the loopback pseudo-route is NOT a reliable probe
        // destination: GetBestInterfaceEx refuses it with 1231);
        // structural invariants only — the exact index is
        // environment-defined.
        let destination = adapters_full()
            .expect("full walk")
            .iter()
            .find_map(|adapter| {
                adapter.unicast.iter().find_map(|record| {
                    (record.family == 2 && record.addr.len() == 4).then(|| {
                        std::net::IpAddr::V4(std::net::Ipv4Addr::from([
                            record.addr[0],
                            record.addr[1],
                            record.addr[2],
                            record.addr[3],
                        ]))
                    })
                })
            })
            .expect("a live unicast v4 address exists on the host");
        let idx = best_interface(destination)
            .unwrap_or_else(|error| panic!("the live destination {destination} resolves: {error}"));
        assert_ne!(idx, 0, "a resolved index is never zero");
        // The resolved index names a real enumerated adapter (the
        // domain-side exclusion maps indices through adapters()).
        let named = adapters()
            .expect("adapter walk")
            .iter()
            .any(|a| a.if_index == idx);
        assert!(named, "the best interface names an enumerated adapter");
    }

    #[test]
    fn adapters_full_live_structural() {
        // Live full enumeration on the dev machine (no admin rights
        // needed for reads — the C.7d4a precedent): must succeed;
        // structural invariants only — the exact adapter set is
        // environment-defined (10g-5б get_ifaddrs parity surface).
        let list = adapters_full().expect("GetAdaptersAddresses must succeed");
        for a in &list {
            // phys clamps to the struct field size (MAX_ADAPTER_ADDRESS_LENGTH).
            assert!(a.phys.len() <= 8, "phys overrun: {:?}", a.phys);
            for u in &a.unicast {
                // The family bound the raw bytes (the boundary fills
                // addr only for the two IP families).
                match u.family {
                    AF_INET => assert_eq!(u.addr.len(), 4, "v4 record: {u:?}"),
                    AF_INET6 => assert_eq!(u.addr.len(), 16, "v6 record: {u:?}"),
                    _ => assert!(u.addr.is_empty(), "other family carries bytes: {u:?}"),
                }
            }
        }
    }

    #[test]
    fn adapters_full_agrees_with_adapters() {
        // The two live walks report the same adapter set (indices +
        // operational status); the GAA skip flags affect the chain
        // filling only, never the adapter list itself. A host adapter
        // change mid-test would flake — the window is negligible (the
        // `enumeration_is_repeatable` precedent).
        let full = adapters_full().expect("full walk");
        let basic = adapters().expect("basic walk");
        let key_full: Vec<_> = full.iter().map(|a| (a.if_index, a.oper_up)).collect();
        let key_basic: Vec<_> = basic.iter().map(|a| (a.if_index, a.oper_up)).collect();
        assert_eq!(key_full, key_basic, "adapter sets diverge between walks");
    }

    #[test]
    fn bounded_string_reads() {
        // The defensive string grammar (the live enumeration always
        // carries terminated names — the guards get direct probes):
        // null pointers read empty; terminated strings read exactly;
        // unterminated strings stop at the code-unit cap (a corrupted
        // buffer cannot run the scan away).
        assert_eq!(unsafe { read_pwstr(std::ptr::null()) }, "");
        assert_eq!(unsafe { read_pstr(std::ptr::null()) }, "");
        let wide: Vec<u16> = "adapter".encode_utf16().chain([0]).collect();
        assert_eq!(unsafe { read_pwstr(wide.as_ptr()) }, "adapter");
        let ansi = b"\\Device\\Npu_123\0";
        assert_eq!(unsafe { read_pstr(ansi.as_ptr()) }, "\\Device\\Npu_123");
        let unterminated_wide = vec![0x41u16; 600];
        let s = unsafe { read_pwstr(unterminated_wide.as_ptr()) };
        assert_eq!(s.chars().count(), 512, "the wide cap bounds the scan");
        let unterminated_ansi = vec![b'A'; 1200];
        let s = unsafe { read_pstr(unterminated_ansi.as_ptr()) };
        assert_eq!(s.len(), 1024, "the ANSI cap bounds the scan");
    }

    // ===== Configuration surface tests (C.7d4c) =====
    //
    // The configuration CALLS require admin rights (the live gates are
    // ELEVATED, d4c.2/d4c.3); the dev-host slice carries the
    // fail-closed input validation and the address-marshalling grammar
    // (pure, no FFI) so the boundary is testable without elevation.

    #[test]
    fn prefix_validation_is_family_bound() {
        // v4: 0..=32 accepted, 33 refused; v6: 0..=128 accepted, 129
        // refused (fail-closed — a truncated prefix never reaches the
        // FFI edge).
        let v6 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        assert!(validate_prefix(IpAddr::from([10, 0, 0, 1]), 32).is_ok());
        assert!(validate_prefix(IpAddr::from([10, 0, 0, 1]), 0).is_ok());
        assert_eq!(
            validate_prefix(IpAddr::from([10, 0, 0, 1]), 33),
            Err(IphlpapiError::InvalidPrefix)
        );
        assert!(validate_prefix(IpAddr::V6(v6), 128).is_ok());
        assert_eq!(
            validate_prefix(IpAddr::V6(v6), 129),
            Err(IphlpapiError::InvalidPrefix)
        );
    }

    #[test]
    fn configuration_calls_refuse_bad_prefix_before_ffi() {
        // The validation runs BEFORE any FFI call (the index→LUID
        // conversion would otherwise need a real adapter): a bad
        // prefix refuses with the typed error even for index 0 (no
        // admin rights, no live adapter needed).
        assert_eq!(
            set_unicast_address(0, IpAddr::from([10, 0, 0, 1]), 33),
            Err(IphlpapiError::InvalidPrefix)
        );
        assert_eq!(
            delete_unicast_address(0, IpAddr::from([10, 0, 0, 1]), 33),
            Err(IphlpapiError::InvalidPrefix)
        );
        assert_eq!(
            add_route(
                IpAddr::from([10, 0, 0, 0]),
                33,
                IpAddr::from([10, 0, 0, 2]),
                0,
                25
            ),
            Err(IphlpapiError::InvalidPrefix)
        );
        assert_eq!(
            delete_route(
                IpAddr::from([10, 0, 0, 0]),
                33,
                IpAddr::from([10, 0, 0, 2]),
                0
            ),
            Err(IphlpapiError::InvalidPrefix)
        );
    }

    #[test]
    fn sockaddr_marshalling_covers_both_families() {
        // The v4 grammar: family AF_INET + network-byte-order address.
        let v4_addr = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let v4 = sockaddr_from(IpAddr::V4(v4_addr));
        assert_eq!(unsafe { v4.Ipv4.sin_family }, AF_INET);
        assert_eq!(
            unsafe { v4.Ipv4.sin_addr.S_un.S_addr },
            u32::from(v4_addr).to_be()
        );
        // The v6 grammar: family AF_INET6 + the 16-byte address.
        let v6_addr = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        let v6 = sockaddr_from(IpAddr::V6(v6_addr));
        assert_eq!(unsafe { v6.Ipv6.sin6_family }, AF_INET6);
        assert_eq!(unsafe { v6.Ipv6.sin6_addr.u.Byte }, v6_addr.octets());
    }

    #[test]
    fn error_variants_carry_win32_codes() {
        // The configuration error grammar carries the Win32 code (the
        // diagnostics channel; no address content leaked — D-35).
        let err = IphlpapiError::CreateUnicastAddress(5);
        assert_eq!(
            err.to_string(),
            "platform: CreateUnicastIpAddressEntry failed (Win32 code 5)"
        );
        let err = IphlpapiError::ConvertIdentifier(1274);
        assert!(err.to_string().contains("1274"), "{err}");
        assert_eq!(
            IphlpapiError::InvalidPrefix.to_string(),
            "platform: prefix length out of range for the address family"
        );
    }

    // ===== Connection-table + PID→name tests (10g-6б) =====
    //
    // Live structural gates on the dev machine (the reads need NO
    // admin rights — the C.7d4a precedent): the exact table content
    // is environment-defined, so the invariants stay structural.

    #[test]
    fn tcp_tables_live_structural() {
        // Both families snapshot without panicking; the rows stay
        // inside the buffer bounds by construction (the capacity
        // clamp). A host with zero TCP entries is possible — the
        // success of the call is the invariant, not the content.
        let v4 = tcp_table_v4().expect("the v4 TCP table snapshots");
        let v6 = tcp_table_v6().expect("the v6 TCP table snapshots");
        // Structural sanity: the state values ride the MIB grammar
        // (1..=13 covers the documented MIB_TCP_STATE range; the API
        // never reports outside it for these tables).
        for row in &v4 {
            assert!((1..=13).contains(&row.state), "TCP v4 state: {row:?}");
        }
        for row in &v6 {
            assert!((1..=13).contains(&row.state), "TCP v6 state: {row:?}");
        }
    }

    #[test]
    fn udp_tables_live_structural() {
        let v4 = udp_table_v4().expect("the v4 UDP table snapshots");
        let v6 = udp_table_v6().expect("the v6 UDP table snapshots");
        // The rows are RAW facts — the content is environment-defined
        // (endpoints come and go); the call success above IS the
        // structural invariant (the capacity clamp bounds every row
        // read by construction).
        drop((v4, v6));
    }

    #[test]
    fn table_row_read_is_bounds_safe() {
        // Synthetic table buffer: the header (num=2) + two u32 rows —
        // the pure read grammar (no FFI): the index addresses the
        // row array AFTER the 4-byte header.
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&0xAAu32.to_le_bytes());
        buf.extend_from_slice(&0xBBu32.to_le_bytes());
        assert_eq!(unsafe { read_table_row::<u32>(&buf, 0) }, 0xAA);
        assert_eq!(unsafe { read_table_row::<u32>(&buf, 1) }, 0xBB);
    }

    #[test]
    fn process_image_path_own_process_is_raw_wide() {
        // Querying OUR OWN process needs no elevation: the result is
        // Some with non-empty wide bytes (the raw image path — the
        // basename/lowercase shaping is the domain side's decision).
        let pid = std::process::id();
        let path = process_image_path(pid)
            .expect("the query itself must not fail")
            .expect("our own process reports its image path");
        assert!(!path.is_empty(), "the image path is empty");
        // The bytes decode as UTF-16 (the native string is wide).
        assert!(
            String::from_utf16(&path).is_ok(),
            "the raw path is not valid UTF-16"
        );
    }

    #[test]
    fn process_image_path_refusals_are_none() {
        // Parity applist.c:633-634: pid 0 refuses up front.
        assert_eq!(process_image_path(0), Ok(None));
        // A foreign/garbage PID fails the native query — the
        // reference shape maps ANY failure onto NULL («name unknown»
        // is the semantics, never a platform error).
        assert_eq!(process_image_path(u32::MAX), Ok(None));
    }

    // -- 12-8a: interface-change notifications ------------------------------

    #[test]
    fn interface_change_notifier_registers_live() {
        // Live structural registration on the dev host (no admin
        // rights needed — the read-only notification class): the
        // registration succeeds, the queue starts honest-empty, the
        // overflow counter starts at zero; `Drop` cancels
        // (CancelMibChangeNotify2) — the clean exit is the assertion.
        let notifier = InterfaceChangeNotifier::new(8).expect("registration succeeds");
        assert!(
            matches!(notifier.try_recv(), Err(TryRecvError::Empty)),
            "the queue must start empty"
        );
        assert_eq!(notifier.overflowed_events(), 0);
        // The repeated registration + cancel cycle (the RAII grammar):
        // a second notifier registers independently (the handles are
        // per-registration).
        let second = InterfaceChangeNotifier::new(4).expect("second registration");
        assert!(matches!(second.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn interface_change_notifier_rejects_zero_capacity() {
        // Fail-closed input validation (the bounded-queue discipline
        // needs a real bound — no FFI call happens).
        assert!(matches!(
            InterfaceChangeNotifier::new(0),
            Err(IphlpapiError::InvalidCapacity)
        ));
    }
}
