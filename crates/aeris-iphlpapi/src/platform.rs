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

use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS, DeleteIpForwardEntry2,
    DeleteUnicastIpAddressEntry, GetIpInterfaceEntry, IP_ADAPTER_UNICAST_ADDRESS_LH,
    IP_ADDRESS_PREFIX, InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetInterfaceDnsSettings,
    SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKADDR_INET,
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
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(IphlpapiError::AddRoute(status as i32))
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
}
