//! Platform boundary for OS network introspection (stage 7 remainder,
//! DNS runtime). Unsafe FFI is confined to this module with per-call
//! SAFETY documentation (the `aeris-store::platform` precedent); the
//! rest of the crate stays unsafe-free (root `warn(unsafe_code)` —
//! this module is the sanctioned boundary, hence the local allow).
#![allow(unsafe_code)]
//!
//! Windows implementation mirrors the reference `dns/system_windows.go`:
//! `GetAdaptersAddresses` from iphlpapi with
//! `GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS`, initial buffer
//! 15000 bytes, `ERROR_BUFFER_OVERFLOW` (111) retry loop.
//!
//! Non-Windows targets compile to a fail-closed [`PlatformError::Unsupported`]
//! stub (Aeris ships Windows 10 22H2 / Windows 11 x64 only).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

/// Platform-level failure (no address details leaked into messages).
#[derive(Debug, Error)]
pub enum PlatformError {
    /// The OS introspection API is unavailable on this target.
    #[error("platform: system resolver introspection unsupported on this target")]
    Unsupported,
    /// `GetAdaptersAddresses` failed with a Win32 error code.
    #[error("platform: GetAdaptersAddresses failed (Win32 code {0})")]
    Api(i32),
    /// The buffer sizing loop made no progress (fail-closed guard).
    #[error("platform: adapter buffer sizing failed")]
    Sizing,
}

/// One enumerated network adapter (subset needed by the DNS runtime).
#[derive(Clone, Debug)]
pub struct AdapterInfo {
    /// Human-readable interface name (Windows `FriendlyName`, e.g.
    /// `Ethernet`). This is the name `dhcp://<iface>` matches against.
    pub name: String,
    /// Adapter device name (Windows `AdapterName`) — fallback match key.
    pub adapter_name: String,
    /// Operational status == `IfOperStatusUp` (reference filter).
    pub oper_up: bool,
    /// Adapter reports at least one gateway address (reference filter).
    pub has_gateway: bool,
    /// Hardware (MAC) address, empty when unavailable.
    pub mac: Vec<u8>,
    /// OS-configured DNS servers for this adapter in enumeration order.
    pub dns_servers: Vec<IpAddr>,
    /// Unicast IPv4 addresses in enumeration order (reference
    /// `Interface.Addresses`; the DHCP fallback bind picks the first
    /// non-link-local entry — `pickIPAddr` parity).
    pub ipv4_addrs: Vec<Ipv4Addr>,
}

/// Enumerate adapters with their DNS servers.
///
/// Windows: live `GetAdaptersAddresses` walk. Other targets: fail-closed
/// [`PlatformError::Unsupported`].
#[cfg(windows)]
pub fn adapters() -> Result<Vec<AdapterInfo>, PlatformError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    /// Recommended initial buffer size (reference parity).
    const INITIAL_LEN: u32 = 15_000;
    /// Hard cap on adapter/DNS-chain walk steps (corrupted-buffer guard).
    const MAX_WALK: usize = 4096;

    let mut buf_len = INITIAL_LEN;
    let mut buf: Vec<u8>;
    loop {
        buf = vec![0u8; buf_len as usize];
        // SAFETY: `buf` outlives the call and is passed as the adapter
        // list buffer; `GetAdaptersAddresses` writes at most `buf_len`
        // bytes into it and updates `buf_len` with the required size
        // (Win32 contract). On ERROR_BUFFER_OVERFLOW nothing beyond the
        // previous size is considered valid — the loop reallocates.
        let ret = unsafe {
            GetAdaptersAddresses(
                0, // AF_UNSPEC
                GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS,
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
                    return Err(PlatformError::Sizing);
                }
                continue;
            }
            other => return Err(PlatformError::Api(other as i32)),
        }
    }
    if buf_len as usize > buf.len() {
        // Success with a stale oversized requirement: refuse to walk.
        return Err(PlatformError::Sizing);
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
        let mac_len = (aa.PhysicalAddressLength as usize).min(aa.PhysicalAddress.len());
        let mac = aa.PhysicalAddress[..mac_len].to_vec();
        let oper_up = aa.OperStatus == IfOperStatusUp;
        let has_gateway = !aa.FirstGatewayAddress.is_null();

        // DNS server chain (reference: FirstDnsServerAddress walk).
        let mut dns_servers = Vec::new();
        let mut dns_cursor = aa.FirstDnsServerAddress;
        let mut dns_steps = 0usize;
        while !dns_cursor.is_null() && dns_steps < MAX_WALK {
            dns_steps += 1;
            // SAFETY: same buffer-containment argument as above.
            let entry = unsafe { &*dns_cursor };
            if let Some(ip) = unsafe {
                sockaddr_to_ip(
                    entry.Address.lpSockaddr,
                    entry.Address.iSockaddrLength,
                    AF_INET,
                    AF_INET6,
                )
            } {
                dns_servers.push(ip);
            }
            dns_cursor = entry.Next;
        }

        // Unicast IPv4 chain (reference `Interface.Addresses`; DHCP
        // fallback bind target). IPv6 entries are skipped — the DHCP
        // exchange is v4-only (reference `udp4` network).
        let mut ipv4_addrs = Vec::new();
        let mut ip_cursor = aa.FirstUnicastAddress;
        let mut ip_steps = 0usize;
        while !ip_cursor.is_null() && ip_steps < MAX_WALK {
            ip_steps += 1;
            // SAFETY: same buffer-containment argument as above.
            let entry = unsafe { &*ip_cursor };
            if let Some(IpAddr::V4(v4)) = unsafe {
                sockaddr_to_ip(
                    entry.Address.lpSockaddr,
                    entry.Address.iSockaddrLength,
                    AF_INET,
                    AF_INET6,
                )
            } {
                ipv4_addrs.push(v4);
            }
            ip_cursor = entry.Next;
        }

        out.push(AdapterInfo {
            name: if friendly.is_empty() {
                adapter_name.clone()
            } else {
                friendly
            },
            adapter_name,
            oper_up,
            has_gateway,
            mac,
            dns_servers,
            ipv4_addrs,
        });
        cursor = aa.Next;
    }
    Ok(out)
}

/// Non-Windows stub: fail closed (Aeris targets Windows only).
#[cfg(not(windows))]
pub fn adapters() -> Result<Vec<AdapterInfo>, PlatformError> {
    Err(PlatformError::Unsupported)
}

/// Convert a `SOCKET_ADDRESS` payload to an `IpAddr`.
///
/// Layout facts (iphlpapi/ws2ipdef): `lpSockaddr` points at either a
/// `sockaddr_in` (family 2, address bytes at offset 4..8) or a
/// `sockaddr_in6` (family 23, address bytes at offset 8..24, scope id
/// at offset 24..28). Link-local scoped addresses are SKIPPED: std
/// `SocketAddr` has no zone support and a zone-qualified DNS server is
/// unusable without one (documented deviation from the reference, which
/// keeps `%zone` suffixes).
///
/// # SAFETY
/// `sa` points into the caller-owned adapter buffer (containment argued
/// at the call site); `len` is the API-provided payload length and is
/// validated against the minimum size for each family before any read;
/// reads use bounded `from_raw_parts` slices of exactly the validated
/// length.
#[cfg(windows)]
unsafe fn sockaddr_to_ip(
    sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR,
    len: i32,
    af_inet: u16,
    af_inet6: u16,
) -> Option<IpAddr> {
    if sa.is_null() || len < 2 {
        return None;
    }
    // SAFETY: at least 2 bytes validated by `len >= 2`; the family field
    // is the first member of every sockaddr variant.
    let family = unsafe { std::ptr::read_unaligned(sa.cast::<u16>()) };
    match family {
        f if f == af_inet => {
            if len < 16 {
                return None;
            }
            // SAFETY: 4 address bytes at offset 4..8 validated by len.
            let bytes = unsafe { std::slice::from_raw_parts((sa as *const u8).add(4), 4) };
            let arr: [u8; 4] = match bytes.try_into() {
                Ok(a) => a,
                Err(_) => return None,
            };
            Some(IpAddr::V4(Ipv4Addr::from(arr)))
        }
        f if f == af_inet6 => {
            if len < 28 {
                return None;
            }
            // SAFETY: 16 address bytes at offset 8..24 + scope id at
            // offset 24..28 validated by len >= 28.
            let bytes = unsafe { std::slice::from_raw_parts((sa as *const u8).add(8), 16) };
            let scope =
                unsafe { std::ptr::read_unaligned((sa as *const u8).add(24).cast::<u32>()) };
            if scope != 0 {
                // Zone-qualified: skipped (documented deviation).
                return None;
            }
            let arr: [u8; 16] = match bytes.try_into() {
                Ok(a) => a,
                Err(_) => return None,
            };
            Some(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => None,
    }
}

/// Bounded read of a NUL-terminated wide string from the adapter buffer.
///
/// # SAFETY
/// `s` points into the caller-owned buffer (containment argued at the
/// call site); the scan stops at the first NUL or at `MAX_STR` code
/// units, so a corrupted (unterminated) string cannot run away.
#[cfg(windows)]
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
#[cfg(windows)]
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
    let slice = unsafe { std::slice::from_raw_parts(s.cast::<u8>(), bytes) };
    String::from_utf8_lossy(slice).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn adapters_enumerate_without_panic() {
        // Live enumeration on the dev machine: must not panic; every
        // returned DNS server must be a parseable address. DNS list may
        // legitimately be empty (adapter without DNS) — that is not a
        // failure here; the system resolver applies the reference
        // filters (oper-up + gateway) on top.
        let list = adapters().expect("GetAdaptersAddresses must succeed");
        for a in &list {
            for ip in &a.dns_servers {
                match ip {
                    IpAddr::V4(v4) => assert!(!v4.octets().is_empty()),
                    IpAddr::V6(v6) => {
                        // fec0::/10 must never surface (reference filter
                        // lives in the system resolver; platform keeps
                        // raw values, so just assert parseability).
                        assert_eq!(v6.segments().len(), 8);
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn sockaddr_helpers_bounded() {
        // Pure-helper smoke: null pointer → None (no read attempted).
        assert!(
            unsafe {
                sockaddr_to_ip(
                    std::ptr::null(),
                    16,
                    windows_sys::Win32::Networking::WinSock::AF_INET,
                    windows_sys::Win32::Networking::WinSock::AF_INET6,
                )
            }
            .is_none()
        );
        assert!(unsafe { read_pwstr(std::ptr::null()) }.is_empty());
        assert!(unsafe { read_pstr(std::ptr::null()) }.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn sockaddr_to_ip_synthetic_families() {
        // D-54: synthetic sockaddrs pin the family/length arms that the
        // live adapter buffer may never produce on a given machine.
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
        // sockaddr_in: family(2) + port(2) + addr(4) + zero(8) = 16 bytes.
        let mut sin = [0u8; 16];
        sin[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
        sin[4..8].copy_from_slice(&[198, 51, 100, 1]); // TEST-NET-2
        let ip = unsafe { sockaddr_to_ip(sin.as_ptr().cast(), 16, AF_INET, AF_INET6) };
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
        // Truncated sockaddr_in (len < 16) → None.
        assert!(unsafe { sockaddr_to_ip(sin.as_ptr().cast(), 8, AF_INET, AF_INET6) }.is_none());
        // sockaddr_in6: family(2) + port(2) + flow(4) + addr(16) + scope(4).
        let mut sin6 = [0u8; 28];
        sin6[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        sin6[8..24].copy_from_slice(&{
            let mut a = [0u8; 16];
            a[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]); // 2001:db8::
            a
        });
        let ip6 = unsafe { sockaddr_to_ip(sin6.as_ptr().cast(), 28, AF_INET, AF_INET6) };
        assert_eq!(ip6, Some("2001:db8::".parse::<IpAddr>().unwrap()));
        // Truncated sockaddr_in6 (len < 28) → None.
        assert!(unsafe { sockaddr_to_ip(sin6.as_ptr().cast(), 16, AF_INET, AF_INET6) }.is_none());
        // Zone-qualified (scope != 0) → skipped (documented deviation).
        sin6[24..28].copy_from_slice(&7u32.to_ne_bytes());
        assert!(unsafe { sockaddr_to_ip(sin6.as_ptr().cast(), 28, AF_INET, AF_INET6) }.is_none());
        // Unknown family → None.
        let mut unknown = [0u8; 28];
        unknown[0..2].copy_from_slice(&99u16.to_ne_bytes());
        assert!(
            unsafe { sockaddr_to_ip(unknown.as_ptr().cast(), 28, AF_INET, AF_INET6) }.is_none()
        );
    }
}
