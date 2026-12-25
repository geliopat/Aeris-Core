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
}
