//! System resolver (`system://` endpoint, stage 7 remainder).
//!
//! Mihomo parity (`dns/system.go` + `dns/system_windows.go`, pinned
//! `af0c8cd6`):
//! - refresh the OS server list every [`SYSTEM_DNS_FLUSH_TIME`] (5 min);
//! - only adapters with `IfOperStatusUp` AND at least one gateway count;
//! - DNS addresses keep enumeration order, duplicates dropped;
//! - an EMPTY server set fails closed: the reference `newSystemClient()`
//!   leaves `defaultNS` nil, so an empty OS set surfaces as an error —
//!   the 114.114.114.114/8.8.8.8 defaults exist only on the separate
//!   global `SystemResolver` instance used for internal resolution, and
//!   Aeris documents the deviation instead of importing undeclared
//!   public fallbacks (ARCHITECTURE §4; GUN/REALITY gate precedent).
//!
//! The reference blacklists TUN-hijacked DNS servers
//! (`IsSystemDnsBlacklist`); that list is populated only by the sing-tun
//! listener and stays empty until the TUN slice (P3-C) — documented.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::platform::{self, PlatformError};

/// OS list refresh interval (reference `SystemDnsFlushTime`).
pub const SYSTEM_DNS_FLUSH_TIME: Duration = Duration::from_secs(5 * 60);

/// OS-configured resolver with reference refresh semantics.
#[derive(Debug, Default)]
pub struct SystemResolver {
    servers: Vec<IpAddr>,
    last_flush: Option<Instant>,
}

impl SystemResolver {
    /// Fresh resolver (first [`SystemResolver::refresh`] enumerates).
    pub fn new() -> Self {
        Self::default()
    }

    /// Current cached server list (valid until the next refresh).
    pub fn servers(&self) -> &[IpAddr] {
        &self.servers
    }

    /// Refresh when the flush interval elapsed; returns the filtered
    /// server list. Fail-closed: platform errors propagate; an empty
    /// list is returned as-is (the caller must treat empty as failure —
    /// no undeclared public fallback, see module docs).
    pub fn refresh(&mut self) -> Result<&[IpAddr], PlatformError> {
        let stale = self
            .last_flush
            .is_none_or(|t| t.elapsed() >= SYSTEM_DNS_FLUSH_TIME);
        if stale {
            let adapters = platform::adapters()?;
            self.servers = filter_servers(&adapters);
            self.last_flush = Some(Instant::now());
        }
        Ok(&self.servers)
    }
}

/// Reference filter chain (extracted for deterministic testing): only
/// adapters with `IfOperStatusUp` AND at least one gateway count; DNS
/// addresses keep enumeration order, duplicates dropped across adapters.
fn filter_servers(adapters: &[platform::AdapterInfo]) -> Vec<IpAddr> {
    let mut seen = Vec::with_capacity(adapters.len());
    let mut servers: Vec<IpAddr> = Vec::new();
    for a in adapters.iter().filter(|a| a.oper_up && a.has_gateway) {
        for ip in &a.dns_servers {
            if !seen.contains(ip) {
                seen.push(*ip);
                servers.push(*ip);
            }
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_resolver_empty_until_refresh() {
        let r = SystemResolver::new();
        assert!(r.servers().is_empty());
    }

    #[test]
    fn refresh_runs_and_caches() {
        let mut r = SystemResolver::new();
        // Platform may fail on exotic targets; on Windows the dev machine
        // enumeration must succeed (fail-closed otherwise would hide bugs).
        match r.refresh() {
            Ok(servers) => {
                // Second call within the flush window must not re-enumerate
                // (identity of the cached list).
                let first: Vec<IpAddr> = servers.to_vec();
                let again = r.refresh().expect("cached refresh");
                assert_eq!(again, first.as_slice());
            }
            Err(platform::PlatformError::Unsupported) => {
                // Non-Windows target: fail-closed stub, nothing to assert.
            }
            Err(e) => panic!("platform enumeration failed: {e}"),
        }
    }

    #[test]
    fn flush_constant_parity() {
        assert_eq!(SYSTEM_DNS_FLUSH_TIME, Duration::from_secs(300));
    }

    #[test]
    fn filter_chain_reference_semantics() {
        // D-54: the reference filter chain (oper-up + gateway, order
        // preserved, cross-adapter dedup) on synthetic adapters — the
        // live-enumeration path cannot pin these arms deterministically.
        use crate::platform::AdapterInfo;
        use std::net::Ipv4Addr;
        let mk = |name: &str, oper_up: bool, gw: bool, dns: Vec<IpAddr>| AdapterInfo {
            name: name.to_owned(),
            adapter_name: name.to_owned(),
            oper_up,
            has_gateway: gw,
            mac: vec![],
            dns_servers: dns,
            ipv4_addrs: vec![],
        };
        let v = |a: u8, b: u8| IpAddr::V4(Ipv4Addr::new(a, b, 1, 1));
        let adapters = vec![
            mk("down-no-gw", true, false, vec![v(1, 1)]), // no gateway → skipped
            mk("oper-down", false, true, vec![v(2, 2)]),  // oper down → skipped
            mk("eth", true, true, vec![v(3, 3), v(4, 4)]), // counted
            mk("dup", true, true, vec![v(3, 3), v(5, 5)]), // 3.3 deduped
            mk("empty", true, true, vec![]),              // nothing added
        ];
        assert_eq!(filter_servers(&adapters), vec![v(3, 3), v(4, 4), v(5, 5)]);
    }
}
