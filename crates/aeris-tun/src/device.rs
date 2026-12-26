//! C.7b device-layer domain: naming, identity derivation, ring/MTU/
//! frame policies, the retry-driven start contract and the safe
//! [`TunDevice`] abstraction.
//!
//! Everything here is platform-neutral and deterministic — the Windows
//! Wintun backend ([`crate::WintunTunDevice`]) is a thin policy
//! executor over these rules, and the test double
//! ([`crate::FakeTunDevice`]) exercises the same semantics without a
//! driver.
//!
//! # Provenance (clean-room, journal 25.12)
//!
//! - Adapter reuse: try reuse-open first, fall back to create (Xray
//!   `proxy/tun` semantics recorded in the journal); the requested GUID
//!   is passed ONLY to the create path.
//! - One adapter — one session (pinned Wintun contract).
//! - Ring default 8 MiB; validation range a power of two in
//!   128 KiB..=64 MiB (pinned wintun.h constants, mirrored here so
//!   every target can test the policy; the boundary re-validates).
//! - Start retry: up to 15 attempts spaced 1 s (journal fact).
//! - Ring-full send: drop with a diagnostic counter, never an error
//!   (reference product behaviour).
//! - GUID identity derivation: reference uses MD5 of the device name;
//!   Aeris derives from BLAKE3 with an explicit product preimage.
//!   DIVERGENCE (documented): the GUID VALUE differs from the
//!   reference — the derivation is single-host adapter identity, not a
//!   wire format or a security primitive, and cross-product GUID
//!   compatibility is not required. MD5 would add a NEW graph node
//!   plus an allowlist amendment (DEPENDENCY-POLICY) — rejected in the
//!   C.7b contract.
//! - AVTO naming: empty `tun.device` selects the first free
//!   `aeris<index>` name. DIVERGENCE (documented): the reference picks
//!   a random start index; Aeris scans deterministically from 0
//!   (D-54 testability; one client per machine makes collisions moot).
//! - MTU domain: explicit `tun.mtu` within 68 (IPv4 minimum, RFC 791)
//!   ..=65535 (Wintun frame limit); absent selects the documented
//!   stack default 1500 (Xray reference default — internal decision,
//!   journal 25.12; see [`crate::TunConfig::effective_mtu`]).

use std::time::Duration;

use crate::error::TunError;

/// Product tunnel type string passed to adapter creation (NLA/driver
/// metadata only). The reference pins its own product name (sing-tun
/// `"sing-tun"`); Aeris uses its own — identity-only divergence,
/// documented in the module docs above.
pub const TUNNEL_TYPE: &str = "aeris-tun";

/// AVTO device-name base: an empty `tun.device` resolves to the first
/// free `<base><index>` name.
pub const AVTO_NAME_BASE: &str = "aeris";

/// Preimage prefix of the GUID identity derivation (product-scoped;
/// prevents cross-product GUID collisions in the NLA namespace).
pub const GUID_PREIMAGE_PREFIX: &str = "aeris-tun:";

/// Minimum ring capacity (pinned wintun.h `WINTUN_MIN_RING_CAPACITY`,
/// 128 KiB — mirrored from the boundary constants).
pub const MIN_RING_CAPACITY: usize = 0x20_000;
/// Maximum ring capacity (pinned wintun.h `WINTUN_MAX_RING_CAPACITY`,
/// 64 MiB — mirrored from the boundary constants).
pub const MAX_RING_CAPACITY: usize = 0x400_0000;
/// Default ring capacity: 8 MiB (reference default, journal facts).
pub const DEFAULT_RING_CAPACITY: usize = 0x80_0000;

/// Retry policy: maximum attempts of the device start (journal fact).
pub const DEVICE_START_RETRY_ATTEMPTS: usize = 15;
/// Retry policy: spacing between attempts (journal fact).
pub const DEVICE_START_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Minimum device MTU (IPv4 minimum, RFC 791).
pub const MIN_TUN_MTU: u32 = 68;
/// Maximum device MTU (Wintun frame limit, 0xFFFF).
pub const MAX_TUN_MTU: u32 = 65_535;
/// Default device MTU when `tun.mtu` is absent (Xray reference default;
/// internal decision documented in the module docs).
pub const DEFAULT_TUN_MTU: u32 = 1500;

/// Input of a device start (C.7b contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceStartRequest {
    /// `tun.device` spelling (empty selects AVTO).
    pub device: String,
    /// Snapshot of occupied interface names (AVTO scan input). The
    /// live enumeration landed with C.7d4a (the runtime's
    /// `occupied_adapter_names` composition helper feeds it); tests
    /// inject explicit lists.
    pub occupied_names: Vec<String>,
    /// Explicit ring capacity; `None` selects [`DEFAULT_RING_CAPACITY`].
    pub ring_capacity: Option<usize>,
}

/// How a device adapter was acquired by the start strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterSource {
    /// An existing adapter was reused (the open attempt succeeded).
    Reused,
    /// A new adapter was created (the create fallback ran).
    Created,
}

/// Outcome of a [`TunDevice::write_frame`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameWrite {
    /// The frame was handed to the device ring.
    Written,
    /// The send ring was full: the frame was dropped with a diagnostic
    /// counter (reference product behaviour — documented, never an
    /// error).
    DroppedRingFull,
}

/// Validate an explicit device name (empty selects AVTO at the caller
/// level — [`resolve_device_name`]; a direct empty spelling reaching
/// here is refused fail-closed).
///
/// No length cap is pre-applied (reference parity — the DLL rejects
/// over-long names; the boundary crate mirrors the validation).
pub fn validate_device_name(name: &str) -> Result<(), TunError> {
    if name.is_empty() {
        return Err(TunError::InvalidField {
            field: "tun.device",
            reason: "explicit device name must not be empty (empty selects AVTO)".to_owned(),
        });
    }
    if name.contains('\0') {
        return Err(TunError::InvalidField {
            field: "tun.device",
            reason: "device name must not contain NUL".to_owned(),
        });
    }
    Ok(())
}

/// Resolve the effective device name (C.7b naming contract).
///
/// A non-empty explicit name is validated and used verbatim — the
/// explicit spelling carries the reuse intent (open→create strategy),
/// so occupancy never rewrites it. An empty name selects AVTO: the
/// first index above [`AVTO_NAME_BASE`] missing from `occupied`
/// (deterministic scan; divergence from the reference random start
/// documented in the module docs).
pub fn resolve_device_name(requested: &str, occupied: &[String]) -> Result<String, TunError> {
    if !requested.is_empty() {
        validate_device_name(requested)?;
        return Ok(requested.to_owned());
    }
    let mut index = 0u32;
    loop {
        let candidate = format!("{AVTO_NAME_BASE}{index}");
        if !occupied.iter().any(|entry| entry == &candidate) {
            return Ok(candidate);
        }
        index += 1;
    }
}

/// Derive the deterministic adapter identity GUID (canonical
/// 8-4-4-4-12 lowercase spelling, no braces) from the device name.
///
/// Preimage: `GUID_PREIMAGE_PREFIX` + name, hashed with BLAKE3 (an
/// existing locked graph node — see the module docs for the reference
/// MD5 divergence). The first 16 digest bytes map onto the Windows
/// GUID binary layout (little-endian `Data1`/`Data2`/`Data3`, verbatim
/// `Data4`) — mirroring the boundary type — and are rendered in the
/// canonical printed form (the integer groups carry their printed
/// value; `Data4` stays verbatim).
///
/// Determinism: the same name always yields the same GUID (single-host
/// identity derivation — NLA regeneration stability).
pub fn derive_guid(name: &str) -> String {
    let mut preimage = Vec::with_capacity(GUID_PREIMAGE_PREFIX.len() + name.len());
    preimage.extend_from_slice(GUID_PREIMAGE_PREFIX.as_bytes());
    preimage.extend_from_slice(name.as_bytes());
    let digest = blake3::hash(&preimage);
    let bytes = digest.as_bytes();
    let data1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let data2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let data3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    let data4 = [
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ];
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        data4[0], data4[1], data4[2], data4[3], data4[4], data4[5], data4[6], data4[7]
    )
}

/// Validate a ring capacity against the pinned Wintun contract: a
/// power of two in [`MIN_RING_CAPACITY`], [`MAX_RING_CAPACITY`]
/// (mirrored constants — the boundary re-validates at the FFI edge).
pub fn validate_ring_capacity(capacity: usize) -> Result<(), TunError> {
    if !(MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&capacity) || !capacity.is_power_of_two() {
        return Err(TunError::InvalidRingCapacity(capacity));
    }
    Ok(())
}

/// Validate an explicit `tun.mtu` value against the device domain
/// ([`MIN_TUN_MTU`], [`MAX_TUN_MTU`]).
pub fn validate_mtu(mtu: u32) -> Result<(), TunError> {
    if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
        return Err(TunError::InvalidField {
            field: "tun.mtu",
            reason: format!("must be within {MIN_TUN_MTU}..={MAX_TUN_MTU}"),
        });
    }
    Ok(())
}

/// Validate a frame length against the device MTU (C.7b: MTU
/// application at the device layer, fail-closed). Oversized frames are
/// refused here; fragmentation belongs to the stack.
pub fn validate_frame_size(size: usize, mtu: u32) -> Result<(), TunError> {
    if size > mtu as usize {
        return Err(TunError::FrameTooLarge { size, mtu });
    }
    Ok(())
}

/// Run one operation through the shared retry policy grammar (the
/// C.7b device-start policy and the C.7d4c interface-configuration
/// policy ride the same loop — FACT D6-6: identical attempt/delay
/// shape, different exhaustion diagnostics).
///
/// `scheduler` injects the wait between attempts (tests count delays;
/// the production callers inject a real sleep). `op` receives the
/// 1-based attempt number. `exhausted` builds the typed error from the
/// attempt count and the last attempt's message; a zero `attempts`
/// value fails closed (a misconfigured policy never runs silently).
pub(crate) fn with_retry_policy<T, E>(
    attempts: usize,
    delay: Duration,
    scheduler: &mut impl FnMut(Duration),
    op: &mut impl FnMut(usize) -> Result<T, E>,
    exhausted: impl FnOnce(usize, String) -> TunError,
) -> Result<T, TunError>
where
    E: std::fmt::Display,
{
    if attempts == 0 {
        return Err(exhausted(
            0,
            "retry policy configured with zero attempts".to_owned(),
        ));
    }
    let mut last_reason = String::new();
    for attempt in 1..=attempts {
        match op(attempt) {
            Ok(value) => return Ok(value),
            Err(err) => {
                last_reason = err.to_string();
                if attempt < attempts {
                    scheduler(delay);
                }
            }
        }
    }
    Err(exhausted(attempts, last_reason))
}

/// Run one device-start attempt through the retry policy (C.7b: up to
/// `DEVICE_START_RETRY_ATTEMPTS` attempts spaced `DEVICE_START_RETRY_
/// DELAY`).
///
/// `scheduler` injects the wait between attempts (tests count delays;
/// the backend injects a real sleep). `op` receives the 1-based
/// attempt number. Exhaustion returns [`TunError::RetryExhausted`]
/// carrying the attempt count and the last attempt's message; a zero
/// `attempts` value fails closed (a misconfigured policy never starts
/// a device silently).
pub fn with_device_start_retry<T, E>(
    attempts: usize,
    delay: Duration,
    scheduler: &mut impl FnMut(Duration),
    op: &mut impl FnMut(usize) -> Result<T, E>,
) -> Result<T, TunError>
where
    E: std::fmt::Display,
{
    with_retry_policy(attempts, delay, scheduler, op, |attempts, last_reason| {
        TunError::RetryExhausted {
            attempts,
            last_reason,
        }
    })
}

/// Acquire a device adapter through the reuse contract (C.7b): try
/// reuse-open first (an existing adapter with this name carries the
/// intent), fall back to create. Both failures combine into
/// [`TunError::DeviceOpenCreateFailed`] (both messages carried as
/// diagnostics — neither echoes input content beyond the boundary's
/// fixed strings / Win32 codes, D-35).
///
/// NOTE: any open failure triggers the create fallback (the boundary
/// errors carry no richer discriminator than their message; the
/// reference fallback is name-based and the create path is
/// idempotent-by-name under the driver's own rules).
pub fn open_or_create_adapter<T, E>(
    name: &str,
    open: impl FnOnce(&str) -> Result<T, E>,
    create: impl FnOnce(&str) -> Result<T, E>,
) -> Result<(T, AdapterSource), TunError>
where
    E: std::fmt::Display,
{
    match open(name) {
        Ok(adapter) => Ok((adapter, AdapterSource::Reused)),
        Err(open_err) => match create(name) {
            Ok(adapter) => Ok((adapter, AdapterSource::Created)),
            Err(create_err) => Err(TunError::DeviceOpenCreateFailed {
                open: open_err.to_string(),
                create: create_err.to_string(),
            }),
        },
    }
}

/// Safe device abstraction (C.7b): the domain contract every backend
/// (and the test double) fulfils.
///
/// Frame semantics (reference parity):
/// - [`TunDevice::read_frame`] copies the ring slot and releases it
///   immediately — an owned frame, no borrow escapes the boundary;
///   `None` means the receive ring held no frame right now (the
///   forwarder decides how to wait/retry).
/// - [`TunDevice::write_frame`] applies the MTU bound (fail-closed)
///   and maps a full send ring to a dropped-with-diagnostic outcome —
///   never an error (reference product behaviour).
/// - Operations on a closed device refuse fail-closed.
pub trait TunDevice {
    /// Resolved device name (post-AVTO when the request was empty).
    fn name(&self) -> &str;

    /// Device MTU applied at the frame boundary.
    fn mtu(&self) -> u32;

    /// Read one layer-3 frame; `None` = ring empty right now.
    fn read_frame(&mut self) -> Result<Option<Vec<u8>>, TunError>;

    /// Write one layer-3 frame (MTU-bound, ring-full drop semantics).
    fn write_frame(&mut self, frame: &[u8]) -> Result<FrameWrite, TunError>;

    /// Close the device (idempotent; ends the session exactly once).
    fn close(&mut self) -> Result<(), TunError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn occupied(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn explicit_name_is_validated_and_used_verbatim() {
        // Occupancy never rewrites an explicit name (reuse intent).
        assert_eq!(
            resolve_device_name("MyTun", &occupied(&["MyTun", "aeris0"])).unwrap(),
            "MyTun"
        );
        assert_eq!(
            resolve_device_name("aeris0", &occupied(&[])).unwrap(),
            "aeris0"
        );
        // NUL fails closed; long names pass (no pre-cap — reference parity).
        assert!(matches!(
            resolve_device_name("a\0b", &occupied(&[])),
            Err(TunError::InvalidField {
                field: "tun.device",
                ..
            })
        ));
        let long = "x".repeat(512);
        assert_eq!(resolve_device_name(&long, &occupied(&[])).unwrap(), long);
        // Direct validation of an empty spelling refuses (AVTO is a
        // caller-level decision, not a name property).
        assert!(matches!(
            validate_device_name(""),
            Err(TunError::InvalidField {
                field: "tun.device",
                ..
            })
        ));
        assert!(validate_device_name("aeris0").is_ok());
        assert!(validate_device_name("a\0b").is_err());
    }

    #[test]
    fn avto_scans_first_free_index_deterministically() {
        // Empty request with nothing occupied: base + 0.
        assert_eq!(resolve_device_name("", &occupied(&[])).unwrap(), "aeris0");
        // Gaps do not reuse: only the FIRST free index matters, but the
        // scan is strictly ascending from 0.
        assert_eq!(
            resolve_device_name("", &occupied(&["aeris0"])).unwrap(),
            "aeris1"
        );
        assert_eq!(
            resolve_device_name("", &occupied(&["aeris1"])).unwrap(),
            "aeris0"
        );
        assert_eq!(
            resolve_device_name("", &occupied(&["aeris0", "aeris1", "aeris5"])).unwrap(),
            "aeris2"
        );
        // Non-AVTO names in the occupied list do not block the scan.
        assert_eq!(
            resolve_device_name("", &occupied(&["Ethernet", "aeris0"])).unwrap(),
            "aeris1"
        );
        // A fully occupied prefix scan terminates past the list.
        let many: Vec<String> = (0..10).map(|i| format!("aeris{i}")).collect();
        assert_eq!(resolve_device_name("", &many).unwrap(), "aeris10");
    }

    #[test]
    fn guid_derivation_is_deterministic_canonical_and_injective() {
        let guid = derive_guid("aeris0");
        // Stability: same name -> same GUID (identity derivation).
        assert_eq!(guid, derive_guid("aeris0"));
        // Canonical 8-4-4-4-12 lowercase hex spelling, no braces.
        let parts: Vec<&str> = guid.split('-').collect();
        assert_eq!(parts.len(), 5);
        for (part, expected) in parts.iter().zip([8usize, 4, 4, 4, 12]) {
            assert_eq!(part.len(), expected, "{guid}");
            assert!(
                part.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "{guid}"
            );
        }
        // Distinct names derive distinct GUIDs (collision probability
        // negligible; the matrix proves injectivity on the test set).
        let names = [
            "aeris0",
            "aeris1",
            "aeris2",
            "MyTun",
            "",
            "aeris-tun:aeris0",
        ];
        let guids: Vec<String> = names.iter().map(|n| derive_guid(n)).collect();
        for (i, a) in guids.iter().enumerate() {
            for (j, b) in guids.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "names {:?} vs {:?}", names[i], names[j]);
                }
            }
        }
        // Product preimage scoping: a name that already looks like a
        // full preimage does not collide with its own prefix spelling.
        assert_ne!(derive_guid("aeris-tun:aeris0"), derive_guid("aeris0"));
    }

    #[test]
    fn ring_capacity_policy_matrix() {
        // Documented default: 8 MiB.
        assert_eq!(DEFAULT_RING_CAPACITY, 0x80_0000);
        // Powers of two inside the pinned range pass.
        for capacity in [
            MIN_RING_CAPACITY,
            0x4_0000,
            0x10_0000,
            DEFAULT_RING_CAPACITY,
            MAX_RING_CAPACITY,
        ] {
            assert!(validate_ring_capacity(capacity).is_ok(), "{capacity:#x}");
        }
        // Non-powers, below-min, above-max, zero fail closed.
        for capacity in [0, 1, 0x1_FFFF, 0x2_0001, MAX_RING_CAPACITY + 1, usize::MAX] {
            assert!(
                matches!(validate_ring_capacity(capacity), Err(TunError::InvalidRingCapacity(v)) if v == capacity),
                "{capacity:#x}"
            );
        }
    }

    #[test]
    fn mtu_domain_matrix() {
        // Boundaries and the default pass.
        for mtu in [MIN_TUN_MTU, 1500, 9000, MAX_TUN_MTU] {
            assert!(validate_mtu(mtu).is_ok(), "{mtu}");
        }
        // Below-min (including zero) and above-max fail closed with the
        // config field path.
        for mtu in [0, 67, MAX_TUN_MTU + 1, u32::MAX] {
            assert!(
                matches!(
                    validate_mtu(mtu),
                    Err(TunError::InvalidField {
                        field: "tun.mtu",
                        ..
                    })
                ),
                "{mtu}"
            );
        }
        assert_eq!(DEFAULT_TUN_MTU, 1500);
    }

    #[test]
    fn frame_size_validation_applies_mtu_bound() {
        assert!(validate_frame_size(0, 1500).is_ok());
        assert!(validate_frame_size(1500, 1500).is_ok());
        assert!(matches!(
            validate_frame_size(1501, 1500),
            Err(TunError::FrameTooLarge {
                size: 1501,
                mtu: 1500
            })
        ));
        // The bound is the device MTU itself (not MTU minus headers —
        // the Wintun ring carries whole layer-3 frames).
        assert!(validate_frame_size(68, 68).is_ok());
    }

    #[test]
    fn retry_succeeds_on_nth_attempt_with_exact_delays() {
        let mut delays = Vec::new();
        let mut calls = 0usize;
        let result = with_device_start_retry(
            15,
            DEVICE_START_RETRY_DELAY,
            &mut |delay| delays.push(delay),
            &mut |attempt| {
                calls = attempt;
                if attempt < 4 {
                    Err(format!("attempt {attempt} failed"))
                } else {
                    Ok(attempt)
                }
            },
        );
        assert_eq!(result.unwrap(), 4);
        assert_eq!(calls, 4);
        // Exactly attempts-1 waits, each the policy delay.
        assert_eq!(delays, vec![DEVICE_START_RETRY_DELAY; 3]);
    }

    #[test]
    fn retry_exhaustion_reports_policy_and_last_reason() {
        let mut delays = Vec::new();
        let result = with_device_start_retry::<u32, String>(
            DEVICE_START_RETRY_ATTEMPTS,
            DEVICE_START_RETRY_DELAY,
            &mut |delay| delays.push(delay),
            &mut |attempt| Err(format!("attempt {attempt} failed")),
        );
        assert!(matches!(
            result,
            Err(TunError::RetryExhausted {
                attempts: 15,
                ref last_reason
            }) if last_reason == "attempt 15 failed"
        ));
        // Waits only BETWEEN attempts: 14 delays for 15 attempts.
        assert_eq!(delays.len(), 14);
        assert!(delays.iter().all(|d| *d == DEVICE_START_RETRY_DELAY));
    }

    #[test]
    fn retry_zero_attempts_fails_closed_without_waiting() {
        let mut delays = Vec::new();
        let mut called = false;
        let result = with_device_start_retry::<u32, String>(
            0,
            DEVICE_START_RETRY_DELAY,
            &mut |delay| delays.push(delay),
            &mut |_| {
                called = true;
                Ok(1)
            },
        );
        assert!(matches!(
            result,
            Err(TunError::RetryExhausted {
                attempts: 0,
                ref last_reason
            }) if last_reason == "retry policy configured with zero attempts"
        ));
        assert!(!called, "zero-attempt policy must never run an attempt");
        assert!(delays.is_empty());
    }

    #[test]
    fn open_or_create_prefers_reuse_then_falls_back() {
        // Open succeeds: create never runs.
        let mut create_calls = 0;
        let (adapter, source) = open_or_create_adapter(
            "aeris0",
            |name| Ok::<_, String>(format!("opened:{name}")),
            |name| {
                create_calls += 1;
                Ok(format!("created:{name}"))
            },
        )
        .unwrap();
        assert_eq!(adapter, "opened:aeris0");
        assert_eq!(source, AdapterSource::Reused);
        assert_eq!(create_calls, 0);

        // Open fails, create succeeds: fallback reports Created.
        let (adapter, source) = open_or_create_adapter(
            "aeris1",
            |name| Err::<String, _>(format!("no adapter {name}")),
            |name| Ok(format!("created:{name}")),
        )
        .unwrap();
        assert_eq!(adapter, "created:aeris1");
        assert_eq!(source, AdapterSource::Created);

        // Both fail: combined typed error carries both messages.
        let err = open_or_create_adapter::<u32, String>(
            "aeris2",
            |_| Err("open denied".to_owned()),
            |_| Err("create denied".to_owned()),
        )
        .unwrap_err();
        assert_eq!(
            err,
            TunError::DeviceOpenCreateFailed {
                open: "open denied".to_owned(),
                create: "create denied".to_owned(),
            }
        );
    }

    #[test]
    fn device_start_request_defaults_are_explicit() {
        // The request shape itself carries no hidden defaults: None
        // ring capacity is resolved by the backend to the documented
        // default (tested through the backend policy constants).
        let request = DeviceStartRequest {
            device: String::new(),
            occupied_names: Vec::new(),
            ring_capacity: None,
        };
        assert_eq!(request.ring_capacity, None);
        assert_eq!(
            resolve_device_name(&request.device, &request.occupied_names).unwrap(),
            "aeris0"
        );
    }
}
