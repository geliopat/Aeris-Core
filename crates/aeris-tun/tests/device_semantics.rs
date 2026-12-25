//! Integration semantics of the C.7b device layer — the full device
//! contract exercised through the public API and the test double
//! (no driver, no admin rights required; D-54).
//!
//! Scenarios: AVTO naming over an injected occupied snapshot,
//! deterministic identity derivation, the retry-driven start policy
//! composed with the reuse-open → create fallback, session rules and
//! frame policy end to end.

use std::time::Duration;

use aeris_tun::{
    AdapterSource, DEVICE_START_RETRY_ATTEMPTS, DEVICE_START_RETRY_DELAY, DeviceStartRequest,
    FakeTunDevice, FrameWrite, TunDevice, TunError, derive_guid, open_or_create_adapter,
    resolve_device_name, with_device_start_retry,
};

/// Full device cycle over the double: resolve → derive → session →
/// frames → close, with the injected occupied snapshot.
#[test]
fn full_device_cycle_without_driver() {
    // 1. Naming: the requested empty device resolves through AVTO
    //    against the injected occupied snapshot.
    let occupied: Vec<String> = ["aeris0", "aeris1", "Ethernet"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let request = DeviceStartRequest {
        device: String::new(),
        occupied_names: occupied,
        ring_capacity: Some(0x10_0000),
    };
    let name = resolve_device_name(&request.device, &request.occupied_names).unwrap();
    assert_eq!(name, "aeris2");

    // 2. Identity: deterministic GUID derivation from the resolved
    //    name (stable across calls — single-host identity).
    let guid = derive_guid(&name);
    assert_eq!(guid, derive_guid(&name));
    assert_eq!(guid.len(), 36); // 8-4-4-4-12 + 4 dashes.

    // 3. Session: one adapter — one session.
    let mut device = FakeTunDevice::new(name, 1500);
    device.start_session().unwrap();
    assert!(matches!(
        device.start_session(),
        Err(TunError::SessionAlreadyActive)
    ));

    // 4. Frames: receive queue drains FIFO; empty ring reads None;
    //    send log records writes in order.
    device.push_rx_frame(vec![0x45, 0x00, 0x01, 0x02]);
    device.push_rx_frame(vec![0x60]);
    assert_eq!(device.read_frame().unwrap().unwrap().len(), 4);
    assert_eq!(device.read_frame().unwrap().unwrap(), vec![0x60]);
    assert_eq!(device.read_frame().unwrap(), None);
    assert_eq!(device.write_frame(b"out").unwrap(), FrameWrite::Written);

    // 5. Ring full: drop with diagnostic counter, never an error.
    device.set_ring_full(true);
    assert_eq!(
        device.write_frame(b"drop-me").unwrap(),
        FrameWrite::DroppedRingFull
    );
    assert_eq!(device.dropped_frames(), 1);

    // 6. Close: idempotent; post-close operations refuse fail-closed.
    device.close().unwrap();
    device.close().unwrap();
    assert!(matches!(device.read_frame(), Err(TunError::DeviceClosed)));
    assert!(matches!(
        device.write_frame(b"x"),
        Err(TunError::DeviceClosed)
    ));
}

/// Retry-driven start composed with the reuse-open → create fallback:
/// a flaky backend that fails twice and then reuses succeeds, with the
/// exact policy waits recorded.
#[test]
fn retry_composed_with_open_create_fallback() {
    let mut delays: Vec<Duration> = Vec::new();
    let mut attempt_open_failures = 0usize;

    let (adapter, source) = with_device_start_retry(
        DEVICE_START_RETRY_ATTEMPTS,
        DEVICE_START_RETRY_DELAY,
        &mut |delay| delays.push(delay),
        &mut |_| {
            attempt_open_failures += 1;
            if attempt_open_failures <= 2 {
                // Whole attempt fails: both paths refuse.
                open_or_create_adapter(
                    "aeris0",
                    |_| Err::<u32, _>("open: file not found".to_owned()),
                    |_| Err("create: access denied".to_owned()),
                )
            } else {
                // Third attempt: the reuse-open succeeds.
                open_or_create_adapter(
                    "aeris0",
                    |_| Ok::<u32, String>(42),
                    |_| panic!("create must not run once open succeeded"),
                )
            }
        },
    )
    .unwrap();

    assert_eq!(adapter, 42);
    assert_eq!(source, AdapterSource::Reused);
    assert_eq!(attempt_open_failures, 3);
    // Two failed attempts -> exactly two waits, each the policy delay.
    assert_eq!(delays, vec![DEVICE_START_RETRY_DELAY; 2]);
}

/// Exhausted policy through the composed strategy: typed RetryExhausted
/// carrying the policy count and the last attempt's combined message.
#[test]
fn retry_exhaustion_through_composed_strategy() {
    let mut delays: Vec<Duration> = Vec::new();
    let err = with_device_start_retry(
        DEVICE_START_RETRY_ATTEMPTS,
        DEVICE_START_RETRY_DELAY,
        &mut |delay| delays.push(delay),
        &mut |_| {
            open_or_create_adapter(
                "aeris0",
                |_| Err::<u32, _>("open failed".to_owned()),
                |_| Err("create failed".to_owned()),
            )
        },
    )
    .unwrap_err();

    assert!(
        matches!(&err, TunError::RetryExhausted { attempts, .. } if *attempts == DEVICE_START_RETRY_ATTEMPTS),
        "{err:?}"
    );
    // The combined open/create diagnostics survive into the last
    // attempt's reason (D-35: no input content echoed).
    match err {
        TunError::RetryExhausted { last_reason, .. } => {
            assert!(last_reason.contains("open failed"), "{last_reason}");
            assert!(last_reason.contains("create failed"), "{last_reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    // Waits only between attempts: 14 delays for 15 attempts.
    assert_eq!(delays.len(), DEVICE_START_RETRY_ATTEMPTS - 1);
}

/// Explicit device names carry the reuse intent: occupancy never
/// rewrites them (the open→create strategy decides at runtime).
#[test]
fn explicit_name_bypasses_avto_scan() {
    let occupied: Vec<String> = vec!["MyTun".to_owned()];
    assert_eq!(resolve_device_name("MyTun", &occupied).unwrap(), "MyTun");
    // An explicit NUL name fails closed even when occupancy is empty.
    assert!(matches!(
        resolve_device_name("a\0b", &[]),
        Err(TunError::InvalidField {
            field: "tun.device",
            ..
        })
    ));
}
