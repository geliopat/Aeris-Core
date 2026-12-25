#![cfg(windows)]
//! Env-gated live gates for the C.7b device backend
//! (`WintunTunDevice`).
//!
//! Precedent: `aeris-wintun/tests/wintun_live_gates.rs` — the test
//! skips itself unless `AERIS_WINTUN_DLL` points at an official
//! wintun.dll (the pinned revision's prebuilt binary, UPSTREAM-
//! LICENSES). Without admin rights or without the driver installed,
//! device start MUST fail with an explicit typed error (never
//! panic/hang); with driver + admin the full start → frames → close
//! lifecycle runs.
//!
//! Run manually on a machine with the official binary:
//! `$env:AERIS_WINTUN_DLL = "C:\path\to\wintun.dll"; cargo test -p aeris-tun --test wintun_device_live_gates -- --nocapture`

use std::path::PathBuf;

use aeris_tun::{DeviceStartRequest, TunDevice, TunError, WintunTunDevice};
use aeris_wintun::WintunLibrary;

/// Load the library when the env gate is present; `None` skips the test.
fn library() -> Option<WintunLibrary> {
    let path = std::env::var_os("AERIS_WINTUN_DLL")?;
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINTUN_DLL points at a missing file: {}",
            path.display()
        );
        return None;
    }
    match WintunLibrary::load_from(&path) {
        Ok(library) => Some(library),
        Err(err) => {
            eprintln!("skip: wintun.dll load failed: {err}");
            None
        }
    }
}

/// The backend start path is typed and explicit with or without the
/// driver: without permissions the retry policy exhausts into
/// `RetryExhausted` (each attempt carrying the boundary diagnostics);
/// with driver + admin the device comes up and frames flow.
// J (P3-C C.7b): the whole path needs the official wintun.dll + admin
// rights — this gate self-skips otherwise.
#[test]
fn device_start_is_explicit_with_or_without_driver() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINTUN_DLL");
        return;
    };
    // Probe name carries the process id: no collision with other runs.
    let name = format!("AerisTunProbe{}", std::process::id());
    let request = DeviceStartRequest {
        device: name.clone(),
        occupied_names: Vec::new(),
        ring_capacity: Some(aeris_tun::DEFAULT_RING_CAPACITY),
    };
    match WintunTunDevice::start(&library, &request, 1500) {
        Ok(mut device) => {
            // Driver present AND permissions sufficient: exercise the
            // lifecycle (name/mtu view, empty-ring read, write drop
            // counter, close idempotence).
            assert_eq!(device.name(), name);
            assert_eq!(device.mtu(), 1500);
            assert_eq!(device.ring_capacity(), aeris_tun::DEFAULT_RING_CAPACITY);
            // Fresh adapter: no traffic — a short read must report the
            // explicit empty-ring state, never panic.
            match device.read_frame() {
                Ok(None) => println!("fresh device: empty receive ring as expected"),
                Ok(Some(packet)) => {
                    println!("unexpected receive frame of {} bytes", packet.len());
                }
                Err(err) => println!("read state: {err}"),
            }
            // A minimal loopback-sized frame writes without error (the
            // ring has space on a fresh session).
            let frame = vec![0x45u8; 20];
            let outcome = device
                .write_frame(&frame)
                .expect("fresh ring accepts a small frame");
            println!("write outcome: {outcome:?}");
            // Over-MTU frames refuse fail-closed at the device layer.
            assert!(matches!(
                device.write_frame(&[0u8; 1501]),
                Err(TunError::FrameTooLarge {
                    size: 1501,
                    mtu: 1500
                })
            ));
            // Close is idempotent; post-close operations refuse.
            device.close().unwrap();
            device.close().unwrap();
            assert!(matches!(device.read_frame(), Err(TunError::DeviceClosed)));
            println!("lifecycle completed: start → frames → close");
        }
        // Without admin rights / driver the retry policy exhausts into
        // the typed error; anything else is a contract violation.
        Err(TunError::RetryExhausted { attempts, .. }) => {
            println!("start exhausted after {attempts} attempts (no driver/permissions)");
        }
        Err(other) => panic!("unexpected device start error: {other}"),
    }
}

/// The domain validation runs BEFORE any driver call: out-of-domain
/// inputs refuse without touching the library (works even with the
/// gate present — the validation order is deterministic).
#[test]
fn start_validation_precedes_driver_activity() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINTUN_DLL");
        return;
    };
    // Out-of-domain ring capacity refuses before acquisition.
    let request = DeviceStartRequest {
        device: "AerisTunValidate".to_owned(),
        occupied_names: Vec::new(),
        ring_capacity: Some(0x1_0000), // below the pinned minimum
    };
    assert!(matches!(
        WintunTunDevice::start(&library, &request, 1500),
        Err(TunError::InvalidRingCapacity(0x1_0000))
    ));
    // Out-of-domain MTU refuses too (fail-closed double guard: the
    // config layer validates the same bound).
    let request = DeviceStartRequest {
        device: "AerisTunValidate".to_owned(),
        occupied_names: Vec::new(),
        ring_capacity: None,
    };
    assert!(matches!(
        WintunTunDevice::start(&library, &request, 0),
        Err(TunError::InvalidField {
            field: "tun.mtu",
            ..
        })
    ));
    println!("validation precedes driver activity");
}
