//! End-to-end integration: the `--wf-*` option grammar parsed into the
//! typed capture model, then the WinDivert filter string built from it
//! (slice 10d, `windivert_filter`). Ties the 10a parser surface to the
//! 10d builder through the public entry points only.
//!
//! Token shapes mirror the pinned Flowseal `general.bat` capture
//! options (pre-expanded, quote-stripped — the same discipline as
//! `flowseal_fixtures.rs`); the assertions check structural parity
//! properties, not byte-identity with a winws2 run (the reference
//! binary is not a substitute target — CONTRACT).

use aeris_dpi::windivert_filter::{
    DIVERT_HTTP_REDIRECT, DIVERT_NO_LOCALNETS_DST, DIVERT_PROLOG, DedupKey, build_filter, hash_jen,
};
use aeris_dpi::{DpiError, parse_strategy_set};

/// A realistic capture option set (Flowseal `general.bat` line 18
/// shape: tcp-out + udp-out web/game ports, plus the ws-disorder
/// `--wf-tcp-empty` knob).
fn capture_tokens() -> Vec<String> {
    vec![
        "--wf-tcp-out=80,443,2053,2083".to_owned(),
        "--wf-udp-out=443,19294-19344".to_owned(),
        "--wf-tcp-empty=1".to_owned(),
    ]
}

#[test]
fn parse_then_build_full_filter() {
    let set = parse_strategy_set(&capture_tokens()).expect("parse");
    let eng = &set.engine;
    let filter = build_filter(&eng.capture, eng.server, eng.intercept).expect("build");

    // prolog + loopback gate (both default true)
    assert!(filter.starts_with(DIVERT_PROLOG));
    assert!(filter.contains("\nand !loopback"));
    // --wf-tcp-empty=1 suppresses the TCP-not-empty term (bHaveTCP is
    // true because tcp_dst_out is non-empty, but tcp_empty kills it)
    assert!(!filter.contains("(!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0)"));
    // the HTTP-redirect term is present (bHaveTCP true)
    assert!(filter.contains(DIVERT_HTTP_REDIRECT));
    // the outbound tcp-out terms carry the DstPort expansion
    assert!(filter.contains("tcp.DstPort == 443"));
    assert!(filter.contains("tcp.DstPort == 80"));
    // the outbound udp-out term carries the DstPort expansion
    assert!(filter.contains("udp.DstPort == 443"));
    assert!(filter.contains("udp.DstPort >= 19294"));
    // LAN exclusion gate present (default true, both families)
    assert!(filter.contains(DIVERT_NO_LOCALNETS_DST));
    // the whole thing is inert-wrapped: opens the OR-block with "false"
    assert!(filter.contains("\nand\n(\n false"));
}

#[test]
fn intercept_zero_builds_false_without_parsing_filters() {
    // parity nfqws.c:3522 — intercept=0 yields the inert "false" filter
    // regardless of the (possibly empty) filter set.
    let mut tokens = capture_tokens();
    tokens.push("--intercept=0".to_owned());
    let set = parse_strategy_set(&tokens).expect("parse");
    let eng = &set.engine;
    assert!(!eng.intercept);
    assert_eq!(
        build_filter(&eng.capture, eng.server, eng.intercept).unwrap(),
        "false"
    );
}

#[test]
fn empty_filter_set_is_refused_end_to_end() {
    // no --wf-* port/icmp/ipp/raw options at all -> FilterEmpty
    // (parity nfqws.c:3483). A bare --intercept=1 set has no filter.
    let set = parse_strategy_set(&["--wf-priority=5".to_owned()]).expect("parse");
    let eng = &set.engine;
    let err = build_filter(&eng.capture, eng.server, eng.intercept).unwrap_err();
    assert!(matches!(err, DpiError::FilterEmpty), "got {err:?}");
}

#[test]
fn server_mode_changes_the_built_filter() {
    // server mode swaps the src/dst argument pairs feeding the formal
    // parameters (parity nfqws.c:3489-3498) — with a tcp-IN filter the
    // built string differs from normal mode.
    let tokens = vec!["--wf-tcp-in=443".to_owned()];
    let set = parse_strategy_set(&tokens).expect("parse");
    let eng = &set.engine;
    let normal = build_filter(&eng.capture, false, eng.intercept).unwrap();
    let server = build_filter(&eng.capture, true, eng.intercept).unwrap();
    assert_ne!(normal, server);
    // normal mode: tcp_src_in drives the inbound term with SrcPort
    assert!(normal.contains("inbound and ((tcp.SrcPort == 443))"));
    // server mode: the swapped pair feeds formal tcp_src_in from the
    // tcp-in DstPort string — the inbound term carries DstPort and the
    // opposite-direction term carries SrcPort.
    assert!(server.contains("inbound and ((tcp.DstPort == 443))"));
    assert!(
        server.contains("outbound and (tcp.Syn or tcp.Rst or tcp.Fin) and ((tcp.SrcPort == 443))")
    );
    // and the normal-mode strings are gone
    assert!(!server.contains("inbound and ((tcp.SrcPort == 443))"));
}

#[test]
fn dedup_key_stable_for_identical_tokens() {
    let set_a = parse_strategy_set(&capture_tokens()).expect("parse");
    let set_b = parse_strategy_set(&capture_tokens()).expect("parse");
    let ka = DedupKey::from_capture(&set_a.engine.capture).unwrap();
    let kb = DedupKey::from_capture(&set_b.engine.capture).unwrap();
    assert_eq!(ka, kb);
    assert_eq!(ka.final_hash(), kb.final_hash());
    // the final hash is the Jenks hash of the slot byte image
    let mut bytes = Vec::new();
    for slot in ka.slots() {
        bytes.extend_from_slice(&slot.to_le_bytes());
    }
    assert_eq!(ka.final_hash(), hash_jen(&bytes));
}

#[test]
fn dedup_key_distinguishes_port_changes() {
    let base = parse_strategy_set(&["--wf-tcp-out=443".to_owned()]).unwrap();
    let changed = parse_strategy_set(&["--wf-tcp-out=8443".to_owned()]).unwrap();
    let ka = DedupKey::from_capture(&base.engine.capture).unwrap();
    let kb = DedupKey::from_capture(&changed.engine.capture).unwrap();
    assert_ne!(ka, kb);
    assert_ne!(ka.final_hash(), kb.final_hash());
}
