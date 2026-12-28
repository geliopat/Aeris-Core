//! Slice 10b integration fixtures: synthetic list directories that
//! mirror the Flowseal wiring shape (`general.bat` @ `25e5ea9`:
//! distribution lists + `*-user.txt` companions + excludes + ipset)
//! WITHOUT copying upstream artifacts (DEPENDENCY-POLICY per-artifact
//! review: upstream lists are distribution data, not repo fixtures —
//! the fixtures here are synthetic, same FORMAT, own content).
//!
//! Parity targets exercised end-to-end through the public API:
//! - registration with provenance origins (distribution/user/auto);
//! - exclusions-first checking (`HostlistCheck_`/`IpsetCheck_`);
//! - the old-compat empty-include pass and the `*-user.txt` empty
//!   file hazard it creates (Flowseal seeds user files with
//!   harmless content — documented, slice 10c/12 seeding);
//! - global realpath dedup + per-collection duplicate rejection;
//! - mod-signature reload with atomic content swap;
//! - gzip lists via flate2 (owner decision 27.12);
//! - auto-hostlist fail counters with expiry (pure model, 10e wires
//!   the packet path).

use std::fs;
use std::net::IpAddr;
use std::path::Path;

use aeris_dpi::auto::{FailNote, HostFailPool};
use aeris_dpi::error::DpiError;
use aeris_dpi::sources::{
    self, ListKind, ListRegistry, Origin, add_to_collection, hostlist_check, ipset_check,
};

fn fixture_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("aeris-dpi-10b-it-{tag}-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("fixture dir");
    dir
}

fn write(path: &Path, content: &str) {
    fs::write(path, content).expect("write fixture");
}

/// Flowseal-shaped wiring: distribution + user companions + excludes.
#[test]
fn flowseal_shape_wiring() {
    let dir = fixture_dir("wiring");
    // distribution lists (synthetic content, Flowseal FORMAT)
    write(
        &dir.join("list-general.txt"),
        "# public DNS, strict entries\n^dns.google\n^dns.quad9.net\npublic.example\n",
    );
    write(
        &dir.join("list-google.txt"),
        "video.example\nstream.example\n",
    );
    write(
        &dir.join("list-exclude.txt"),
        "internal.example\npartner.example\n",
    );
    write(
        &dir.join("ipset-exclude.txt"),
        "10.0.0.0/8\n192.168.0.0/16\n127.0.0.0/8\n",
    );
    write(
        &dir.join("ipset-all.txt"),
        "203.0.113.0/24\n198.51.100.0/24\n",
    );
    // user companions (the `*-user.txt` pattern)
    write(&dir.join("list-general-user.txt"), "mycompany.example\n");
    write(&dir.join("list-exclude-user.txt"), "legacy.example\n");
    write(&dir.join("ipset-exclude-user.txt"), "172.16.0.0/12\n");

    let mut reg = ListRegistry::new();
    let mut hl_include = vec![];
    let mut hl_exclude = vec![];
    let mut ips_include = vec![];
    let mut ips_exclude = vec![];

    // distribution registration
    add_to_collection(
        &mut hl_include,
        reg.register(
            ListKind::Hostlist,
            dir.join("list-general.txt").to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    add_to_collection(
        &mut hl_include,
        reg.register(
            ListKind::Hostlist,
            dir.join("list-google.txt").to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    // user companions registered alongside (parity general.bat wiring)
    add_to_collection(
        &mut hl_include,
        reg.register(
            ListKind::Hostlist,
            dir.join("list-general-user.txt").to_str().unwrap(),
            Origin::User,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    add_to_collection(
        &mut hl_exclude,
        reg.register(
            ListKind::Hostlist,
            dir.join("list-exclude.txt").to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    add_to_collection(
        &mut hl_exclude,
        reg.register(
            ListKind::Hostlist,
            dir.join("list-exclude-user.txt").to_str().unwrap(),
            Origin::User,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    add_to_collection(
        &mut ips_include,
        reg.register(
            ListKind::Ipset,
            dir.join("ipset-all.txt").to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    add_to_collection(
        &mut ips_exclude,
        reg.register(
            ListKind::Ipset,
            dir.join("ipset-exclude.txt").to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    add_to_collection(
        &mut ips_exclude,
        reg.register(
            ListKind::Ipset,
            dir.join("ipset-exclude-user.txt").to_str().unwrap(),
            Origin::User,
            false,
        )
        .unwrap(),
    )
    .unwrap();

    // -- hostlist checks --
    // strict entry matches the full host only
    assert!(hostlist_check(&hl_include, &hl_exclude, "dns.google", false).matched);
    assert!(!hostlist_check(&hl_include, &hl_exclude, "x.dns.google", false).matched);
    // plain entries suffix-match
    assert!(hostlist_check(&hl_include, &hl_exclude, "www.video.example", false).matched);
    // user companion entry participates
    assert!(hostlist_check(&hl_include, &hl_exclude, "portal.mycompany.example", false).matched);
    // excludes win over include matches (exclusions first)
    let res = hostlist_check(&hl_include, &hl_exclude, "deep.internal.example", false);
    assert!(!res.matched);
    assert!(res.excluded);
    // unmatched host
    assert!(!hostlist_check(&hl_include, &hl_exclude, "random.net", false).matched);

    // -- ipset checks --
    assert!(ipset_check(
        &ips_include,
        &ips_exclude,
        IpAddr::V4("198.51.100.7".parse().unwrap())
    ));
    // exclude-first beats the include match (192.168/16 excluded)
    assert!(!ipset_check(
        &ips_include,
        &ips_exclude,
        IpAddr::V4("192.168.1.1".parse().unwrap())
    ));
    // user ipset exclude participates
    assert!(!ipset_check(
        &ips_include,
        &ips_exclude,
        IpAddr::V4("172.16.9.9".parse().unwrap())
    ));
    // outside both lists
    assert!(!ipset_check(
        &ips_include,
        &ips_exclude,
        IpAddr::V4("8.8.8.8".parse().unwrap())
    ));

    fs::remove_dir_all(&dir).ok();
}

/// The empty-user-file hazard: an EMPTY `list-general-user.txt`
/// makes the whole include set... still fine when OTHER includes are
/// present, but an empty file alone (only registration) passes the
/// old-compat check — why Flowseal seeds user files with harmless
/// content (service.bat :load_user_lists).
#[test]
fn empty_user_file_old_compat_pass() {
    let dir = fixture_dir("empty-user");
    let user_path = dir.join("list-general-user.txt");
    write(&user_path, ""); // empty seed (the hazard case)
    let mut reg = ListRegistry::new();
    let mut include = vec![];
    add_to_collection(
        &mut include,
        reg.register(
            ListKind::Hostlist,
            user_path.to_str().unwrap(),
            Origin::User,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    // parity: non-empty COLLECTION (one empty file registered) with
    // an empty pool -> no match for realistic hosts
    let res = hostlist_check(&include, &[], "anything.com", false);
    assert!(!res.matched);
    // but an EMPTY collection passes everything (old compat):
    let res = hostlist_check(&[], &[], "anything.com", false);
    assert!(res.matched);
    fs::remove_dir_all(&dir).ok();
}

/// Gzip distribution list end-to-end (owner decision 27.12).
#[test]
fn gzip_distribution_list_end_to_end() {
    let dir = fixture_dir("gzip-it");
    let path = dir.join("ipset-all.gz");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(
        &mut encoder,
        b"203.0.113.0/24\n# comment\n198.51.100.0/24\n",
    )
    .unwrap();
    fs::write(&path, encoder.finish().unwrap()).unwrap();

    let mut reg = ListRegistry::new();
    let mut include = vec![];
    add_to_collection(
        &mut include,
        reg.register(
            ListKind::Ipset,
            path.to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(ipset_check(
        &include,
        &[],
        IpAddr::V4("198.51.100.1".parse().unwrap())
    ));
    assert!(!ipset_check(
        &include,
        &[],
        IpAddr::V4("8.8.8.8".parse().unwrap())
    ));
    fs::remove_dir_all(&dir).ok();
}

/// Reload across a list update (the separately-updatable distribution
/// part): new content takes effect through the same registrations.
#[test]
fn list_update_takes_effect() {
    let dir = fixture_dir("update");
    let path = dir.join("list-general.txt");
    write(&path, "old.example\n");
    let mut reg = ListRegistry::new();
    let mut include = vec![];
    let list = reg
        .register(
            ListKind::Hostlist,
            path.to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap();
    add_to_collection(&mut include, list).unwrap();
    assert!(hostlist_check(&include, &[], "old.example", false).matched);
    // "upstream update": new content + new size (signature change)
    write(&path, "old.example\nnew.example\n");
    assert!(reg.reload_all().unwrap().changed);
    assert!(hostlist_check(&include, &[], "new.example", false).matched);
    // provenance stays attached to the registration
    assert_eq!(include[0].origin, Origin::Distribution);
    fs::remove_dir_all(&dir).ok();
}

/// Auto-hostlist lifecycle: fail counters trigger at the threshold,
/// expiry purges stale counters, success resets (parity model).
#[test]
fn auto_hostlist_lifecycle() {
    let mut pool = HostFailPool::new();
    let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000);
    // parity defaults: threshold 3, fail_time 60
    assert_eq!(
        pool.note_fail("bad.example", now, 60, 3),
        FailNote::Counted { counter: 1 }
    );
    assert_eq!(
        pool.note_fail("bad.example", now, 60, 3),
        FailNote::Counted { counter: 2 }
    );
    assert_eq!(
        pool.note_fail("bad.example", now, 60, 3),
        FailNote::ThresholdReached { counter: 3 }
    );
    // after the trigger the caller re-checks the lists (anti-
    // duplicate) and appends if still unmatched — the append format
    // is covered by sources::append_auto_host (unit)
    // a second fail sequence starts fresh (counter removed)
    assert_eq!(pool.counter_of("bad.example"), None);
    // expiry: a counter idle past fail_time is purged
    pool.note_fail("stale.example", now, 60, 5);
    pool.purge_expired(now + std::time::Duration::from_secs(60));
    assert_eq!(pool.counter_of("stale.example"), None);
    // success resets immediately
    pool.note_fail("healthy.example", now, 60, 5);
    assert!(pool.reset("healthy.example"));
}

/// Registration errors surface typed (accessibility, duplicates).
#[test]
fn registration_errors_typed() {
    let mut reg = ListRegistry::new();
    let err = reg.register(
        ListKind::Hostlist,
        "no-such-list-aeris-10b-it.txt",
        Origin::Distribution,
        false,
    );
    assert!(matches!(err, Err(DpiError::ListFileInaccessible(_))));

    // same file twice in one collection
    let dir = fixture_dir("dup-it");
    let path = dir.join("l.txt");
    write(&path, "a.example\n");
    let a = reg
        .register(
            ListKind::Hostlist,
            path.to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap();
    let b = reg
        .register(
            ListKind::Hostlist,
            path.to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap();
    let mut collection = vec![];
    add_to_collection(&mut collection, a).unwrap();
    let err = add_to_collection(&mut collection, b).unwrap_err();
    assert!(matches!(err, DpiError::ListFileDuplicate { .. }));
    // the duplicate error path leaves the collection untouched
    assert_eq!(collection.len(), 1);
    fs::remove_dir_all(&dir).ok();
}

/// Reversed-address parity for ipset checks (the reference checks
/// original AND reversed addresses in every collection walk).
#[test]
fn ipset_reversed_address_parity() {
    let dir = fixture_dir("reversed");
    let path = dir.join("ips.txt");
    write(&path, "10.0.0.0/8\n");
    let mut reg = ListRegistry::new();
    let list = reg
        .register(
            ListKind::Ipset,
            path.to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap();
    let mut include = vec![];
    add_to_collection(&mut include, list).unwrap();
    // original slot matches
    assert!(sources::ipset_check_dual(
        &include,
        &[],
        IpAddr::V4("10.1.1.1".parse().unwrap()),
        IpAddr::V4("192.168.1.1".parse().unwrap()),
    ));
    // reversed slot matches (parity IpsetCheck_ reversed walk)
    assert!(sources::ipset_check_dual(
        &include,
        &[],
        IpAddr::V4("192.168.1.1".parse().unwrap()),
        IpAddr::V4("10.2.2.2".parse().unwrap()),
    ));
    // neither matches
    assert!(!sources::ipset_check_dual(
        &include,
        &[],
        IpAddr::V4("172.16.0.1".parse().unwrap()),
        IpAddr::V4("192.168.1.1".parse().unwrap()),
    ));
    fs::remove_dir_all(&dir).ok();
}
