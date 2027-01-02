#![cfg(windows)]
//! Live proof harness: YouTube через DPI (этап 10 — владелец, 28.12:
//! «через запрет должен открываться ютуб», «но не все стратегии
//! работают»).
//!
//! The harness composes the REAL runtime over the official WinDivert
//! boundary with the Flowseal `general.bat` YouTube-path strategy
//! (pre-expanded tokens, the 10a grammar) and reports the probe
//! verdict BEFORE/AFTER the capture runs. The owner verifies the
//! browser during the hold window.
//!
//! Strategy surface (the owner instruction 28.12 — full parity with
//! zapret means FULL operability of every profile in it: «каждый
//! профиль в запрете должен работать, даже если на моем ISP не
//! работает»; deviations documented in the journal):
//! - the COMPLETE Flowseal profile set (general.bat order): wf-capture
//!   params + youtube_ws options + the lua-init trio + templates i/h +
//!   `DnsFeed` (ours — below) + `GooglevideoWS` (ws-disorder) +
//!   `Domain Quic` + `Discord Voice` + `Discord Media` + `Youtube` +
//!   `Domain TLS` + `IP Quic` + `IP TLS` + `GameFilter TCP/UDP`. The
//!   GameFilter pair rides the dummy port 12 (the game_filter-off
//!   default of service.bat) — registered + mechanism-ready, inert on
//!   the traffic until the filter is enabled (parity-faithful);
//! - the DNS-feed capture + profile are ADDED (the 10g-10 diagnosis:
//!   the hostname sources are ALL behind a successful prolog — the
//!   DNS feed (desync.c:2045) needs a profile matching the DNS
//!   response, while the hostlist profiles need a hostname from the
//!   ipcache: a chicken-and-egg the Flowseal configuration never
//!   resolves — it carries NO port-53 capture and NO UDP profile. The
//!   fix follows the manual's IP-cache recipe (manual.md «Кэш IP»:
//!   `--wf-udp-in=53` + `--ipcache-hostname`): the `DnsFeed` profile
//!   (empty hostlists → dp_match wins without a hostname, parity
//!   desync.c:302/316-318; no desync actions → the packet rides
//!   through unchanged, parity :981) feeds every DNS A/AAAA answer
//!   into the ipcache (parity feed_dns_response :1821-1896), so the
//!   hostlist profiles match once the client resolves the domain.
//!   Engine semantics stay at parity — the deviation is the
//!   configuration surface only. UDP/53 is disjoint from every
//!   Flowseal profile's port set, so its position is semantics-
//!   neutral (dp_find first-match — no shadowing);
//! - the `*-user.txt` exclude tokens are DROPPED (absent in the
//!   pinned repo — user-created files);
//! - the blob content: the REAL pinned-revision bytes (the `bin\`
//!   download in the env dir — the upstream-artifacts pattern the
//!   lists already follow) where present; the synthetic fixture
//!   fallback keeps the harness self-contained (the 10g-7 precedent —
//!   the distribution .bin bytes are stage-12 resources, NOT upstream
//!   artifacts). The `fake` desyncs (Domain Quic / Discord Voice / IP
//!   Quic / GameFilter UDP) carry realistic bytes this way;
//! - the ipset: the env `lists\ipset-all.txt` carries the REAL list —
//!   the repo ships a 17 B placeholder (203.0.113.113/32, TEST-NET-3);
//!   the real list rides the service.bat `:ipset_update` URL
//!   (`.service/ipset-service.txt`, 33336 CIDR);
//! - `--writable=<dir>` is ADDED (a Flowseal BAT never passes it —
//!   the reference relies on the distribution layout): our sandbox
//!   confines every script `io.open` to an explicit writable dir
//!   (lib.rs divergence note 16), and `blobs.lua` io.opens one .bin
//!   per blob name; the harness creates the dir with the blob content
//!   of all 27 names (real where the env dir carries them — above).
//!
//! Env gates (the 10d skip discipline — every gate skips itself with
//! eprintln, NEVER a panic/hang):
//! - `AERIS_ZAPRET_UNBLOCK_LIVE` — the master gate;
//! - `AERIS_WINDIVERT_DLL` — the official WinDivert.dll path (the
//!   driver installs on demand at WinDivertOpen with admin rights —
//!   the official 2.2.2 documentation);
//! - `AERIS_ZAPRET_UNBLOCK_LISTS` — the directory carrying the
//!   Flowseal `lists\` (pinned revision 25e5ea9; hashes recorded in
//!   the journal);
//! - optional `AERIS_ZAPRET_UNBLOCK_HOLD_SECS` (default 120) — the
//!   browser-verification window;
//! - optional `AERIS_ZAPRET_PROBE_DNS` (the probe-gates default
//!   `8.8.8.8:53`).
//!
//! Run (ELEVATED — admin; the owner browses during the hold):
//!   $env:AERIS_ZAPRET_UNBLOCK_LIVE = "1"
//!   $env:AERIS_WINDIVERT_DLL = "C:\path\to\WinDivert.dll"
//!   $env:AERIS_ZAPRET_UNBLOCK_LISTS = "C:\path\to\flowseal-dir"
//!   cargo test -p aeris-core --test zapret_unblock_live_gates -- --nocapture

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aeris_core::zapret_outbound::{ZapretSettings, ZapretStrategy};
use aeris_core::zapret_probe::DirectProbeTransport;
use aeris_core::zapret_runtime::{ZapretRuntime, ZapretRuntimeError, ZapretStart};
use aeris_dpi::lua_runtime::{DlogLevel, RecordingDlogSink};
use aeris_dpi::probe::{
    ProbeKind, ProbeOutcome, ProbeRequest, ProbeTarget, ProbeTransport, classify, defaults,
};
use aeris_windivert::{WinDivertError, WinDivertLibrary};

/// The env-gated library loader (the live-gates house pattern).
fn library() -> Option<WinDivertLibrary> {
    let path = std::env::var_os("AERIS_WINDIVERT_DLL")?;
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINDIVERT_DLL points at a missing file: {}",
            path.display()
        );
        return None;
    }
    match WinDivertLibrary::load_from(&path) {
        Ok(library) => Some(library),
        Err(err) => {
            eprintln!("skip: WinDivert.dll load failed: {err}");
            None
        }
    }
}

/// The lists directory (the Flowseal pinned-revision `lists\`).
fn lists_dir() -> Option<PathBuf> {
    let dir = std::env::var_os("AERIS_ZAPRET_UNBLOCK_LISTS")?;
    let dir = PathBuf::from(dir);
    if !dir.join("lists").join("list-google.txt").exists() {
        eprintln!(
            "skip: AERIS_ZAPRET_UNBLOCK_LISTS lacks lists\\list-google.txt: {}",
            dir.display()
        );
        return None;
    }
    // the IP profiles need the ipset (the 10g-11 full profile set —
    // the header doc: the env dir carries the REAL list, the repo
    // ships a 17 B placeholder).
    if !dir.join("lists").join("ipset-all.txt").exists() {
        eprintln!(
            "skip: AERIS_ZAPRET_UNBLOCK_LISTS lacks lists\\ipset-all.txt: {}",
            dir.display()
        );
        return None;
    }
    Some(dir)
}

/// The registered Lua fixtures (the UPSTREAM-LICENSES hashes; the
/// compatibility artifacts of slice 10c — NOT product resources).
fn lua_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("aeris-dpi")
        .join("tests")
        .join("fixtures")
        .join("zapret-lua")
}

/// The blob names — byte-exact from the registered fixture's `blobs`
/// table (the lua_fixtures `blobs_lua_distribution_loader` precedent);
/// the CONTENT is synthetic (the distribution .bin bytes are
/// per-distribution resources — stage-12 seed).
const BLOB_NAMES: [&str; 28] = [
    "ACTIVE_DISCORD_UDP.bin",
    "ACTIVE_GAME_UDP.bin",
    "quic_initial_4pda_to.bin",
    "quic_initial_5ka_ru.bin",
    "quic_initial_lemana_pro.bin",
    "quic_initial_rutube_ru.bin",
    "quic_initial_steam_chat_com.bin",
    "quic_initial_steamcommunity_com.bin",
    "quic_initial_steamstatic_com.bin",
    "quic_initial_tencent_com.bin",
    "quic_initial_www_google_com.bin",
    "quic_initial_www_google_com_2.bin",
    "quic_initial_www_google_com_3.bin",
    "stun.bin",
    "stun2.bin",
    "tls_clienthello_4pda_to.bin",
    "tls_clienthello_5ka_ru.bin",
    "tls_clienthello_awswaf_com.bin",
    "tls_clienthello_max_ru.bin",
    "tls_clienthello_retext_ai.bin",
    "tls_clienthello_sochi_park.bin",
    "tls_clienthello_steam_chat_com.bin",
    "tls_clienthello_steamstatic_com.bin",
    "tls_clienthello_teamspeak_com.bin",
    "tls_clienthello_www_google_com.bin",
    "tls_clienthello_www_google_com_2.bin",
    "tls_clienthello_www_google_com_3.bin",
    "tls_clienthello_www_sferum_ru.bin",
];

/// The writable dir for the script io.open confinement (the sandbox
/// boundary — divergence note 16); the synthetic blob content rides
/// it (the fixture-test precedent).
fn writable_dir(lists: &Path) -> PathBuf {
    lists.join("writable")
}

/// The Flowseal `general.bat` token stream — the COMPLETE profile set
/// (the fixtures' pre-expansion discipline; the deviations — the
/// header doc).
fn flowseal_tokens(lists: &Path, lua: &Path, writable: &Path) -> Vec<String> {
    let lists = |name: &str| lists.join("lists").join(name).display().to_string();
    let lua = |name: &str| lua.join(name).display().to_string();
    let mut raw: Vec<String> = Vec::new();
    // wf capture parameters (general.bat line 18; game_filter off —
    // the dummy port 12).
    raw.push("--wf-tcp-out=80,443,2053,2083,2087,2096,8443,12".to_owned());
    raw.push("--wf-udp-out=443,19294-19344,50000-50100,12".to_owned());
    // the DNS-feed capture (the 10g-10 diagnosis — the header doc):
    // the resolver answers ride the INBOUND direction with SrcPort=53
    // (setup_direction :1232 — reverse → sdport=src-port), so the
    // feed needs the udp-in capture (the manual's «Кэш IP» recipe).
    raw.push("--wf-udp-in=53".to_owned());
    // the sandbox writable dir (the harness deviation — the header
    // doc; blobs.lua needs it for its io.open confinement).
    raw.push(format!("--writable={}", writable.display()));
    // %YoutubeWSOptions% (ws-disorder default).
    raw.push("--wf-tcp-empty=1".to_owned());
    raw.push("--ipcache-hostname=1".to_owned());
    raw.push(format!("--lua-init=@{}", lua("wssize-retry.lua")));
    // lua-init trio (general.bat lines 20-22).
    raw.push(format!("--lua-init=@{}", lua("blobs.lua")));
    raw.push(format!("--lua-init=@{}", lua("zapret-lib.lua")));
    raw.push(format!("--lua-init=@{}", lua("zapret-antidpi.lua")));
    // template i (lines 24-26; the user-exclude token dropped).
    raw.push("--template=i".to_owned());
    raw.push(format!("--ipset-exclude={}", lists("ipset-exclude.txt")));
    raw.push("--new".to_owned());
    // template h (lines 28-31; the user-exclude token dropped).
    raw.push("--template=h".to_owned());
    raw.push(format!("--hostlist-exclude={}", lists("list-exclude.txt")));
    raw.push("--import=i".to_owned());
    raw.push("--new".to_owned());
    // DnsFeed (the 10g-10 addition — the header doc): the empty
    // hostlists make dp_match win WITHOUT a hostname (parity
    // desync.c:302/316-318), the absent desync actions ride the
    // packet through unchanged (parity :981), and the UDP lane feeds
    // every DNS A/AAAA answer into the ipcache (parity :2045-2046 →
    // feed_dns_response :1821-1896). UDP/53 is disjoint from every
    // Flowseal profile — no shadowing (dp_find first-match).
    raw.extend([
        "--name=DnsFeed".to_owned(),
        "--filter-udp=53".to_owned(),
        "--new".to_owned(),
    ]);
    // %YoutubeWSProfile% (ws-disorder default, actions expanded).
    raw.extend([
        "--name=GooglevideoWS".to_owned(),
        "--filter-tcp=443".to_owned(),
        "--hostlist-domains=googlevideo.com".to_owned(),
        "--payload=all".to_owned(),
        "--lua-desync=wssize_first_retry".to_owned(),
        "--lua-desync=wssize_fixer:wsize=1:scale=1".to_owned(),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero".to_owned(),
        "--new".to_owned(),
    ]);
    // Domain Quic (lines 34-40; the user hostlist dropped).
    raw.extend([
        "--name=Domain Quic".to_owned(),
        "--filter-udp=443".to_owned(),
        format!("--hostlist={}", lists("list-general.txt")),
        "--import=h".to_owned(),
        "--payload=quic_initial".to_owned(),
        "--lua-desync=fake:blob=quic_google:repeats=6".to_owned(),
        "--new".to_owned(),
    ]);
    // Discord Voice (lines 42-47): the l7 filter (discord/stun) +
    // the payload mask (discord_ip_discovery/stun) — the parity
    // grammar the engine carries (l7.rs/protocol.rs).
    raw.extend([
        "--name=Discord Voice".to_owned(),
        "--filter-udp=19294-19344,50000-50100".to_owned(),
        "--filter-l7=discord,stun".to_owned(),
        "--payload=discord_ip_discovery,stun".to_owned(),
        "--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6".to_owned(),
        "--new".to_owned(),
    ]);
    // Discord Media (lines 49-54).
    raw.extend([
        "--name=Discord Media".to_owned(),
        "--filter-tcp=2053,2083,2087,2096,8443".to_owned(),
        "--hostlist-domains=discord.media".to_owned(),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google".to_owned(),
        "--new".to_owned(),
    ]);
    // Youtube (lines 56-61).
    raw.extend([
        "--name=Youtube".to_owned(),
        "--filter-tcp=443".to_owned(),
        format!("--hostlist={}", lists("list-google.txt")),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero".to_owned(),
        "--new".to_owned(),
    ]);
    // Domain TLS (lines 63-69; the user hostlist dropped).
    raw.extend([
        "--name=Domain TLS".to_owned(),
        "--filter-tcp=80,443".to_owned(),
        format!("--hostlist={}", lists("list-general.txt")),
        "--import=h".to_owned(),
        "--payload=tls_client_hello,http_req".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda".to_owned(),
        "--new".to_owned(),
    ]);
    // IP Quic (lines 71-77): the REAL ipset (the header doc).
    raw.extend([
        "--name=IP Quic".to_owned(),
        "--filter-udp=443".to_owned(),
        format!("--ipset={}", lists("ipset-all.txt")),
        "--import=h".to_owned(),
        "--payload=quic_initial".to_owned(),
        "--lua-desync=fake:blob=quic_google:repeats=6".to_owned(),
        "--new".to_owned(),
    ]);
    // IP TLS (lines 79-85).
    raw.extend([
        "--name=IP TLS".to_owned(),
        "--filter-tcp=80,443,8443".to_owned(),
        format!("--ipset={}", lists("ipset-all.txt")),
        "--import=h".to_owned(),
        "--payload=tls_client_hello,http_req".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda".to_owned(),
        "--new".to_owned(),
    ]);
    // GameFilter TCP (lines 87-94; game_filter off — the dummy port
    // 12, parity service.bat).
    raw.extend([
        "--name=GameFilter TCP".to_owned(),
        "--filter-tcp=12".to_owned(),
        format!("--ipset={}", lists("ipset-all.txt")),
        "--import=i".to_owned(),
        "--out-range=-n3".to_owned(),
        "--payload=all".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:payload=all".to_owned(),
        "--new".to_owned(),
    ]);
    // GameFilter UDP (lines 96-102; NO trailing --new in the BAT).
    raw.extend([
        "--name=GameFilter UDP".to_owned(),
        "--filter-udp=12".to_owned(),
        format!("--ipset={}", lists("ipset-all.txt")),
        "--import=i".to_owned(),
        "--out-range=-n2".to_owned(),
        "--payload=all".to_owned(),
        "--lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all".to_owned(),
    ]);
    raw
}

/// One honest probe report (the probe-gates shape discipline).
fn report_probe(
    bridge: &DirectProbeTransport,
    label: &str,
    target: ProbeTarget,
    name: &str,
) -> ProbeOutcome {
    let request = ProbeRequest {
        target,
        kind: ProbeKind::Https,
        deep_body: false,
        timeout: Duration::from_millis(defaults::TIMEOUT_MS),
    };
    let outcome = bridge.probe(&request);
    match &outcome {
        ProbeOutcome::Success { metrics } => eprintln!(
            "{label}: {name} status={:?} rtt={}ms dns={}ms http={}",
            classify(&outcome, defaults::RTT_DEGRADED_MS),
            metrics.latency_ms.unwrap_or(0),
            metrics.dns_ms.unwrap_or(0),
            metrics.http_status.unwrap_or(0),
        ),
        ProbeOutcome::Failure { phase, detail } => {
            eprintln!("{label}: {name} failure {phase:?}: {detail}");
        }
        ProbeOutcome::Timeout { phase } => {
            eprintln!("{label}: {name} timeout {phase:?}");
        }
    }
    outcome
}

/// The three fixed targets of the owner proof (the D-16 parity set):
/// the YouTube web path + the Discord gateway + the Discord voice
/// endpoint (the owner instruction 28.12 — the Discord app AND its
/// voice must connect).
fn report_all(bridge: &DirectProbeTransport, label: &str) -> Vec<ProbeOutcome> {
    vec![
        report_probe(bridge, label, ProbeTarget::YouTube, "youtube"),
        report_probe(
            bridge,
            label,
            ProbeTarget::DiscordGateway,
            "discord-gateway",
        ),
        report_probe(bridge, label, ProbeTarget::DiscordVoice, "discord-voice"),
    ]
}

/// The verdict surface (the honest report — the gate asserts the
/// shape discipline, the verdict rides the output + the journal).
fn is_ok(outcome: &ProbeOutcome) -> bool {
    matches!(outcome, ProbeOutcome::Success { .. })
}

/// The live unblock proof (the owner instruction 28.12 — YouTube +
/// the Discord app + its voice). The test drives the REAL composition
/// (the COMPLETE Flowseal profile set); the verdict is reported,
/// never asserted (the network conditions vary — the probe-gates
/// precedent; the owner browser/app check is the final confirmation).
#[test]
fn unblock_live_proof() {
    if std::env::var("AERIS_ZAPRET_UNBLOCK_LIVE").is_err() {
        eprintln!("skip: no AERIS_ZAPRET_UNBLOCK_LIVE");
        return;
    }
    let Some(library) = library() else {
        return;
    };
    let Some(lists) = lists_dir() else {
        return;
    };
    let lua = lua_dir();
    for script in [
        "wssize-retry.lua",
        "blobs.lua",
        "zapret-lib.lua",
        "zapret-antidpi.lua",
    ] {
        if !lua.join(script).exists() {
            eprintln!(
                "skip: the registered Lua fixture is missing: {}",
                lua.join(script).display()
            );
            return;
        }
    }
    // the writable dir + the blob content (the sandbox confinement,
    // divergence note 16): the REAL pinned-revision bytes (the env
    // `bin\` download — the header doc) where present; the synthetic
    // fixture fallback keeps the harness self-contained.
    let writable = writable_dir(&lists);
    std::fs::create_dir_all(&writable).expect("create the writable dir");
    let bins = lists.join("bin");
    let mut real_bins = 0usize;
    for name in BLOB_NAMES {
        let real = bins.join(name);
        if real.exists() {
            std::fs::copy(&real, writable.join(name)).expect("copy the real blob");
            real_bins += 1;
        } else {
            std::fs::write(writable.join(name), format!("synthetic {name}"))
                .expect("write the synthetic blob");
        }
    }
    eprintln!(
        "blobs: {}/{} real (env bin\\), {} synthetic fallback",
        real_bins,
        BLOB_NAMES.len(),
        BLOB_NAMES.len() - real_bins
    );
    let dns = std::env::var("AERIS_ZAPRET_PROBE_DNS").unwrap_or_else(|_| "8.8.8.8:53".to_owned());
    let servers: Vec<SocketAddr> = dns
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    if servers.is_empty() {
        eprintln!("skip: AERIS_ZAPRET_PROBE_DNS produced no valid servers");
        return;
    }
    let Ok(bridge) = DirectProbeTransport::with_system_trust(servers) else {
        eprintln!("skip: the trust store failed");
        return;
    };

    // 1. the baseline (the capture is NOT running — the honest
    //    blocked/timeout expectation on a filtered network).
    let baseline = report_all(&bridge, "baseline");

    // 2. the real composition (the runtime gate pattern).
    let settings = ZapretSettings {
        strategies: vec![ZapretStrategy {
            id: "flowseal-general".to_owned(),
            source: Some("flowseal@25e5ea9".to_owned()),
            args: flowseal_tokens(&lists, &lua, &writable),
        }],
        ..Default::default()
    };
    // The sink stays owned here — the honest diagnostic dump at the
    // verdict reads it (the dlog carries the typed boundary errors:
    // the Win32 codes, D-35).
    let dlog = std::sync::Arc::new(RecordingDlogSink::new());
    let started = match ZapretRuntime::start(library, settings, dlog.clone()) {
        Ok(ZapretStart::Running(runtime)) => runtime,
        Ok(ZapretStart::FilterSaved { path }) => {
            panic!("unexpected wf-save mode: {path}")
        }
        // AUD-T5-11: corpus strategies never carry `--dry-run` —
        // the arm keeps the surface exhaustive.
        Ok(ZapretStart::DryRun) => panic!("unexpected dry-run mode"),
        Err(
            ZapretRuntimeError::Capture(WinDivertError::OpenFailed { code })
            | ZapretRuntimeError::Capture(WinDivertError::DriverImageHash { code }),
        ) => {
            // The explicit-failure contract (no driver/admin).
            eprintln!("open failed (Win32 {code}) — explicit failure verified");
            return;
        }
        Err(other) => panic!("runtime start failed: {other}"),
    };
    eprintln!(
        "DPI running — open YouTube in the browser AND Discord (app + a voice channel) within {} s",
        std::env::var("AERIS_ZAPRET_UNBLOCK_HOLD_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(120)
    );

    // 3. the hold window (the owner verifies; the stats tick).
    let hold = std::env::var("AERIS_ZAPRET_UNBLOCK_HOLD_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    let start = Instant::now();
    let mut tick = 0u32;
    while start.elapsed().as_secs() < hold {
        std::thread::sleep(Duration::from_secs(5));
        tick += 1;
        let stats = started.stats();
        eprintln!(
            "t={:>3}s received={} passed={} modified={} dropped={} frags={} send_err={} recv_err={} impostor={} anomalies={}",
            start.elapsed().as_secs(),
            stats.engine.packets_received,
            stats.engine.packets_passed,
            stats.engine.packets_modified,
            stats.engine.packets_dropped,
            stats.adapter.fragments_sent,
            stats.engine.send_errors,
            stats.engine.recv_errors,
            stats.adapter.impostor_passed,
            stats.adapter.impostor_anomalies,
        );
        if tick == 1 {
            // the early in-window probe verdict (the harness's own
            // traffic rides the same capture).
            report_all(&bridge, "in-window");
        }
    }

    // 4. the post-DPI verdict.
    let after = report_all(&bridge, "after-dpi");
    let final_stats = started.stats();
    eprintln!(
        "verdict: youtube baseline_ok={} after_ok={} | discord-gateway baseline_ok={} after_ok={} | discord-voice baseline_ok={} after_ok={} (the owner browser/app check is the final confirmation)",
        is_ok(&baseline[0]),
        is_ok(&after[0]),
        is_ok(&baseline[1]),
        is_ok(&after[1]),
        is_ok(&baseline[2]),
        is_ok(&after[2]),
    );
    eprintln!(
        "final stats: received={} passed={} modified={} dropped={} frags={} send_err={} recv_err={} csum_err={} gc={} impostor={} anomalies={}",
        final_stats.engine.packets_received,
        final_stats.engine.packets_passed,
        final_stats.engine.packets_modified,
        final_stats.engine.packets_dropped,
        final_stats.adapter.fragments_sent,
        final_stats.engine.send_errors,
        final_stats.engine.recv_errors,
        final_stats.engine.csum_fix_errors,
        final_stats.engine.gc_runs,
        final_stats.adapter.impostor_passed,
        final_stats.adapter.impostor_anomalies,
    );
    // The mechanism verdict (10g-10): the drop-based desync strategies
    // (multisplit/multidisorder/fake — the Youtube/Domain/GooglevideoWS/
    // GameFilter/Discord paths) DROP the original and carry the tampered
    // bytes in the fresh-address rawsend pieces, so `packets_modified`
    // stays 0 by design — `frags` is the honest signal that the desync
    // actually fired. The probe verdict above is a SEPARATE client's
    // experience (its own timing/cache); the owner browser/app check
    // remains the final confirmation.
    eprintln!(
        "mechanism: desync_fired={} (frags={} — the rawsend pieces of the drop-based strategies; modified=0 is EXPECTED for them)",
        final_stats.adapter.fragments_sent > 0,
        final_stats.adapter.fragments_sent,
    );

    // 10g-14б/14б.1: the per-profile attribution report (the «какая
    // стратегия сработала» answer — D-56). The harness's OWN probe
    // traffic rides the same capture, so the fires/drops mix ALL
    // captured flows; the owner browser/app traffic dominates the
    // window. Only the NON-ZERO rows print (11 profiles — the noise
    // discipline), plus the totals.
    eprintln!("attribution (profile → desync fires / drops under the profile):");
    let mut total_fires = 0u64;
    let mut total_drops = 0u64;
    for row in &final_stats.profiles {
        total_fires += row.desync_fires;
        total_drops += row.desync_drops;
        if row.desync_fires > 0 || row.desync_drops > 0 {
            eprintln!(
                "  n={} «{}»: fires={} drops={}",
                row.n, row.name, row.desync_fires, row.desync_drops
            );
        }
    }
    eprintln!(
        "  totals: fires={} drops={} (zero rows omitted; profiles={})",
        total_fires,
        total_drops,
        final_stats.profiles.len(),
    );

    // The honest diagnostic surface (10g-8б): the dlog carries the
    // typed boundary errors (the Win32 codes — D-35); the per-packet
    // failure flood deduplicates; the ERROR level rides FIRST (the
    // init noise must not crowd out the verdict-relevant lines).
    let mut errors: Vec<(String, u64)> = Vec::new();
    let mut debugs: Vec<(String, u64)> = Vec::new();
    for (level, _front, msg) in dlog.lines() {
        let msg = msg.trim().to_owned();
        let bucket = if level == DlogLevel::Error {
            &mut errors
        } else {
            &mut debugs
        };
        match bucket.iter_mut().find(|(m, _)| *m == msg) {
            Some((_, count)) => *count += 1,
            None => bucket.push((msg, 1)),
        }
    }
    eprintln!(
        "dlog ({} unique: {} error + {} debug):",
        errors.len() + debugs.len(),
        errors.len(),
        debugs.len()
    );
    for (msg, count) in errors.iter().chain(debugs.iter()).take(20) {
        eprintln!("  x{count}: {msg}");
    }

    // 5. the teardown (the RAII discipline — D-g21).
    started.stop();
    started.join();
}
