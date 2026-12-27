//! Integration fixtures: the pinned Flowseal strategy surface
//! (zapret-discord-youtube `general.bat` @ `25e5ea9d7ac`) parsed into
//! the typed aeris-dpi model.
//!
//! Variable expansion discipline (lib.rs divergence note 3): the BAT
//! layer expands service.bat variables before invoking winws2; the
//! fixtures below use the PRE-EXPANDED values and document the
//! expansion source:
//!
//! - `%GameFilterTCP%` / `%GameFilterUDP%` — service.bat
//!   `:game_switch_status`: default (no `utils\game_filter.enabled`)
//!   is the dummy port `12`; with the filter enabled (mode=all) the
//!   default range `1024-65535` applies.
//! - `%YoutubeWSOptions%` / `%YoutubeWSProfile%` — service.bat
//!   `:youtube_ws_status`: default (no `utils\youtube_ws.enabled`)
//!   is mode `ws-disorder`: options `--wf-tcp-empty=1
//!   --ipcache-hostname=1 --lua-init=@..\lua\wssize-retry.lua` and
//!   profile `--name=GooglevideoWS --filter-tcp=443
//!   --hostlist-domains=googlevideo.com --payload=all
//!   --lua-desync=wssize_first_retry
//!   --lua-desync=wssize_fixer:wsize=1:scale=1
//!   --payload=tls_client_hello
//!   --lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero --new`.
//!   When disabled both expand to nothing.
//! - `%LISTS%` / `%LUA%` — distribution directories; the fixtures
//!   use relative placeholder paths (`lists\...`, `lua\...`).
//!
//! Quote stripping (`--hostlist="..."`) is the BAT/CRT layer's job;
//! the builder below emits already-unquoted tokens.
//!
//! Profile numbering parity (traced against `nfqws.c` main()): the
//! initial anonymous profile is consumed by `--template=i`, the
//! second by `--template=h`; user profiles then number 1..10
//! (GooglevideoWS .. GameFilter UDP with YouTube WS enabled, 1..9
//! without), `no_action` is n=0, and every user profile has a
//! non-empty filter -> zero warnings.

use aeris_dpi::filters::PortFilter;
use aeris_dpi::l7::{L7Mask, L7PMask};
use aeris_dpi::lists::ListSource;
use aeris_dpi::lua::{LuaCallParam, parse_lua_call};
use aeris_dpi::ranges::{RANGE_ALWAYS, RANGE_NEVER};
use aeris_dpi::{DpiError, StrategySet, parse_strategy_set};

/// Build the Flowseal `general.bat` token stream with the service.bat
/// variables pre-expanded (`game_filter` / `youtube_ws` toggles).
fn flowseal_tokens(game_filter: bool, youtube_ws: bool) -> Vec<String> {
    let gf_tcp = if game_filter { "1024-65535" } else { "12" };
    let gf_udp = if game_filter { "1024-65535" } else { "12" };
    // wf capture parameters (line 18; %GameFilterTCP%/%GameFilterUDP%
    // are concatenated after the trailing comma by the BAT)
    let mut raw: Vec<String> = vec![
        format!("--wf-tcp-out=80,443,2053,2083,2087,2096,8443,{gf_tcp}"),
        format!("--wf-udp-out=443,19294-19344,50000-50100,{gf_udp}"),
    ];
    if youtube_ws {
        // %YoutubeWSOptions% (ws-disorder default)
        raw.push("--wf-tcp-empty=1".to_owned());
        raw.push("--ipcache-hostname=1".to_owned());
        raw.push(r"--lua-init=@..\lua\wssize-retry.lua".to_owned());
    }
    // lua-init trio (lines 20-22)
    raw.push(r"--lua-init=@lua\blobs.lua".to_owned());
    raw.push(r"--lua-init=@lua\zapret-lib.lua".to_owned());
    raw.push(r"--lua-init=@lua\zapret-antidpi.lua".to_owned());
    // template i (lines 24-26)
    raw.extend([
        "--template=i".to_owned(),
        r"--ipset-exclude=lists\ipset-exclude.txt".to_owned(),
        r"--ipset-exclude=lists\ipset-exclude-user.txt".to_owned(),
        "--new".to_owned(),
    ]);
    // template h (lines 28-31)
    raw.extend([
        "--template=h".to_owned(),
        r"--hostlist-exclude=lists\list-exclude.txt".to_owned(),
        r"--hostlist-exclude=lists\list-exclude-user.txt".to_owned(),
        "--import=i".to_owned(),
        "--new".to_owned(),
    ]);
    if youtube_ws {
        // %YoutubeWSProfile% (ws-disorder default, actions expanded)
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
    }
    // Domain Quic (lines 34-40)
    raw.extend([
        "--name=Domain Quic".to_owned(),
        "--filter-udp=443".to_owned(),
        r"--hostlist=lists\list-general.txt".to_owned(),
        r"--hostlist=lists\list-general-user.txt".to_owned(),
        "--import=h".to_owned(),
        "--payload=quic_initial".to_owned(),
        "--lua-desync=fake:blob=quic_google:repeats=6".to_owned(),
        "--new".to_owned(),
    ]);
    // Discord Voice (lines 42-47)
    raw.extend([
        "--name=Discord Voice".to_owned(),
        "--filter-udp=19294-19344,50000-50100".to_owned(),
        "--filter-l7=discord,stun".to_owned(),
        "--payload=discord_ip_discovery,stun".to_owned(),
        "--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6".to_owned(),
        "--new".to_owned(),
    ]);
    // Discord Media (lines 49-54)
    raw.extend([
        "--name=Discord Media".to_owned(),
        "--filter-tcp=2053,2083,2087,2096,8443".to_owned(),
        "--hostlist-domains=discord.media".to_owned(),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google".to_owned(),
        "--new".to_owned(),
    ]);
    // Youtube (lines 56-61)
    raw.extend([
        "--name=Youtube".to_owned(),
        "--filter-tcp=443".to_owned(),
        r"--hostlist=lists\list-google.txt".to_owned(),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero".to_owned(),
        "--new".to_owned(),
    ]);
    // Domain TLS (lines 63-69)
    raw.extend([
        "--name=Domain TLS".to_owned(),
        "--filter-tcp=80,443".to_owned(),
        r"--hostlist=lists\list-general.txt".to_owned(),
        r"--hostlist=lists\list-general-user.txt".to_owned(),
        "--import=h".to_owned(),
        "--payload=tls_client_hello,http_req".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda".to_owned(),
        "--new".to_owned(),
    ]);
    // IP Quic (lines 71-77)
    raw.extend([
        "--name=IP Quic".to_owned(),
        "--filter-udp=443".to_owned(),
        r"--ipset=lists\ipset-all.txt".to_owned(),
        "--import=h".to_owned(),
        "--payload=quic_initial".to_owned(),
        "--lua-desync=fake:blob=quic_google:repeats=6".to_owned(),
        "--new".to_owned(),
    ]);
    // IP TLS (lines 79-85)
    raw.extend([
        "--name=IP TLS".to_owned(),
        "--filter-tcp=80,443,8443".to_owned(),
        r"--ipset=lists\ipset-all.txt".to_owned(),
        "--import=h".to_owned(),
        "--payload=tls_client_hello,http_req".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda".to_owned(),
        "--new".to_owned(),
    ]);
    // GameFilter TCP (lines 87-94)
    raw.extend([
        "--name=GameFilter TCP".to_owned(),
        format!("--filter-tcp={gf_tcp}"),
        r"--ipset=lists\ipset-all.txt".to_owned(),
        "--import=i".to_owned(),
        "--out-range=-n3".to_owned(),
        "--payload=all".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:payload=all".to_owned(),
        "--new".to_owned(),
    ]);
    // GameFilter UDP (lines 96-102; NO trailing --new in the BAT)
    raw.extend([
        "--name=GameFilter UDP".to_owned(),
        format!("--filter-udp={gf_udp}"),
        r"--ipset=lists\ipset-all.txt".to_owned(),
        "--import=i".to_owned(),
        "--out-range=-n2".to_owned(),
        "--payload=all".to_owned(),
        "--lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all".to_owned(),
    ]);
    raw
}

/// Default configuration: GameFilter disabled (dummy port 12),
/// YouTube WS enabled (ws-disorder default).
fn flowseal_default_tokens() -> Vec<String> {
    flowseal_tokens(false, true)
}

#[test]
fn flowseal_default_parses() {
    let set = parse_strategy_set(&flowseal_default_tokens()).expect("parse");
    assert!(set.warnings.is_empty(), "warnings: {:?}", set.warnings);
    assert_eq!(set.templates.len(), 2);
    // 10 user profiles + no_action
    assert_eq!(set.profiles.len(), 11);
    assert_eq!(
        set.profiles.last().unwrap().name.as_deref(),
        Some("no_action")
    );
}

#[test]
fn flowseal_templates_parity() {
    let set = parse_strategy_set(&flowseal_default_tokens()).unwrap();
    // template i: two ipset-exclude files
    let i = &set.templates[0];
    assert_eq!(i.name.as_deref(), Some("i"));
    assert_eq!(i.n, 1);
    assert_eq!(
        i.ips_collection_exclude,
        vec![
            ListSource::File(r"lists\ipset-exclude.txt".into()),
            ListSource::File(r"lists\ipset-exclude-user.txt".into()),
        ]
    );
    // template h: two hostlist-exclude + imported i's ipset-exclude
    let h = &set.templates[1];
    assert_eq!(h.name.as_deref(), Some("h"));
    assert_eq!(h.n, 2);
    assert_eq!(
        h.hl_collection_exclude,
        vec![
            ListSource::File(r"lists\list-exclude.txt".into()),
            ListSource::File(r"lists\list-exclude-user.txt".into()),
        ]
    );
    assert_eq!(h.ips_collection_exclude, i.ips_collection_exclude);
}

#[test]
fn flowseal_user_profiles_parity() {
    let set = parse_strategy_set(&flowseal_default_tokens()).unwrap();
    let names: Vec<Option<&str>> = set.profiles.iter().map(|p| p.name.as_deref()).collect();
    assert_eq!(
        names,
        vec![
            Some("GooglevideoWS"),
            Some("Domain Quic"),
            Some("Discord Voice"),
            Some("Discord Media"),
            Some("Youtube"),
            Some("Domain TLS"),
            Some("IP Quic"),
            Some("IP TLS"),
            Some("GameFilter TCP"),
            Some("GameFilter UDP"),
            Some("no_action"),
        ]
    );
    // numbering parity: user profiles 1..10, no_action 0
    for (idx, p) in set.profiles.iter().enumerate() {
        let expected_n = if idx < 10 { (idx + 1) as u32 } else { 0 };
        assert_eq!(p.n, expected_n, "profile {idx} n");
    }
    // Domain Quic: udp 443 + two hostlists + imported h collections
    let dq = &set.profiles[1];
    assert_eq!(dq.pf_udp, vec![PortFilter::parse("443").unwrap()]);
    assert_eq!(dq.hl_collection.len(), 2);
    // h imported: hostlist-exclude x2 + ipset-exclude x2 (via i)
    assert_eq!(dq.hl_collection_exclude.len(), 2);
    assert_eq!(dq.ips_collection_exclude.len(), 2);
    assert_eq!(dq.lua_desync.len(), 1);
    assert_eq!(dq.lua_desync[0].func, "fake");
    // quic_initial payload modifier captured at call time
    assert_eq!(
        dq.lua_desync[0].payload_type,
        L7PMask::parse_list("--payload", "quic_initial").unwrap()
    );
    // Discord Voice: l7 filter + payload mask
    let dv = &set.profiles[2];
    assert_eq!(dv.pf_udp.len(), 2); // 19294-19344, 50000-50100
    assert_eq!(
        dv.filter_l7,
        L7Mask::parse_list("--filter-l7", "discord,stun").unwrap()
    );
    assert!(dv.b_filter_l7);
    // Youtube: multisplit call with the ip_id=zero param
    let yt = &set.profiles[4];
    assert_eq!(yt.lua_desync[0].func, "multisplit");
    assert_eq!(
        yt.lua_desync[0].args,
        vec![
            LuaCallParam {
                key: "pos".into(),
                value: Some("1".into())
            },
            LuaCallParam {
                key: "seqovl".into(),
                value: Some("681".into())
            },
            LuaCallParam {
                key: "seqovl_pattern".into(),
                value: Some("tls_google".into())
            },
            LuaCallParam {
                key: "ip_id".into(),
                value: Some("zero".into())
            },
        ]
    );
    // GameFilter TCP: imported i (ipset-exclude only), out-range -n3,
    // payload=all (mask 0) on the call via the payload PARAMETER
    let gft = &set.profiles[8];
    assert_eq!(gft.pf_tcp, vec![PortFilter::parse("12").unwrap()]);
    assert_eq!(gft.ips_collection.len(), 1); // ipset-all (own)
    assert_eq!(gft.ips_collection_exclude.len(), 2); // from i
    assert_eq!(gft.lua_desync[0].range_out.to.pos, 3);
    assert_eq!(gft.lua_desync[0].payload_type, L7PMask::ALL);
    // the trailing payload=all PARAMETER is a call arg, not a mask
    assert!(
        gft.lua_desync[0]
            .args
            .iter()
            .any(|a| a.key == "payload" && a.value.as_deref() == Some("all"))
    );
    // GameFilter UDP: out-range -n2, last user profile
    let gfu = &set.profiles[9];
    assert_eq!(gfu.lua_desync[0].range_out.to.pos, 2);
    assert_eq!(gfu.lua_desync[0].func, "fake");
}

#[test]
fn flowseal_googlevideo_ws_profile() {
    let set = parse_strategy_set(&flowseal_default_tokens()).unwrap();
    let gw = &set.profiles[0];
    assert_eq!(gw.pf_tcp, vec![PortFilter::parse("443").unwrap()]);
    // anonymous hostlist accumulates googlevideo.com
    assert_eq!(
        gw.hl_collection,
        vec![ListSource::Inline(vec!["googlevideo.com".to_owned()])]
    );
    // three calls: wssize_first_retry (payload=all -> mask 0),
    // wssize_fixer (same), multidisorder (payload=tls_client_hello)
    assert_eq!(gw.lua_desync.len(), 3);
    assert_eq!(gw.lua_desync[0].func, "wssize_first_retry");
    assert_eq!(gw.lua_desync[0].payload_type, L7PMask::ALL);
    assert_eq!(gw.lua_desync[1].func, "wssize_fixer");
    assert_eq!(
        gw.lua_desync[1].args,
        vec![
            LuaCallParam {
                key: "wsize".into(),
                value: Some("1".into())
            },
            LuaCallParam {
                key: "scale".into(),
                value: Some("1".into())
            },
        ]
    );
    assert_eq!(gw.lua_desync[2].func, "multidisorder");
    assert_eq!(
        gw.lua_desync[2].payload_type,
        L7PMask::parse_list("--payload", "tls_client_hello").unwrap()
    );
    // the comma-value param survives intact
    assert_eq!(
        gw.lua_desync[2].args[0],
        LuaCallParam {
            key: "pos".into(),
            value: Some("1,midsld-1".into())
        }
    );
}

#[test]
fn flowseal_engine_params() {
    let set = parse_strategy_set(&flowseal_default_tokens()).unwrap();
    let eng = &set.engine;
    // wf capture
    assert_eq!(eng.capture.tcp_out.len(), 8);
    assert_eq!(eng.capture.udp_out.len(), 4);
    assert!(
        eng.capture
            .tcp_out
            .contains(&PortFilter::parse("2053").unwrap())
    );
    assert!(
        eng.capture
            .tcp_out
            .contains(&PortFilter::parse("12").unwrap())
    );
    assert_eq!(
        eng.capture.udp_out[1],
        PortFilter::parse("19294-19344").unwrap()
    );
    assert!(eng.capture.tcp_empty); // %YoutubeWSOptions%
    assert!(eng.cache_hostname);
    // four lua-init sources (trio + wssize-retry)
    assert_eq!(eng.lua_init_scripts.len(), 4);
    assert!(eng.lua_init_scripts[0].is_file_ref());
    // engine defaults untouched by the strategy
    assert!(eng.intercept);
    assert_eq!(eng.ipcache_lifetime, 7200);
    assert_eq!(eng.lua_gc, 60_000);
    // no blobs/lua-mods/etc in the Flowseal strategy
    assert!(eng.blobs.is_empty());
    assert!(!eng.no_lua_mods);
}

#[test]
fn flowseal_game_filter_enabled_variant() {
    // mode=all expansion: GameFilterTCP=GameFilterUDP=1024-65535
    let set = parse_strategy_set(&flowseal_tokens(true, true)).unwrap();
    assert_eq!(
        set.profiles[8].pf_tcp,
        vec![PortFilter::parse("1024-65535").unwrap()]
    );
    assert_eq!(
        set.engine.capture.tcp_out.last().copied(),
        Some(PortFilter::parse("1024-65535").unwrap())
    );
    assert_eq!(
        set.engine.capture.udp_out.last().copied(),
        Some(PortFilter::parse("1024-65535").unwrap())
    );
}

#[test]
fn flowseal_youtube_ws_disabled_variant() {
    // YoutubeWSOptions/YoutubeWSProfile expand to nothing
    let set = parse_strategy_set(&flowseal_tokens(false, false)).unwrap();
    // 9 user profiles + no_action; first profile is Domain Quic
    assert_eq!(set.profiles.len(), 10);
    assert_eq!(set.profiles[0].name.as_deref(), Some("Domain Quic"));
    assert_eq!(set.profiles[0].n, 1);
    assert_eq!(set.engine.lua_init_scripts.len(), 3);
    assert!(!set.engine.capture.tcp_empty);
    assert!(!set.engine.cache_hostname);
    assert!(set.warnings.is_empty());
}

#[test]
fn config_file_mode_roundtrip() {
    // @file mode: the file content replaces the token list
    let dir = std::env::temp_dir();
    let path = dir.join(format!("aeris-dpi-fixture-{}.txt", std::process::id()));
    std::fs::write(&path, "--new=A\n--filter-tcp=443\n--lua-desync=fake\n").unwrap();
    let tokens = vec![format!("@{}", path.display())];
    let set = parse_strategy_set(&tokens).unwrap();
    // --new appends: P0 remains, A is profiles[1]
    assert_eq!(set.profiles.len(), 3); // P0 + A + no_action
    assert_eq!(set.profiles[1].name.as_deref(), Some("A"));
    assert_eq!(set.profiles[1].pf_tcp.len(), 1);
    assert_eq!(set.profiles[1].lua_desync.len(), 1);
    std::fs::remove_file(&path).ok();
}

#[test]
fn config_file_missing() {
    let tokens = vec!["@definitely-missing-aeris-dpi-fixture.txt".to_owned()];
    assert!(matches!(
        parse_strategy_set(&tokens),
        Err(DpiError::ConfigFileRead { .. })
    ));
}

#[test]
fn lua_call_parity_against_grammar() {
    // the same call parsed standalone must equal the fixture's copy
    // (modulo the range modifiers captured at call time)
    let set = parse_strategy_set(&flowseal_default_tokens()).unwrap();
    let standalone = parse_lua_call(
        "multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:payload=all",
        L7PMask::ALL,
        RANGE_NEVER,
        RANGE_ALWAYS,
    )
    .unwrap();
    let gft = &set.profiles[8];
    assert_eq!(standalone.func, gft.lua_desync[0].func);
    assert_eq!(standalone.args, gft.lua_desync[0].args);
    assert_eq!(standalone.payload_type, gft.lua_desync[0].payload_type);
    // the fixture call carries the out-range modifier (-n3)
    assert_ne!(standalone.range_out, gft.lua_desync[0].range_out);
    // StrategySet re-export smoke test
    let _: StrategySet = set;
}
