use aeris_config::{
    ConfigDocument, Error, MAX_INPUT_BYTES, ProfileStore, StoreError, UserRule, UserRules,
};
use std::sync::Arc;

fn parse(source: &str) -> ConfigDocument {
    ConfigDocument::parse(source.to_owned()).expect("parse fixture")
}

#[test]
fn preserves_source_and_checks_synthetic_fixture() {
    let source = include_str!("fixtures/basic.yaml");
    let document = parse(source);
    assert_eq!(document.original(), source);
    let report = document.check().expect("structural check");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.rules_after_match, 0);
}

#[test]
fn accepts_mips_tun_stack_from_flclashx_reference() {
    // FlClashX (MIPS variant) reference core emits `stack: mips` (owner prod
    // config, 2026-12-23); the reference accepts it, so the schema must too.
    let source = include_str!("fixtures/basic.yaml").replace("stack: rips", "stack: mips");
    let document = parse(&source);
    let report = document.check().expect("mips stack accepted");
    assert_eq!(report.unchecked_top_level_fields, 0);
    // An unknown stack value still fails closed.
    let bad = include_str!("fixtures/basic.yaml").replace("stack: rips", "stack: bogus");
    assert!(parse(&bad).check().is_err());
}

#[test]
fn accepts_tun_stack_case_variants_per_reference_unmarshal() {
    // The pinned reference lowercases stack values before matching
    // (constant/tun.go `TUNStack.UnmarshalText` resolves through
    // `StackTypeMapping` with lowercased keys), so `stack: System` is a
    // valid Mihomo config and must not be rejected here (CFG-01 parity,
    // discovered during the P3-C C.1 slice).
    for variant in [
        "stack: System",
        "stack: SyStEm",
        "stack: RIPS",
        "stack: MiXeD",
        "stack: AUTO",
        "stack: Mips",
    ] {
        let source = include_str!("fixtures/basic.yaml").replace("stack: rips", variant);
        let document = parse(&source);
        document
            .check()
            .unwrap_or_else(|err| panic!("{variant} must be accepted: {err}"));
    }
    // `gvisor` stays rejected: D-04 replaces the gvisor/mips lineage
    // with the native RIPS stack (the reference would accept it).
    let gvisor = include_str!("fixtures/basic.yaml").replace("stack: rips", "stack: gvisor");
    assert!(parse(&gvisor).check().is_err());
    let gvisor_ci = include_str!("fixtures/basic.yaml").replace("stack: rips", "stack: gVisor");
    assert!(parse(&gvisor_ci).check().is_err());
}

#[test]
fn accepts_tun_congestion_controller_values_per_reference_validation() {
    // The pinned reference lowercases the value and validates it against
    // the registered mipstack names (sing-tun `NewMipstack`); the Aeris
    // set is {cubic, bbr, bbr3} and `reno` is accepted as a mapped
    // spelling (owner decision 25.12).
    for variant in [
        "congestion-controller: cubic",
        "congestion-controller: bbr",
        "congestion-controller: bbr3",
        "congestion-controller: reno",
        "congestion-controller: BBR",
        "congestion-controller: Bbr3",
        "congestion-controller: CUBIC",
        "congestion-controller: Reno",
    ] {
        let source = include_str!("fixtures/basic.yaml")
            .replace("stack: rips", &format!("stack: rips\n  {variant}"));
        let document = parse(&source);
        document
            .check()
            .unwrap_or_else(|err| panic!("{variant} must be accepted: {err}"));
    }
    // Unknown controllers still fail closed (the reference rejects them
    // too: "invalid TCP congestion control").
    let bad = include_str!("fixtures/basic.yaml").replace(
        "stack: rips",
        "stack: rips\n  congestion-controller: westwood",
    );
    assert!(parse(&bad).check().is_err());
    // A non-string value fails closed.
    let bad = include_str!("fixtures/basic.yaml")
        .replace("stack: rips", "stack: rips\n  congestion-controller: 42");
    assert!(parse(&bad).check().is_err());
}

#[test]
fn accepts_tun_route_exclude_action_values() {
    // `tun.route-exclude-action` — the Aeris exclusion-action
    // extension (11-3c — D-58): the set {drop, direct, pipeline},
    // matched case-insensitively (the house stack/congestion grammar
    // shape). An absent key resolves to the DEFAULTS default `drop`
    // in the semantic layer; the unknown spelling fails closed HERE
    // AND in the semantic layer (the kill-switch precedent — the two
    // layers never disagree).
    for variant in [
        "route-exclude-action: drop",
        "route-exclude-action: direct",
        "route-exclude-action: pipeline",
        "route-exclude-action: DROP",
        "route-exclude-action: Direct",
        "route-exclude-action: PIPELINE",
    ] {
        let source = include_str!("fixtures/basic.yaml")
            .replace("stack: rips", &format!("stack: rips\n  {variant}"));
        let document = parse(&source);
        document
            .check()
            .unwrap_or_else(|err| panic!("{variant} must be accepted: {err}"));
    }
    // An unknown spelling fails closed — the rendered error carries
    // the field name, NEVER the value (D-35; the structural layer
    // reports the bare key — the house `enum_field_ci` shape; the
    // full YAML path rides the semantic-layer refusal, aeris-tun).
    let bad = include_str!("fixtures/basic.yaml")
        .replace("stack: rips", "stack: rips\n  route-exclude-action: bogus");
    let error = parse(&bad).check().expect_err("unknown action refused");
    assert_eq!(error, Error::Shape("route-exclude-action".to_owned()));
    assert!(
        !error.to_string().contains("bogus"),
        "the value never renders"
    );
    // A non-string value fails closed.
    let bad = include_str!("fixtures/basic.yaml")
        .replace("stack: rips", "stack: rips\n  route-exclude-action: 42");
    assert!(parse(&bad).check().is_err());
}

#[test]
fn accepts_kill_switch_modes_per_c5b_contract() {
    // Top-level `kill-switch.mode` with the value set
    // {off, proxy-only, strict, persistent} (C.5b contract, pinned
    // 25.12 before the code); case-insensitive (the house
    // stack/congestion grammar shape).
    for variant in [
        "off",
        "proxy-only",
        "strict",
        "persistent",
        "PROXY-ONLY",
        "Strict",
        "Persistent",
        "Off",
    ] {
        let source = format!(
            "kill-switch:\n  mode: {variant}\n{}",
            include_str!("fixtures/basic.yaml")
        );
        let document = parse(&source);
        let report = document
            .check()
            .unwrap_or_else(|err| panic!("{variant} must be accepted: {err}"));
        assert_eq!(report.unchecked_top_level_fields, 0);
    }
    // A null section is treated as not set (the Aeris `profile`
    // precedent); the DEFAULTS default resolves downstream.
    let source = format!("kill-switch:\n{}", include_str!("fixtures/basic.yaml"));
    let document = parse(&source);
    document.check().expect("null kill-switch treated as unset");
    // An unknown mode fails closed — it never silently selects a
    // weaker policy.
    let bad = format!(
        "kill-switch:\n  mode: permissive\n{}",
        include_str!("fixtures/basic.yaml")
    );
    assert!(parse(&bad).check().is_err());
    // A non-string mode fails closed.
    let bad = format!(
        "kill-switch:\n  mode: 42\n{}",
        include_str!("fixtures/basic.yaml")
    );
    assert!(parse(&bad).check().is_err());
    // A non-mapping section fails closed.
    let bad = format!(
        "kill-switch: strict\n{}",
        include_str!("fixtures/basic.yaml")
    );
    assert!(parse(&bad).check().is_err());
}

#[test]
fn accepts_zapret_section_schema_per_d55() {
    // The ZAPRET-outbound section (CONFIGURATION §7; D-55 closes
    // TBD №3): the full schema shape validates, and `zapret` counts
    // as a CHECKED top-level field.
    let source = format!(
        "zapret:\n  mode: direct-only\n  strategy-mode: strict-split\n  standalone: false\n  cadence-minutes: 15\n  strategies:\n    - id: youtube-discord-standard\n      source: flowseal@25e5ea9\n    - id: custom-1\n      args: [\"--wf-tcp-in=443\", \"--wf-tcp-out=443\", \"--filter-tcp=443\", \"--lua-init=@strategies/fake.lua\", \"--lua-desync=fake\"]\n  lists:\n    include: [\"split-list.txt\"]\n    exclude: [\"exclude-list.txt\"]\n    auto: [\"auto-list.txt\"]\n  engine:\n    ctrack-timeouts: {{ syn: 60, est: 300, fin: 60, udp: 60 }}\n{}",
        include_str!("fixtures/basic.yaml")
    );
    let document = parse(&source);
    let report = document
        .check()
        .expect("the full D-55 schema must validate");
    assert_eq!(report.unchecked_top_level_fields, 0);

    // Every field individually optional (absent = not set; the
    // semantic-layer defaults land in the core bridge 10g-2).
    for partial in [
        "zapret:\n  mode: list-based\n",
        "zapret:\n  strategy-mode: full-bypass\n",
        "zapret:\n  standalone: true\n",
        // cadence-minutes (AUD-T5-13 — D-75): individually optional
        // (absent = the parity default 15 rides the semantic layer).
        "zapret:\n  cadence-minutes: 30\n",
        "zapret:\n  cadence-minutes: 0\n",
        "zapret:\n  strategies: []\n",
        "zapret:\n  lists: {}\n",
        "zapret:\n  engine: {}\n",
        "zapret:\n  engine:\n    ctrack-timeouts: { syn: 1, est: 2, fin: 3, udp: 4 }\n",
    ] {
        let source = format!("{partial}{}", include_str!("fixtures/basic.yaml"));
        let document = parse(&source);
        document
            .check()
            .unwrap_or_else(|err| panic!("{partial:?} must validate: {err}"));
    }
}

#[test]
fn zapret_enums_match_case_insensitively() {
    // The house enum grammar shape (kill-switch/tun precedent).
    for variant in [
        "zapret:\n  mode: DIRECT-ONLY\n",
        "zapret:\n  mode: List-Based\n",
        "zapret:\n  strategy-mode: STRICT-SPLIT\n",
        "zapret:\n  strategy-mode: Full-Bypass\n",
    ] {
        let source = format!("{variant}{}", include_str!("fixtures/basic.yaml"));
        let document = parse(&source);
        document
            .check()
            .unwrap_or_else(|err| panic!("{variant:?} must be accepted: {err}"));
    }
    // Unknown spellings fail closed (D-35) — they never silently
    // select a different scope or strategy application.
    for bad in [
        "zapret:\n  mode: permissive\n",
        "zapret:\n  mode: direct\n",
        "zapret:\n  strategy-mode: split\n",
        "zapret:\n  strategy-mode: bypass\n",
    ] {
        let source = format!("{bad}{}", include_str!("fixtures/basic.yaml"));
        assert!(parse(&source).check().is_err(), "{bad:?} must fail closed");
    }
    // A non-string enum value fails closed.
    let source = format!(
        "zapret:\n  mode: 42\n{}",
        include_str!("fixtures/basic.yaml")
    );
    assert!(parse(&source).check().is_err());
}

#[test]
fn zapret_section_absent_or_null_is_unset() {
    // The kill-switch precedent: an absent or null section is not
    // set (the semantic-layer defaults resolve downstream).
    let document = parse(include_str!("fixtures/basic.yaml"));
    document
        .check()
        .expect("basic fixture carries no zapret section");
    let source = format!("zapret:\n{}", include_str!("fixtures/basic.yaml"));
    let document = parse(&source);
    document
        .check()
        .expect("null zapret section treated as unset");
    // A non-mapping section fails closed.
    let source = format!("zapret: strict\n{}", include_str!("fixtures/basic.yaml"));
    assert!(parse(&source).check().is_err());
}

#[test]
fn zapret_bad_shapes_fail_closed() {
    // Diagnostics carry field paths only (the house discipline).
    let cases = [
        // strategies: not a list
        "zapret:\n  strategies: bogus\n",
        // strategy record: missing id / empty id / non-mapping
        "zapret:\n  strategies:\n    - source: x\n",
        "zapret:\n  strategies:\n    - id: \"\"\n",
        "zapret:\n  strategies:\n    - 42\n",
        // strategy args: empty item / non-string item / non-list
        "zapret:\n  strategies:\n    - id: a\n      args: [\"\"]\n",
        "zapret:\n  strategies:\n    - id: a\n      args: [42]\n",
        "zapret:\n  strategies:\n    - id: a\n      args: bogus\n",
        // lists: non-mapping / non-list member / empty member
        "zapret:\n  lists: bogus\n",
        "zapret:\n  lists:\n    include: bogus\n",
        "zapret:\n  lists:\n    include: [\"\"]\n",
        "zapret:\n  lists:\n    exclude: [42]\n",
        // standalone: non-bool
        "zapret:\n  standalone: yes\n",
        // cadence-minutes (D-75): non-integer shapes fail closed
        // (the parity default 15 + the 5..=120 clamp ride the
        // semantic layer — the structural layer type-checks only)
        "zapret:\n  cadence-minutes: bogus\n",
        "zapret:\n  cadence-minutes: 15.5\n",
        "zapret:\n  cadence-minutes: -5\n",
        // engine: non-mapping / timeouts non-mapping / bad values
        "zapret:\n  engine: bogus\n",
        "zapret:\n  engine:\n    ctrack-timeouts: bogus\n",
        "zapret:\n  engine:\n    ctrack-timeouts: { syn: -1 }\n",
        "zapret:\n  engine:\n    ctrack-timeouts: { syn: 60.5 }\n",
        "zapret:\n  engine:\n    ctrack-timeouts: { syn: 4294967296 }\n",
        "zapret:\n  engine:\n    ctrack-timeouts: { syn: bogus }\n",
    ];
    for case in cases {
        let source = format!("{case}{}", include_str!("fixtures/basic.yaml"));
        assert!(parse(&source).check().is_err(), "{case:?} must fail closed");
    }
    // Null nested fields are treated as not set (the house
    // null-equals-unset discipline).
    let source = format!(
        "zapret:\n  mode: direct-only\n  strategies:\n  lists:\n  engine:\n{}",
        include_str!("fixtures/basic.yaml")
    );
    let document = parse(&source);
    document
        .check()
        .expect("null nested zapret fields treated as unset");
}

#[test]
fn accepts_explicit_null_list_fields_from_flclashx_reference() {
    // FlClashX emits explicit `null` for unused list fields
    // (`direct-nameserver: null`, `nameserver-policy: null`, ...); the
    // reference unmarshals null into an empty slice, so the schema must
    // accept it (owner prod config, 2026-12-23).
    let source = include_str!("fixtures/basic.yaml").replace(
        "  respect-rules: true",
        "  respect-rules: true\n  direct-nameserver: null\n  proxy-server-nameserver: null",
    );
    // Root-level `proxy-providers: null` (FlClashX emits it when no providers
    // are configured) must also pass.
    let source = format!("proxy-providers: null\n{source}");
    let document = parse(&source);
    let report = document.check().expect("null list fields accepted");
    assert_eq!(report.unchecked_top_level_fields, 0);
    // A non-list value for such a field still fails closed.
    let bad = source.replace("direct-nameserver: null", "direct-nameserver: 42");
    assert!(parse(&bad).check().is_err());
}

#[test]
fn accepts_null_discipline_per_d66() {
    // D-66 п.1 (владелец 30.12 «паритет: мягко»): эталонная нулл-
    // семантика (экспериментально сверена с go.yaml.in/yaml/v3
    // v3.0.5 + weak-декодер structure.go:54-59): скаляр-нулл = НЕ
    // задано (дефолт сохраняется); null-ЭЛЕМЕНТ списка = пропуск;
    // скаляр-элемент DNS-списка = строкификация (форма).
    for source in [
        // D2: явный `dns:` null — секция не задана (дефолты).
        "mode: rule\ndns: null",
        // D3: нулл в строго-булевых и enum-полях.
        "mode: rule\nipv6: null\nallow-lan: null",
        "mode: null",
        "mode: rule\nlog-level: null\nfind-process-mode: null",
        "mode: rule\ndns: {enable: null, ipv6: null, respect-rules: null, enhanced-mode: null}",
        "mode: rule\ntun: {enable: null, stack: null, route-exclude-action: null}",
        // D4: нулл-элементы внутри []string (все секции).
        "mode: rule\ndns: {nameserver: [null, 'tls://223.5.5.5:853']}",
        "mode: rule\ntun: {dns-hijack: [null, 'any:53']}",
        "mode: rule\nsniffer: {enable: true, sniffing: [tls], skip-domain: [null, '+.local']}",
        // D5: скаляр-элементы DNS-списков (строкификация формы).
        "mode: rule\ndns: {nameserver: [8080], fake-ip-filter: [42, true]}",
        "mode: rule\ndns: {nameserver-policy: {'+.example.org': [53, tls://223.5.5.5:853]}}",
    ] {
        let document = parse(source);
        document.check().expect("D-66 null discipline");
        assert_eq!(document.original(), source);
    }
    // Не-DNS списки сохраняют установленную строковую форму (отказ
    // целых — прецедент `skip-domain: [1, 2]`); не-строковый
    // скаляр-ЭЛЕМЕНТ не-DNS списка — отказ.
    for bad in [
        "mode: rule\nsniffer:\n  enable: true\n  sniffing: [tls]\n  skip-domain: [1, 2]\n",
        "mode: rule\ntun: {dns-hijack: [42]}",
    ] {
        assert!(parse(bad).check().is_err(), "{bad}");
    }
}

#[test]
fn rejects_invalid_yaml() {
    for source in [
        "mode: [",
        "mode: rule\nmode: global",
        "mode: rule\n---\nmode: direct",
        "mode: !include file.yaml",
    ] {
        assert!(ConfigDocument::parse(source.to_owned()).is_err());
    }
}

#[test]
fn rejects_invalid_root_and_large_input() {
    for source in ["", "{}", "[]", "123"] {
        assert!(ConfigDocument::parse(source.to_owned()).is_err());
    }
    assert!(matches!(
        ConfigDocument::parse(" ".repeat(MAX_INPUT_BYTES + 1)),
        Err(Error::TooLarge)
    ));
}

#[test]
fn rejects_bad_types_and_ports() {
    for source in [
        "mixed-port: 65536",
        "mode: invalid",
        "tun: []",
        "dns: {nameserver: 123}",
        "proxies: [{name: A, type: vless, server: proxy.example, port: 0}]",
    ] {
        assert!(parse(source).check().is_err());
    }
}

#[test]
fn vless_udp_encoding_trio_shapes() {
    // 12-44 P2: mihomo `VlessOption` (vless.go:68-70) — `packet-
    // encoding` (строка) + `xudp`/`packet-addr` (булевы). Shape —
    // ЭТАЖ гейта; sugar-семантика (vless.go:476-487) — слой
    // connect (строгость там).
    for extra in [
        "packet-encoding: xudp",
        "packet-encoding: packetaddr",
        "xudp: true",
        "packet-addr: false",
    ] {
        let source = format!(
            "proxies: [{{name: A, type: vless, uuid: 11111111-2222-3333-4444-555555555555, server: proxy.example, port: 443, {extra}}}]"
        );
        assert!(parse(&source).check().is_ok(), "accepted {extra}");
    }
    for extra in ["packet-encoding: 1", "xudp: sometimes", "packet-addr: 1"] {
        let source = format!(
            "proxies: [{{name: A, type: vless, uuid: 11111111-2222-3333-4444-555555555555, server: proxy.example, port: 443, {extra}}}]"
        );
        assert!(parse(&source).check().is_err(), "rejected {extra}");
    }
}

#[test]
fn accepts_hosts_scalar_list_alias_and_lan_shapes_without_rewriting_source() {
    let source = include_str!("fixtures/hosts.yaml");
    let document = parse(source);
    let report = document.check().expect("host mapping shape");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(document.original().as_bytes(), source.as_bytes());
}

#[test]
fn accepts_omitted_null_and_empty_hosts_mappings() {
    for source in ["mode: rule", "hosts: null", "hosts: {}"] {
        let document = parse(source);
        let report = document.check().expect("optional hosts mapping");
        assert_eq!(report.unchecked_top_level_fields, 0);
        assert_eq!(document.original(), source);
    }
}

#[test]
fn rejects_invalid_hosts_shapes_without_echoing_keys_or_values() {
    for (hosts, path) in [
        ("['private.example']", "hosts"),
        ("private.example", "hosts"),
        ("{'  ': 192.0.2.1}", "hosts.key"),
        ("{private.example: false}", "hosts[]"),
        ("{private.example: null}", "hosts[]"),
        ("{private.example: ''}", "hosts[]"),
        ("{private.example: []}", "hosts[]"),
        (
            "{private.example: {alias: private-target.example}}",
            "hosts[]",
        ),
        ("{private.example: [192.0.2.1, 53]}", "hosts[][]"),
        ("{private.example: [null]}", "hosts[][]"),
        ("{private.example: ['   ']}", "hosts[][]"),
        ("{private.example: [[private-target.example]]}", "hosts[][]"),
        // D-64 п.2 (решение владельца 30.12): грамматика ключа.
        ("{private.example.: 192.0.2.1}", "hosts.key"),
        ("{' lead.example': 192.0.2.1}", "hosts.key"),
        ("{'trail.example ': 192.0.2.1}", "hosts.key"),
        ("{a..b.example: 192.0.2.1}", "hosts.key"),
        ("{a.*.example: 192.0.2.1}", "hosts.key"),
        ("{'*': 192.0.2.1}", "hosts.key"),
        ("{'*.': 192.0.2.1}", "hosts.key"),
        ("{'*.single': 192.0.2.1}", "hosts.key"),
    ] {
        let source = format!("hosts: {hosts}");
        let error = parse(&source).check().expect_err("invalid hosts shape");
        assert_eq!(error, Error::Shape(path.to_owned()));
        assert_eq!(error.to_string(), format!("invalid structure at {path}"));
    }
}

#[test]
fn accepts_hosts_wildcard_keys_d64() {
    // D-64 п.1 (решение владельца 30.12): wildcard-префиксы
    // `*.`/`+.`/`.` валидны; суффикс — домен ≥2 меток.
    let source = "hosts: {'*.wild.example': 192.0.2.1, '+.plus.example': 192.0.2.2, '.dot.example': 192.0.2.3}";
    let document = parse(source);
    let report = document.check().expect("wildcard hosts keys");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(document.original(), source);
}

#[test]
fn invalid_hosts_refresh_preserves_the_last_good_snapshot() {
    let source = include_str!("fixtures/hosts.yaml");
    let store = ProfileStore::new(parse(source), UserRules::default()).expect("profile store");
    let prior = store.current().expect("current snapshot");
    let invalid = "hosts: {private.example: []}";
    assert!(matches!(
        store.refresh_provider(prior.generation(), parse(invalid)),
        Err(StoreError::Invalid(Error::Shape(path))) if path == "hosts[]"
    ));
    let current = store.current().expect("last good snapshot");
    assert!(Arc::ptr_eq(&prior, &current));
    assert_eq!(current.original(), source);
}

#[test]
fn checks_fallback_filter_shapes_and_preserves_source() {
    let source = include_str!("fixtures/fallback-filter.yaml");
    let document = parse(source);
    let report = document
        .check()
        .expect("fallback filter shape and CIDR checks");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(document.original().as_bytes(), source.as_bytes());
}

#[test]
fn accepts_omitted_null_and_empty_fallback_filters() {
    for source in [
        "dns: {}",
        "dns: {fallback-filter: null}",
        "dns: {fallback-filter: {}}",
        "dns: {fallback: ['https://backup.example/dns-query'], fallback-filter: {geoip: null, geoip-code: null, ipcidr: null, domain: null, geosite: null}}",
        "dns: {fallback-filter: {geoip-code: '', ipcidr: [], domain: [], geosite: []}}",
        "dns: {fallback-filter: {domain: [''], geosite: [''], provider-extra: {shape: null}}}",
        // D-66 п.1 (D4/D5, owner 30.12): null elements skip;
        // scalar elements stringify (DNS lists).
        "dns: {fallback-filter: {ipcidr: [null], domain: [53], geosite: [true]}}",
    ] {
        let document = parse(source);
        document.check().expect("optional fallback filter shape");
        assert_eq!(document.original(), source);
    }
}

#[test]
fn rejects_invalid_fallback_filter_shapes_without_echoing_values() {
    for (filter, path) in [
        (
            "['https://private.example/probe?token=fixture']",
            "dns.fallback-filter",
        ),
        ("{geoip: 'false'}", "dns.fallback-filter.geoip"),
        ("{geoip-code: 53}", "dns.fallback-filter.geoip-code"),
        ("{ipcidr: false}", "dns.fallback-filter.ipcidr"),
        // D-66 п.1: `{ipcidr: [null]}` и `{domain: [53]}` БОЛЬШЕ НЕ
        // отказы — null-элементы пропускаются, скаляры строкифицируются
        // (переехали в принимает-тест выше).
        ("{domain: private.example}", "dns.fallback-filter.domain"),
        ("{geosite: {name: private}}", "dns.fallback-filter.geosite"),
        (
            "{geosite: [[private.example]]}",
            "dns.fallback-filter.geosite[]",
        ),
    ] {
        let source = format!("dns: {{fallback-filter: {filter}}}");
        let error = parse(&source)
            .check()
            .expect_err("invalid fallback filter shape");
        assert_eq!(error, Error::Shape(path.to_owned()));
        assert_eq!(error.to_string(), format!("invalid structure at {path}"));
    }
}

#[test]
fn validates_fallback_cidr_prefixes_only_with_configured_resolvers() {
    let dormant = "fallback-filter: {ipcidr: ['private.example/24']}";
    for source in [
        format!("dns: {{{dormant}}}"),
        format!("dns: {{fallback: [], {dormant}}}"),
    ] {
        let document = parse(&source);
        document
            .check()
            .expect("dormant filter preserves CIDR strings");
        assert_eq!(document.original(), source);
    }
    for ipcidr in ["private.example/24", "192.0.2.7/33", "2001:db8::7/129"] {
        let source = format!(
            "dns: {{fallback: ['https://backup.example/dns-query'], fallback-filter: {{ipcidr: ['{ipcidr}']}}}}"
        );
        let error = parse(&source).check().expect_err("invalid configured CIDR");
        assert_eq!(
            error,
            Error::Shape("dns.fallback-filter.ipcidr[]".to_owned())
        );
        assert_eq!(
            error.to_string(),
            "invalid structure at dns.fallback-filter.ipcidr[]"
        );
    }
}

#[test]
fn rejects_invalid_fallback_refresh_and_retains_the_last_good_snapshot() {
    let source = include_str!("fixtures/fallback-filter.yaml");
    let store = ProfileStore::new(parse(source), UserRules::default()).expect("profile store");
    let prior = store.current().expect("current snapshot");
    let invalid = source.replace("192.0.2.17/24", "192.0.2.17/33");
    assert!(matches!(
        store.refresh_provider(prior.generation(), parse(&invalid)),
        Err(StoreError::Invalid(Error::Shape(path))) if path == "dns.fallback-filter.ipcidr[]"
    ));
    let current = store.current().expect("last good snapshot");
    assert!(Arc::ptr_eq(&prior, &current));
    assert_eq!(current.original(), source);
}

#[test]
fn accepts_nameserver_policy_scalars_and_lists_without_rewriting_source() {
    let source = include_str!("fixtures/nameserver-policy.yaml");
    let document = parse(source);
    let report = document.check().expect("policy shape");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(document.original().as_bytes(), source.as_bytes());
}

#[test]
fn accepts_empty_optional_nameserver_policy_shapes() {
    for source in [
        "dns: {}",
        "dns: {nameserver-policy: null}",
        "dns: {nameserver-policy: {}}",
        "dns: {nameserver-policy: {disabled.example: []}}",
        // D-66 п.1 (D4/D5): null elements skip; scalars stringify.
        "dns: {nameserver-policy: {disabled.example: [null]}}",
        "dns: {nameserver-policy: {disabled.example: [tls://resolver.example, 53, true]}}",
    ] {
        let document = parse(source);
        document.check().expect("empty policy shape");
        assert_eq!(document.original(), source);
    }
}

#[test]
fn rejects_invalid_nameserver_policy_shapes_without_echoing_selectors_or_values() {
    for (policy, path) in [
        (
            "['https://private.example/probe?token=fixture']",
            "dns.nameserver-policy",
        ),
        ("false", "dns.nameserver-policy"),
        (
            "{\"   \": tls://resolver.example}",
            "dns.nameserver-policy.key",
        ),
        // M-15а (в, срез 14): ведущий/хвостовой пробел ключа — отказ
        // (паритет `ValidAndSplitDomain` domain.go:42-49; кавычки
        // сохраняют пробелы в flow-скеляре YAML).
        (
            "{' private.example': tls://resolver.example}",
            "dns.nameserver-policy.key",
        ),
        (
            "{'private.example ': tls://resolver.example}",
            "dns.nameserver-policy.key",
        ),
        ("{private.example: null}", "dns.nameserver-policy[]"),
        ("{private.example: 53}", "dns.nameserver-policy[]"),
        ("{private.example: '  '}", "dns.nameserver-policy[]"),
        (
            "{private.example: {url: 'tls://private.example'}}",
            "dns.nameserver-policy[]",
        ),
        // D-66 п.1: скаляр/нулл элементы СПИСКА больше не отказы
        // (строкификация/пропуск — переехали в принимает-тест выше);
        // пустые строки и вложенные списки — по-прежнему отказы.
        ("{private.example: ['']}", "dns.nameserver-policy[][]"),
        (
            "{private.example: [[tls://resolver.example]]}",
            "dns.nameserver-policy[][]",
        ),
    ] {
        let source = format!("dns: {{nameserver-policy: {policy}}}");
        let error = parse(&source).check().expect_err("invalid policy shape");
        assert_eq!(error, Error::Shape(path.to_owned()));
        assert_eq!(error.to_string(), format!("invalid structure at {path}"));
    }
}

#[test]
fn nameserver_policy_pairs_ride_document_order() {
    // D11 (срез 12-37, решение владельца 30.12): the order walk
    // recovers the DOCUMENT key order the sorted decode loses (the
    // reference orderedmap walk, config.go:1345-1346). The fixture
    // document order differs from the sorted order on purpose.
    let document = parse(include_str!("fixtures/nameserver-policy.yaml"));
    let pairs = document
        .nameserver_policy_pairs()
        .expect("the fixture carries the section");
    let keys: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "rule-set:OfficeRules",
            "GeoSite:category-local,private",
            "+.services.example",
            "single.example",
        ]
    );
}

#[test]
fn proxy_server_policy_pairs_ride_document_order() {
    // M-15б-1 (срез 15): D11 для ВТОРОГО ключа — эталонный
    // orderedmap-набор несёт оба (config.go:246-248); обход
    // собирает их НЕЗАВИСИМО одним проходом.
    let document =
        parse("dns: {proxy-server-nameserver-policy: {z.example: 1.1.1.1, a.example: 2.2.2.2}}");
    let keys: Vec<&str> = document
        .proxy_server_policy_pairs()
        .expect("the pairs")
        .iter()
        .map(|(key, _)| key.as_str())
        .collect();
    assert_eq!(keys, vec!["z.example", "a.example"]);
    // Первый ключ отсутствует — второй читается независимо.
    assert!(document.nameserver_policy_pairs().is_none());
    // Mismatch-формы читаются как ABSENT (дисциплина обхода).
    for source in [
        "dns: {proxy-server-nameserver-policy: null}",
        "dns: {proxy-server-nameserver-policy: 42}",
        "dns: {proxy-server-nameserver-policy: [a]}",
    ] {
        let document = parse(source);
        assert!(document.proxy_server_policy_pairs().is_none(), "{source}");
    }
    // Пустая карта — SOME (пусто): секция встречена.
    let document = parse("dns: {proxy-server-nameserver-policy: {}}");
    assert_eq!(document.proxy_server_policy_pairs(), Some(&[][..]));
    // Оба ключа в одном документе — порядок каждого свой.
    let document = parse(
        "dns: {nameserver-policy: {n2.example: 2}, proxy-server-nameserver-policy: {p2.example: 1, p1.example: 3}}",
    );
    let proxy_keys: Vec<&str> = document
        .proxy_server_policy_pairs()
        .expect("proxy pairs")
        .iter()
        .map(|(key, _)| key.as_str())
        .collect();
    assert_eq!(proxy_keys, vec!["p2.example", "p1.example"]);
    assert!(document.nameserver_policy_pairs().is_some());
}

#[test]
fn nameserver_policy_order_walk_reads_mismatches_as_absent() {
    // The walk is order-recovery only: every shape mismatch on the
    // way reads as None (the structural gate and the mappers own the
    // shape errors — the sorted decode stays their source).
    for source in [
        "mode: rule",
        "dns: {}",
        "dns: null",
        "dns: 42",
        "dns: [a]",
        "dns: {nameserver-policy: null}",
        "dns: {nameserver-policy: 42}",
        "dns: {nameserver-policy: [a]}",
    ] {
        let document = parse(source);
        assert!(document.nameserver_policy_pairs().is_none(), "{source}");
    }
    // An empty mapping reads as SOME (empty) — the section was met.
    let document = parse("dns: {nameserver-policy: {}}");
    assert_eq!(document.nameserver_policy_pairs(), Some(&[][..]));
    // The flow style keeps the document order.
    let document = parse("dns: {nameserver-policy: {z.example: 1.1.1.1, a.example: 2.2.2.2}}");
    let keys: Vec<&str> = document
        .nameserver_policy_pairs()
        .expect("the pairs")
        .iter()
        .map(|(key, _)| key.as_str())
        .collect();
    assert_eq!(keys, vec!["z.example", "a.example"]);
}

#[test]
fn invalid_nameserver_policy_refresh_preserves_the_last_good_snapshot() {
    let source = include_str!("fixtures/nameserver-policy.yaml");
    let store = ProfileStore::new(parse(source), UserRules::default()).expect("profile store");
    let prior = store.current().expect("current snapshot");
    let invalid = "dns: {nameserver-policy: {private.example: ['']}}";
    assert!(matches!(
        store.refresh_provider(prior.generation(), parse(invalid)),
        Err(StoreError::Invalid(Error::Shape(field))) if field == "dns.nameserver-policy[][]"
    ));
    let current = store.current().expect("last good snapshot");
    assert!(Arc::ptr_eq(&prior, &current));
    assert_eq!(current.original(), source);
}

#[test]
fn checks_synthetic_group_health_profile_and_preserves_source() {
    let source = include_str!("fixtures/group-health.yaml");
    let document = parse(source);
    let report = document.check().expect("health field shape and references");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(document.original().as_bytes(), source.as_bytes());
    assert_eq!(
        document
            .preview_rules(&UserRules::default())
            .collect::<Vec<_>>(),
        ["DOMAIN,service.example,Selected", "MATCH,Measured"]
    );
}

#[test]
fn rejects_invalid_group_health_shapes_without_echoing_values() {
    for (field, value) in [
        ("url", "['https://secret.example/probe?token=fixture']"),
        ("interval", "'300'"),
        ("interval", "-1"),
        ("interval", "9223372036854775808"),
        ("timeout", "true"),
        ("timeout", "0.5"),
        ("timeout", "-1"),
        ("lazy", "'false'"),
        ("tolerance", "-1"),
        ("tolerance", "65536"),
        ("tolerance", "'50'"),
    ] {
        let source = format!(
            "proxy-groups: [{{name: Measured, type: url-test, proxies: [DIRECT], {field}: {value}}}]"
        );
        let error = parse(&source).check().expect_err("invalid health field");
        assert_eq!(error, Error::Shape(format!("proxy-groups[].{field}")));
        assert_eq!(
            error.to_string(),
            format!("invalid structure at proxy-groups[].{field}")
        );
    }
}

#[test]
fn health_fields_keep_zero_and_empty_values_and_scope_tolerance() {
    let source = "proxy-groups:\n  - {name: One, type: url-test, proxies: [DIRECT], url: '', interval: 0, timeout: 0, lazy: false, tolerance: 0}\n  - {name: Two, type: url-test, proxies: [One], tolerance: 65535}\n  - {name: Three, type: load-balance, proxies: [Two], tolerance: [opaque], strategy: round-robin}";
    parse(source).check().expect("supported boundary shapes");
}

#[test]
fn rejects_invalid_membership_field_shapes() {
    // 12-20: the include-all family — булевы; filter/exclude-filter/
    // empty-fallback — строки (строгий форм-прецедент; строковые
    // принуждения WeaklyTypedInput эталона не повторяются).
    for (field, value) in [
        ("include-all", "'yes'"),
        ("include-all", "1"),
        ("include-all-proxies", "1"),
        ("include-all-providers", "[true]"),
        ("filter", "42"),
        ("exclude-filter", "['(?i)a']"),
        ("empty-fallback", "7"),
    ] {
        let source = format!(
            "proxy-groups: [{{name: A, type: select, proxies: [DIRECT], {field}: {value}}}]"
        );
        let error = parse(&source)
            .check()
            .expect_err("invalid membership field");
        assert_eq!(error, Error::Shape(format!("proxy-groups[].{field}")));
    }
}

#[test]
fn membership_fields_accept_the_owner_profile_forms() {
    // 12-20: формы профиля владельца (FlClashX): include-all: true,
    // `filter: '(?i)(...)'`, пустой явный список, явный
    // empty-fallback — структурный гейт пропускает (семантика
    // членства — слой сборки aeris-core).
    let source = "proxies:\n  - {name: n1, type: socks5, server: 192.0.2.1, port: 1080}\n\
                  proxy-groups:\n  - {name: Auto, type: load-balance, proxies: [], include-all: true, filter: '(?i)(n)'}\n  - {name: Rest, type: load-balance, proxies: [], include-all: true, exclude-filter: '(?i)(n)'}\n  - {name: Sel, type: select, proxies: [Auto], empty-fallback: DIRECT}";
    parse(source).check().expect("membership shapes pass");
}

#[test]
fn invalid_group_health_refresh_preserves_the_previous_snapshot() {
    let source = include_str!("fixtures/group-health.yaml");
    let store = ProfileStore::new(parse(source), UserRules::default()).expect("profile store");
    let prior = store.current().expect("current snapshot");
    let invalid = source.replace("timeout: 4200", "timeout: invalid");
    assert!(matches!(
        store.refresh_provider(prior.generation(), parse(&invalid)),
        Err(StoreError::Invalid(Error::Shape(field))) if field == "proxy-groups[].timeout"
    ));
    assert!(Arc::ptr_eq(
        &prior,
        &store.current().expect("preserved snapshot")
    ));
}

#[test]
fn rejects_dangling_and_cyclic_dependencies() {
    let missing = "proxy-groups: [{name: A, type: select, proxies: [B]}]";
    assert!(matches!(parse(missing).check(), Err(Error::Reference(_))));
    let cyclic = "proxy-groups: [{name: A, type: select, proxies: [B]}, {name: B, type: select, proxies: [A]}]";
    assert_eq!(parse(cyclic).check(), Err(Error::Cycle));
    let self_cycle = "proxy-groups: [{name: A, type: select, proxies: [A]}]";
    assert_eq!(parse(self_cycle).check(), Err(Error::Cycle));
}

#[test]
fn duplicate_names_and_rule_references_fail() {
    let duplicate = "proxy-groups: [{name: A, type: select}, {name: A, type: select}]";
    assert_eq!(parse(duplicate).check(), Err(Error::DuplicateName));
    for source in [
        "rules: ['MATCH,Missing']",
        "rules: ['RULE-SET,Missing,DIRECT']",
        "proxy-groups: [{name: A, type: select, use: [Missing]}]",
    ] {
        assert!(matches!(parse(source).check(), Err(Error::Reference(_))));
    }
}

#[test]
fn global_rule_target_requires_a_declared_group() {
    // 12-39 C11 (owner Q10 «Отклонять на гейте»): GLOBAL rides as a
    // rule target only with a DECLARED GLOBAL group. The reference
    // creates GLOBAL implicitly (config.go:980-993) — the owner
    // decision is stricter (в согласовании с C10).
    let declared = concat!(
        "proxies:\n",
        "  - {name: A, type: socks5, server: proxy.example, port: 1080, dialer-proxy: GLOBAL}\n",
        "proxy-groups:\n",
        "  - {name: GLOBAL, type: select, proxies: [DIRECT]}\n",
        "rules: ['MATCH,GLOBAL']",
    );
    parse(declared)
        .check()
        .expect("valid GLOBAL group reference");
    // The implicit spelling (no declared GLOBAL) — refused.
    let implicit = "rules: ['MATCH,GLOBAL']";
    assert_eq!(
        parse(implicit).check(),
        Err(Error::Reference("rules[].target".to_owned()))
    );
    // The proxy-level dialer-proxy onto GLOBAL is NOT a rule target —
    // the implicit-GLOBAL reference keeps working there.
    let dialer_only = concat!(
        "proxies:\n",
        "  - {name: A, type: socks5, server: proxy.example, port: 1080, dialer-proxy: GLOBAL}\n",
    );
    parse(dialer_only)
        .check()
        .expect("proxy dialer-proxy on GLOBAL");
}

#[test]
fn naive_type_is_refused() {
    // 12-39 C2 (owner Q6 «Отклонить все три»): `naive` is NOT a mihomo
    // type (adapter/parser.go:226-228) — the same refusal as any
    // unknown type.
    let source = "proxies: [{name: A, type: naive, server: proxy.example, port: 443}]";
    assert_eq!(
        parse(source).check(),
        Err(Error::Shape("proxies[].type".to_owned()))
    );
}

#[test]
fn reserved_default_provider_name_is_refused() {
    // 12-39 C14 (owner Q6): `default` — the reserved proxy-provider
    // name (provider.go:28; the refusal rides config.go:937-939).
    assert_eq!(
        parse("proxy-providers: {default: {}}").check(),
        Err(Error::Shape("proxy-providers".to_owned()))
    );
    // Rule-providers are NOT checked by the reference — parity of the
    // check area: a rule-provider named `default` passes.
    let rule_side = "rule-providers: {default: {type: inline, behavior: classical, payload: [DOMAIN-SUFFIX,example.org]}}\n\
                     rules: ['RULE-SET,default,DIRECT']";
    parse(rule_side)
        .check()
        .expect("rule-provider name is not reserved");
}

#[test]
fn group_dialer_proxy_is_refused_at_the_gate() {
    // 12-39 C23a (owner Q6): the GROUP-level `dialer-proxy` is
    // refused. The reference only logs the key (parser.go:68-70 —
    // the value is ignored); the owner decision is stricter.
    let group = "proxy-groups: [{name: A, type: select, proxies: [DIRECT], dialer-proxy: B}]";
    assert_eq!(
        parse(group).check(),
        Err(Error::Shape("proxy-groups[].dialer-proxy".to_owned()))
    );
    // A null value — still refused (the reference checks the key
    // presence, not the value).
    let null = "proxy-groups: [{name: A, type: select, proxies: [DIRECT], dialer-proxy: null}]";
    assert!(parse(null).check().is_err());
    // The PROXY-level dialer-proxy stays (the cascade — base.go:193-207).
    let proxy_level = concat!(
        "proxies:\n",
        "  - {name: A, type: socks5, server: proxy.example, port: 1080, dialer-proxy: B}\n",
        "  - {name: B, type: socks5, server: proxy2.example, port: 1081}\n",
    );
    parse(proxy_level)
        .check()
        .expect("proxy-level dialer-proxy");
}

#[test]
fn hysteria2_accepts_a_port_range_without_the_scalar_port() {
    // 12-39 C3 (owner Q7 «Ослабить по типам»): hysteria2 carries a
    // port range instead of the scalar port (hysteria2.go:240-268).
    let ranged =
        "proxies: [{name: H, type: hysteria2, server: proxy.example, ports: '443,46000-47000'}]";
    parse(ranged).check().expect("hysteria2 ports form");
    // Port==0 rides ONLY together with a range.
    let zero =
        "proxies: [{name: H, type: hysteria2, server: proxy.example, port: 0, ports: '443'}]";
    parse(zero).check().expect("port zero with a range");
    // No port and no range — refused (the reference: invalid port).
    let bare = "proxies: [{name: H, type: hysteria2, server: proxy.example}]";
    assert_eq!(
        parse(bare).check(),
        Err(Error::Shape("proxies[].port".to_owned()))
    );
    // Port==0 without a range — refused.
    let zero_bare = "proxies: [{name: H, type: hysteria2, server: proxy.example, port: 0}]";
    assert!(parse(zero_bare).check().is_err());
    // `ports` is a string (the strict shape — documented divergence).
    let bad_ports =
        "proxies: [{name: H, type: hysteria2, server: proxy.example, port: 443, ports: 443}]";
    assert_eq!(
        parse(bad_ports).check(),
        Err(Error::Shape("proxies[].ports".to_owned()))
    );
}

#[test]
fn wireguard_accepts_peers_without_top_level_server_port() {
    // 12-39 C3 (owner Q7): wireguard carries the address through
    // peers[] (the single-peer connect form, wireguard.go:378-385).
    let peers = concat!(
        "proxies:\n",
        "  - name: W\n",
        "    type: wireguard\n",
        "    private-key: c2VjcmV0\n",
        "    public-key: cHVibGlj\n",
        "    peers:\n",
        "      - {public-key: cGVlcg, server: peer.example, port: 51820}\n",
    );
    parse(peers).check().expect("wireguard peers form");
    // Without peers — the server/port stay strict.
    let bare = "proxies: [{name: W, type: wireguard, private-key: c2VjcmV0, public-key: cHVibGlj}]";
    assert_eq!(
        parse(bare).check(),
        Err(Error::Shape("proxies[].server".to_owned()))
    );
}

#[test]
fn nested_rule_set_with_a_missing_provider_is_a_load_error() {
    // 12-39 C17 (owner Q11 «Ошибка загрузки»): a nested RULE-SET with
    // a missing provider is a LOAD ERROR (the reference collects
    // ProviderNames() through the logic tree — logic.go:252-257; the
    // refusal rides config.go:1123-1127).
    let logic = "rule-providers: {ok: {}}\n\
                 rules: ['AND,(RULE-SET,ok,DIRECT),(RULE-SET,missing,DIRECT),DIRECT']";
    assert_eq!(
        parse(logic).check(),
        Err(Error::Reference("rules[].RULE-SET".to_owned()))
    );
    // A nested provider that EXISTS passes.
    let ok_logic = "rule-providers: {ok: {}}\n\
                    rules: ['AND,(RULE-SET,ok,DIRECT),(DOMAIN,example.org,DIRECT),DIRECT']";
    parse(ok_logic).check().expect("nested rule-set present");
    // SUB-RULE recursion: a referenced set carrying a missing provider.
    let sub = concat!(
        "rule-providers: {ok: {}}\n",
        "sub-rules:\n",
        "  s:\n",
        "    - AND,(RULE-SET,missing,DIRECT),DIRECT\n",
        "rules: ['SUB-RULE,(DOMAIN,example.org),s','MATCH,DIRECT']",
    );
    assert_eq!(
        parse(sub).check(),
        Err(Error::Reference("rules[].RULE-SET".to_owned()))
    );
    // An UNREFERENCED set is checked too (the reference parses every
    // declared set — config.go:1037-1059).
    let orphan = "sub-rules:\n  s:\n    - RULE-SET,missing,DIRECT\nrules: ['MATCH,DIRECT']";
    assert_eq!(
        parse(orphan).check(),
        Err(Error::Reference("rules[].RULE-SET".to_owned()))
    );
    // A domain literally equal to «RULE-SET» is not a false trigger
    // (the reference-token boundary check).
    let literal = "rules: ['AND,(DOMAIN,RULE-SET,DIRECT),DIRECT']";
    parse(literal)
        .check()
        .expect("literal domain is not a rule-set reference");
}

#[test]
fn sub_rule_set_cycles_do_not_stall_the_gate() {
    // 12-39 C17: the visited-set guard bounds the recursion — set
    // CYCLES stay with the chain compilation (the grammar domain).
    let cycle = concat!(
        "sub-rules:\n",
        "  a:\n    - SUB-RULE,(DOMAIN,x.org),b\n",
        "  b:\n    - SUB-RULE,(DOMAIN,y.org),a\n",
        "rules: ['SUB-RULE,(DOMAIN,x.org),a','MATCH,DIRECT']",
    );
    parse(cycle)
        .check()
        .expect("set cycles ride chain compilation");
}

#[test]
fn rejects_implicit_global_as_a_group_member() {
    let source = "proxy-groups: [{name: A, type: select, proxies: [GLOBAL]}]";
    assert_eq!(
        parse(source).check(),
        Err(Error::Reference("proxy-groups[].proxies[]".to_owned()))
    );
}

#[test]
fn global_group_does_not_allow_duplicate_or_reserved_names() {
    for source in [
        "proxies: [{name: GLOBAL, type: socks5, server: proxy.example, port: 1080}]",
        concat!(
            "proxy-groups:\n",
            "  - {name: GLOBAL, type: select, proxies: [DIRECT]}\n",
            "  - {name: GLOBAL, type: select, proxies: [REJECT]}\n",
        ),
        "proxy-groups: [{name: DIRECT, type: select, proxies: [REJECT]}]",
    ] {
        assert_eq!(parse(source).check(), Err(Error::DuplicateName), "{source}");
    }
}

#[test]
fn rejects_cycles_through_an_explicit_global_group() {
    let self_cycle = "proxy-groups: [{name: GLOBAL, type: select, proxies: [GLOBAL]}]";
    let mutual_cycle = concat!(
        "proxy-groups:\n",
        "  - {name: A, type: select, proxies: [GLOBAL]}\n",
        "  - {name: GLOBAL, type: select, proxies: [A]}\n",
    );
    for source in [self_cycle, mutual_cycle] {
        assert_eq!(parse(source).check(), Err(Error::Cycle), "{source}");
    }
}

#[test]
fn reports_unchecked_fields_and_unreachable_rules() {
    let report = parse("mode: rule\ncustom: true\nrules: ['MATCH,DIRECT', 'AND,opaque']")
        .check()
        .expect("structural check");
    assert_eq!(report.unchecked_top_level_fields, 1);
    assert_eq!(report.unchecked_rule_matchers, 1);
    assert_eq!(report.rules_after_match, 1);
}

#[test]
fn accepts_mihomo_rule_options_without_rewriting_rules() {
    let source = concat!(
        "rule-providers: {example: {}}\nrules:\n",
        "  - IP-CIDR, 192.0.2.0/24, DIRECT, no-resolve\n",
        "  - ip-cidr6,2001:db8::/32,DIRECT,src,no-resolve\n",
        "  - GEOIP,US,DIRECT,src\n",
        "  - IP-ASN,64496,DIRECT,no-resolve,src\n",
        "  - RULE-SET,example,DIRECT,no-resolve\n",
        "  - match,DIRECT",
    );
    let document = parse(source);
    let user = UserRules::parse("['IP-CIDR,198.51.100.0/24,REJECT,src']").expect("user rules");
    let report = document
        .check_with_user_rules(Some(&user))
        .expect("structural rule check");
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(document.original(), source);
    assert_eq!(
        document.preview_rules(&user).nth(2),
        Some("ip-cidr6,2001:db8::/32,DIRECT,src,no-resolve")
    );
}

#[test]
fn rejects_unrecognized_or_misplaced_options_for_checked_rules() {
    // Deliberate strictness (окончательное решение владельца 30.12,
    // D-63, срез 12-29 / C16):
    // the reference ignores irrelevant `no-resolve`/`src` options on
    // DOMAIN/GEOSITE/PROCESS-* rules, and the Aeris routing layer accepts
    // them; the config gate rejects them here, fail-closed. PARITY §5.
    for rule in [
        "DOMAIN,example.org,DIRECT,unexpected,garbage",
        "domain,example.org,DIRECT,no-resolve",
        "PROCESS-NAME,process.exe,DIRECT,src",
        "GEOSITE,example,DIRECT,no-resolve",
        "IP-CIDR,192.0.2.0/24,DIRECT,",
        "IP-ASN,64496,DIRECT,no-resolve,unknown",
        "IP-CIDR6,2001:db8::/32,DIRECT,NO-RESOLVE",
        "IP-CIDR,192.0.2.0/24,DIRECT,\tno-resolve",
        "IP-CIDR,192.0.2.0/24,DIRECT,\u{00a0}src",
        "RULE-SET,example,DIRECT,unknown",
    ] {
        let source = format!("rule-providers: {{example: {{}}}}\nrules: ['{rule}']");
        let expected = Error::Shape("rules[].options".to_owned());
        assert_eq!(parse(&source).check(), Err(expected.clone()), "{rule}");
        let user = UserRules::parse(&format!("['{rule}']")).expect("user rules");
        let document = parse("rule-providers: {example: {}}\nrules: ['MATCH,DIRECT']");
        assert_eq!(document.check_with_user_rules(Some(&user)), Err(expected));
    }
}

#[test]
fn match_ignores_trailing_arguments_like_the_reference() {
    // Reference parity (срез 12-27, C15; base.go:52-55): MATCH consumes the
    // target and silently drops trailing parts. The gate used to reject them
    // — stricter than BOTH the reference and Aeris's own routing layer (which
    // already drops the tail).
    assert!(parse("rules: ['MATCH,DIRECT']").check().is_ok());
    assert!(parse("rules: ['MATCH,DIRECT,лишний']").check().is_ok());
    assert!(parse("rules: ['MATCH,DIRECT,a,b,c']").check().is_ok());
    // A missing or empty target is still rejected.
    assert!(parse("rules: ['MATCH']").check().is_err());
    assert!(parse("rules: ['MATCH,']").check().is_err());
    // The target itself is still validated against graph/builtins.
    assert_eq!(
        parse("rules: ['MATCH,НЕТ-ТАКОГО,']").check(),
        Err(Error::Reference("rules[].target".to_owned()))
    );
}

#[test]
fn cidr_aliases_accept_both_address_families_and_preserve_host_bits() {
    let source = concat!(
        "rules:\n",
        "  - IP-CIDR6,192.0.2.7/24,DIRECT\n",
        "  - IP-CIDR,2001:db8::7/32,DIRECT\n",
        "  - IP-CIDR,0.0.0.0/0,DIRECT\n",
        "  - IP-CIDR6,::ffff:192.0.2.7/128,DIRECT",
    );
    let document = parse(source);
    let report = document.check().expect("structural CIDR check");
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(document.original(), source);
}

#[test]
fn rejects_invalid_ip_prefixes_without_echoing_payload() {
    for rule in [
        "IP-CIDR,secret-value/24,DIRECT",
        "IP-CIDR,192.0.2.1,DIRECT",
        "IP-CIDR,192.0.2.1/33,DIRECT",
        "IP-CIDR6,2001:db8::1/129,DIRECT",
        "IP-CIDR6,fe80::1%eth0/64,DIRECT",
        "IP-CIDR,192.0.2.1/024,DIRECT",
        "IP-CIDR,192.0.2.1/+24,DIRECT",
        "IP-CIDR6,::/-1,DIRECT",
        "IP-CIDR,\t192.0.2.1/24,DIRECT",
        "IP-CIDR6,\u{00a0}2001:db8::/32,DIRECT",
    ] {
        let source = format!("rules: ['{rule}']");
        let expected = Error::Shape("rules[].IP-CIDR".to_owned());
        assert_eq!(parse(&source).check(), Err(expected.clone()), "{rule}");
        let user = UserRules::parse(&format!("['{rule}']")).expect("user rules");
        let document = parse("rules: ['MATCH,DIRECT']");
        assert_eq!(document.check_with_user_rules(Some(&user)), Err(expected));
    }
}

#[test]
fn user_rules_precede_provider_without_mutation() {
    let source = "rules: ['DOMAIN,example.org,DIRECT', 'MATCH,DIRECT']";
    let document = parse(source);
    let user = UserRules::parse("['DOMAIN,example.org,REJECT']").expect("user rules");
    let rules: Vec<_> = document.preview_rules(&user).collect();
    assert_eq!(
        rules,
        [
            "DOMAIN,example.org,REJECT",
            "DOMAIN,example.org,DIRECT",
            "MATCH,DIRECT",
        ]
    );
    assert_eq!(document.original(), source);
}

#[test]
fn disabled_user_rules_do_not_affect_validation_or_order() {
    let document = parse("rules: ['DOMAIN,provider.example,DIRECT', 'MATCH,DIRECT']");
    let user = UserRules::from_entries(vec![
        UserRule::new("MATCH,DIRECT".to_owned(), false).expect("entry"),
        UserRule::new("DOMAIN,user.example,REJECT".to_owned(), true).expect("entry"),
        UserRule::new("DOMAIN,disabled.example,Unknown".to_owned(), false).expect("entry"),
        UserRule::new(
            "AND,((DOMAIN,unchecked.example),(NETWORK,TCP)),DIRECT".to_owned(),
            false,
        )
        .expect("entry"),
    ])
    .expect("user rules");
    let report = document
        .check_with_user_rules(Some(&user))
        .expect("structural check");
    assert_eq!(report.user_rules_after_match, 0);
    assert_eq!(report.rules_after_match, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(
        document.preview_rules(&user).collect::<Vec<_>>(),
        [
            "DOMAIN,user.example,REJECT",
            "DOMAIN,provider.example,DIRECT",
            "MATCH,DIRECT",
        ]
    );
    assert_eq!(user.entries().len(), 4);
    assert!(!user.entries()[0].enabled());
    assert_eq!(user.entries()[0].text(), "MATCH,DIRECT");
}

#[test]
fn parses_legacy_user_rules_as_enabled_without_accepting_a_new_yaml_format() {
    let user =
        UserRules::parse("['DOMAIN,user.example,DIRECT', 'MATCH,DIRECT']").expect("legacy rules");
    assert!(user.entries().iter().all(UserRule::enabled));
    assert!(UserRules::parse("[{text: 'MATCH,DIRECT', enabled: false}]").is_err());
    assert!(UserRules::parse("['missing-separator']").is_err());
    assert!(UserRule::new("missing-separator".to_owned(), false).is_err());
}

#[test]
fn typed_user_rules_enforce_entry_and_aggregate_byte_limits() {
    fn text(bytes: usize) -> String {
        let mut text = "s".repeat(bytes - 1);
        text.push(',');
        text
    }

    assert!(matches!(
        UserRule::new(text(MAX_INPUT_BYTES + 1), false),
        Err(Error::TooLarge)
    ));
    let entry = UserRule::new(text(MAX_INPUT_BYTES), false).expect("entry at byte limit");
    let exact = UserRules::from_entries(vec![entry.clone(), entry.clone()]);
    assert!(exact.is_ok());
    drop(exact);
    let extra = UserRule::new(",".to_owned(), false).expect("disabled entry");
    assert!(matches!(
        UserRules::from_entries(vec![entry.clone(), entry, extra]),
        Err(Error::TooLarge)
    ));
}

#[test]
fn typed_user_rules_enforce_entry_count_without_excluding_disabled_rules() {
    let max_entries = serde_saphyr::Budget::default().max_events;
    let disabled = UserRule::new("MATCH,DIRECT".to_owned(), false).expect("disabled entry");
    assert!(UserRules::from_entries(vec![disabled.clone(); max_entries]).is_ok());
    assert!(matches!(
        UserRules::from_entries(vec![disabled; max_entries + 1]),
        Err(Error::TooLarge)
    ));
}

#[test]
fn legacy_user_rules_keep_the_existing_decoded_scalar_budget_for_aliases() {
    let suffix = "s".repeat(MAX_INPUT_BYTES / 2);
    let source = format!("[&rule 'DOMAIN,{suffix},DIRECT', *rule, *rule]");
    assert!(source.len() < MAX_INPUT_BYTES);
    let user = UserRules::parse(&source).expect("aliases fit the decoded scalar budget");
    assert_eq!(user.entries().len(), 3);
    assert!(user.entries().iter().all(UserRule::enabled));
    assert!(
        user.entries()
            .iter()
            .map(|entry| entry.text().len())
            .sum::<usize>()
            > MAX_INPUT_BYTES
    );
}

#[test]
fn diagnostics_do_not_echo_secrets() {
    let result = parse("proxies: [{name: A, type: secret-value}]").check();
    let error = result.expect_err("invalid protocol");
    assert!(!error.to_string().contains("secret-value"));
}

// ---------------------------------------------------------------------------
// Stage 2 reference-compatibility checks (D-26 parser review, D-28)
// ---------------------------------------------------------------------------

#[test]
fn mode_is_case_insensitive_like_the_reference() {
    for mode in [
        "rule", "Rule", "RULE", "global", "Global", "direct", "Direct",
    ] {
        let source = format!("mode: {mode}\n");
        assert!(parse(&source).check().is_ok(), "accepted {mode}");
    }
    assert!(parse("mode: rules\n").check().is_err());
}

#[test]
fn enhanced_mode_matches_the_reference_set_case_insensitively() {
    for mode in [
        "normal",
        "fake-ip",
        "redir-host",
        "Fake-IP",
        "REDIR-HOST",
        "Normal",
    ] {
        let source = format!("mode: rule\ndns:\n  enhanced-mode: {mode}\n");
        assert!(parse(&source).check().is_ok(), "accepted {mode}");
    }
    // "hybrid" is not in the pinned reference DNSModeMapping.
    let source = "mode: rule\ndns:\n  enhanced-mode: hybrid\n";
    assert!(parse(source).check().is_err());
}

#[test]
fn log_level_and_find_process_mode_enums() {
    for level in [
        "debug", "info", "warning", "error", "silent", "INFO", "Silent",
    ] {
        let source = format!("mode: rule\nlog-level: {level}\n");
        assert!(parse(&source).check().is_ok(), "accepted {level}");
    }
    assert!(parse("mode: rule\nlog-level: verbose\n").check().is_err());
    for mode in ["always", "off", "strict", "Always", "OFF"] {
        let source = format!("mode: rule\nfind-process-mode: {mode}\n");
        assert!(parse(&source).check().is_ok(), "accepted {mode}");
    }
    assert!(
        parse("mode: rule\nfind-process-mode: sometimes\n")
            .check()
            .is_err()
    );
}

#[test]
fn fake_ip_filter_mode_enum() {
    for mode in ["blacklist", "whitelist", "rule", "Blacklist", "RULE"] {
        let source = format!("mode: rule\ndns:\n  fake-ip-filter-mode: {mode}\n");
        assert!(parse(&source).check().is_ok(), "accepted {mode}");
    }
    assert!(
        parse("mode: rule\ndns:\n  fake-ip-filter-mode: sometimes\n")
            .check()
            .is_err()
    );
}

#[test]
fn fake_ip_disable_mapping_is_an_optional_bool() {
    // Mihomo v1.19.35 (af0c8cd6) RawDNS.FakeIPDisableMapping is a plain
    // bool: absent means false, and a present value must be a boolean.
    for value in ["true", "false"] {
        let source = format!("mode: rule\ndns:\n  fake-ip-disable-mapping: {value}\n");
        assert!(parse(&source).check().is_ok(), "accepted {value}");
    }
    assert!(
        parse("mode: rule\ndns:\n  fake-ip-disable-mapping: sometimes\n")
            .check()
            .is_err()
    );
}

#[test]
fn use_hosts_and_use_system_hosts_are_optional_bools() {
    // Reference defaults are true and an absent key keeps the default;
    // a present non-null value must use the go-yaml v3 boolean
    // spellings (same optional-bool precedent as the test above).
    for key in ["use-hosts", "use-system-hosts"] {
        for value in ["true", "false", "True", "False", "TRUE", "FALSE"] {
            let source = format!("mode: rule\ndns:\n  {key}: {value}\n");
            assert!(parse(&source).check().is_ok(), "accepted {key}: {value}");
        }
        let source = format!("mode: rule\ndns:\n  {key}: sometimes\n");
        assert!(parse(&source).check().is_err(), "rejected {key}: sometimes");
    }
}

#[test]
fn deferred_dns_keys_are_type_checked_per_reference() {
    // D12 (D-66 п.5, владелец 30.12 Q5, срез 12-38): the nine deferred
    // RawDNS keys (application stays deferred — the visible KeyDeferred
    // warnings) are TYPE-CHECKED at the gate, parity with the reference
    // decoder (config.go:222-251 types every field): correct shapes
    // parse, null reads as NOT SET (D-66 п.1).
    for source in [
        "dns: {prefer-h3: true, fallback-lazy-query: true, direct-nameserver-follow-policy: true}",
        "dns: {listen: ':53', cache-algorithm: lru}",
        // listen/cache-algorithm: the empty string is the reference default.
        "dns: {listen: '', cache-algorithm: ''}",
        // uint boundary (0) and int semantics: negatives decode (the
        // reference type is `int`), including beyond the i64 range for
        // the `uint` field (as_i64 is None, as_u64 rides).
        "dns: {ipv6-timeout: 0, listen-routing-mark: -1, cache-max-size: -1}",
        "dns: {ipv6-timeout: 18446744073709551615, listen-routing-mark: 9223372036854775807}",
        // proxy-server-nameserver-policy values are `any`.
        "dns: {proxy-server-nameserver-policy: {node1.example: '192.0.2.53'}}",
        "dns: {proxy-server-nameserver-policy: {node1.example: [tls://a.example, 53]}}",
        "dns: {proxy-server-nameserver-policy: {node1.example: {inner: true}}}",
        // null — NOT SET on all nine keys.
        "dns: {prefer-h3: null, ipv6-timeout: null, listen: null, listen-routing-mark: null, fallback-lazy-query: null, cache-algorithm: null, cache-max-size: null, proxy-server-nameserver-policy: null, direct-nameserver-follow-policy: null}",
    ] {
        let document = parse(source);
        document.check().expect("deferred key shape");
        assert_eq!(document.original(), source);
    }
}

#[test]
fn deferred_dns_keys_junk_shapes_refuse_without_echoing_values() {
    // D12: a junk shape refuses at the gate with the field identity only
    // (the reference decoder refuses the same shapes at load —
    // config.go:222-251).
    for (source, path) in [
        ("dns: {prefer-h3: 'false'}", "prefer-h3"),
        ("dns: {prefer-h3: 53}", "prefer-h3"),
        ("dns: {prefer-h3: ['a']}", "prefer-h3"),
        ("dns: {fallback-lazy-query: 53}", "fallback-lazy-query"),
        (
            "dns: {direct-nameserver-follow-policy: 'true'}",
            "direct-nameserver-follow-policy",
        ),
        ("dns: {listen: 53}", "listen"),
        ("dns: {listen: {a: 1}}", "listen"),
        ("dns: {cache-algorithm: true}", "cache-algorithm"),
        // ipv6-timeout — `uint`: negatives, floats and strings refuse.
        ("dns: {ipv6-timeout: -1}", "ipv6-timeout"),
        ("dns: {ipv6-timeout: 1.5}", "ipv6-timeout"),
        ("dns: {ipv6-timeout: '100'}", "ipv6-timeout"),
        // listen-routing-mark / cache-max-size — `int`: strings, floats
        // and lists refuse (negatives ACCEPT — see the test above).
        ("dns: {listen-routing-mark: '0'}", "listen-routing-mark"),
        ("dns: {listen-routing-mark: 1.5}", "listen-routing-mark"),
        ("dns: {listen-routing-mark: [0]}", "listen-routing-mark"),
        ("dns: {cache-max-size: '4096'}", "cache-max-size"),
        ("dns: {cache-max-size: [4096]}", "cache-max-size"),
        // proxy-server-nameserver-policy — a mapping only.
        (
            "dns: {proxy-server-nameserver-policy: 'x'}",
            "proxy-server-nameserver-policy",
        ),
        (
            "dns: {proxy-server-nameserver-policy: ['a']}",
            "proxy-server-nameserver-policy",
        ),
        (
            "dns: {proxy-server-nameserver-policy: 53}",
            "proxy-server-nameserver-policy",
        ),
    ] {
        let error = parse(source).check().expect_err("invalid deferred shape");
        assert_eq!(error, Error::Shape(path.to_owned()));
        assert_eq!(error.to_string(), format!("invalid structure at {path}"));
    }
}

#[test]
fn fake_ip_range_grammar_validated_unconditionally_b3() {
    // B3 (срез 12-42, owner Q13 «время отказа как эталон»): the
    // reference parses fake-ip-range/range6 UNCONDITIONALLY
    // (config.go:1491-1509 — `if cfg.FakeIPRange != ""`, the mode gate
    // is a SEPARATE block at 1511), so the refusal-timing parity rides
    // the key presence, NOT the fake-ip mode. The earlier mode-gated
    // check was the Aeris configured-feature discipline — corrected here.
    // The v4/v6 FAMILY verdict stays runtime (`BadFakeIpRange` — the
    // gate carries the prefix grammar only).
    assert!(
        parse("mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: not-a-cidr\n")
            .check()
            .is_err()
    );
    // The empty string is the reference default and is allowed.
    assert!(
        parse("mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: \"\"\n")
            .check()
            .is_ok()
    );
    // Outside fake-ip mode the reference STILL parses the prefix
    // (unconditional block) — a malformed value refuses regardless
    // of the mode (the refusal-timing parity).
    assert!(
        parse("mode: rule\ndns:\n  enhanced-mode: redir-host\n  fake-ip-range: not-a-cidr\n")
            .check()
            .is_err()
    );
    // Leading zeros refuse (netip-exact — go1.27.1 «bad bits after
    // slash»), bare "0" rides, and the SAME unconditional verdict
    // covers fake-ip-range6.
    assert!(
        parse("mode: rule\ndns:\n  fake-ip-range: 198.18.0.1/024\n")
            .check()
            .is_err()
    );
    assert!(
        parse("mode: rule\ndns:\n  fake-ip-range: 198.18.0.1/0\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\ndns:\n  fake-ip-range6: fd00::/064\n")
            .check()
            .is_err()
    );
}

#[test]
fn b3_tun_cidr_grammar_at_the_gate() {
    // B3 (срез 12-42, владелец Q13 «грамматика CIDR на гейте
    // (время отказа как эталон)»): декодерные []netip.Prefix ключи
    // (config.go:288/297/299/323-326 @ af0c8cd6) несут netip-точную
    // грамматику на гейте — ведущие нули префикса и знак отказывают
    // («bad bits after slash» у эталона, go1.27.1-confirmed); голый
    // «/0» — принимается. `route-exclude-address` ПЕРЕЕХАЛ с обычной
    // строковой формы на CIDR-грамматику.
    for field in [
        "route-address",
        "route-exclude-address",
        "inet6-address",
        "inet4-route-address",
        "inet4-route-exclude-address",
        "inet6-route-address",
        "inet6-route-exclude-address",
    ] {
        // Валидный CIDR — принимается.
        let source = format!("mode: rule\ntun:\n  {field}: [10.0.0.0/8]\n");
        assert!(parse(&source).check().is_ok(), "{field} valid");
        // Ведущий ноль префикса — отказ.
        let source = format!("mode: rule\ntun:\n  {field}: [10.0.0.0/024]\n");
        assert!(parse(&source).check().is_err(), "{field} leading zero");
        // Знак — отказ (Rust `u8::parse` принимает «+24» — гейт
        // отвергает явно, паритет нетип-отказа).
        let source = format!("mode: rule\ntun:\n  {field}: [10.0.0.0/+24]\n");
        assert!(parse(&source).check().is_err(), "{field} sign");
        // Голый адрес без префикса — отказ (грамматика CIDR).
        let source = format!("mode: rule\ntun:\n  {field}: [10.0.0.0]\n");
        assert!(parse(&source).check().is_err(), "{field} bare address");
    }
    // «/0» — принимается (голый ноль — единственное написание нуля,
    // которое принимает нетип).
    assert!(
        parse("mode: rule\ntun:\n  route-address: [0.0.0.0/0]\n")
            .check()
            .is_ok()
    );
    // Ведущие нули октета — отказ (std `Ipv4Addr`, как нетип).
    assert!(
        parse("mode: rule\ntun:\n  route-address: [010.0.0.0/8]\n")
            .check()
            .is_err()
    );
    // v6-грамматика в CIDR-ключе — принимается (семейственный вердикт
    // — рантайм, не гейт).
    assert!(
        parse("mode: rule\ntun:\n  inet6-address: [fd00::/8]\n")
            .check()
            .is_ok()
    );
    // dns-hijack остаётся []string (config.go:280 —CIDR-грамматики нет).
    assert!(
        parse("mode: rule\ntun:\n  dns-hijack: [any:53]\n")
            .check()
            .is_ok()
    );
}

#[test]
fn b3_loopback_address_bare_grammar() {
    // []netip.Addr (config.go:295 @ af0c8cd6) — голые адреса, БЕЗ
    // префикса (модельный паритет: `/`-написание отказывает).
    assert!(
        parse("mode: rule\ntun:\n  loopback-address: [127.0.0.1, ::1]\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\ntun:\n  loopback-address: [127.0.0.1/24]\n")
            .check()
            .is_err()
    );
    // Ведущий ноль октета — отказ (std `Ipv4Addr`, как нетип).
    assert!(
        parse("mode: rule\ntun:\n  loopback-address: [127.0.0.024.1]\n")
            .check()
            .is_err()
    );
}

#[test]
fn b3_skip_auth_prefixes_cidr_grammar() {
    // skip-auth-prefixes — []netip.Prefix (config.go:417 @ af0c8cd6):
    // декодерная грамматика на гейте (время отказа как эталоне — Q13);
    // у ключа нет зеркала Aeris (инертный отчёт — `general_config`).
    assert!(
        parse("mode: rule\nskip-auth-prefixes:\n  - 127.0.0.1/32\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\nskip-auth-prefixes:\n  - 127.0.0.1/032\n")
            .check()
            .is_err()
    );
    // Явный null — «не задано» (пустой список; D-66 п.1).
    assert!(
        parse("mode: rule\nskip-auth-prefixes: null\n")
            .check()
            .is_ok()
    );
}

#[test]
fn b1_external_ui_path_validation_parity() {
    // B1 (срез 12-42, владелец Q12 «проверка пути как у эталона —
    // IsSafePath + IsLocal»): external-ui — вердикт IsSafePath
    // (config.go:811-814 + constant/path.go:88-105). RELATIVE-путь —
    // якорь-независимый вердикт побега (`..` без предыдущего живого
    // элемента — отказ); ABSOLUTE — документированная граница
    // (якорь homeDir/SAFE_PATHS приземлится с рантаймом external-ui;
    // ключ сегодня инертен — REPORTED).
    // Относительный — принимается.
    assert!(parse("mode: rule\nexternal-ui: ui\n").check().is_ok());
    assert!(parse("mode: rule\nexternal-ui: a/./b\n").check().is_ok());
    // Побег через `..` — отказ.
    assert!(parse("mode: rule\nexternal-ui: ../ui\n").check().is_err());
    assert!(
        parse("mode: rule\nexternal-ui: a/../../ui\n")
            .check()
            .is_err()
    );
    // Зарезерированное имя устройства — отказ.
    assert!(parse("mode: rule\nexternal-ui: CON\n").check().is_err());
    assert!(parse("mode: rule\nexternal-ui: a/CON/b\n").check().is_err());
    // «CON/../ui» очищается в «ui» — вердикт эталона на РЕЗУЛЬТАТЕ
    // `Rel` (Join чистит до проверки) — принимается.
    assert!(
        parse("mode: rule\nexternal-ui: CON/../ui\n")
            .check()
            .is_ok()
    );
    // Пустая строка — дефолт эталона (вердикт только при `!= ""`).
    assert!(parse("mode: rule\nexternal-ui: \"\"\n").check().is_ok());
    // Двоеточие в относительном пути — отказ (IsLocal-вердикт).
    assert!(parse("mode: rule\nexternal-ui: 'a:b'\n").check().is_err());
    // Абсолютный путь — документированная граница (принимается на
    // гейте; якорь — с рантаймом).
    assert!(parse("mode: rule\nexternal-ui: 'C:\\ui'\n").check().is_ok());
    // external-ui-url НЕ валидируется путём (эталон лишь копирует —
    // config.go:821): паритет только строковой формы.
    assert!(parse("mode: rule\nexternal-ui-url: ../x\n").check().is_ok());
    assert!(parse("mode: rule\nexternal-ui-url: 123\n").check().is_err());
}

#[test]
fn b1_external_ui_name_is_local_parity() {
    // external-ui-name — вердикт `filepath.IsLocal` (config.go:815-817;
    // go1.27.1 `internal/filepathlite/path_windows.go` `isLocal`,
    // эксперимент-подтверждённый): непустой, без ведущего разделителя,
    // без `:` нигде, без зарезерированных имён устройств; `..`-путь
    // убегает, если у `..` нет предыдущего живого элемента.
    // Принимается.
    for value in ["xd", "a/../b", "a/..", ".", "./a", "a/./b", "yacd"] {
        let source = format!("mode: rule\nexternal-ui-name: {value}\n");
        assert!(parse(&source).check().is_ok(), "accepted {value}");
    }
    // Пустая строка — дефолт эталона (вердикт только при `!= ""`).
    assert!(
        parse("mode: rule\nexternal-ui-name: \"\"\n")
            .check()
            .is_ok()
    );
    // Отказ: побег, ведущий разделитель, двоеточие, зарезерв. имя.
    for value in [
        "..", "../a", "/abs", "\\abs", "C:x", "C:\\x", "CON", "a/CON", "a:b",
    ] {
        let source = format!("mode: rule\nexternal-ui-name: '{value}'\n");
        assert!(parse(&source).check().is_err(), "rejected {value}");
    }
}

#[test]
fn tun_c3_lan_cidr_lists_null_versus_absent() {
    // TUN-C3 (срез 12-42, владелец Q14c «паритет: null обнуляет»):
    // ABSENT сохраняет дефолтный срез эталона ([0.0.0.0/0, ::/0] —
    // config.go:490); EXPLICIT NULL обнуляет его до пустого (го-yaml v3
    // `d.null` + эксперимент: null поверх пред-установленного среза даёт
    // nil). Гейт валидирует форму в обоих случаях; обнуление станет
    // наблюдаемым с консумпцией (ключи несут инертный отчёт —
    // aeris-core `general_config`).
    // Absent — принимается (дефолт переживает).
    assert!(parse("mode: rule\n").check().is_ok());
    // Explicit null — принимается (обнуление — семантика зафиксирована
    // здесь и в док-строчке хелпера).
    assert!(
        parse("mode: rule\nlan-allowed-ips: null\nlan-disallowed-ips: null\n")
            .check()
            .is_ok()
    );
    // Present-список — CIDR-грамматика (v4 + v6).
    assert!(
        parse("mode: rule\nlan-allowed-ips:\n  - 192.0.2.0/24\n  - fd00::/8\n")
            .check()
            .is_ok()
    );
    // Malformed-элемент — отказ (включая ведущие нули — B3-грамматика).
    assert!(
        parse("mode: rule\nlan-allowed-ips:\n  - 192.0.2.0/024\n")
            .check()
            .is_err()
    );
}

#[test]
fn profile_requires_reference_boolean_spellings() {
    // go-yaml v3 (the pinned reference) accepts only true/True/TRUE/false/False/FALSE.
    for value in ["true", "True", "TRUE", "false", "False", "FALSE"] {
        let source =
            format!("mode: rule\nprofile:\n  store-selected: {value}\n  store-fake-ip: false\n");
        assert!(parse(&source).check().is_ok(), "accepted {value}");
    }
    // YAML 1.1 boolean forms are plain strings to the reference and are rejected.
    for value in ["yEs", "yes", "on", "y", "n", "no", "off", "tRue"] {
        let source = format!("mode: rule\nprofile:\n  store-selected: {value}\n");
        assert!(parse(&source).check().is_err(), "rejected {value}");
    }
    // Non-boolean scalars are rejected.
    assert!(
        parse("mode: rule\nprofile:\n  store-selected: 1\n")
            .check()
            .is_err()
    );
}

#[test]
fn strict_booleans_reject_yaml11_spellings_a_deliberate_divergence() {
    // Documented divergence (owner decision 30.12): the reference decoder
    // ACCEPTS YAML 1.1 spellings in typed bool fields — go-yaml v3
    // resolve.go yields a STRING for `yes`/`on`, then decode.go:683-693
    // converts it to bool when the target is a typed bool. Aeris keeps
    // strict fail-closed booleans (YAML 1.2 core spellings only), so it is
    // DELIBERATELY STRICTER than the reference here. allow-lan is a bool.
    assert!(parse("mode: rule\nallow-lan: true\n").check().is_ok());
    assert!(parse("mode: rule\nallow-lan: FALSE\n").check().is_ok());
    assert!(parse("mode: rule\nallow-lan: yes\n").check().is_err());
    assert!(parse("mode: rule\nallow-lan: on\n").check().is_err());
    // A bool-like word in a STRING field stays a string in both the
    // reference and Aeris (accepted; the decoder used to boolify it).
    assert!(parse("mode: rule\nexternal-ui: yes\n").check().is_ok());
}

#[test]
fn leading_zero_integers_resolve_as_octal_like_the_reference() {
    // go-yaml v3 ParseInt base 0 reads 017 as octal 15 (an int); the previous
    // decoder produced a float that the port check rejected.
    assert!(parse("mode: rule\nredir-port: 017\n").check().is_ok());
    assert!(parse("mode: rule\nmixed-port: 0755\n").check().is_ok());
}

#[test]
fn section_two_type_checks() {
    // LAN CIDR lists (RawConfig []netip.Prefix).
    assert!(
        parse("mode: rule\nlan-allowed-ips:\n  - 192.0.2.0/24\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\nlan-allowed-ips:\n  - not-a-cidr\n")
            .check()
            .is_err()
    );
    // geox-url string map (RawGeoXUrl).
    assert!(
        parse("mode: rule\ngeox-url:\n  geoip: https://geo.example/geoip.dat\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\ngeox-url:\n  geoip: 123\n")
            .check()
            .is_err()
    );
    // geodata-mode bool (RawConfig bool).
    assert!(parse("mode: rule\ngeodata-mode: true\n").check().is_ok());
    assert!(parse("mode: rule\ngeodata-mode: yes\n").check().is_err());
}

#[test]
fn section_two_diagnostics_do_not_echo_values() {
    let source = "mode: rule\nexternal-controller: 123\n";
    let error = parse(source)
        .check()
        .expect_err("must reject a non-string controller");
    let message = error.to_string();
    assert!(
        !message.contains("123"),
        "diagnostic must not echo the value"
    );
    assert!(
        message.contains("external-controller"),
        "diagnostic carries the field path"
    );
}

#[test]
fn reload_accessors_read_raw_values_lazily() {
    // Every reload/geo accessor field present with reference shapes.
    let source = "\
mode: rule
rule-providers:
  private:
    type: http
    behavior: ipcidr
    url: https://rules.example/private.yaml
proxy-providers:
  provider-sub:
    type: http
    url: https://sub.example/sub.yaml
geox-url:
  geoip: https://geo.example/geoip.dat
  mmdb: https://geo.example/geoip.metadb
  asn: https://geo.example/GeoLite2-ASN.mmdb
  geosite: https://geo.example/geosite.dat
geo-auto-update: true
geo-update-interval: 48
etag-support: false
global-ua: aeris-test/1.0
geodata-mode: true
";
    let doc = parse(source);
    // Provider maps read lazily.
    let rule = doc.rule_providers().expect("rule-providers map");
    assert_eq!(rule.len(), 1);
    assert!(rule.contains_key("private"));
    assert!(
        doc.proxy_providers()
            .expect("proxy-providers map")
            .contains_key("provider-sub")
    );
    // geox-url values pass through verbatim.
    let geox = doc.geox_url().expect("geox-url map");
    assert_eq!(
        geox.get("geoip").and_then(|v| v.as_str()),
        Some("https://geo.example/geoip.dat")
    );
    assert_eq!(
        geox.get("mmdb").and_then(|v| v.as_str()),
        Some("https://geo.example/geoip.metadb")
    );
    assert_eq!(
        geox.get("asn").and_then(|v| v.as_str()),
        Some("https://geo.example/GeoLite2-ASN.mmdb")
    );
    assert_eq!(
        geox.get("geosite").and_then(|v| v.as_str()),
        Some("https://geo.example/geosite.dat")
    );
    // Scalars read lazily.
    assert_eq!(doc.geo_auto_update(), Some(true));
    assert_eq!(doc.geo_update_interval(), Some(48));
    assert_eq!(doc.etag_support(), Some(false));
    assert_eq!(doc.global_ua(), Some("aeris-test/1.0"));
    assert_eq!(doc.geodata_mode(), Some(true));
}

#[test]
fn reload_accessors_return_none_when_absent_or_wrong_type() {
    // Absent fields → None (reference defaults are the consumer's job).
    let doc = parse("mode: rule\n");
    assert!(doc.rule_providers().is_none());
    assert!(doc.proxy_providers().is_none());
    assert!(doc.geox_url().is_none());
    assert_eq!(doc.geo_auto_update(), None);
    assert_eq!(doc.geo_update_interval(), None);
    assert_eq!(doc.etag_support(), None);
    assert_eq!(doc.global_ua(), None);
    assert_eq!(doc.geodata_mode(), None);

    // Wrong types → None (strict raw reads, no weak typing; parse() does not
    // validate, so the document still decodes).
    let doc = parse(
        "mode: rule\n\
geo-auto-update: 'yes'\n\
geo-update-interval: '48'\n\
etag-support: 1\n\
global-ua: 42\n\
geodata-mode: []\n\
rule-providers: []\n\
proxy-providers: null\n\
geox-url: 'x'\n",
    );
    assert_eq!(doc.geo_auto_update(), None);
    assert_eq!(doc.geo_update_interval(), None);
    assert_eq!(doc.etag_support(), None);
    assert_eq!(doc.global_ua(), None);
    assert_eq!(doc.geodata_mode(), None);
    assert!(doc.rule_providers().is_none());
    assert!(doc.proxy_providers().is_none());
    assert!(doc.geox_url().is_none());
}

// -- C.7d3 TUN wiring accessors -------------------------------------------

#[test]
fn tun_wiring_accessors_read_the_fixture_sections() {
    // The basic fixture carries the tun/dns sections and the ipv6 flag;
    // the accessors expose the decoded values verbatim (no validation, no
    // defaults — the consumer owns both).
    let doc = parse(include_str!("fixtures/basic.yaml"));
    let tun = doc.tun_section().expect("tun section present");
    assert_eq!(tun.get("enable").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(tun.get("stack").and_then(|v| v.as_str()), Some("rips"));
    assert_eq!(doc.ipv6_enabled(), Some(true));
    let dns = doc.dns_section().expect("dns section present");
    assert_eq!(
        dns.get("enhanced-mode").and_then(|v| v.as_str()),
        Some("fake-ip")
    );
    // The basic fixture carries no kill-switch section → None; a present
    // spelling reads verbatim (the semantic layer owns the default).
    assert_eq!(doc.kill_switch_mode(), None);
    let doc = parse("mode: rule\n\nkill-switch:\n  mode: strict\n");
    assert_eq!(doc.kill_switch_mode(), Some("strict"));
}

#[test]
fn tun_wiring_accessors_return_none_when_absent_or_wrong_type() {
    // Absent sections/flags → None (reference defaults are the consumer's
    // job, the strict-read precedent of the reload accessors).
    let doc = parse("mode: rule\n");
    assert!(doc.tun_section().is_none());
    assert!(doc.dns_section().is_none());
    assert_eq!(doc.ipv6_enabled(), None);

    // Wrong types → None (raw reads stay strict; parse() does not validate).
    let doc = parse(
        "mode: rule\n\
tun: []\n\
dns: 'x'\n\
ipv6: 'yes'\n",
    );
    assert!(doc.tun_section().is_none());
    assert!(doc.dns_section().is_none());
    assert_eq!(doc.ipv6_enabled(), None);

    // A null tun section reads as not set (defensive only: check() rejects
    // a null section outright — the C.5b kill-switch precedent).
    let doc = parse("mode: rule\n\ntun: null\n");
    assert!(doc.tun_section().is_none());
}

#[test]
fn zapret_section_accessor_reads_verbatim() {
    // The D-55 accessor contract: the decoded `zapret` mapping verbatim
    // (no validation, no defaults — the semantic layer owns both); an
    // absent or null section reads as not set (the kill-switch precedent).
    let doc = parse(include_str!("fixtures/basic.yaml"));
    assert_eq!(doc.zapret_section(), None);

    let doc = parse("mode: rule\n\nzapret: null\n");
    assert_eq!(doc.zapret_section(), None);

    let doc = parse("mode: rule\n\nzapret: []\n");
    assert_eq!(doc.zapret_section(), None);

    let source = "mode: rule\n\nzapret:\n  mode: list-based\n  standalone: true\n";
    let doc = parse(source);
    let section = doc.zapret_section().expect("zapret section present");
    assert_eq!(
        section.get("mode").and_then(|v| v.as_str()),
        Some("list-based")
    );
    assert_eq!(
        section.get("standalone").and_then(|v| v.as_bool()),
        Some(true)
    );
}

// -- 11-6 (CFG-01): sniffer / sub-rules / ntp structural forms ----------

#[test]
fn sniffer_section_shape_checks_the_pinned_raw_sniffer_mirror() {
    // The complete pinned RawSniffer form (0455d0d2 config/config.go)
    // passes: bools, string lists and the sniff map (protocol keys are
    // matched case-insensitively — the reference uppercases them).
    let source = concat!(
        "mode: rule\n",
        "sniffer:\n",
        "  enable: true\n",
        "  override-destination: true\n",
        "  sniffing: [TLS, HTTP, QUIC]\n",
        "  force-domain: ['+.example.org']\n",
        "  skip-src-address: ['192.0.2.0/24', 'geoip:RU']\n",
        "  skip-dst-address: ['rule-set:lan']\n",
        "  skip-domain: ['+.local']\n",
        "  port-whitelist: ['80,443', '8000-9000']\n",
        "  force-dns-mapping: true\n",
        "  parse-pure-ip: false\n",
        "  sniff:\n",
        "    TLS: {ports: ['443'], override-destination: true}\n",
        "    http: {ports: ['80']}\n",
        "    Quic: {}\n",
    );
    let report = parse(source).check().expect("sniffer form passes");
    // The section is checked now — nothing in the fixture is unchecked.
    assert_eq!(report.unchecked_top_level_fields, 0);

    // An absent or null section is not set (the profile precedent).
    for source in ["mode: rule\n", "mode: rule\nsniffer: null\n"] {
        parse(source).check().expect("absent/null sniffer");
    }
    // House section grammar (the tun/dns/zapret precedent): unknown
    // keys inside the section are NOT rejected.
    let unknown = "mode: rule\nsniffer:\n  enable: true\n  future-key: 7\n";
    parse(unknown).check().expect("unknown key tolerated");

    // Malformed pinned fields fail closed, path-only diagnostics. The
    // shared helpers (`bool_field`/`string_list`/`optional_string_field`)
    // report the BARE field name — the tun/dns precedent (the
    // `route-exclude-action` pin); the section-shaped reads carry the
    // qualified path (the check_fallback_filter precedent).
    for (source, expected) in [
        ("sniffer:\n  enable: 1\n", "enable"),
        (
            "sniffer:\n  override-destination: 'yes'\n",
            "override-destination",
        ),
        ("sniffer:\n  force-dns-mapping: []\n", "force-dns-mapping"),
        ("sniffer:\n  parse-pure-ip: 3.5\n", "parse-pure-ip"),
        ("sniffer:\n  sniffing: [ok, '']\n", "sniffing"),
        ("sniffer:\n  force-domain: 'x'\n", "force-domain"),
        ("sniffer:\n  skip-domain: [1, 2]\n", "skip-domain"),
        (
            "sniffer:\n  port-whitelist: 'not-a-list'\n",
            "port-whitelist",
        ),
        (
            "sniffer:\n  skip-src-address: [[nested]]\n",
            "skip-src-address",
        ),
        ("sniffer:\n  sniff: []\n", "sniffer.sniff"),
        ("sniffer:\n  sniff:\n    tls: 7\n", "sniffer.sniff"),
        ("sniffer:\n  sniff:\n    '': {}\n", "sniffer.sniff"),
        (
            "sniffer:\n  sniff:\n    tls:\n      ports: 'x'\n",
            "sniffer.sniff.ports",
        ),
        (
            "sniffer:\n  sniff:\n    tls:\n      ports: [[443]]\n",
            "sniffer.sniff.ports",
        ),
        ("sniffer:\n  port-whitelist: [[80]]\n", "port-whitelist"),
        (
            "sniffer:\n  sniff:\n    tls:\n      override-destination: 'always'\n",
            "sniffer.sniff.override-destination",
        ),
    ] {
        let source = format!("mode: rule\n{source}");
        assert_eq!(
            parse(&source).check(),
            Err(Error::Shape(expected.to_owned())),
            "{source}"
        );
    }
    // An unknown protocol name fails closed (the reference parseSniffer
    // rejects it: "not find the sniffer[..]"); the set is {TLS, HTTP,
    // QUIC} case-insensitively.
    let unknown_protocol = "mode: rule\nsniffer:\n  sniff:\n    dtls: {}\n";
    assert_eq!(
        parse(unknown_protocol).check(),
        Err(Error::Shape("sniffer.sniff".to_owned()))
    );
    // Inside a sniff record the house grammar holds: unknown keys are
    // not rejected; an explicit null override-destination reads as
    // "inherit the global value" (the *bool reference semantics).
    let tolerated = concat!(
        "mode: rule\n",
        "sniffer:\n  sniff:\n    tls:\n      ports: ['443']\n      override-destination: null\n      future-key: 1\n",
    );
    parse(tolerated).check().expect("record-level grammar");

    // Port lists accept ANY scalar (скаляр-строкификация паритета
    // go-yaml v3 `[]string`): integer и float-элементы — валидная
    // ФОРМА (грамматика N/N-M — рантайм-слой `NewUnsignedRangesFromList`).
    // Находка пред-прогонного разбора реального профиля FlClashX
    // (30.12): прод-конфиг печатает `- 80`, `- 8080-8880` целыми.
    let scalar_ports = concat!(
        "mode: rule\n",
        "sniffer:\n",
        "  port-whitelist:\n",
        "    - 1080\n",
        "    - ~\n",
        "  sniff:\n",
        "    HTTP:\n",
        "      ports:\n",
        "        - 80\n",
        "        - 8080-8880\n",
        "    TLS:\n",
        "      ports:\n",
        "        - 443\n",
        "        - 8443\n",
    );
    parse(scalar_ports).check().expect("scalar port shape");
}

#[test]
fn sub_rules_section_shape_matches_the_adapter_contract() {
    // The valid shape (the 11-1a adapter contract, build_sub_rules
    // parity — same acceptance, same paths): non-blank set names,
    // lists of non-blank strings, explicit nulls reading as empty sets.
    let source = concat!(
        "mode: rule\n",
        "sub-rules:\n",
        "  streaming:\n",
        "    - DOMAIN-SUFFIX,video.example,VidDirect\n",
        "    - MATCH,VidFinal\n",
        "  empty: null\n",
        "rules:\n",
        "  - SUB-RULE,(DOMAIN-SUFFIX,example),streaming\n",
        "  - MATCH,DIRECT\n",
    );
    let report = parse(source).check().expect("sub-rules form passes");
    assert_eq!(report.unchecked_top_level_fields, 0);

    // An absent or null section is not set.
    for source in ["mode: rule\n", "mode: rule\nsub-rules: null\n"] {
        parse(source).check().expect("absent/null sub-rules");
    }
    // Malformed shapes fail closed with the adapter's paths.
    for (source, expected) in [
        (
            "sub-rules:\n  '  ':\n    - DOMAIN,a.org,X\n",
            "sub-rules.key",
        ),
        ("sub-rules:\n  s: 7\n", "sub-rules[][]"),
        ("sub-rules:\n  s: 'line'\n", "sub-rules[][]"),
        ("sub-rules:\n  s:\n    - ''\n", "sub-rules[][]"),
        ("sub-rules:\n  s:\n    - '   '\n", "sub-rules[][]"),
        (
            "sub-rules:\n  s:\n    - [DOMAIN,a.org,X]\n",
            "sub-rules[][]",
        ),
        ("sub-rules: []\n", "sub-rules"),
    ] {
        let source = format!("mode: rule\n{source}");
        assert_eq!(
            parse(&source).check(),
            Err(Error::Shape(expected.to_owned())),
            "{source}"
        );
    }
    // The rule GRAMMAR is not this gate's domain: an unchecked matcher
    // inside a set stays a report counter, not a failure (the chain
    // compilation owns SUB-RULE references and cycles — the adapter).
    let report = parse("mode: rule\nsub-rules:\n  s:\n    - AND,(DOMAIN,a.org),(DOMAIN,b.org),X\n")
        .check()
        .expect("grammar is runtime");
    assert_eq!(report.unchecked_top_level_fields, 0);
}

#[test]
fn ntp_section_shape_checks_the_pinned_raw_ntp_mirror() {
    // The complete pinned RawNTP form (0455d0d2 config/config.go).
    let source = concat!(
        "mode: rule\n",
        "ntp:\n",
        "  enable: true\n",
        "  server: time.example\n",
        "  port: 123\n",
        "  interval: 30\n",
        "  dialer-proxy: proxy1\n",
        "  write-to-system: false\n",
    );
    let report = parse(source).check().expect("ntp form passes");
    assert_eq!(report.unchecked_top_level_fields, 0);

    // An absent or null section is not set (the profile precedent);
    // null scalar values read as not set for the optional-typed fields
    // (the reference defaults resolve in the semantic layer —
    // aeris-core ntp_hub). The BOOL fields follow the tun/dns
    // `bool_field` precedent instead: a present null FAILS closed
    // (fail-closed beats a guessed default).
    for source in [
        "mode: rule\n",
        "mode: rule\nntp: null\n",
        "mode: rule\nntp:\n  server: null\n  port: null\n  interval: null\n  dialer-proxy: null\n",
    ] {
        parse(source).check().expect("absent/null ntp values");
    }
    // House section grammar: unknown keys inside the section are not
    // rejected.
    parse("mode: rule\nntp:\n  enable: true\n  future-key: 7\n")
        .check()
        .expect("unknown key tolerated");

    // Malformed pinned fields fail closed, path-only diagnostics (the
    // bare-field-name helper precedent for the shared helpers; the
    // qualified path for the section-shaped reads).
    for (source, expected) in [
        ("ntp:\n  enable: 1\n", "enable"),
        // D-66 п.1: нулл в булевом — НЕ задано (дефолт), а не
        // отказ (`enable: null` / `write-to-system: null` приняты).
        ("ntp:\n  write-to-system: 'no'\n", "write-to-system"),
        ("ntp:\n  server: 5\n", "server"),
        ("ntp:\n  dialer-proxy: [proxy1]\n", "dialer-proxy"),
        ("ntp:\n  port: 0\n", "ntp.port"),
        ("ntp:\n  port: 65536\n", "ntp.port"),
        ("ntp:\n  port: -1\n", "ntp.port"),
        ("ntp:\n  port: 'ntp'\n", "ntp.port"),
        ("ntp:\n  interval: -1\n", "ntp.interval"),
        ("ntp:\n  interval: 0.5\n", "ntp.interval"),
        ("ntp:\n  interval: '30'\n", "ntp.interval"),
        ("ntp: []\n", "ntp"),
    ] {
        let source = format!("mode: rule\n{source}");
        assert_eq!(
            parse(&source).check(),
            Err(Error::Shape(expected.to_owned())),
            "{source}"
        );
    }
    // D-66 п.1: нулл-булевы NTP-поля приняты (дефолты).
    for null_field in ["enable", "write-to-system"] {
        let source = format!("mode: rule\nntp:\n  {null_field}: null\n");
        parse(&source).check().expect("null bool is unset");
    }
    // interval 0 is the disable spelling (the spawn guard) — accepted.
    parse("mode: rule\nntp:\n  enable: true\n  interval: 0\n")
        .check()
        .expect("interval 0 disables");
}

#[test]
fn ntp_section_accessor_reads_verbatim() {
    // The 11-6 accessor contract: the decoded `ntp` mapping verbatim
    // (no validation, no defaults — the semantic layer owns both); an
    // absent or null section reads as not set (the zapret precedent).
    let doc = parse("mode: rule\n");
    assert_eq!(doc.ntp_section(), None);
    let doc = parse("mode: rule\nntp: null\n");
    assert_eq!(doc.ntp_section(), None);

    let source = "mode: rule\nntp:\n  enable: true\n  server: time.example\n  interval: 30\n";
    let doc = parse(source);
    let section = doc.ntp_section().expect("ntp section present");
    assert_eq!(section.get("enable").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        section.get("server").and_then(|v| v.as_str()),
        Some("time.example")
    );
    assert_eq!(section.get("interval").and_then(|v| v.as_i64()), Some(30));
}

#[test]
fn checked_report_counts_the_new_sections_honestly() {
    // The three 11-6 sections are in CHECKED now: a document carrying
    // only them reports nothing unchecked.
    let source = concat!(
        "mode: rule\n",
        "sniffer: {enable: false}\n",
        "sub-rules: {s: ['MATCH,DIRECT']}\n",
        "ntp: {enable: false}\n",
    );
    let report = parse(source).check().expect("checked sections");
    assert_eq!(report.unchecked_top_level_fields, 0);

    // An unknown root key still counts (and the D-34-монитор trio stays
    // outside CHECKED — its status is not this slice's to change).
    let source = concat!(
        "mode: rule\n",
        "custom: true\n",
        "tunnels: []\n",
        "listeners: []\n",
        "experimental: {}\n",
    );
    let report = parse(source).check().expect("unknown roots counted");
    assert_eq!(report.unchecked_top_level_fields, 4);

    // Determinism (D-54): the same document yields the same report.
    let doc = parse(source);
    let first = doc.check().expect("report");
    let second = doc.check().expect("report");
    assert_eq!(first, second);
}

#[test]
fn basic_option_keys_ride_the_weak_reference_shapes() {
    // 12-40c C7 часть 1: the five BasicOption keys (base.go:193-207)
    // gate on the reference weak decoder shapes (adapter/parser.go:12 —
    // WeaklyTypedInput: true). Accepted spellings per key:
    //   tfo / mptcp           — bool | integer (≠0 → true);
    //   interface-name        — string | integer (float refuses);
    //   ip-version            — string | integer (unknown spellings and
    //                           integers map to DualStack downstream,
    //                           the reference silence);
    //   routing-mark          — integer ONLY (the D12 precedent).
    let accepted = concat!(
        "proxies:\n",
        "  - {name: A, type: socks5, server: proxy.example, port: 1080,",
        " tfo: true, mptcp: false}\n",
        "  - {name: B, type: socks5, server: proxy.example, port: 1080,",
        " tfo: 1, mptcp: 0}\n",
        "  - {name: C, type: socks5, server: proxy.example, port: 1080,",
        " interface-name: Ethernet}\n",
        "  - {name: D, type: socks5, server: proxy.example, port: 1080,",
        " interface-name: 7}\n",
        "  - {name: E, type: socks5, server: proxy.example, port: 1080,",
        " ip-version: ipv4}\n",
        "  - {name: F, type: socks5, server: proxy.example, port: 1080,",
        " ip-version: ipv4-prefer}\n",
        "  - {name: G, type: socks5, server: proxy.example, port: 1080,",
        " ip-version: 4}\n",
        "  - {name: H, type: socks5, server: proxy.example, port: 1080,",
        " ip-version: 'whatever'}\n",
        "  - {name: I, type: socks5, server: proxy.example, port: 1080,",
        " routing-mark: 0}\n",
        "  - {name: J, type: socks5, server: proxy.example, port: 1080,",
        " routing-mark: -1}\n",
    );
    parse(accepted).check().expect("weak shapes accepted");

    // Null reads as NOT SET for ALL five keys (D-66 п.1 — the
    // reference decode() skips nil data; structure.go:54-59).
    let nulls = concat!(
        "proxies:\n",
        "  - {name: A, type: socks5, server: proxy.example, port: 1080,",
        " tfo: null, mptcp: null, interface-name: null,",
        " ip-version: null, routing-mark: null}\n",
    );
    parse(nulls).check().expect("null is not set");

    // Refused shapes — fail-closed with the adapter's paths. The
    // weak decoder refuses strings/floats/maps/lists for the bool
    // fields, floats/bools for the weak-string fields, and everything
    // but integers for routing-mark (the reference `int` refuses
    // floats; the house strict shape additionally refuses the numeric
    // strings the weak decoder would parse — the documented D12
    // divergence).
    for (field, value, expected) in [
        ("tfo", "'yes'", "proxies[].tfo"),
        ("tfo", "1.5", "proxies[].tfo"),
        ("tfo", "{}", "proxies[].tfo"),
        ("tfo", "[]", "proxies[].tfo"),
        ("mptcp", "'no'", "proxies[].mptcp"),
        ("mptcp", "0.5", "proxies[].mptcp"),
        ("interface-name", "1.5", "proxies[].interface-name"),
        ("interface-name", "true", "proxies[].interface-name"),
        ("interface-name", "{}", "proxies[].interface-name"),
        ("ip-version", "1.5", "proxies[].ip-version"),
        ("ip-version", "true", "proxies[].ip-version"),
        ("ip-version", "{}", "proxies[].ip-version"),
        ("ip-version", "[]", "proxies[].ip-version"),
        ("routing-mark", "'7'", "proxies[].routing-mark"),
        ("routing-mark", "1.5", "proxies[].routing-mark"),
        ("routing-mark", "true", "proxies[].routing-mark"),
        ("routing-mark", "{}", "proxies[].routing-mark"),
    ] {
        let source = format!(
            "proxies: [{{name: A, type: socks5, server: proxy.example, port: 1080, {field}: {value}}}]"
        );
        assert_eq!(
            parse(&source).check(),
            Err(Error::Shape(expected.to_owned())),
            "{source}"
        );
    }
}

#[test]
fn smux_block_rides_the_reference_wrapper_shapes() {
    // 12-41 C8 (пакет владельца 30.12, Q9 «Реализовать обёртку»):
    // `smux`-блок ноды (mihomo adapter/parser.go:234-248;
    // SingMuxOption singmux.go:23-39) — слабый декодер эталона
    // (нулл = НЕ задано; булы — бул | целое; целые — строгая дом-
    // форма; `protocol` — строка-множество эталона, отказ-время как
    // эталоне). Accept-формы:
    let accepted = concat!(
        "proxies:\n",
        "  - {name: A, type: socks5, server: proxy.example, port: 1080,",
        " smux: {enabled: true}}\n",
        "  - {name: B, type: socks5, server: proxy.example, port: 1080,",
        " smux: {enabled: 1, protocol: yamux, max-connections: 4,",
        " min-streams: 2, max-streams: 64}}\n",
        "  - {name: C, type: socks5, server: proxy.example, port: 1080,",
        " smux: {protocol: '', padding: true, statistic: true,",
        " only-tcp: 0}}\n",
        "  - {name: D, type: socks5, server: proxy.example, port: 1080,",
        " smux: {enabled: true, brutal-opts: {enabled: true,",
        " up: '50 Mbps', down: '100 Mbps'}}}\n",
        "  - {name: E, type: vless, uuid: 11111111-2222-3333-4444-555555555555,",
        " server: proxy.example, port: 443, smux: {}}\n",
        "  - {name: F, type: socks5, server: proxy.example, port: 1080,",
        " smux: null}\n",
    );
    parse(accepted).check().expect("smux shapes accepted");

    // Refused shapes — house fail-closed (документированные
    // ужесточения: не-карта `smux`, неизвестные ключи блока,
    // неизвестное имя протокола — отказ-время как эталоне
    // mux.NewClient client.go:71-80).
    for (field, value, expected) in [
        ("smux", "true", "proxies[].smux"),
        ("smux", "'yamux'", "proxies[].smux"),
        ("smux", "[]", "proxies[].smux"),
        ("smux", "{typo: 1}", "proxies[].smux"),
        ("smux", "{enabled: 'yes'}", "proxies[].smux.enabled"),
        ("smux", "{enabled: 1.5}", "proxies[].smux.enabled"),
        ("smux", "{protocol: 'h2'}", "proxies[].smux.protocol"),
        ("smux", "{protocol: 1}", "proxies[].smux.protocol"),
        ("smux", "{protocol: true}", "proxies[].smux.protocol"),
        (
            "smux",
            "{max-connections: '4'}",
            "proxies[].smux.max-connections",
        ),
        (
            "smux",
            "{max-connections: 1.5}",
            "proxies[].smux.max-connections",
        ),
        ("smux", "{min-streams: true}", "proxies[].smux.min-streams"),
        (
            "smux",
            "{brutal-opts: {typo: 1}}",
            "proxies[].smux.brutal-opts",
        ),
        (
            "smux",
            "{brutal-opts: {up: 1.5}}",
            "proxies[].smux.brutal-opts.up",
        ),
        (
            "smux",
            "{brutal-opts: {enabled: '{}'}}",
            "proxies[].smux.brutal-opts.enabled",
        ),
    ] {
        let source = format!(
            "proxies: [{{name: A, type: socks5, server: proxy.example, port: 1080, {field}: {value}}}]"
        );
        assert_eq!(
            parse(&source).check(),
            Err(Error::Shape(expected.to_owned())),
            "{source}"
        );
    }
}
#[test]
fn top_level_runtime_keys_12_43c_shapes() {
    // 12-43c (N1/N2 — решения владельца 30.12): верхнеуровневые
    // рантайм-ключи гейтнуты по типам эталона (config.go:423/445/
    // 450-452): булы — `disable-keep-alive`/`unified-delay`/
    // `tcp-concurrent`; целые — `keep-alive-idle`/`keep-alive-interval`
    // (Go `int`: отрицательные НЕСУТ этичны — пробы отключаются /
    // опция пропускается). Нулл = НЕ задано (D-66 п.1).
    for source in [
        "mode: rule\ndisable-keep-alive: true\nunified-delay: false\ntcp-concurrent: true\n",
        "mode: rule\nkeep-alive-idle: 0\nkeep-alive-interval: 30\n",
        "mode: rule\nkeep-alive-idle: -1\nkeep-alive-interval: -5\n",
        // Нулл — НЕ задано на всех пяти ключах.
        "mode: rule\ndisable-keep-alive: null\nunified-delay: null\ntcp-concurrent: null\nkeep-alive-idle: null\nkeep-alive-interval: null\n",
    ] {
        parse(source).check().expect("12-43c key shape");
    }
    for (source, key) in [
        (
            "mode: rule\ndisable-keep-alive: 'yes'\n",
            "disable-keep-alive",
        ),
        ("mode: rule\ndisable-keep-alive: 1\n", "disable-keep-alive"),
        ("mode: rule\nunified-delay: 1\n", "unified-delay"),
        ("mode: rule\ntcp-concurrent: 1.5\n", "tcp-concurrent"),
        ("mode: rule\nkeep-alive-idle: '30'\n", "keep-alive-idle"),
        (
            "mode: rule\nkeep-alive-interval: 1.5\n",
            "keep-alive-interval",
        ),
        (
            "mode: rule\nkeep-alive-interval: [30]\n",
            "keep-alive-interval",
        ),
    ] {
        let error = parse(source).check().expect_err("junk 12-43c shape");
        assert_eq!(error, Error::Shape(key.to_owned()), "{source}");
    }
}

#[test]
fn top_level_runtime_accessors_12_43c() {
    // 12-43c: аксессоры верхнеуровневых рантайм-ключей (присутствующие
    // значения — как есть; отсутствующие — `None`: дефолты эталона
    // резолвит слой консумпции — прецедент `ipv6_enabled`).
    let document = parse(
        "mode: rule\nkeep-alive-interval: 30\nunified-delay: true\ntcp-concurrent: false\ninterface-name: Ethernet\n",
    );
    assert_eq!(document.keep_alive_interval_secs(), Some(30));
    assert_eq!(document.keep_alive_idle_secs(), None);
    assert_eq!(document.disable_keep_alive(), None);
    assert_eq!(document.unified_delay(), Some(true));
    assert_eq!(document.tcp_concurrent(), Some(false));
    assert_eq!(document.interface_name(), Some("Ethernet"));
    let document = parse("mode: rule\n");
    assert_eq!(document.keep_alive_idle_secs(), None);
    assert_eq!(document.tcp_concurrent(), None);
    assert_eq!(document.interface_name(), None);
}

#[test]
fn checked_report_counts_the_12_43c_runtime_keys_as_checked() {
    // M-01 (решение владельца 31.12): пять рантайм-ключей 12-43c
    // гейтнуты структурной валидацией и входят в CHECKED — документ
    // только с ними не должен завышать `unchecked_top_level_fields`.
    let source = concat!(
        "mode: rule\n",
        "disable-keep-alive: true\n",
        "unified-delay: false\n",
        "tcp-concurrent: true\n",
        "keep-alive-idle: 30\n",
        "keep-alive-interval: 60\n",
    );
    let report = parse(source).check().expect("12-43c keys checked");
    assert_eq!(report.unchecked_top_level_fields, 0);

    // Неизвестный верхнеуровневый ключ по-прежнему считается.
    let source = concat!(
        "mode: rule\n",
        "disable-keep-alive: true\n",
        "custom: true\n",
    );
    let report = parse(source).check().expect("unknown root counted");
    assert_eq!(report.unchecked_top_level_fields, 1);
}
