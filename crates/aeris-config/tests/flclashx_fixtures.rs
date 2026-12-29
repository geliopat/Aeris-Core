//! Sanitized fixtures derived from the pinned FlClashX/Mihomo reference shapes.
//!
//! Provenance and the D-26 parser review: docs/CONFIG-IMPLEMENTATION.md.
//! Every value is synthetic: `.example` domains, documentation IP ranges
//! (RFC 5737/6598 and 198.18.0.0/16), and placeholder credentials. These
//! fixtures prove that real reference shapes parse, pass the structural
//! check, and preserve the original bytes; they are not evidence of runtime
//! compatibility.

use aeris_config::ConfigDocument;

const DNS_REFERENCE: &str = include_str!("fixtures/flclashx/dns-reference.yaml");
const PROFILE_SECTION: &str = include_str!("fixtures/flclashx/profile-section.yaml");
const LAN_CONTROLLER: &str = include_str!("fixtures/flclashx/lan-controller.yaml");
const PROVIDERS_GROUPS: &str = include_str!("fixtures/flclashx/providers-groups.yaml");

#[test]
fn dns_reference_fixture_passes_and_preserves_source() {
    let doc = ConfigDocument::parse(DNS_REFERENCE.to_owned()).expect("dns-reference parses");
    let report = doc
        .check()
        .expect("dns-reference passes the structural check");
    assert_eq!(doc.original(), DNS_REFERENCE, "original bytes preserved");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(report.rules_after_match, 0);
    assert_eq!(report.user_rules_after_match, 0);
}

#[test]
fn dns_reference_fixture_covers_the_pinned_rawdns_key_set() {
    // The DNS section YAML keys of Mihomo af0c8cd6 (v1.19.35)
    // config/config.go (RawDNS struct, all 28). The fixture must cover the
    // complete reference set; a new upstream key extends the fixture and
    // this list together.
    const PINNED_RAW_DNS_KEYS: &[&str] = &[
        "enable",
        "prefer-h3",
        "ipv6",
        "ipv6-timeout",
        "use-hosts",
        "use-system-hosts",
        "respect-rules",
        "nameserver",
        "fallback",
        "fallback-filter",
        "fallback-lazy-query",
        "listen",
        "listen-routing-mark",
        "enhanced-mode",
        "fake-ip-range",
        "fake-ip-range6",
        "fake-ip-filter",
        "fake-ip-filter-mode",
        "fake-ip-disable-mapping",
        "fake-ip-ttl",
        "default-nameserver",
        "cache-algorithm",
        "cache-max-size",
        "nameserver-policy",
        "proxy-server-nameserver",
        "proxy-server-nameserver-policy",
        "direct-nameserver",
        "direct-nameserver-follow-policy",
    ];
    let value: serde_json::Value =
        serde_saphyr::from_str(DNS_REFERENCE).expect("fixture decodes with default options");
    let dns = value
        .get("dns")
        .and_then(serde_json::Value::as_object)
        .expect("fixture has a dns mapping");
    let mut keys: Vec<&str> = dns.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected = PINNED_RAW_DNS_KEYS.to_vec();
    expected.sort_unstable();
    assert_eq!(
        keys, expected,
        "fixture DNS keys must equal the pinned RawDNS set exactly"
    );
}

#[test]
fn profile_section_fixture_passes_and_preserves_source() {
    let doc = ConfigDocument::parse(PROFILE_SECTION.to_owned()).expect("profile-section parses");
    let report = doc
        .check()
        .expect("profile-section passes the structural check");
    assert_eq!(doc.original(), PROFILE_SECTION, "original bytes preserved");
    // `profile` is structurally checked (store-selected/store-fake-ip booleans),
    // so no root field is unchecked.
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(report.rules_after_match, 0);
}

#[test]
fn lan_controller_fixture_passes_and_preserves_source() {
    let doc = ConfigDocument::parse(LAN_CONTROLLER.to_owned()).expect("lan-controller parses");
    let report = doc
        .check()
        .expect("lan-controller passes the structural check");
    assert_eq!(doc.original(), LAN_CONTROLLER, "original bytes preserved");
    // The section 2 root keys now have structural checks (controller strings,
    // secret, LAN CIDR lists, geodata/log enums, geox-url map), and 11-6
    // (CFG-01) checked the `sniffer` section shape (the pinned RawSniffer
    // mirror). Only `listeners` remains outside the checked set by decision
    // (D-34-монитор) — and it is intentionally absent from this fixture.
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(report.rules_after_match, 0);
}

#[test]
fn providers_groups_fixture_passes_and_preserves_source() {
    let doc = ConfigDocument::parse(PROVIDERS_GROUPS.to_owned()).expect("providers-groups parses");
    let report = doc
        .check()
        .expect("providers-groups passes the structural check");
    assert_eq!(doc.original(), PROVIDERS_GROUPS, "original bytes preserved");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    // MATCH is the last rule, so nothing follows it.
    assert_eq!(report.rules_after_match, 0);
    assert_eq!(report.user_rules_after_match, 0);
}
