//! Integration tests for the protocol field schema (PROTO-01, sub-item 5.1b).
//! Unit-level coverage lives in `aeris-config::protocol`; these tests exercise
//! the same schema through `ConfigDocument::check` and YAML fixtures.

use aeris_config::{CheckReport, ConfigDocument, Error};

fn check(source: &str) -> Result<CheckReport, Error> {
    ConfigDocument::parse(source.to_owned())
        .expect("parse")
        .check()
}

fn config_with_proxy(kind: &str, with_uuid: bool, extra: &str) -> String {
    let mut body =
        format!("  - name: A\n    type: {kind}\n    server: proxy.example\n    port: 443\n");
    if with_uuid {
        body.push_str("    uuid: \"00000000-0000-4000-8000-000000000000\"\n");
    }
    body.push_str(extra);
    format!("mode: rule\nproxies:\n{body}")
}

#[test]
fn accepts_protocol_fixture() {
    let source = include_str!("fixtures/protocol.yaml");
    let report = check(source).expect("protocol schema");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(report.rules_after_match, 0);
    assert_eq!(report.user_rules_after_match, 0);
}

#[test]
fn accepts_valid_protocol_fields() {
    let source = config_with_proxy(
        "vless",
        true,
        concat!(
            "    tls: true\n",
            "    network: xhttp\n",
            "    flow: xtls-rprx-vision\n",
            "    client-fingerprint: chrome\n",
            "    reality-opts:\n",
            "      public-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n",
            "      short-id: 6ba85179f3a2b4c5\n",
            "      support-x25519mlkem768: true\n",
            "    xhttp-opts:\n",
            "      mode: stream-one\n",
            "      headers:\n",
            "        X-Custom: \"\"\n",
        ),
    );
    assert!(check(&source).is_ok());
    // P2 срез K: vmess + mKCP (mkcp-opts — единственный носитель).
    let source = config_with_proxy(
        "vmess",
        true,
        concat!(
            "    tls: true\n",
            "    network: mkcp\n",
            "    mkcp-opts:\n",
            "      mtu: 1350\n",
            "      tti: 50\n",
            "      seed: \"\"\n",
            "      header: srtp\n",
        ),
    );
    assert!(check(&source).is_ok());
    // Unknown proxy fields stay ignored (outside the protocol schema).
    let source = config_with_proxy("ss", true, "    udp: true\n    some-future-key: 1\n");
    assert!(check(&source).is_ok());
}

#[test]
fn rejects_invalid_protocol_fields() {
    let cases = [
        (config_with_proxy("vless", false, ""), "proxies[].uuid"),
        (
            config_with_proxy("vless", true, "    network: quic\n"),
            "proxies[].network",
        ),
        (
            config_with_proxy("ss", true, "    network: ws\n"),
            "proxies[].network",
        ),
        (
            config_with_proxy("vless", true, "    flow: xtls-rprx-direct\n"),
            "proxies[].flow",
        ),
        (
            config_with_proxy("vmess", true, "    flow: xtls-rprx-vision\n"),
            "proxies[].flow",
        ),
        (
            config_with_proxy("vless", true, "    client-fingerprint: Chrome\n"),
            "proxies[].client-fingerprint",
        ),
        (
            config_with_proxy("vless", true, "    reality-opts:\n      short-id: ab\n"),
            "proxies[].reality-opts.public-key",
        ),
        (
            config_with_proxy(
                "vless",
                true,
                "    reality-opts:\n      public-key: \"bad key!\"\n",
            ),
            "proxies[].reality-opts.public-key",
        ),
        (
            config_with_proxy(
                "vless",
                true,
                concat!(
                    "    tls: false\n",
                    "    reality-opts:\n",
                    "      public-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n",
                ),
            ),
            "proxies[].reality-opts",
        ),
        (
            config_with_proxy(
                "vless",
                true,
                "    reality-opts:\n      pubic-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n",
            ),
            "proxies[].reality-opts",
        ),
        (
            config_with_proxy("vmess", true, "    xhttp-opts:\n      mode: auto\n"),
            "proxies[].xhttp-opts",
        ),
        // P2 срез K: mkcp-opts — только vmess (u vless/trojan kcp-блока нет).
        (
            config_with_proxy("vless", true, "    mkcp-opts:\n      mtu: 1350\n"),
            "proxies[].mkcp-opts",
        ),
        (
            config_with_proxy("trojan", false, "    mkcp-opts:\n      mtu: 1350\n"),
            "proxies[].mkcp-opts",
        ),
        // Неизвестный ключ mkcp-opts: опечатка отклоняется.
        (
            config_with_proxy("vmess", true, "    mkcp-opts:\n      mtp: 1\n"),
            "proxies[].mkcp-opts",
        ),
        // Отрицательный uint32: оркл-тип Go uint32 — fail-closed.
        (
            config_with_proxy("vmess", true, "    mkcp-opts:\n      mtu: -1\n"),
            "proxies[].mkcp-opts.mtu",
        ),
        (
            config_with_proxy("vless", true, "    xhttp-opts:\n      mode: bogus\n"),
            "proxies[].xhttp-opts.mode",
        ),
        // YAML 1.2: `yes` — не булев (strict_booleans); fail-closed.
        // D-66 п.1 (владелец 30.12, паритет «мягко»): `tls: null`
        // БОЛЬШЕ НЕ отказ — нулл-скаляр = НЕ задано (эталонный
        // weak-декодер structure.go:54-59 на null-данных ничего не
        // устанавливает); приняточтение — в принимает-тесте ниже.
        (
            config_with_proxy("vless", true, "    tls: yes\n"),
            "proxies[].tls",
        ),
    ];
    for (source, path) in cases {
        let error = check(&source).expect_err(&format!("expected rejection at {path}"));
        assert!(
            matches!(&error, Error::Shape(actual) if actual == path),
            "expected Shape({path}), got {error:?}"
        );
    }
    // D-66 п.1: нулл в булевом поле ноды — НЕ задано (дефолт).
    check(&config_with_proxy("vless", true, "    tls: null\n"))
        .expect("null bool is unset (D-66 п.1)");
}
