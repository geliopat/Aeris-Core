//! Live end-to-end proof: dial a real VLESS+XHTTP+REALITY node from a Clash
//! config and fetch the public egress IP through the tunnel.
//!
//! Gated on `AERIS_LIVE_CONFIG` (path to a Clash YAML with at least one
//! proxy); skipped when unset so CI never touches the network. The test
//! sends a plain HTTP GET to `api.ipify.org:80` through the VLESS TCP pipe
//! and asserts the downlink carries a valid IPv4 address. Only the IP is
//! printed — node credentials never leave the process.

use aeris_connect::{NodeSpec, TargetSpec, xhttp_options_from_proxy};

#[tokio::test]
async fn live_eip_through_xhttp_reality_tunnel() {
    let Some(path) = std::env::var("AERIS_LIVE_CONFIG")
        .ok()
        .filter(|p| !p.is_empty())
    else {
        eprintln!("skip: AERIS_LIVE_CONFIG unset (live eip test skipped)");
        return;
    };
    let source = std::fs::read_to_string(&path).expect("read live config");
    let doc = aeris_config::ConfigDocument::parse(source).expect("parse live config");
    let proxies = doc.proxies().expect("proxies present");
    let proxy = &proxies[0];

    // Egress-IP echo service over plain HTTP: the reference server dials the
    // target and pipes bytes both ways (VLESS TCP command).
    let target = TargetSpec {
        host: "api.ipify.org".to_owned(),
        port: 80,
    };
    let spec = NodeSpec::from_proxy_json(proxy, target).expect("node spec");
    let options = xhttp_options_from_proxy(proxy);

    let uplink = b"GET /?format=text HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let downlink = aeris_connect::connect_xhttp_reality(&spec, &options, uplink, deadline)
        .await
        .expect("live connect through REALITY");

    // Downlink contract: raw bytes with the 2-byte VLESS response header
    // first; the target's HTTP response follows.
    assert!(downlink.len() >= 2, "downlink too short");
    let body = &downlink[2..];
    let text = String::from_utf8_lossy(body);
    println!(
        "downlink status line: {}",
        text.lines().next().unwrap_or("")
    );

    let body_text = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.trim().to_owned())
        .unwrap_or_default();
    assert!(
        body_text.parse::<std::net::Ipv4Addr>().is_ok(),
        "expected an IPv4 egress address, got: {body_text:?}"
    );
    println!("EGRESS IPv4 through tunnel: {body_text}");
}
