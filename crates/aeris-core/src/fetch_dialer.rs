//! Named-proxy fetch dial over the node composition (срез 12-46 P12).
//!
//! # Shape
//!
//! The production [`FetchDialer`](aeris_reload::FetchDialer) implementation
//! for provider fetches: the composition owns the node inventory
//! ([`compose_nodes`](crate::node_composition::compose_nodes) — vless
//! носители), the dial resolves the proxy NAME against it and carries the
//! connection over the node protocol (C.7d4b precedent:
//! [`connect_node`](aeris_connect::connect_node) → session halves → the
//! pump pair onto a duplex the vehicle drives).
//!
//! Parity anchors (mihomo `af0c8cd6`):
//!
//! - Name resolution — `resolveMetadata` (tunnel/tunnel.go:324-331):
//!   `proxies[name]`; unknown name → error → the connection fails → the
//!   fetch fails (honest cascade outcome, never a session failure).
//! - Target override — the fetch target is the URL coordinates (host:port
//!   from the vehicle's [`SeamConnector`](aeris_reload) adapter); the
//!   semantics mirror `VlessTunDialer::spec_for` (tun_bridge.rs): the
//!   template target is replaced by the flow destination. Domains ride
//!   `Address::Domain` (remote resolution at the proxy server — the
//!   reference `net.Dial` semantics).
//! - Per-node TLS — the 12-43d P3/P4 override set (trust/ech/shadow-tls)
//!   rebuilds the client config via
//!   [`vless_client_tls`](aeris_connect::vless_client_tls); INACTIVE set →
//!   the shared system config (zero behaviour change). The rebuild is
//!   AWAITED (never `block_on`): the fetch stream lives on the owner
//!   runtime — decision-7 home boundary intact (tun_bridge's pump-thread
//!   `block_on` precedent does NOT apply here).
//! - The pipe — duplex + two pump tasks (C.7d4b partial-write discipline:
//!   `VlessWriteHalf::write` advances by the returned count; the downlink
//!   ends on session EOF/error; the vehicle dropping the duplex end closes
//!   the pumps → the session drops → the node connection closes).
//!
//! # Boundaries (журнал 12-46)
//!
//! - WG-ноги и отложенные протоколы — «неизвестное имя» на диале:
//!   носитель шва — vless-ноды композиции (последовательно границе
//!   `VlessTunDialer`).
//! - Активный `smux`-блок ноды — честный отказ (прецедент C8 каскадного
//!   диала: носитель шва не обслуживает мультиплексорные пулы).
//! - Per-node TLS rebuild happens PER DIAL (no cache): provider fetches
//!   ride the refresh cadence — the rebuild frequency stays negligible;
//!   the tun-bridge cache precedent (pump-thread sync) does not transfer.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use aeris_connect::{NodeSpec, TargetSpec, connect_node, vless_client_tls};
use aeris_reload::FetchDialer;
use aeris_transport::Transport;
use rustls::ClientConfig;

/// The fetch bridge duplex capacity (C.7d4b precedent: bounded queues —
/// the pipeline cap order; provider payloads ride HTTP framing, the
/// backpressure is the node session itself).
const FETCH_DIAL_QUEUE: usize = 64;

/// The pump task buffer (mirror: the TCP bridge downlink buffer order).
const FETCH_DIAL_BUF: usize = 16 * 1024;

/// The composition-backed fetch dialer (D-54 production implementation):
/// immutable per generation (the owner loop rebuilds it per applied
/// document — the wiring generation ReCreate discipline).
pub struct CompositionFetchDialer {
    /// The vless node inventory (имя → шаблон; `compose_nodes` носители).
    nodes: HashMap<String, NodeSpec>,
    /// The shared transport lifecycle (Clone — Arc-контрол).
    transport: Transport,
    /// The shared system TLS config (пер-нода перестройка — на диале).
    tls: Arc<ClientConfig>,
}

impl CompositionFetchDialer {
    /// Build the dialer over the generation inputs.
    #[must_use]
    pub fn new(
        nodes: HashMap<String, NodeSpec>,
        transport: Transport,
        tls: Arc<ClientConfig>,
    ) -> Self {
        Self {
            nodes,
            transport,
            tls,
        }
    }
}

impl FetchDialer for CompositionFetchDialer {
    fn dial(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<aeris_reload::FetchStream>> + Send>> {
        // Name resolution (parity resolveMetadata, tunnel.go:324-331):
        // unknown name → I/O error → the vehicle read fails (honest
        // cascade outcome). WG-ноги/отложенные протоколы — та же ветка
        // (граница носителя, доки модуля).
        let Some(template) = self.nodes.get(proxy) else {
            let message = format!("unknown proxy: {proxy}");
            return Box::pin(async move { Err(io::Error::other(message)) });
        };
        // Target override (spec_for semantics): the fetch target = URL
        // coordinates; домены едут `Address::Domain` (удалённый резолв —
        // `target_address` держит доменную форму).
        let mut spec = template.clone();
        spec.target = TargetSpec {
            host: host.to_owned(),
            port,
        };
        let transport = self.transport.clone();
        let shared_tls = Arc::clone(&self.tls);
        let label = proxy.to_owned();
        Box::pin(async move {
            // C8 precedent: активный smux-блок — честный отказ (носитель
            // шва пулы мультиплексора не обслуживает).
            if spec.smux.as_ref().is_some_and(|options| options.enabled) {
                return Err(io::Error::other(format!(
                    "proxy {label}: the smux block is not supported on the fetch dial"
                )));
            }
            // Пер-нода TLS при АКТИВНОМ наборе переопределений
            // (12-43d P3/P4 семантика; AWAIT — дом-граница решения 7:
            // фетч-поток живёт на рантайме owner-потока). REALITY-
            // композиция ClientConfig НЕ принимает (прецедент C6).
            let tls = if spec.tls_overrides_active() {
                vless_client_tls(&spec, None, false)
                    .await
                    .map_err(|err| io::Error::other(err.to_string()))?
            } else {
                Arc::clone(&shared_tls)
            };
            // The node session (C.7d4b: connect → split → pump).
            let session = connect_node(&spec, &transport, tls)
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            let (reader, writer) = session.split();
            let (client_side, tunnel_side) = tokio::io::duplex(FETCH_DIAL_QUEUE);
            // Split the tunnel end: the uplink task reads the vehicle
            // writes, the downlink task writes the session reads (one
            // duplex end pair serves BOTH directions — tokio duplex
            // semantics; `io::split` gives the tasks independent halves).
            let (mut tunnel_read, mut tunnel_write) = tokio::io::split(tunnel_side);
            // Uplink pump: duplex → session write half (the partial-write
            // discipline — `VlessWriteHalf::write` advances by the
            // returned count). EOF/error ends the task (the vehicle
            // dropped the duplex end — the session closes).
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt as _;
                let mut writer = writer;
                let mut buf = vec![0u8; FETCH_DIAL_BUF];
                loop {
                    match tunnel_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut offset = 0;
                            while offset < n {
                                match writer.write(&buf[offset..n]).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(moved) => offset += moved,
                                }
                            }
                        }
                    }
                }
            });
            // Downlink pump: session read half → duplex (EOF/error ends
            // the task; a dropped vehicle end fails the writes → the task
            // ends → the session drops → the node connection closes).
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt as _;
                let mut reader = reader;
                let mut buf = vec![0u8; FETCH_DIAL_BUF];
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tunnel_write.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            Ok(client_side)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The minimal node template (aeris-connect spec tests mirror).
    fn node_spec(server: &str, port: u16) -> NodeSpec {
        NodeSpec {
            uuid: "11223344-5566-7788-9900-aabbccddeeff".to_owned(),
            server: server.to_owned(),
            port,
            server_name: None,
            reality: None,
            network: aeris_connect::NodeNetwork::Tcp,
            vision: false,
            encryption: None,
            udp: true,
            xudp: false,
            packet_addr: false,
            fingerprint: None,
            ws_opts: None,
            http_opts: None,
            grpc_opts: None,
            h2_opts: None,
            mkcp_opts: None,
            alpn: None,
            dial: Default::default(),
            smux: None,
            ech: None,
            shadow_tls: None,
            trust: Default::default(),
            target: TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        }
    }

    /// The inert transport + TLS pair (тun_bridge precedent): the forms
    /// refuse before/within the dial — the values are never touched
    /// (empty root store: no handshake is possible).
    fn inert_transport_and_tls() -> (Transport, Arc<ClientConfig>) {
        let transport =
            Transport::new(aeris_transport::Settings::default()).expect("default settings");
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("safe default protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        (transport, tls)
    }

    fn dialer(nodes: HashMap<String, NodeSpec>) -> CompositionFetchDialer {
        let (transport, tls) = inert_transport_and_tls();
        CompositionFetchDialer::new(nodes, transport, tls)
    }

    #[tokio::test]
    async fn unknown_name_fails_the_dial() {
        // Parity resolveMetadata (tunnel.go:324-331): неизвестное имя →
        // ошибка → соединение падает (честный исход каскада, НЕ отказ
        // сессии). WG-ноги/отложенные протоколы — та же ветка (носитель).
        let dialer = dialer(HashMap::new());
        let err = dialer.dial("nope", "example.com", 443).await.unwrap_err();
        assert!(err.to_string().contains("unknown proxy"), "{err}");
    }

    #[tokio::test]
    async fn smux_node_refuses_on_the_fetch_dial() {
        // C8 precedent: активный smux-блок — честный отказ (носитель шва
        // пулы мультиплексора не обслуживает).
        let mut spec = node_spec("127.0.0.1", 1);
        spec.smux = Some(aeris_connect::SmuxOptions {
            enabled: true,
            ..Default::default()
        });
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), spec);
        let dialer = dialer(nodes);
        let err = dialer.dial("p", "example.com", 443).await.unwrap_err();
        assert!(err.to_string().contains("smux"), "{err}");
    }

    #[tokio::test]
    async fn inactive_overrides_reach_the_dial_with_the_shared_tls() {
        // НЕактивный набор переопределений → общий конфиг (нулевое
        // изменение поведения): диал доходит до connect_node и падает
        // отказом соединения (loopback:1 — refused), НЕ перестройкой TLS
        // и НЕ отказом имени.
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), node_spec("127.0.0.1", 1));
        let dialer = dialer(nodes);
        let err = dialer.dial("p", "example.com", 443).await.unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("unknown proxy"), "{text}");
        assert!(!text.contains("smux"), "{text}");
    }
}
