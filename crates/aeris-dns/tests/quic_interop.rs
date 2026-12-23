//! п.19 QUIC-сниффинг интероп-гейт (D-35 «браузерная имитация» без сети):
//! реальные Long Header-пакеты генерирует quinn-proto 0.11.19 — тот же
//! стек, что и наш DoH H3/DoQ. ClientHello несёт SNI заданного домена;
//! наш сниффер обязан извлечь его побайтово. Сеть не нужна: `Endpoint`
//! офлайновый, транспорт эмулируется буфером `poll_transmit`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use aeris_dns::sniff_quic_initial;
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{ClientConfig, Endpoint, EndpointConfig};

#[test]
fn quinn_generated_initial_yields_sni() {
    // TLS-клиент как у браузера для HTTP/3: TLS1.3, ALPN h3.
    // PQ-группа (X25519MLKEM768) раздувает ClientHello до ~1.7KB и тот
    // фрагментируется по Initial-пакетам — сниффер одного пакета SNI не
    // увидит (решение о реассемблинге — этап 9+). Для однопакетного
    // гейта оставляем только классическую X25519.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|g| matches!(g.name(), rustls::NamedGroup::X25519));
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("TLS1.3 в провайдере")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic = QuicClientConfig::try_from(tls).expect("initial suite в провайдере");
    let client_cfg = ClientConfig::new(Arc::new(quic));

    let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let now = Instant::now();
    // example.com:443 — адрес берётся как константа, сети не касаются.
    let remote: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let (_ch, mut conn) = endpoint
        .connect(now, client_cfg, remote, "example.com")
        .expect("офлайновый коннект");

    let mut buf = Vec::new();
    let mut found: Option<String> = None;
    for _ in 0..10 {
        // Двигаем машину состояний — она формирует пакеты.
        let _ = conn.poll();
        loop {
            buf.clear();
            let Some(tx) = conn.poll_transmit(now, 1, &mut buf) else {
                break;
            };
            let pkt = buf[..tx.size].to_vec(); // owned, освобождает буфер
            match sniff_quic_initial(&pkt) {
                Ok(Some(info)) => {
                    found = info.sni;
                    break;
                }
                Ok(None) => {}
                Err(e) => panic!("ошибка сниффера на реальном пакете quinn: {e}"),
            }
        }
        if found.is_some() {
            break;
        }
    }
    assert_eq!(
        found.as_deref(),
        Some("example.com"),
        "реальный Initial от quinn-proto не дал SNI"
    );
}
