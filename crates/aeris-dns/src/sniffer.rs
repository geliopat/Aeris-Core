//! DNS-07 sniffer (stage 7): extract SNI from a TLS ClientHello and the
//! Host header from plaintext HTTP WITHOUT decryption (CONFIGURATION §5
//! DNS-07 subset). Pure byte-level parsing, fail-closed on malformed
//! structures. ECH limits noted: encrypted_client_hello hides SNI — such
//! ClientHellos yield None (documented limitation, not a failure).

use thiserror::Error;

/// Sniffing errors (typed, no payload echoes).
#[derive(Debug, Error)]
pub enum SniffError {
    /// TLS record layer malformed (short header / wrong content type).
    #[error("sniffer: malformed TLS record")]
    BadRecord,
    /// Handshake message malformed (short header / wrong type).
    #[error("sniffer: malformed handshake")]
    BadHandshake,
    /// ClientHello truncated or malformed.
    #[error("sniffer: malformed ClientHello")]
    BadClientHello,
    /// HTTP request head malformed.
    #[error("sniffer: malformed HTTP request")]
    BadHttp,
}

/// Outcome of sniffing one stream fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SniffResult {
    /// Server Name Indication from a TLS ClientHello.
    Sni(String),
    /// Host header from plaintext HTTP.
    Host(String),
    /// Fragment carried no extractable name (e.g. ECH-wrapped hello).
    None,
}

/// TLS record header sizes.
const RECORD_HEADER: usize = 5;
const HANDSHAKE_HEADER: usize = 4;
/// Extension type for server_name (RFC 6066 §3).
const EXT_SNI: u16 = 0x0000;

/// Extract SNI from a TLS ClientHello carried in a complete TLS record
/// (content type 22, handshake type 1). Fail-closed on truncation.
pub fn sniff_tls_sni(bytes: &[u8]) -> Result<Option<String>, SniffError> {
    // Non-handshake records are not errors: answer None (stage 7 sniffer
    // sees mixed traffic).
    if bytes.first() != Some(&0x16) {
        return Ok(None);
    }
    if bytes.len() < RECORD_HEADER + HANDSHAKE_HEADER {
        return Err(SniffError::BadRecord);
    }
    // TLS record: type(1) version(2) length(2).
    let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let rec_end = RECORD_HEADER + record_len.min(bytes.len() - RECORD_HEADER);
    let rec = &bytes[RECORD_HEADER..rec_end];
    // Handshake: type(1) length(3).
    if rec.len() < HANDSHAKE_HEADER + 4 {
        return Err(SniffError::BadHandshake);
    }
    if rec[0] != 0x01 {
        return Ok(None); // not a ClientHello
    }
    let hs_len = ((rec[1] as usize) << 16) | ((rec[2] as usize) << 8) | rec[3] as usize;
    let hs = &rec[HANDSHAKE_HEADER..HANDSHAKE_HEADER + hs_len.min(rec.len() - HANDSHAKE_HEADER)];
    parse_client_hello_sni(hs)
}

/// Разбор тела ClientHello (без TLS-записи и handshake-заголовка) →
/// SNI-расширение. Переиспользуется QUIC-сниффером: CRYPTO-фреймы
/// несут TLS-handshake без record-слоя (п.19, этап 7).
pub(crate) fn parse_client_hello_sni(hs: &[u8]) -> Result<Option<String>, SniffError> {
    if hs.len() < 34 {
        return Err(SniffError::BadClientHello);
    }
    // ClientHello: version(2) random(32) session_id_len(1) ...
    let mut pos = 2 + 32;
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    // cipher_suites: len(2) + data
    if pos + 2 > hs.len() {
        return Err(SniffError::BadClientHello);
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    // compression_methods: len(1) + data
    if pos + 1 > hs.len() {
        return Err(SniffError::BadClientHello);
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    // extensions: len(2) + data
    if pos + 2 > hs.len() {
        return Err(SniffError::BadClientHello);
    }
    let ext_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(hs.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_data_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_data_len > ext_end {
            break;
        }
        if ext_type == EXT_SNI {
            return parse_sni_extension(&hs[pos..pos + ext_data_len]);
        }
        pos += ext_data_len;
    }
    Ok(None) // no SNI extension (ECH case → documented limitation)
}

/// Parse the server_name list inside the SNI extension (RFC 6066 §3).
fn parse_sni_extension(data: &[u8]) -> Result<Option<String>, SniffError> {
    // list length(2), then entries: type(1) + name_len(2) + name.
    if data.len() < 2 {
        return Err(SniffError::BadClientHello);
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut pos = 2;
    let end = (2 + list_len).min(data.len());
    while pos + 3 <= end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            break;
        }
        if name_type == 0 {
            // host_name
            let name = String::from_utf8_lossy(&data[pos..pos + name_len]).to_lowercase();
            if name.is_empty() {
                return Err(SniffError::BadClientHello);
            }
            return Ok(Some(name));
        }
        pos += name_len;
    }
    Ok(None)
}

/// Extract the Host header from a plaintext HTTP/1.x request head.
pub fn sniff_http_host(bytes: &[u8]) -> Result<Option<String>, SniffError> {
    let head_end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(bytes.len().min(8192));
    let head = String::from_utf8_lossy(&bytes[..head_end]);
    for line in head.lines().skip(1) {
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case("host")
        {
            let host = value.trim().to_lowercase();
            // Strip optional :port.
            let host = match host.rsplit_once(':') {
                Some((h, p)) if p.parse::<u16>().is_ok() => h.to_string(),
                _ => host,
            };
            if host.is_empty() {
                return Err(SniffError::BadHttp);
            }
            return Ok(Some(host));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal ClientHello with an SNI extension.
    fn client_hello_with_sni(sni: &str) -> Vec<u8> {
        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]); // version
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // 1 cipher suite
        hs.extend_from_slice(&[0x01, 0x00]); // 1 compression method
        // extensions block
        let mut exts = Vec::new();
        let mut sni_payload = Vec::new();
        sni_payload.push(0x00); // host_name
        sni_payload.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_payload.extend_from_slice(sni.as_bytes());
        let mut sni_list = Vec::new();
        sni_list.extend_from_slice(&(sni_payload.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(&sni_payload);
        exts.extend_from_slice(&EXT_SNI.to_be_bytes());
        exts.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_list);
        hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs.extend_from_slice(&exts);

        // Handshake wrapper.
        let mut rec = vec![0x01];
        rec.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
        rec.extend_from_slice(&hs);
        // TLS record wrapper.
        let mut out = vec![0x16, 0x03, 0x03];
        out.extend_from_slice(&(rec.len() as u16).to_be_bytes());
        out.extend_from_slice(&rec);
        out
    }

    #[test]
    fn sni_extracted() {
        let hello = client_hello_with_sni("www.youtube.com");
        let got = sniff_tls_sni(&hello).expect("sniff");
        assert_eq!(got.as_deref(), Some("www.youtube.com"));
    }

    #[test]
    fn no_sni_extension_returns_none() {
        // ClientHello without extensions block → None (ECH-like).
        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        hs.extend_from_slice(&[0x01, 0x00]);
        hs.extend_from_slice(&[0x00, 0x00]); // empty extensions
        let mut rec = vec![0x01];
        rec.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
        rec.extend_from_slice(&hs);
        let mut out = vec![0x16, 0x03, 0x03];
        out.extend_from_slice(&(rec.len() as u16).to_be_bytes());
        out.extend_from_slice(&rec);
        assert_eq!(sniff_tls_sni(&out).expect("sniff"), None);
    }

    #[test]
    fn truncated_hello_fails_closed() {
        let hello = client_hello_with_sni("x.com");
        let mut bad = hello.clone();
        bad.truncate(hello.len() / 2);
        assert!(sniff_tls_sni(&bad).is_err());
    }

    #[test]
    fn http_host_extracted() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: Example.COM:443\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(
            sniff_http_host(req).expect("sniff").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn http_no_host_none() {
        let req = b"GET / HTTP/1.0\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(sniff_http_host(req).expect("sniff"), None);
    }

    #[test]
    fn non_tls_record_none() {
        assert_eq!(
            sniff_tls_sni(&[0x17, 0x03, 0x03, 0x00, 0x00]).expect("sniff"),
            None
        );
    }

    // -- D-54 gap closure: record/handshake guards, ClientHello
    //    truncation arms, extension/SNI-list arms, HTTP host edges --

    /// D-54 helper: wrap a raw handshake body into a full TLS record.
    fn wrap_record(hs_type: u8, hs: &[u8]) -> Vec<u8> {
        let mut rec = vec![hs_type];
        rec.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
        rec.extend_from_slice(hs);
        let mut out = vec![0x16, 0x03, 0x03];
        out.extend_from_slice(&(rec.len() as u16).to_be_bytes());
        out.extend_from_slice(&rec);
        out
    }

    #[test]
    fn record_and_handshake_guards() {
        // D-54: short TLS record → BadRecord.
        assert!(matches!(
            sniff_tls_sni(&[0x16, 0x03, 0x03, 0x00]),
            Err(SniffError::BadRecord)
        ));
        // Record with too little handshake content → BadHandshake.
        assert!(matches!(
            sniff_tls_sni(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00]),
            Err(SniffError::BadHandshake)
        ));
        // Handshake type != ClientHello → None.
        let pkt = wrap_record(0x02, &[0u8; 8]); // ServerHello type
        assert_eq!(sniff_tls_sni(&pkt).expect("sniff"), None);
    }

    #[test]
    fn client_hello_truncation_arms() {
        // D-54: parse_client_hello_sni truncation guards, directly.
        // (a) Cut inside cipher_suites length.
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0); // sid len
        hs.resize(36, 0); // pos=35, needs 2 more bytes
        assert!(matches!(
            parse_client_hello_sni(&hs),
            Err(SniffError::BadClientHello)
        ));
        // (b) Cut before compression_methods.
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // cs len 2 + data
        hs.resize(39, 0); // pos=39, needs 1 more byte
        assert!(matches!(
            parse_client_hello_sni(&hs),
            Err(SniffError::BadClientHello)
        ));
        // (c) Cut before extensions length.
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        hs.extend_from_slice(&[0x01, 0x00]); // comp len 1 + method
        hs.resize(42, 0); // pos=41, needs 2 more bytes
        assert!(matches!(
            parse_client_hello_sni(&hs),
            Err(SniffError::BadClientHello)
        ));
    }

    #[test]
    fn extension_and_sni_list_arms() {
        // D-54 helper: ClientHello body around a custom extensions block.
        let build = |exts: &[u8]| -> Vec<u8> {
            let mut hs = vec![0x03, 0x03];
            hs.extend_from_slice(&[0u8; 32]);
            hs.push(0);
            hs.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
            hs.extend_from_slice(&[0x01, 0x00]);
            hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            hs.extend_from_slice(exts);
            hs
        };
        // (a) Extension data length beyond the block → stop, None.
        let exts = vec![0x00, 0x00, 0x00, 0x64]; // SNI type, data_len 100
        assert_eq!(parse_client_hello_sni(&build(&exts)).expect("sniff"), None);
        // (b) SNI extension with a 1-byte list → BadClientHello.
        let exts = vec![0x00, 0x00, 0x00, 0x01, 0x00];
        assert!(matches!(
            parse_client_hello_sni(&build(&exts)),
            Err(SniffError::BadClientHello)
        ));
        // (c) Entry name longer than the list → stop, None.
        let exts = vec![
            0x00, 0x00, 0x00, 0x05, // ext SNI, data_len 5
            0x00, 0x03, // list_len 3
            0x00, 0x00, 0x0a, // type 0, name_len 10
            b'a', b'b', b'c',
        ];
        assert_eq!(parse_client_hello_sni(&build(&exts)).expect("sniff"), None);
        // (d) Empty host_name → BadClientHello.
        // data: list_len=3, entry type 0, name_len 0 (5 bytes total).
        let exts = vec![0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00];
        assert!(matches!(
            parse_client_hello_sni(&build(&exts)),
            Err(SniffError::BadClientHello)
        ));
        // (e) Non-host_name entry skipped, then host_name found.
        let mut data: Vec<u8> = vec![0x00, 0x10]; // list_len 16
        data.extend_from_slice(&[0x01, 0x00, 0x02, b'a', b'b']);
        data.extend_from_slice(&[0x00, 0x00, 0x08]);
        data.extend_from_slice(b"test.com");
        let mut exts = vec![0x00, 0x00];
        exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&data);
        let got = parse_client_hello_sni(&build(&exts)).expect("sniff");
        assert_eq!(got.as_deref(), Some("test.com"));
        // (f) Only non-host_name entries → None.
        let mut data: Vec<u8> = vec![0x00, 0x05];
        data.extend_from_slice(&[0x01, 0x00, 0x02, b'a', b'b']);
        let mut exts = vec![0x00, 0x00];
        exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&data);
        assert_eq!(parse_client_hello_sni(&build(&exts)).expect("sniff"), None);
    }

    #[test]
    fn http_host_without_port_and_empty() {
        // D-54: host without :port passes through unchanged.
        let req = b"GET / HTTP/1.1\r\nHost: Example.COM\r\n\r\n";
        assert_eq!(
            sniff_http_host(req).expect("sniff").as_deref(),
            Some("example.com")
        );
        // D-54: empty host after port strip → BadHttp.
        let req = b"GET / HTTP/1.1\r\nHost: :443\r\n\r\n";
        assert!(matches!(sniff_http_host(req), Err(SniffError::BadHttp)));
    }
}
