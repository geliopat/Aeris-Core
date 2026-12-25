//! Full-duplex session loopback tests for the VMess client session layer
//! (D-54 depth batch 3 slice 2).
//!
//! Each test wires a [`VmessClient`] session over `tokio::io::duplex` to an
//! in-test server that speaks the reference VMess wire (both handshake
//! branches, the lazy response-header exchange, and both body-pipeline
//! directions). The server side is harness plumbing — assertions target the
//! client crate's session behavior (read buffering, EOF propagation, error
//! classification, XUDP frame parsing). Wire-format correctness itself is
//! carried by the committed oracle fixtures (`oracle_replay.rs`).

use aeris_vmess::header::{DecodedHandshake, decode_handshake_aead, decode_handshake_legacy};
use aeris_vmess::{
    Address, BodyReader, BodyWriter, COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, Cfb128,
    HandshakeMaterial, OPTION_DATA, STATUS_END, STATUS_KEEP, STATUS_KEEP_ALIVE, STATUS_NEW,
    VmessClient, address, crypto, hash, kdf,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

// ---------------------------------------------------------------------------
// Shared test fixtures
// ---------------------------------------------------------------------------

/// Fixed handshake material (deterministic; no OS randomness in tests).
fn material() -> HandshakeMaterial {
    HandshakeMaterial {
        auth_rand4: [0xa1; 4],
        conn_nonce: [0xb2; 8],
        request_key: [0xc3; 16],
        request_nonce: [0xd4; 16],
        response_header: 0x5a,
        padding: vec![0xe5; 5],
        unix_time: 1_735_000_000,
    }
}

/// Deterministic padding RNG for body writes.
struct FixedRng(u8);

impl aeris_vmess::Rng for FixedRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> aeris_vmess::Result<()> {
        for b in buf.iter_mut() {
            *b = self.0;
        }
        Ok(())
    }
}

/// Protocol fixed-header size (`header.rs` FIXED_HEADER_LEN).
const FIXED_HEADER: usize = 38;

/// Wire length of the AEAD handshake envelope for a known configuration.
fn aead_envelope_len(command: u8, dest: &Address, padding_len: usize) -> usize {
    let addr_part = if command == COMMAND_MUX {
        0
    } else {
        address::addrport_len(dest)
    };
    16 + 18 + 8 + (FIXED_HEADER + addr_part + padding_len + 4) + 16
}

/// Wire length of the legacy handshake for a known configuration.
fn legacy_handshake_len(command: u8, dest: &Address, padding_len: usize) -> usize {
    let addr_part = if command == COMMAND_MUX {
        0
    } else {
        address::addrport_len(dest)
    };
    16 + FIXED_HEADER + addr_part + padding_len + 4
}

// ---------------------------------------------------------------------------
// Server-side handshake readers (exact-length reads; no over-read)
// ---------------------------------------------------------------------------

/// Server: read the AEAD handshake envelope exactly, decode with the
/// production decoder.
async fn server_read_aead(
    stream: &mut DuplexStream,
    cmd_key: &[u8; 16],
    command: u8,
    dest: &Address,
    padding_len: usize,
) -> DecodedHandshake {
    let len = aead_envelope_len(command, dest, padding_len);
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.expect("aead handshake");
    decode_handshake_aead(cmd_key, &buf).expect("decode aead handshake")
}

/// Server: read the legacy handshake exactly (id-prefix ‖ CFB header),
/// verify the id-prefix, decode with the production decoder.
#[allow(clippy::too_many_arguments)]
async fn server_read_legacy(
    stream: &mut DuplexStream,
    cmd_key: &[u8; 16],
    alter_key: &[u8; 16],
    command: u8,
    dest: &Address,
    padding_len: usize,
    unix_time: i64,
) -> DecodedHandshake {
    let len = legacy_handshake_len(command, dest, padding_len);
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.expect("legacy handshake");
    assert_eq!(
        buf[..16],
        kdf::legacy_id_prefix(alter_key, unix_time),
        "legacy id-prefix"
    );
    decode_handshake_legacy(cmd_key, &buf, alter_key, unix_time).expect("decode legacy handshake")
}

// ---------------------------------------------------------------------------
// Server-side response header writers
// ---------------------------------------------------------------------------

/// Server: write the AEAD response header (`sealedLen ‖ sealedHeader`).
async fn server_write_response_aead(
    stream: &mut DuplexStream,
    req_key: &[u8; 16],
    req_nonce: &[u8; 16],
    resp_header: u8,
    option: u8,
) {
    let (rk, rn) = kdf::aead_response_keys(req_key, req_nonce);
    let len_key_full = kdf::kdf(&rk, kdf::SALT_RESP_HEADER_LEN_KEY, &[]);
    let len_nonce_full = kdf::kdf(&rn, kdf::SALT_RESP_HEADER_LEN_IV, &[]);
    let hdr_key_full = kdf::kdf(&rk, kdf::SALT_RESP_HEADER_PAYLOAD_KEY, &[]);
    let hdr_nonce_full = kdf::kdf(&rn, kdf::SALT_RESP_HEADER_PAYLOAD_IV, &[]);
    let plain = [resp_header, option, 0, 0];
    let len_seal = crypto::aead_seal(
        crypto::AeadAlgorithm::Aes128Gcm,
        &len_key_full[..16],
        &len_nonce_full[..12],
        &[],
        &(plain.len() as u16).to_be_bytes(),
    )
    .expect("resp len seal");
    let hdr_seal = crypto::aead_seal(
        crypto::AeadAlgorithm::Aes128Gcm,
        &hdr_key_full[..16],
        &hdr_nonce_full[..12],
        &[],
        &plain,
    )
    .expect("resp header seal");
    stream.write_all(&len_seal).await.expect("resp len");
    stream.write_all(&hdr_seal).await.expect("resp header");
}

/// Server: legacy response — one continuous CFB stream (MD5-derived keys)
/// carrying the 4-byte header and every subsequent body chunk, exactly like
/// the reference `CreateReader(c.Conn, headerReader, ...)` continuation.
struct LegacyRespStream {
    stream: DuplexStream,
    cfb: Cfb128,
}

impl LegacyRespStream {
    fn new(stream: DuplexStream, req_key: &[u8; 16], req_nonce: &[u8; 16]) -> Self {
        let (rk, rn) = kdf::legacy_response_keys(req_key, req_nonce);
        Self {
            stream,
            cfb: Cfb128::new_encrypt(&rk, &rn),
        }
    }

    async fn write_header(&mut self, resp_header: u8, option: u8) {
        let mut buf = vec![resp_header, option, 0, 0];
        self.cfb.process(&mut buf);
        self.stream
            .write_all(&buf)
            .await
            .expect("legacy resp header");
    }

    /// One legacy body chunk: `BE16(4+len) ‖ BE32(fnv) ‖ piece`, CFB-continued.
    async fn write_chunk(&mut self, piece: &[u8]) {
        let mut plain = Vec::with_capacity(6 + piece.len());
        plain.extend_from_slice(&((4 + piece.len()) as u16).to_be_bytes());
        plain.extend_from_slice(&hash::fnv1a32(piece).to_be_bytes());
        plain.extend_from_slice(piece);
        self.cfb.process(&mut plain);
        self.stream
            .write_all(&plain)
            .await
            .expect("legacy resp chunk");
    }

    /// Zero-length chunk (length field 0) — reference EOF marker.
    async fn write_zero_chunk(&mut self) {
        let mut plain = vec![0u8, 0u8];
        self.cfb.process(&mut plain);
        self.stream
            .write_all(&plain)
            .await
            .expect("legacy resp zero chunk");
    }

    async fn finish(mut self) {
        self.stream.flush().await.expect("flush");
    }
}

// ---------------------------------------------------------------------------
// Server-side body helpers
// ---------------------------------------------------------------------------

/// Server: read the request-direction body until `chunks_wanted` chunks are
/// decoded (partial reads accumulate inside the BodyReader).
async fn server_read_body(
    reader: &mut BodyReader,
    stream: &mut DuplexStream,
    chunks_wanted: usize,
) -> Vec<Vec<u8>> {
    let mut decoded: Vec<Vec<u8>> = Vec::new();
    let mut raw = vec![0u8; 1 << 16];
    while decoded.len() < chunks_wanted {
        let n = stream.read(&mut raw).await.expect("body read");
        assert!(n > 0, "client closed before sending body");
        let out = reader.feed(&raw[..n]).expect("body decode");
        decoded.extend(out.chunks);
    }
    decoded
}

/// Server: echo helper — write chunks with the response-direction writer.
async fn server_write_chunks(writer: &mut BodyWriter, stream: &mut DuplexStream, chunks: &[&[u8]]) {
    let mut rng = FixedRng(0x77);
    for chunk in chunks {
        let mut wire = Vec::new();
        writer
            .write(chunk, &mut rng, &mut wire)
            .expect("server body write");
        stream
            .write_all(&wire)
            .await
            .expect("server body write_all");
    }
    stream.flush().await.expect("server flush");
}

// ---------------------------------------------------------------------------
// XUDP frame helpers (server side)
// ---------------------------------------------------------------------------

/// Parse one client XUDP frame (first or keep) from the accumulated stream.
/// Returns `(consumed_total, port, dest, payload)`.
fn parse_client_frame(buf: &[u8]) -> Option<(usize, u16, Address, Vec<u8>)> {
    if buf.len() < 7 {
        return None;
    }
    let status = buf[4];
    let len_field = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if len_field < 5 {
        return None;
    }
    let (addr_consumed, port, addr) = address::read_addrport(buf, 7).ok()?;
    let mut p = 7 + addr_consumed;
    if status == STATUS_NEW {
        // First frame: length field = 5 + addrLen + gidLen.
        let gid_len = len_field.checked_sub(5 + addr_consumed)?;
        if gid_len != 0 && gid_len != 8 {
            return None;
        }
        p += gid_len;
    } else {
        // Keep frame: length field = 5 + addrLen.
        if len_field != 5 + addr_consumed {
            return None;
        }
    }
    if buf.len() < p + 2 {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    let payload_start = p + 2;
    if buf.len() < payload_start + payload_len {
        return None;
    }
    Some((
        payload_start + payload_len,
        port,
        addr,
        buf[payload_start..payload_start + payload_len].to_vec(),
    ))
}

/// Server datagram frame (StatusKeep, option data): the shape the reference
/// `serverMuxPacketConn.WritePacket` emits.
fn server_datagram_frame(port: u16, src: &Address, payload: &[u8]) -> Vec<u8> {
    let mut addrport = Vec::new();
    address::write_addrport(&mut addrport, port, src);
    let mut frame = Vec::with_capacity(9 + addrport.len() + payload.len());
    frame.extend_from_slice(&((5 + addrport.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // session id
    frame.push(STATUS_KEEP);
    frame.push(OPTION_DATA);
    frame.push(aeris_vmess::NETWORK_UDP);
    frame.extend_from_slice(&addrport);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn server_end_frame() -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.push(STATUS_END);
    frame.push(0);
    frame
}

fn server_keepalive_frame() -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.push(STATUS_KEEP_ALIVE);
    frame.push(0);
    frame
}

/// Join a server task with a deadline (hangs surface as failures, not stalls).
macro_rules! join_server {
    ($handle:expr) => {
        tokio::time::timeout(std::time::Duration::from_secs(10), $handle)
            .await
            .expect("server task did not finish in time")
            .expect("server task panicked")
    };
}

// ---------------------------------------------------------------------------
// TCP sessions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tcp_gcm_echo_partial_reads_and_close_eof() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let dest = Address::V4([93, 184, 216, 34]);
    let mat = material();
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_TCP,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let chunks = server_read_body(&mut reader, &mut stream, 1).await;
        let payload: Vec<u8> = chunks.concat();
        // Echo with response-direction keys.
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        server_write_chunks(&mut writer, &mut stream, &[&payload]).await;
        // End of task drops the stream → client sees EOF.
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_tcp(client_stream, 443, &dest, &mat, FixedRng(0x11))
        .await
        .unwrap();

    let payload: Vec<u8> = (0..100u32).map(|i| (i % 251) as u8).collect();
    sess.write(&payload).await.unwrap();

    // Partial read: 40 of 100 bytes (buffered remainder kept).
    let mut buf = [0u8; 40];
    let n = sess.read(&mut buf).await.unwrap();
    assert_eq!(n, 40);
    assert_eq!(&buf[..], &payload[..40]);
    // Remainder: consumes the buffered tail (clear path).
    let mut buf2 = [0u8; 64];
    let n = sess.read(&mut buf2).await.unwrap();
    assert_eq!(n, 60);
    assert_eq!(&buf2[..60], &payload[40..]);
    // Stream closed by the server → EOF (read returns 0).
    let n = sess.read(&mut buf2).await.unwrap();
    assert_eq!(n, 0);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn tcp_legacy_multichunk_echo() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let alter_key = kdf::alter_id_key(&uuid);
    let dest = Address::V4([93, 184, 216, 34]);
    let mat = material();
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_legacy(
            &mut stream,
            &cmd_key,
            &alter_key,
            COMMAND_TCP,
            &dest_s,
            mat_s.padding.len(),
            mat_s.unix_time,
        )
        .await;
        let h = &decoded.header;
        assert_eq!(h.command, COMMAND_TCP);
        assert_eq!(h.option, 1); // legacy: chunk-stream only
        // Read the request body first; the response header follows on the
        // same continuous CFB stream (order on the wire is irrelevant here).
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        // 20000 bytes split into 15000 + 5000 by the client writer.
        let chunks = server_read_body(&mut reader, &mut stream, 2).await;
        assert_eq!(chunks[0].len(), 15_000);
        assert_eq!(chunks[1].len(), 5_000);
        // Echo each chunk on the continuous legacy stream.
        let mut resp = LegacyRespStream::new(stream, &h.request_key, &h.request_nonce);
        resp.write_header(h.response_header, h.option).await;
        resp.write_chunk(&chunks[0]).await;
        resp.write_chunk(&chunks[1]).await;
        resp.finish().await;
        // End of task drops the stream.
    });

    let client = VmessClient::new(&uuid, 1, 1, false, false).unwrap();
    let mut sess = client
        .connect_tcp(client_stream, 80, &dest, &mat, FixedRng(0x22))
        .await
        .unwrap();

    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    sess.write(&payload).await.unwrap();

    // Reassemble across chunk boundaries.
    let mut received = Vec::new();
    let mut buf = [0u8; 7_000];
    while received.len() < payload.len() {
        let n = sess.read(&mut buf).await.unwrap();
        assert!(n > 0, "unexpected EOF mid-payload");
        received.extend_from_slice(&buf[..n]);
    }
    assert_eq!(received, payload);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn tcp_legacy_zero_chunk_is_eof() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let alter_key = kdf::alter_id_key(&uuid);
    let dest = Address::V4([1, 2, 3, 4]);
    let mat = material();
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_legacy(
            &mut stream,
            &cmd_key,
            &alter_key,
            COMMAND_TCP,
            &dest_s,
            mat_s.padding.len(),
            mat_s.unix_time,
        )
        .await;
        let h = &decoded.header;
        let mut resp = LegacyRespStream::new(stream, &h.request_key, &h.request_nonce);
        resp.write_header(h.response_header, h.option).await;
        resp.write_zero_chunk().await;
        resp.finish().await;
    });

    let client = VmessClient::new(&uuid, 1, 1, false, false).unwrap();
    let mut sess = client
        .connect_tcp(client_stream, 80, &dest, &mat, FixedRng(0x33))
        .await
        .unwrap();
    // No body written by the client; the zero-length response chunk is EOF.
    let mut buf = [0u8; 16];
    assert_eq!(sess.read(&mut buf).await.unwrap(), 0);
    // EOF is sticky.
    assert_eq!(sess.read(&mut buf).await.unwrap(), 0);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn tcp_none_raw_passthrough() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let dest = Address::domain("aeris.example").unwrap();
    let mat = material();
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_TCP,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        assert_eq!(h.option, 0); // none + TCP: raw stream, no chunking
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let chunks = server_read_body(&mut reader, &mut stream, 1).await;
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        server_write_chunks(&mut writer, &mut stream, &[&chunks.concat()]).await;
    });

    let client = VmessClient::new(&uuid, 0, 5, false, false).unwrap();
    let mut sess = client
        .connect_tcp(client_stream, 8443, &dest, &mat, FixedRng(0x44))
        .await
        .unwrap();
    let payload = b"raw tcp bytes, no chunk framing";
    sess.write(payload).await.unwrap();
    let mut buf = [0u8; 64];
    let n = sess.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], payload);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn tcp_gcm_gp_al_roundtrip() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let dest = Address::V4([10, 0, 0, 1]);
    let mat = material();
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_TCP,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        // gp + al: option carries all four bits.
        assert_eq!(
            h.option,
            aeris_vmess::OPT_CHUNK_STREAM
                | aeris_vmess::OPT_CHUNK_MASK
                | aeris_vmess::OPT_GLOBAL_PADDING
                | aeris_vmess::OPT_AUTHENTICATED_LENGTH
        );
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let chunks = server_read_body(&mut reader, &mut stream, 1).await;
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        server_write_chunks(&mut writer, &mut stream, &[&chunks.concat()]).await;
    });

    let client = VmessClient::new(&uuid, 0, 3, true, true).unwrap();
    let mut sess = client
        .connect_tcp(client_stream, 443, &dest, &mat, FixedRng(0x55))
        .await
        .unwrap();
    let payload = vec![0x66u8; 300];
    sess.write(&payload).await.unwrap();
    let mut received = Vec::new();
    let mut buf = [0u8; 128];
    while received.len() < payload.len() {
        let n = sess.read(&mut buf).await.unwrap();
        assert!(n > 0);
        received.extend_from_slice(&buf[..n]);
    }
    assert_eq!(received, payload);

    drop(sess);
    join_server!(server);
}

// ---------------------------------------------------------------------------
// UDP sessions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn udp_gcm_two_datagrams_then_close() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let dest = Address::V4([93, 184, 216, 34]);
    let mat = material();
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_UDP,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let chunks = server_read_body(&mut reader, &mut stream, 2).await;
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        server_write_chunks(&mut writer, &mut stream, &[&chunks[0], &chunks[1]]).await;
        // Drop → client recv sees EOF.
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_udp(client_stream, 53, &dest, &mat, FixedRng(0x66))
        .await
        .unwrap();
    let d1 = b"first datagram".to_vec();
    let d2 = vec![0xABu8; 200];
    sess.send(&d1).await.unwrap();
    sess.send(&d2).await.unwrap();

    // Both datagrams queue in `pending`; first two recvs drain it.
    assert_eq!(sess.recv().await.unwrap(), d1);
    assert_eq!(sess.recv().await.unwrap(), d2);
    // Server closed → recv fails with EOF classification.
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::Eof);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn udp_none_chunked_datagram() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let dest = Address::domain("resolver.example").unwrap();
    let mat = material();
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_UDP,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        assert_eq!(h.option, aeris_vmess::OPT_CHUNK_STREAM); // none + UDP: chunked
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let chunks = server_read_body(&mut reader, &mut stream, 1).await;
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        server_write_chunks(&mut writer, &mut stream, &[&chunks[0]]).await;
    });

    let client = VmessClient::new(&uuid, 0, 5, false, false).unwrap();
    let mut sess = client
        .connect_udp(client_stream, 5353, &dest, &mat, FixedRng(0x77))
        .await
        .unwrap();
    let q = vec![0x01u8; 512];
    sess.send(&q).await.unwrap();
    assert_eq!(sess.recv().await.unwrap(), q);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn udp_gcm_zero_chunk_sets_eof() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let dest = Address::V4([93, 184, 216, 34]);
    let mat = material();
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_UDP,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let chunks = server_read_body(&mut reader, &mut stream, 1).await;
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        // Echo the datagram (consumes mask #1 of the response nonce stream)...
        server_write_chunks(&mut writer, &mut stream, &[&chunks[0]]).await;
        // ...then a zero-length chunk with mask #2 — the reference EOF marker.
        let mut shake = crypto::ShakeU16::new(&rn);
        let _mask1 = shake.next_u16();
        let mask2 = shake.next_u16();
        let mut wire = Vec::new();
        wire.extend_from_slice(&mask2.to_be_bytes());
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_udp(client_stream, 53, &dest, &mat, FixedRng(0x67))
        .await
        .unwrap();
    let d = b"one datagram then zero-chunk EOF".to_vec();
    sess.send(&d).await.unwrap();
    // The queued datagram drains first...
    assert_eq!(sess.recv().await.unwrap(), d);
    // ...then the zero-length body chunk flips the session to closed.
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::Eof);

    drop(sess);
    join_server!(server);
}

// ---------------------------------------------------------------------------
// Packet-addr sessions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn packetaddr_v4_v6_roundtrip_domain_rejected_close_eof() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let mat = material();
    let mat_s = mat.clone();
    let (magic_port, magic) = address::packet_addr_magic();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_UDP,
            &magic,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        assert_eq!(h.port, magic_port);
        assert_eq!(h.address, Some(magic));
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let chunks = server_read_body(&mut reader, &mut stream, 2).await;
        // Re-frame each datagram with its own destination.
        let mut framed: Vec<Vec<u8>> = Vec::new();
        for chunk in &chunks {
            let (consumed, port, addr) = address::read_packetaddr(chunk, 0).unwrap();
            let mut out = Vec::new();
            address::write_packetaddr(&mut out, port, &addr).unwrap();
            out.extend_from_slice(&chunk[consumed..]);
            framed.push(out);
        }
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        server_write_chunks(&mut writer, &mut stream, &[&framed[0], &framed[1]]).await;
        // Drop → client recv sees EOF.
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_packet_addr(client_stream, &mat, FixedRng(0x88))
        .await
        .unwrap();

    let v4 = Address::V4([93, 184, 216, 34]);
    let p4 = b"v4 datagram".to_vec();
    sess.send(53, &v4, &p4).await.unwrap();
    let v6 = Address::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let p6 = vec![0xCDu8; 100];
    sess.send(5353, &v6, &p6).await.unwrap();

    assert_eq!(sess.recv().await.unwrap(), (53, v4.clone(), p4.clone()));
    assert_eq!(sess.recv().await.unwrap(), (5353, v6, p6));

    // Domains are rejected by the packet-addr serializer (fail-closed).
    let dom = Address::domain("example.com").unwrap();
    let e = sess.send(53, &dom, b"x").await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::InvalidAddress);

    // Server closed → EOF classification.
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::Eof);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn packetaddr_garbage_chunk_fails_closed() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let mat = material();
    let mat_s = mat.clone();
    let (_magic_port, magic) = address::packet_addr_magic();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_UDP,
            &magic,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        // A chunk whose atyp byte (3) is invalid for the packet-addr parser.
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        server_write_chunks(&mut writer, &mut stream, &[&[3u8, 0x01, 0x02]]).await;
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_packet_addr(client_stream, &mat, FixedRng(0x99))
        .await
        .unwrap();
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::InvalidAddress);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn packetaddr_zero_chunk_sets_eof() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let mat = material();
    let mat_s = mat.clone();
    let (magic_port, magic) = address::packet_addr_magic();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_UDP,
            &magic,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        assert_eq!(h.port, magic_port);
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let chunks = server_read_body(&mut reader, &mut stream, 1).await;
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        // Echo the framed datagram verbatim (consumes mask #1)...
        server_write_chunks(&mut writer, &mut stream, &[&chunks[0]]).await;
        // ...then a zero-length chunk with mask #2 — the reference EOF marker.
        let mut shake = crypto::ShakeU16::new(&rn);
        let _mask1 = shake.next_u16();
        let mask2 = shake.next_u16();
        let mut wire = Vec::new();
        wire.extend_from_slice(&mask2.to_be_bytes());
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_packet_addr(client_stream, &mat, FixedRng(0x89))
        .await
        .unwrap();
    let v4 = Address::V4([198, 51, 100, 7]);
    let p = b"framed datagram then zero-chunk EOF".to_vec();
    sess.send(53, &v4, &p).await.unwrap();
    assert_eq!(sess.recv().await.unwrap(), (53, v4, p));
    // The zero-length body chunk flips the session to closed.
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::Eof);

    drop(sess);
    join_server!(server);
}

// ---------------------------------------------------------------------------
// XUDP sessions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn xudp_full_flow_datagrams_end_and_closed() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let mat = material();
    let gid = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let dest = Address::V4([93, 184, 216, 34]);
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_MUX,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        assert_eq!(h.command, COMMAND_MUX);
        assert!(h.address.is_none());
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        let mut rng = FixedRng(0xaa);
        let mut buf = vec![0u8; 1 << 16];
        let mut stream_acc: Vec<u8> = Vec::new();
        let mut echoed = 0usize;

        // Serve two client datagrams, then terminate with StatusEnd.
        while echoed < 2 {
            let n = stream.read(&mut buf).await.expect("xudp body read");
            assert!(n > 0, "client closed early");
            let out = reader.feed(&buf[..n]).expect("xudp body decode");
            for c in out.chunks {
                stream_acc.extend_from_slice(&c);
            }
            while let Some((consumed, port, addr, payload)) = parse_client_frame(&stream_acc) {
                stream_acc.drain(..consumed);
                echoed += 1;
                if echoed == 1 {
                    // Keep-alive first: the client must skip it transparently.
                    let mut wire = Vec::new();
                    writer
                        .write(&server_keepalive_frame(), &mut rng, &mut wire)
                        .unwrap();
                    stream.write_all(&wire).await.unwrap();
                    let mut wire = Vec::new();
                    writer
                        .write(
                            &server_datagram_frame(port, &addr, &payload),
                            &mut rng,
                            &mut wire,
                        )
                        .unwrap();
                    stream.write_all(&wire).await.unwrap();
                    stream.flush().await.unwrap();
                } else {
                    let mut wire = Vec::new();
                    writer
                        .write(
                            &server_datagram_frame(port, &addr, &payload),
                            &mut rng,
                            &mut wire,
                        )
                        .unwrap();
                    stream.write_all(&wire).await.unwrap();
                    // Terminate after the second datagram.
                    let mut wire = Vec::new();
                    writer
                        .write(&server_end_frame(), &mut rng, &mut wire)
                        .unwrap();
                    stream.write_all(&wire).await.unwrap();
                    stream.flush().await.unwrap();
                }
            }
        }
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_xudp(client_stream, &gid, &mat, FixedRng(0xbb))
        .await
        .unwrap();

    // First send: StatusNew frame with the global ID.
    let p1 = b"xudp first datagram".to_vec();
    sess.send(443, &dest, &p1).await.unwrap();
    // Keep-alive is skipped transparently; the datagram surfaces.
    assert_eq!(sess.recv().await.unwrap(), (Some((443, dest.clone())), p1));
    // Second send: StatusKeep frame.
    let p2 = vec![0xEFu8; 50];
    sess.send(443, &dest, &p2).await.unwrap();
    assert_eq!(sess.recv().await.unwrap(), (Some((443, dest.clone())), p2));
    // StatusEnd surfaces as EOF classification.
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::Eof);
    // Subsequent recv on a closed session.
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::Eof);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn xudp_frame_split_across_chunks_reassembles() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let mat = material();
    let dest = Address::V4([1, 2, 3, 4]);
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_MUX,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        // Read the client's first frame (any size) then echo a server frame
        // split across TWO body chunks (truncated-frame resume path).
        let mut reader = BodyReader::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .unwrap();
        let mut rng = FixedRng(0xcc);
        let mut buf = vec![0u8; 1 << 16];
        let mut stream_acc: Vec<u8> = Vec::new();
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        let frame = loop {
            let n = stream.read(&mut buf).await.expect("read");
            assert!(n > 0);
            let out = reader.feed(&buf[..n]).expect("decode");
            for c in out.chunks {
                stream_acc.extend_from_slice(&c);
            }
            if let Some((_, port, addr, pl)) = parse_client_frame(&stream_acc) {
                // Echo the client's own payload back, split across chunks.
                break server_datagram_frame(port, &addr, &pl);
            }
        };
        // Split the server frame mid-header.
        let split = 5;
        let mut wire = Vec::new();
        writer.write(&frame[..split], &mut rng, &mut wire).unwrap();
        stream.write_all(&wire).await.unwrap();
        let mut wire = Vec::new();
        writer.write(&frame[split..], &mut rng, &mut wire).unwrap();
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_xudp(client_stream, &[0u8; 8], &mat, FixedRng(0xdd))
        .await
        .unwrap();
    sess.send(53, &dest, b"go").await.unwrap();
    let (addr, payload) = sess.recv().await.unwrap();
    assert_eq!(addr, Some((53, dest)));
    // The echoed payload arrives split across two body chunks; the session
    // buffers the truncated frame and resumes after the second chunk.
    assert_eq!(payload, b"go".to_vec());

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn xudp_bad_status_frame_fails_closed() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let mat = material();
    let dest = Address::V4([1, 2, 3, 4]);
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_MUX,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        // Frame with an unknown status byte (9).
        let mut frame = Vec::new();
        frame.extend_from_slice(&4u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.push(9);
        frame.push(OPTION_DATA);
        let (rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mut writer = BodyWriter::new(
            h.security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &rk,
            &rn,
        )
        .unwrap();
        let mut rng = FixedRng(0xee);
        let mut wire = Vec::new();
        writer.write(&frame, &mut rng, &mut wire).unwrap();
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_xudp(client_stream, &[0u8; 8], &mat, FixedRng(0xff))
        .await
        .unwrap();
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::BadFrame);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn xudp_zero_chunk_sets_eof_then_closed_error() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let mat = material();
    let dest = Address::V4([1, 2, 3, 4]);
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_MUX,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        // Zero-length chunk: the reference treats it as body EOF. The option
        // carries the mask bit, so the wire length field carries the masked
        // zero (mask = first SHAKE u16 of the response nonce; the stream is
        // fresh — no prior response chunks consumed it).
        let (_rk, rn) = kdf::aead_response_keys(&h.request_key, &h.request_nonce);
        let mask = crypto::ShakeU16::new(&rn).next_u16();
        let mut wire = Vec::new();
        wire.extend_from_slice(&mask.to_be_bytes());
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_xudp(client_stream, &[0u8; 8], &mat, FixedRng(0x12))
        .await
        .unwrap();
    // Zero chunk → body EOF → recv reports the session as closed.
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::Eof);

    drop(sess);
    join_server!(server);
}

#[tokio::test]
async fn xudp_stream_close_without_end_reports_eof() {
    let uuid: [u8; 16] = [0x39; 16];
    let cmd_key = kdf::cmd_key(&uuid);
    let mat = material();
    let dest = Address::V4([1, 2, 3, 4]);
    let dest_s = dest.clone();
    let mat_s = mat.clone();

    let (client_stream, server_stream) = duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut stream = server_stream;
        let decoded = server_read_aead(
            &mut stream,
            &cmd_key,
            COMMAND_MUX,
            &dest_s,
            mat_s.padding.len(),
        )
        .await;
        let h = &decoded.header;
        server_write_response_aead(
            &mut stream,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
            h.option,
        )
        .await;
        // Drop without StatusEnd → client stream read returns 0 → EOF.
    });

    let client = VmessClient::new(&uuid, 0, 3, false, false).unwrap();
    let mut sess = client
        .connect_xudp(client_stream, &[0u8; 8], &mat, FixedRng(0x21))
        .await
        .unwrap();
    let e = sess.recv().await.unwrap_err();
    assert_eq!(e.kind(), aeris_vmess::ErrorKind::Eof);

    drop(sess);
    join_server!(server);
}
