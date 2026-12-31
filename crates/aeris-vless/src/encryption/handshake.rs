//! Async IO half of the client handshake (track P5, slice 12-49B).
//!
//! Parity target: reference `Handshake` IO operations (mihomo
//! `client.go:76-221` ≡ Xray `client.go:65-213` — identical in this
//! scope). The synchronous halves ([`ClientInstance::prepare_hello`] /
//! [`ClientHelloPrep::complete_pfs`]) landed in 12-49A; this file adds
//! exactly the IO choreography around them:
//!
//! 1. **1-RTT**: write the sealed hello as fragments with the
//!    traffic-shaping gaps (reference client.go:153-164 — `l > 0` guard
//!    on the write, gap sleep after every fragment that has one), read
//!    the server PFS response (1136 bytes) and weld via `complete_pfs`,
//!    open the ticket section (auto nonce 1) and the length section
//!    (auto nonce 2) through the peer AEAD, record the ticket through
//!    the reference gate, and size the peer-padding drain.
//! 2. **0-RTT ticket hit**: no IO at all (reference client.go:124-140) —
//!    the sealed hello prefix becomes the writer's `PreWrite`, the peer
//!    AEAD stays absent until the first read initialises it over the
//!    server's random prefix, and the connection carries the instance
//!    handle for the invalid-header expiry path.
//! 3. **Mode 2 (XorConn)**: outbound CTR over the hello IV (skip
//!    `len(PreWrite)` in 0-RTT, 0 in 1-RTT), inbound CTR over the
//!    server random (lazy, 0-RTT) resp. the OPENED ticket plaintext
//!    (1-RTT, skip = server padding length).
//!
//! The ticket gate lives inside [`ClientInstance::record_ticket`]
//! (`Seconds > 0 && seconds > 0`), mirroring reference client.go:188/199.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::encryption::aead::StreamAead;
use crate::encryption::client::{ClientInstance, ENCRYPTED_PFS_LENGTH, SEALED_TICKET_LENGTH};
use crate::encryption::codec;
use crate::encryption::config::XorMode;
use crate::encryption::conn::{
    EncryptionConn, EncryptionRead, EncryptionWrite, ReadScratch, WriteScratch,
};
use crate::encryption::xor::{XorIn, XorOut, new_ctr};
use crate::encryption::{HelloMode, IV_LEN, PfsCompletion, Result, SEALED_LENGTH_PREFIX};

/// PFS key length: ML-KEM-768 shared (32) ‖ X25519 shared (32).
const PFS_KEY_LENGTH: usize = 64;

impl ClientInstance {
    /// Full client handshake over `stream` (reference `Handshake`):
    /// builds the connection state and runs the IO choreography, then
    /// hands back the [`EncryptionConn`] ready for frame-level reads and
    /// writes.
    ///
    /// Takes the instance by `Arc`: the 0-RTT ticket state is shared
    /// across connections (reference RWLock-guarded fields), and the
    /// 0-RTT connection needs the handle for the invalid-header expiry
    /// path (reference `CommonConn.Client`).
    ///
    /// # Errors
    /// [`crate::encryption::Error`] from the synchronous halves (config/
    /// crypto) or [`crate::encryption::Error::Io`] from the stream; a
    /// server that rejects the welding fails closed with `Crypto`.
    pub async fn handshake<S>(self: Arc<Self>, stream: S) -> Result<EncryptionConn<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut reader_half, mut writer_half) = tokio::io::split(stream);
        let mut prep = self.prepare_hello()?;
        let use_aes = prep.use_aes;
        let iv = prep.iv;
        let xor_mode = prep.xor_mode;

        // 0-RTT ticket hit (reference client.go:124-140): no IO — the
        // sealed hello prefix rides the first frame write.
        if let HelloMode::ZeroRtt {
            pre_write,
            ticket_ctx,
            united_key,
        } = &prep.mode
        {
            // Reference client.go:133: the data-phase AEAD context is the
            // 32-byte SEALED ticket buffer.
            let data_aead = StreamAead::new(ticket_ctx, united_key, use_aes)?;
            let (xor_out, xor_in) = if xor_mode == XorMode::Random {
                // Reference client.go:135: out CTR over the hello IV with
                // the raw PreWrite skipped; in CTR installed lazily over
                // the server random (initial skip 16 = serverRandom).
                (
                    Some(XorOut::new(new_ctr(united_key, &iv)?, pre_write.len())),
                    Some(XorIn::new(None, IV_LEN)),
                )
            } else {
                (None, None)
            };
            let pfs_key = united_key[..PFS_KEY_LENGTH].to_vec();
            return Ok(EncryptionConn {
                reader: EncryptionRead {
                    stream: reader_half,
                    scratch: ReadScratch::default(),
                    // 0-RTT: the peer AEAD initialises on the first read
                    // over the server's 16-byte random prefix.
                    peer_aead: None,
                    peer_padding: None,
                    input: Vec::new(),
                    xor_in,
                    united_key: united_key.clone(),
                    use_aes,
                    pfs_key,
                    client: Some(self),
                },
                writer: EncryptionWrite {
                    stream: writer_half,
                    scratch: WriteScratch::default(),
                    data_aead,
                    pre_write: Some(pre_write.clone()),
                    united_key: united_key.clone(),
                    use_aes,
                    xor_out,
                },
            });
        }

        // 1-RTT fragment writes with traffic-shaping gaps (reference
        // client.go:153-164).
        {
            let (buffer, fragments, gaps_ms) = match &prep.mode {
                HelloMode::Full {
                    buffer,
                    fragments,
                    gaps_ms,
                    ..
                } => (buffer, fragments, gaps_ms),
                HelloMode::ZeroRtt { .. } => {
                    unreachable!("0-RTT handled above")
                }
            };
            let mut rest: &[u8] = buffer;
            for (i, &l) in fragments.iter().enumerate() {
                if l > 0 {
                    writer_half.write_all(&rest[..l]).await?;
                    rest = &rest[l..];
                }
                if let Some(&gap) = gaps_ms.get(i) {
                    tokio::time::sleep(Duration::from_millis(gap)).await;
                }
            }
        }

        // Server PFS response + welding (reference client.go:166-188).
        let mut encrypted_pfs = vec![0u8; ENCRYPTED_PFS_LENGTH];
        reader_half.read_exact(&mut encrypted_pfs).await?;
        let completion = prep.complete_pfs(&encrypted_pfs)?;
        let PfsCompletion {
            united_key,
            pfs_key,
            data_aead,
            mut peer_aead,
        } = completion;

        // Ticket section (reference client.go:190-205): auto nonce 1;
        // the reference gate (Seconds > 0 && seconds > 0) lives inside
        // record_ticket.
        let mut encrypted_ticket = vec![0u8; SEALED_TICKET_LENGTH];
        reader_half.read_exact(&mut encrypted_ticket).await?;
        let ticket = peer_aead.open(None, &encrypted_ticket, &[])?;
        let seconds = codec::decode_length(
            ticket[..2]
                .try_into()
                .expect("authenticated ticket plaintext is 16 bytes"),
        );
        self.record_ticket(&pfs_key, &ticket[..16], seconds as u16);

        // Length section (reference client.go:207-215): auto nonce 2 —
        // the announced size is the peer-padding drain (the server sends
        // its padding slowly, eliminating the 1-RTT traffic pattern).
        let mut encrypted_length = vec![0u8; SEALED_LENGTH_PREFIX];
        reader_half.read_exact(&mut encrypted_length).await?;
        let length_plain = peer_aead.open(None, &encrypted_length, &[])?;
        let padding_length = codec::decode_length(
            length_plain[..2]
                .try_into()
                .expect("authenticated length plaintext is 2 bytes"),
        );

        // Mode-2 XorConn (reference client.go:217-219): outbound CTR
        // over the hello IV; inbound CTR over the OPENED ticket
        // plaintext (the reference in-place open leaves the plaintext in
        // `encryptedTicket`), skipping the raw server padding section.
        let (xor_out, xor_in) = if xor_mode == XorMode::Random {
            (
                Some(XorOut::new(new_ctr(&united_key, &iv)?, 0)),
                Some(XorIn::new(
                    Some(new_ctr(&united_key, &ticket[..16])?),
                    padding_length,
                )),
            )
        } else {
            (None, None)
        };

        Ok(EncryptionConn {
            reader: EncryptionRead {
                stream: reader_half,
                scratch: ReadScratch::default(),
                peer_aead: Some(peer_aead),
                peer_padding: Some(vec![0u8; padding_length]),
                input: Vec::new(),
                xor_in,
                united_key: united_key.clone(),
                use_aes,
                pfs_key,
                // 1-RTT connections carry no instance handle (reference:
                // `CommonConn.Client` stays nil outside the 0-RTT branch).
                client: None,
            },
            writer: EncryptionWrite {
                stream: writer_half,
                scratch: WriteScratch::default(),
                data_aead,
                pre_write: None,
                united_key,
                use_aes,
                xor_out,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ctr::cipher::StreamCipher as _;
    use ml_kem::{B32, EncapsulationKey768, Key as KemKey};

    use crate::encryption::{
        ClientInstance, Error, HEADER_LEN, MAX_NONCE, MLKEM768_CLIENT_LENGTH,
        PFS_KEY_EXCHANGE_LENGTH, TAG_LEN, X25519_KEY_SIZE, has_aes_gcm_hardware_support,
        parse_client_encryption,
    };

    // -- fixtures ----------------------------------------------------------

    /// Fast padding spec: one length segment (exactly 35 bytes — the
    /// sealed minimum shape) and a gap segment that fires with
    /// probability 1/100 at 0 ms (the reference gate quirk included).
    const PADDING_SPEC: &str = "100-35-36.0-0-1";

    /// The probe's `pattern(n)`: `(i*37 + 101) mod 251`.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| ((i as u32 * 37 + 101) % 251) as u8)
            .collect()
    }

    /// Oracle E0 priv1: clamped inc(32) — the mock server's relay key.
    fn oracle_priv1() -> Vec<u8> {
        let mut k: Vec<u8> = (0..32u8).collect();
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        k
    }

    /// Oracle E1 public1 (from oracle E0 priv1; verified against the Go
    /// oracle in the client.rs tests).
    fn oracle_public1() -> Vec<u8> {
        let s = "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f";
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn mode_str(m: XorMode) -> &'static str {
        match m {
            XorMode::Native => "native",
            XorMode::XorPub => "xorpub",
            XorMode::Random => "random",
        }
    }

    /// Build the instance from a FULL client config string (exercise the
    /// parser + wiring together): single X25519 relay = the mock server's
    /// oracle key.
    fn make_instance(rtt: &str, xor: XorMode) -> Arc<ClientInstance> {
        let raw = format!(
            "mlkem768x25519plus.{}.{}.{}.{}",
            mode_str(xor),
            rtt,
            URL_SAFE_NO_PAD.encode(oracle_public1()),
            PADDING_SPEC
        );
        let settings = parse_client_encryption(&raw)
            .unwrap()
            .expect("encryption config parsed");
        Arc::new(ClientInstance::new(settings).unwrap())
    }

    /// Mock agreement against the configured relay public key.
    fn mock_agree(sk: &PrivateKey, peer_pub: &[u8]) -> Vec<u8> {
        let peer = UnparsedPublicKey::new(&X25519, peer_pub.to_vec());
        agreement::agree(sk, &peer, Error::crypto("mock agreement"), |secret| {
            Ok(secret.to_vec())
        })
        .unwrap()
    }

    /// Recover the client's relay payload under XorMode > 0 (reference
    /// server.go:143: the server de-obfuscates with CTR over the
    /// configured key bytes — for the mock relay those are the oracle
    /// X25519 public key bytes the client config carries).
    fn recover_relay(relay_wire: &[u8], iv: &[u8], mode2: bool) -> Vec<u8> {
        let mut relay_pub = relay_wire.to_vec();
        if mode2 {
            let mut ctr = new_ctr(&oracle_public1(), iv).unwrap();
            ctr.apply_keystream(&mut relay_pub);
        }
        relay_pub
    }

    /// What the 1-RTT mock hands over to a 0-RTT connection (reference
    /// `ServerSession`: the stored PFS key + ticket).
    #[derive(Clone)]
    struct MockSession {
        pfs_key: Vec<u8>,
        ticket: Vec<u8>,
    }

    // -- mock server (test-only mirror of the reference server semantics) ---

    /// Serve one 1-RTT handshake against the mock relay key, capture the
    /// session for a follow-up 0-RTT connection, then echo frames.
    async fn mock_server_1rtt(
        mut server: tokio::io::DuplexStream,
        capture: Arc<Mutex<Option<MockSession>>>,
        mode2: bool,
        ticket_seconds: u16,
    ) {
        let use_aes = has_aes_gcm_hardware_support();
        let sk = PrivateKey::from_private_key(&X25519, &oracle_priv1()).unwrap();

        // Client hello: iv ‖ relays ‖ sealed pfs length ‖ pfs ‖ padding.
        let mut iv_and_relays = vec![0u8; IV_LEN + X25519_KEY_SIZE];
        server.read_exact(&mut iv_and_relays).await.unwrap();
        let iv = iv_and_relays[..IV_LEN].to_vec();
        let relay_pub = recover_relay(&iv_and_relays[IV_LEN..], &iv, mode2);
        let nfs_key = mock_agree(&sk, &relay_pub);
        let mut nfs_aead = StreamAead::new(&iv, &nfs_key, use_aes).unwrap();

        let mut enc_len = vec![0u8; SEALED_LENGTH_PREFIX];
        server.read_exact(&mut enc_len).await.unwrap();
        let len_plain = nfs_aead.open(None, &enc_len, &[]).unwrap();
        let pfs_section = codec::decode_length(len_plain[..2].try_into().unwrap());
        assert_eq!(pfs_section, PFS_KEY_EXCHANGE_LENGTH - SEALED_LENGTH_PREFIX);

        let mut enc_pfs = vec![0u8; pfs_section];
        server.read_exact(&mut enc_pfs).await.unwrap();
        let client_pfs_pub = nfs_aead.open(None, &enc_pfs, &[]).unwrap();

        let mut enc_plen = vec![0u8; SEALED_LENGTH_PREFIX];
        server.read_exact(&mut enc_plen).await.unwrap();
        let plen_plain = nfs_aead.open(None, &enc_plen, &[]).unwrap();
        // The announced length is the SEALED BODY size (section − 18,
        // reference client.go padding seal): read exactly that many bytes.
        let sealed_body = codec::decode_length(plen_plain[..2].try_into().unwrap());
        let mut enc_pbody = vec![0u8; sealed_body];
        server.read_exact(&mut enc_pbody).await.unwrap();
        nfs_aead.open(None, &enc_pbody, &[]).unwrap();

        // Server PFS material: encapsulate the client's ek + agree.
        let client_ek_arr = <KemKey<EncapsulationKey768> as TryFrom<&[u8]>>::try_from(
            &client_pfs_pub[..MLKEM768_CLIENT_LENGTH],
        )
        .unwrap();
        let client_ek = EncapsulationKey768::new(&client_ek_arr).unwrap();
        let mut m = [0u8; 32];
        m.copy_from_slice(&pattern(32));
        let m_arr: B32 = B32::try_from(&m[..]).unwrap();
        let (server_ct, mlkem_shared) = client_ek.encapsulate_deterministic(&m_arr);
        let server_x_sk = PrivateKey::generate(&X25519).unwrap();
        let x_shared = mock_agree(&server_x_sk, &client_pfs_pub[MLKEM768_CLIENT_LENGTH..]);
        let mut server_pfs_pub = Vec::new();
        server_pfs_pub.extend_from_slice(server_ct.as_slice());
        server_pfs_pub.extend_from_slice(server_x_sk.compute_public_key().unwrap().as_ref());

        let mut pfs_key = Vec::new();
        pfs_key.extend_from_slice(mlkem_shared.as_slice());
        pfs_key.extend_from_slice(&x_shared);
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);

        // Ticket plaintext: EncodeLength(seconds) ‖ rand(14).
        let mut ticket = Vec::new();
        ticket.extend_from_slice(&codec::encode_length(ticket_seconds as usize));
        ticket.extend_from_slice(&pattern(14));

        // Frame AEADs (mirror contexts: seal over the server public
        // material 1120, open over the client's 1216).
        let mut seal_aead = StreamAead::new(&server_pfs_pub, &united_key, use_aes).unwrap();
        let open_aead = StreamAead::new(&client_pfs_pub, &united_key, use_aes).unwrap();

        // Server hello: pfs response (nfsAEAD, explicit MaxNonce) ‖
        // ticket (auto 1) ‖ padding length (auto 2) ‖ padding body
        // (auto 3); the mock's padding section carries the minimal
        // reference shape (server.go:293-294): announced length 17
        // (section − 18), 1-byte plaintext body, 17-byte sealed body.
        let mut hello = nfs_aead
            .seal(Some(&MAX_NONCE), &server_pfs_pub, &[])
            .unwrap();
        hello.extend_from_slice(&seal_aead.seal(None, &ticket, &[]).unwrap());
        hello.extend_from_slice(
            &seal_aead
                .seal(None, &codec::encode_length(17), &[])
                .unwrap(),
        );
        hello.extend_from_slice(&seal_aead.seal(None, &pattern(1), &[]).unwrap());
        assert_eq!(
            hello.len(),
            ENCRYPTED_PFS_LENGTH + SEALED_TICKET_LENGTH + 35
        );
        server.write_all(&hello).await.unwrap();

        *capture.lock().unwrap() = Some(MockSession {
            pfs_key,
            ticket: ticket.clone(),
        });

        // Mode-2 XorConn mirror (reference server.go:325): out CTR over
        // the OPENED ticket plaintext, in CTR over the hello IV.
        let xor_out = if mode2 {
            Some(XorOut::new(new_ctr(&united_key, &ticket[..16]).unwrap(), 0))
        } else {
            None
        };
        let xor_in = if mode2 {
            Some(XorIn::new(Some(new_ctr(&united_key, &iv).unwrap()), 0))
        } else {
            None
        };
        mock_echo_loop(&mut server, open_aead, seal_aead, xor_in, xor_out).await;
    }

    /// Serve a 0-RTT connection against a captured session, then echo.
    async fn mock_server_0rtt(
        mut server: tokio::io::DuplexStream,
        session: MockSession,
        mode2: bool,
    ) {
        let use_aes = has_aes_gcm_hardware_support();
        let sk = PrivateKey::from_private_key(&X25519, &oracle_priv1()).unwrap();

        // The client PreWrite (iv ‖ relays ‖ sealed length ‖ sealed
        // ticket = 98 bytes) rides the first frame write.
        let mut iv_and_relays = vec![0u8; IV_LEN + X25519_KEY_SIZE];
        server.read_exact(&mut iv_and_relays).await.unwrap();
        let iv = iv_and_relays[..IV_LEN].to_vec();
        let relay_pub = recover_relay(&iv_and_relays[IV_LEN..], &iv, mode2);
        let nfs_key = mock_agree(&sk, &relay_pub);
        let mut nfs_aead = StreamAead::new(&iv, &nfs_key, use_aes).unwrap();

        let mut enc_len = vec![0u8; SEALED_LENGTH_PREFIX];
        server.read_exact(&mut enc_len).await.unwrap();
        let len_plain = nfs_aead.open(None, &enc_len, &[]).unwrap();
        assert_eq!(codec::decode_length(len_plain[..2].try_into().unwrap()), 32);

        let mut enc_ticket = vec![0u8; SEALED_TICKET_LENGTH];
        server.read_exact(&mut enc_ticket).await.unwrap();
        let ticket_plain = nfs_aead.open(None, &enc_ticket, &[]).unwrap();
        // Ticket hit (reference server.go:211-222 session lookup).
        assert_eq!(ticket_plain, session.ticket);

        // Server random 16 — raw on the wire (rides ahead of the first
        // frame; the client reads it as the peer-AEAD seed).
        let mut server_random = vec![0u8; IV_LEN];
        aws_lc_rs::rand::fill(&mut server_random).unwrap();
        server.write_all(&server_random).await.unwrap();

        let mut united_key = session.pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        // Mirror contexts (reference server.go:229-230): the server seals
        // over its own serverRandom and opens over the SEALED ticket
        // bytes (the reference opens into a fresh slice — the sealed
        // buffer stays intact as the context).
        let seal_aead = StreamAead::new(&server_random, &united_key, use_aes).unwrap();
        let open_aead = StreamAead::new(&enc_ticket, &united_key, use_aes).unwrap();

        let xor_out = if mode2 {
            Some(XorOut::new(
                new_ctr(&united_key, &server_random).unwrap(),
                0,
            ))
        } else {
            None
        };
        let xor_in = if mode2 {
            Some(XorIn::new(Some(new_ctr(&united_key, &iv).unwrap()), 0))
        } else {
            None
        };
        mock_echo_loop(&mut server, open_aead, seal_aead, xor_in, xor_out).await;
    }

    /// Serve a 0-RTT connection whose ticket the mock does NOT know:
    /// answer with header-invalid noise (reference server.go:214-221 —
    /// forces the client into a new handshake).
    async fn mock_server_ticket_miss(mut server: tokio::io::DuplexStream) {
        let use_aes = has_aes_gcm_hardware_support();
        let sk = PrivateKey::from_private_key(&X25519, &oracle_priv1()).unwrap();
        let mut iv_and_relays = vec![0u8; IV_LEN + X25519_KEY_SIZE];
        server.read_exact(&mut iv_and_relays).await.unwrap();
        let iv = iv_and_relays[..IV_LEN].to_vec();
        let nfs_key = mock_agree(&sk, &iv_and_relays[IV_LEN..]);
        let mut nfs_aead = StreamAead::new(&iv, &nfs_key, use_aes).unwrap();
        let mut enc_len = vec![0u8; SEALED_LENGTH_PREFIX];
        server.read_exact(&mut enc_len).await.unwrap();
        let len_plain = nfs_aead.open(None, &enc_len, &[]).unwrap();
        assert_eq!(codec::decode_length(len_plain[..2].try_into().unwrap()), 32);
        let mut enc_ticket = vec![0u8; SEALED_TICKET_LENGTH];
        server.read_exact(&mut enc_ticket).await.unwrap();
        let _ticket = nfs_aead.open(None, &enc_ticket, &[]).unwrap();
        // Noise: 16 bytes the client consumes as "serverRandom", then a
        // header that fails validation.
        let mut noise = vec![0x5au8; IV_LEN];
        noise.extend_from_slice(&[22u8, 3, 3, 0, 20]);
        server.write_all(&noise).await.unwrap();
        // Hold the connection until the client drops it.
        let mut sink = vec![0u8; 64];
        let _ = server.read(&mut sink).await;
    }

    /// Echo loop: open client frames, seal the payload back. Mode-2 note:
    /// only HEADER positions are obfuscated on the wire (the XorConn
    /// skip semantics) — payload chunks pass through raw; each chunk read
    /// is fed to the inbound state machine so its skip carries.
    async fn mock_echo_loop(
        server: &mut tokio::io::DuplexStream,
        mut open_aead: StreamAead,
        mut seal_aead: StreamAead,
        mut xor_in: Option<XorIn>,
        mut xor_out: Option<XorOut>,
    ) {
        loop {
            let mut header = [0u8; HEADER_LEN];
            if server.read_exact(&mut header).await.is_err() {
                break; // client gone
            }
            if let Some(x) = xor_in.as_mut() {
                x.transform(&mut header, HEADER_LEN).unwrap();
            }
            let l = codec::decode_header(&header).unwrap();
            let mut body = vec![0u8; l];
            server.read_exact(&mut body).await.unwrap();
            if let Some(x) = xor_in.as_mut() {
                x.transform(&mut body, l).unwrap();
            }
            let plain = open_aead.open(None, &body, &header).unwrap();
            let mut out_header = [0u8; HEADER_LEN];
            codec::encode_header(&mut out_header, plain.len() + TAG_LEN);
            let mut frame = out_header.to_vec();
            frame.extend_from_slice(&seal_aead.seal(None, &plain, &out_header).unwrap());
            if let Some(x) = xor_out.as_mut() {
                x.transform(&mut frame);
            }
            server.write_all(&frame).await.unwrap();
        }
    }

    // -- tests ---------------------------------------------------------------

    const TIMEOUT: Duration = Duration::from_secs(15);

    #[tokio::test]
    async fn handshake_1rtt_then_zero_rtt_reuse_native() {
        let capture = Arc::new(Mutex::new(None));
        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let cap = capture.clone();
        let mock1 = tokio::spawn(async move {
            mock_server_1rtt(server_stream, cap, false, 600).await;
        });

        // Instance configured 0rtt: the first hello runs the full 1-RTT
        // (no stored ticket yet) and records the server's ticket.
        let inst = make_instance("0rtt", XorMode::Native);
        let mut conn1 = tokio::time::timeout(TIMEOUT, inst.clone().handshake(client_stream))
            .await
            .expect("handshake within timeout")
            .unwrap();

        conn1.write(b"ping-12-49b").await.unwrap();
        let mut echoed = vec![0u8; 11];
        tokio::time::timeout(TIMEOUT, conn1.read(&mut echoed))
            .await
            .expect("echo within timeout")
            .unwrap();
        assert_eq!(&echoed, b"ping-12-49b");
        drop(conn1);
        tokio::time::timeout(TIMEOUT, mock1).await.unwrap().unwrap();

        // The ticket was recorded (reference gate: Seconds > 0 &&
        // server seconds > 0).
        let prep = inst.prepare_hello().unwrap();
        assert!(
            matches!(prep.mode, HelloMode::ZeroRtt { .. }),
            "ticket recorded: next hello is 0-RTT"
        );

        // Second connection: the 0-RTT handshake performs NO IO — the
        // timeout proves it completes before any server byte exists.
        let session = capture.lock().unwrap().clone().expect("session captured");
        let (client_stream2, server_stream2) = tokio::io::duplex(256 * 1024);
        let mock2 =
            tokio::spawn(async move { mock_server_0rtt(server_stream2, session, false).await });
        let mut conn2 = tokio::time::timeout(TIMEOUT, inst.clone().handshake(client_stream2))
            .await
            .expect("0-RTT handshake is IO-free")
            .unwrap();
        conn2.write(b"second-conn").await.unwrap();
        let mut echoed2 = vec![0u8; 11];
        tokio::time::timeout(TIMEOUT, conn2.read(&mut echoed2))
            .await
            .expect("0-RTT echo within timeout")
            .unwrap();
        assert_eq!(&echoed2, b"second-conn");
        drop(conn2);
        tokio::time::timeout(TIMEOUT, mock2).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn handshake_mode2_xor_roundtrip_both_modes() {
        let capture = Arc::new(Mutex::new(None));
        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let cap = capture.clone();
        let mock1 = tokio::spawn(async move {
            mock_server_1rtt(server_stream, cap, true, 600).await;
        });

        let inst = make_instance("0rtt", XorMode::Random);
        let mut conn1 = tokio::time::timeout(TIMEOUT, inst.clone().handshake(client_stream))
            .await
            .expect("handshake within timeout")
            .unwrap();
        conn1.write(b"mode2-payload").await.unwrap();
        let mut echoed = vec![0u8; 13];
        tokio::time::timeout(TIMEOUT, conn1.read(&mut echoed))
            .await
            .expect("mode2 echo within timeout")
            .unwrap();
        assert_eq!(&echoed, b"mode2-payload");
        drop(conn1);
        tokio::time::timeout(TIMEOUT, mock1).await.unwrap().unwrap();

        // 0-RTT reuse under mode 2: lazy peer CTR over the server random
        // + raw PreWrite skip.
        let session = capture.lock().unwrap().clone().expect("session captured");
        let (client_stream2, server_stream2) = tokio::io::duplex(256 * 1024);
        let mock2 =
            tokio::spawn(async move { mock_server_0rtt(server_stream2, session, true).await });
        let mut conn2 = tokio::time::timeout(TIMEOUT, inst.clone().handshake(client_stream2))
            .await
            .expect("0-RTT handshake is IO-free")
            .unwrap();
        conn2.write(b"mode2-0rtt").await.unwrap();
        let mut echoed2 = vec![0u8; 10];
        tokio::time::timeout(TIMEOUT, conn2.read(&mut echoed2))
            .await
            .expect("mode2 0-RTT echo within timeout")
            .unwrap();
        assert_eq!(&echoed2, b"mode2-0rtt");
        drop(conn2);
        tokio::time::timeout(TIMEOUT, mock2).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn handshake_zero_rtt_ticket_miss_forces_new_handshake() {
        // First: a normal 1-RTT handshake records the ticket.
        let capture = Arc::new(Mutex::new(None));
        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let cap = capture.clone();
        let mock1 = tokio::spawn(async move {
            mock_server_1rtt(server_stream, cap, false, 600).await;
        });
        let inst = make_instance("0rtt", XorMode::Native);
        let conn1 = tokio::time::timeout(TIMEOUT, inst.clone().handshake(client_stream))
            .await
            .expect("handshake within timeout")
            .unwrap();
        drop(conn1);
        tokio::time::timeout(TIMEOUT, mock1).await.unwrap().unwrap();
        assert!(capture.lock().unwrap().is_some());

        // Second connection against a mock that lost the ticket: noise
        // → InvalidHeader on the 0-RTT conn → NeedHandshake + expiry.
        let (client_stream2, server_stream2) = tokio::io::duplex(64 * 1024);
        let mock2 = tokio::spawn(async move { mock_server_ticket_miss(server_stream2).await });
        let mut conn2 = tokio::time::timeout(TIMEOUT, inst.clone().handshake(client_stream2))
            .await
            .expect("0-RTT handshake is IO-free")
            .unwrap();
        conn2.write(b"x").await.unwrap();
        let mut buf = [0u8; 4];
        match tokio::time::timeout(TIMEOUT, conn2.read(&mut buf)).await {
            Err(_) => panic!("read timed out"),
            Ok(res) => assert!(
                matches!(res, Err(Error::NeedHandshake)),
                "ticket miss must surface NeedHandshake, got {res:?}"
            ),
        }
        // The stored ticket expired: the next hello runs the full 1-RTT.
        let prep = inst.prepare_hello().unwrap();
        assert!(
            matches!(prep.mode, HelloMode::Full { .. }),
            "invalidated ticket forces a full handshake"
        );
        drop(conn2);
        let _ = tokio::time::timeout(Duration::from_millis(500), mock2).await;
    }

    #[tokio::test]
    async fn handshake_garbage_server_response_fails_closed() {
        let (client_stream, mut server_stream) = tokio::io::duplex(64 * 1024);
        let mock = tokio::spawn(async move {
            // Read the client hello, answer with garbage.
            let mut hello = vec![0u8; 1333];
            let _ = server_stream.read_exact(&mut hello).await;
            let garbage = vec![0x77u8; ENCRYPTED_PFS_LENGTH];
            let _ = server_stream.write_all(&garbage).await;
            // Keep the stream alive until the client errors out.
            let mut sink = vec![0u8; 64];
            let _ = server_stream.read(&mut sink).await;
        });
        let inst = make_instance("1rtt", XorMode::Native);
        let res = tokio::time::timeout(TIMEOUT, inst.handshake(client_stream)).await;
        match res {
            Err(_) => panic!("handshake timed out"),
            Ok(r) => assert!(r.is_err(), "a garbage PFS response must fail the welding"),
        }
        let _ = mock.await;
    }
}
