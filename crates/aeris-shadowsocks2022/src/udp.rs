//! Shadowsocks 2022 UDP datagram codec and client session state
//! (SIP022 §3.2).
//!
//! # Wire formats (both references agree byte-for-byte)
//!
//! The UDP path is SELF-CONTAINED per datagram — there is NO association
//! (contrast the Trojan/VMess association model). Two shapes by method:
//!
//! * **AES methods** (`2022-blake3-aes-*-gcm`):
//!   `[AES-ECB(psk_first, session_id‖packet_id)(16)]
//!   [(psk_count-1) × EIH blocks] [AEAD body]` where the body key is
//!   `session_subkey(psk_last, session_id_BE8)`, the body nonce is
//!   `raw_header[4..16]` (the decrypted header's tail), and the body
//!   plaintext is `type(1) ‖ BE64(now) ‖ BE16(pad) ‖ padding ‖ addrport ‖
//!   payload`. Multi-PSK EIH block i (i in 0..psk_count-1) is
//!   `AES-ECB(psk_i, blake3(psk_{i+1})[..16] XOR raw_header)` — note the
//!   XOR with the raw header and the DIRECT psk key (unlike the TCP
//!   identity headers, which use the derived identity subkey and no XOR).
//! * **ChaCha20-Poly1305**: `[24-byte nonce] [XChaCha20-Poly1305(psk,
//!   nonce, session_id‖packet_id‖type‖BE64(now)‖BE16(pad)‖padding‖addrport
//!   ‖payload)]` — the whole packet header rides inside the AEAD plaintext.
//!
//! Server→client packets carry `HeaderTypeServer` plus the echoed
//! `client_session_id` (checked against ours); client→server packets do
//! NOT carry that field. Server packets always use padding length 0.
//!
//! # Receive-side session state (reference Xray `ClientUDPSession`, the
//! cleaner formulation of the two — Mihomo's inline variant is semantically
//! equivalent)
//!
//! * `current` / `old` server-session slots, each with its own sliding
//!   window and last-seen timestamp.
//! * Packets from an unknown server session transition: `old ← current`,
//!   `current ← fresh window`; a newer session is rejected while the old
//!   session was seen within 60 s (reference §3.2.4 rule), and packets
//!   from an old session expire after 60 s of silence.
//! * Replay filter: sliding window of 128 × 64-bit blocks (window span
//!   8128) — algorithm byte-identical in both references.
//! * AES path checks the window BEFORE the AEAD open (both references);
//!   the ChaCha path cannot (ids ride inside the ciphertext) and commits
//!   via check-and-add after parsing.
//!
//! # Divergences (crate docs)
//!
//! * Session-id source for the ChaCha path mirrors Mihomo exactly
//!   (`Blake3KeyedHash`: 32-byte CSPRNG seed → keyed BLAKE3 → XOF; the
//!   first 8 bytes are the session id, the following 24-byte reads are the
//!   per-packet nonces). Xray draws an independent random session id —
//!   wire-equivalent (any random id works; the server only echoes it).
//! * Send ceiling: Aeris rejects datagrams whose encoded size exceeds
//!   [`MAX_DATAGRAM_LEN`](crate::MAX_DATAGRAM_LEN) (the IP/UDP limit);
//!   the references stage at their internal buffer sizes.

use std::io::Read as _;

use crate::address::{Addr, AddrPort};
use crate::crypto::{AesBlock, StreamAead, UdpChaCha};
use crate::method::CipherMethod;
use crate::{
    AEAD_TAG_SIZE, AES_BLOCK_SIZE, Error, ErrorKind, HEADER_TYPE_SERVER, MAX_DATAGRAM_LEN,
    MAX_PADDING_LEN, PACKET_MINIMAL_HEADER_SIZE, PACKET_NONCE_SIZE, Result, Rng,
    TIMESTAMP_TOLERANCE_SECS, UDP_SESSION_TRANSITION_SECS,
};

// ---------------------------------------------------------------------------
// Sliding-window replay filter (reference SlidingWindow — byte-identical in
// Xray replay.go and Mihomo slidingwindow.go)
// ---------------------------------------------------------------------------

/// Bits per block (reference `swBlockBitLog`).
const SW_BLOCK_BIT_LOG: u32 = 6;
/// Bits per block.
const SW_BLOCK_BITS: u64 = 1 << SW_BLOCK_BIT_LOG;
/// Ring block count (reference `swRingBlocks`).
const SW_RING_BLOCKS: u64 = 1 << 7;
/// Ring block mask.
const SW_BLOCK_MASK: u64 = SW_RING_BLOCKS - 1;
/// Bit mask within a block.
const SW_BIT_MASK: u64 = SW_BLOCK_BITS - 1;
/// Total window span in counters (reference `swSize` = 8128).
const SW_SIZE: u64 = (SW_RING_BLOCKS - 1) * SW_BLOCK_BITS;

/// Sliding window of u64 packet-id counters (128 × 64-bit ring blocks).
///
/// Zero state is the initial state (`last = 0`, all bits clear) — matches
/// the Go zero value the references adopt on session transitions.
#[derive(Debug, Clone)]
pub struct SlidingWindow {
    last: u64,
    ring: [u64; 128],
}

impl SlidingWindow {
    /// New window in the initial (zero) state.
    pub fn new() -> Self {
        Self {
            last: 0,
            ring: [0; 128],
        }
    }

    /// Whether `counter` can still be accepted (reference `Check`).
    pub fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            // Ahead of the window: always acceptable.
            return true;
        }
        if self.last - counter > SW_SIZE {
            // Too far behind: reject.
            return false;
        }
        let block_index = ((counter >> SW_BLOCK_BIT_LOG) & SW_BLOCK_MASK) as usize;
        let bit_index = counter & SW_BIT_MASK;
        (self.ring[block_index] >> bit_index) & 1 == 0
    }

    /// Record `counter` as seen (reference `Add`; call after [`Self::check`]
    /// for validity — mirrors the reference contract).
    pub fn add(&mut self, counter: u64) {
        let block_index = counter >> SW_BLOCK_BIT_LOG;
        if counter > self.last {
            let mut last_block_index = self.last >> SW_BLOCK_BIT_LOG;
            // Wrapping subtraction: counter > last guarantees the true
            // difference fits (the reference relies on the same uint64 wrap).
            let diff = block_index.wrapping_sub(last_block_index);
            let diff = if diff > SW_RING_BLOCKS {
                SW_RING_BLOCKS
            } else {
                diff
            };
            for _ in 0..diff {
                last_block_index = (last_block_index + 1) & SW_BLOCK_MASK;
                self.ring[last_block_index as usize] = 0;
            }
            self.last = counter;
        }
        let masked_index = (block_index & SW_BLOCK_MASK) as usize;
        let bit_index = counter & SW_BIT_MASK;
        self.ring[masked_index] |= 1u64 << bit_index;
    }

    /// Check-and-add atomically (reference `CheckAndAdd`; used by the
    /// commit path where a prior check is impossible or redundant).
    pub fn check_and_add(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        self.add(counter);
        true
    }
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Client UDP session
// ---------------------------------------------------------------------------

/// One server-session slot on the receive side (reference
/// `serverSessionState`).
struct ServerSession {
    session_id: u64,
    window: SlidingWindow,
    last_seen: u64,
    /// AES path only: the body AEAD derived when the session was adopted
    /// (the ChaCha path has no per-session cipher).
    body_aead: Option<StreamAead>,
}

impl std::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSession")
            .field("session_id", &self.session_id)
            .field("last_seen", &self.last_seen)
            .finish_non_exhaustive()
    }
}

/// Client-side UDP session: send state (session id, packet counter, cipher
/// material) + receive state (server-session slots, windows).
///
/// Transport-agnostic: [`UdpSession::encode`] produces wire bytes,
/// [`UdpSession::decode`] consumes them — the caller wires the socket
/// (Aeris dispatch sends/receives through `aeris-transport`).
///
/// M-16а (паритет-программа): [`UdpSession::split`] расщепляет сессию на
/// НЕЗАВИСИМые send/recv-половины (состояния направленно-раздельны;
/// общий только `udp_chacha` — симметричный, Clone) — TUN-мост требует
/// конкурентных направлений без сериализации.
pub struct UdpSession {
    send: UdpSendHalf,
    recv: UdpRecvHalf,
}

/// Send-половина [`UdpSession`] (M-16а): packet-counter + шифр-материал
/// исходящих датаграмм (состояние — ПОСЛЕДОВАТЕЛЬНО: один владелец).
pub struct UdpSendHalf {
    method: CipherMethod,
    psk_hashes: Vec<[u8; AES_BLOCK_SIZE]>,
    session_id: u64,
    next_packet_id: u64,
    /// ChaCha path: the BLAKE3-keyed XOF nonce stream (reference
    /// `Blake3KeyedHash`); the session id was consumed from its head.
    nonce_stream: Option<blake3::OutputReader>,
    /// ChaCha path: the XChaCha20-Poly1305 datagram cipher.
    udp_chacha: Option<UdpChaCha>,
    /// AES send path: body AEAD (keyed by the session id).
    send_body_aead: Option<StreamAead>,
    /// AES send path: header block cipher (psk_first).
    send_header_block: Option<AesBlock>,
    /// AES send path: EIH block ciphers (psk_i for i in 0..psk_count-1).
    send_eih_blocks: Vec<AesBlock>,
}

/// Receive-половина [`UdpSession`] (M-16а): сервер-сессии + окна
/// реплей-защиты (состояние — однопоточное владение одной задачей).
pub struct UdpRecvHalf {
    method: CipherMethod,
    psks: Vec<Vec<u8>>,
    /// Echo-контроль: клиентский session id (сервер эхо-возвращает).
    session_id: u64,
    /// ChaCha path: симметричный шифр датаграмм (Clone — копия
    /// send-половины; состояние на вызов ОТСУТСТВУЕТ).
    udp_chacha: Option<UdpChaCha>,
    /// AES receive path: header block cipher (psk_last).
    recv_header_block: Option<AesBlock>,
    current: Option<ServerSession>,
    old: Option<ServerSession>,
}

impl UdpSession {
    /// New session: draws the session id (and the ChaCha nonce-stream seed)
    /// from `rng` and precomputes the cipher material from the PSK set.
    pub fn new(psks: &crate::method::PskSet, rng: &mut dyn Rng) -> Result<Self> {
        let method = psks.method();
        let key_len = method.key_len();
        let mut send = UdpSendHalf {
            method,
            psk_hashes: (0..psks.len().saturating_sub(1))
                .map(|i| *psks.psk_hash(i))
                .collect(),
            session_id: 0,
            next_packet_id: 0,
            nonce_stream: None,
            udp_chacha: None,
            send_body_aead: None,
            send_header_block: None,
            send_eih_blocks: Vec::new(),
        };
        let mut recv = UdpRecvHalf {
            method,
            psks: (0..psks.len()).map(|i| psks.psk(i).to_vec()).collect(),
            session_id: 0,
            udp_chacha: None,
            recv_header_block: None,
            current: None,
            old: None,
        };
        if method.is_chacha() {
            // Reference mechanism (Mihomo Blake3KeyedHash): one 32-byte
            // CSPRNG seed keyed into BLAKE3; the XOF stream yields the
            // session id (first 8 bytes, big-endian) then the per-packet
            // 24-byte nonces.
            let mut seed = [0u8; 32];
            rng.fill_random(&mut seed)?;
            let hasher = blake3::Hasher::new_keyed(&seed);
            let mut xof = hasher.finalize_xof();
            let mut sid_bytes = [0u8; 8];
            xof.read_exact(&mut sid_bytes)
                .map_err(|_| Error::new(ErrorKind::Io, "chacha nonce seed stream"))?;
            let session_id = u64::from_be_bytes(sid_bytes);
            send.session_id = session_id;
            recv.session_id = session_id;
            let chacha = UdpChaCha::new(&recv.psks[0])?;
            // Симметричный шифр: копия в send-половину (состояние на
            // вызов отсутствует — направленная независимость M-16а).
            send.udp_chacha = Some(chacha.clone());
            recv.udp_chacha = Some(chacha);
            send.nonce_stream = Some(xof);
        } else {
            let mut sid_bytes = [0u8; 8];
            rng.fill_random(&mut sid_bytes)?;
            let session_id = u64::from_be_bytes(sid_bytes);
            send.session_id = session_id;
            recv.session_id = session_id;
            let last = psks.len() - 1;
            let body_key =
                crate::method::derive_session_subkey(psks.psk(last), &sid_bytes, key_len);
            send.send_body_aead = Some(StreamAead::new(method, &body_key)?);
            send.send_header_block = Some(AesBlock::new(method, psks.psk(0))?);
            for i in 0..last {
                send.send_eih_blocks
                    .push(AesBlock::new(method, psks.psk(i))?);
            }
            recv.recv_header_block = Some(AesBlock::new(method, psks.psk(last))?);
        }
        Ok(Self { send, recv })
    }

    /// Расщепить сессию на НЕЗАВИСИМые send/recv-половины (M-16а —
    /// TUN-мост: конкурентные направления датаграмм без сериализации;
    /// состояния направленно-раздельны).
    #[must_use]
    pub fn split(self) -> (UdpSendHalf, UdpRecvHalf) {
        (self.send, self.recv)
    }

    /// The session id (diagnostics/tests; not a secret — it rides the wire
    /// in the clear inside the encrypted header block).
    pub fn session_id(&self) -> u64 {
        self.send.session_id
    }

    /// The next packet id to use (diagnostics/tests).
    pub fn next_packet_id(&self) -> u64 {
        self.send.next_packet_id
    }

    /// Encode one outgoing datagram (reference `ClientUDPSession.EncodePacket`
    /// / Mihomo `WritePacket`).
    ///
    /// `dest` carries the per-datagram destination (addr + port); Aeris
    /// dispatch passes the fixed connect target (Mihomo association
    /// semantics precedent). Padding follows the reference rule: port 53
    /// only, `1..=(900 - payload_len)` random zero bytes.
    ///
    /// M-16а: тело — в [`UdpSendHalf::encode`] (единственное; сессия
    /// делегирует).
    pub fn encode(
        &mut self,
        dest: &AddrPort,
        payload: &[u8],
        rng: &mut dyn Rng,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.send.encode(dest, payload, rng, now)
    }

    /// Decode one incoming datagram (reference `ClientUDPSession.DecodePacket`).
    ///
    /// Returns the server-reported destination (addr + port) and the payload.
    /// Fails closed on authentication failure, replay, timestamp skew,
    /// client-session mismatch and session-transition violations.
    ///
    /// M-16а: тело — в `UdpRecvHalf::decode` (единственное; сессия
    /// делегирует).
    pub fn decode(&mut self, packet: &[u8], now: u64) -> Result<(AddrPort, Vec<u8>)> {
        self.recv.decode(packet, now)
    }
}

impl UdpSendHalf {
    /// Encode one outgoing datagram (M-16а: перенесённое тело —
    /// единственное; [`UdpSession::encode`] делегирует).
    pub fn encode(
        &mut self,
        dest: &AddrPort,
        payload: &[u8],
        rng: &mut dyn Rng,
        now: u64,
    ) -> Result<Vec<u8>> {
        // Packet ids start at 0 and increment (Mihomo: packetId-- then
        // AddUint64(+1); Xray: Add(1)-1 — both first == 0).
        let packet_id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.wrapping_add(1);

        let padding_len = if dest.port() == 53 && payload.len() < MAX_PADDING_LEN {
            crate::rand_below(rng, MAX_PADDING_LEN - payload.len())? + 1
        } else {
            0
        };

        let out = if self.method.is_chacha() {
            self.encode_chacha(dest, payload, padding_len, now, packet_id)?
        } else {
            self.encode_aes(dest, payload, padding_len, now, packet_id)?
        };

        if out.len() > MAX_DATAGRAM_LEN {
            return Err(Error::new(
                ErrorKind::OversizePacket,
                "udp datagram exceeds limit",
            ));
        }
        Ok(out)
    }

    /// AES send path.
    fn encode_aes(
        &self,
        dest: &AddrPort,
        payload: &[u8],
        padding_len: usize,
        now: u64,
        packet_id: u64,
    ) -> Result<Vec<u8>> {
        let mut raw_header = [0u8; 16];
        raw_header[..8].copy_from_slice(&self.session_id.to_be_bytes());
        raw_header[8..].copy_from_slice(&packet_id.to_be_bytes());

        let mut plain = Vec::with_capacity(1 + 8 + 2 + padding_len + dest.len() + payload.len());
        plain.push(crate::HEADER_TYPE_CLIENT);
        plain.extend_from_slice(&now.to_be_bytes());
        plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
        plain.extend(std::iter::repeat_n(0u8, padding_len));
        dest.write_to(&mut plain)?;
        plain.extend_from_slice(payload);

        // Body: AEAD under the session key, nonce = raw header tail.
        let sealed = self
            .send_body_aead
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedConfig, "aes send state"))?
            .seal(&raw_header[4..16], &plain)?;

        // Header block: AES-ECB(psk_first, raw_header).
        let mut header_block = raw_header;
        self.send_header_block
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedConfig, "aes send state"))?
            .encrypt_block(&mut header_block);

        let mut out =
            Vec::with_capacity(16 + self.send_eih_blocks.len() * AES_BLOCK_SIZE + sealed.len());
        out.extend_from_slice(&header_block);
        // Multi-PSK EIH: block i = AES-ECB(psk_i, psk_hash_i XOR raw_header).
        for (i, block) in self.send_eih_blocks.iter().enumerate() {
            let mut eih_plain = self.psk_hashes[i];
            for k in 0..AES_BLOCK_SIZE {
                eih_plain[k] ^= raw_header[k];
            }
            block.encrypt_block(&mut eih_plain);
            out.extend_from_slice(&eih_plain);
        }
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// ChaCha send path.
    fn encode_chacha(
        &mut self,
        dest: &AddrPort,
        payload: &[u8],
        padding_len: usize,
        now: u64,
        packet_id: u64,
    ) -> Result<Vec<u8>> {
        let mut nonce = [0u8; PACKET_NONCE_SIZE];
        self.nonce_stream
            .as_mut()
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedConfig, "chacha nonce stream"))?
            .read_exact(&mut nonce)
            .map_err(|_| Error::new(ErrorKind::Io, "chacha nonce stream"))?;

        let mut plain =
            Vec::with_capacity(16 + 1 + 8 + 2 + padding_len + dest.len() + payload.len());
        plain.extend_from_slice(&self.session_id.to_be_bytes());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.push(crate::HEADER_TYPE_CLIENT);
        plain.extend_from_slice(&now.to_be_bytes());
        plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
        plain.extend(std::iter::repeat_n(0u8, padding_len));
        dest.write_to(&mut plain)?;
        plain.extend_from_slice(payload);

        let sealed = self
            .udp_chacha
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedConfig, "chacha state"))?
            .seal(&nonce, &plain)?;

        let mut out = Vec::with_capacity(PACKET_NONCE_SIZE + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }
}

impl UdpRecvHalf {
    /// Decode one incoming datagram (reference `ClientUDPSession.DecodePacket`).
    ///
    /// Returns the server-reported destination (addr + port) and the payload.
    /// Fails closed on authentication failure, replay, timestamp skew,
    /// client-session mismatch and session-transition violations.
    pub fn decode(&mut self, packet: &[u8], now: u64) -> Result<(AddrPort, Vec<u8>)> {
        if self.method.is_chacha() {
            self.decode_chacha(packet, now)
        } else {
            self.decode_aes(packet, now)
        }
    }

    /// Classify an incoming server session id against the current/old slots
    /// (reference `findServerSession`). Returns 0 = current, 1 = old,
    /// 2 = new (transition required).
    fn classify_session(&self, session_id: u64, now: u64) -> Result<usize> {
        if let Some(cur) = &self.current
            && cur.session_id == session_id
        {
            return Ok(0);
        }
        if let Some(old) = &self.old {
            if old.session_id == session_id {
                if now.saturating_sub(old.last_seen) > UDP_SESSION_TRANSITION_SECS as u64 {
                    return Err(Error::new(
                        ErrorKind::SessionTransition,
                        "old server session expired",
                    ));
                }
                return Ok(1);
            }
            // Spec §3.2.4: a newer server session is rejected while the
            // old session was seen within the last minute.
            if now.saturating_sub(old.last_seen) < UDP_SESSION_TRANSITION_SECS as u64 {
                return Err(Error::new(
                    ErrorKind::SessionTransition,
                    "newer server session rejected: old session is less than 1 minute old",
                ));
            }
        }
        Ok(2)
    }

    /// AES receive path (Xray ordering: header decrypt → session lookup →
    /// window pre-check → AEAD open → parse → transition → commit).
    fn decode_aes(&mut self, packet: &[u8], now: u64) -> Result<(AddrPort, Vec<u8>)> {
        if packet.len() < PACKET_MINIMAL_HEADER_SIZE {
            return Err(Error::new(
                ErrorKind::Truncated,
                "aes udp packet shorter than the minimal header",
            ));
        }
        let mut raw_header = [0u8; 16];
        raw_header.copy_from_slice(&packet[..16]);
        self.recv_header_block
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedConfig, "aes recv state"))?
            .decrypt_block(&mut raw_header);
        let session_id = u64::from_be_bytes(raw_header[..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(raw_header[8..16].try_into().unwrap());

        let slot = self.classify_session(session_id, now)?;

        // Window pre-check for known sessions (before the AEAD open —
        // both references reject replays cheaply first).
        if slot < 2 {
            let window = if slot == 0 {
                &self.current.as_ref().unwrap().window
            } else {
                &self.old.as_ref().unwrap().window
            };
            if !window.check(packet_id) {
                return Err(Error::new(ErrorKind::Replay, "packet id not unique"));
            }
        }

        // AEAD open: existing session cipher, or a freshly derived one for
        // a new session (adopted only after the open succeeds).
        let derived_aead: Option<StreamAead>;
        let body_plain = if slot == 2 {
            let body_key = crate::method::derive_session_subkey(
                &self.psks[self.psks.len() - 1],
                &raw_header[..8],
                self.method.key_len(),
            );
            let aead = StreamAead::new(self.method, &body_key)?;
            let plain = aead.open(&raw_header[4..16], &packet[16..])?;
            derived_aead = Some(aead);
            plain
        } else {
            let st = if slot == 0 {
                self.current.as_ref().unwrap()
            } else {
                self.old.as_ref().unwrap()
            };
            let plain = st
                .body_aead
                .as_ref()
                .ok_or_else(|| Error::new(ErrorKind::UnsupportedConfig, "session cipher"))?
                .open(&raw_header[4..16], &packet[16..])?;
            derived_aead = None;
            plain
        };

        let (dest, payload) = parse_plain_server(&body_plain, self.session_id, now)?;

        // Transition (reference transitionServerSession): old ← current,
        // current ← fresh window holding the cipher that opened this packet.
        if slot == 2 {
            if let Some(cur) = self.current.take() {
                self.old = Some(cur);
            }
            self.current = Some(ServerSession {
                session_id,
                window: SlidingWindow::new(),
                last_seen: now,
                body_aead: derived_aead,
            });
        }

        // Commit: check-and-add + last-seen refresh.
        if slot == 1 {
            let old = self.old.as_mut().unwrap();
            if !old.window.check_and_add(packet_id) {
                return Err(Error::new(ErrorKind::Replay, "packet id not unique"));
            }
            old.last_seen = now;
        } else {
            let cur = self.current.as_mut().unwrap();
            if !cur.window.check_and_add(packet_id) {
                return Err(Error::new(ErrorKind::Replay, "packet id not unique"));
            }
            cur.last_seen = now;
        }

        Ok((dest, payload))
    }

    /// ChaCha receive path (the ids ride inside the ciphertext — open
    /// first, then the same session logic; commit via check-and-add).
    fn decode_chacha(&mut self, packet: &[u8], now: u64) -> Result<(AddrPort, Vec<u8>)> {
        if packet.len() < PACKET_NONCE_SIZE + AEAD_TAG_SIZE {
            return Err(Error::new(
                ErrorKind::Truncated,
                "chacha udp packet shorter than nonce + tag",
            ));
        }
        let mut nonce = [0u8; PACKET_NONCE_SIZE];
        nonce.copy_from_slice(&packet[..PACKET_NONCE_SIZE]);
        let plain = self
            .udp_chacha
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedConfig, "chacha state"))?
            .open(&nonce, &packet[PACKET_NONCE_SIZE..])?;
        if plain.len() < 16 + 1 + 8 + 2 {
            return Err(Error::new(
                ErrorKind::Truncated,
                "chacha udp body shorter than the fixed header",
            ));
        }
        let session_id = u64::from_be_bytes(plain[..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        let (dest, payload) = parse_plain_server(&plain[16..], self.session_id, now)?;

        let slot = self.classify_session(session_id, now)?;
        if slot == 2 {
            if let Some(cur) = self.current.take() {
                self.old = Some(cur);
            }
            self.current = Some(ServerSession {
                session_id,
                window: SlidingWindow::new(),
                last_seen: now,
                body_aead: None,
            });
        }

        if slot == 1 {
            let old = self.old.as_mut().unwrap();
            if !old.window.check_and_add(packet_id) {
                return Err(Error::new(ErrorKind::Replay, "packet id not unique"));
            }
            old.last_seen = now;
        } else {
            let cur = self.current.as_mut().unwrap();
            if !cur.window.check_and_add(packet_id) {
                return Err(Error::new(ErrorKind::Replay, "packet id not unique"));
            }
            cur.last_seen = now;
        }

        Ok((dest, payload))
    }
}

impl std::fmt::Debug for UdpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSession")
            .field("method", &self.send.method.name())
            .field("session_id", &self.send.session_id)
            .field("next_packet_id", &self.send.next_packet_id)
            .field("psk_count", &self.recv.psks.len())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Shared receive-side parsing
// ---------------------------------------------------------------------------

/// Parse a server UDP packet body plaintext (reference
/// `parsePlainUDPPacket` restricted to the client receive side: the type
/// MUST be server, and the echoed client-session id MUST match).
///
/// Layout: `type(1) ‖ BE64(now) ‖ BE64(client_session) ‖ BE16(pad) ‖
/// padding ‖ addrport ‖ payload`.
fn parse_plain_server(
    body: &[u8],
    expected_client_session: u64,
    now: u64,
) -> Result<(AddrPort, Vec<u8>)> {
    if body.len() < 1 + 8 + 8 + 2 {
        return Err(Error::new(ErrorKind::Truncated, "udp server body header"));
    }
    if body[0] != HEADER_TYPE_SERVER {
        return Err(Error::new(
            ErrorKind::BadHeaderType,
            "udp packet is not a server packet",
        ));
    }
    let epoch = u64::from_be_bytes(body[1..9].try_into().unwrap());
    if now.abs_diff(epoch) > TIMESTAMP_TOLERANCE_SECS as u64 {
        return Err(Error::new(ErrorKind::BadTimestamp, "udp packet timestamp"));
    }
    let client_session = u64::from_be_bytes(body[9..17].try_into().unwrap());
    if client_session != expected_client_session {
        return Err(Error::new(
            ErrorKind::BadClientSession,
            "udp client session id mismatch",
        ));
    }
    let padding_len = u16::from_be_bytes([body[17], body[18]]) as usize;
    let mut offset = 19;
    if body.len() < offset + padding_len {
        return Err(Error::new(ErrorKind::Truncated, "udp padding"));
    }
    offset += padding_len;
    let (addr, port, consumed) = Addr::read_from(&body[offset..])?;
    let payload = body[offset + consumed..].to_vec();
    Ok((AddrPort::new(addr, port), payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- SlidingWindow (algorithm parity with the Go references) --

    #[test]
    fn window_accepts_sequential_ids() {
        let mut window = SlidingWindow::new();
        for id in 0..1000u64 {
            assert!(window.check(id), "id {id} should be acceptable");
            window.add(id);
        }
    }

    #[test]
    fn window_rejects_replay() {
        let mut window = SlidingWindow::new();
        window.add(10);
        assert!(!window.check(10), "replay of a seen id must be rejected");
        assert!(window.check(11));
        window.add(11);
        assert!(!window.check(10));
        assert!(!window.check(11));
    }

    #[test]
    fn window_rejects_ids_too_far_behind() {
        let mut window = SlidingWindow::new();
        window.add(SW_SIZE + 100);
        // SW_SIZE + 100 - SW_SIZE = 100 behind → within window (bit check).
        // Push further: last = SW_SIZE + 100; counter = 100 → diff =
        // SW_SIZE → allowed (== SW_SIZE is the boundary: > SW_SIZE rejects).
        assert!(window.check(100));
        window.add(SW_SIZE + 200);
        // 100 is now SW_SIZE + 100 behind → beyond the window.
        assert!(!window.check(100));
    }

    #[test]
    fn window_bit_ring_wrap_semantics() {
        let mut window = SlidingWindow::new();
        // Fill block 0 (ids 0..64), then advance one block: block 0's bits
        // survive (they are within the window span).
        for id in 0..64u64 {
            window.add(id);
        }
        window.add(64);
        for id in 0..64u64 {
            assert!(!window.check(id), "id {id} within window must stay seen");
        }
        // Advance a full ring (128 blocks = 8192 counters): every block is
        // cleared by the wrap; the old ids are now beyond the 8128 span, so
        // the distance check rejects them.
        window.add(64 + 8192);
        assert!(!window.check(0));
        // Fresh ids ahead of the window are accepted.
        assert!(window.check(64 + 8192 + 1));
    }

    #[test]
    fn window_check_and_add_is_atomic() {
        let mut window = SlidingWindow::new();
        assert!(window.check_and_add(5));
        assert!(!window.check_and_add(5));
        assert!(window.check_and_add(6));
    }

    // -- Session state machine (Xray ClientUDPSession semantics) --

    fn b64(bytes: &[u8]) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        STANDARD.encode(bytes)
    }

    fn test_psks(method: CipherMethod) -> crate::method::PskSet {
        match method {
            CipherMethod::Aes128Gcm => {
                crate::method::PskSet::parse(method, &b64(&[0x01u8; 16])).unwrap()
            }
            CipherMethod::Aes256Gcm => {
                // Two PSKs (multi-PSK EIH path): hashes follow the reference
                // indexing psk_hashes[i] = blake3(psk[i+1]).
                crate::method::PskSet::parse(
                    method,
                    &format!("{}:{}", b64(&[0x01u8; 32]), b64(&[0x02u8; 32])),
                )
                .unwrap()
            }
            CipherMethod::ChaCha20Poly1305 => {
                crate::method::PskSet::parse(method, &b64(&[0x01u8; 32])).unwrap()
            }
        }
    }

    struct FixedRng(u8);

    impl Rng for FixedRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for byte in buf.iter_mut() {
                *byte = self.0;
                self.0 = self.0.wrapping_add(0x9E);
            }
            Ok(())
        }
    }

    fn test_session(method: CipherMethod) -> UdpSession {
        UdpSession::new(&test_psks(method), &mut FixedRng(0x5A)).unwrap()
    }

    /// Build a server-shaped AES packet for tests (the Aeris client only
    /// decodes server packets; this mirrors the reference server encode).
    fn encode_test_server_packet_aes(
        session_id: u64,
        packet_id: u64,
        client_session: u64,
        dest: &AddrPort,
        payload: &[u8],
        psk: &[u8; 32],
        now: u64,
    ) -> Vec<u8> {
        let mut raw_header = [0u8; 16];
        raw_header[..8].copy_from_slice(&session_id.to_be_bytes());
        raw_header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let body_key = crate::method::derive_session_subkey(psk, &raw_header[..8], 32);
        let aead = StreamAead::new(CipherMethod::Aes256Gcm, &body_key).unwrap();
        let mut plain = Vec::new();
        plain.push(HEADER_TYPE_SERVER);
        plain.extend_from_slice(&now.to_be_bytes());
        plain.extend_from_slice(&client_session.to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes());
        dest.write_to(&mut plain).unwrap();
        plain.extend_from_slice(payload);
        let mut out = Vec::new();
        let mut header_block = raw_header;
        AesBlock::new(CipherMethod::Aes256Gcm, psk)
            .unwrap()
            .encrypt_block(&mut header_block);
        out.extend_from_slice(&header_block);
        out.extend_from_slice(&aead.seal(&raw_header[4..16], &plain).unwrap());
        out
    }

    #[test]
    fn decode_adopts_server_session_and_echoes_destination() {
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(crate::address::Addr::Ipv4([93, 184, 216, 34]), 443);
        let packet = encode_test_server_packet_aes(
            0xDEAD_BEEF,
            0,
            client_sid,
            &dest,
            b"hello udp",
            &[0x02u8; 32],
            now,
        );
        let (decoded_dest, payload) = session.decode(&packet, now).unwrap();
        assert_eq!(decoded_dest, dest);
        assert_eq!(payload, b"hello udp");
    }

    #[test]
    fn decode_rejects_client_session_mismatch() {
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let now = 1_700_000_000;
        let dest = AddrPort::new(crate::address::Addr::Ipv4([1, 2, 3, 4]), 53);
        let packet = encode_test_server_packet_aes(
            1,
            0,
            client_sid_other(),
            &dest,
            b"x",
            &[0x02u8; 32],
            now,
        );
        let err = session.decode(&packet, now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadClientSession);
    }

    fn client_sid_other() -> u64 {
        0x0102_0304_0506_0708
    }

    #[test]
    fn decode_rejects_replay_within_session() {
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(crate::address::Addr::Ipv4([8, 8, 8, 8]), 53);
        let psk = [0x02u8; 32];
        let p1 = encode_test_server_packet_aes(7, 100, client_sid, &dest, b"a", &psk, now);
        session.decode(&p1, now).unwrap();
        let p2 = encode_test_server_packet_aes(7, 100, client_sid, &dest, b"b", &psk, now);
        let err = session.decode(&p2, now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Replay);
    }

    #[test]
    fn decode_rejects_stale_timestamp() {
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(crate::address::Addr::Ipv4([8, 8, 8, 8]), 53);
        let packet =
            encode_test_server_packet_aes(3, 0, client_sid, &dest, b"x", &[0x02u8; 32], now - 31);
        let err = session.decode(&packet, now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadTimestamp);
    }

    #[test]
    fn decode_rejects_newer_session_within_60s() {
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(crate::address::Addr::Ipv4([8, 8, 8, 8]), 53);
        let psk = [0x02u8; 32];
        // Adopt session A.
        let pa = encode_test_server_packet_aes(11, 0, client_sid, &dest, b"a", &psk, now);
        session.decode(&pa, now).unwrap();
        // Transition to session B (allowed: old slot empty → no guard yet;
        // A moves to old).
        let pb = encode_test_server_packet_aes(22, 0, client_sid, &dest, b"b", &psk, now);
        session.decode(&pb, now).unwrap();
        // Now session C within 60 s of the old session (A) → rejected.
        let pc = encode_test_server_packet_aes(33, 0, client_sid, &dest, b"c", &psk, now + 10);
        let err = session.decode(&pc, now + 10).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SessionTransition);
    }

    #[test]
    fn encode_decode_roundtrip_aes_single_psk() {
        let psks =
            crate::method::PskSet::parse(CipherMethod::Aes256Gcm, &b64(&[0x09u8; 32])).unwrap();
        let mut session = UdpSession::new(&psks, &mut FixedRng(1)).unwrap();
        let client_sid = session.session_id();
        let now = 1_700_000_123;
        let dest = AddrPort::new(crate::address::Addr::Domain("dns.example".into()), 53);
        let payload = b"\x87\x82\x01\x00...dns query...";
        let packet = session
            .encode(&dest, payload, &mut FixedRng(2), now)
            .unwrap();
        // DNS destination → padding must have been applied (1..=900).
        assert!(packet.len() > payload.len());
        // A mirror session sharing the same seed agrees on the session id.
        let mut mirror = UdpSession::new(&psks, &mut FixedRng(1)).unwrap();
        assert_eq!(mirror.session_id(), client_sid);
        // The mirror decodes a SERVER packet built with our client session.
        let server_packet =
            encode_test_server_packet_aes(99, 5, client_sid, &dest, payload, &[0x09u8; 32], now);
        let (decoded_dest, decoded_payload) = mirror.decode(&server_packet, now).unwrap();
        assert_eq!(decoded_dest, dest);
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn encode_chacha_session_id_comes_from_xof_stream() {
        // Reference mechanism: seed → keyed BLAKE3 → XOF; first 8 bytes =
        // session id. Two sessions with the same seed agree.
        struct SeedRng([u8; 32]);
        impl Rng for SeedRng {
            fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
                // Only the 32-byte seed is drawn at construction.
                assert_eq!(buf.len(), 32);
                buf.copy_from_slice(&self.0);
                Ok(())
            }
        }
        let psks =
            crate::method::PskSet::parse(CipherMethod::ChaCha20Poly1305, &b64(&[0x0Au8; 32]))
                .unwrap();
        let seed = [0x77u8; 32];
        let a = UdpSession::new(&psks, &mut SeedRng(seed)).unwrap();
        let b = UdpSession::new(&psks, &mut SeedRng(seed)).unwrap();
        assert_eq!(a.session_id(), b.session_id());
        // And the id equals the blake3-keyed XOF prefix of the seed.
        let hasher = blake3::Hasher::new_keyed(&seed);
        let mut expected = [0u8; 8];
        hasher.finalize_xof().read_exact(&mut expected).unwrap();
        assert_eq!(a.session_id(), u64::from_be_bytes(expected));
    }

    #[test]
    fn debug_redacts_psks() {
        let psks = test_psks(CipherMethod::Aes256Gcm);
        let session = UdpSession::new(&psks, &mut FixedRng(0)).unwrap();
        let debug = format!("{session:?}");
        assert!(debug.contains("session_id"));
        assert!(!debug.contains("psks"));
    }
}
