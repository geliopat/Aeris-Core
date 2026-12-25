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
pub struct UdpSession {
    method: CipherMethod,
    psks: Vec<Vec<u8>>,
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
        let mut session = Self {
            method,
            psks: (0..psks.len()).map(|i| psks.psk(i).to_vec()).collect(),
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
            // J (D-54 б3): XOF-поток бесконечен — чтение 8 байт не терпит
            // сбоя; ветка защитная.
            xof.read_exact(&mut sid_bytes)
                .map_err(|_| Error::new(ErrorKind::Io, "chacha nonce seed stream"))?;
            session.session_id = u64::from_be_bytes(sid_bytes);
            // J (D-54 б3): PSK чача-метода гарантированно 32 байта (parse) —
            // ветка ошибки конструктора защитная.
            session.udp_chacha = Some(UdpChaCha::new(&session.psks[0])?);
            session.nonce_stream = Some(xof);
        } else {
            let mut sid_bytes = [0u8; 8];
            rng.fill_random(&mut sid_bytes)?;
            session.session_id = u64::from_be_bytes(sid_bytes);
            let last = psks.len() - 1;
            let body_key =
                crate::method::derive_session_subkey(psks.psk(last), &sid_bytes, key_len);
            // J (D-54 б3): длины ключей гарантированы parse (PSK ровно
            // key_len; производные — той же длины); ветки ошибок
            // конструкторов защитные.
            session.send_body_aead = Some(StreamAead::new(method, &body_key)?);
            session.send_header_block = Some(AesBlock::new(method, psks.psk(0))?);
            for i in 0..last {
                session
                    .send_eih_blocks
                    .push(AesBlock::new(method, psks.psk(i))?);
            }
            session.recv_header_block = Some(AesBlock::new(method, psks.psk(last))?);
        }
        Ok(session)
    }

    /// The session id (diagnostics/tests; not a secret — it rides the wire
    /// in the clear inside the encrypted header block).
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// The next packet id to use (diagnostics/tests).
    pub fn next_packet_id(&self) -> u64 {
        self.next_packet_id
    }

    /// Encode one outgoing datagram (reference `ClientUDPSession.EncodePacket`
    /// / Mihomo `WritePacket`).
    ///
    /// `dest` carries the per-datagram destination (addr + port); Aeris
    /// dispatch passes the fixed connect target (Mihomo association
    /// semantics precedent). Padding follows the reference rule: port 53
    /// only, `1..=(900 - payload_len)` random zero bytes.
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
        // J (D-54 б3): состояние отправки инициализируется в `new()` для
        // AES-метода — ветки `ok_or_else` защитные.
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
        // J (D-54 б3): состояние чача-отправки инициализируется в `new()` —
        // ветки `ok_or_else`/сбоя XOF защитные (поток бесконечен).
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

        // J (D-54 б3): `udp_chacha` инициализируется в `new()` — защитная.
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
        // J (D-54 б3): `recv_header_block` инициализируется в `new()` для
        // AES-метода — ветка `ok_or_else` защитная.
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
            // J (D-54 б3): body_key длиной key_len всегда валиден — ветка
            // ошибки конструктора защитная.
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
            // J (D-54 б3): `body_aead` слота выставляется при принятии
            // сессии и переносится при транзиции — ветка защитная.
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
        // J (D-54 б3): в AES-пути окно проверяется ДО open (pre-check выше),
        // и до коммита состояние окна не меняется — повторный сбой
        // недостижим; для нового слота (2) окно свежее и принимает любой id.
        // Ветки отказа оставлены ради паритета с орклом (чача-путь без
        // pre-check — там отказ достижим, см. тесты реплея).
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
        // J (D-54 б3): `udp_chacha` инициализируется в `new()` для чача-
        // метода — ветка `ok_or_else` защитная.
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
            .field("method", &self.method.name())
            .field("session_id", &self.session_id)
            .field("next_packet_id", &self.next_packet_id)
            .field("psk_count", &self.psks.len())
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

    // -- Fixtures -------------------------------------------------------------

    /// `Rng`, всегда терпящий сбой (проверка распространения ошибки в `new`).
    struct FailingRng;

    impl Rng for FailingRng {
        fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
            Err(Error::new(ErrorKind::CsprngFailure, "fixture rng"))
        }
    }

    /// `Rng`, воспроизводящий байтовый сценарий (исчерпание → ошибка):
    /// пустой сценарий + успешный encode = разряд случайности НЕ делался.
    struct ScriptRng {
        script: Vec<u8>,
        pos: usize,
    }

    impl Rng for ScriptRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for byte in buf.iter_mut() {
                *byte = *self
                    .script
                    .get(self.pos)
                    .ok_or_else(|| Error::new(ErrorKind::Io, "script rng exhausted"))?;
                self.pos += 1;
            }
            Ok(())
        }
    }

    /// Сервер-образный AES-пакет для пути приёма (клиент только декодирует
    /// серверные пакеты; EIH-блоки в ответном направлении не несутся).
    struct AesServerPacket {
        server_sid: u64,
        packet_id: u64,
        type_byte: u8,
        client_session: u64,
        ts: u64,
        /// Поле длины padding'а на wire (None = `padding.len()`); подмена
        /// позволяет строить пакеты с завышенной длиной padding'а.
        claimed_pad: Option<u16>,
        padding: Vec<u8>,
        dest: AddrPort,
        payload: Vec<u8>,
        method: CipherMethod,
        psk: Vec<u8>,
    }

    impl AesServerPacket {
        fn new(
            method: CipherMethod,
            psk: Vec<u8>,
            server_sid: u64,
            client_session: u64,
            ts: u64,
            dest: AddrPort,
            payload: Vec<u8>,
        ) -> Self {
            Self {
                server_sid,
                packet_id: 0,
                type_byte: HEADER_TYPE_SERVER,
                client_session,
                ts,
                claimed_pad: None,
                padding: Vec::new(),
                dest,
                payload,
                method,
                psk,
            }
        }

        fn encode(&self) -> Vec<u8> {
            let mut raw_header = [0u8; 16];
            raw_header[..8].copy_from_slice(&self.server_sid.to_be_bytes());
            raw_header[8..].copy_from_slice(&self.packet_id.to_be_bytes());
            let key_len = self.method.key_len();
            let body_key =
                crate::method::derive_session_subkey(&self.psk, &raw_header[..8], key_len);
            let aead = StreamAead::new(self.method, &body_key).unwrap();
            let claimed_pad = self.claimed_pad.unwrap_or(self.padding.len() as u16);
            let mut plain = Vec::new();
            plain.push(self.type_byte);
            plain.extend_from_slice(&self.ts.to_be_bytes());
            plain.extend_from_slice(&self.client_session.to_be_bytes());
            plain.extend_from_slice(&claimed_pad.to_be_bytes());
            plain.extend_from_slice(&self.padding);
            self.dest.write_to(&mut plain).unwrap();
            plain.extend_from_slice(&self.payload);
            let mut out = Vec::new();
            let mut header_block = raw_header;
            AesBlock::new(self.method, &self.psk)
                .unwrap()
                .encrypt_block(&mut header_block);
            out.extend_from_slice(&header_block);
            out.extend_from_slice(&aead.seal(&raw_header[4..16], &plain).unwrap());
            out
        }
    }

    /// Сервер-образный чача-пакет: `sid ‖ pid ‖ type ‖ ts ‖ client_session ‖
    /// pad ‖ padding ‖ addrport ‖ payload` под XChaCha20-Poly1305 с
    /// 24-байтовым нонсом (фиксированный в фикстуре).
    struct ChaChaServerPacket {
        server_sid: u64,
        packet_id: u64,
        type_byte: u8,
        client_session: u64,
        ts: u64,
        claimed_pad: Option<u16>,
        padding: Vec<u8>,
        dest: AddrPort,
        payload: Vec<u8>,
        nonce: [u8; PACKET_NONCE_SIZE],
        psk: [u8; 32],
    }

    impl ChaChaServerPacket {
        fn new(
            psk: [u8; 32],
            server_sid: u64,
            client_session: u64,
            ts: u64,
            dest: AddrPort,
            payload: Vec<u8>,
        ) -> Self {
            Self {
                server_sid,
                packet_id: 0,
                type_byte: HEADER_TYPE_SERVER,
                client_session,
                ts,
                claimed_pad: None,
                padding: Vec::new(),
                dest,
                payload,
                nonce: [0x2Au8; PACKET_NONCE_SIZE],
                psk,
            }
        }

        fn encode(&self) -> Vec<u8> {
            let claimed_pad = self.claimed_pad.unwrap_or(self.padding.len() as u16);
            let mut plain = Vec::new();
            plain.extend_from_slice(&self.server_sid.to_be_bytes());
            plain.extend_from_slice(&self.packet_id.to_be_bytes());
            plain.push(self.type_byte);
            plain.extend_from_slice(&self.ts.to_be_bytes());
            plain.extend_from_slice(&self.client_session.to_be_bytes());
            plain.extend_from_slice(&claimed_pad.to_be_bytes());
            plain.extend_from_slice(&self.padding);
            self.dest.write_to(&mut plain).unwrap();
            plain.extend_from_slice(&self.payload);
            let udp = UdpChaCha::new(&self.psk).unwrap();
            let sealed = udp.seal(&self.nonce, &plain).unwrap();
            let mut out = Vec::with_capacity(PACKET_NONCE_SIZE + sealed.len());
            out.extend_from_slice(&self.nonce);
            out.extend_from_slice(&sealed);
            out
        }
    }

    // -- SlidingWindow: дополнительные границы --------------------------------

    #[test]
    fn window_default_equals_new_state() {
        let mut w = SlidingWindow::default();
        // Zero-состояние: counter 0 принимается, после add — отказ.
        assert!(w.check(0));
        w.add(0);
        assert!(!w.check(0));
        let n = SlidingWindow::new();
        assert!(n.check(u64::MAX));
    }

    #[test]
    fn window_add_backward_counter_sets_bit_without_clearing() {
        let mut w = SlidingWindow::new();
        w.add(100);
        // counter <= last: цикл очистки пропускается, ставится бит.
        w.add(50);
        assert!(!w.check(50), "увиденный counter обязан отклоняться");
        assert!(!w.check(100));
        // Свежий counter внутри окна принимается.
        assert!(w.check(51));
    }

    #[test]
    fn window_add_huge_jump_clears_full_ring() {
        let mut w = SlidingWindow::new();
        w.add(0);
        // Прыжок на 129 блоков (> SW_RING_BLOCKS = 128): diff зажимается до
        // 128, очищается всё кольцо.
        w.add(129 * 64); // 8256
        // Старый counter 0: дистанция 8256 > SW_SIZE (8128) → «далеко позади».
        assert!(!w.check(0));
        assert!(w.check(8257));
    }

    #[test]
    fn window_handles_u64_max_counter() {
        let mut w = SlidingWindow::new();
        w.add(u64::MAX);
        assert!(
            !w.check(u64::MAX),
            "реплей максимального counter отклоняется"
        );
        // 0 слишком далеко позади (u64::MAX - 0 > SW_SIZE).
        assert!(!w.check(0));
    }

    // -- UdpSession::new / send state ------------------------------------------

    #[test]
    fn session_new_propagates_rng_failure() {
        // Сбой источника случайности на инициализации → ошибка наружу
        // (оба метода: чача-семя и AES session id).
        let chacha = test_psks(CipherMethod::ChaCha20Poly1305);
        assert!(UdpSession::new(&chacha, &mut FailingRng).is_err());
        let aes = test_psks(CipherMethod::Aes128Gcm);
        assert!(UdpSession::new(&aes, &mut FailingRng).is_err());
    }

    #[test]
    fn next_packet_id_increments_per_encode() {
        let mut session = test_session(CipherMethod::Aes128Gcm);
        assert_eq!(session.next_packet_id(), 0);
        let dest = AddrPort::new(Addr::Ipv4([93, 184, 216, 34]), 443);
        session
            .encode(&dest, b"x", &mut FixedRng(0), 1_700_000_000)
            .unwrap();
        assert_eq!(session.next_packet_id(), 1);
        session
            .encode(&dest, b"y", &mut FixedRng(0), 1_700_000_001)
            .unwrap();
        assert_eq!(session.next_packet_id(), 2);
    }

    #[test]
    fn encode_port53_padding_rule_boundaries() {
        // Порт 53: padding только при payload.len() < 900 (граница).
        let psks =
            crate::method::PskSet::parse(CipherMethod::Aes128Gcm, &b64(&[0x01u8; 16])).unwrap();
        let mut session = UdpSession::new(&psks, &mut FixedRng(3)).unwrap();
        let now = 1_700_000_000;
        let dest53 = AddrPort::new(Addr::Domain("dns.example".into()), 53);

        // Payload ровно 900: разряд НЕ делается (пустой сценарий —
        // успешный encode доказывает отсутствие обращения к rng).
        let big = vec![0u8; MAX_PADDING_LEN];
        session
            .encode(
                &dest53,
                &big,
                &mut ScriptRng {
                    script: Vec::new(),
                    pos: 0,
                },
                now,
            )
            .unwrap();

        // Payload 899: разряд делается (BE16(0) → padding_len = 1).
        let payload899 = vec![0u8; MAX_PADDING_LEN - 1];
        let wire = session
            .encode(
                &dest53,
                &payload899,
                &mut ScriptRng {
                    script: vec![0x00, 0x00],
                    pos: 0,
                },
                now,
            )
            .unwrap();
        // Домен "dns.example" = 11 байт → addrport = 1 + 1 + 11 + 2 = 15.
        // plain = 1 + 8 + 2 + 1 (pad) + 15 + 899 = 926;
        // wire = 16 (заголовок) + 926 + 16 (тег) = 958.
        assert_eq!(wire.len(), 16 + 926 + 16);
    }

    #[test]
    fn encode_rejects_oversize_datagram() {
        // Encoded-размер сверх 65535 (предел IP/UDP) → OversizePacket.
        let mut session = test_session(CipherMethod::Aes128Gcm);
        let dest = AddrPort::new(Addr::Ipv4([1, 1, 1, 1]), 443);
        let payload = vec![0xABu8; MAX_DATAGRAM_LEN]; // заведомо сверх лимита
        let err = session
            .encode(&dest, &payload, &mut FixedRng(0), 1_700_000_000)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::OversizePacket);
    }

    #[test]
    fn encode_rejects_invalid_destination_fail_closed() {
        // Пустой домен отклоняется на обоих путях отправки.
        let dest = AddrPort::new(Addr::Domain(String::new()), 80);
        let mut aes = test_session(CipherMethod::Aes128Gcm);
        let err = aes
            .encode(&dest, b"x", &mut FixedRng(0), 1_700_000_000)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidAddress);
        let mut chacha = test_session(CipherMethod::ChaCha20Poly1305);
        let err = chacha
            .encode(&dest, b"x", &mut FixedRng(0), 1_700_000_000)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidAddress);
    }

    // -- AES receive path: дополнительные ветки --------------------------------

    #[test]
    fn decode_aes_rejects_short_packet() {
        let mut session = test_session(CipherMethod::Aes256Gcm);
        // Ниже PACKET_MINIMAL_HEADER_SIZE → Truncated.
        let packet = vec![0u8; PACKET_MINIMAL_HEADER_SIZE - 1];
        let err = session.decode(&packet, 1_700_000_000).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Truncated);
        // Ровно 30: заголовок расшифровывается в мусор → новая сессия →
        // тело короче тега → Aead (fail-closed).
        let packet30 = vec![0u8; PACKET_MINIMAL_HEADER_SIZE];
        let err = session.decode(&packet30, 1_700_000_000).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Aead);
    }

    #[test]
    fn decode_aes_wrong_psk_fails_aead() {
        // Сервер, зашифровавший под другим PSK: заголовок десинхронизируется,
        // тело не проходит аутентификацию → Aead; сессия не принимается.
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        let spec = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            vec![0x03u8; 32], // чужой PSK (сессия знает 0x01/0x02)
            7,
            client_sid,
            now,
            dest,
            b"x".to_vec(),
        );
        let err = session.decode(&spec.encode(), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Aead);
        assert!(session.current.is_none());
    }

    #[test]
    fn decode_aes_old_session_within_60s_then_expiry() {
        // A принята → транзиция на B (A уходит в old) → пакет из A в границе
        // 60 с принимается (слот 1), после истечения — SessionTransition.
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let t0 = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        let psk = vec![0x02u8; 32]; // psk_last сессии (серверная сторона)

        let pa = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            psk.clone(),
            11,
            client_sid,
            t0,
            dest.clone(),
            b"a".to_vec(),
        );
        session.decode(&pa.encode(), t0).unwrap();
        let pb = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            psk.clone(),
            22,
            client_sid,
            t0,
            dest.clone(),
            b"b".to_vec(),
        );
        session.decode(&pb.encode(), t0).unwrap();

        // Граница: ровно 60 с — разрешено (отклоняется только > 60).
        let mut pa2 = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            psk.clone(),
            11,
            client_sid,
            t0 + 60,
            dest.clone(),
            b"c".to_vec(),
        );
        pa2.packet_id = 1;
        let (_dest, payload) = session.decode(&pa2.encode(), t0 + 60).unwrap();
        assert_eq!(payload, b"c");

        // last_seen обновлён на t0+60: +61 сверх → истечение.
        let mut pa3 = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            psk,
            11,
            client_sid,
            t0 + 121,
            dest,
            b"d".to_vec(),
        );
        pa3.packet_id = 2;
        let err = session.decode(&pa3.encode(), t0 + 121).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SessionTransition);
    }

    #[test]
    fn decode_aes_second_packet_from_current_session() {
        // Второй пакет ТОЙ ЖЕ сессии (другой packet id): slot 0 — open через
        // `current.body_aead` (принятый при первой адопции), pre-check окна
        // пропускает свежий id.
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        let psk = vec![0x02u8; 32]; // psk_last (серверная сторона)

        let mut p1 = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            psk.clone(),
            33,
            client_sid,
            now,
            dest.clone(),
            b"first".to_vec(),
        );
        p1.packet_id = 5;
        session.decode(&p1.encode(), now).unwrap();

        let mut p2 = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            psk,
            33,
            client_sid,
            now,
            dest,
            b"second".to_vec(),
        );
        p2.packet_id = 6;
        let (_dest, payload) = session.decode(&p2.encode(), now).unwrap();
        assert_eq!(payload, b"second");
        // Окно продвинуто: реплей любого из двух id отклоняется.
        assert!(!session.current.as_ref().unwrap().window.check(5));
    }

    #[test]
    fn decode_accepts_third_session_when_old_expired() {
        // A → транзиция на B (A в old, last_seen = t0) → ТРЕТЬЯ сессия C,
        // когда old «молчит» ≥ 60 с: отказ по <60-правилу не срабатывает,
        // C принимается (ветка прохода между проверками в classify_session).
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let t0 = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        let psk = vec![0x02u8; 32];

        for sid in [11u64, 22] {
            let p = AesServerPacket::new(
                CipherMethod::Aes256Gcm,
                psk.clone(),
                sid,
                client_sid,
                t0,
                dest.clone(),
                b"x".to_vec(),
            );
            session.decode(&p.encode(), t0).unwrap();
        }
        // old (sid 11) молчит 61 с → правило «старая свежая» не блокирует.
        let p3 = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            psk,
            33,
            client_sid,
            t0 + 61,
            dest,
            b"fresh".to_vec(),
        );
        let (_dest, payload) = session.decode(&p3.encode(), t0 + 61).unwrap();
        assert_eq!(payload, b"fresh");
        assert_eq!(session.current.as_ref().unwrap().session_id, 33);
    }

    #[test]
    fn decode_aes_rejects_non_server_type_byte() {
        // Тип-байт ≠ серверный → BadHeaderType; сессия НЕ принимается.
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([9, 9, 9, 9]), 443);
        let mut spec = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            vec![0x02u8; 32],
            7,
            client_sid,
            now,
            dest,
            b"x".to_vec(),
        );
        spec.type_byte = crate::HEADER_TYPE_CLIENT;
        let err = session.decode(&spec.encode(), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadHeaderType);
        assert!(session.current.is_none());
    }

    #[test]
    fn decode_aes_rejects_padding_claim_beyond_body() {
        // Завышенное поле длины padding'а → хвост не дотягивает → Truncated.
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([9, 9, 9, 9]), 443);
        let mut spec = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            vec![0x02u8; 32],
            7,
            client_sid,
            now,
            dest,
            b"x".to_vec(),
        );
        spec.claimed_pad = Some(100);
        let err = session.decode(&spec.encode(), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Truncated);
    }

    #[test]
    fn parse_plain_server_branch_matrix() {
        // Прямые ветки парсера серверного тела (общего для AES/чача путей).
        let expected_sid = 0x1234_5678_9ABC_DEF0u64;
        let now = 1_700_000_000;
        // Тело короче фиксированного заголовка.
        assert_eq!(
            parse_plain_server(&[0u8; 18], expected_sid, now)
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        let mut head = Vec::new();
        head.push(HEADER_TYPE_SERVER);
        head.extend_from_slice(&now.to_be_bytes());
        head.extend_from_slice(&expected_sid.to_be_bytes());
        head.extend_from_slice(&0u16.to_be_bytes());
        // Не-серверный тип.
        let mut bad_type = head.clone();
        bad_type[0] = crate::HEADER_TYPE_CLIENT;
        assert_eq!(
            parse_plain_server(&bad_type, expected_sid, now)
                .unwrap_err()
                .kind(),
            ErrorKind::BadHeaderType
        );
        // Устаревшая метка времени (граница: 30 с — можно, 31 — нельзя).
        let mut stale = head.clone();
        stale[1..9].copy_from_slice(&(now - 31).to_be_bytes());
        assert_eq!(
            parse_plain_server(&stale, expected_sid, now)
                .unwrap_err()
                .kind(),
            ErrorKind::BadTimestamp
        );
        // Чужой client session id.
        let mut bad_sid = head.clone();
        bad_sid[9..17].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(
            parse_plain_server(&bad_sid, expected_sid, now)
                .unwrap_err()
                .kind(),
            ErrorKind::BadClientSession
        );
        // Завышенная длина padding'а сверх тела.
        let mut pad_trunc = head.clone();
        pad_trunc[17..19].copy_from_slice(&10u16.to_be_bytes());
        pad_trunc.extend_from_slice(&[0u8; 3]);
        assert_eq!(
            parse_plain_server(&pad_trunc, expected_sid, now)
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        // Мусорный байт семьи адреса.
        let mut bad_addr = head.clone();
        bad_addr.push(0x02);
        bad_addr.extend_from_slice(&[0u8; 6]);
        assert_eq!(
            parse_plain_server(&bad_addr, expected_sid, now)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
        // Границы метки времени: ±30 с — разрешены.
        for delta in [now - 30, now + 30] {
            let mut boundary = head.clone();
            boundary[1..9].copy_from_slice(&delta.to_be_bytes());
            Addr::Ipv4([1, 2, 3, 4])
                .write_to(&mut boundary, 80)
                .unwrap();
            assert!(parse_plain_server(&boundary, expected_sid, now).is_ok());
        }
        // Padding > 0 (сервер обычно не шлёт, но кодек обязан пропустить).
        let mut padded = Vec::new();
        padded.push(HEADER_TYPE_SERVER);
        padded.extend_from_slice(&now.to_be_bytes());
        padded.extend_from_slice(&expected_sid.to_be_bytes());
        padded.extend_from_slice(&3u16.to_be_bytes());
        padded.extend_from_slice(&[0u8; 3]);
        Addr::Ipv4([9, 9, 9, 9]).write_to(&mut padded, 53).unwrap();
        padded.extend_from_slice(b"q");
        let (dest, payload) = parse_plain_server(&padded, expected_sid, now).unwrap();
        assert_eq!(dest.port(), 53);
        assert_eq!(payload, b"q");
        // Успех: домен + payload.
        let mut ok = head.clone();
        Addr::Domain("ok.example".into())
            .write_to(&mut ok, 443)
            .unwrap();
        ok.extend_from_slice(b"payload!");
        let (dest, payload) = parse_plain_server(&ok, expected_sid, now).unwrap();
        assert_eq!(dest, AddrPort::new(Addr::Domain("ok.example".into()), 443));
        assert_eq!(payload, b"payload!");
    }

    // -- ChaCha receive path (полное покрытие) ----------------------------------

    #[test]
    fn decode_chacha_adopts_server_session_and_echoes_destination() {
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(Addr::Domain("dns.example".into()), 53);
        let spec = ChaChaServerPacket::new(
            [0x01u8; 32],
            0x5151_5151,
            client_sid,
            now,
            dest.clone(),
            b"chacha reply".to_vec(),
        );
        let (decoded_dest, payload) = session.decode(&spec.encode(), now).unwrap();
        assert_eq!(decoded_dest, dest);
        assert_eq!(payload, b"chacha reply");
        // Сессия принята.
        assert!(session.current.is_some());
    }

    #[test]
    fn decode_chacha_rejects_replay_in_current_session() {
        // Чача-путь не имеет pre-check: реплей ловится на коммите окна.
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        let spec = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xAAAA,
            client_sid,
            now,
            dest.clone(),
            b"first".to_vec(),
        );
        session.decode(&spec.encode(), now).unwrap();
        // Тот же пакет (тот же packet_id) — реплей.
        let err = session.decode(&spec.encode(), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Replay);
    }

    #[test]
    fn decode_chacha_old_session_paths() {
        // A → транзиция на B → пакет из A в пределах 60 с (слот 1, успех) →
        // реплей из A (слот 1, отказ коммита окна).
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let client_sid = session.session_id();
        let t0 = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        let pa = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xAAAA,
            client_sid,
            t0,
            dest.clone(),
            b"a".to_vec(),
        );
        session.decode(&pa.encode(), t0).unwrap();
        let pb = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xBBBB,
            client_sid,
            t0,
            dest.clone(),
            b"b".to_vec(),
        );
        session.decode(&pb.encode(), t0).unwrap();
        // Слот 1: старая сессия A в пределах 60 с.
        let mut pa2 = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xAAAA,
            client_sid,
            t0 + 30,
            dest.clone(),
            b"c".to_vec(),
        );
        pa2.packet_id = 1;
        let (_dest, payload) = session.decode(&pa2.encode(), t0 + 30).unwrap();
        assert_eq!(payload, b"c");
        // Слот 1, отказ коммита: реплей packet_id=1 из старой сессии.
        let err = session.decode(&pa2.encode(), t0 + 40).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Replay);
    }

    #[test]
    fn decode_chacha_rejects_newer_session_within_60s() {
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let client_sid = session.session_id();
        let t0 = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        let pa = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xAAAA,
            client_sid,
            t0,
            dest.clone(),
            b"a".to_vec(),
        );
        session.decode(&pa.encode(), t0).unwrap();
        let pb = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xBBBB,
            client_sid,
            t0,
            dest.clone(),
            b"b".to_vec(),
        );
        session.decode(&pb.encode(), t0).unwrap();
        // Третья сессия внутри 60 с старой — отклонена.
        let pc = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xCCCC,
            client_sid,
            t0 + 10,
            dest,
            b"c".to_vec(),
        );
        let err = session.decode(&pc.encode(), t0 + 10).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SessionTransition);
    }

    #[test]
    fn decode_chacha_rejects_bad_fields_fail_closed() {
        let now = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        // Чужой client session id.
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let spec = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xAAAA,
            client_sid_other(),
            now,
            dest.clone(),
            b"x".to_vec(),
        );
        let err = session.decode(&spec.encode(), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadClientSession);
        // Устаревшая метка времени.
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let spec = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xAAAA,
            session.session_id(),
            now - 31,
            dest.clone(),
            b"x".to_vec(),
        );
        let err = session.decode(&spec.encode(), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadTimestamp);
        // Не-серверный тип-байт.
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let mut spec = ChaChaServerPacket::new(
            [0x01u8; 32],
            0xAAAA,
            session.session_id(),
            now,
            dest.clone(),
            b"x".to_vec(),
        );
        spec.type_byte = crate::HEADER_TYPE_CLIENT;
        let err = session.decode(&spec.encode(), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadHeaderType);
        // Чужой PSK → Aead на open.
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let spec = ChaChaServerPacket::new(
            [0x09u8; 32],
            0xAAAA,
            session.session_id(),
            now,
            dest,
            b"x".to_vec(),
        );
        let err = session.decode(&spec.encode(), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Aead);
    }

    #[test]
    fn decode_chacha_rejects_truncated_inputs() {
        let now = 1_700_000_000;
        // Пакет короче нонс + тег.
        let mut session = test_session(CipherMethod::ChaCha20Poly1305);
        let short = vec![0u8; PACKET_NONCE_SIZE + AEAD_TAG_SIZE - 1];
        let err = session.decode(&short, now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Truncated);
        // Валидный open, но открытый текст короче фиксированного заголовка
        // (16 + 1 + 8 + 2 = 27).
        let udp = UdpChaCha::new(&[0x01u8; 32]).unwrap();
        let nonce = [0x2Au8; PACKET_NONCE_SIZE];
        let sealed = udp.seal(&nonce, &[0u8; 20]).unwrap();
        let mut packet = nonce.to_vec();
        packet.extend_from_slice(&sealed);
        let err = session.decode(&packet, now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Truncated);
        assert_eq!(
            err.detail(),
            "chacha udp body shorter than the fixed header"
        );
    }

    // -- Внутренняя диагностика --------------------------------------------------

    #[test]
    fn server_session_debug_is_structural_and_redacted() {
        // Debug приватной структуры слота (доступ из дочернего тест-модуля).
        let mut session = test_session(CipherMethod::Aes256Gcm);
        let client_sid = session.session_id();
        let now = 1_700_000_000;
        let dest = AddrPort::new(Addr::Ipv4([8, 8, 8, 8]), 53);
        let spec = AesServerPacket::new(
            CipherMethod::Aes256Gcm,
            vec![0x02u8; 32],
            0xDEAD,
            client_sid,
            now,
            dest,
            b"x".to_vec(),
        );
        session.decode(&spec.encode(), now).unwrap();
        let cur = session.current.as_ref().expect("сессия принята");
        let debug = format!("{cur:?}");
        assert!(debug.contains("ServerSession"));
        assert!(debug.contains("session_id"));
        // Секретность: PSK в диагностику не попадает.
        assert!(!debug.contains(&b64(&[0x02u8; 32])));
    }
}
