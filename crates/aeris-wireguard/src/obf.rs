//! AmneziaWG obfuscation layer (stage 6, PROTO-03).
//!
//! Clean-room implementation of the classic wire format per the pinned
//! reference `amneziawg-go` `1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11`
//! (MIT; behavioral facts only — no code copied):
//!
//! - **S1-S4**: random prefix prepended before each fixed-size message
//!   (initiation 148 B, response 92 B, cookie reply 64 B, transport 16 B
//!   header). The prefix doubles as the HPK nonce source (`packet[0..12]`),
//!   which is why HPK requires S >= 12 (enforced at parse time).
//! - **Jc**: pure-random junk buffers (no header, no type byte) appended
//!   to the initiation batch; receivers drop them by failed type match.
//! - **H1-H4**: replacement values for the little-endian message-type
//!   field (bytes 0..3 of each message).
//! - **HeaderProtectionKey**: unauthenticated ChaCha20 whole-message XOR
//!   (handshake) / header-only XOR (transport), nonce = first 12 packet
//!   bytes.
//!
//! ## Reference alignment verification (26.12, source @ 1015ffbe)
//!
//! The HPK keystream alignment of the pinned reference was re-verified
//! line-by-line and is INTERNALLY CONSISTENT (symmetric) on both paths —
//! the earlier stage-6 "reference misalignment" claim was a misreading
//! (it assumed RX restarts the keystream at byte 0 after the typeHash):
//!
//! - TX (send.go:167-173 handshake, 650-658 transport): a fresh ChaCha20
//!   cipher per packet; the whole handshake message (type included) or
//!   the 16-byte transport header is XORed with ks[0..].
//! - RX (receive.go:144-152, 227-245): one cipher per packet; the
//!   4-byte typeHash consumes ks[0..4] (Go `x/crypto/chacha20`
//!   `XORKeyStream` advances sequentially — no `Seek` call exists
//!   anywhere in the reference), so the body continues at ks[4..]:
//!   handshake msg[4..N] ^ ks[4..N], transport header[4..16] ^ ks[4..16].
//!
//! Both sides match byte-for-byte. Decisive counter-proof of the old
//! claim: under the "RX restarts at 0" reading the reference transport
//! path would self-mismatch (TX ks[4..16] vs RX ks[0..12]), yet HPK
//! transport works in production. The owner's stand interop gate
//! (23.12, both directions) agrees. A single alignment is implemented;
//! the removed `HpkAlign::ReferenceCompat` mode replicated a behaviour
//! the pinned reference does not have.
//!
//! ## Documented divergences (required by our stack)
//!
//! - **Canonical type restore on RX**: the reference leaves the restored
//!   H value in the type byte and hands the packet to its noise layer,
//!   which tolerates that; boringtun dispatches on the canonical type
//!   byte (`noise/mod.rs` Packet match), so we restore 1/2/3/4 after
//!   detection. Byte-identical to the reference for canonical H values.
//! - **Junk sizes**: the reference draws `jmin + fastrandn(jmax - jmin)`
//!   (JunkPackets), i.e. `[jmin, jmax-1]` when `jmax > jmin` and exactly
//!   `jmin` otherwise — mirrored exactly (not the looser inclusive
//!   "[Jmin, Jmax]" doc wording).
//! - **Trailer window**: the reference peer window grows to the largest
//!   observed transport packet (`peer.udpWindow`, peer.go:60/84; reset
//!   on endpoint change). A8.2 closed the former fixed-window
//!   divergence: [`Obfuscator::obfuscate_out_with_window`] takes the
//!   caller's adaptive window (the connect-layer session tracks it per
//!   peer — send.go:602-605 TX, receive.go:518-521 RX); plain
//!   [`Obfuscator::obfuscate_out`] keeps the default 500 for
//!   one-shot callers.
//! - **Minimum message size correction (A8.2)**: the reference
//!   `MinMessageSize` is 32 (16 header + `poly1305.TagSize` 16), not 28
//!   as the stage-6 notes recorded — the 12 belongs to the ChaCha20
//!   nonce. [`MIN_MESSAGE_SIZE`] and the transport size gate now mirror
//!   the reference exactly (receive.go:137-139, 649-651).

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit as _, StreamCipher as _, generic_array::GenericArray};
use rand::{Rng as _, RngCore as _, rngs::OsRng};

use crate::{AmneziaWGParams, ObfChainSegment, WireGuardConfigError};

/// Decode hex (even length, optional case) into bytes; None on any defect
/// (fail-closed for chain literals).
fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut cur: u8 = 0;
    for (i, c) in hex.bytes().enumerate() {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        if i % 2 == 0 {
            cur = v << 4;
        } else {
            out.push(cur | v);
        }
    }
    Some(out)
}

/// WireGuard message-type values (little-endian u32 in bytes 0..3).
pub const TYPE_INITIATION: u32 = 1;
pub const TYPE_RESPONSE: u32 = 2;
pub const TYPE_COOKIE_REPLY: u32 = 3;
pub const TYPE_TRANSPORT: u32 = 4;

/// Fixed message payload sizes per the reference (noise-protocol.go:66-72).
pub const SIZE_INITIATION: usize = 148;
pub const SIZE_RESPONSE: usize = 92;
pub const SIZE_COOKIE_REPLY: usize = 64;
/// Transport header size (16 B: type 4 + receiver 4 + nonce 8).
pub const SIZE_TRANSPORT_HEADER: usize = 16;

/// Reference UDP window cap for random trailers (constants.go:
/// `DefaultUdpWindow = 500`, pinned @ 1015ffbe). Trailers fill the packet
/// up to a random size below this window.
pub const DEFAULT_UDP_WINDOW: usize = 500;

/// Poly1305 tag size on the wire (ChaCha20-Poly1305, RFC 8439; Go
/// `golang.org/x/crypto/poly1305.TagSize = 16`).
pub const TAG_SIZE: usize = 16;

/// Minimum received message size (reference constants.go:
/// `MinMessageSize = MessageKeepaliveSize = MessageTransportSize =
/// MessageTransportHeaderSize + poly1305.TagSize = 16 + 16 = 32`,
/// receive.go:137-139): anything shorter is dropped before processing —
/// this also guarantees the 12-byte HPK nonce read never underflows.
///
/// Correction (A8.2): the earlier value `28` ("16 + 12 tag") was a
/// misreading of the reference — `poly1305.TagSize` is 16 (the 12
/// belongs to the ChaCha20 *nonce*). The boringtun fork always agreed
/// with 32 (`AEAD_SIZE = 16`, `DATA_OVERHEAD_SZ = 32`); only this gate
/// was lax, accepting 28..=31-byte wire packets the reference drops at
/// receive.go:137 (boringtun rejected them later anyway — no functional
/// change, exact parity restored).
pub const MIN_MESSAGE_SIZE: usize = 32;

/// Per-message-class obfuscation parameters.
#[derive(Debug, Clone, Copy)]
pub struct ClassObf {
    /// S-prefix length in bytes.
    pub prefix: usize,
    /// Canonical type value expected from boringtun on TX and restored
    /// on RX after detection (boringtun dispatches on the type byte).
    pub typ: u32,
    /// Configured H range for this class: TX `PickOne` source, RX
    /// `Contains` gate (reference DeterminePacketTypeAndPadding).
    pub header: crate::UintRange,
    /// Exact expected message size (handshake classes); transport uses a
    /// minimum-size check instead.
    pub size: usize,
}

/// Obfuscator bound to one peer's parameter set.
#[derive(Debug, Clone)]
pub struct Obfuscator {
    params: AmneziaWGParams,
    /// Header protection key (32 B), if configured.
    hpk: Option<[u8; 32]>,
}

impl Obfuscator {
    pub fn new(params: AmneziaWGParams, hpk: Option<[u8; 32]>) -> Self {
        Self { params, hpk }
    }

    /// Whether header protection is active for this peer.
    pub fn hpk_active(&self) -> bool {
        self.hpk.is_some()
    }

    fn classes(&self) -> [ClassObf; 4] {
        let p = &self.params;
        [
            ClassObf {
                prefix: p.s1 as usize,
                typ: TYPE_INITIATION,
                header: p.h1,
                size: SIZE_INITIATION,
            },
            ClassObf {
                prefix: p.s2 as usize,
                typ: TYPE_RESPONSE,
                header: p.h2,
                size: SIZE_RESPONSE,
            },
            ClassObf {
                prefix: p.s3 as usize,
                typ: TYPE_COOKIE_REPLY,
                header: p.h3,
                size: SIZE_COOKIE_REPLY,
            },
            ClassObf {
                prefix: p.s4 as usize,
                typ: TYPE_TRANSPORT,
                header: p.h4,
                size: SIZE_TRANSPORT_HEADER,
            },
        ]
    }

    /// ChaCha20 keystream into `out` with nonce `nonce` (RFC 8439,
    /// counter starts at 0 — same convention as the reference).
    fn keystream(&self, nonce: &[u8; 12], out: &mut [u8]) {
        let hpk = self.hpk.unwrap_or([0u8; 32]);
        // KeyIvInit::new(key, iv) — key FIRST, nonce SECOND (RFC 8439
        // §2.4 layout: 32-byte key, 96-bit nonce).
        let mut cipher = ChaCha20::new(
            GenericArray::from_slice(&hpk),
            GenericArray::from_slice(nonce),
        );
        // ChaCha20 is a stream cipher: XOR against zeros yields the raw
        // keystream.
        out.fill(0);
        cipher.apply_keystream(out);
    }

    /// Generate `jc` junk buffers. Content is pure CSPRNG noise — no
    /// header, no type byte (indistinguishable by design, reference
    /// send.go:632-645). Size semantics mirror the reference exactly:
    /// `jmin + fastrandn(jmax - jmin)` — `[jmin, jmax-1]` when
    /// `jmax > jmin`, exactly `jmin` otherwise (`fastrandn(0) == 0`).
    /// `jc` is bounded by `MAX_OBF_FIELD` (the official u16 limit) at
    /// every config ingress (`parse_amneziawg_params` / the connect
    /// resolver — WG-DOS-1), so the eager pre-allocation stays within
    /// the official bound.
    pub fn junk_packets(&self) -> Vec<Vec<u8>> {
        let p = &self.params;
        if p.jc == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(p.jc as usize);
        for _ in 0..p.jc {
            let size = if p.jmax > p.jmin {
                OsRng.gen_range(p.jmin..p.jmax)
            } else {
                p.jmin
            };
            let mut buf = vec![0u8; size as usize];
            OsRng.fill_bytes(&mut buf);
            out.push(buf);
        }
        out
    }

    /// Generate one chain's decoy packet, per the reference
    /// send.go:139-147: each chain is emitted with `ObfuscatedLen(0)` /
    /// `Obfuscate(buf, nil)` — i.e. with an empty source, so
    /// length-dependent segments (`d`, `ds`, `dz`) collapse to their
    /// zero-source form. Fail-closed on malformed hex. Shared by the
    /// special (I1-I5) and controlled (J1-J3) chains — the reference
    /// parses both grammars through one `ParseTagJunkGenerator`
    /// (device_v1 `uapi.go`:403-429).
    fn generate_chain(
        &self,
        field: &'static str,
        segs: &[ObfChainSegment],
    ) -> Result<Vec<u8>, WireGuardConfigError> {
        let mut buf = Vec::new();
        for seg in segs {
            match seg {
                ObfChainSegment::LiteralBytes(hex) => {
                    let hex = hex.strip_prefix("0x").unwrap_or(hex);
                    let bytes =
                        hex_decode(hex).ok_or(WireGuardConfigError::BadChainHex { field })?;
                    buf.extend_from_slice(&bytes);
                }
                ObfChainSegment::RandomBytes(n) => {
                    let mut b = vec![0u8; *n as usize];
                    OsRng.fill_bytes(&mut b);
                    buf.extend_from_slice(&b);
                }
                ObfChainSegment::RandomChars(n) => {
                    // Reference obf_randchars.go: random byte % 52 over
                    // a-zA-Z.
                    const CHARS52: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
                    for _ in 0..*n {
                        buf.push(CHARS52[(OsRng.next_u32() % 52) as usize]);
                    }
                }
                ObfChainSegment::RandomDigits(n) => {
                    // Reference obf_randdigits.go: random byte % 10.
                    for _ in 0..*n {
                        buf.push(b'0' + (OsRng.next_u32() % 10) as u8);
                    }
                }
                ObfChainSegment::Timestamp => {
                    // Reference obf_timestamp.go: unix seconds BE u32.
                    let t = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as u32)
                        .unwrap_or_default();
                    buf.extend_from_slice(&t.to_be_bytes());
                }
                // Empty source: `d` copies 0 bytes, `ds` base64-encodes
                // an empty slice (0 bytes), `dz` writes the zero source
                // length (obf_datasize.go: srcLen=0 → all-zero bytes).
                ObfChainSegment::Data | ObfChainSegment::DataString => {}
                ObfChainSegment::DataSize(n) => buf.extend(std::iter::repeat_n(0u8, *n as usize)),
            }
        }
        Ok(buf)
    }

    /// Generate the decoy packets of the special chains (I1-I5) for the
    /// initiation batch (reference `GenerateSpecialJunk`,
    /// `special_handshake_handler.go`:43-59 — the session layer decides
    /// WHEN they fire; see [`Self::obfuscate_initiation_batch`]).
    pub fn chain_packets(&self) -> Result<Vec<Vec<u8>>, WireGuardConfigError> {
        let mut out = Vec::new();
        for (field, segs) in &self.params.chains {
            let buf = self.generate_chain(field, segs)?;
            if !buf.is_empty() {
                out.push(buf);
            }
        }
        Ok(out)
    }

    /// Generate the decoy packets of the controlled chains (J1-J3, AWG
    /// v1.5) — the reference `GenerateControlledJunk`
    /// (`special_handshake_handler.go`:65-71): sent on initiations while
    /// the special junk is suppressed by `itime` (reference
    /// `send.go`:136-140). Same tag grammar as I1-I5.
    pub fn controlled_chain_packets(&self) -> Result<Vec<Vec<u8>>, WireGuardConfigError> {
        let mut out = Vec::new();
        for (field, segs) in &self.params.controlled_chains {
            let buf = self.generate_chain(field, segs)?;
            if !buf.is_empty() {
                out.push(buf);
            }
        }
        Ok(out)
    }

    /// Obfuscate one outgoing wire packet produced by boringtun, using
    /// the fixed default trailer window ([`DEFAULT_UDP_WINDOW`]).
    ///
    /// Returns the wire batch to transmit. For initiations the junk
    /// buffers come first (reference batch order: junk then handshake,
    /// send.go:139-182); callers send the batch as-is.
    ///
    /// Long-lived sessions use [`Obfuscator::obfuscate_out_with_window`]
    /// with the adaptive per-peer window (A8.2).
    pub fn obfuscate_out(&self, plain: &[u8]) -> Result<Vec<Vec<u8>>, WireGuardConfigError> {
        self.obfuscate_out_with_window(plain, DEFAULT_UDP_WINDOW)
    }

    /// Obfuscate one outgoing wire packet with an explicit trailer window.
    ///
    /// The window is the reference per-peer `udpWindow` (peer.go:60,84 —
    /// initialized to [`DEFAULT_UDP_WINDOW`], grown to the largest
    /// observed transport size, reset on endpoint change): handshake
    /// trailers fill the packet up to `fastrandn(window - packetSize)`
    /// (send.go:564-574). Transport-class trailers are NOT drawn here —
    /// they ride inside the AEAD and are appended by the session layer
    /// via `Tunn::encapsulate_with_padding` (send.go:622-638).
    pub fn obfuscate_out_with_window(
        &self,
        plain: &[u8],
        window: usize,
    ) -> Result<Vec<Vec<u8>>, WireGuardConfigError> {
        let (typ, wire) = self.wire_message(plain, window)?;
        let mut batch = Vec::new();
        if typ == TYPE_INITIATION {
            // Reference batch order (send.go:139-181): chain decoys first,
            // then junk, then the initiation message itself. First-
            // initiation semantics (the single-call shapes — the
            // one-shot `handshake()` path — send exactly one
            // initiation; the reference `isFirstDone == false` branch
            // draws the special chains). The long-lived session draws
            // its initiations through [`Self::obfuscate_initiation_batch`]
            // (the reference itime/controlled selection).
            batch.extend(self.chain_packets()?);
            batch.extend(self.junk_packets());
        }
        batch.push(wire);
        Ok(batch)
    }

    /// One initiation batch with the reference junk selection
    /// (`send.go`:130-150 + `special_handshake_handler.go`:43-71):
    /// `special_junk == true` draws the I1-I5 chains (the reference
    /// `GenerateSpecialJunk` fired), `false` draws the J1-J3 controlled
    /// chains (`GenerateControlledJunk` — the special junk was
    /// suppressed by `itime`); the Jc junk buffers always follow
    /// (reference `CreateJunkPackets`, send.go:148-150), then the
    /// initiation message.
    ///
    /// CONTRACT: the caller passes an initiation-class message and owns
    /// the selection state (the reference `SpecialHandshakeHandler`
    /// lives on the device; the session layer owns it per peer — the
    /// single-peer session shape makes the two equivalent).
    pub fn obfuscate_initiation_batch(
        &self,
        plain: &[u8],
        window: usize,
        special_junk: bool,
    ) -> Result<Vec<Vec<u8>>, WireGuardConfigError> {
        let (typ, wire) = self.wire_message(plain, window)?;
        debug_assert_eq!(typ, TYPE_INITIATION, "initiation entry contract");
        let mut batch = Vec::new();
        if special_junk {
            batch.extend(self.chain_packets()?);
        } else {
            batch.extend(self.controlled_chain_packets()?);
        }
        batch.extend(self.junk_packets());
        batch.push(wire);
        Ok(batch)
    }

    /// The wire construction shared by every TX entry: type detection →
    /// S prefix → H substitution → HPK cipher → random trailer. Returns
    /// the message type and the finished wire packet (junk batches are
    /// the callers' composition, reference send.go:126-181).
    fn wire_message(
        &self,
        plain: &[u8],
        window: usize,
    ) -> Result<(u32, Vec<u8>), WireGuardConfigError> {
        if plain.len() < 4 {
            return Err(WireGuardConfigError::BadWirePacket { len: plain.len() });
        }
        let typ = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);
        let class = self
            .classes()
            .into_iter()
            .find(|c| c.typ == typ)
            .ok_or(WireGuardConfigError::BadWirePacket { len: plain.len() })?;

        // S prefix FIRST: it is the HPK nonce source on the wire
        // (nonce = packet[0..12], reference send.go:167).
        let mut prefix = vec![0u8; class.prefix];
        OsRng.fill_bytes(&mut prefix);

        let mut msg = plain.to_vec();

        // H substitution BEFORE HPK: the wire must carry the picked H
        // value in the type field — plain when HPK is off, `H ^ ks[0..4]`
        // when HPK encrypts below (reference: type written with
        // `headers.X.PickOne()`, send.go:618 transport / 158-165
        // handshake, then whole-header/whole-message XOR).
        let h_range = match typ {
            TYPE_INITIATION => self.params.h1,
            TYPE_RESPONSE => self.params.h2,
            TYPE_COOKIE_REPLY => self.params.h3,
            _ => self.params.h4,
        };
        msg[..4].copy_from_slice(&h_range.pick_one().to_le_bytes());

        if self.hpk.is_some() {
            // Nonce = first 12 wire bytes. With prefix >= 12 (parse-time
            // invariant when HPK is set) that is exactly the prefix;
            // shorter prefixes fall back to the message head.
            let mut nonce = [0u8; 12];
            let head = class.prefix.min(12);
            nonce[..head].copy_from_slice(&prefix[..head]);
            if class.prefix < 12 && msg.len() >= 12 {
                nonce[class.prefix..12].copy_from_slice(&msg[class.prefix..12]);
            }

            // Verified reference alignment (module docs): whole
            // handshake message (type included) or transport header-only
            // XOR with the keystream from byte 0; RX continues the body
            // at ks[4..] after the 4-byte typeHash.
            match typ {
                TYPE_TRANSPORT => {
                    // Header bytes 0..16 ^ ks[0..16] (send.go:650-658),
                    // AEAD content untouched.
                    let hlen = msg.len().min(SIZE_TRANSPORT_HEADER);
                    let mut ks = vec![0u8; hlen];
                    self.keystream(&nonce, &mut ks);
                    xor_span(&mut msg[..hlen], &ks);
                }
                _ => {
                    // Handshake: one pass, msg[j] ^ ks[j] (send.go:167-173);
                    // type bytes automatically ride ks[0..4], matching RX
                    // typeHash recovery.
                    let mut ks_full = vec![0u8; msg.len()];
                    self.keystream(&nonce, &mut ks_full);
                    xor_span(&mut msg, &ks_full);
                }
            }
        }

        let mut wire = Vec::with_capacity(class.prefix + msg.len());
        wire.extend_from_slice(&prefix);
        wire.extend_from_slice(&msg);

        // RandomTrailers (reference send.go:152-176 + peer.randomTrailer
        // send.go:564-574): handshake-class messages carry a random
        // trailer of `fastrandn(window - packetSize)` bytes AFTER the
        // MACed region (the reference computes MAC1/MAC2 over the message
        // before the trailer is appended, send.go:162+175-176), so RX
        // type detection by exact prefix offset stays correct and the
        // trailer is stripped before MAC validation. `window < packetSize`
        // → zero trailer (reference branch). Transport trailers live
        // INSIDE the AEAD and are drawn by the session layer
        // (`Tunn::encapsulate_with_padding`) — never after the tag.
        if self.params.random_trailers && typ != TYPE_TRANSPORT {
            let cap = window.saturating_sub(wire.len());
            if cap > 0 {
                let len = OsRng.gen_range(0..cap);
                let mut trailer = vec![0u8; len];
                OsRng.fill_bytes(&mut trailer);
                wire.extend_from_slice(&trailer);
            }
        }

        Ok((typ, wire))
    }

    /// Deobfuscate one incoming wire packet. Returns the clean message
    /// for boringtun (canonical type byte restored), or `None` when the
    /// packet matches no class — junk buffers, unknown types, size
    /// mismatches and truncations are dropped silently, exactly like the
    /// reference receive loop (receive.go:137-249). Never panics: every
    /// slice below is size-gated first.
    ///
    /// Reference ordering (DeterminePacketTypeAndPadding + receive flow):
    /// size gate → type detection (H-range `Contains`, typeHash-restored
    /// under HPK) → ONLY THEN in-place body decryption. The wire buffer
    /// stays untouched until a class wins, so a losing class can never
    /// corrupt bytes a later class still has to inspect.
    pub fn deobfuscate_in(&self, wire: &mut [u8]) -> Option<Vec<u8>> {
        if wire.len() < MIN_MESSAGE_SIZE {
            return None;
        }
        // HPK nonce: first 12 wire bytes — the MinMessageSize gate above
        // guarantees the read never underflows.
        let mut nonce = [0u8; 12];
        if self.hpk.is_some() {
            nonce.copy_from_slice(&wire[..12]);
        }
        for class in self.classes() {
            // Size gate FIRST (reference DeterminePacketTypeAndPadding):
            // handshake classes match the exact size, longer only when
            // RandomTrailers is on (the trailer is stripped below);
            // transport accepts anything >= prefix + MessageTransportSize
            // (receive.go:649-651: expectedSize = padding + 16 + TagSize
            // = padding + 32, condition `size >= expectedSize`).
            let sized = if class.typ == TYPE_TRANSPORT {
                wire.len() >= class.prefix + SIZE_TRANSPORT_HEADER + TAG_SIZE
            } else if wire.len() == class.prefix + class.size {
                true
            } else {
                self.params.random_trailers && wire.len() > class.prefix + class.size
            };
            if !sized {
                continue;
            }
            // The size gates imply wire.len() >= prefix + size >=
            // prefix + 4, so the type read never truncates (this was
            // the stage-6 panic path on truncated handshakes).
            let mut type_bytes = [
                wire[class.prefix],
                wire[class.prefix + 1],
                wire[class.prefix + 2],
                wire[class.prefix + 3],
            ];
            if self.hpk.is_some() {
                // typeHash = keystream over 4 zero bytes (receive.go:150-157);
                // recovered type = wire type ^ typeHash. The wire itself
                // is not modified here — detection must stay read-only.
                let mut type_hash = [0u8; 4];
                self.keystream(&nonce, &mut type_hash);
                for (b, h) in type_bytes.iter_mut().zip(type_hash) {
                    *b ^= h;
                }
            }
            // Range gate on BOTH paths (without HPK the typeHash is
            // zero, so the wire bytes are the detected value as-is).
            // Comparison is against the configured H RANGE (Contains),
            // not the canonical value — custom H configurations must
            // work (reference noise-types.go:133-136).
            let detected = u32::from_le_bytes(type_bytes);
            if !class.header.contains(detected) {
                continue;
            }

            // Winner: body decryption now (verified alignment, module
            // docs) — type bytes rode ks[0..4] via typeHash above, the
            // body continues at ks[4..].
            if self.hpk.is_some() {
                match class.typ {
                    TYPE_TRANSPORT => {
                        // Header bytes 4..16 ^ ks[4..16] (gate ensures
                        // prefix + 16 <= wire.len()).
                        let mut ks = vec![0u8; SIZE_TRANSPORT_HEADER];
                        self.keystream(&nonce, &mut ks);
                        xor_span(
                            &mut wire[class.prefix + 4..class.prefix + SIZE_TRANSPORT_HEADER],
                            &ks[4..],
                        );
                    }
                    _ => {
                        // Handshake body msg[4..size] ^ ks[4..size]; the
                        // gate ensures prefix + size <= wire.len(), so a
                        // RandomTrailers tail beyond the message is left
                        // untouched (and dropped with the extraction).
                        let mut ks = vec![0u8; class.size];
                        self.keystream(&nonce, &mut ks);
                        xor_span(
                            &mut wire[class.prefix + 4..class.prefix + class.size],
                            &ks[4..],
                        );
                    }
                }
            }

            // Message extraction: handshake = exact class size (trailers
            // stripped), transport = everything from the prefix on.
            let mut msg = match class.typ {
                TYPE_TRANSPORT => wire[class.prefix..].to_vec(),
                _ => wire[class.prefix..class.prefix + class.size].to_vec(),
            };
            // Canonical type restore: boringtun dispatches on the type
            // byte (noise/mod.rs Packet match), unlike the reference
            // noise layer which tolerates the H value — required
            // divergence, see module docs. For canonical H configurations
            // this is a no-op.
            msg[..4].copy_from_slice(&class.typ.to_le_bytes());
            return Some(msg);
        }
        None
    }
}

fn xor_span(dst: &mut [u8], ks: &[u8]) {
    for (d, k) in dst.iter_mut().zip(ks.iter()) {
        *d ^= *k;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> AmneziaWGParams {
        AmneziaWGParams {
            jc: 2,
            jmin: 10,
            jmax: 20,
            s1: 12,
            s2: 12,
            s3: 12,
            s4: 12,
            h1: crate::UintRange::new(1),
            h2: crate::UintRange::new(2),
            h3: crate::UintRange::new(3),
            h4: crate::UintRange::new(4),
            ..Default::default()
        }
    }

    fn hpk() -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11).wrapping_add(5);
        }
        k
    }

    fn fake_initiation() -> Vec<u8> {
        let mut m = vec![0xABu8; SIZE_INITIATION];
        m[..4].copy_from_slice(&TYPE_INITIATION.to_le_bytes());
        m
    }

    #[test]
    fn obfuscate_out_prepends_prefix_and_junk() {
        let obf = Obfuscator::new(params(), None);
        let batch = obf
            .obfuscate_out(&fake_initiation())
            .expect("must obfuscate");
        assert_eq!(batch.len(), 3); // 2 junk + initiation
        let wire = batch.last().unwrap();
        assert_eq!(wire.len(), 12 + SIZE_INITIATION);
        assert_eq!(
            &wire[12..16],
            &TYPE_INITIATION.to_le_bytes(),
            "canonical H leaves type bytes unchanged"
        );
        for j in &batch[..2] {
            // Reference size semantics: [jmin, jmax-1] (see junk_packets).
            assert!((10..20).contains(&j.len()), "junk size {}", j.len());
        }
    }

    #[test]
    fn unknown_type_rejected_fail_closed() {
        let obf = Obfuscator::new(params(), None);
        let mut m = vec![0u8; SIZE_RESPONSE];
        m[..4].copy_from_slice(&999u32.to_le_bytes());
        let err = obf.obfuscate_out(&m).expect_err("unknown type must fail");
        assert!(matches!(err, WireGuardConfigError::BadWirePacket { .. }));
    }

    #[test]
    fn hpk_roundtrip() {
        // Single verified alignment (module docs): TX/RX must roundtrip
        // exactly through the HPK path.
        let obf = Obfuscator::new(params(), Some(hpk()));
        let orig = fake_initiation();
        let batch = obf.obfuscate_out(&orig).expect("obfuscate");
        let wire = batch.last().unwrap();
        let back = obf.deobfuscate_in(&mut wire.clone()).expect("deobfuscate");
        assert_eq!(back, orig, "HPK must roundtrip exactly");
    }

    #[test]
    fn junk_packets_dropped_by_deobfuscate() {
        let obf = Obfuscator::new(params(), Some(hpk()));
        let junk = obf.junk_packets().pop().expect("junk present");
        assert!(obf.deobfuscate_in(&mut junk.clone()).is_none());
    }

    #[test]
    fn transport_class_roundtrip() {
        let obf = Obfuscator::new(params(), Some(hpk()));
        let mut pkt = vec![0xCDu8; SIZE_TRANSPORT_HEADER + 32];
        pkt[..4].copy_from_slice(&TYPE_TRANSPORT.to_le_bytes());
        let batch = obf.obfuscate_out(&pkt).expect("obfuscate transport");
        assert_eq!(batch.len(), 1, "transport carries no junk");
        let back = obf
            .deobfuscate_in(&mut batch[0].clone())
            .expect("deobfuscate");
        assert_eq!(back, pkt);
    }

    #[test]
    fn random_trailers_initiation_roundtrip() {
        // RandomTrailers parity (reference send.go:152-176): the handshake
        // class carries a random trailer AFTER the MACed region; RX type
        // detection uses the exact prefix offset, so the trailer must be
        // transparent to deobfuscate_in and the roundtrip exact.
        let mut p = params();
        p.random_trailers = true;
        let obf = Obfuscator::new(p, Some(hpk()));
        let orig = fake_initiation();
        let batch = obf.obfuscate_out(&orig).expect("obfuscate");
        let wire = batch.last().unwrap();
        let base = 12 + SIZE_INITIATION;
        assert!(
            wire.len() >= base && wire.len() <= DEFAULT_UDP_WINDOW,
            "wire len {} outside [{base}, {DEFAULT_UDP_WINDOW}]",
            wire.len()
        );
        let back = obf.deobfuscate_in(&mut wire.clone()).expect("deobfuscate");
        assert_eq!(back, orig, "trailer must not disturb the roundtrip");
    }

    #[test]
    fn random_trailers_disabled_keeps_exact_size() {
        let obf = Obfuscator::new(params(), Some(hpk()));
        let orig = fake_initiation();
        let batch = obf.obfuscate_out(&orig).expect("obfuscate");
        assert_eq!(batch.last().unwrap().len(), 12 + SIZE_INITIATION);
    }

    #[test]
    fn chain_packets_literal_and_random() {
        // Owner prod shape: I1 = <r 2><b 0x8580...> (23.12).
        let lines: Vec<String> = vec![
            "I1 = <r 2><b 0xdeadbeef>".to_string(),
            "S1 = 12".to_string(),
        ];
        let p = crate::parse_amneziawg_params(&lines).expect("parse");
        let obf = Obfuscator::new(p, None);
        let packs = obf.chain_packets().expect("chains emit");
        assert_eq!(packs.len(), 1);
        let pkt = &packs[0];
        // 2 random + 4 literal bytes.
        assert_eq!(pkt.len(), 6);
        assert_eq!(&pkt[2..], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn chain_packets_fail_closed_on_bad_hex() {
        let lines: Vec<String> = vec!["I1 = <b 0xzz>".to_string(), "S1 = 12".to_string()];
        let p = crate::parse_amneziawg_params(&lines).expect("parse");
        let obf = Obfuscator::new(p, None);
        let err = obf.chain_packets().expect_err("bad hex must fail closed");
        assert!(matches!(err, WireGuardConfigError::BadChainHex { .. }));
    }

    #[test]
    fn chain_packets_timestamp_and_digits() {
        let lines: Vec<String> = vec!["I1 = <t><rd 5><dz 2>".to_string(), "S1 = 12".to_string()];
        let p = crate::parse_amneziawg_params(&lines).expect("parse");
        let obf = Obfuscator::new(p, None);
        let packs = obf.chain_packets().expect("chains emit");
        assert_eq!(packs.len(), 1);
        let pkt = &packs[0];
        // 4 (timestamp BE) + 5 (digits) + 2 (zero srcLen) = 11.
        assert_eq!(pkt.len(), 11);
        assert!(pkt[4..9].iter().all(|b| b.is_ascii_digit()));
        assert_eq!(&pkt[9..], &[0, 0]);
    }

    #[test]
    fn unknown_chain_tag_fail_closed() {
        let lines: Vec<String> = vec!["I1 = <x 3>".to_string(), "S1 = 12".to_string()];
        let err = crate::parse_amneziawg_params(&lines).expect_err("unknown tag rejected");
        assert!(matches!(
            err,
            WireGuardConfigError::UnsupportedObfTag { .. }
        ));
    }

    // ------------------------------------------------------------------
    // A8.5: v1.5 controlled junk (J1-J3) + itime selection surface
    // ------------------------------------------------------------------

    /// Both chain families with distinguishable literal payloads.
    fn both_chain_params() -> AmneziaWGParams {
        let lines: Vec<String> = vec![
            "I1 = <b 0xAAAAAAAA>".to_string(),
            "J1 = <b 0xBBBBBBBB>".to_string(),
            "J2 = <r 3>".to_string(),
            "Jc = 2".to_string(),
            "Jmin = 10".to_string(),
            "Jmax = 20".to_string(),
            "S1 = 12".to_string(),
            "Itime = 7".to_string(),
        ];
        crate::parse_amneziawg_params(&lines).expect("parse")
    }

    #[test]
    fn controlled_chains_share_the_grammar_and_fail_closed() {
        let p = both_chain_params();
        assert_eq!(p.controlled_chains.len(), 2, "J1 + J2 parsed");
        assert_eq!(p.controlled_chains[0].0, "J1");
        assert_eq!(p.controlled_chains[1].0, "J2");
        assert_eq!(p.itime, Some(7));
        let obf = Obfuscator::new(p, None);
        let packs = obf.controlled_chain_packets().expect("controlled emit");
        assert_eq!(packs.len(), 2, "one packet per defined chain");
        assert_eq!(&packs[0], &[0xbb, 0xbb, 0xbb, 0xbb]);
        assert_eq!(packs[1].len(), 3, "<r 3> random bytes");
        // Fail-closed on malformed hex — the I1-I5 precedent: parse
        // stores the literal, GENERATION validates it (the reference
        // validates at UAPI set; our boundary is the wire batch).
        let p_bad = crate::parse_amneziawg_params(&["J1 = <b 0xzz>".to_string()])
            .expect("parse stores the literal");
        let obf_bad = Obfuscator::new(p_bad, None);
        let err = obf_bad
            .controlled_chain_packets()
            .expect_err("bad hex must fail closed");
        assert!(matches!(err, WireGuardConfigError::BadChainHex { .. }));
        let bad_tag = crate::parse_amneziawg_params(&["J2 = <x 1>".to_string()])
            .expect_err("unknown tag must fail closed");
        assert!(matches!(
            bad_tag,
            WireGuardConfigError::UnsupportedObfTag { .. }
        ));
    }

    #[test]
    fn initiation_batch_selection_special_vs_controlled() {
        let p = both_chain_params();
        let obf = Obfuscator::new(p, None);
        let initiation = fake_initiation();
        // Reference batch order (send.go:130-150): selected chain decoys,
        // then Jc junk (jc=2), then the initiation message.
        let special = obf
            .obfuscate_initiation_batch(&initiation, DEFAULT_UDP_WINDOW, true)
            .expect("special batch");
        assert_eq!(special.len(), 4, "1 special + 2 junk + initiation");
        assert_eq!(&special[0][..4], &[0xaa, 0xaa, 0xaa, 0xaa], "I1 head");
        let controlled = obf
            .obfuscate_initiation_batch(&initiation, DEFAULT_UDP_WINDOW, false)
            .expect("controlled batch");
        assert_eq!(controlled.len(), 5, "2 controlled + 2 junk + initiation");
        assert_eq!(&controlled[0][..4], &[0xbb, 0xbb, 0xbb, 0xbb], "J1 head");
        assert_eq!(controlled[1].len(), 3, "J2 <r 3>");
        // Jc junk sizes follow the reference semantics in both batches.
        for junk in special[1..3].iter().chain(&controlled[2..4]) {
            assert!((10..20).contains(&junk.len()), "junk size {}", junk.len());
        }
    }

    #[test]
    fn initiation_batch_without_chains_is_junk_only() {
        // The reference default shapes: no chains defined →
        // GenerateSpecialJunk/GenerateControlledJunk both nil → only the
        // Jc junk rides the initiation (send.go:145-150).
        let p = AmneziaWGParams {
            jc: 1,
            jmin: 8,
            jmax: 8,
            ..Default::default()
        };
        let obf = Obfuscator::new(p, None);
        for special in [true, false] {
            let batch = obf
                .obfuscate_initiation_batch(&fake_initiation(), DEFAULT_UDP_WINDOW, special)
                .expect("batch");
            assert_eq!(batch.len(), 2, "1 junk + initiation");
            assert_eq!(batch[0].len(), 8);
        }
    }

    #[test]
    fn no_hpk_plain_roundtrip() {
        let obf = Obfuscator::new(params(), None);
        let orig = fake_initiation();
        let batch = obf.obfuscate_out(&orig).expect("obfuscate");
        let wire = batch.last().unwrap();
        let back = obf.deobfuscate_in(&mut wire.clone()).expect("deobfuscate");
        assert_eq!(&back[4..], &orig[4..]);
        assert_eq!(&back[..4], &TYPE_INITIATION.to_le_bytes());
    }

    /// A8.1 defect-1 regression: a truncated handshake packet (type bytes
    /// present, message shorter than the class size) must drop silently —
    /// the old code panicked on the `[prefix..prefix+size]` slice.
    #[test]
    fn truncated_handshake_dropped_no_panic() {
        // 12 (S1) + 4 type + 34 filler = 50 bytes: passed the old
        // `prefix + 4` gate but falls far short of the 148-byte class.
        let mut wire = vec![0xEEu8; 12 + 4 + 34];
        wire[12..16].copy_from_slice(&TYPE_INITIATION.to_le_bytes());
        let plain = Obfuscator::new(params(), None);
        assert!(plain.deobfuscate_in(&mut wire.clone()).is_none());
        // HPK path: the size gate rejects before any keystream work.
        let hpked = Obfuscator::new(params(), Some(hpk()));
        assert!(hpked.deobfuscate_in(&mut wire).is_none());
    }

    /// RandomTrailers off: a handshake-class packet LONGER than the exact
    /// size must drop (reference: `size == expected || randomTrailers &&
    /// size > expected`). With trailers on the same packet is accepted
    /// and the trailer stripped.
    #[test]
    fn oversized_handshake_trailer_semantics() {
        let mut wire = vec![0u8; 12 + SIZE_INITIATION + 8];
        wire[12..16].copy_from_slice(&TYPE_INITIATION.to_le_bytes());
        let obf = Obfuscator::new(params(), None);
        assert!(obf.deobfuscate_in(&mut wire.clone()).is_none());

        let mut p = params();
        p.random_trailers = true;
        let obf = Obfuscator::new(p, None);
        let back = obf.deobfuscate_in(&mut wire).expect("trailer-tolerant RX");
        assert_eq!(back.len(), SIZE_INITIATION, "trailer must be stripped");
        assert_eq!(&back[..4], &TYPE_INITIATION.to_le_bytes());
    }

    /// A8.1 defect-2 regression: non-HPK RX must type-check. The old code
    /// checked the type only inside the HPK branch, so any sufficiently
    /// long packet was classified into the first class.
    #[test]
    fn non_hpk_unknown_type_dropped() {
        let obf = Obfuscator::new(params(), None);
        // 200 bytes with type 7 at the S1 offset: the old code would
        // have handed the first 148 bytes to boringtun as a bogus
        // initiation.
        let mut wire = vec![0u8; 200];
        wire[12..16].copy_from_slice(&7u32.to_le_bytes());
        assert!(obf.deobfuscate_in(&mut wire.clone()).is_none());
        // Short variant: the old code panicked on the class slice.
        let mut wire = vec![0u8; 60];
        wire[12..16].copy_from_slice(&7u32.to_le_bytes());
        assert!(obf.deobfuscate_in(&mut wire).is_none());
    }

    /// MinMessageSize=32 gate (reference constants.go + receive.go:137-139):
    /// anything shorter drops unconditionally.
    #[test]
    fn below_min_message_size_dropped() {
        let obf = Obfuscator::new(params(), None);
        let mut wire = vec![0u8; MIN_MESSAGE_SIZE - 1];
        wire[..4].copy_from_slice(&TYPE_INITIATION.to_le_bytes());
        assert!(obf.deobfuscate_in(&mut wire).is_none());
    }

    /// A8.2 correction regression: transport-shaped wire packets of
    /// 28..=31 bytes must drop at the obfuscation gate. The old lax gate
    /// (`prefix + 16`) accepted them and handed a sub-32-byte "transport"
    /// to boringtun (which rejected it later anyway — reference
    /// MessageTransportSize = 16 + poly1305.TagSize = 32).
    #[test]
    fn short_transport_shapes_dropped() {
        let obf = Obfuscator::new(params(), None);
        for len in 28..32 {
            let mut wire = vec![0u8; len];
            // S4 = 12 in `params()`: type bytes at offset 12.
            if len > 12 {
                wire[12..16].copy_from_slice(&TYPE_TRANSPORT.to_le_bytes());
            }
            assert!(
                obf.deobfuscate_in(&mut wire).is_none(),
                "{len}-byte transport shape must drop (MinMessageSize/MessageTransportSize = 32)"
            );
        }
        // Exactly 32 bytes (S4=0 form) with the transport type passes the
        // size gate (empty-content keepalive shape: 16 header + 16 tag).
        let mut wire = vec![0u8; SIZE_TRANSPORT_HEADER + TAG_SIZE];
        wire[..4].copy_from_slice(&TYPE_TRANSPORT.to_le_bytes());
        let p0 = AmneziaWGParams { s4: 0, ..params() };
        let obf0 = Obfuscator::new(p0, None);
        assert!(obf0.deobfuscate_in(&mut wire).is_some());
    }

    /// A8.2 window parameter: handshake trailers are capped by the
    /// caller-supplied window (reference peer.randomTrailer, send.go:564-574),
    /// not by the fixed default.
    #[test]
    fn trailer_window_parameter() {
        let mut p = params();
        p.random_trailers = true;
        let obf = Obfuscator::new(p, None);
        let orig = fake_initiation();
        // Window == packet size (12 + 148): zero trailer (fastrandn(0)).
        let batch = obf
            .obfuscate_out_with_window(&orig, 12 + SIZE_INITIATION)
            .expect("obfuscate");
        assert_eq!(batch.last().unwrap().len(), 12 + SIZE_INITIATION);
        // Window below packet size: zero trailer (reference `> window` branch).
        let batch = obf
            .obfuscate_out_with_window(&orig, 100)
            .expect("obfuscate");
        assert_eq!(batch.last().unwrap().len(), 12 + SIZE_INITIATION);
        // Generous window: trailer fills up to (but never past) the window.
        for _ in 0..32 {
            let batch = obf
                .obfuscate_out_with_window(&orig, 1000)
                .expect("obfuscate");
            let wire = batch.last().unwrap();
            assert!(wire.len() >= 12 + SIZE_INITIATION);
            assert!(wire.len() <= 1000, "wire {} past window", wire.len());
        }
    }

    /// A8.1 defect-3 regression: RX detects against the configured H
    /// RANGE (Contains), not the canonical value — custom H configs must
    /// roundtrip, with the canonical type restored for boringtun.
    #[test]
    fn custom_h_range_roundtrip_plain() {
        let mut p = params();
        p.h1 = crate::UintRange { lo: 5, hi: 9 };
        let obf = Obfuscator::new(p, None);
        let orig = fake_initiation();
        let batch = obf.obfuscate_out(&orig).expect("obfuscate");
        let wire = batch.last().unwrap();
        // TX wrote a value inside the range (PickOne), not the canonical 1.
        let wire_typ = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        assert!(
            (5..=9).contains(&wire_typ),
            "wire type {wire_typ} outside H1 range"
        );
        let back = obf.deobfuscate_in(&mut wire.clone()).expect("deobfuscate");
        assert_eq!(
            &back[..4],
            &TYPE_INITIATION.to_le_bytes(),
            "canonical restored"
        );
        assert_eq!(&back[4..], &orig[4..]);
    }

    /// Custom H + HPK on the transport class: picked value encrypted into
    /// the type field, recovered via typeHash, range-checked, header
    /// decrypted, canonical type restored.
    #[test]
    fn custom_h_range_roundtrip_hpk_transport() {
        let mut p = params();
        p.h4 = crate::UintRange { lo: 100, hi: 110 };
        let obf = Obfuscator::new(p, Some(hpk()));
        let mut pkt = vec![0xCDu8; SIZE_TRANSPORT_HEADER + 32];
        pkt[..4].copy_from_slice(&TYPE_TRANSPORT.to_le_bytes());
        let batch = obf.obfuscate_out(&pkt).expect("obfuscate transport");
        let back = obf
            .deobfuscate_in(&mut batch[0].clone())
            .expect("deobfuscate");
        assert_eq!(back, pkt);
    }

    /// Junk size semantics mirror the reference exactly: `[jmin, jmax-1]`
    /// when `jmax > jmin`, exactly `jmin` when equal.
    #[test]
    fn junk_size_reference_semantics() {
        let mut p = params();
        p.jmin = 5;
        p.jmax = 6;
        let obf = Obfuscator::new(p, None);
        for j in obf.junk_packets() {
            assert_eq!(j.len(), 5, "jmax == jmin+1 must give exactly jmin");
        }
        let mut p = params();
        p.jmin = 5;
        p.jmax = 8;
        let obf = Obfuscator::new(p, None);
        let mut seen_max = 0usize;
        for _ in 0..100 {
            for j in obf.junk_packets() {
                assert!((5..8).contains(&j.len()), "size {} outside [5, 7]", j.len());
                seen_max = seen_max.max(j.len());
            }
        }
        // 200 draws from {5,6,7}: P(all == 5) = 3^-200 — a safe bound.
        assert!(seen_max > 5, "distribution must reach above jmin");
    }
}
