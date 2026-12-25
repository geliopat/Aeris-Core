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
//! ## Reference divergence (verified 23.12 against source @ 1015ffbe)
//!
//! The reference handshake HPK path is internally misaligned: TX encrypts
//! `msg[0..N]` with keystream from byte 0, while RX decrypts `msg[4..N]`
//! with keystream starting at byte 0 (send.go:167-173 vs receive.go:144,
//! 227-245). The transport path is aligned (send.go:650-658 vs
//! receive.go:144,165,180). [`HpkAlign`] exposes both modes:
//! [`Symmetric`](HpkAlign::Symmetric) is the internally consistent
//! interpretation; [`ReferenceCompat`](HpkAlign::ReferenceCompat)
//! replicates the reference's exact byte alignment for interop with
//! servers running the reference as-is. Which mode the owner's stand
//! expects is decided by the interop gate, not assumed.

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

/// HPK keystream alignment for the handshake path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HpkAlign {
    /// Internally consistent: message byte i <-> keystream byte i
    /// (matches the reference transport path).
    #[default]
    Symmetric,
    /// Byte-exact replication of the reference handshake path
    /// (msg[0..4] via ks[0..4], msg[4..N] via ks[0..N-4]).
    ReferenceCompat,
}

/// Per-message-class obfuscation parameters.
#[derive(Debug, Clone, Copy)]
pub struct ClassObf {
    /// S-prefix length in bytes.
    pub prefix: usize,
    /// Canonical type value used for detection and TX substitution.
    pub typ: u32,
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
    align: HpkAlign,
}

impl Obfuscator {
    pub fn new(params: AmneziaWGParams, hpk: Option<[u8; 32]>) -> Self {
        Self {
            params,
            hpk,
            align: HpkAlign::default(),
        }
    }

    /// Select the handshake HPK alignment mode (see module docs).
    pub fn with_align(mut self, align: HpkAlign) -> Self {
        self.align = align;
        self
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
                size: SIZE_INITIATION,
            },
            ClassObf {
                prefix: p.s2 as usize,
                typ: TYPE_RESPONSE,
                size: SIZE_RESPONSE,
            },
            ClassObf {
                prefix: p.s3 as usize,
                typ: TYPE_COOKIE_REPLY,
                size: SIZE_COOKIE_REPLY,
            },
            ClassObf {
                prefix: p.s4 as usize,
                typ: TYPE_TRANSPORT,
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

    /// Generate `jc` junk buffers of random size in `[jmin, jmax]`
    /// (inclusive). Content is pure CSPRNG noise — no header, no type
    /// byte (indistinguishable by design, reference send.go:632-645).
    pub fn junk_packets(&self) -> Vec<Vec<u8>> {
        let p = &self.params;
        if p.jc == 0 {
            return Vec::new();
        }
        let span = p.jmax.saturating_sub(p.jmin) + 1;
        let mut out = Vec::with_capacity(p.jc as usize);
        for _ in 0..p.jc {
            let size = (p.jmin + OsRng.gen_range(0..span)) as usize;
            let mut buf = vec![0u8; size];
            OsRng.fill_bytes(&mut buf);
            out.push(buf);
        }
        out
    }

    /// Generate the decoy packets of the AWG 2.0 chains (I1-I5) for the
    /// initiation batch, per the reference send.go:139-147: each chain is
    /// emitted with `ObfuscatedLen(0)` / `Obfuscate(buf, nil)` — i.e. with
    /// an empty source, so length-dependent segments (`d`, `ds`, `dz`)
    /// collapse to their zero-source form. Fail-closed on malformed hex.
    pub fn chain_packets(&self) -> Result<Vec<Vec<u8>>, WireGuardConfigError> {
        let mut out = Vec::new();
        for (field, segs) in &self.params.chains {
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
                        const CHARS52: &[u8] =
                            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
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
                    ObfChainSegment::DataSize(n) => {
                        buf.extend(std::iter::repeat_n(0u8, *n as usize))
                    }
                }
            }
            if !buf.is_empty() {
                out.push(buf);
            }
        }
        Ok(out)
    }

    /// Obfuscate one outgoing wire packet produced by boringtun.
    ///
    /// Returns the wire batch to transmit. For initiations the junk
    /// buffers come first (reference batch order: junk then handshake,
    /// send.go:139-182); callers send the batch as-is.
    pub fn obfuscate_out(&self, plain: &[u8]) -> Result<Vec<Vec<u8>>, WireGuardConfigError> {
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

        // H substitution BEFORE HPK: the wire must carry
        // `H ^ ks[0..4]` in the type field (reference: type written with
        // headers.transport.PickOne(), then whole-header XOR, send.go:
        // 618+650-658). Canonical values keep RX detection exact.
        let h = match typ {
            TYPE_INITIATION => self.params.h1,
            TYPE_RESPONSE => self.params.h2,
            TYPE_COOKIE_REPLY => self.params.h3,
            _ => self.params.h4,
        };
        msg[..4].copy_from_slice(&h.to_le_bytes());

        if self.hpk.is_some() {
            // Nonce source: the class prefix carries the first wire
            // bytes. With prefix >= 12 (parse-time invariant when HPK
            // is set) that is exactly wire[0..12]. Shorter prefixes
            // cannot source the remainder from the wire — wire[prefix..12]
            // carries keystream-encrypted bytes, so any message-derived
            // copy would be circular (the TX nonce must exist before the
            // keystream it depends on). The remainder is therefore
            // zero-padded, mirrored by deobfuscate_in. (D-54 б3
            // consistency fix; direct construction only — parse rejects
            // S < 12 together with HPK.)
            let mut nonce = [0u8; 12];
            let head = class.prefix.min(12);
            nonce[..head].copy_from_slice(&prefix[..head]);

            let n = msg.len();
            match self.align {
                HpkAlign::Symmetric if typ == TYPE_TRANSPORT => {
                    // Reference-aligned transport path (send.go:650-658 /
                    // receive.go:180): header bytes 0..16 ^ ks[0..16],
                    // AEAD content untouched. Type bytes ride ks[0..4].
                    let hlen = n.min(SIZE_TRANSPORT_HEADER);
                    let mut ks = vec![0u8; hlen];
                    self.keystream(&nonce, &mut ks);
                    xor_span(&mut msg[..hlen], &ks);
                }
                HpkAlign::Symmetric => {
                    // Handshake, symmetric: one pass, msg[j] ^ ks[j]
                    // (type bytes automatically use ks[0..4], matching
                    // RX typeHash recovery).
                    let mut ks_full = vec![0u8; n];
                    self.keystream(&nonce, &mut ks_full);
                    xor_span(&mut msg, &ks_full);
                }
                HpkAlign::ReferenceCompat => {
                    // Reference handshake quirk: msg[0..4] ^ ks[0..4],
                    // msg[4..N] ^ ks[0..N-4] (receive.go:227-245 RX side;
                    // its own TX send.go:167-173 uses ks[j] — internally
                    // misaligned; this mode probes reference-verbatim
                    // servers, the interop gate decides).
                    let head4 = n.min(4);
                    let mut ksh = vec![0u8; head4];
                    self.keystream(&nonce, &mut ksh);
                    xor_span(&mut msg[..head4], &ksh);
                    if n > 4 {
                        let mut ksb = vec![0u8; n - 4];
                        self.keystream(&nonce, &mut ksb);
                        xor_span(&mut msg[4..], &ksb);
                    }
                }
            }
        }

        let mut wire = Vec::with_capacity(class.prefix + msg.len());
        wire.extend_from_slice(&prefix);
        wire.extend_from_slice(&msg);

        // RandomTrailers (reference send.go:152-176, constants.go
        // DefaultUdpWindow=500): handshake-class messages carry a random
        // trailer of `fastrandn(window - packetSize)` bytes AFTER the
        // MACed region (the reference computes MAC1/MAC2 over the message
        // before the trailer is appended, send.go:162+175-176), so RX
        // type detection by exact prefix offset stays correct and the
        // trailer is stripped before MAC validation. Transport trailers
        // live INSIDE the AEAD and are appended by the boringtun fork
        // (format_packet_data) — never after the tag.
        if self.params.random_trailers && typ != TYPE_TRANSPORT {
            let cap = DEFAULT_UDP_WINDOW.saturating_sub(wire.len());
            if cap > 0 {
                let len = OsRng.gen_range(0..cap);
                let mut trailer = vec![0u8; len];
                OsRng.fill_bytes(&mut trailer);
                wire.extend_from_slice(&trailer);
            }
        }

        let mut batch = Vec::new();
        if typ == TYPE_INITIATION {
            // Reference batch order (send.go:139-181): chain decoys first,
            // then junk, then the initiation message itself.
            batch.extend(self.chain_packets()?);
            batch.extend(self.junk_packets());
        }
        batch.push(wire);
        Ok(batch)
    }

    /// Deobfuscate one incoming wire packet. Returns the clean message
    /// for boringtun, or `None` when the packet matches no class (junk
    /// buffers, unknown types, size mismatches — dropped silently per
    /// reference receive.go:248).
    pub fn deobfuscate_in(&self, wire: &mut [u8]) -> Option<Vec<u8>> {
        for class in self.classes() {
            let need = class.prefix + 4;
            if wire.len() < need {
                continue;
            }
            let mut type_bytes = [
                wire[class.prefix],
                wire[class.prefix + 1],
                wire[class.prefix + 2],
                wire[class.prefix + 3],
            ];
            let mut typ = u32::from_le_bytes(type_bytes);

            if self.hpk.is_some() {
                if wire.len() < 12 {
                    continue;
                }
                // Nonce source mirrors obfuscate_out: the class prefix
                // carries the wire bytes; short prefixes zero-pad the
                // remainder (a message-derived copy would be circular —
                // wire[prefix..12] is keystream-encrypted). For
                // prefix >= 12 this is exactly wire[0..12] as before.
                let mut nonce = [0u8; 12];
                let head = class.prefix.min(12);
                nonce[..head].copy_from_slice(&wire[..head]);
                // typeHash = keystream over 4 zero bytes; recovered type
                // = wire type ^ typeHash (reference receive.go:150-165).
                let mut type_hash = [0u8; 4];
                self.keystream(&nonce, &mut type_hash);
                for i in 0..4 {
                    type_bytes[i] ^= type_hash[i];
                }
                typ = u32::from_le_bytes(type_bytes);
                if typ != class.typ {
                    continue;
                }

                // Body decryption under the selected alignment. Message
                // byte j (0-based within the message) sits at wire offset
                // prefix+j; type bytes j=0..4 are handled via type_hash.
                match self.align {
                    HpkAlign::Symmetric if typ == TYPE_TRANSPORT => {
                        // Header-only path mirrors TX (send.go:650-658):
                        // header bytes 4..16 ^ ks[4..16].
                        let hdr_end = (class.prefix + SIZE_TRANSPORT_HEADER).min(wire.len());
                        if hdr_end > class.prefix + 4 {
                            let len = hdr_end - class.prefix - 4;
                            let mut ks_full = vec![0u8; SIZE_TRANSPORT_HEADER];
                            self.keystream(&nonce, &mut ks_full);
                            xor_span(&mut wire[class.prefix + 4..hdr_end], &ks_full[4..4 + len]);
                        }
                    }
                    HpkAlign::Symmetric => {
                        // Handshake: msg[j] ^ ks[j] for j >= 4.
                        let body_end = (class.prefix + class.size).min(wire.len());
                        if body_end > class.prefix + 4 {
                            let len = body_end - class.prefix - 4;
                            let mut ks_full = vec![0u8; class.size];
                            self.keystream(&nonce, &mut ks_full);
                            xor_span(&mut wire[class.prefix + 4..body_end], &ks_full[4..4 + len]);
                        }
                    }
                    HpkAlign::ReferenceCompat => {
                        // msg[4..N] uses ks[0..N-4] (reference quirk).
                        let body_end = (class.prefix + class.size).min(wire.len());
                        if body_end > class.prefix + 4 {
                            let len = body_end - class.prefix - 4;
                            let mut ks = vec![0u8; len];
                            self.keystream(&nonce, &mut ks);
                            xor_span(&mut wire[class.prefix + 4..body_end], &ks);
                        }
                    }
                }
            }

            let mut msg = match typ {
                TYPE_TRANSPORT => wire[class.prefix..].to_vec(),
                _ => {
                    // Handshake classes carry a fixed size: a type match
                    // that is truncated below the class size is a size
                    // mismatch -> dropped silently (module contract,
                    // reference receive.go:248); slicing it anyway would
                    // panic on untrusted wire input (D-54 б3 fix).
                    if wire.len() < class.prefix + class.size {
                        continue;
                    }
                    wire[class.prefix..class.prefix + class.size].to_vec()
                }
            };
            // Wire type bytes carry the HPK-encrypted value; boringtun
            // expects the canonical type — restore it (lossless: RX only
            // accepted packets whose recovered type equals the canonical).
            msg[..4].copy_from_slice(&typ.to_le_bytes());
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
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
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
            assert!((10..=20).contains(&j.len()), "junk size {}", j.len());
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
    fn hpk_roundtrip_symmetric() {
        let obf = Obfuscator::new(params(), Some(hpk()));
        let orig = fake_initiation();
        let batch = obf.obfuscate_out(&orig).expect("obfuscate");
        let wire = batch.last().unwrap();
        let back = obf.deobfuscate_in(&mut wire.clone()).expect("deobfuscate");
        assert_eq!(back, orig, "symmetric HPK must roundtrip exactly");
    }

    #[test]
    fn hpk_roundtrip_reference_compat() {
        // ReferenceCompat pairs our RX alignment with a matching TX, so
        // it self-roundtrips. The REFERENCE itself is internally
        // misaligned (TX ks[j] vs RX ks[j-4]) — documented divergence;
        // probing reference-verbatim servers is the interop gate's job.
        let obf = Obfuscator::new(params(), Some(hpk())).with_align(HpkAlign::ReferenceCompat);
        let orig = fake_initiation();
        let batch = obf.obfuscate_out(&orig).expect("obfuscate");
        let wire = batch.last().unwrap();
        let back = obf.deobfuscate_in(&mut wire.clone()).expect("deobfuscate");
        assert_eq!(
            &back[..4],
            &TYPE_INITIATION.to_le_bytes(),
            "type via typeHash"
        );
        assert_eq!(&back[4..], &orig[4..], "compat body alignment roundtrips");
    }

    #[test]
    fn cross_alignment_does_not_roundtrip() {
        // Documents the reference divergence: a symmetric sender's packet
        // must NOT decrypt cleanly under reference-compat alignment. The
        // interop gate must pin the mode per server.
        let tx = Obfuscator::new(params(), Some(hpk()));
        let rx = Obfuscator::new(params(), Some(hpk())).with_align(HpkAlign::ReferenceCompat);
        let orig = fake_initiation();
        let batch = tx.obfuscate_out(&orig).expect("obfuscate");
        let wire = batch.last().unwrap();
        let back = rx
            .deobfuscate_in(&mut wire.clone())
            .expect("type detection still works");
        assert_ne!(back, orig, "cross-alignment must not reproduce plaintext");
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

    #[test]
    fn hpk_active_reports_key_presence() {
        let plain = Obfuscator::new(params(), None);
        assert!(!plain.hpk_active());
        let protected = Obfuscator::new(params(), Some(hpk()));
        assert!(protected.hpk_active());
    }

    #[test]
    fn junk_packets_zero_jc_is_empty() {
        let mut p = params();
        p.jc = 0;
        let obf = Obfuscator::new(p, None);
        assert!(obf.junk_packets().is_empty());
    }

    #[test]
    fn chain_hex_digits_uppercase_and_odd_length() {
        // Digit and uppercase arms of hex_decode (the lowercase arm is
        // covered by the deadbeef fixture above).
        let ok: Vec<String> = vec!["I1 = <b 0x0ABCDEF0>".to_string(), "S1 = 12".to_string()];
        let p = crate::parse_amneziawg_params(&ok).expect("parse");
        let obf = Obfuscator::new(p, None);
        let packs = obf.chain_packets().expect("emit");
        assert_eq!(packs[0], vec![0x0a, 0xbc, 0xde, 0xf0]);

        // Odd hex length is fail-closed (no implicit truncation).
        let odd: Vec<String> = vec!["I1 = <b 0xabc>".to_string(), "S1 = 12".to_string()];
        let p = crate::parse_amneziawg_params(&odd).expect("parse");
        let obf = Obfuscator::new(p, None);
        let err = obf
            .chain_packets()
            .expect_err("odd-length hex must fail closed");
        assert!(matches!(err, WireGuardConfigError::BadChainHex { .. }));
    }

    #[test]
    fn chain_random_chars_are_letters() {
        let lines: Vec<String> = vec!["I1 = <rc 7>".to_string(), "S1 = 12".to_string()];
        let p = crate::parse_amneziawg_params(&lines).expect("parse");
        let obf = Obfuscator::new(p, None);
        let packs = obf.chain_packets().expect("emit");
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].len(), 7);
        assert!(packs[0].iter().all(|b| b.is_ascii_alphabetic()));
    }

    #[test]
    fn chain_data_segments_collapse_and_empty_buf_skipped() {
        // Empty-source semantics (reference send.go:139-147 emits chains
        // with ObfuscatedLen(0)): `d`/`ds` contribute zero bytes; a
        // chain whose buffer stays empty is not emitted at all.
        let lines: Vec<String> = vec![
            "I1 = <d><ds>".to_string(),
            "I2 = <b 0xaa><d><ds>".to_string(),
            "S1 = 12".to_string(),
        ];
        let p = crate::parse_amneziawg_params(&lines).expect("parse");
        let obf = Obfuscator::new(p, None);
        let packs = obf.chain_packets().expect("emit");
        assert_eq!(packs.len(), 1, "empty-buffer chain must not emit");
        assert_eq!(packs[0], vec![0xaa]);
    }

    #[test]
    fn obfuscate_out_rejects_packet_below_type_field() {
        let obf = Obfuscator::new(params(), None);
        let err = obf
            .obfuscate_out(&[1, 2, 3])
            .expect_err("len < 4 must fail closed");
        assert!(matches!(
            err,
            WireGuardConfigError::BadWirePacket { len: 3 }
        ));
    }

    #[test]
    fn h_values_substitute_response_and_cookie_types() {
        // H-substitution arms for the response (h2) and cookie-reply
        // (h3) classes; initiation/transport are covered elsewhere.
        let mut p = params();
        p.h2 = 0x1122_3344;
        p.h3 = 0x5566_7788;
        let (s2, s3) = (p.s2 as usize, p.s3 as usize);
        let obf = Obfuscator::new(p, None);

        let mut resp = vec![0u8; SIZE_RESPONSE];
        resp[..4].copy_from_slice(&TYPE_RESPONSE.to_le_bytes());
        let batch = obf.obfuscate_out(&resp).expect("obfuscate response");
        let wire = batch.last().unwrap();
        assert_eq!(&wire[s2..s2 + 4], &0x1122_3344u32.to_le_bytes());

        let mut cookie = vec![0u8; SIZE_COOKIE_REPLY];
        cookie[..4].copy_from_slice(&TYPE_COOKIE_REPLY.to_le_bytes());
        let batch = obf.obfuscate_out(&cookie).expect("obfuscate cookie");
        let wire = batch.last().unwrap();
        assert_eq!(&wire[s3..s3 + 4], &0x5566_7788u32.to_le_bytes());
    }

    #[test]
    fn hpk_short_prefix_nonce_fallback_roundtrips() {
        // Parse rejects S < 12 together with HPK, but Obfuscator::new
        // accepts params directly. For short prefixes both sides must
        // zero-pad the nonce remainder (a message-derived nonce would
        // be circular: wire[prefix..12] carries encrypted bytes);
        // otherwise the two sides derive different keystreams and the
        // roundtrip breaks (D-54 б3 consistency fix).
        let mut p = params();
        p.s1 = 4;
        p.jc = 0;
        let obf = Obfuscator::new(p, Some(hpk()));
        let orig = fake_initiation(); // 148 B >= 12
        let batch = obf.obfuscate_out(&orig).expect("obfuscate");
        let wire = batch.last().unwrap().clone();
        assert_eq!(wire.len(), 4 + SIZE_INITIATION);
        let mut w = wire;
        let back = obf.deobfuscate_in(&mut w).expect("deobfuscate");
        assert_eq!(back, orig, "fallback nonce must align TX with RX");
    }

    #[test]
    fn hpk_rx_packet_below_nonce_window_dropped() {
        // Bypassing parse (tiny prefixes): the packet passes the
        // per-class size gate but stays below the 12-byte nonce window
        // -> every class drops it; result None, no panic.
        let mut p = params();
        p.s1 = 4;
        p.s2 = 4;
        p.s3 = 4;
        p.s4 = 4;
        p.jc = 0;
        let obf = Obfuscator::new(p, Some(hpk()));
        let mut wire = vec![0xEEu8; 10]; // >= prefix + 4 = 8, < 12
        assert!(obf.deobfuscate_in(&mut wire).is_none());
    }

    /// Build a wire packet that deobfuscate_in accepts by type under
    /// HPK: a fixed prefix (nonce source) followed by the canonical
    /// type bytes XORed with the ChaCha20 type hash over that prefix
    /// (exactly the TX-side transformation of the type field).
    fn hpk_typed_wire(obf: &Obfuscator, typ: u32) -> Vec<u8> {
        let prefix = [0x5au8; 12];
        let mut type_hash = [0u8; 4];
        obf.keystream(&prefix, &mut type_hash);
        let mut wire = prefix.to_vec();
        let mut type_bytes = typ.to_le_bytes();
        for (b, h) in type_bytes.iter_mut().zip(type_hash) {
            *b ^= h;
        }
        wire.extend_from_slice(&type_bytes);
        wire
    }

    #[test]
    fn hpk_transport_minimal_header_roundtrips() {
        // Boundary: a transport packet carrying exactly the type field.
        // RX type detection succeeds but hdr_end == prefix + 4, so the
        // header-XOR guard takes its else path (nothing to decrypt) and
        // the packet passes through with the canonical type restored.
        let obf = Obfuscator::new(params(), Some(hpk()));
        let mut wire = hpk_typed_wire(&obf, TYPE_TRANSPORT);
        assert_eq!(wire.len(), 16);
        let back = obf
            .deobfuscate_in(&mut wire)
            .expect("minimal transport header must pass");
        assert_eq!(back, TYPE_TRANSPORT.to_le_bytes());
    }

    #[test]
    fn hpk_truncated_handshake_dropped_symmetric() {
        // Regression (D-54 б3): type detection succeeds but the packet
        // is truncated below the fixed handshake size. Contract: silent
        // drop (reference receive.go:248) — previously this sliced out
        // of bounds and panicked on untrusted input. The RX body guard
        // takes its else path (body_end == prefix + 4).
        let obf = Obfuscator::new(params(), Some(hpk()));
        let mut wire = hpk_typed_wire(&obf, TYPE_INITIATION);
        assert_eq!(wire.len(), 16);
        assert!(
            obf.deobfuscate_in(&mut wire).is_none(),
            "truncated handshake must drop silently"
        );
    }

    #[test]
    fn hpk_reference_compat_minimal_packet_dropped() {
        // TX side: ReferenceCompat with a 4-byte message takes the
        // n <= 4 else path (head4 only). RX side: the truncated match
        // drops silently; the ReferenceCompat body guard takes its else
        // path (body_end == prefix + 4).
        let obf = Obfuscator::new(params(), Some(hpk())).with_align(HpkAlign::ReferenceCompat);
        let mut short = Vec::new();
        short.extend_from_slice(&TYPE_INITIATION.to_le_bytes());
        let batch = obf.obfuscate_out(&short).expect("tx minimal");
        let wire = batch.last().unwrap().clone();
        assert_eq!(wire.len(), 12 + 4, "head4-only obfuscation, no trailer");
        let mut w = wire;
        assert!(obf.deobfuscate_in(&mut w).is_none());
    }

    #[test]
    fn random_trailers_capped_at_udp_window() {
        // wire.len() >= DEFAULT_UDP_WINDOW leaves cap == 0: no trailer
        // is appended (the saturating_sub guard's else path).
        let mut p = params();
        p.random_trailers = true;
        p.s1 = DEFAULT_UDP_WINDOW as u32; // 500 + 148 >= 500 window
        p.jc = 0;
        let obf = Obfuscator::new(p, None);
        let batch = obf.obfuscate_out(&fake_initiation()).expect("obfuscate");
        let wire = batch.last().unwrap();
        assert_eq!(
            wire.len(),
            DEFAULT_UDP_WINDOW + SIZE_INITIATION,
            "no trailer when the window cap is exhausted"
        );
    }

    #[test]
    fn packet_shorter_than_class_prefix_dropped() {
        // D-54 б3: untrusted input below the first class window
        // (prefix + 4 type bytes) is skipped by the length guard and
        // yields no plaintext (fail-closed).
        let obf = Obfuscator::new(params(), None);
        let mut wire = [0u8; 2];
        assert!(obf.deobfuscate_in(&mut wire).is_none());
    }
}
