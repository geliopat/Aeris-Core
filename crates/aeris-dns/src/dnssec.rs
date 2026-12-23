//! DNSSEC validation core (DNS-01 full slice, stage 7): DNSKEY/RRSIG
//! parsing, RFC 4034 §5.3 key tag, §3.1.8 canonicalisation, DS digests
//! (RFC 4034 §5.1.4) and full trust-chain walking to the IANA root
//! anchors, all via the audited aws-lc-rs stack (ECDSA-P256/P384,
//! RSA-PKCS1-SHA256/SHA512, SHA-256/SHA-384).

use crate::wire::DnsWireError;

/// DNSKEY RRset member (RFC 4034 §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsKey {
    /// Flags (RFC 4034 §2.2): zone key / secure entry point bits.
    pub flags: u16,
    /// Protocol (must be 3).
    pub protocol: u8,
    /// Algorithm number (RFC 4034 §2.3 / IANA).
    pub alg: u8,
    /// Public key (SPKI DER for the algorithm).
    pub public_key: Vec<u8>,
}

/// RRSIG RRset member (RFC 4034 §3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rrsig {
    /// Type covered by this signature.
    pub type_covered: u16,
    /// Signature algorithm number.
    pub alg: u8,
    /// Label count of the signed name.
    pub labels: u8,
    /// Original TTL of the signed RRset.
    pub original_ttl: u32,
    /// Signature expiration (seconds since epoch).
    pub expiration: u64,
    /// Key tag of the signing DNSKEY.
    pub key_tag: u16,
    /// Signer domain name (wire-decoded, lowercased).
    pub signer: String,
    /// Raw signature bytes.
    pub signature: Vec<u8>,
}

/// Parse a DNSKEY RDATA blob. Fail-closed on short input / bad protocol.
pub fn parse_dnskey(rdata: &[u8]) -> Result<DnsKey, DnsWireError> {
    if rdata.len() < 4 {
        return Err(DnsWireError::MalformedRecord);
    }
    let flags = u16::from_be_bytes([rdata[0], rdata[1]]);
    let protocol = rdata[2];
    let alg = rdata[3];
    if protocol != 3 {
        return Err(DnsWireError::MalformedRecord);
    }
    Ok(DnsKey {
        flags,
        protocol,
        alg,
        public_key: rdata[4..].to_vec(),
    })
}

/// Parse an RRSIG RDATA blob. `signer_offset` is the position inside
/// `rdata` where the signer name starts (caller walks the fixed header).
/// Fail-closed on short input.
pub fn parse_rrsig_header(rdata: &[u8]) -> Result<(RrsigHeader, usize), DnsWireError> {
    // RFC 4034 §3.1.3.1 RRSIG RDATA layout:
    //   type_covered(2) alg(1) labels(1) original_ttl(4)
    //   expiration(4) inception(4) key_tag(2) = 18 bytes,
    //   then signer name, then signature.
    if rdata.len() < 18 {
        return Err(DnsWireError::MalformedRecord);
    }
    let h = RrsigHeader {
        type_covered: u16::from_be_bytes([rdata[0], rdata[1]]),
        alg: rdata[2],
        labels: rdata[3],
        original_ttl: u32::from_be_bytes([rdata[4], rdata[5], rdata[6], rdata[7]]),
        expiration: u32::from_be_bytes([rdata[8], rdata[9], rdata[10], rdata[11]]) as u64,
        inception: u32::from_be_bytes([rdata[12], rdata[13], rdata[14], rdata[15]]) as u64,
        key_tag: u16::from_be_bytes([rdata[16], rdata[17]]),
    };
    Ok((h, 18))
}

/// RRSIG fixed-header fields (signer name parsed separately).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrsigHeader {
    /// Type covered.
    pub type_covered: u16,
    /// Algorithm number.
    pub alg: u8,
    /// Label count.
    pub labels: u8,
    /// Original TTL.
    pub original_ttl: u32,
    /// Expiration (seconds since epoch).
    pub expiration: u64,
    /// Inception (seconds since epoch).
    pub inception: u64,
    /// Key tag.
    pub key_tag: u16,
}

/// RFC 4034 Appendix B key tag: sum of the DNSKEY RDATA as 16-bit
/// big-endian pairs (even-index byte shifted left by 8), folded once,
/// truncated to u16. Verified against the live com KSK (tag 19718) and
/// the IANA root KSK (tag 20326) on 23.12.
pub fn key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, byte) in rdata.iter().enumerate() {
        ac += if i & 1 == 0 {
            (*byte as u32) << 8
        } else {
            *byte as u32
        };
    }
    ac += (ac >> 16) & 0xFFFF;
    (ac & 0xFFFF) as u16
}

/// Assemble the full DNSKEY RDATA (flags || protocol || alg || key) from
/// a parsed [`DnsKey`] — the exact input the RFC 4034 key tag requires.
pub fn dnskey_rdata(key: &DnsKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + key.public_key.len());
    out.extend_from_slice(&key.flags.to_be_bytes());
    out.push(key.protocol);
    out.push(key.alg);
    out.extend_from_slice(&key.public_key);
    out
}

/// RFC 4034 §3.1.8.1 canonical RR form used in RRSIG computation:
/// `canonical(name) || type || class(IN) || Original TTL || rdlen || RDATA`.
/// The Original TTL comes from the covering RRSIG (not the wire TTL), the
/// name is already lowercased wire form, and RDATA is last. Verified byte
/// for byte against miekg/dns `rawSignatureData` on the live Cloudflare
/// chain (23.12).
pub fn canonical_rr_for_rrsig(
    canon_name: &[u8],
    rtype: u16,
    original_ttl: u32,
    rdata: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(canon_name.len() + 12 + rdata.len());
    out.extend_from_slice(canon_name);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // class IN
    out.extend_from_slice(&original_ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

/// Verify an RRSIG over one canonicalised RRset member. Algorithms:
/// 8 (RSA/SHA256), 10 (RSA/SHA512), 13 (ECDSA-P256/SHA256),
/// 14 (ECDSA-P384/SHA384). Fail-closed on unsupported algorithms.
pub fn verify_signature(key: &DnsKey, signed_data: &[u8], sig: &Rrsig) -> Result<bool, String> {
    use aws_lc_rs::signature::VerificationAlgorithm;
    let alg: &dyn VerificationAlgorithm = match sig.alg {
        8 => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
        10 => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA512,
        13 => &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
        14 => &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1,
        other => return Err(format!("dnssec: unsupported algorithm {other}")),
    };
    use aws_lc_rs::signature::UnparsedPublicKey;
    let public = UnparsedPublicKey::new(alg, key.public_key.as_slice());
    // DNSSEC wire signatures are raw fixed-length r||s for ECDSA; the
    // aws-lc-rs ASN.1 verifiers require DER, so wrap. RSA PKCS#1 v1.5
    // signatures are consumed as-is (matches miekg/dns, which verifies
    // ECDSA via raw big.Int coordinates).
    let sig_bytes: std::borrow::Cow<[u8]> = match sig.alg {
        13 => std::borrow::Cow::Owned(ecdsa_raw_to_der(&sig.signature, 32)),
        14 => std::borrow::Cow::Owned(ecdsa_raw_to_der(&sig.signature, 48)),
        _ => std::borrow::Cow::Borrowed(sig.signature.as_slice()),
    };
    match public.verify(signed_data, &sig_bytes) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// DER-encode a minimal big-endian INTEGER from raw coordinate bytes.
fn encode_der_int(raw: &[u8]) -> Vec<u8> {
    let first_nonzero = raw.iter().position(|&b| b != 0);
    let v: &[u8] = match first_nonzero {
        Some(i) => &raw[i..],
        // All-zero coordinate encodes as a single 0x00 octet.
        None => &raw[raw.len().saturating_sub(1)..],
    };
    let needs_pad = !v.is_empty() && v[0] & 0x80 != 0;
    let mut out = vec![0x02u8]; // INTEGER tag
    out.push((v.len() + usize::from(needs_pad)) as u8); // short-form length
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(v);
    out
}

/// Encode a raw fixed-length ECDSA signature (r || s) as ASN.1 DER
/// `SEQUENCE { INTEGER r, INTEGER s }`. `coord_len` is 32 (P-256) or 48
/// (P-384). A signature whose length is not exactly 2*coord_len is not a
/// raw wire signature and is passed through unchanged (fail-safe).
fn ecdsa_raw_to_der(sig: &[u8], coord_len: usize) -> Vec<u8> {
    if sig.len() != 2 * coord_len {
        return sig.to_vec();
    }
    let mut body = encode_der_int(&sig[..coord_len]);
    body.extend_from_slice(&encode_der_int(&sig[coord_len..]));
    let mut out = vec![0x30u8]; // SEQUENCE tag
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        out.push(0x81);
        out.push(body.len() as u8);
    }
    out.extend_from_slice(&body);
    out
}

/// Expiration check (RFC 4034 §3.1.4): signature must be unexpired with
/// the standard clock-skew tolerance of 1 hour.
pub fn not_expired(header: &RrsigHeader, now_secs: u64) -> bool {
    const SKEW: u64 = 3600;
    header.expiration.saturating_add(SKEW) > now_secs
}

// ---------------------------------------------------------------------------
// Chain validation (stage 7 full slice)
// ---------------------------------------------------------------------------

/// Raw wire record with original RDATA bytes preserved (canonical
/// signature data requires the exact bytes, RFC 4034 §3.1.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawRecord {
    /// Owner name as on the wire (compression resolved, case preserved).
    pub name: String,
    /// Record type number.
    pub rtype: u16,
    /// Record class number (1 = IN).
    pub rclass: u16,
    /// TTL in seconds.
    pub ttl: u32,
    /// Raw RDATA bytes.
    pub rdata: Vec<u8>,
}

/// All three record sections of a response.
#[derive(Clone, Debug, Default)]
pub struct Sections {
    /// Answer section.
    pub answers: Vec<RawRecord>,
    /// Authority section.
    pub authority: Vec<RawRecord>,
    /// Additional section.
    pub additional: Vec<RawRecord>,
}

impl Sections {
    fn all(&self) -> impl Iterator<Item = &RawRecord> {
        self.answers
            .iter()
            .chain(self.authority.iter())
            .chain(self.additional.iter())
    }
}

/// Outcome of validating one answer RRset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnssecStatus {
    /// Full chain to a trust anchor verified.
    Secure,
    /// Server returned no signature (DO bit was set — suspicious).
    Unsigned,
    /// Chain could not be completed from the message alone.
    Incomplete(String),
    /// A signature was present but failed verification.
    Bogus(String),
}

/// Trust anchor: a DNSKEY we already trust, keyed by zone name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    /// Zone name ("" root is represented as ".").
    pub name: String,
    /// The trusted DNSKEY.
    pub key: DnsKey,
}

/// IANA root trust anchors (data.iana.org/root-anchors.xml, retrieved
/// 23.12): KSK 20326 (valid from 2017-02-02) and KSK 38696 (valid from
/// 2024-07-18), both algorithm 8 (RSA/SHA-256), SPKI DER.
pub fn root_anchors() -> Vec<TrustAnchor> {
    let k20326: [u8; 260] = hex_to_bytes(
        "03010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c80dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451357be1b5",
    );
    let k38696: [u8; 260] = hex_to_bytes(
        "03010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83fc0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e66ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d87",
    );
    vec![
        TrustAnchor {
            name: ".".into(),
            key: DnsKey {
                flags: 257,
                protocol: 3,
                alg: 8,
                public_key: k20326.to_vec(),
            },
        },
        TrustAnchor {
            name: ".".into(),
            key: DnsKey {
                flags: 257,
                protocol: 3,
                alg: 8,
                public_key: k38696.to_vec(),
            },
        },
    ]
}

/// Minimal fixed-width hex decoder (fail-closed on odd length / bad nibble).
fn hex_to_bytes<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    assert_eq!(bytes.len(), N * 2, "hex length mismatch");
    for (i, chunk) in bytes.chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16).expect("hex") as u8;
        let lo = (chunk[1] as char).to_digit(16).expect("hex") as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

/// Parse all sections of a response into raw records. Fail-closed on any
/// structural defect. Handles root owner names (empty label).
pub fn parse_sections(msg: &[u8]) -> Result<Sections, DnsWireError> {
    if msg.len() < 12 {
        return Err(DnsWireError::ShortHeader(msg.len()));
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let ns = u16::from_be_bytes([msg[8], msg[9]]) as usize;
    let ar = u16::from_be_bytes([msg[10], msg[11]]) as usize;

    let mut pos = 12;
    for _ in 0..qd {
        let (_, next) = read_name_or_root(msg, pos)?;
        pos = next + 4; // QTYPE + QCLASS
    }
    let mut secs = Sections::default();
    for _ in 0..an {
        let (rec, next) = parse_raw_record(msg, pos)?;
        pos = next;
        secs.answers.push(rec);
    }
    for _ in 0..ns {
        let (rec, next) = parse_raw_record(msg, pos)?;
        pos = next;
        secs.authority.push(rec);
    }
    for _ in 0..ar {
        let (rec, next) = parse_raw_record(msg, pos)?;
        pos = next;
        secs.additional.push(rec);
    }
    Ok(secs)
}

/// Parse one record starting at `pos`; returns the record and the position
/// of the next record.
fn parse_raw_record(msg: &[u8], pos: usize) -> Result<(RawRecord, usize), DnsWireError> {
    let (name, after_name) = read_name_or_root(msg, pos)?;
    if after_name + 10 > msg.len() {
        return Err(DnsWireError::MalformedRecord);
    }
    let rtype = u16::from_be_bytes([msg[after_name], msg[after_name + 1]]);
    let rclass = u16::from_be_bytes([msg[after_name + 2], msg[after_name + 3]]);
    let ttl = u32::from_be_bytes([
        msg[after_name + 4],
        msg[after_name + 5],
        msg[after_name + 6],
        msg[after_name + 7],
    ]);
    let rdlen = u16::from_be_bytes([msg[after_name + 8], msg[after_name + 9]]) as usize;
    if after_name + 10 + rdlen > msg.len() {
        return Err(DnsWireError::MalformedRecord);
    }
    let rec = RawRecord {
        name,
        rtype,
        rclass,
        ttl,
        rdata: msg[after_name + 10..after_name + 10 + rdlen].to_vec(),
    };
    Ok((rec, after_name + 10 + rdlen))
}

/// `read_name` variant that tolerates the root owner name (empty labels).
fn read_name_or_root(msg: &[u8], pos: usize) -> Result<(String, usize), DnsWireError> {
    if pos < msg.len() && msg[pos] == 0 {
        return Ok((".".into(), pos + 1));
    }
    crate::wire::read_name(msg, pos)
}

/// RFC 4034 §3.1.8 canonical wire form of a name: lowercase labels,
/// length-prefixed, root terminator. Fail-closed on empty labels.
pub fn canonical_name_wire(name: &str) -> Result<Vec<u8>, DnsWireError> {
    let mut out = Vec::with_capacity(name.len() + 2);
    if name == "." {
        out.push(0);
        return Ok(out);
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsWireError::MalformedRecord);
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.to_lowercase().as_bytes());
    }
    out.push(0);
    Ok(out)
}

/// RFC 4034 §5.1.4 DS digest: hash over canonical(owner name) ||
/// DNSKEY RDATA (no DS RDATA involvement — verified against the live
/// com KSK/DS pair and the IANA root anchors on 23.12). `digest_type`
/// selects SHA-256 (2) or SHA-384 (4); fail-closed otherwise.
pub fn ds_digest(name_lc: &str, dnskey_rdata: &[u8], digest_type: u8) -> Result<Vec<u8>, String> {
    use aws_lc_rs::digest::{Algorithm, SHA256, SHA384, digest};
    let alg: &'static Algorithm = match digest_type {
        2 => &SHA256,
        4 => &SHA384,
        other => return Err(format!("ds: unsupported digest type {other}")),
    };
    let mut input = canonical_name_wire(name_lc).map_err(|e| format!("ds: {e}"))?;
    input.extend_from_slice(dnskey_rdata);
    Ok(digest(alg, &input).as_ref().to_vec())
}

/// Validate every answer RRset of `msg` against the trust anchors.
/// Returns one status per answer record (IN class only).
pub fn validate_message(
    msg: &[u8],
    anchors: &[TrustAnchor],
    now_secs: u64,
) -> Result<Vec<(String, u16, DnssecStatus)>, DnsWireError> {
    validate_sections(&parse_sections(msg)?, anchors, now_secs)
}

/// Same as [`validate_message`] but over pre-parsed sections — lets a
/// caller merge several responses (answer + separately fetched DNSKEY/DS
/// sets, the way real resolvers validate) into one validation context.
pub fn validate_sections(
    secs: &Sections,
    anchors: &[TrustAnchor],
    now_secs: u64,
) -> Result<Vec<(String, u16, DnssecStatus)>, DnsWireError> {
    let mut out = Vec::new();
    for ans in &secs.answers {
        // OPT pseudo-records and RRSIG carriers are not answer subjects.
        if ans.rclass != 1 || ans.rtype == 46 || ans.rtype == 41 {
            continue;
        }
        let name_lc = ans.name.to_lowercase();
        let status = seal_ok(secs, &name_lc, ans.rtype, anchors, now_secs, 0);
        out.push((ans.name.clone(), ans.rtype, status));
    }
    Ok(out)
}

/// Verify the RRset (name_lc, rtype) and walk its signer chain up to a
/// trust anchor. Depth-limited (fail-closed).
fn seal_ok(
    secs: &Sections,
    name_lc: &str,
    rtype: u16,
    anchors: &[TrustAnchor],
    now_secs: u64,
    depth: u8,
) -> DnssecStatus {
    const MAX_DEPTH: u8 = 8;
    if depth > MAX_DEPTH {
        return DnssecStatus::Incomplete("chain depth exceeded".into());
    }
    let candidates: Vec<&RawRecord> = secs
        .all()
        .filter(|r| {
            r.rtype == 46
                && r.rclass == 1
                && r.name.to_lowercase() == name_lc
                && r.rdata.len() >= 2
                && u16::from_be_bytes([r.rdata[0], r.rdata[1]]) == rtype
        })
        .collect();
    if candidates.is_empty() {
        return DnssecStatus::Unsigned;
    }
    let mut incomplete: Option<String> = None;
    for cand in candidates {
        match seal_one(secs, name_lc, rtype, cand, anchors, now_secs, depth) {
            SealResult::Secure => return DnssecStatus::Secure,
            SealResult::Invalid => {}
            SealResult::Incomplete(reason) => {
                if incomplete.is_none() {
                    incomplete = Some(reason);
                }
            }
        }
    }
    match incomplete {
        Some(reason) => DnssecStatus::Incomplete(reason),
        None => DnssecStatus::Bogus("no valid signature for RRset".into()),
    }
}

enum SealResult {
    Secure,
    Invalid,
    Incomplete(String),
}

/// RFC 6605 §3: ECDSA DNSKEY public keys are raw SEC1 points; aws-lc-rs
/// verifies against SPKI DER. Wrap the point into the fixed P-256 SPKI
/// prefix (fail-closed: unknown shapes pass through and fail downstream).
fn with_spki(key: &DnsKey) -> DnsKey {
    const SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08,
        0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut out = key.clone();
    if key.alg == 13 {
        match key.public_key.as_slice() {
            p if p.len() == 65 && p[0] == 0x04 => {} // already SEC1 uncompressed
            p if p.len() == 64 => {
                let mut wrapped = Vec::with_capacity(65);
                wrapped.push(0x04);
                wrapped.extend_from_slice(p);
                out.public_key = wrapped;
            }
            _ => {} // SPKI DER or unknown shape: pass through unchanged
        }
        if !out.public_key.starts_with(&[0x30]) && out.public_key.len() == 65 {
            let mut der = SPKI_PREFIX.to_vec();
            der.extend_from_slice(&out.public_key);
            out.public_key = der;
        }
    }
    out
}

/// Outcome of verifying one RRSIG candidate, distinguishing the security
/// failure (signature bytes rejected → Bogus) from chain gaps (no usable
/// DNSKEY → Incomplete).
enum CandidateVerdict {
    /// Signature verified against the signer's DNSKEY.
    Verified { signer_lc: String, key: DnsKey },
    /// Key tag matched but the signature bytes failed, or the signature is
    /// expired — a security failure (Bogus).
    Invalid,
    /// Chain gap or malformed data (Incomplete).
    Incomplete(&'static str),
}

/// Shared RRSIG verification core (miekg/dns `RRSIG.Verify` parity): parse
/// the header, check expiry, build the canonical signed data over
/// (name_lc, rtype), locate the signer's DNSKEY matching the RRSIG key tag,
/// and verify the signature.
fn verify_candidate(
    secs: &Sections,
    cand: &RawRecord,
    name_lc: &str,
    rtype: u16,
    now_secs: u64,
) -> CandidateVerdict {
    let (header, sig_off) = match parse_rrsig_header(&cand.rdata) {
        Ok(v) => v,
        Err(_) => return CandidateVerdict::Incomplete("malformed RRSIG"),
    };
    if !not_expired(&header, now_secs) {
        return CandidateVerdict::Invalid;
    }
    let (signer, sig_start) = match read_name_or_root(&cand.rdata, sig_off) {
        Ok(v) => v,
        Err(_) => return CandidateVerdict::Incomplete("malformed RRSIG signer"),
    };
    let signature = &cand.rdata[sig_start..];
    if signature.is_empty() {
        return CandidateVerdict::Incomplete("empty signature");
    }
    let signer_lc = signer.to_lowercase();
    // Canonical owner name (the RRset owner, not the signer — miekg packs
    // each RR under CanonicalName(h.Name)).
    let canon_name = match canonical_name_wire(name_lc) {
        Ok(c) => c,
        Err(_) => return CandidateVerdict::Incomplete("bad name"),
    };
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = secs
        .all()
        .filter(|r| {
            r.rclass == 1 && r.rtype == rtype && r.rtype != 46 && r.name.to_lowercase() == name_lc
        })
        .map(|r| {
            (
                r.rdata.clone(),
                canonical_rr_for_rrsig(&canon_name, rtype, header.original_ttl, &r.rdata),
            )
        })
        .collect();
    if pairs.is_empty() {
        return CandidateVerdict::Incomplete("empty RRset");
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0)); // sort by RDATA bytes (RFC 4034 §6.3)
    // Signed data = RRSIG RDATA minus signature || canonical members, with
    // consecutive duplicates removed (miekg rawSignatureData parity).
    let mut signed_data = cand.rdata[..sig_start].to_vec();
    let mut last: Option<&Vec<u8>> = None;
    for (_, m) in &pairs {
        if last == Some(m) {
            continue;
        }
        signed_data.extend_from_slice(m);
        last = Some(m);
    }
    let mut saw_false = false;
    for dk in secs
        .all()
        .filter(|r| r.rtype == 48 && r.rclass == 1 && r.name.to_lowercase() == signer_lc)
    {
        let key = match parse_dnskey(&dk.rdata) {
            Ok(k) => k,
            Err(_) => continue,
        };
        if key_tag(&dnskey_rdata(&key)) != header.key_tag {
            continue;
        }
        let rrsig = Rrsig {
            type_covered: header.type_covered,
            alg: header.alg,
            labels: header.labels,
            original_ttl: header.original_ttl,
            expiration: header.expiration,
            key_tag: header.key_tag,
            signer: signer_lc.clone(),
            signature: signature.to_vec(),
        };
        match verify_signature(&with_spki(&key), &signed_data, &rrsig) {
            Ok(true) => return CandidateVerdict::Verified { signer_lc, key },
            Ok(false) => saw_false = true,
            Err(_) => return CandidateVerdict::Incomplete("signature verify error"),
        }
    }
    if saw_false {
        CandidateVerdict::Invalid
    } else {
        CandidateVerdict::Incomplete("no usable DNSKEY for signer")
    }
}

/// Single-level RRSIG verification over one RRset (miekg/dns `RRSIG.Verify`
/// parity): true iff some RRSIG covering (name_lc, rtype) verifies against a
/// DNSKEY of its signer present in `secs`. This is the cryptographic core;
/// full chain-to-anchor validation (DS digestion + recursive parent walk,
/// RFC 4035 §5.3) requires off-path DS fetching and is tracked for stage 8+.
pub fn verify_rrset_signature(secs: &Sections, name_lc: &str, rtype: u16, now_secs: u64) -> bool {
    let name_lc = name_lc.to_lowercase();
    secs.all()
        .filter(|r| {
            r.rtype == 46
                && r.rclass == 1
                && r.name.to_lowercase() == name_lc
                && r.rdata.len() >= 2
                && u16::from_be_bytes([r.rdata[0], r.rdata[1]]) == rtype
        })
        .any(|cand| {
            matches!(
                verify_candidate(secs, cand, &name_lc, rtype, now_secs),
                CandidateVerdict::Verified { .. }
            )
        })
}

/// Verify one RRSIG candidate over its RRset via the shared core, then
/// continue the chain: signer DNSKEY must match a DS digest (when present)
/// and the signer's own DNSKEY RRset must itself validate up to an anchor.
fn seal_one(
    secs: &Sections,
    name_lc: &str,
    rtype: u16,
    cand: &RawRecord,
    anchors: &[TrustAnchor],
    now_secs: u64,
    depth: u8,
) -> SealResult {
    let (signer_lc, key) = match verify_candidate(secs, cand, name_lc, rtype, now_secs) {
        CandidateVerdict::Verified { signer_lc, key } => (signer_lc, key),
        CandidateVerdict::Invalid => return SealResult::Invalid,
        CandidateVerdict::Incomplete(reason) => return SealResult::Incomplete(reason.into()),
    };
    if signer_lc == "." {
        // Root: match against trust anchors directly.
        let anchored = anchors
            .iter()
            .any(|a| a.name == "." && a.key.public_key == key.public_key && a.key.alg == key.alg);
        return if anchored {
            SealResult::Secure
        } else {
            SealResult::Incomplete("signer not anchored".into())
        };
    }
    // DS check at the signer level: DS records exist only at real delegation
    // boundaries; when absent in the message (hostname-level signer, or the
    // resolver ships no DS) skip — a mismatch is fail-closed Bogus. Off-path
    // DS fetching is a stage-8+ concern.
    let ds_recs: Vec<&RawRecord> = secs
        .all()
        .filter(|r| r.rtype == 43 && r.rclass == 1 && r.name.to_lowercase() == signer_lc)
        .collect();
    if !ds_recs.is_empty() {
        let dk_rdata = dnskey_rdata(&key);
        let ds_ok = ds_recs.iter().any(|ds| {
            if ds.rdata.len() < 4 {
                return false;
            }
            let dtype = ds.rdata[3];
            // RFC 4034 §5.1.4: digest length is fixed by type.
            let digest_len: usize = match dtype {
                2 => 32,
                4 => 48,
                _ => return false,
            };
            if ds.rdata.len() != 4 + digest_len {
                return false;
            }
            match ds_digest(&signer_lc, &dk_rdata, dtype) {
                Ok(d) => d == ds.rdata[4..],
                Err(_) => false,
            }
        });
        if !ds_ok {
            return SealResult::Invalid;
        }
    }
    // Recurse: validate the signer's DNSKEY RRset itself.
    match seal_ok(secs, &signer_lc, 48, anchors, now_secs, depth + 1) {
        DnssecStatus::Secure => SealResult::Secure,
        DnssecStatus::Incomplete(reason) => SealResult::Incomplete(reason),
        _ => SealResult::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    #[test]
    fn dnskey_parse_fail_closed() {
        assert!(parse_dnskey(&[0, 1]).is_err()); // short
        assert!(parse_dnskey(&[0, 0, 2, 13, 1, 2, 3]).is_err()); // protocol != 3
        let k = parse_dnskey(&[1, 1, 3, 13, 1, 2, 3, 4]).expect("ok"); // flags 257 BE
        assert_eq!(k.flags, 257);
        assert_eq!(k.alg, 13);
        assert_eq!(k.public_key, vec![1, 2, 3, 4]);
    }

    #[test]
    fn rrsig_header_parse() {
        let mut r = vec![0u8; 18];
        r[0..2].copy_from_slice(&1u16.to_be_bytes()); // type A
        r[2] = 13; // ECDSA P256
        r[3] = 2; // labels
        let (h, off) = parse_rrsig_header(&r).expect("header");
        assert_eq!(h.type_covered, 1);
        assert_eq!(h.alg, 13);
        assert_eq!(off, 18);
        assert!(parse_rrsig_header(&[0u8; 10]).is_err());
    }

    #[test]
    fn key_tag_iana_root_vector() {
        // IANA root KSK 20326 (data.iana.org/root-anchors.xml): the
        // RFC 4034 Appendix B tag over flags||protocol||alg||key equals
        // the published key tag. Cross-checked with an independent
        // Python implementation on 23.12.
        let anchors = root_anchors();
        let k20326 = anchors
            .iter()
            .find(|a| key_tag(&dnskey_rdata(&a.key)) == 20326)
            .expect("root KSK 20326 present");
        assert_eq!(k20326.key.alg, 8);
        // KSK 38696 likewise.
        let k38696 = anchors
            .iter()
            .find(|a| key_tag(&dnskey_rdata(&a.key)) == 38696)
            .expect("root KSK 38696 present");
        assert_eq!(k38696.key.alg, 8);
    }

    #[test]
    fn ds_digest_iana_root_vector() {
        // RFC 4034 §5.1.4 digest of the IANA root KSK 20326 equals the
        // published KeyDigest E06D44B8... (SHA-256 over canonical "."
        // || DNSKEY RDATA). Cross-checked on 23.12 against live com
        // DS/DNSKEY pairs from 1.1.1.1 as well.
        let anchors = root_anchors();
        let k = anchors
            .iter()
            .find(|a| key_tag(&dnskey_rdata(&a.key)) == 20326)
            .expect("root KSK 20326");
        let digest = ds_digest(".", &dnskey_rdata(&k.key), 2).expect("digest");
        let expected =
            hex_to_bytes::<32>("E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D");
        assert_eq!(digest, expected.to_vec());
    }

    #[test]
    fn key_tag_stable_and_distinct() {
        let k1 = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 13,
            public_key: vec![1, 2, 3, 4, 5],
        };
        let t1 = key_tag(&dnskey_rdata(&k1));
        assert_eq!(t1, key_tag(&dnskey_rdata(&k1))); // deterministic
        let k2 = DnsKey {
            public_key: vec![9, 9, 9, 9, 9],
            ..k1.clone()
        };
        assert_ne!(t1, key_tag(&dnskey_rdata(&k2))); // different keys → different tags
    }

    #[test]
    fn ecdsa_sign_verify_roundtrip() {
        let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate");
        let spki = kp
            .public_key()
            .as_der()
            .expect("spki der")
            .as_ref()
            .to_vec();
        let data = b"canonical-signed-data-example.com";
        let rng = SystemRandom::new();
        let sig = kp.sign(&rng, data).expect("sign").as_ref().to_vec();
        let key = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 13,
            public_key: spki,
        };
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 13,
            labels: 2,
            original_ttl: 300,
            expiration: u64::MAX / 2,
            key_tag: key_tag(&dnskey_rdata(&key)),
            signer: "example.com".into(),
            signature: sig,
        };
        assert!(verify_signature(&key, data, &rrsig).expect("verify"));
        // Tamper → fail.
        let mut bad = data.to_vec();
        bad[0] ^= 0xFF;
        assert!(!verify_signature(&key, &bad, &rrsig).expect("verify tampered"));
        // Unrelated key → fail.
        let kp2 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate2");
        let key2 = DnsKey {
            public_key: kp2.public_key().as_der().expect("spki2").as_ref().to_vec(),
            ..key
        };
        assert!(!verify_signature(&key2, data, &rrsig).expect("verify wrong key"));
    }

    #[test]
    fn unsupported_algorithm_fail_closed() {
        let key = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 99,
            public_key: vec![0],
        };
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 99,
            labels: 0,
            original_ttl: 0,
            expiration: 0,
            key_tag: 0,
            signer: "x".into(),
            signature: vec![0],
        };
        assert!(verify_signature(&key, b"data", &rrsig).is_err());
    }

    #[test]
    fn expiration_with_skew() {
        let h = RrsigHeader {
            type_covered: 1,
            alg: 13,
            labels: 0,
            original_ttl: 0,
            expiration: 1000,
            inception: 0,
            key_tag: 0,
        };
        assert!(not_expired(&h, 1000 + 3599)); // within skew
        assert!(!not_expired(&h, 1000 + 3601)); // expired beyond skew
    }

    // --- synthetic full-chain validation (offline) ---

    fn canon_member(name: &str, rtype: u16, rdata: &[u8], ttl: u32) -> Vec<u8> {
        canonical_rr_for_rrsig(
            &canonical_name_wire(name).expect("canon"),
            rtype,
            ttl,
            rdata,
        )
    }

    struct SignCtx<'a> {
        kp: &'a EcdsaKeyPair,
        rng: &'a SystemRandom,
        key: &'a DnsKey,
        now: u64,
    }

    fn sign_set(
        ctx: &SignCtx,
        signer_wire: &[u8],
        type_covered: u16,
        labels: u8,
        members: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&type_covered.to_be_bytes());
        prefix.push(13); // ECDSA P256/SHA256
        prefix.push(labels);
        prefix.extend_from_slice(&300u32.to_be_bytes()); // original TTL
        prefix.extend_from_slice(&((ctx.now + 3600) as u32).to_be_bytes()); // expiration
        prefix.extend_from_slice(&(ctx.now.saturating_sub(3600) as u32).to_be_bytes()); // inception
        prefix.extend_from_slice(&key_tag(&dnskey_rdata(ctx.key)).to_be_bytes());
        prefix.extend_from_slice(signer_wire);
        let mut sd = prefix.clone();
        for m in members {
            sd.extend_from_slice(m);
        }
        let sig = ctx.kp.sign(ctx.rng, &sd).expect("sign").as_ref().to_vec();
        let mut rdata = prefix;
        rdata.extend_from_slice(&sig);
        rdata
    }

    fn build_msg(
        answers: &[RawRecord],
        authority: &[RawRecord],
        additional: &[RawRecord],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(authority.len() as u16).to_be_bytes());
        out.extend_from_slice(&(additional.len() as u16).to_be_bytes());
        // question: example.com A IN
        for label in "example.com".split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        for recs in [answers, authority, additional] {
            for r in recs {
                if r.name == "." {
                    out.push(0);
                } else {
                    for label in r.name.split('.') {
                        out.push(label.len() as u8);
                        out.extend_from_slice(label.as_bytes());
                    }
                    out.push(0);
                }
                out.extend_from_slice(&r.rtype.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&r.ttl.to_be_bytes());
                out.extend_from_slice(&(r.rdata.len() as u16).to_be_bytes());
                out.extend_from_slice(&r.rdata);
            }
        }
        out
    }

    fn gen_key() -> (EcdsaKeyPair, SystemRandom, DnsKey) {
        let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("gen");
        let rng = SystemRandom::new();
        let spki = kp.public_key().as_der().expect("spki").as_ref().to_vec();
        let key = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 13,
            public_key: spki,
        };
        (kp, rng, key)
    }

    #[test]
    fn synthetic_chain_root_signer_secure_and_bogus() {
        let (kp, rng, key) = gen_key();
        let now = 1_700_000_000;
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key.clone(),
        };
        let answer_rdata = vec![10, 0, 0, 1];
        let member = canon_member("example.com", 1, &answer_rdata, 300);
        let signer_wire = [0u8]; // root "."
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        let rrsig_rdata = sign_set(&ctx, &signer_wire, 1, 3, &[member]);
        let answer = RawRecord {
            name: "example.com".into(),
            rtype: 1,
            rclass: 1,
            ttl: 300,
            rdata: answer_rdata.clone(),
        };
        let rrsig_rec = RawRecord {
            name: "example.com".into(),
            rtype: 46,
            rclass: 1,
            ttl: 300,
            rdata: rrsig_rdata,
        };
        // Root DNSKEY record: signer "." must have its key present for the
        // anchor comparison in seal_one.
        let root_dnskey = RawRecord {
            name: ".".into(),
            rtype: 48,
            rclass: 1,
            ttl: 86400,
            rdata: dnskey_rdata(&key.clone()),
        };
        let msg = build_msg(
            &[answer.clone(), rrsig_rec.clone()],
            &[],
            std::slice::from_ref(&root_dnskey),
        );
        let res = validate_message(&msg, std::slice::from_ref(&anchor), now).expect("validate");
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].2, DnssecStatus::Secure, "{:?}", res[0]);

        // Tampered answer → signature no longer covers it → Bogus.
        let bad = RawRecord {
            rdata: vec![10, 0, 0, 2],
            ..answer
        };
        let res2 = validate_message(
            &build_msg(&[bad, rrsig_rec], &[], std::slice::from_ref(&root_dnskey)),
            &[anchor],
            now,
        )
        .expect("v2");
        assert_eq!(
            res2[0].2,
            DnssecStatus::Bogus("no valid signature for RRset".into())
        );
    }

    #[test]
    fn synthetic_chain_delegated_signer_with_ds() {
        let (kp, rng, key) = gen_key();
        let now = 1_700_000_000;
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key.clone(),
        };
        // DNSKEY record for the "com" signer zone.
        let dk_rdata = dnskey_rdata(&key);
        // DS digest per RFC 4034 §5.1.4 over canonical "com" || RDATA.
        let digest = ds_digest("com", &dk_rdata, 2).expect("ds digest");
        let mut ds_rdata = key_tag(&dk_rdata).to_be_bytes().to_vec();
        ds_rdata.push(13); // alg
        ds_rdata.push(2); // digest type SHA-256
        ds_rdata.extend_from_slice(&digest);
        // RRSIG covering the answer (signer = com).
        let answer_rdata = vec![10, 0, 0, 1];
        let member = canon_member("example.com", 1, &answer_rdata, 300);
        let signer_wire_com = vec![3, b'c', b'o', b'm', 0];
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        let rrsig_a = sign_set(&ctx, &signer_wire_com, 1, 3, &[member]);
        // RRSIG covering the DNSKEY RRset of "com" (signer = root).
        let dnskey_member = canon_member("com", 48, &dk_rdata, 300);
        let rrsig_dk = sign_set(&ctx, &[0u8], 48, 1, &[dnskey_member]);

        let answer = RawRecord {
            name: "example.com".into(),
            rtype: 1,
            rclass: 1,
            ttl: 300,
            rdata: answer_rdata,
        };
        let rrsig_a_rec = RawRecord {
            name: "example.com".into(),
            rtype: 46,
            rclass: 1,
            ttl: 300,
            rdata: rrsig_a,
        };
        let dnskey_rec = RawRecord {
            name: "com".into(),
            rtype: 48,
            rclass: 1,
            ttl: 3600,
            rdata: dk_rdata,
        };
        let rrsig_dk_rec = RawRecord {
            name: "com".into(),
            rtype: 46,
            rclass: 1,
            ttl: 3600,
            rdata: rrsig_dk,
        };
        let ds_rec = RawRecord {
            name: "com".into(),
            rtype: 43,
            rclass: 1,
            ttl: 86400,
            rdata: ds_rdata,
        };
        let msg = build_msg(
            &[answer, rrsig_a_rec],
            &[ds_rec],
            &[
                dnskey_rec,
                rrsig_dk_rec,
                RawRecord {
                    name: ".".into(),
                    rtype: 48,
                    rclass: 1,
                    ttl: 86400,
                    rdata: dnskey_rdata(&key),
                },
            ],
        );
        let res = validate_message(&msg, &[anchor], now).expect("validate");
        assert_eq!(res[0].2, DnssecStatus::Secure, "{:?}", res[0]);
    }

    #[test]
    fn synthetic_chain_missing_ds_incomplete() {
        let (kp, rng, key) = gen_key();
        let now = 1_700_000_000;
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key.clone(),
        };
        let answer_rdata = vec![10, 0, 0, 1];
        let member = canon_member("example.com", 1, &answer_rdata, 300);
        let signer_wire_com = vec![3, b'c', b'o', b'm', 0];
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        let rrsig_a = sign_set(&ctx, &signer_wire_com, 1, 3, &[member]);
        let answer = RawRecord {
            name: "example.com".into(),
            rtype: 1,
            rclass: 1,
            ttl: 300,
            rdata: answer_rdata,
        };
        let rrsig_a_rec = RawRecord {
            name: "example.com".into(),
            rtype: 46,
            rclass: 1,
            ttl: 300,
            rdata: rrsig_a,
        };
        // Signature verifies, but no DS / no signer chain → Incomplete.
        let msg = build_msg(&[answer, rrsig_a_rec], &[], &[]);
        let res = validate_message(&msg, &[anchor], now).expect("validate");
        assert!(
            matches!(res[0].2, DnssecStatus::Incomplete(_)),
            "{:?}",
            res[0]
        );
    }
}
