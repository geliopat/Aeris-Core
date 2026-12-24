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
        // DNSSEC zones in the wild sign with RSA-1024 ZSKs — the .org TLD
        // is the canonical example (RSA-1024 ZSKs sign DS records, RSA-2048
        // KSKs sign the DNSKEY RRset), and every deployed validator accepts
        // them: RFC 4034/4035 mandate no minimum key size. A 2048-bit floor
        // turned legitimately signed zones Bogus (live www.ietf.org probe,
        // 25.12). The 1024..=8192 variants keep a floor — smaller keys
        // still fail closed. aws-lc-rs names these *_FOR_LEGACY_USE_ONLY
        // for its TLS-era policy; third-party-chosen key sizes in a
        // validation context are exactly the interop case they exist for.
        8 => &aws_lc_rs::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        10 => &aws_lc_rs::signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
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
    // DER length: short form for < 128 bytes (ECDSA coordinates), long form
    // for larger contents (RSA-2048 modulus integers exceed 128 bytes).
    out.extend_from_slice(&der_len(v.len() + usize::from(needs_pad)));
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
    let rdata_start = after_name + 10;
    // CNAME RDATA carries a domain name that servers may compress with
    // pointers into the original message (live case: www.github.com's
    // target arrived as the 2-byte pointer `c0 10`, probed 25.12). The
    // parser is the only place holding the full message, so decompress
    // here and store the uncompressed wire form — pointers referencing
    // earlier offsets resolve, and an already-uncompressed name
    // re-encodes byte-identically. Case is preserved (owner-name
    // semantics); a malformed/empty target fails closed.
    let rdata = if rtype == 5 && rclass == 1 {
        let (target, _) = crate::wire::read_name(msg, rdata_start)?;
        let mut out = Vec::with_capacity(target.len() + 2);
        for label in target.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsWireError::MalformedRecord);
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    } else {
        msg[rdata_start..rdata_start + rdlen].to_vec()
    };
    let rec = RawRecord {
        name,
        rtype,
        rclass,
        ttl,
        rdata,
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
/// RSA (alg 8/10) keys arrive in the DNSSEC wire format and are converted
/// to SPKI DER by [`rsa_wire_to_spki`].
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
    } else if key.alg == 8 || key.alg == 10 {
        out.public_key = rsa_wire_to_spki(&key.public_key);
    }
    out
}

/// DER length octets: short form (< 128) or long form (0x81/0x82 + bytes).
fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

/// Wrap `content` in a DER TLV with the given tag.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// DNSSEC RSA wire format → X.509 SubjectPublicKeyInfo DER (the format the
/// aws-lc-rs RSA verifiers consume). The wire format (verified live against
/// the root zone DNSKEYs and the IANA anchors on 25.12 — every root key
/// starts `03 01 00 01`, keytag 20326 matching) is
/// `<1-octet exponent length><exponent big-endian><modulus big-endian>`.
/// Keys already starting with a SEQUENCE tag (0x30) are assumed DER and
/// pass through; malformed shapes also pass through and fail verification
/// downstream (fail-closed — a broken key can never yield Secure).
fn rsa_wire_to_spki(wire: &[u8]) -> Vec<u8> {
    if wire.first() == Some(&0x30) {
        return wire.to_vec(); // already SPKI DER
    }
    let Some(&exp_len) = wire.first() else {
        return wire.to_vec(); // empty: fail downstream
    };
    let exp_len = exp_len as usize;
    if exp_len == 0 || wire.len() < 1 + exp_len + 2 {
        return wire.to_vec(); // malformed: fail downstream
    }
    let exp = &wire[1..1 + exp_len];
    let modulus = &wire[1 + exp_len..];
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    let mut rsa_pub = encode_der_int(modulus);
    rsa_pub.extend_from_slice(&encode_der_int(exp));
    let rsa_pub = der_tlv(0x30, &rsa_pub);
    // BIT STRING carries the RSAPublicKey with one zero unused-bits octet.
    let mut bit_string = vec![0x00u8];
    bit_string.extend_from_slice(&rsa_pub);
    let bit_string = der_tlv(0x03, &bit_string);
    // AlgorithmIdentifier { OID rsaEncryption (1.2.840.113549.1.1.1), NULL }
    const RSA_ALG_ID: [u8; 15] = [
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut outer = RSA_ALG_ID.to_vec();
    outer.extend_from_slice(&bit_string);
    der_tlv(0x30, &outer)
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

// ---------------------------------------------------------------------------
// Chain-to-root validation with off-path fetching (P3-B / stage 8, D-51)
// ---------------------------------------------------------------------------

/// Off-path fetch failure. The validator maps this to
/// [`ChainVerdict::Indeterminate`] — an incomplete chain is never reported
/// as Secure (fail-closed, D-35).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnssecFetchError(pub String);

impl std::fmt::Display for DnssecFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dnssec fetch: {}", self.0)
    }
}

/// Off-path source for DNSSEC records the answer message did not carry.
/// The resolver wiring implements this over the resolving endpoint (DS /
/// DNSKEY queries with the DO bit set); unit tests use an in-memory mock.
/// Fetching is keyed by (owner name, type) and returns the full parsed
/// sections of the fetch response so RRSIG/DNSKEY/DS carriers come along.
pub trait DnssecFetcher {
    /// Fetch the RRset(s) for (`name`, `rtype`) from an off-path source.
    fn fetch(&self, name: &str, rtype: u16) -> Result<Sections, DnssecFetchError>;
}

/// Outcome of validating one answer RRset up to a trust anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainVerdict {
    /// Full chain verified to a trust anchor.
    Secure,
    /// The answering zone is an unsigned (insecure) delegation — no DS up
    /// the chain. Accepted, but not cryptographically proven. Authenticated
    /// denial (NSEC/NSEC3) and stripped-signature detection are a separate,
    /// backloged feature (D-51); positive validation is the P3-B deliverable.
    Insecure,
    /// A security failure: broken/expired signature, DS digest mismatch, or
    /// an unanchored root key. Must be rejected (fail-closed).
    Bogus(String),
    /// The chain could not be completed (off-path fetch failure, depth
    /// limit, malformed data). Treated as reject (fail-closed, D-35).
    Indeterminate(String),
}

impl ChainVerdict {
    /// True when the answer may be accepted (Secure or Insecure). Bogus and
    /// Indeterminate are rejected by the resolver wiring.
    pub fn is_acceptable(&self) -> bool {
        matches!(self, ChainVerdict::Secure | ChainVerdict::Insecure)
    }
}

/// Weakest-link combination for CNAME chains (RFC 4035 §5.3.1): a chain is
/// only as strong as its worst RRset. Ranking: Secure < Insecure <
/// Indeterminate < Bogus (both reject forms outrank acceptance forms;
/// Bogus carries the more specific security reason).
fn weakest_verdict(a: ChainVerdict, b: ChainVerdict) -> ChainVerdict {
    fn rank(v: &ChainVerdict) -> u8 {
        match v {
            ChainVerdict::Secure => 0,
            ChainVerdict::Insecure => 1,
            ChainVerdict::Indeterminate(_) => 2,
            ChainVerdict::Bogus(_) => 3,
        }
    }
    if rank(&b) > rank(&a) { b } else { a }
}

/// Maximum signer-chain depth (delegations root-ward) before failing closed.
const CHAIN_MAX_DEPTH: u8 = 8;

/// Recursive chain-to-root validator over a merged record view with an
/// off-path fetcher. The initial message sections seed the view; whenever a
/// required DS/DNSKEY RRset is missing it is fetched once (memoised by
/// (name, type)) and merged, so the walk continues up to a trust anchor.
///
/// Single-threaded by design (the DNS runtime is synchronous), so the merge
/// buffer is plain `Vec`s — no interior mutability.
pub struct ChainValidator<'a> {
    anchors: &'a [TrustAnchor],
    now: u64,
    fetcher: &'a dyn DnssecFetcher,
    /// Merged record view: the initial answer sections plus every fetched
    /// RRset, all flattened into `answers` (section identity is irrelevant —
    /// lookups filter by type/class/name).
    merged: Sections,
    /// Memoisation of already-attempted (name, type) fetches, so a missing
    /// record is fetched at most once per validation.
    attempted: std::collections::HashSet<(String, u16)>,
}

impl<'a> ChainValidator<'a> {
    /// Build a validator seeded with `initial` (the answer message), walking
    /// to `anchors` at time `now`, fetching off-path records via `fetcher`.
    pub fn new(
        initial: &'a Sections,
        anchors: &'a [TrustAnchor],
        now: u64,
        fetcher: &'a dyn DnssecFetcher,
    ) -> Self {
        Self {
            anchors,
            now,
            fetcher,
            merged: Sections {
                answers: initial.all().cloned().collect(),
                authority: Vec::new(),
                additional: Vec::new(),
            },
            attempted: std::collections::HashSet::new(),
        }
    }

    /// Validate the RRset (`name_lc`, `rtype`) up to a trust anchor.
    ///
    /// CNAME chain walk (RFC 4035 §5.3.1): when the answer carries a CNAME
    /// chain (resolvers return the complete chain in-band), every hop's
    /// CNAME RRset is validated and the terminal RRset is validated under
    /// its own owner name. The overall verdict is the WEAKEST link: a
    /// Secure chain requires every hop Secure; any Insecure hop downgrades
    /// the result to Insecure; a Bogus/Indeterminate hop decides the
    /// outcome immediately (fail closed). CNAME targets are taken from the
    /// in-band records only — no speculative off-path CNAME fetch (that
    /// would double the query count for every non-chained name); cycle and
    /// length guards fail closed.
    pub fn validate(&mut self, name_lc: &str, rtype: u16) -> ChainVerdict {
        let mut current = name_lc.to_lowercase();
        let mut overall = ChainVerdict::Secure;
        let mut seen: Vec<String> = Vec::new();
        let mut walked = false;
        loop {
            let cnames =
                self.find(|r| r.rtype == 5 && r.rclass == 1 && r.name.to_lowercase() == current);
            if cnames.is_empty() {
                break;
            }
            if seen.contains(&current) {
                return ChainVerdict::Indeterminate("CNAME cycle".into());
            }
            seen.push(current.clone());
            walked = true;
            if seen.len() > 16 {
                return ChainVerdict::Indeterminate("CNAME chain too long".into());
            }
            let hop = self.validate_rrset(&current, 5, 0);
            if matches!(hop, ChainVerdict::Bogus(_) | ChainVerdict::Indeterminate(_)) {
                // The weakest link already decides the outcome; stop walking.
                return hop;
            }
            overall = weakest_verdict(overall, hop);
            match cnames
                .iter()
                .find_map(|r| read_name_or_root(&r.rdata, 0).ok())
            {
                Some((target, _)) => current = target.to_lowercase(),
                None => return ChainVerdict::Indeterminate("malformed CNAME rdata".into()),
            }
        }
        // A direct CNAME query: the answer's CNAME RRsets were validated as
        // hops — no separate terminal RRset exists to validate.
        if rtype == 5 && walked {
            return overall;
        }
        let leaf = self.validate_rrset(&current, rtype, 0);
        weakest_verdict(overall, leaf)
    }

    /// Fetch (`name`, `rtype`) off-path once and merge the response, unless
    /// matching records are already present in the view or the key was
    /// already attempted. Repeated calls are no-ops.
    fn ensure(&mut self, name: &str, rtype: u16) -> Result<(), DnssecFetchError> {
        let name_lc = name.to_lowercase();
        let key = (name_lc.clone(), rtype);
        if self.attempted.contains(&key) {
            return Ok(());
        }
        self.attempted.insert(key);
        // Already covered in-band? Then no fetch is needed.
        let have = self
            .merged
            .all()
            .any(|r| r.rclass == 1 && r.rtype == rtype && r.name.to_lowercase() == name_lc);
        if have {
            return Ok(());
        }
        let secs = self.fetcher.fetch(name, rtype)?;
        self.merged.answers.extend(secs.all().cloned());
        Ok(())
    }

    /// Insert a trust-anchor DNSKEY into the merged view (idempotent by
    /// key material). Anchor keys are trusted out-of-band, so their TTL
    /// is never used in verification — 86400 is a conventional DNSKEY
    /// TTL placeholder.
    fn seed_anchor_dnskey(&mut self, anchor: &TrustAnchor) {
        let rdata = dnskey_rdata(&anchor.key);
        let name_lc = anchor.name.to_lowercase();
        let present = self.merged.answers.iter().any(|r| {
            r.rtype == 48 && r.rclass == 1 && r.name.to_lowercase() == name_lc && r.rdata == rdata
        });
        if !present {
            self.merged.answers.push(RawRecord {
                name: anchor.name.clone(),
                rtype: 48,
                rclass: 1,
                ttl: 86400,
                rdata,
            });
        }
    }

    /// True when `key` is one of the trust anchors of zone `zone_lc`
    /// (name, key material and algorithm all match).
    fn key_is_anchor(&self, zone_lc: &str, key: &DnsKey) -> bool {
        self.anchors.iter().any(|a| {
            a.name == zone_lc && a.key.public_key == key.public_key && a.key.alg == key.alg
        })
    }

    /// True when the DNSKEY RRset of anchor zone `zone_lc` carries an
    /// RRSIG that verifies against one of that zone's anchor keys. This
    /// is the authentication step letting non-anchor signing keys of an
    /// anchor zone inherit trust: the root zone, for example, signs DS
    /// records with a ZSK whose key tag differs from the anchor KSKs —
    /// the ZSK is trusted because it sits inside the DNSKEY RRset whose
    /// own signature verifies against the anchored KSK (RFC 4035 §5.3).
    fn dnskey_rrset_authenticated(&self, zone_lc: &str) -> bool {
        let sigs: Vec<RawRecord> = self
            .merged
            .answers
            .iter()
            .filter(|r| {
                r.rtype == 46
                    && r.rclass == 1
                    && r.name.to_lowercase() == zone_lc
                    && r.rdata.len() >= 2
                    && u16::from_be_bytes([r.rdata[0], r.rdata[1]]) == 48
            })
            .cloned()
            .collect();
        sigs.iter().any(
            |sig| match verify_candidate(&self.merged, sig, zone_lc, 48, self.now) {
                CandidateVerdict::Verified {
                    signer_lc: v_signer,
                    key,
                } => v_signer == *zone_lc && self.key_is_anchor(zone_lc, &key),
                _ => false,
            },
        )
    }

    /// Clone every merged record matching a predicate.
    fn find(&self, pred: impl Fn(&RawRecord) -> bool) -> Vec<RawRecord> {
        self.merged.all().filter(|r| pred(r)).cloned().collect()
    }

    /// RFC 4035 §5.3 positive validation of one RRset.
    fn validate_rrset(&mut self, name_lc: &str, rtype: u16, depth: u8) -> ChainVerdict {
        if depth > CHAIN_MAX_DEPTH {
            return ChainVerdict::Indeterminate("chain depth exceeded".into());
        }
        let candidates = self.find(|r| {
            r.rtype == 46
                && r.rclass == 1
                && r.name.to_lowercase() == name_lc
                && r.rdata.len() >= 2
                && u16::from_be_bytes([r.rdata[0], r.rdata[1]]) == rtype
        });
        if candidates.is_empty() {
            // No signature carried. Telling a genuinely unsigned zone from a
            // stripped signed one needs authenticated denial (NSEC), out of
            // P3-B scope — report Insecure (accepted, not proven) rather than
            // guessing Bogus.
            return ChainVerdict::Insecure;
        }
        let mut bogus: Option<String> = None;
        for cand in &candidates {
            match self.validate_candidate(cand, name_lc, rtype, depth) {
                ChainVerdict::Secure => return ChainVerdict::Secure,
                ChainVerdict::Insecure => return ChainVerdict::Insecure,
                ChainVerdict::Indeterminate(reason) => {
                    return ChainVerdict::Indeterminate(reason);
                }
                ChainVerdict::Bogus(reason) => {
                    if bogus.is_none() {
                        bogus = Some(reason);
                    }
                }
            }
        }
        bogus.map_or(ChainVerdict::Insecure, ChainVerdict::Bogus)
    }

    /// Verify one RRSIG candidate over its RRset, then anchor the signer:
    /// trust-anchor match at the signer zone, or recurse into the signer's
    /// delegation (DS digestion + parent walk).
    fn validate_candidate(
        &mut self,
        cand: &RawRecord,
        name_lc: &str,
        rtype: u16,
        depth: u8,
    ) -> ChainVerdict {
        // Parse the signer up front so its DNSKEY can be fetched off-path
        // before the shared verification core runs.
        let signer_lc = match parse_rrsig_header(&cand.rdata)
            .and_then(|(_, off)| read_name_or_root(&cand.rdata, off))
        {
            Ok((signer, _)) => signer.to_lowercase(),
            Err(_) => return ChainVerdict::Indeterminate("malformed RRSIG".into()),
        };
        let anchor_keys: Vec<&TrustAnchor> = self
            .anchors
            .iter()
            .filter(|a| a.name == signer_lc)
            .collect();
        if anchor_keys.is_empty() {
            if let Err(e) = self.ensure(&signer_lc, 48) {
                return ChainVerdict::Indeterminate(format!("DNSKEY fetch: {}", e.0));
            }
        } else {
            // Trust-anchor zone (RFC 4035 §4.1/§5.3): the anchor keys are
            // trusted out-of-band and seeded into the view; the network
            // DNSKEY RRset is fetched TOO — non-anchor signing keys (the
            // root ZSK signs DS records; key tags differ from the anchor
            // KSKs) live inside that RRset, and their trust is established
            // by authenticating the RRset's own RRSIG against the anchors
            // (Verified handling below). A fetch failure is tolerated:
            // when the signing key is an anchor key itself, no network
            // RRset is needed.
            let _ = self.ensure(&signer_lc, 48);
            for anchor in anchor_keys {
                self.seed_anchor_dnskey(anchor);
            }
        }
        // Shared cryptographic core (miekg parity): expiry, signed data,
        // DNSKEY key-tag match, signature verify.
        match verify_candidate(&self.merged, cand, name_lc, rtype, self.now) {
            CandidateVerdict::Verified { key, .. } => {
                // Trust-anchor match at the signer zone (root or delegated).
                if self.key_is_anchor(&signer_lc, &key) {
                    return ChainVerdict::Secure;
                }
                if self.anchors.iter().any(|a| a.name == signer_lc) {
                    // The signer zone is anchored, but the signing key is
                    // not the anchor key: acceptable only when the zone's
                    // DNSKEY RRset itself authenticates against an anchor
                    // key — non-anchor signing keys (e.g. the root ZSK)
                    // inherit trust from the authenticated RRset
                    // (RFC 4035 §5.3). Without that authentication this is
                    // a security failure, never a silent accept.
                    if self.dnskey_rrset_authenticated(&signer_lc) {
                        return ChainVerdict::Secure;
                    }
                    return ChainVerdict::Bogus(
                        "anchor-zone DNSKEY RRset not authenticated by anchor".into(),
                    );
                }
                if signer_lc == "." {
                    return ChainVerdict::Bogus("root DNSKEY is not a trust anchor".into());
                }
                // Signer is a delegated zone: verify its DS and walk up.
                self.validate_delegation(&signer_lc, depth + 1)
            }
            CandidateVerdict::Invalid => {
                ChainVerdict::Bogus("signature verification failed".into())
            }
            CandidateVerdict::Incomplete(reason) => ChainVerdict::Indeterminate(reason.to_owned()),
        }
    }

    /// Verify that `zone_lc` is securely delegated: a DS at its parent must
    /// digest-match one of its DNSKEYs, and the DS RRset itself must validate
    /// (signed by the parent zone), recursing up to a trust anchor.
    fn validate_delegation(&mut self, zone_lc: &str, depth: u8) -> ChainVerdict {
        if depth > CHAIN_MAX_DEPTH {
            return ChainVerdict::Indeterminate("chain depth exceeded".into());
        }
        if let Err(e) = self.ensure(zone_lc, 43) {
            return ChainVerdict::Indeterminate(format!("DS fetch: {}", e.0));
        }
        if let Err(e) = self.ensure(zone_lc, 48) {
            return ChainVerdict::Indeterminate(format!("DNSKEY fetch: {}", e.0));
        }
        let ds_recs =
            self.find(|r| r.rtype == 43 && r.rclass == 1 && r.name.to_lowercase() == zone_lc);
        if ds_recs.is_empty() {
            // No DS at the parent: an insecure (unsigned) delegation. The
            // answer is accepted but not proven — not a security failure.
            return ChainVerdict::Insecure;
        }
        let dnskeys =
            self.find(|r| r.rtype == 48 && r.rclass == 1 && r.name.to_lowercase() == zone_lc);
        let mut matched = false;
        'outer: for ds in &ds_recs {
            if ds.rdata.len() < 4 {
                continue;
            }
            let dtype = ds.rdata[3];
            // RFC 4034 §5.1.4: digest length is fixed by type.
            let digest_len: usize = match dtype {
                2 => 32,
                4 => 48,
                _ => continue,
            };
            if ds.rdata.len() != 4 + digest_len {
                continue;
            }
            for dk in &dnskeys {
                let key = match parse_dnskey(&dk.rdata) {
                    Ok(k) => k,
                    Err(_) => continue,
                };
                if let Ok(digest) = ds_digest(zone_lc, &dnskey_rdata(&key), dtype)
                    && digest == ds.rdata[4..]
                {
                    matched = true;
                    break 'outer;
                }
            }
        }
        if !matched {
            return ChainVerdict::Bogus("DS digest matches no DNSKEY".into());
        }
        // Authenticate the DS RRset itself: it is signed by the parent zone,
        // so validating (zone, DS) recurses the walk upward.
        self.validate_rrset(zone_lc, 43, depth + 1)
    }
}

/// Validate the RRset (`name`, `rtype`) of an answer message up to a trust
/// anchor, fetching missing DS/DNSKEY records off-path via `fetcher`.
/// In-band CNAME chains are walked hop by hop (RFC 4035 §5.3.1, weakest
/// link decides). This is the P3-B chain-to-root entry point used by the
/// resolver wiring; the in-band single-level helpers above remain for the
/// miekg-parity gate.
pub fn validate_chain_to_root(
    initial: &Sections,
    anchors: &[TrustAnchor],
    now_secs: u64,
    fetcher: &dyn DnssecFetcher,
    name: &str,
    rtype: u16,
) -> ChainVerdict {
    let mut validator = ChainValidator::new(initial, anchors, now_secs, fetcher);
    validator.validate(&name.to_lowercase(), rtype)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        RSA_PKCS1_SHA256, RSA_PKCS1_SHA512, RsaKeyPair,
    };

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

    /// D-54 helper: right-align a DER INTEGER body into a fixed-width
    /// big-endian coordinate (strip leading zeros, left-pad to `n`).
    fn coord_to_fixed(bytes: &[u8], n: usize) -> Vec<u8> {
        let v: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
        let mut out = vec![0u8; n];
        let take = v.len().min(n);
        if take > 0 {
            out[n - take..].copy_from_slice(&v[v.len() - take..]);
        }
        out
    }

    /// D-54 helper: extract the raw `r || s` wire coordinates from an
    /// aws-lc DER ECDSA signature (SEQUENCE { INTEGER r, INTEGER s }),
    /// each left-padded to `coord_len`. Real DNSSEC signatures on the
    /// wire are exactly this raw form.
    fn der_to_raw(der: &[u8], coord_len: usize) -> Vec<u8> {
        assert_eq!(der[0], 0x30, "DER SEQUENCE tag");
        // Short-form length only (ECDSA DER bodies are < 128 bytes).
        let mut pos = 2;
        assert_eq!(der[pos], 0x02, "INTEGER r tag");
        pos += 1;
        let rlen = der[pos] as usize;
        pos += 1;
        let r = coord_to_fixed(&der[pos..pos + rlen], coord_len);
        pos += rlen;
        assert_eq!(der[pos], 0x02, "INTEGER s tag");
        pos += 1;
        let slen = der[pos] as usize;
        pos += 1;
        let s = coord_to_fixed(&der[pos..pos + slen], coord_len);
        let mut raw = r;
        raw.extend_from_slice(&s);
        raw
    }

    /// D-54: real DNSSEC wire signatures are raw `r || s`, NOT DER. The
    /// roundtrip above signs with aws-lc (DER output) so it only exercises
    /// the passthrough arm of `ecdsa_raw_to_der`. This test feeds a genuine
    /// raw wire signature so the r||s → DER conversion arm (and the
    /// canonical re-encoding in `encode_der_int`) runs and verifies.
    #[test]
    fn ecdsa_p256_raw_wire_signature_converts_and_verifies() {
        let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("gen p256");
        let rng = SystemRandom::new();
        let data = b"raw-wire-signature.p256.example";
        let der = kp.sign(&rng, data).expect("sign").as_ref().to_vec();
        let raw = der_to_raw(&der, 32);
        assert_eq!(raw.len(), 64, "P-256 raw signature is r||s, 32+32");
        let key = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 13,
            public_key: kp.public_key().as_der().expect("spki").as_ref().to_vec(),
        };
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 13,
            labels: 2,
            original_ttl: 300,
            expiration: u64::MAX / 2,
            key_tag: 0,
            signer: "example.com".into(),
            signature: raw,
        };
        // The conversion arm must reproduce a DER the verifier accepts.
        assert!(
            verify_signature(&key, data, &rrsig).expect("verify raw p256 wire sig"),
            "raw r||s must convert to DER and verify"
        );
        // A corrupted raw coordinate must NOT verify (conversion is faithful).
        let mut bad = rrsig.clone();
        bad.signature[0] ^= 0xFF;
        assert!(!verify_signature(&key, data, &bad).expect("verify tampered raw"));
    }

    /// D-54: the P-384 arm (alg 14, 48-byte coordinates) of
    /// `verify_signature` + `ecdsa_raw_to_der`, via a raw wire signature.
    #[test]
    fn ecdsa_p384_raw_wire_signature_converts_and_verifies() {
        let kp = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).expect("gen p384");
        let rng = SystemRandom::new();
        let data = b"raw-wire-signature.p384.example";
        let der = kp.sign(&rng, data).expect("sign").as_ref().to_vec();
        let raw = der_to_raw(&der, 48);
        assert_eq!(raw.len(), 96, "P-384 raw signature is r||s, 48+48");
        let key = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 14,
            public_key: kp.public_key().as_der().expect("spki").as_ref().to_vec(),
        };
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 14,
            labels: 2,
            original_ttl: 300,
            expiration: u64::MAX / 2,
            key_tag: 0,
            signer: "example.com".into(),
            signature: raw,
        };
        assert!(
            verify_signature(&key, data, &rrsig).expect("verify raw p384 wire sig"),
            "P-384 raw r||s must convert to DER and verify"
        );
    }

    /// D-54: a signature whose length is not exactly 2*coord_len is not a
    /// raw wire signature — `ecdsa_raw_to_der` passes it through unchanged
    /// (fail-safe), and verification then simply fails on the malformed
    /// bytes rather than panicking.
    #[test]
    fn ecdsa_wrong_length_signature_passes_through() {
        let key = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 13,
            public_key: vec![0u8; 32],
        };
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 13,
            labels: 0,
            original_ttl: 0,
            expiration: u64::MAX / 2,
            key_tag: 0,
            signer: "example.com".into(),
            signature: vec![0xAA; 10], // not 64 bytes → passthrough arm
        };
        // Passthrough → the verifier rejects the malformed signature
        // (Ok(false)), never a panic, never Ok(true).
        assert!(!verify_signature(&key, b"data", &rrsig).expect("verify bad len"));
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

    /// D-54: `verify_rrset_signature` is the single-level miekg-parity
    /// core (no chain walk). It is exercised offline here against a
    /// self-signed zone; in production wiring only the live gate calls it,
    /// so without this test the whole function would be uncovered offline.
    #[test]
    fn verify_rrset_signature_single_level_offline() {
        let (kp, rng, key) = gen_key();
        let now = 1_700_000_000;
        let answer_rdata = vec![10, 0, 0, 1];
        let member = canon_member("example.com", 1, &answer_rdata, 300);
        let signer_wire = canonical_name_wire("example.com").expect("canon");
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        // Self-signed: the signer IS the zone, its DNSKEY rides in-section.
        let rrsig_rdata = sign_set(&ctx, &signer_wire, 1, 2, &[member]);
        let answer = RawRecord {
            name: "example.com".into(),
            rtype: 1,
            rclass: 1,
            ttl: 300,
            rdata: answer_rdata,
        };
        let rrsig_rec = RawRecord {
            name: "example.com".into(),
            rtype: 46,
            rclass: 1,
            ttl: 300,
            rdata: rrsig_rdata,
        };
        let dnskey_rec = RawRecord {
            name: "example.com".into(),
            rtype: 48,
            rclass: 1,
            ttl: 86400,
            rdata: dnskey_rdata(&key),
        };
        let msg = build_msg(&[answer, rrsig_rec], &[], &[dnskey_rec]);
        let secs = parse_sections(&msg).expect("parse sections");
        // Matching (name, rtype) with a verifying signer DNSKEY → true.
        assert!(
            verify_rrset_signature(&secs, "example.com", 1, now),
            "self-signed RRset must verify single-level"
        );
        // A different rtype has no covering RRSIG candidate → false.
        assert!(!verify_rrset_signature(&secs, "example.com", 28, now));
        // A different name has no candidate → false.
        assert!(!verify_rrset_signature(&secs, "other.test", 1, now));
        // Expired signature window → the candidate is Invalid → false.
        assert!(!verify_rrset_signature(
            &secs,
            "example.com",
            1,
            u64::MAX / 2
        ));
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

    // --- P3-B chain-to-root validation with off-path fetching (D-51) ---

    /// Wire form of a name (length-prefixed labels) for RRSIG signer fields.
    fn wire_name(name: &str) -> Vec<u8> {
        canonical_name_wire(name).expect("wire name")
    }

    /// In-memory [`DnssecFetcher`]: returns canned sections per (name, type),
    /// an empty set for unknown keys, or an error when `failing`.
    struct MockFetcher {
        map: std::collections::HashMap<(String, u16), Sections>,
        fail: bool,
    }

    impl MockFetcher {
        fn new() -> Self {
            Self {
                map: Default::default(),
                fail: false,
            }
        }
        fn with(mut self, name: &str, rtype: u16, secs: Sections) -> Self {
            self.map.insert((name.to_lowercase(), rtype), secs);
            self
        }
        fn failing() -> Self {
            Self {
                map: Default::default(),
                fail: true,
            }
        }
    }

    impl DnssecFetcher for MockFetcher {
        fn fetch(&self, name: &str, rtype: u16) -> Result<Sections, DnssecFetchError> {
            if self.fail {
                return Err(DnssecFetchError(format!("mock failure {name}/{rtype}")));
            }
            Ok(self
                .map
                .get(&(name.to_lowercase(), rtype))
                .cloned()
                .unwrap_or_default())
        }
    }

    /// DS RDATA (key tag || alg || digest type || digest) for a child DNSKEY.
    fn mk_ds(child: &str, dnskey_rdata: &[u8], dtype: u8) -> Vec<u8> {
        let digest = ds_digest(child, dnskey_rdata, dtype).expect("ds digest");
        let mut out = key_tag(dnskey_rdata).to_be_bytes().to_vec();
        out.push(13); // alg: ECDSA P-256
        out.push(dtype);
        out.extend_from_slice(&digest);
        out
    }

    fn rec(name: &str, rtype: u16, ttl: u32, rdata: Vec<u8>) -> RawRecord {
        RawRecord {
            name: name.into(),
            rtype,
            rclass: 1,
            ttl,
            rdata,
        }
    }

    /// Full chain to a synthetic non-root anchor: answer (www.example.com A)
    /// signed by example.com; example.com delegated by a DS at com; com is the
    /// trust anchor. DNSKEY(example.com) is in-band; DS(example.com) and
    /// DNSKEY(com) arrive off-path through the fetcher.
    #[test]
    fn chain_to_root_secure_with_offpath_fetch() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (kp_com, rng_com, key_com) = gen_key();
        let anchor = TrustAnchor {
            name: "com".into(),
            key: key_com.clone(),
        };
        // Answer RRset: www.example.com A 192.0.2.1, signed by example.com.
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_a = sign_set(&ctx_ex, &wire_name("example.com"), 1, 3, &[a_member]);
        // DS at com for example.com (digest of the example.com DNSKEY).
        let dk_ex_rdata = dnskey_rdata(&key_ex);
        let ds_rdata = mk_ds("example.com", &dk_ex_rdata, 2);
        // RRSIG over the DS RRset, signed by com.
        let ds_member = canon_member("example.com", 43, &ds_rdata, 300);
        let ctx_com = SignCtx {
            kp: &kp_com,
            rng: &rng_com,
            key: &key_com,
            now,
        };
        let rrsig_ds = sign_set(&ctx_com, &wire_name("com"), 43, 2, &[ds_member]);

        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
                rec("example.com", 48, 300, dk_ex_rdata),
            ],
            authority: Vec::new(),
            additional: Vec::new(),
        };
        let fetcher = MockFetcher::new()
            .with(
                "example.com",
                43,
                Sections {
                    answers: vec![
                        rec("example.com", 43, 300, ds_rdata),
                        rec("example.com", 46, 300, rrsig_ds),
                    ],
                    ..Default::default()
                },
            )
            .with(
                "com",
                48,
                Sections {
                    answers: vec![rec("com", 48, 3600, dnskey_rdata(&key_com))],
                    ..Default::default()
                },
            );

        let verdict =
            validate_chain_to_root(&initial, &[anchor], now, &fetcher, "www.example.com", 1);
        assert_eq!(verdict, ChainVerdict::Secure, "{verdict:?}");
    }

    /// D-54: RFC 4035 §5.3 ZSK inheritance — an answer signed by a
    /// NON-anchor key of an anchor zone is Secure when the zone's DNSKEY
    /// RRset itself authenticates against the anchor key. This is the real
    /// root-zone shape (the root ZSK signs DS/answers; the anchor is the
    /// KSK). Covers `dnskey_rrset_authenticated` and the
    /// validate_candidate "anchor zone but not the anchor key" branch.
    #[test]
    fn chain_zsk_inherits_trust_from_authenticated_dnskey_rrset() {
        let now = 1_700_000_000;
        // KSK = trust anchor of the root; ZSK signs the answer.
        let (kp_ksk, rng_ksk, key_ksk) = gen_key();
        let (kp_zsk, rng_zsk, key_zsk) = gen_key();
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key_ksk.clone(),
        };
        let root_wire = [0u8]; // signer "." (root label only)
        // Answer: www.example.com A 192.0.2.1, signer ".", signed by ZSK.
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_zsk = SignCtx {
            kp: &kp_zsk,
            rng: &rng_zsk,
            key: &key_zsk,
            now,
        };
        let rrsig_a = sign_set(&ctx_zsk, &root_wire, 1, 3, &[a_member]);
        // Root DNSKEY RRset (KSK + ZSK), signed by the KSK anchor. sign_set
        // hardcodes original_ttl=300, so members canonicalize at ttl 300 and
        // are ordered by raw RDATA (the verifier's sort key).
        let dk_ksk = dnskey_rdata(&key_ksk);
        let dk_zsk = dnskey_rdata(&key_zsk);
        // Order members by raw RDATA (the verifier's sort key, RFC 4034
        // §6.3); sign_set hardcodes original_ttl=300.
        let mut parts = [dk_ksk.clone(), dk_zsk.clone()];
        parts.sort();
        let dnskey_members: Vec<Vec<u8>> = parts
            .iter()
            .map(|rd| canon_member(".", 48, rd, 300))
            .collect();
        let ctx_ksk = SignCtx {
            kp: &kp_ksk,
            rng: &rng_ksk,
            key: &key_ksk,
            now,
        };
        let rrsig_dnskey = sign_set(&ctx_ksk, &root_wire, 48, 0, &dnskey_members);

        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
                rec(".", 48, 300, dk_ksk),
                rec(".", 48, 300, dk_zsk),
                rec(".", 46, 300, rrsig_dnskey),
            ],
            authority: Vec::new(),
            additional: Vec::new(),
        };
        // Everything is in-band; the empty fetcher is never consulted.
        let verdict = validate_chain_to_root(
            &initial,
            std::slice::from_ref(&anchor),
            now,
            &MockFetcher::new(),
            "www.example.com",
            1,
        );
        assert_eq!(
            verdict,
            ChainVerdict::Secure,
            "ZSK must inherit trust from the authenticated DNSKEY RRset: {verdict:?}"
        );
    }

    /// Compressed CNAME RDATA (pointer into the message) is decompressed
    /// at parse time — the live case www.github.com's `c0 10` target
    /// (probed 25.12). The stored RDATA is the uncompressed wire form;
    /// an already-uncompressed name re-encodes byte-identically.
    #[test]
    fn parse_sections_cname_decompresses_pointer() {
        // Question: www.example.com A (offset 12). Answer owner: pointer
        // to the question name; CNAME RDATA: pointer to the same name.
        let mut msg: Vec<u8> = vec![
            0x00, 0x55, // ID
            0x81, 0x80, // QR + RD, RA
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, 0x00, 0x00,
        ];
        msg.extend_from_slice(&[
            0x03, b'w', b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c',
            b'o', b'm', 0x00, // www.example.com
            0x00, 0x01, // QTYPE A
            0x00, 0x01, // QCLASS IN
        ]);
        msg.extend_from_slice(&[
            0xC0, 0x0C, // answer owner: pointer → offset 12
            0x00, 0x05, // TYPE CNAME
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x01, 0x2C, // TTL 300
            0x00, 0x02, // RDLEN = 2
            0xC0, 0x0C, // RDATA: pointer → www.example.com
        ]);

        let secs = parse_sections(&msg).expect("parse");
        assert_eq!(secs.answers.len(), 1);
        let r = &secs.answers[0];
        assert_eq!(r.name, "www.example.com");
        assert_eq!(r.rtype, 5);
        // Uncompressed wire form, not the raw 2-byte pointer.
        assert_eq!(r.rdata, wire_name("www.example.com"));
    }

    /// CNAME chain walk (RFC 4035 §5.3.1): www.example.com CNAME →
    /// cdn.example.net; the A record is owned by the target and signed by
    /// the target zone. Both delegations validate against the com anchor —
    /// the verdict is Secure only when EVERY hop validates.
    #[test]
    fn chain_cname_secure_walks_chain() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (kp_net, rng_net, key_net) = gen_key();
        let (kp_com, rng_com, key_com) = gen_key();
        let anchor = TrustAnchor {
            name: "com".into(),
            key: key_com.clone(),
        };
        // Hop: www.example.com CNAME cdn.example.net, signed by example.com.
        let cname_rdata = wire_name("cdn.example.net");
        let cname_member = canon_member("www.example.com", 5, &cname_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_cname = sign_set(&ctx_ex, &wire_name("example.com"), 5, 3, &[cname_member]);
        // Terminal: cdn.example.net A, signed by example.net.
        let a_rdata = vec![192, 0, 2, 7];
        let a_member = canon_member("cdn.example.net", 1, &a_rdata, 300);
        let ctx_net = SignCtx {
            kp: &kp_net,
            rng: &rng_net,
            key: &key_net,
            now,
        };
        let rrsig_a = sign_set(&ctx_net, &wire_name("example.net"), 1, 3, &[a_member]);
        // DS at com for both zones, signed by com (the anchor zone).
        let ds_ex = mk_ds("example.com", &dnskey_rdata(&key_ex), 2);
        let ds_net = mk_ds("example.net", &dnskey_rdata(&key_net), 2);
        let ctx_com = SignCtx {
            kp: &kp_com,
            rng: &rng_com,
            key: &key_com,
            now,
        };
        let rrsig_ds_ex = sign_set(
            &ctx_com,
            &wire_name("com"),
            43,
            2,
            &[canon_member("example.com", 43, &ds_ex, 300)],
        );
        let rrsig_ds_net = sign_set(
            &ctx_com,
            &wire_name("com"),
            43,
            2,
            &[canon_member("example.net", 43, &ds_net, 300)],
        );

        let initial = Sections {
            answers: vec![
                rec("www.example.com", 5, 300, cname_rdata),
                rec("www.example.com", 46, 300, rrsig_cname),
                rec("cdn.example.net", 1, 300, a_rdata),
                rec("cdn.example.net", 46, 300, rrsig_a),
                rec("example.com", 48, 300, dnskey_rdata(&key_ex)),
                rec("example.net", 48, 300, dnskey_rdata(&key_net)),
            ],
            authority: Vec::new(),
            additional: Vec::new(),
        };
        let fetcher = MockFetcher::new()
            .with(
                "example.com",
                43,
                Sections {
                    answers: vec![
                        rec("example.com", 43, 300, ds_ex),
                        rec("example.com", 46, 300, rrsig_ds_ex),
                    ],
                    ..Default::default()
                },
            )
            .with(
                "example.net",
                43,
                Sections {
                    answers: vec![
                        rec("example.net", 43, 300, ds_net),
                        rec("example.net", 46, 300, rrsig_ds_net),
                    ],
                    ..Default::default()
                },
            );

        let verdict =
            validate_chain_to_root(&initial, &[anchor], now, &fetcher, "www.example.com", 1);
        assert_eq!(verdict, ChainVerdict::Secure, "{verdict:?}");
    }

    /// CNAME chain in an unsigned zone: no RRSIG anywhere → every hop and
    /// the terminal RRset report Insecure; the combined verdict stays
    /// Insecure (accepted, not proven) — no Bogus without evidence.
    #[test]
    fn chain_cname_unsigned_insecure() {
        let now = 1_700_000_000;
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 5, 300, wire_name("cdn.example.net")),
                rec("cdn.example.net", 1, 300, vec![192, 0, 2, 7]),
            ],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(
            &initial,
            &root_anchors(),
            now,
            &MockFetcher::failing(),
            "www.example.com",
            1,
        );
        assert_eq!(verdict, ChainVerdict::Insecure, "{verdict:?}");
    }

    /// Tampered CNAME hop: the signature covers a different target than
    /// the presented RDATA → Bogus at the hop; the walk decides at the
    /// weakest link without touching the terminal RRset.
    #[test]
    fn chain_cname_tampered_hop_bogus() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (_kp_com, _rng_com, key_com) = gen_key();
        let anchor = TrustAnchor {
            name: "com".into(),
            key: key_com.clone(),
        };
        let signed_target = wire_name("cdn.example.net");
        let cname_member = canon_member("www.example.com", 5, &signed_target, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_cname = sign_set(&ctx_ex, &wire_name("example.com"), 5, 3, &[cname_member]);
        // Present a DIFFERENT target than the one signed.
        let tampered = wire_name("evil.example.org");
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 5, 300, tampered),
                rec("www.example.com", 46, 300, rrsig_cname),
                rec("example.com", 48, 300, dnskey_rdata(&key_ex)),
            ],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(
            &initial,
            &[anchor],
            now,
            &MockFetcher::failing(),
            "www.example.com",
            1,
        );
        assert!(matches!(verdict, ChainVerdict::Bogus(_)), "{verdict:?}");
    }

    /// CNAME cycle (a→b→a) with no signatures: the walk's cycle guard
    /// fails closed with Indeterminate instead of looping forever.
    #[test]
    fn chain_cname_cycle_fail_closed() {
        let now = 1_700_000_000;
        let initial = Sections {
            answers: vec![
                rec("a.example.com", 5, 300, wire_name("b.example.com")),
                rec("b.example.com", 5, 300, wire_name("a.example.com")),
            ],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(
            &initial,
            &root_anchors(),
            now,
            &MockFetcher::failing(),
            "a.example.com",
            1,
        );
        assert!(
            matches!(verdict, ChainVerdict::Indeterminate(_)),
            "{verdict:?}"
        );
    }

    /// Tampered answer RDATA → the signature no longer covers it → Bogus.
    #[test]
    fn chain_bogus_tampered_answer() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (_kp_com, _rng_com, key_com) = gen_key();
        let anchor = TrustAnchor {
            name: "com".into(),
            key: key_com.clone(),
        };
        let signed_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &signed_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_a = sign_set(&ctx_ex, &wire_name("example.com"), 1, 3, &[a_member]);
        let dk_ex_rdata = dnskey_rdata(&key_ex);
        let initial = Sections {
            answers: vec![
                // Different RDATA than what was signed.
                rec("www.example.com", 1, 300, vec![192, 0, 2, 2]),
                rec("www.example.com", 46, 300, rrsig_a),
                rec("example.com", 48, 300, dk_ex_rdata),
            ],
            ..Default::default()
        };
        let fetcher = MockFetcher::failing();
        let verdict =
            validate_chain_to_root(&initial, &[anchor], now, &fetcher, "www.example.com", 1);
        assert!(matches!(verdict, ChainVerdict::Bogus(_)), "{verdict:?}");
    }

    /// Signer zone with no DS anywhere → insecure delegation → Insecure
    /// (accepted, not proven), not Bogus.
    #[test]
    fn chain_insecure_no_ds() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (_kp_com, _rng_com, key_com) = gen_key();
        let anchor = TrustAnchor {
            name: "com".into(),
            key: key_com.clone(),
        };
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_a = sign_set(&ctx_ex, &wire_name("example.com"), 1, 3, &[a_member]);
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
                rec("example.com", 48, 300, dnskey_rdata(&key_ex)),
            ],
            ..Default::default()
        };
        // Fetcher knows nothing → DS(example.com) comes back empty.
        let fetcher = MockFetcher::new().with(
            "com",
            48,
            Sections {
                answers: vec![rec("com", 48, 3600, dnskey_rdata(&key_com))],
                ..Default::default()
            },
        );
        let verdict =
            validate_chain_to_root(&initial, &[anchor], now, &fetcher, "www.example.com", 1);
        assert_eq!(verdict, ChainVerdict::Insecure, "{verdict:?}");
    }

    /// Off-path fetch failure (DNSKEY not in-band) → Indeterminate
    /// (fail-closed), never Secure.
    #[test]
    fn chain_indeterminate_fetch_failure() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_a = sign_set(&ctx_ex, &wire_name("example.com"), 1, 3, &[a_member]);
        // DNSKEY(example.com) deliberately NOT in-band → fetch is required.
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
            ],
            ..Default::default()
        };
        let fetcher = MockFetcher::failing();
        let anchors = vec![TrustAnchor {
            name: ".".into(),
            key: key_ex.clone(),
        }];
        let verdict =
            validate_chain_to_root(&initial, &anchors, now, &fetcher, "www.example.com", 1);
        assert!(
            matches!(verdict, ChainVerdict::Indeterminate(_)),
            "{verdict:?}"
        );
    }

    /// DS digest does not match any DNSKEY → Bogus (delegation mismatch).
    #[test]
    fn chain_bogus_ds_mismatch() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (_kp_com, _rng_com, key_com) = gen_key();
        let anchor = TrustAnchor {
            name: "com".into(),
            key: key_com.clone(),
        };
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_a = sign_set(&ctx_ex, &wire_name("example.com"), 1, 3, &[a_member]);
        // Corrupt the DS digest so it matches no DNSKEY.
        let mut ds_rdata = mk_ds("example.com", &dnskey_rdata(&key_ex), 2);
        let last = ds_rdata.len() - 1;
        ds_rdata[last] ^= 0xFF;
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
                rec("example.com", 48, 300, dnskey_rdata(&key_ex)),
            ],
            ..Default::default()
        };
        let fetcher = MockFetcher::new().with(
            "example.com",
            43,
            Sections {
                answers: vec![rec("example.com", 43, 300, ds_rdata)],
                ..Default::default()
            },
        );
        let verdict =
            validate_chain_to_root(&initial, &[anchor], now, &fetcher, "www.example.com", 1);
        assert!(matches!(verdict, ChainVerdict::Bogus(_)), "{verdict:?}");
    }

    /// Everything in-band and the signer zone is itself the trust anchor →
    /// Secure with no off-path fetch at all (failing fetcher proves it).
    #[test]
    fn chain_secure_anchor_at_zone_no_fetch() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let anchor = TrustAnchor {
            name: "example.com".into(),
            key: key_ex.clone(),
        };
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_a = sign_set(&ctx_ex, &wire_name("example.com"), 1, 3, &[a_member]);
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
                rec("example.com", 48, 300, dnskey_rdata(&key_ex)),
            ],
            ..Default::default()
        };
        // A failing fetcher would break validation if any fetch were needed.
        let verdict = validate_chain_to_root(
            &initial,
            &[anchor],
            now,
            &MockFetcher::failing(),
            "www.example.com",
            1,
        );
        assert_eq!(verdict, ChainVerdict::Secure, "{verdict:?}");
    }

    /// Full multi-level traversal to the ROOT anchor: answer (www.example.com
    /// A) signed by example.com; example.com delegated by a DS at com; com
    /// delegated by a DS at the root; the root DNSKEY is the trust anchor.
    /// Proves the recursion walks all the way up to "." (D-51 «до корня»).
    #[test]
    fn chain_to_root_anchor_multilevel() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (kp_com, rng_com, key_com) = gen_key();
        let (kp_root, rng_root, key_root) = gen_key();
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key_root.clone(),
        };
        // Answer RRset signed by example.com.
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_a = sign_set(&ctx_ex, &wire_name("example.com"), 1, 3, &[a_member]);
        // DS(example.com) at com, signed by com.
        let dk_ex = dnskey_rdata(&key_ex);
        let ds_ex = mk_ds("example.com", &dk_ex, 2);
        let ds_ex_member = canon_member("example.com", 43, &ds_ex, 300);
        let ctx_com = SignCtx {
            kp: &kp_com,
            rng: &rng_com,
            key: &key_com,
            now,
        };
        let rrsig_ds_ex = sign_set(&ctx_com, &wire_name("com"), 43, 2, &[ds_ex_member]);
        // DS(com) at the root, signed by root (".").
        let dk_com = dnskey_rdata(&key_com);
        let ds_com = mk_ds("com", &dk_com, 2);
        let ds_com_member = canon_member("com", 43, &ds_com, 300);
        let ctx_root = SignCtx {
            kp: &kp_root,
            rng: &rng_root,
            key: &key_root,
            now,
        };
        let rrsig_ds_com = sign_set(&ctx_root, &wire_name("."), 43, 1, &[ds_com_member]);

        // In-band: answer + its RRSIG + example.com DNSKEY.
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
                rec("example.com", 48, 300, dk_ex),
            ],
            ..Default::default()
        };
        // Off-path: the rest of the chain up to the root DNSKEY.
        let fetcher = MockFetcher::new()
            .with(
                "example.com",
                43,
                Sections {
                    answers: vec![
                        rec("example.com", 43, 300, ds_ex),
                        rec("example.com", 46, 300, rrsig_ds_ex),
                    ],
                    ..Default::default()
                },
            )
            .with(
                "com",
                48,
                Sections {
                    answers: vec![rec("com", 48, 3600, dk_com)],
                    ..Default::default()
                },
            )
            .with(
                "com",
                43,
                Sections {
                    answers: vec![
                        rec("com", 43, 300, ds_com),
                        rec("com", 46, 300, rrsig_ds_com),
                    ],
                    ..Default::default()
                },
            )
            .with(
                ".",
                48,
                Sections {
                    answers: vec![rec(".", 48, 86400, dnskey_rdata(&key_root))],
                    ..Default::default()
                },
            );

        let verdict =
            validate_chain_to_root(&initial, &[anchor], now, &fetcher, "www.example.com", 1);
        assert_eq!(verdict, ChainVerdict::Secure, "{verdict:?}");
    }

    // --- RSA root-anchor path (the live P3-B failure shape) ---

    /// Read one DER TLV at `pos`: returns (tag, content offset, content len).
    fn read_der_tlv(input: &[u8], pos: usize) -> (u8, usize, usize) {
        let tag = input[pos];
        let mut p = pos + 1;
        let first = input[p];
        p += 1;
        let len = if first < 0x80 {
            first as usize
        } else {
            let nbytes = (first & 0x7f) as usize;
            let mut len = 0usize;
            for &b in &input[p..p + nbytes] {
                len = (len << 8) | b as usize;
            }
            p += nbytes;
            len
        };
        (tag, p, len)
    }

    /// Generate an RSA-2048 key pair; the returned [`DnsKey`] carries the
    /// public key in DNSSEC **wire** format (`<exp_len><exp><modulus>`) —
    /// the shape real root-zone keys arrive in (live P3-B failed on exactly
    /// this before the SPKI conversion existed).
    fn gen_rsa_key() -> (RsaKeyPair, SystemRandom, DnsKey) {
        let kp = RsaKeyPair::generate(KeySize::Rsa2048).expect("rsa gen");
        let rng = SystemRandom::new();
        // PKCS#1 RSAPublicKey DER: SEQUENCE { INTEGER modulus, INTEGER exp }.
        let pkcs1 = kp.public_key().as_ref();
        let (seq_tag, seq_off, _) = read_der_tlv(pkcs1, 0);
        assert_eq!(seq_tag, 0x30);
        let (n_tag, n_off, n_len) = read_der_tlv(pkcs1, seq_off);
        assert_eq!(n_tag, 0x02);
        let n_bytes = &pkcs1[n_off..n_off + n_len];
        // Strip the DER positive-integer padding octet.
        let modulus = match n_bytes.first() {
            Some(&0x00) => &n_bytes[1..],
            _ => n_bytes,
        };
        let (e_tag, e_off, e_len) = read_der_tlv(pkcs1, n_off + n_len);
        assert_eq!(e_tag, 0x02);
        let exp = &pkcs1[e_off..e_off + e_len];
        let mut wire = vec![exp.len() as u8];
        wire.extend_from_slice(exp);
        wire.extend_from_slice(modulus);
        let key = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 8,
            public_key: wire,
        };
        (kp, rng, key)
    }

    /// RSA twin of [`sign_set`]: alg 8 prefix and a PKCS#1 v1.5 signature
    /// (the DNSSEC wire signature shape for RSA — consumed as-is).
    #[allow(clippy::too_many_arguments)] // test helper mirrors sign_set's shape
    fn sign_set_rsa(
        kp: &RsaKeyPair,
        rng: &SystemRandom,
        key: &DnsKey,
        now: u64,
        signer_wire: &[u8],
        type_covered: u16,
        labels: u8,
        members: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&type_covered.to_be_bytes());
        prefix.push(8); // RSA/SHA-256
        prefix.push(labels);
        prefix.extend_from_slice(&300u32.to_be_bytes()); // original TTL
        prefix.extend_from_slice(&((now + 3600) as u32).to_be_bytes()); // expiration
        prefix.extend_from_slice(&(now.saturating_sub(3600) as u32).to_be_bytes()); // inception
        prefix.extend_from_slice(&key_tag(&dnskey_rdata(key)).to_be_bytes());
        prefix.extend_from_slice(signer_wire);
        let mut sd = prefix.clone();
        for m in members {
            sd.extend_from_slice(m);
        }
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, rng, &sd, &mut sig)
            .expect("rsa sign");
        prefix.extend_from_slice(&sig);
        prefix
    }

    /// [`mk_ds`] with the RSA algorithm number in the DS RDATA.
    fn mk_ds_rsa(child: &str, dnskey_rdata: &[u8], dtype: u8) -> Vec<u8> {
        let digest = ds_digest(child, dnskey_rdata, dtype).expect("ds digest");
        let mut out = key_tag(dnskey_rdata).to_be_bytes().to_vec();
        out.push(8); // alg: RSA/SHA-256
        out.push(dtype);
        out.extend_from_slice(&digest);
        out
    }

    /// The RSA wire format converts byte-for-byte into the SPKI DER that
    /// aws-lc-rs consumes, and signatures verify through the full
    /// `with_spki` → `verify_signature` path (tampered data must fail).
    #[test]
    fn rsa_wire_key_roundtrips_spki_and_verifies() {
        let (kp, rng, key) = gen_rsa_key();
        let spki = kp.public_key().as_der().expect("spki").as_ref().to_vec();
        assert_eq!(rsa_wire_to_spki(&key.public_key), spki);

        let data = b"aeris dnssec rsa test vector";
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &rng, data, &mut sig)
            .expect("sign");
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 8,
            labels: 2,
            original_ttl: 300,
            expiration: 0,
            key_tag: key_tag(&dnskey_rdata(&key)),
            signer: "example.com".into(),
            signature: sig,
        };
        assert!(verify_signature(&with_spki(&key), data, &rrsig).expect("verify"));
        let mut bad = data.to_vec();
        bad[0] ^= 0xFF;
        assert!(!verify_signature(&with_spki(&key), &bad, &rrsig).expect("tamper"));
    }

    /// Malformed RSA wire shapes pass through unchanged and can never yield
    /// a verifying key (fail-closed: a broken key must not produce Secure).
    #[test]
    fn rsa_wire_to_spki_fail_closed_passthrough() {
        assert!(rsa_wire_to_spki(&[]).is_empty());
        let zero_explen = [0x00u8];
        assert_eq!(rsa_wire_to_spki(&zero_explen), zero_explen);
        let truncated = [0x03u8, 0x01, 0x02];
        assert_eq!(rsa_wire_to_spki(&truncated), truncated);
        let der_looking = [0x30u8, 0x05, 0x00];
        assert_eq!(rsa_wire_to_spki(&der_looking), der_looking);
    }

    // Fixed RSA-1024 interop vector: generated 25.12 with Windows .NET
    // RSACryptoServiceProvider (PKCS#1 v1.5 / SHA-256 — the DNSSEC alg 8
    // wire signature shape), independently cross-checked with Python
    // `cryptography` 51.0.1. Pins the acceptance of 1024-bit DNSSEC RSA
    // keys: the .org TLD signs DS records with RSA-1024 ZSKs and every
    // deployed validator accepts them; the previous 2048-bit floor turned
    // legitimately signed zones Bogus (live www.ietf.org probe, 25.12).
    const RSA1024_MODULUS: &str = "cdf6f7f4e9ff95171e7968ec5fded72ea0b567c026bc8e4b6e4843b7ceb4647c0edf72a373eefe0b41a61ce1843c6fd138dcc8645b1646f17a9536fd0334b0c2137bdad2899221da984cd4cddf4ae93ef2c4ee044fd0a9f8500d66e6baa387ed29f45475e111a0f68b7725a203ade77808cd84eae38871a005596621d08416f5";
    const RSA1024_EXP: &str = "010001";
    const RSA1024_SIG: &str = "2dfce0898e7355a62fd60a43eeff8a7989b2ffbda4735b3111a02e67e3e3c0f7aad78a69f0b94b25ad80bf8ffb66306a1258761aae4265449eeeba969b6e038181fda93b1e13cf9272d04fadf73021c42983cabddf64ec72551a4b2c2ea733adf49e9d414636f29b4dbb27a435d5992f55fb817223f689f87d85f72aaa20e9db";
    const RSA1024_MSG: &[u8] = b"aeris dnssec rsa-1024 interop vector";

    #[test]
    fn rsa_1024_key_verifies_fixed_vector() {
        let modulus: [u8; 128] = hex_to_bytes(RSA1024_MODULUS);
        let exp: [u8; 3] = hex_to_bytes(RSA1024_EXP);
        let sig: [u8; 128] = hex_to_bytes(RSA1024_SIG);
        let mut wire = vec![exp.len() as u8];
        wire.extend_from_slice(&exp);
        wire.extend_from_slice(&modulus);
        let key = DnsKey {
            flags: 256,
            protocol: 3,
            alg: 8,
            public_key: wire,
        };
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 8,
            labels: 2,
            original_ttl: 300,
            expiration: 0,
            key_tag: 0,
            signer: "example.com".into(),
            signature: sig.to_vec(),
        };
        assert!(
            verify_signature(&with_spki(&key), RSA1024_MSG, &rrsig).expect("verify 1024-bit"),
            "1024-bit RSA DNSSEC keys must verify (org-zone reality)"
        );
        let mut bad = RSA1024_MSG.to_vec();
        bad[0] ^= 0xFF;
        assert!(
            !verify_signature(&with_spki(&key), &bad, &rrsig).expect("tamper"),
            "tampered data must not verify"
        );
    }

    /// The 1024-bit floor still fails closed below: a truncated (512-bit)
    /// modulus must never verify, whatever the rejection path (algorithm
    /// range or key mismatch — both must map to not-Secure).
    #[test]
    fn rsa_below_1024_floor_fail_closed() {
        let modulus: [u8; 128] = hex_to_bytes(RSA1024_MODULUS);
        let exp: [u8; 3] = hex_to_bytes(RSA1024_EXP);
        let sig: [u8; 128] = hex_to_bytes(RSA1024_SIG);
        let mut wire = vec![exp.len() as u8];
        wire.extend_from_slice(&exp);
        wire.extend_from_slice(&modulus[..64]); // truncate to 512 bits
        let key = DnsKey {
            flags: 256,
            protocol: 3,
            alg: 8,
            public_key: wire,
        };
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 8,
            labels: 2,
            original_ttl: 300,
            expiration: 0,
            key_tag: 0,
            signer: "example.com".into(),
            signature: sig.to_vec(),
        };
        let res = verify_signature(&with_spki(&key), RSA1024_MSG, &rrsig);
        assert!(
            res.map_or(true, |ok| !ok),
            "sub-1024-bit RSA keys must fail closed"
        );
    }

    /// Multi-level chain to an RSA root anchor — the exact live P3-B shape:
    /// DS(com) signed by the root with RSA/SHA-256, root DNSKEY in DNSSEC
    /// wire format. Lower levels stay ECDSA (as in production).
    #[test]
    fn chain_to_root_rsa_anchor_multilevel() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (kp_com, rng_com, key_com) = gen_key();
        let (kp_root, rng_root, key_root) = gen_rsa_key();
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key_root.clone(),
        };
        // Answer RRset signed by example.com (ECDSA).
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_ex = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig_a = sign_set(&ctx_ex, &wire_name("example.com"), 1, 3, &[a_member]);
        // DS(example.com) at com, signed by com (ECDSA).
        let dk_ex = dnskey_rdata(&key_ex);
        let ds_ex = mk_ds("example.com", &dk_ex, 2);
        let ds_ex_member = canon_member("example.com", 43, &ds_ex, 300);
        let ctx_com = SignCtx {
            kp: &kp_com,
            rng: &rng_com,
            key: &key_com,
            now,
        };
        let rrsig_ds_ex = sign_set(&ctx_com, &wire_name("com"), 43, 2, &[ds_ex_member]);
        // DS(com) at the root, signed by the RSA root key.
        let dk_com = dnskey_rdata(&key_com);
        let ds_com = mk_ds_rsa("com", &dk_com, 2);
        let ds_com_member = canon_member("com", 43, &ds_com, 300);
        let rrsig_ds_com = sign_set_rsa(
            &kp_root,
            &rng_root,
            &key_root,
            now,
            &wire_name("."),
            43,
            1,
            &[ds_com_member],
        );

        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
                rec("example.com", 48, 300, dk_ex),
            ],
            ..Default::default()
        };
        let fetcher = MockFetcher::new()
            .with(
                "example.com",
                43,
                Sections {
                    answers: vec![
                        rec("example.com", 43, 300, ds_ex),
                        rec("example.com", 46, 300, rrsig_ds_ex),
                    ],
                    ..Default::default()
                },
            )
            .with(
                "com",
                48,
                Sections {
                    answers: vec![rec("com", 48, 3600, dk_com)],
                    ..Default::default()
                },
            )
            .with(
                "com",
                43,
                Sections {
                    answers: vec![
                        rec("com", 43, 300, ds_com),
                        rec("com", 46, 300, rrsig_ds_com),
                    ],
                    ..Default::default()
                },
            )
            .with(
                ".",
                48,
                Sections {
                    answers: vec![rec(".", 48, 86400, dnskey_rdata(&key_root))],
                    ..Default::default()
                },
            );

        let verdict =
            validate_chain_to_root(&initial, &[anchor], now, &fetcher, "www.example.com", 1);
        assert_eq!(verdict, ChainVerdict::Secure, "{verdict:?}");
    }

    // =========================================================================
    // D-54 batch 1: remaining gap arms — crypto wire shapes, seal paths,
    // malformed-input guards, chain-validator verdict arms.
    // =========================================================================

    /// Build an RRSIG RDATA blob by hand (18-byte header + signer wire +
    /// signature) for crafted malformed-input tests.
    fn craft_rrsig(
        type_covered: u16,
        alg: u8,
        labels: u8,
        kt: u16,
        signer_wire: &[u8],
        sig: &[u8],
        now: u64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&type_covered.to_be_bytes());
        out.push(alg);
        out.push(labels);
        out.extend_from_slice(&300u32.to_be_bytes()); // original TTL
        out.extend_from_slice(&((now + 3600) as u32).to_be_bytes()); // expiration
        out.extend_from_slice(&(now.saturating_sub(3600) as u32).to_be_bytes());
        out.extend_from_slice(&kt.to_be_bytes());
        out.extend_from_slice(signer_wire);
        out.extend_from_slice(sig);
        out
    }

    /// D-54: real DNSSEC P-256 DNSKEYs arrive as raw 65-byte SEC1 points
    /// (or bare 64-byte X||Y coordinates), NOT SPKI DER. `with_spki` must
    /// wrap both shapes into the exact SPKI DER aws-lc-rs consumes.
    #[test]
    fn with_spki_wraps_raw_sec1_wire_points() {
        let (kp, rng, spki_key) = gen_key();
        let spki = spki_key.public_key.clone();
        // P-256 SPKI DER = 26-byte prefix + BIT STRING header (03 42 00)
        // + 65-byte uncompressed SEC1 point (0x04 || X || Y).
        assert_eq!(spki.len(), 91);
        let point = spki[26..].to_vec();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 0x04);

        let data = b"sec1 wire point wrapping test";
        let sig = kp.sign(&rng, data).expect("sign").as_ref().to_vec();
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 13,
            labels: 2,
            original_ttl: 300,
            expiration: u64::MAX / 2,
            key_tag: 0,
            signer: "example.com".into(),
            signature: sig,
        };

        // 65-byte SEC1 point (the real wire shape): gets the SPKI prefix.
        let key65 = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 13,
            public_key: point.clone(),
        };
        let wrapped65 = with_spki(&key65);
        assert_eq!(
            wrapped65.public_key, spki,
            "SEC1 point must wrap into SPKI DER"
        );
        assert!(
            verify_signature(&wrapped65, data, &rrsig).expect("verify 65-byte wire key"),
            "wrapped SEC1 point must verify"
        );

        // 64-byte raw coordinates (X||Y): gets 0x04 first, then the prefix.
        let key64 = DnsKey {
            flags: 257,
            protocol: 3,
            alg: 13,
            public_key: point[1..].to_vec(),
        };
        let wrapped64 = with_spki(&key64);
        assert_eq!(
            wrapped64.public_key, spki,
            "raw coordinates must wrap into SPKI DER"
        );
        assert!(
            verify_signature(&wrapped64, data, &rrsig).expect("verify 64-byte wire key"),
            "wrapped coordinates must verify"
        );

        // Already-SPKI keys pass through unchanged.
        let wrapped_spki = with_spki(&spki_key);
        assert_eq!(wrapped_spki.public_key, spki);
    }

    /// D-54: the second RSA DNSSEC algorithm number — RSA/SHA-512 (alg 10,
    /// IANA "RSASHA512/GOST" slot used by a few legacy zones). The alg 8
    /// roundtrips above do not exercise this match arm.
    #[test]
    fn rsa_sha512_alg10_signature_verifies() {
        let (kp, rng, key8) = gen_rsa_key();
        let mut key = key8.clone();
        key.alg = 10; // RSA/SHA-512
        let data = b"aeris dnssec rsa sha512 vector";
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(&RSA_PKCS1_SHA512, &rng, data, &mut sig)
            .expect("sign sha512");
        let rrsig = Rrsig {
            type_covered: 1,
            alg: 10,
            labels: 2,
            original_ttl: 300,
            expiration: 0,
            key_tag: key_tag(&dnskey_rdata(&key)),
            signer: "example.com".into(),
            signature: sig,
        };
        assert!(
            verify_signature(&with_spki(&key), data, &rrsig).expect("verify alg 10"),
            "RSA/SHA-512 signatures must verify"
        );
        let mut bad = data.to_vec();
        bad[0] ^= 0xFF;
        assert!(
            !verify_signature(&with_spki(&key), &bad, &rrsig).expect("tamper"),
            "tampered data must not verify"
        );
    }

    /// D-54: validate_sections status matrix — the skip arms (OPT pseudo
    /// records, non-IN class), the Unsigned arm (no covering RRSIG), and
    /// the Incomplete arm (RRSIG present but no DNSKEY for its signer).
    #[test]
    fn validate_sections_status_matrix() {
        let now = 1_700_000_000;
        let (kp, rng, key) = gen_key();
        let answer_rdata = vec![10, 0, 0, 1];
        let member = canon_member("www.test", 1, &answer_rdata, 300);
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        // Signer example.com, but NO DNSKEY for it anywhere.
        let rrsig = sign_set(&ctx, &wire_name("example.com"), 1, 2, &[member]);
        let secs = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata.clone()),
                rec("www.test", 46, 300, rrsig),
                rec("unsigned.test", 1, 300, answer_rdata),
                // Skipped subjects: never validation targets.
                rec("opt.test", 41, 0, vec![0, 0, 0, 0]), // OPT pseudo-record
                RawRecord {
                    name: "chaos.test".into(),
                    rtype: 10,
                    rclass: 3, // CHAOS, not IN
                    ttl: 300,
                    rdata: vec![1],
                },
            ],
            ..Default::default()
        };
        let out = validate_sections(&secs, &[], now).expect("validate");
        assert_eq!(out.len(), 2, "OPT and non-IN records are skipped");
        assert_eq!(out[0].0, "www.test");
        assert!(
            matches!(out[0].2, DnssecStatus::Incomplete(_)),
            "{:?}",
            out[0].2
        );
        assert_eq!(out[1].0, "unsigned.test");
        assert!(matches!(out[1].2, DnssecStatus::Unsigned), "{:?}", out[1].2);
    }

    /// D-54: a DNSKEY RRset signed by its own key recurses until the depth
    /// guard fires — Incomplete("chain depth exceeded"), never a loop.
    /// Covers the seal_ok depth arm and the incomplete-accumulation arm.
    #[test]
    fn seal_ok_depth_exceeded_self_signed_dnskey() {
        let now = 1_700_000_000;
        let (kp, rng, key) = gen_key();
        let dk = dnskey_rdata(&key);
        let member = canon_member("self.test", 48, &dk, 300);
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        let rrsig = sign_set(&ctx, &wire_name("self.test"), 48, 2, &[member]);
        let secs = Sections {
            answers: vec![
                rec("self.test", 48, 86400, dk),
                rec("self.test", 46, 300, rrsig),
            ],
            ..Default::default()
        };
        let out = validate_sections(&secs, &[], now).expect("validate");
        assert_eq!(out.len(), 1, "RRSIG carrier is skipped");
        assert!(
            matches!(&out[0].2, DnssecStatus::Incomplete(r) if r.contains("depth")),
            "{:?}",
            out[0].2
        );
    }

    /// D-54: an answer signed by the root zone whose key is NOT a trust
    /// anchor is Incomplete ("signer not anchored") — never Secure.
    #[test]
    fn seal_one_root_signer_not_anchored() {
        let now = 1_700_000_000;
        let (kp, rng, key) = gen_key();
        let dk = dnskey_rdata(&key);
        let answer_rdata = vec![10, 0, 0, 1];
        let member = canon_member("www.test", 1, &answer_rdata, 300);
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        let rrsig = sign_set(&ctx, &[0u8], 1, 0, &[member]); // signer "."
        let secs = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata),
                rec("www.test", 46, 300, rrsig),
                rec(".", 48, 86400, dk),
            ],
            ..Default::default()
        };
        // Empty anchor list: the root-signed answer cannot be anchored.
        let out = validate_sections(&secs, &[], now).expect("validate");
        assert_eq!(out.len(), 2, "DNSKEY at root is also a subject");
        assert!(
            matches!(&out[0].2, DnssecStatus::Incomplete(r) if r.contains("not anchored")),
            "{:?}",
            out[0].2
        );
    }

    /// D-54: the in-band DS digestion path of seal_one (RFC 4034 §5.1.4):
    /// a DS at the signer digesting its DNSKEY lets the answer validate
    /// through the signer's own (anchor-authenticated) DNSKEY RRset; a DS
    /// digesting the WRONG key is fail-closed Bogus.
    #[test]
    fn seal_one_ds_digestion_secure_and_mismatch() {
        let now = 1_700_000_000;
        let (kp_zsk, rng_zsk, key_zsk) = gen_key();
        let (kp_ksk, rng_ksk, key_ksk) = gen_key();
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key_ksk.clone(),
        };
        // Answer: www.example.com A, signer example.com, signed by the ZSK.
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_zsk = SignCtx {
            kp: &kp_zsk,
            rng: &rng_zsk,
            key: &key_zsk,
            now,
        };
        let rrsig_a = sign_set(&ctx_zsk, &wire_name("example.com"), 1, 3, &[a_member]);
        // DNSKEY(example.com) RRset signed by the root anchor (KSK).
        let dk_zsk = dnskey_rdata(&key_zsk);
        let dk_ksk = dnskey_rdata(&key_ksk);
        let dk_member = canon_member("example.com", 48, &dk_zsk, 300);
        let ctx_ksk = SignCtx {
            kp: &kp_ksk,
            rng: &rng_ksk,
            key: &key_ksk,
            now,
        };
        let rrsig_dk = sign_set(&ctx_ksk, &[0u8], 48, 3, &[dk_member]);
        let base_answers = vec![
            rec("www.example.com", 1, 300, answer_rdata.clone()),
            rec("www.example.com", 46, 300, rrsig_a.clone()),
            rec("example.com", 48, 86400, dk_zsk.clone()),
            rec(".", 48, 86400, dk_ksk.clone()),
            // RRSIG carrier rides under the SIGNED RRset's owner name.
            rec("example.com", 46, 300, rrsig_dk),
        ];
        let answer_status = |secs: &Sections| {
            let out =
                validate_sections(secs, std::slice::from_ref(&anchor), now).expect("validate");
            out.iter()
                .find(|(n, t, _)| n == "www.example.com" && *t == 1)
                .map(|(_, _, s)| s.clone())
                .expect("answer subject present")
        };

        // DS digesting the SIGNING key (ZSK): the answer validates.
        let ds_ok = mk_ds("example.com", &dk_zsk, 2);
        let mut answers = base_answers.clone();
        answers.push(rec("example.com", 43, 300, ds_ok));
        let secs_ok = Sections {
            answers,
            ..Default::default()
        };
        assert!(
            matches!(answer_status(&secs_ok), DnssecStatus::Secure),
            "matching DS must validate the answer"
        );

        // DS digesting the WRONG key (KSK): fail-closed Bogus.
        let ds_bad = mk_ds("example.com", &dk_ksk, 2);
        let mut answers = base_answers;
        answers.push(rec("example.com", 43, 300, ds_bad));
        let secs_bad = Sections {
            answers,
            ..Default::default()
        };
        assert!(
            matches!(answer_status(&secs_bad), DnssecStatus::Bogus(_)),
            "mismatching DS digest must be Bogus"
        );
    }

    /// D-54: malformed DS shapes at the signer all fail closed (short
    /// RDATA, digest type outside SHA-256/384, wrong digest length) —
    /// the answer is Bogus, never Secure.
    #[test]
    fn seal_one_malformed_ds_shapes_fail_closed() {
        let now = 1_700_000_000;
        let (kp, rng, key) = gen_key();
        let dk = dnskey_rdata(&key);
        let answer_rdata = vec![10, 0, 0, 1];
        let member = canon_member("www.test", 1, &answer_rdata, 300);
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        let rrsig = sign_set(&ctx, &wire_name("test"), 1, 1, &[member]);
        let kt = key_tag(&dk).to_be_bytes().to_vec();
        // Shape 1: RDATA shorter than the 4-byte header.
        let mut ds_short = kt.clone();
        ds_short.push(13); // len 3 < 4
        // Shape 2: digest type outside {2, 4}.
        let mut ds_bad_dtype = kt.clone();
        ds_bad_dtype.push(13);
        ds_bad_dtype.push(1);
        ds_bad_dtype.extend_from_slice(&[0u8; 32]);
        // Shape 3: SHA-256 type but 31-byte digest.
        let mut ds_bad_len = kt.clone();
        ds_bad_len.push(13);
        ds_bad_len.push(2);
        ds_bad_len.extend_from_slice(&[0u8; 31]);
        let secs = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata),
                rec("www.test", 46, 300, rrsig),
                rec("test", 48, 86400, dk),
                rec("test", 43, 300, ds_short),
                rec("test", 43, 300, ds_bad_dtype),
                rec("test", 43, 300, ds_bad_len),
            ],
            ..Default::default()
        };
        let out = validate_sections(&secs, &[], now).expect("validate");
        let st = out
            .iter()
            .find(|(n, t, _)| n == "www.test" && *t == 1)
            .expect("answer subject");
        assert!(
            matches!(st.2, DnssecStatus::Bogus(_)),
            "malformed DS shapes must be Bogus: {:?}",
            st.2
        );
    }

    /// D-54: verify_candidate malformed-input arms — truncated header,
    /// malformed signer name, empty signature, bad owner name, empty
    /// RRset. All map to Incomplete (chain gaps), never Bogus.
    #[test]
    fn verify_candidate_malformed_input_arms() {
        let now = 1_700_000_000;
        let empty = Sections::default();
        // Truncated RRSIG header (< 18 bytes).
        let cand = rec("www.test", 46, 300, vec![0, 1]);
        assert!(matches!(
            verify_candidate(&empty, &cand, "www.test", 1, now),
            CandidateVerdict::Incomplete("malformed RRSIG")
        ));
        // Header ok, signer name malformed (length byte > 63).
        let cand = rec(
            "www.test",
            46,
            300,
            craft_rrsig(1, 13, 3, 0, &[0xAA], &[0xAA; 4], now),
        );
        assert!(matches!(
            verify_candidate(&empty, &cand, "www.test", 1, now),
            CandidateVerdict::Incomplete("malformed RRSIG signer")
        ));
        // Header + signer ok, empty signature.
        let cand = rec(
            "www.test",
            46,
            300,
            craft_rrsig(1, 13, 3, 0, &wire_name("example.com"), &[], now),
        );
        assert!(matches!(
            verify_candidate(&empty, &cand, "www.test", 1, now),
            CandidateVerdict::Incomplete("empty signature")
        ));
        // Owner name with an empty label: canonical form fails.
        let cand = rec(
            "a..b",
            46,
            300,
            craft_rrsig(1, 13, 3, 0, &wire_name("example.com"), &[0xAA; 4], now),
        );
        assert!(matches!(
            verify_candidate(&empty, &cand, "a..b", 1, now),
            CandidateVerdict::Incomplete("bad name")
        ));
        // Valid shape but the covered RRset is absent (only AAAA present).
        let cand = rec(
            "www.test",
            46,
            300,
            craft_rrsig(1, 13, 3, 0, &wire_name("example.com"), &[0xAA; 4], now),
        );
        let secs = Sections {
            answers: vec![rec("www.test", 28, 300, vec![0u8; 16])],
            ..Default::default()
        };
        assert!(matches!(
            verify_candidate(&secs, &cand, "www.test", 1, now),
            CandidateVerdict::Incomplete("empty RRset")
        ));
    }

    /// D-54: verify_candidate DNSKEY-selection arms — duplicate RRset
    /// members dedupe in the signed data, unparseable DNSKEY RDATA and
    /// wrong-key-tag DNSKEYs are skipped, and an unsupported signature
    /// algorithm maps to Incomplete (verify error), never Bogus.
    #[test]
    fn verify_candidate_dnskey_selection_arms() {
        let now = 1_700_000_000;
        let (kp, rng, key) = gen_key();
        let dk = dnskey_rdata(&key);
        let answer_rdata = vec![10, 0, 0, 1];
        let member = canon_member("www.test", 1, &answer_rdata, 300);
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        let rrsig_rdata = sign_set(&ctx, &wire_name("example.com"), 1, 2, &[member]);
        let cand = rec("www.test", 46, 300, rrsig_rdata);
        let dk_rec = rec("example.com", 48, 86400, dk.clone());

        // Duplicate RRset members: consecutive duplicates are removed from
        // the signed data (miekg parity) and the signature still verifies.
        let secs_dup = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata.clone()),
                rec("www.test", 1, 300, answer_rdata.clone()),
                dk_rec.clone(),
            ],
            ..Default::default()
        };
        assert!(matches!(
            verify_candidate(&secs_dup, &cand, "www.test", 1, now),
            CandidateVerdict::Verified { .. }
        ));

        // Unparseable DNSKEY RDATA at the signer: skipped, valid key works.
        let secs_bad_dk = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata.clone()),
                rec("example.com", 48, 86400, vec![0, 1]), // < 4 bytes
                dk_rec.clone(),
            ],
            ..Default::default()
        };
        assert!(matches!(
            verify_candidate(&secs_bad_dk, &cand, "www.test", 1, now),
            CandidateVerdict::Verified { .. }
        ));

        // Key-tag mismatch: a valid but wrong-tag DNSKEY is skipped.
        let key2 = loop {
            let (_, _, k) = gen_key();
            if key_tag(&dnskey_rdata(&k)) != key_tag(&dk) {
                break k;
            }
        };
        let secs_wrong_tag = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata.clone()),
                rec("example.com", 48, 86400, dnskey_rdata(&key2)),
                dk_rec,
            ],
            ..Default::default()
        };
        assert!(matches!(
            verify_candidate(&secs_wrong_tag, &cand, "www.test", 1, now),
            CandidateVerdict::Verified { .. }
        ));

        // Unsupported signature algorithm: verify_signature errors →
        // Incomplete ("signature verify error").
        let kt = key_tag(&dk);
        let alg99 = rec(
            "www.test",
            46,
            300,
            craft_rrsig(1, 99, 2, kt, &wire_name("example.com"), &[0xAA; 64], now),
        );
        let secs_alg99 = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata.clone()),
                rec("example.com", 48, 86400, dk),
            ],
            ..Default::default()
        };
        assert!(matches!(
            verify_candidate(&secs_alg99, &alg99, "www.test", 1, now),
            CandidateVerdict::Incomplete("signature verify error")
        ));
    }

    /// D-54: parse_sections structural guards — short header, truncated
    /// record, rdlen past the message end, and a CNAME target whose label
    /// re-encoding yields an empty label (a label starting with the '.'
    /// data byte splits into an empty first piece).
    #[test]
    fn parse_sections_malformed_arms() {
        // Short header.
        assert!(parse_sections(&[0u8; 11]).is_err());
        // ANCOUNT=1 but the record is truncated right after a root owner.
        let mut msg = vec![0u8; 12];
        msg[6] = 0;
        msg[7] = 1; // ANCOUNT 1
        msg.push(0); // root owner name, nothing else
        assert!(parse_sections(&msg).is_err());
        // rdlen runs past the message end.
        let mut msg = vec![0u8; 12];
        msg[6] = 0;
        msg[7] = 1; // ANCOUNT 1
        msg.push(0); // root owner name
        msg.extend_from_slice(&[0, 1, 0, 1]); // TYPE A, CLASS IN
        msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
        msg.extend_from_slice(&100u16.to_be_bytes()); // RDLEN 100...
        msg.extend_from_slice(&[1, 2, 3, 4]); // ...only 4 bytes follow
        assert!(parse_sections(&msg).is_err());
        // CNAME target ".a": the leading '.' data byte splits into an
        // empty first label during canonical re-encoding.
        let mut msg = vec![0u8; 12];
        msg[6] = 0;
        msg[7] = 1; // ANCOUNT 1
        msg.push(0); // root owner name
        msg.extend_from_slice(&[0, 5, 0, 1]); // TYPE CNAME, CLASS IN
        msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
        msg.extend_from_slice(&4u16.to_be_bytes()); // RDLEN 4
        msg.extend_from_slice(&[2, b'.', b'a', 0]); // label ".a" + root
        assert!(parse_sections(&msg).is_err());
    }

    /// D-54: canonical name and DS digest input guards — root name, empty
    /// and over-long labels, digest types outside SHA-256/384.
    #[test]
    fn name_and_digest_input_guards() {
        // Root canonicalizes to the empty label.
        assert_eq!(canonical_name_wire(".").expect("root"), vec![0u8]);
        // Empty label / over-long label fail closed; 63 is the limit.
        assert!(canonical_name_wire("a..b").is_err());
        assert!(canonical_name_wire(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(canonical_name_wire(&format!("{}.com", "a".repeat(63))).is_ok());
        // Digest types outside SHA-256 (2) / SHA-384 (4) fail closed.
        assert!(ds_digest("x.test", &[1, 2, 3], 1).is_err());
        assert!(ds_digest("x.test", &[1, 2, 3], 3).is_err());
        // Canonical-name failure propagates through the digest helper.
        assert!(ds_digest("a..b", &[1], 2).is_err());
    }

    /// D-54: RFC 4035 §5.3 negative case — a root ZSK signs an answer, but
    /// the root DNSKEY RRset's own RRSIG is tampered, so the RRset does not
    /// authenticate and the ZSK CANNOT inherit trust: Bogus, never Secure.
    #[test]
    fn chain_zsk_not_inherited_when_dnskey_rrset_unauthenticated() {
        let now = 1_700_000_000;
        let (kp_ksk, rng_ksk, key_ksk) = gen_key();
        let (kp_zsk, rng_zsk, key_zsk) = gen_key();
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key_ksk.clone(),
        };
        let root_wire = [0u8];
        // Answer signed by the root ZSK.
        let answer_rdata = vec![192, 0, 2, 1];
        let a_member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx_zsk = SignCtx {
            kp: &kp_zsk,
            rng: &rng_zsk,
            key: &key_zsk,
            now,
        };
        let rrsig_a = sign_set(&ctx_zsk, &root_wire, 1, 3, &[a_member]);
        // DNSKEY RRset (KSK+ZSK) with a TAMPERED RRSIG (key tag still
        // matches the KSK, signature bytes corrupted). Members ordered by
        // raw RDATA (the verifier's sort key, RFC 4034 §6.3).
        let dk_ksk = dnskey_rdata(&key_ksk);
        let dk_zsk = dnskey_rdata(&key_zsk);
        let mut parts = [dk_ksk.clone(), dk_zsk.clone()];
        parts.sort();
        let dnskey_members: Vec<Vec<u8>> = parts
            .iter()
            .map(|rd| canon_member(".", 48, rd, 300))
            .collect();
        let ctx_ksk = SignCtx {
            kp: &kp_ksk,
            rng: &rng_ksk,
            key: &key_ksk,
            now,
        };
        let mut rrsig_dnskey = sign_set(&ctx_ksk, &root_wire, 48, 0, &dnskey_members);
        let last = rrsig_dnskey.len() - 1;
        rrsig_dnskey[last] ^= 0xFF;
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig_a),
                rec(".", 48, 300, dk_ksk),
                rec(".", 48, 300, dk_zsk),
                rec(".", 46, 300, rrsig_dnskey),
            ],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(
            &initial,
            std::slice::from_ref(&anchor),
            now,
            &MockFetcher::new(),
            "www.example.com",
            1,
        );
        assert!(
            matches!(verdict, ChainVerdict::Bogus(_)),
            "unauthenticated DNSKEY RRset must not inherit trust: {verdict:?}"
        );
    }

    /// D-54: an answer signed by the root zone while the trust anchors do
    /// NOT include the root is Bogus ("root DNSKEY is not a trust anchor").
    #[test]
    fn chain_root_signer_without_root_anchor_bogus() {
        let now = 1_700_000_000;
        let (kp, rng, key) = gen_key();
        // Anchor at a delegated zone, NOT at the root.
        let anchor = TrustAnchor {
            name: "example.com".into(),
            key: key.clone(),
        };
        let answer_rdata = vec![192, 0, 2, 1];
        let member = canon_member("www.test", 1, &answer_rdata, 300);
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        let rrsig = sign_set(&ctx, &[0u8], 1, 0, &[member]); // signer "."
        let initial = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata),
                rec("www.test", 46, 300, rrsig),
                rec(".", 48, 86400, dnskey_rdata(&key)),
            ],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(
            &initial,
            std::slice::from_ref(&anchor),
            now,
            &MockFetcher::new(),
            "www.test",
            1,
        );
        assert_eq!(
            verdict,
            ChainVerdict::Bogus("root DNSKEY is not a trust anchor".into()),
            "{verdict:?}"
        );
    }

    /// D-54: a signer whose DNSKEY exists nowhere (in-band or fetched) is
    /// an incomplete chain — Indeterminate, never Secure/Bogus.
    #[test]
    fn chain_incomplete_when_signer_dnskey_absent() {
        let now = 1_700_000_000;
        let (kp, rng, key) = gen_key();
        let anchor = TrustAnchor {
            name: "com".into(),
            key: key.clone(),
        };
        let answer_rdata = vec![192, 0, 2, 1];
        let member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        // Signer example.com; the empty fetcher serves no DNSKEY for it.
        let rrsig = sign_set(&ctx, &wire_name("example.com"), 1, 3, &[member]);
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig),
            ],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(
            &initial,
            std::slice::from_ref(&anchor),
            now,
            &MockFetcher::new(),
            "www.example.com",
            1,
        );
        assert!(
            matches!(verdict, ChainVerdict::Indeterminate(_)),
            "{verdict:?}"
        );
    }

    /// D-54: two tampered RRSIG candidates over one RRset both map to
    /// Bogus; the accumulator keeps the first reason and the walk ends
    /// Bogus (the bogus.is_none() false arm).
    #[test]
    fn chain_two_bogus_candidates_accumulate() {
        let now = 1_700_000_000;
        let (kp, rng, key) = gen_key();
        let anchor = TrustAnchor {
            name: ".".into(),
            key: key.clone(),
        };
        let root_wire = [0u8];
        let answer_rdata = vec![192, 0, 2, 1];
        let member = canon_member("www.test", 1, &answer_rdata, 300);
        let ctx = SignCtx {
            kp: &kp,
            rng: &rng,
            key: &key,
            now,
        };
        // Two distinct signatures (ECDSA randomizes), both tampered.
        let mut sig1 = sign_set(&ctx, &root_wire, 1, 2, std::slice::from_ref(&member));
        let mut sig2 = sign_set(&ctx, &root_wire, 1, 2, std::slice::from_ref(&member));
        let l1 = sig1.len() - 1;
        sig1[l1] ^= 0xFF;
        let l2 = sig2.len() - 1;
        sig2[l2] ^= 0xFF;
        let initial = Sections {
            answers: vec![
                rec("www.test", 1, 300, answer_rdata),
                rec("www.test", 46, 300, sig1),
                rec("www.test", 46, 300, sig2),
                rec(".", 48, 86400, dnskey_rdata(&key)),
            ],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(
            &initial,
            std::slice::from_ref(&anchor),
            now,
            &MockFetcher::new(),
            "www.test",
            1,
        );
        assert!(matches!(verdict, ChainVerdict::Bogus(_)), "{verdict:?}");
    }

    /// D-54: fetcher that fails DS (43) lookups but serves everything
    /// else — isolates the delegation DS-fetch failure arm.
    struct DsFailsFetcher {
        inner: MockFetcher,
    }

    impl DnssecFetcher for DsFailsFetcher {
        fn fetch(&self, name: &str, rtype: u16) -> Result<Sections, DnssecFetchError> {
            if rtype == 43 {
                return Err(DnssecFetchError(format!("DS service down for {name}")));
            }
            self.inner.fetch(name, rtype)
        }
    }

    /// D-54: a delegated-zone signer whose DS cannot be fetched is
    /// Indeterminate ("DS fetch: ...") — an incomplete chain is never
    /// reported as Secure (fail-closed, D-35).
    #[test]
    fn chain_delegation_ds_fetch_failure_indeterminate() {
        let now = 1_700_000_000;
        let (kp_ex, rng_ex, key_ex) = gen_key();
        let (_kp_com, _rng_com, key_com) = gen_key();
        let anchor = TrustAnchor {
            name: "com".into(),
            key: key_com,
        };
        // Answer signed by example.com (delegated zone); DNSKEY in-band.
        let answer_rdata = vec![192, 0, 2, 1];
        let member = canon_member("www.example.com", 1, &answer_rdata, 300);
        let ctx = SignCtx {
            kp: &kp_ex,
            rng: &rng_ex,
            key: &key_ex,
            now,
        };
        let rrsig = sign_set(&ctx, &wire_name("example.com"), 1, 3, &[member]);
        let initial = Sections {
            answers: vec![
                rec("www.example.com", 1, 300, answer_rdata),
                rec("www.example.com", 46, 300, rrsig),
                rec("example.com", 48, 86400, dnskey_rdata(&key_ex)),
            ],
            ..Default::default()
        };
        let fetcher = DsFailsFetcher {
            inner: MockFetcher::new(),
        };
        let verdict = validate_chain_to_root(
            &initial,
            std::slice::from_ref(&anchor),
            now,
            &fetcher,
            "www.example.com",
            1,
        );
        match verdict {
            ChainVerdict::Indeterminate(reason) => {
                assert!(reason.contains("DS fetch"), "{reason}");
            }
            other => panic!("expected DS fetch Indeterminate, got {other:?}"),
        }
    }

    /// D-54: CNAME walk guards — chains longer than the hop limit,
    /// malformed CNAME target rdata, and the direct-CNAME-query shape
    /// (the walked hops ARE the answer; no terminal RRset exists).
    #[test]
    fn chain_cname_walk_guards() {
        let now = 1_700_000_000;
        let (_, _, key) = gen_key();
        let anchor = TrustAnchor {
            name: ".".into(),
            key,
        };
        let anchors = [anchor];
        let fetcher = MockFetcher::new();

        // (a) Chain longer than the guard: 17 unsigned CNAME hops.
        let mut answers = Vec::new();
        for i in 0..17u8 {
            let from = format!("c{i}.test");
            let to = format!("c{}.test", i + 1);
            answers.push(rec(&from, 5, 300, wire_name(&to)));
        }
        let secs = Sections {
            answers,
            ..Default::default()
        };
        let verdict = validate_chain_to_root(&secs, &anchors, now, &fetcher, "c0.test", 1);
        assert!(
            matches!(verdict, ChainVerdict::Indeterminate(ref r) if r.contains("too long")),
            "{verdict:?}"
        );

        // (b) Malformed CNAME target rdata (label length runs past end).
        let secs = Sections {
            answers: vec![rec("www.test", 5, 300, vec![63])],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(&secs, &anchors, now, &fetcher, "www.test", 1);
        assert!(
            matches!(verdict, ChainVerdict::Indeterminate(ref r) if r.contains("malformed CNAME")),
            "{verdict:?}"
        );

        // (c) Direct CNAME query over an unsigned zone: the walked hops
        // are the answer → Insecure (accepted, not proven).
        let secs = Sections {
            answers: vec![rec("www.test", 5, 300, wire_name("target.test"))],
            ..Default::default()
        };
        let verdict = validate_chain_to_root(&secs, &anchors, now, &fetcher, "www.test", 5);
        assert_eq!(verdict, ChainVerdict::Insecure, "{verdict:?}");
    }
}
