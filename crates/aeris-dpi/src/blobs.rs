//! Slice 10c: blob collection — parity with `ApplyDefaultBlobs` /
//! `load_blob_to_collection` / `load_const_blob_to_collection`
//! (nfqws.c @ `b2be05b5b98`) and `MAX_BLOB_SIZE` (params.h:43).
//!
//! Ordering parity: `ApplyDefaultBlobs` runs BEFORE the option loop
//! (nfqws.c:2351), so the default blob names are registered first and
//! a user `--blob` colliding with a default name is a duplicate
//! error.
//!
//! ## Divergence 19 (default blobs are synthetic, clean room)
//!
//! The reference default blobs are copied byte arrays from upstream
//! (`fake_tls_clienthello_default[680]`, the factual HTTP request
//! string, the 620-byte QUIC pad). Aeris generates its own bytes with
//! the same SEMANTICS:
//!
//! - `fake_default_tls`: a structurally valid TLS ClientHello record
//!   carrying SNI `www.microsoft.com` (assembled here, structure
//!   verified by unit test — byte identity with the upstream array is
//!   NOT required);
//! - `fake_default_http`: the factual HTTP/1.1 request line and the
//!   standard public header values (factual data — header fields are
//!   functional constants, not creative expression);
//! - `fake_default_quic`: 620 bytes, first byte `0x40`, the rest
//!   zeros (parity of the reference pad construction).
//!
//! ## Divergence 20 (hex blob overflow is an explicit error)
//!
//! The reference silently truncates a hex literal longer than
//! `MAX_BLOB_SIZE` (parse_hex_str stops at the buffer end); Aeris
//! rejects the overflow with a typed error.
//!
//! The reference `BLOB_EXTRA_BYTES` (128) is a C `malloc` reservation
//! artifact (`size_buf`); a Rust `Vec<u8>` owns its capacity — no
//! equivalent needed (recorded here, not a behavioural divergence).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::error::DpiError;
use crate::lua::{BlobSource, BlobSpec};

/// Parity `MAX_BLOB_SIZE` (params.h:43): the upper bound of one blob.
pub const MAX_BLOB_SIZE: usize = 16_384;

/// One blob: name + content (parity `struct blob_item` without the C
/// `size_buf` reservation — see module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    name: String,
    data: Vec<u8>,
}

impl Blob {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    pub fn len(&self) -> usize {
        self.data.len()
    }
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Ordered blob collection (parity `blob_collection_head`: insertion
/// order preserved — defaults first, then user blobs).
#[derive(Clone, Debug, Default)]
pub struct BlobCollection {
    blobs: Vec<Blob>,
}

impl BlobCollection {
    /// Empty collection (no defaults applied).
    pub fn new() -> Self {
        Self::default()
    }

    /// Parity `ApplyDefaultBlobs` (nfqws.c:2015): the three default
    /// blobs in registration order (tls, http, quic). Divergence 19:
    /// synthetic bytes, semantic parity (module docs).
    pub fn with_defaults() -> Self {
        let mut c = Self::new();
        // registration order parity; defaults cannot collide with each
        // other (distinct names), so results are unwraps by construction
        c.add_const("fake_default_tls", default_tls_clienthello())
            .expect("unique default");
        c.add_const(
            "fake_default_http",
            default_http_request().as_bytes().to_vec(),
        )
        .expect("unique default");
        c.add_const("fake_default_quic", default_quic_pad())
            .expect("unique default");
        c
    }

    /// Parity `load_const_blob_to_collection`: duplicate name is an
    /// error, content is stored as-is.
    pub fn add_const(&mut self, name: &str, data: Vec<u8>) -> Result<(), DpiError> {
        if self.search_name(name).is_some() {
            return Err(DpiError::DuplicateBlob(name.to_owned()));
        }
        self.blobs.push(Blob {
            name: name.to_owned(),
            data,
        });
        Ok(())
    }

    /// Parity `load_blob_to_collection` for a user `--blob` spec
    /// (name/grammar already validated by [`crate::lua::parse_blob_spec`]).
    ///
    /// Ordering parity (reference): source accessibility/offset checks
    /// happen BEFORE the duplicate-name check; the content read happens
    /// after it.
    pub fn load_user_spec(&mut self, spec: &BlobSpec) -> Result<(), DpiError> {
        match &spec.source {
            BlobSource::Hex(literal) => {
                // parity is_hexstring: the `0x` prefix is guaranteed by
                // the parser; strip it and decode
                let hex = literal.strip_prefix("0x").unwrap_or(literal);
                let data = decode_hex_blob(&spec.name, hex)?;
                self.add_const(&spec.name, data)
            }
            BlobSource::File { path, offset } => {
                let offset = offset.unwrap_or(0);
                // parity file_size accessibility probe (before duplicate check)
                let fsize = fs_size(Path::new(path)).map_err(|_| DpiError::BlobFileUnreadable {
                    path: path.clone(),
                    offset: String::new(),
                })?;
                // parity: the offset bound is checked only for NON-EMPTY
                // files (`if (fsize)`); an empty file yields an empty blob
                // regardless of the offset
                if fsize > 0 && offset >= fsize {
                    return Err(DpiError::BlobFileUnreadable {
                        path: path.clone(),
                        offset: format!(" (offset {offset} is beyond file size {fsize})"),
                    });
                }
                // parity duplicate-name check (after accessibility)
                if self.search_name(&spec.name).is_some() {
                    return Err(DpiError::DuplicateBlob(spec.name.clone()));
                }
                // parity max_size: fsize - ofs for non-empty files,
                // MAX_BLOB_SIZE otherwise (the empty file then reads 0 bytes)
                let max_size = if fsize > 0 {
                    fsize - offset
                } else {
                    MAX_BLOB_SIZE as u64
                };
                let data = read_file_range(Path::new(path), offset, max_size).map_err(|_| {
                    DpiError::BlobFileUnreadable {
                        path: path.clone(),
                        offset: String::new(),
                    }
                })?;
                self.blobs.push(Blob {
                    name: spec.name.clone(),
                    data,
                });
                Ok(())
            }
        }
    }

    /// Parity `blob_collection_search_name`.
    pub fn search_name(&self, name: &str) -> Option<&Blob> {
        self.blobs.iter().find(|b| b.name == name)
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.search_name(name).map(|b| b.data.as_slice())
    }

    /// Iteration in registration order (parity `lua_init_blobs` walk:
    /// every blob becomes a Lua global string).
    pub fn iter(&self) -> impl Iterator<Item = &Blob> {
        self.blobs.iter()
    }

    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }
}

/// Stat-only file size (parity `file_size`: stat failure = inaccessible).
fn fs_size(path: &Path) -> std::io::Result<u64> {
    Ok(std::fs::metadata(path)?.len())
}

/// Parity `load_file` semantics: seek to `offset`, read at most
/// `max_size` bytes (short reads are fine — an empty file yields an
/// empty blob).
fn read_file_range(path: &Path, offset: u64, max_size: u64) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    if offset > 0 {
        file.seek(SeekFrom::Start(offset))?;
    }
    let mut data = Vec::new();
    file.by_ref().take(max_size).read_to_end(&mut data)?;
    Ok(data)
}

/// Parity `parse_hex_str` + the `load_file_or_exit` `!*size` check,
/// with divergence 20: overflow beyond `MAX_BLOB_SIZE` is an explicit
/// error instead of a silent truncation.
fn decode_hex_blob(name: &str, hex: &str) -> Result<Vec<u8>, DpiError> {
    let invalid = |reason| DpiError::BlobHexInvalid {
        name: name.to_owned(),
        reason,
    };
    if hex.is_empty() {
        // parity: `!*size` after parse_hex_str on an empty string
        return Err(invalid("empty hex string"));
    }
    if hex.len() & 1 != 0 {
        // parity parse_hex_byte: the trailing lone digit reads s[1]=='\0'
        return Err(invalid("odd number of hex digits"));
    }
    if hex.len() / 2 > MAX_BLOB_SIZE {
        // divergence 20 (reference truncates silently)
        return Err(invalid("exceeds MAX_BLOB_SIZE (16384)"));
    }
    let mut data = Vec::with_capacity(hex.len() / 2);
    let mut iter = hex.bytes();
    while let Some(hi) = iter.next() {
        let Some(lo) = iter.next() else {
            unreachable!("even length checked above");
        };
        let (Some(hi), Some(lo)) = (parse_hex_digit(hi), parse_hex_digit(lo)) else {
            return Err(invalid("invalid hex digit"));
        };
        data.push(hi << 4 | lo);
    }
    Ok(data)
}

/// Parity `parse_hex_digit`: `[0-9a-fA-F]` only.
fn parse_hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Default blobs (divergence 19 — synthetic bytes, semantic parity)
// ---------------------------------------------------------------------------

/// The factual HTTP/1.1 request the reference uses as its default
/// fake payload: standard request line + public header values
/// (factual data — parity per divergence 19).
fn default_http_request() -> &'static str {
    "GET / HTTP/1.1\r\nHost: www.iana.org\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/109.0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\nAccept-Encoding: gzip, deflate, br\r\n\r\n"
}

/// 620-byte QUIC long-header pad: first byte `0x40`, the rest zeros
/// (parity of the reference construction — nfqws.c:2020-2023).
fn default_quic_pad() -> Vec<u8> {
    let mut buf = vec![0u8; 620];
    buf[0] = 0x40;
    buf
}

/// A structurally valid TLS 1.0-record-wrapped ClientHello carrying
/// SNI `www.microsoft.com` (divergence 19: assembled here from the
/// public RFC 8446/8447/7627 structures and browser-typical field
/// values, NOT copied from the upstream byte array).
///
/// Browser-realistic shape (10g-16н D1: the previous 80-byte minimal
/// CH diverged from the reference 680-byte captured browser CH — the
/// last standing YouTube-divergence candidate): 32-byte session_id,
/// 12 cipher suites, the standard modern extension set (server_name,
/// extended_master_secret, supported_groups, ec_point_formats,
/// session_ticket, signature_algorithms, ALPN, supported_versions,
/// psk_key_exchange_modes, key_share x25519 + secp256r1) and a
/// trailing padding extension (type 21, the size is computed so the
/// TOTAL lands at exactly 680 bytes — the reference `blobs summary`
/// size, params.c:30). All multi-byte field values are deterministic
/// patterns: the fake blob for desync splitting carries no
/// cryptographic meaning, and `tls_mod rnd` overwrites the
/// random/session_id fields at runtime anyway.
///
/// `pub(crate)` (6г(ii-a)): the `tls_mod` tests reuse this exact
/// fixture as the fake TLS base.
pub(crate) fn default_tls_clienthello() -> Vec<u8> {
    // deterministic non-zero byte pattern (no cryptographic meaning)
    let pattern = |start: u8, mul: u8, add: u8, n: usize| -> Vec<u8> {
        (0..n)
            .map(|i| {
                start
                    .wrapping_add(i as u8)
                    .wrapping_mul(mul)
                    .wrapping_add(add)
            })
            .collect()
    };

    // -- extensions (browser-typical order) ---------------------------------
    let mut exts: Vec<u8> = Vec::new();
    macro_rules! ext {
        ($ty:expr, $data:expr) => {{
            let data: &[u8] = $data;
            exts.extend_from_slice(&($ty as u16).to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        }};
    }
    // server_name (0): one host_name entry
    let sni = b"www.microsoft.com";
    let mut name_list: Vec<u8> = vec![0x00]; // NameType: host_name
    name_list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    name_list.extend_from_slice(sni);
    let mut sni_data = (name_list.len() as u16).to_be_bytes().to_vec();
    sni_data.extend_from_slice(&name_list);
    ext!(0x0000, &sni_data);
    // extended_master_secret (4): empty (RFC 7627)
    ext!(0x0004, &[] as &[u8]);
    // supported_groups (10): x25519, secp256r1, secp384r1
    let mut groups: Vec<u8> = vec![0x00, 0x06];
    for g in [0x001du16, 0x0017, 0x0018] {
        groups.extend_from_slice(&g.to_be_bytes());
    }
    ext!(0x000a, &groups);
    // ec_point_formats (11): uncompressed only
    ext!(0x000b, &[0x01, 0x00]);
    // session_ticket (35): empty
    ext!(0x0023, &[] as &[u8]);
    // signature_algorithms (13): the standard modern set
    let mut sigs: Vec<u8> = vec![0x00, 0x18];
    for s in [
        0x0403u16, // ecdsa_secp256r1_sha256
        0x0503,    // ecdsa_secp384r1_sha384
        0x0603,    // ecdsa_secp521r1_sha512
        0x0804,    // rsa_pss_rsae_sha256
        0x0805,    // rsa_pss_rsae_sha384
        0x0806,    // rsa_pss_rsae_sha512
        0x0807,    // ed25519
        0x0808,    // ed448
        0x0401,    // rsa_pkcs1_sha256
        0x0501,    // rsa_pkcs1_sha384
        0x0601,    // rsa_pkcs1_sha512
        0x0201,    // rsa_pkcs1_sha1
    ] {
        sigs.extend_from_slice(&s.to_be_bytes());
    }
    ext!(0x000d, &sigs);
    // application_settings / ALPN (16): h2, http/1.1
    let mut alpn: Vec<u8> = vec![0x00, 0x0a];
    alpn.extend_from_slice(&[0x00, 0x02]);
    alpn.extend_from_slice(b"h2");
    alpn.extend_from_slice(&[0x00, 0x08]);
    alpn.extend_from_slice(b"http/1.1");
    ext!(0x0010, &alpn);
    // supported_versions (43): TLS 1.3 + TLS 1.2
    ext!(0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);
    // psk_key_exchange_modes (45): psk_dhe_ke only
    ext!(0x002d, &[0x01, 0x01]);
    // key_share (51): x25519 + secp256r1 (deterministic fake key
    // material — no cryptographic meaning)
    let x25519_key = pattern(3, 41, 9, 32);
    let mut p256_key = vec![0x04]; // uncompressed point
    p256_key.extend_from_slice(&pattern(5, 29, 13, 64));
    let mut ks: Vec<u8> = Vec::new();
    ks.extend_from_slice(&0x001du16.to_be_bytes());
    ks.extend_from_slice(&(x25519_key.len() as u16).to_be_bytes());
    ks.extend_from_slice(&x25519_key);
    ks.extend_from_slice(&0x0017u16.to_be_bytes());
    ks.extend_from_slice(&(p256_key.len() as u16).to_be_bytes());
    ks.extend_from_slice(&p256_key);
    let mut ks_data = (ks.len() as u16).to_be_bytes().to_vec();
    ks_data.extend_from_slice(&ks);
    ext!(0x0033, &ks_data);

    // -- ClientHello body ----------------------------------------------------
    let mut body: Vec<u8> = Vec::new();
    // legacy_version: TLS 1.2 (the record wrapper below says 1.0 like
    // the reference; servers key off the SNI extension, not the version)
    body.extend_from_slice(&[0x03, 0x03]);
    // random: 32 deterministic bytes
    body.extend_from_slice(&pattern(0, 37, 11, 32));
    // session_id: 32 bytes (browsers send a full-size session_id)
    body.push(32);
    body.extend_from_slice(&pattern(7, 23, 5, 32));
    // cipher_suites: 12 suites (TLS 1.3 + ECDHE/RSA + ChaCha20)
    body.extend_from_slice(&[0x00, 0x18]);
    for cs in [
        0x1301u16, // TLS_AES_128_GCM_SHA256
        0x1303,    // TLS_CHACHA20_POLY1305_SHA256
        0x1302,    // TLS_AES_256_GCM_SHA384
        0xc02b,    // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc02c,    // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xc02f,    // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc030,    // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xcca8,    // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xcca9,    // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0x009c,    // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x009d,    // TLS_RSA_WITH_AES_256_GCM_SHA384
        0xc013,    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    ] {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    // compression_methods: null
    body.extend_from_slice(&[0x01, 0x00]);
    // extensions: everything except the padding payload first, with a
    // 2-byte length placeholder patched below once the padding size is
    // known (body length does not depend on the padding VALUE)
    let ext_len_off = body.len();
    body.extend_from_slice(&[0x00, 0x00]); // placeholder
    body.extend_from_slice(&exts);

    // -- padding extension (type 21, trailing) sized to hit 680 total -------
    // total = 5 (record hdr) + 4 (handshake hdr) + body.len() + 4 (ext hdr) + pad
    const TARGET: usize = 680;
    let pad = TARGET
        .checked_sub(9 + body.len() + 4)
        .expect("680-byte target must exceed the assembled CH");
    // patch the extensions length: exts + the padding ext (4 + pad)
    let ext_total = (exts.len() + 4 + pad) as u16;
    body[ext_len_off..ext_len_off + 2].copy_from_slice(&ext_total.to_be_bytes());
    body.extend_from_slice(&0x0015u16.to_be_bytes()); // padding (21)
    body.extend_from_slice(&(pad as u16).to_be_bytes());
    body.resize(body.len() + pad, 0);

    // handshake header: type client_hello (1) + 24-bit length
    let mut handshake: Vec<u8> = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    // TLSPlaintext record: handshake content type, version 1.0 (the
    // reference array uses 0x03 0x01), 16-bit length
    let mut record: Vec<u8> = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    debug_assert_eq!(record.len(), TARGET);
    record
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aeris-dpi-10c-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn defaults_registered_first_in_order() {
        let c = BlobCollection::with_defaults();
        let names: Vec<&str> = c.iter().map(|b| b.name()).collect();
        assert_eq!(
            names,
            vec!["fake_default_tls", "fake_default_http", "fake_default_quic"]
        );
        assert_eq!(c.get("fake_default_quic").unwrap().len(), 620);
        assert_eq!(c.get("fake_default_quic").unwrap()[0], 0x40);
        assert!(
            c.get("fake_default_quic").unwrap()[1..]
                .iter()
                .all(|&b| b == 0)
        );
        // http blob starts with the factual request line
        let http = c.get("fake_default_http").unwrap();
        assert!(http.starts_with(b"GET / HTTP/1.1\r\n"));
        assert!(http.ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn tls_clienthello_structure() {
        let ch = default_tls_clienthello();
        // 10g-16н D1: the total matches the reference default size
        assert_eq!(ch.len(), 680);
        // TLSPlaintext record
        assert_eq!(ch[0], 0x16); // handshake content type
        assert_eq!(&ch[1..3], &[0x03, 0x01]); // record version 1.0
        let rec_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
        assert_eq!(rec_len, ch.len() - 5);
        // handshake header
        assert_eq!(ch[5], 0x01); // client_hello
        let hs_len = ((ch[6] as usize) << 16) | ((ch[7] as usize) << 8) | ch[8] as usize;
        assert_eq!(hs_len, ch.len() - 9);
        // ClientHello body
        let b = &ch[9..];
        assert_eq!(&b[0..2], &[0x03, 0x03]); // legacy_version
        // random: 32 synthetic bytes, non-zero by construction
        assert_ne!(&b[2..34], &[0u8; 32]);
        assert_eq!(b[34], 32); // session_id length (browsers send full-size)
        let cs_off = 35 + 32; // after the session_id bytes
        let cs_len = u16::from_be_bytes([b[cs_off], b[cs_off + 1]]) as usize;
        assert_eq!(cs_len, 24); // 12 cipher suites
        // compression_methods: null, right after the suites
        assert_eq!(b[cs_off + 2 + cs_len], 0x01);
        assert_eq!(b[cs_off + 3 + cs_len], 0x00);
        // extensions walk
        let mut pos = cs_off + 2 + cs_len + 2;
        let ext_total = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos + ext_total;
        let mut sni_found: Option<&[u8]> = None;
        let mut sv_found = false;
        let mut last_ext: Option<u16> = None;
        let mut pad_off = 0usize;
        let mut pad_len = 0usize;
        while pos < ext_end {
            let etype = u16::from_be_bytes([b[pos], b[pos + 1]]);
            let elen = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
            if etype == 21 {
                pad_off = pos + 4; // the padding data follows the length field
                pad_len = elen;
            }
            match etype {
                0x0000 => {
                    // server_name_list length, then the entry
                    let list_len = u16::from_be_bytes([b[pos + 4], b[pos + 5]]) as usize;
                    assert_eq!(b[pos + 6], 0x00); // host_name
                    let nlen = u16::from_be_bytes([b[pos + 7], b[pos + 8]]) as usize;
                    sni_found = Some(&b[pos + 9..pos + 9 + nlen]);
                    assert_eq!(list_len + 2, elen);
                }
                0x002b => {
                    // supported_versions: list byte + TLS 1.3 + TLS 1.2
                    assert_eq!(b[pos + 4], 0x04);
                    assert_eq!(&b[pos + 5..pos + 7], &[0x03, 0x04]);
                    assert_eq!(&b[pos + 7..pos + 9], &[0x03, 0x03]);
                    sv_found = true;
                }
                _ => {}
            }
            last_ext = Some(etype);
            pos += 4 + elen;
        }
        assert_eq!(pos, ext_end);
        assert_eq!(sni_found, Some(&b"www.microsoft.com"[..]));
        assert!(sv_found);
        // the padding extension (21) MUST be the trailing one (the
        // padencap parity gate requires it; desync_lua.rs)
        assert_eq!(last_ext, Some(21));
        // and its content is zeros, sized so the total hits 680
        assert!(pad_len > 0);
        assert_eq!(pad_off + pad_len, ext_end);
        assert!(b[pad_off..pad_off + pad_len].iter().all(|&z| z == 0));
    }

    #[test]
    fn user_blob_hex_parity() {
        let mut c = BlobCollection::new();
        // plain hex
        c.load_user_spec(&crate::lua::parse_blob_spec("gz:0x00000000").unwrap())
            .unwrap();
        assert_eq!(c.get("gz").unwrap(), &[0, 0, 0, 0]);
        // odd length -> error
        let e = c
            .load_user_spec(&crate::lua::parse_blob_spec("bad:0x123").unwrap())
            .unwrap_err();
        assert!(matches!(e, DpiError::BlobHexInvalid { .. }));
        // empty hex -> error (parity `!*size`)
        let e = c
            .load_user_spec(&crate::lua::parse_blob_spec("bad2:0x").unwrap())
            .unwrap_err();
        assert!(matches!(e, DpiError::BlobHexInvalid { .. }));
        // invalid digit -> error
        let e = c
            .load_user_spec(&crate::lua::parse_blob_spec("bad3:0xzz").unwrap())
            .unwrap_err();
        assert!(matches!(e, DpiError::BlobHexInvalid { .. }));
        // divergence 20: overflow is an explicit error
        let big = "ab".repeat(MAX_BLOB_SIZE + 1);
        let e = c
            .load_user_spec(&crate::lua::parse_blob_spec(&format!("big:0x{big}")).unwrap())
            .unwrap_err();
        assert!(matches!(e, DpiError::BlobHexInvalid { .. }));
        // exactly MAX_BLOB_SIZE is fine
        let max = "ab".repeat(MAX_BLOB_SIZE);
        c.load_user_spec(&crate::lua::parse_blob_spec(&format!("maxblob:0x{max}")).unwrap())
            .unwrap();
        assert_eq!(c.get("maxblob").unwrap().len(), MAX_BLOB_SIZE);
    }

    #[test]
    fn duplicate_names_rejected_including_against_defaults() {
        let mut c = BlobCollection::with_defaults();
        // user blob colliding with a default (parity: defaults are
        // registered before user options)
        let e = c
            .load_user_spec(&crate::lua::parse_blob_spec("fake_default_quic:0x01").unwrap())
            .unwrap_err();
        assert!(matches!(e, DpiError::DuplicateBlob(n) if n == "fake_default_quic"));
        // duplicate among user blobs
        c.load_user_spec(&crate::lua::parse_blob_spec("mine:0x01").unwrap())
            .unwrap();
        let e = c
            .load_user_spec(&crate::lua::parse_blob_spec("mine:0x02").unwrap())
            .unwrap_err();
        assert!(matches!(e, DpiError::DuplicateBlob(n) if n == "mine"));
    }

    #[test]
    fn user_blob_file_parity() {
        let dir = temp_dir("blob-file");
        // file with content + offset
        let path = dir.join("data.bin");
        let mut f = File::create(&path).unwrap();
        f.write_all(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]).unwrap();
        drop(f);
        let mut c = BlobCollection::new();
        // bare file: whole content
        c.load_user_spec(
            &crate::lua::parse_blob_spec(&format!("whole:@{}", path.display())).unwrap(),
        )
        .unwrap();
        assert_eq!(
            c.get("whole").unwrap(),
            &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
        );
        // +ofs@file: offset slice up to EOF
        c.load_user_spec(
            &crate::lua::parse_blob_spec(&format!("slice:+2@{}", path.display())).unwrap(),
        )
        .unwrap();
        assert_eq!(c.get("slice").unwrap(), &[0xCC, 0xDD, 0xEE, 0xFF]);
        // offset beyond file size -> typed error (parity message shape)
        let e = c
            .load_user_spec(
                &crate::lua::parse_blob_spec(&format!("oob:+99@{}", path.display())).unwrap(),
            )
            .unwrap_err();
        assert!(matches!(e, DpiError::BlobFileUnreadable { .. }));
        // missing file -> typed error
        let e = c
            .load_user_spec(
                &crate::lua::parse_blob_spec("nofile:@definitely-missing-10c.bin").unwrap(),
            )
            .unwrap_err();
        assert!(matches!(e, DpiError::BlobFileUnreadable { .. }));
        // empty file -> EMPTY blob, no error (parity)
        let empty = dir.join("empty.bin");
        File::create(&empty).unwrap();
        c.load_user_spec(
            &crate::lua::parse_blob_spec(&format!("empty:@{}", empty.display())).unwrap(),
        )
        .unwrap();
        assert_eq!(c.get("empty").unwrap(), &[] as &[u8]);
        // offset on an EMPTY file is not checked (parity `if (fsize)`)
        c.load_user_spec(
            &crate::lua::parse_blob_spec(&format!("emptyofs:+5@{}", empty.display())).unwrap(),
        )
        .unwrap();
        assert_eq!(c.get("emptyofs").unwrap(), &[] as &[u8]);
        std::fs::remove_dir_all(&dir).ok();
    }
}
