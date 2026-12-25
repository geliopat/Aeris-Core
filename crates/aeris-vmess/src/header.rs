//! VMess request header: plaintext layout, AEAD envelope, legacy CFB wrapper,
//! and the handshake encoders/decoders.
//!
//! Plaintext header layout (verified against sing-vmess `encodeHeader` and
//! service-side parsing):
//!
//! ```text
//! [0]      version = 1
//! [1:17]   request nonce (body nonce base, "IV" field)
//! [17:33]  request key (body key, "key" field)
//! [33]     response header (random byte echoed by the server)
//! [34]     option
//! [35]     (padding_len << 4) | security
//! [36]     reserved = 0
//! [37]     command
//! [38..]   addrport (port-first) when command != Mux
//! ..       padding (padding_len random bytes, content unchecked)
//! [last4]  FNV-1a over everything before it
//! ```
//!
//! AEAD envelope wire (alterId == 0):
//! `authID(16) ‖ sealedLen(18) ‖ connNonce(8) ‖ sealedHeader(headerLen+16)`.
//!
//! Legacy wire (alterId > 0):
//! `HMAC-MD5(alterKey, BE64(ts))(16) ‖ CFB128(cmdKey, MD5(BE64(ts)×4))(header)`.

use crate::address::{self, Address};
use crate::crypto::Cfb128;
use crate::hash::fnv1a32;
use crate::kdf::{
    self, SALT_HEADER_AEAD_IV, SALT_HEADER_AEAD_KEY, SALT_HEADER_LEN_AEAD_IV,
    SALT_HEADER_LEN_AEAD_KEY,
};
use crate::{Error, ErrorKind, Result, VERSION};

/// Fixed plaintext header size before the address section.
const FIXED_HEADER_LEN: usize = 38;

/// Parsed plaintext VMess request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    /// Protocol version (must be [`VERSION`](crate::VERSION)).
    pub version: u8,
    /// Request nonce — also the body nonce base (bytes 2..12 feed chunk nonces).
    pub request_nonce: [u8; 16],
    /// Request key — also the body key.
    pub request_key: [u8; 16],
    /// Random response-header byte the server echoes back.
    pub response_header: u8,
    /// Option byte (chunk-stream/mask/global-padding/authenticated-length).
    pub option: u8,
    /// Padding length appended after the address (0..=15).
    pub padding_len: usize,
    /// Security type byte (1/3/4/5).
    pub security: u8,
    /// Command byte (TCP=1/UDP=2/Mux=3).
    pub command: u8,
    /// Destination port (zero for Mux commands).
    pub port: u16,
    /// Destination address (none for Mux commands).
    pub address: Option<Address>,
    /// Raw padding bytes (content is not validated by the reference).
    pub padding: Vec<u8>,
}

impl RequestHeader {
    /// Compute the option byte exactly like `dialRaw` (reference semantics).
    ///
    /// * none + TCP → 0; none + UDP → 1
    /// * legacy → 1 (global padding / authenticated length ignored)
    /// * gcm/chacha → 5 | (gp ? 8 : 0) | (al ? 16 : 0)
    pub fn compute_option(
        security: u8,
        command: u8,
        global_padding: bool,
        authenticated_length: bool,
    ) -> u8 {
        match security {
            // SecurityTypeNone (5)
            5 => {
                if command == crate::COMMAND_UDP {
                    crate::OPT_CHUNK_STREAM
                } else {
                    0
                }
            }
            // SecurityTypeLegacy (1)
            1 => crate::OPT_CHUNK_STREAM,
            // SecurityTypeAes128Gcm (3) / SecurityTypeChacha20Poly1305 (4)
            _ => {
                let mut option = crate::OPT_CHUNK_STREAM | crate::OPT_CHUNK_MASK;
                if global_padding {
                    option |= crate::OPT_GLOBAL_PADDING;
                }
                if authenticated_length {
                    option |= crate::OPT_AUTHENTICATED_LENGTH;
                }
                option
            }
        }
    }

    /// Whether the reference enables read buffering for this header
    /// (`(option&1 != 0 && command == TCP) || command == Mux`).
    pub fn read_buffered(&self) -> bool {
        (self.option & crate::OPT_CHUNK_STREAM != 0 && self.command == crate::COMMAND_TCP)
            || self.command == crate::COMMAND_MUX
    }

    /// Serialize the plaintext header including the FNV-1a trailer.
    pub fn to_plain_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_HEADER_LEN + 64);
        out.push(self.version);
        out.extend_from_slice(&self.request_nonce);
        out.extend_from_slice(&self.request_key);
        out.push(self.response_header);
        out.push(self.option);
        out.push(((self.padding_len as u8) << 4) | self.security);
        out.push(0); // reserved
        out.push(self.command);
        if self.command != crate::COMMAND_MUX
            && let Some(addr) = &self.address
        {
            address::write_addrport(&mut out, self.port, addr);
        }
        out.extend_from_slice(&self.padding);
        let hash = fnv1a32(&out);
        out.extend_from_slice(&hash.to_be_bytes());
        out
    }

    /// Parse a plaintext header (with FNV trailer) from `buf`.
    ///
    /// Returns `(consumed, header)`. The FNV trailer is verified (fail-closed);
    /// the reference server does not verify it, but a mismatch indicates a
    /// corrupted/malformed header.
    pub fn from_plain_bytes(buf: &[u8]) -> Result<(usize, Self)> {
        if buf.len() < FIXED_HEADER_LEN + 4 {
            return Err(Error::new(ErrorKind::Truncated, "vmess header minimum"));
        }
        let version = buf[0];
        if version != VERSION {
            return Err(Error::new(ErrorKind::BadVersion, "vmess header version"));
        }
        let mut request_nonce = [0u8; 16];
        request_nonce.copy_from_slice(&buf[1..17]);
        let mut request_key = [0u8; 16];
        request_key.copy_from_slice(&buf[17..33]);
        let response_header = buf[33];
        let option = buf[34];
        let pad_sec = buf[35];
        let padding_len = (pad_sec >> 4) as usize;
        let security = pad_sec & 0x0F;
        // buf[36] reserved — ignored (reference ignores it too).
        let command = buf[37];

        let mut pos = FIXED_HEADER_LEN;
        let mut port = 0u16;
        let mut address = None;
        if command != crate::COMMAND_MUX {
            let (consumed, p, a) = address::read_addrport(buf, pos)?;
            pos += consumed;
            port = p;
            address = Some(a);
        }
        if buf.len() < pos + padding_len + 4 {
            return Err(Error::new(
                ErrorKind::Truncated,
                "vmess header padding/trailer",
            ));
        }
        let padding = buf[pos..pos + padding_len].to_vec();
        pos += padding_len;
        let trailer = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        pos += 4;
        let computed = fnv1a32(&buf[..pos - 4]);
        if computed != trailer {
            return Err(Error::new(
                ErrorKind::BadHeaderChecksum,
                "vmess header fnv trailer",
            ));
        }

        Ok((
            pos,
            Self {
                version,
                request_nonce,
                request_key,
                response_header,
                option,
                padding_len,
                security,
                command,
                port,
                address,
                padding,
            },
        ))
    }
}

// ---------------------------------------------------------------------------
// Handshake encoding
// ---------------------------------------------------------------------------

/// Explicit handshake inputs: protocol fields plus all randomness.
///
/// Production sessions fill this from the OS CSPRNG and system clock; tests
/// use fixed values from the oracle fixtures (deterministic replays).
#[derive(Debug, Clone)]
pub struct HandshakeInputs<'a> {
    /// Command key (`MD5(uuid ‖ cmd-suffix)`).
    pub cmd_key: &'a [u8; 16],
    /// Alter-id derivation key (legacy path only).
    pub alter_key: &'a [u8; 16],
    /// Resolved security byte (1/3/4/5).
    pub security: u8,
    /// Command byte (1/2/3).
    pub command: u8,
    /// Destination port.
    pub port: u16,
    /// Destination address (ignored for Mux).
    pub address: &'a Address,
    /// Global padding flag (gcm/chacha only).
    pub global_padding: bool,
    /// Authenticated length flag (gcm/chacha only).
    pub authenticated_length: bool,
    /// Unix time for authID / legacy id-prefix (single value per handshake).
    pub unix_time: i64,
    /// 4 random bytes inside the authID block.
    pub auth_rand4: [u8; 4],
    /// 8 random connection-nonce bytes (AEAD envelope only).
    pub conn_nonce: [u8; 8],
    /// 16 random request key bytes (header key field = body key).
    pub request_key: [u8; 16],
    /// 16 random request nonce bytes (header IV field = body nonce base).
    pub request_nonce: [u8; 16],
    /// 1 random response-header byte.
    pub response_header: u8,
    /// Random padding bytes, length 0..=15 (`mRand.Intn(16)` in the reference).
    pub padding: &'a [u8],
}

impl<'a> HandshakeInputs<'a> {
    /// Build the plaintext header from these inputs.
    fn build_header(&self) -> RequestHeader {
        let option = RequestHeader::compute_option(
            self.security,
            self.command,
            self.global_padding,
            self.authenticated_length,
        );
        RequestHeader {
            version: VERSION,
            request_nonce: self.request_nonce,
            request_key: self.request_key,
            response_header: self.response_header,
            option,
            padding_len: self.padding.len(),
            security: self.security,
            command: self.command,
            port: self.port,
            address: if self.command == crate::COMMAND_MUX {
                None
            } else {
                Some(self.address.clone())
            },
            padding: self.padding.to_vec(),
        }
    }
}

/// Encode the AEAD-branch handshake (alterId == 0):
/// `authID(16) ‖ sealedLen(18) ‖ connNonce(8) ‖ sealedHeader(headerLen+16)`.
pub fn encode_handshake_aead(inputs: &HandshakeInputs<'_>) -> Result<Vec<u8>> {
    let header = inputs.build_header();
    let plain = header.to_plain_bytes();
    let header_len = plain.len();

    let auth_id = kdf::build_auth_id(inputs.cmd_key, inputs.unix_time, &inputs.auth_rand4)?;

    // lengthKey/lengthNonce over path [authID, connNonce]
    let path: &[&[u8]] = &[&auth_id, &inputs.conn_nonce];
    let length_key = &kdf::kdf(inputs.cmd_key, SALT_HEADER_LEN_AEAD_KEY, path)[..16];
    let length_nonce = &kdf::kdf(inputs.cmd_key, SALT_HEADER_LEN_AEAD_IV, path)[..12];
    let sealed_len = crate::crypto::aead_seal(
        crate::crypto::AeadAlgorithm::Aes128Gcm,
        length_key,
        length_nonce,
        &auth_id,
        &(header_len as u16).to_be_bytes(),
    )?;

    let header_key = &kdf::kdf(inputs.cmd_key, SALT_HEADER_AEAD_KEY, path)[..16];
    let header_nonce = &kdf::kdf(inputs.cmd_key, SALT_HEADER_AEAD_IV, path)[..12];
    let sealed_header = crate::crypto::aead_seal(
        crate::crypto::AeadAlgorithm::Aes128Gcm,
        header_key,
        header_nonce,
        &auth_id,
        &plain,
    )?;

    let mut wire = Vec::with_capacity(16 + sealed_len.len() + 8 + sealed_header.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&sealed_len);
    wire.extend_from_slice(&inputs.conn_nonce);
    wire.extend_from_slice(&sealed_header);
    Ok(wire)
}

/// Encode the legacy-branch handshake (alterId > 0):
/// `HMAC-MD5(alterKey, BE64(ts))(16) ‖ CFB128(cmdKey, MD5(BE64(ts)×4))(header)`.
///
/// Note: the reference ignores global padding / authenticated length on the
/// legacy path (option byte is always 1).
pub fn encode_handshake_legacy(inputs: &HandshakeInputs<'_>) -> Result<Vec<u8>> {
    let header = inputs.build_header();
    let mut plain = header.to_plain_bytes();

    let id_prefix = kdf::legacy_id_prefix(inputs.alter_key, inputs.unix_time);
    let iv = kdf::legacy_header_iv(inputs.unix_time);
    let mut stream = Cfb128::new_encrypt(inputs.cmd_key, &iv);
    stream.process(&mut plain);

    let mut wire = Vec::with_capacity(16 + plain.len());
    wire.extend_from_slice(&id_prefix);
    wire.extend_from_slice(&plain);
    Ok(wire)
}

// ---------------------------------------------------------------------------
// Handshake decoding (client-side test replays / future server use)
// ---------------------------------------------------------------------------

/// Decoded handshake result.
#[derive(Debug, Clone)]
pub struct DecodedHandshake {
    /// Parsed plaintext header.
    pub header: RequestHeader,
    /// Total bytes consumed from the wire (envelope + header).
    pub consumed: usize,
    /// Legacy id-prefix bytes (AEAD branch: the authID block).
    pub prefix: Vec<u8>,
    /// Unix time recovered from the authID (AEAD branch only; `None` legacy).
    pub auth_time: Option<i64>,
}

/// Decode an AEAD-branch handshake from `buf`.
///
/// Structural only: the authID timestamp window/replay checks are server-side
/// policy and deliberately absent here (fixtures use historical timestamps).
pub fn decode_handshake_aead(cmd_key: &[u8; 16], buf: &[u8]) -> Result<DecodedHandshake> {
    if buf.len() < 16 + 18 + 8 {
        return Err(Error::new(ErrorKind::Truncated, "aead handshake minimum"));
    }
    let auth_id: [u8; 16] = buf[..16].try_into().expect("16 bytes");
    let sealed_len = &buf[16..34];
    let conn_nonce = &buf[34..42];

    let path: &[&[u8]] = &[&auth_id, conn_nonce];
    let length_key = &kdf::kdf(cmd_key, SALT_HEADER_LEN_AEAD_KEY, path)[..16];
    let length_nonce = &kdf::kdf(cmd_key, SALT_HEADER_LEN_AEAD_IV, path)[..12];
    let len_plain = crate::crypto::aead_open(
        crate::crypto::AeadAlgorithm::Aes128Gcm,
        length_key,
        length_nonce,
        &auth_id,
        sealed_len,
    )?;
    // J (D-54 б3 с2): unreachable — sealed_len is a fixed 18-byte slice, so
    // a valid GCM open always yields exactly 2 plaintext bytes; the check is
    // defensive fidelity for the variable-length reference reader.
    if len_plain.len() != 2 {
        return Err(Error::new(
            ErrorKind::BadChunkLength,
            "sealed header length field",
        ));
    }
    let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

    if buf.len() < 42 + header_len + crate::CIPHER_OVERHEAD {
        return Err(Error::new(ErrorKind::Truncated, "sealed header body"));
    }
    let header_key = &kdf::kdf(cmd_key, SALT_HEADER_AEAD_KEY, path)[..16];
    let header_nonce = &kdf::kdf(cmd_key, SALT_HEADER_AEAD_IV, path)[..12];
    let plain = crate::crypto::aead_open(
        crate::crypto::AeadAlgorithm::Aes128Gcm,
        header_key,
        header_nonce,
        &auth_id,
        &buf[42..42 + header_len + crate::CIPHER_OVERHEAD],
    )?;

    let (consumed, header) = RequestHeader::from_plain_bytes(&plain)?;
    if consumed != plain.len() {
        return Err(Error::new(
            ErrorKind::BadHeaderChecksum,
            "header length mismatch",
        ));
    }

    // Recover the timestamp for diagnostics/tests (CRC already validated by
    // the caller path if needed; here we just decode the block).
    let auth_time = kdf::open_auth_id(cmd_key, &auth_id)
        .map(|p| i64::from_be_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]));

    Ok(DecodedHandshake {
        header,
        consumed: 42 + header_len + crate::CIPHER_OVERHEAD,
        prefix: auth_id.to_vec(),
        auth_time,
    })
}

/// Decode a legacy-branch handshake from `buf`.
///
/// The id-prefix is verified against `(alter_key, unix_time)`; the CFB header
/// stream is decrypted with `MD5(BE64(ts)×4)` as IV. The whole available
/// region is decrypted in one sequential pass — only the header prefix is
/// parsed (trailing body bytes belong to the separate body CFB stream and are
/// ignored here).
pub fn decode_handshake_legacy(
    cmd_key: &[u8; 16],
    buf: &[u8],
    alter_key: &[u8; 16],
    unix_time: i64,
) -> Result<DecodedHandshake> {
    if buf.len() < 16 + FIXED_HEADER_LEN + 4 {
        return Err(Error::new(ErrorKind::Truncated, "legacy handshake minimum"));
    }
    let expected = kdf::legacy_id_prefix(alter_key, unix_time);
    if expected != buf[..16] {
        return Err(Error::new(ErrorKind::BadHeaderChecksum, "legacy id-prefix"));
    }

    let iv = kdf::legacy_header_iv(unix_time);
    let mut stream = Cfb128::new_decrypt(cmd_key, &iv);
    let mut plain = buf[16..].to_vec();
    stream.process(&mut plain);

    let (consumed, header) = RequestHeader::from_plain_bytes(&plain)?;
    Ok(DecodedHandshake {
        header,
        consumed: 16 + consumed,
        prefix: buf[..16].to_vec(),
        auth_time: Some(unix_time),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// chunk-stream | chunk-mask base option (reference `dialRaw` default).
    const STREAM_MASK: u8 = crate::OPT_CHUNK_STREAM | crate::OPT_CHUNK_MASK;

    /// Fixed test handshake inputs (fixture constants; no secret material).
    fn std_inputs<'a>(
        cmd_key: &'a [u8; 16],
        alter_key: &'a [u8; 16],
        address: &'a Address,
        command: u8,
        security: u8,
    ) -> HandshakeInputs<'a> {
        HandshakeInputs {
            cmd_key,
            alter_key,
            security,
            command,
            port: 443,
            address,
            global_padding: false,
            authenticated_length: false,
            unix_time: 1_735_000_000,
            auth_rand4: [0xde, 0xad, 0xbe, 0xef],
            conn_nonce: [1u8; 8],
            request_key: [0u8; 16],
            request_nonce: [0u8; 16],
            response_header: 0x5a,
            padding: b"",
        }
    }

    fn hdr(command: u8, option: u8) -> RequestHeader {
        RequestHeader {
            version: VERSION,
            request_nonce: [0u8; 16],
            request_key: [0u8; 16],
            response_header: 0x5a,
            option,
            padding_len: 0,
            security: 3,
            command,
            port: 443,
            address: Some(Address::V4([1, 2, 3, 4])),
            padding: Vec::new(),
        }
    }

    #[test]
    fn compute_option_matrix() {
        // none (5): TCP raw, UDP chunked; gp/al never apply to none.
        assert_eq!(
            RequestHeader::compute_option(5, crate::COMMAND_TCP, false, false),
            0
        );
        assert_eq!(
            RequestHeader::compute_option(5, crate::COMMAND_UDP, true, true),
            crate::OPT_CHUNK_STREAM
        );
        // legacy (1): always chunk-stream regardless of gp/al.
        assert_eq!(
            RequestHeader::compute_option(1, crate::COMMAND_TCP, true, true),
            crate::OPT_CHUNK_STREAM
        );
        // gcm (3) / chacha (4): chunk|mask base + optional gp/al.
        assert_eq!(
            RequestHeader::compute_option(3, crate::COMMAND_TCP, false, false),
            STREAM_MASK
        );
        assert_eq!(
            RequestHeader::compute_option(4, crate::COMMAND_UDP, true, false),
            STREAM_MASK | crate::OPT_GLOBAL_PADDING
        );
        assert_eq!(
            RequestHeader::compute_option(3, crate::COMMAND_MUX, false, true),
            STREAM_MASK | crate::OPT_AUTHENTICATED_LENGTH
        );
        assert_eq!(
            RequestHeader::compute_option(4, crate::COMMAND_TCP, true, true),
            STREAM_MASK | crate::OPT_GLOBAL_PADDING | crate::OPT_AUTHENTICATED_LENGTH
        );
    }

    #[test]
    fn read_buffered_reference_rule() {
        // (option&1 != 0 && command == TCP) || command == Mux
        assert!(hdr(crate::COMMAND_TCP, crate::OPT_CHUNK_STREAM).read_buffered());
        assert!(!hdr(crate::COMMAND_TCP, 0).read_buffered());
        assert!(!hdr(crate::COMMAND_UDP, crate::OPT_CHUNK_STREAM).read_buffered());
        assert!(hdr(crate::COMMAND_MUX, 0).read_buffered());
        assert!(hdr(crate::COMMAND_MUX, crate::OPT_CHUNK_STREAM).read_buffered());
    }

    #[test]
    fn plain_header_parse_fail_closed() {
        // Below the fixed minimum (38 + 4 trailer).
        assert_eq!(
            RequestHeader::from_plain_bytes(&[0u8; 41])
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        // Bad version byte (checked before any field parsing).
        let buf = vec![0u8; 42];
        assert_eq!(
            RequestHeader::from_plain_bytes(&buf).unwrap_err().kind(),
            ErrorKind::BadVersion
        );

        // A valid v4 header, then corrupted variants.
        let valid = hdr(crate::COMMAND_TCP, STREAM_MASK).to_plain_bytes();
        // Trailer truncated.
        let truncated = &valid[..valid.len() - 2];
        assert_eq!(
            RequestHeader::from_plain_bytes(truncated)
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        // FNV trailer corrupted.
        let mut bad = valid.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert_eq!(
            RequestHeader::from_plain_bytes(&bad).unwrap_err().kind(),
            ErrorKind::BadHeaderChecksum
        );
        // Round-trip: consumed covers the whole buffer, fields preserved.
        let (consumed, parsed) = RequestHeader::from_plain_bytes(&valid).unwrap();
        assert_eq!(consumed, valid.len());
        assert_eq!(parsed, hdr(crate::COMMAND_TCP, STREAM_MASK));
    }

    #[test]
    fn mux_handshake_omits_address() {
        let cmd_key = [0x42u8; 16];
        let alter_key = [0x24u8; 16];
        // The mux header carries no address/port; the encoder must drop the
        // address field even though the inputs carry a destination.
        let dummy = Address::V4([9, 9, 9, 9]);
        let inputs = std_inputs(&cmd_key, &alter_key, &dummy, crate::COMMAND_MUX, 3);
        let wire = encode_handshake_aead(&inputs).unwrap();
        let decoded = decode_handshake_aead(&cmd_key, &wire).unwrap();
        assert_eq!(decoded.header.command, crate::COMMAND_MUX);
        assert_eq!(decoded.header.address, None);
        assert_eq!(decoded.header.port, 0);
        assert_eq!(decoded.consumed, wire.len());

        // Legacy branch drops the address as well.
        let inputs = std_inputs(&cmd_key, &alter_key, &dummy, crate::COMMAND_MUX, 1);
        let wire = encode_handshake_legacy(&inputs).unwrap();
        let decoded =
            decode_handshake_legacy(&cmd_key, &wire, &alter_key, inputs.unix_time).unwrap();
        assert_eq!(decoded.header.command, crate::COMMAND_MUX);
        assert_eq!(decoded.header.address, None);
    }

    #[test]
    fn aead_handshake_decode_fail_closed() {
        let cmd_key = [0x42u8; 16];
        // Below the envelope minimum: authID(16) + sealedLen(18) + connNonce(8).
        assert_eq!(
            decode_handshake_aead(&cmd_key, &[0u8; 41])
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );

        let dest = Address::V4([1, 2, 3, 4]);
        let alter_key = [0x24u8; 16];
        let inputs = std_inputs(&cmd_key, &alter_key, &dest, crate::COMMAND_TCP, 3);
        let wire = encode_handshake_aead(&inputs).unwrap();

        // Valid decode baseline (also pins the sealed-header offset).
        let good = decode_handshake_aead(&cmd_key, &wire).unwrap();
        let header_len = good.consumed - 42 - crate::CIPHER_OVERHEAD;

        // Sealed-header body truncated below header_len + tag.
        let truncated = &wire[..42 + header_len + 8];
        assert_eq!(
            decode_handshake_aead(&cmd_key, truncated)
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );

        // Corrupted length seal → AEAD auth failure propagates.
        let mut bad = wire.clone();
        bad[20] ^= 0xFF;
        assert_eq!(
            decode_handshake_aead(&cmd_key, &bad).unwrap_err().kind(),
            ErrorKind::AuthFailed
        );

        // Header seal whose plaintext trails the header with junk bytes:
        // re-seal both layers under the same authID/connNonce path so the
        // declared length covers header + junk; the parser consumes less
        // than the sealed plaintext → length mismatch.
        let auth_id: [u8; 16] = wire[..16].try_into().unwrap();
        let conn_nonce = &wire[34..42];
        let path: &[&[u8]] = &[&auth_id, conn_nonce];
        let len_key = &kdf::kdf(&cmd_key, SALT_HEADER_LEN_AEAD_KEY, path)[..16];
        let len_nonce = &kdf::kdf(&cmd_key, SALT_HEADER_LEN_AEAD_IV, path)[..12];
        let mut plain = inputs.build_header().to_plain_bytes();
        plain.extend_from_slice(b"junk");
        let declared = plain.len();
        let len_seal = crate::crypto::aead_seal(
            crate::crypto::AeadAlgorithm::Aes128Gcm,
            len_key,
            len_nonce,
            &auth_id,
            &(declared as u16).to_be_bytes(),
        )
        .unwrap();
        let hdr_key = &kdf::kdf(&cmd_key, SALT_HEADER_AEAD_KEY, path)[..16];
        let hdr_nonce = &kdf::kdf(&cmd_key, SALT_HEADER_AEAD_IV, path)[..12];
        let hdr_seal = crate::crypto::aead_seal(
            crate::crypto::AeadAlgorithm::Aes128Gcm,
            hdr_key,
            hdr_nonce,
            &auth_id,
            &plain,
        )
        .unwrap();
        let mut bad = Vec::new();
        bad.extend_from_slice(&auth_id);
        bad.extend_from_slice(&len_seal);
        bad.extend_from_slice(conn_nonce);
        bad.extend_from_slice(&hdr_seal);
        assert_eq!(
            decode_handshake_aead(&cmd_key, &bad).unwrap_err().kind(),
            ErrorKind::BadHeaderChecksum
        );
    }

    #[test]
    fn legacy_handshake_decode_fail_closed() {
        let cmd_key = [0x42u8; 16];
        let alter_key = [0x24u8; 16];
        // Below the minimum: id-prefix(16) + fixed header(38) + trailer(4).
        assert_eq!(
            decode_handshake_legacy(&cmd_key, &[0u8; 57], &alter_key, 0)
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );

        let dest = Address::V4([1, 2, 3, 4]);
        let inputs = std_inputs(&cmd_key, &alter_key, &dest, crate::COMMAND_TCP, 1);
        let wire = encode_handshake_legacy(&inputs).unwrap();
        // Valid baseline.
        let good = decode_handshake_legacy(&cmd_key, &wire, &alter_key, inputs.unix_time).unwrap();
        assert_eq!(good.consumed, wire.len());
        assert_eq!(good.auth_time, Some(inputs.unix_time));
        assert_eq!(good.prefix, wire[..16].to_vec());

        // Corrupted id-prefix byte.
        let mut bad = wire.clone();
        bad[0] ^= 0xFF;
        assert_eq!(
            decode_handshake_legacy(&cmd_key, &bad, &alter_key, inputs.unix_time)
                .unwrap_err()
                .kind(),
            ErrorKind::BadHeaderChecksum
        );
        // Wrong alter key → different expected prefix.
        let other_alter = [0xFFu8; 16];
        assert_eq!(
            decode_handshake_legacy(&cmd_key, &wire, &other_alter, inputs.unix_time)
                .unwrap_err()
                .kind(),
            ErrorKind::BadHeaderChecksum
        );
    }
}
