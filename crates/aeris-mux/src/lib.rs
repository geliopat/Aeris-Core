//! `aeris-mux` — the VLESS multiplex (XMUX) frame codec.
//!
//! Clean-room implementation of the Xray `proxy/vless/multiplex` wire format
//! (baseline `f964526`, `frame.go` + `writer.go` + `common/protocol/address.go`,
//! `common/xudp/xudp.go`). No code is copied; only the observed wire semantics
//! are reproduced (D-26, clean room).
//!
//! # Frame layout (confirmed byte-for-byte against Xray `frame_test.go` vectors)
//!
//! ```text
//! [2 bytes] meta_len            (big-endian; length of the metadata block that follows)
//! [meta_len bytes]
//!   [2 bytes] session_id        (big-endian)
//!   [1 byte ] status            (1=New, 2=Keep, 3=End, 4=KeepAlive)
//!   [1 byte ] options           (bit0=Data, bit1=Error)
//!   -- status == New:
//!     [1 byte ] network         (1=TCP, 2=UDP)
//!     [addrport]                (port 2 BE + family 1 + address bytes)
//!     -- inbound present: source (network + addrport), then local (network + addrport);
//!        absent endpoints simply do not emit bytes (the reference breaks the loop).
//!     -- else if UDP target: [8 bytes] global_id
//!   -- status != New and a UDP target is present: network(UDP) + addrport
//! -- options has Data:
//!   [2 bytes] data_len          (big-endian)
//!   [data_len bytes] payload
//! ```
//!
//! The address block is the shared XUDP `PortThenAddress` layout reused from
//! [`aeris_vless::encode_addrport`] / [`aeris_vless::decode_addrport`] (no
//! duplicated address encoding).
//!
//! Secrets are never logged; errors carry only structural descriptions.

#![forbid(unsafe_code)]

pub mod session;

use std::fmt;

/// Wire status of a multiplex frame (Xray `SessionStatus`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameStatus {
    /// First frame of a session; carries the target address.
    New,
    /// Subsequent frame of an established session.
    Keep,
    /// Session terminator.
    End,
    /// Liveness probe.
    KeepAlive,
}

impl FrameStatus {
    const NEW: u8 = 1;
    const KEEP: u8 = 2;
    const END: u8 = 3;
    const KEEP_ALIVE: u8 = 4;

    fn as_byte(self) -> u8 {
        match self {
            Self::New => Self::NEW,
            Self::Keep => Self::KEEP,
            Self::End => Self::END,
            Self::KeepAlive => Self::KEEP_ALIVE,
        }
    }

    fn from_byte(b: u8) -> Result<Self> {
        match b {
            Self::NEW => Ok(Self::New),
            Self::KEEP => Ok(Self::Keep),
            Self::END => Ok(Self::End),
            Self::KEEP_ALIVE => Ok(Self::KeepAlive),
            other => Err(MuxError::protocol(format!("unknown frame status {other}"))),
        }
    }
}

/// Bitmask of frame options (Xray `OptionData` / `OptionError`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameOptions(u8);

impl FrameOptions {
    /// The `Data` bit: the frame carries a payload.
    pub const DATA: u8 = 0x01;
    /// The `Error` bit: the frame signals a session error.
    pub const ERROR: u8 = 0x02;

    /// Build from the raw wire byte.
    #[must_use]
    pub fn from_u8(v: u8) -> Self {
        Self(v)
    }

    /// The raw wire byte.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self.0
    }

    /// Whether the `Data` bit is set.
    #[must_use]
    pub fn has_data(self) -> bool {
        self.0 & Self::DATA != 0
    }

    /// Whether the `Error` bit is set.
    #[must_use]
    pub fn has_error(self) -> bool {
        self.0 & Self::ERROR != 0
    }

    /// Set the `Data` bit.
    #[must_use]
    pub fn with_data(self) -> Self {
        Self(self.0 | Self::DATA)
    }

    /// Set the `Error` bit.
    #[must_use]
    pub fn with_error(self) -> Self {
        Self(self.0 | Self::ERROR)
    }
}

/// Target network on the wire (Xray `TargetNetwork`: 1=TCP, 2=UDP). These values
/// coincide with the reference `Network - 1` encoding used for inbound
/// source/local destinations, so a single representation suffices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxNetwork {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl MuxNetwork {
    const TCP: u8 = 1;
    const UDP: u8 = 2;

    fn as_byte(self) -> u8 {
        match self {
            Self::Tcp => Self::TCP,
            Self::Udp => Self::UDP,
        }
    }

    fn from_byte(b: u8) -> Result<Self> {
        match b {
            Self::TCP => Ok(Self::Tcp),
            Self::UDP => Ok(Self::Udp),
            other => Err(MuxError::protocol(format!("unknown network type {other}"))),
        }
    }
}

/// A multiplex destination (network + port + address), using the shared
/// port-first address layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Network type.
    pub network: MuxNetwork,
    /// Destination port.
    pub port: u16,
    /// Destination address.
    pub address: aeris_vless::Address,
}

/// A decoded or to-be-encoded multiplex frame.
///
/// Field presence follows the reference writer: `target` is present for `New`
/// frames (and for non-`New` frames only when a UDP target is carried);
/// `source`/`local` only for `New` frames with an inbound; `global_id` only for
/// `New` UDP frames without an inbound; `payload` only when [`FrameOptions`]
/// has the `Data` bit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Logical session id.
    pub session_id: u16,
    /// Frame status.
    pub status: FrameStatus,
    /// Frame options bitmask.
    pub options: FrameOptions,
    /// Target destination (see struct docs).
    pub target: Option<Target>,
    /// Inbound source destination.
    pub source: Option<Target>,
    /// Inbound local destination.
    pub local: Option<Target>,
    /// Global id (UDP user-proxy requests).
    pub global_id: Option<[u8; 8]>,
    /// Payload bytes (present only with the `Data` option).
    pub payload: Option<Vec<u8>>,
}

/// Typed error for the multiplex codec; carries only structural descriptions.
#[derive(Debug)]
pub struct MuxError {
    kind: ErrorKind,
}

#[derive(Debug)]
enum ErrorKind {
    UnexpectedEof,
    Protocol(String),
    Vless(aeris_vless::Error),
}

impl MuxError {
    fn protocol(msg: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Protocol(msg.into()),
        }
    }

    fn eof() -> Self {
        Self {
            kind: ErrorKind::UnexpectedEof,
        }
    }

    /// A short, stable, non-secret description of the failure category.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self.kind {
            ErrorKind::UnexpectedEof => "unexpected-eof",
            ErrorKind::Protocol(_) => "protocol",
            ErrorKind::Vless(_) => "vless",
        }
    }
}

impl fmt::Display for MuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::UnexpectedEof => write!(f, "unexpected end of input"),
            ErrorKind::Protocol(m) => write!(f, "mux protocol error: {m}"),
            ErrorKind::Vless(e) => write!(f, "address decode: {e}"),
        }
    }
}

impl std::error::Error for MuxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ErrorKind::Vless(e) => Some(e),
            _ => None,
        }
    }
}

impl From<aeris_vless::Error> for MuxError {
    fn from(err: aeris_vless::Error) -> Self {
        Self {
            kind: ErrorKind::Vless(err),
        }
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, MuxError>;

/// Encode a frame into `out`, appending the wire bytes.
pub fn encode_frame(frame: &Frame, out: &mut Vec<u8>) -> Result<()> {
    let meta_start = out.len();
    // meta_len placeholder (2 bytes), filled after the metadata is written.
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&frame.session_id.to_be_bytes());
    out.push(frame.status.as_byte());
    out.push(frame.options.as_u8());

    match frame.status {
        FrameStatus::New => {
            let target = frame
                .target
                .as_ref()
                .ok_or_else(|| MuxError::protocol("New frame requires a target"))?;
            out.push(target.network.as_byte());
            aeris_vless::encode_addrport(target.port, &target.address, out)?;
            // Inbound source/local: emit each only when present (the reference
            // breaks the loop on the first absent endpoint).
            if let Some(source) = &frame.source {
                out.push(source.network.as_byte());
                aeris_vless::encode_addrport(source.port, &source.address, out)?;
                if let Some(local) = &frame.local {
                    out.push(local.network.as_byte());
                    aeris_vless::encode_addrport(local.port, &local.address, out)?;
                }
            } else if target.network == MuxNetwork::Udp {
                // No inbound: a UDP user-proxy request carries the global id.
                if let Some(gid) = &frame.global_id {
                    out.extend_from_slice(gid);
                }
            }
        }
        FrameStatus::Keep => {
            // Non-New frames carry a UDP target only when one is present
            // (reference `else if b.UDP != nil`).
            if let Some(t) = &frame.target
                && t.network == MuxNetwork::Udp
            {
                out.push(MuxNetwork::Udp.as_byte());
                aeris_vless::encode_addrport(t.port, &t.address, out)?;
            }
        }
        FrameStatus::End | FrameStatus::KeepAlive => {}
    }

    // meta_len excludes the two length bytes themselves.
    // J (D-54): объём метаданных структурно ограничен (~800 байт:
    // session/status/options + до 3×(network+addrport, домен ≤ 255) +
    // global_id) — переполнение u16 недостижимо через публичный API;
    // ветка защитная (fail-closed).
    let meta_len = u16::try_from(out.len() - meta_start - 2)
        .map_err(|_| MuxError::protocol("frame metadata too large for u16 length"))?;
    out[meta_start..meta_start + 2].copy_from_slice(&meta_len.to_be_bytes());

    if frame.options.has_data() {
        let payload = frame
            .payload
            .as_ref()
            .ok_or_else(|| MuxError::protocol("Data option requires a payload"))?;
        let len = u16::try_from(payload.len())
            .map_err(|_| MuxError::protocol("payload too large for u16 length"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
    }
    Ok(())
}

/// Decode one frame from `input` starting at `offset`.
///
/// Returns the frame and the offset just past the frame. Mirrors the reference
/// `FrameMetadata.UnmarshalFromBuffer` field-presence rules.
pub fn decode_frame(input: &[u8], offset: usize) -> Result<(Frame, usize)> {
    let mut pos = offset;
    let meta_len = read_u16_be(input, &mut pos)? as usize;
    let meta_start = pos;
    if meta_start + meta_len > input.len() {
        return Err(MuxError::eof());
    }
    let meta_end = meta_start + meta_len;
    let mut mp = meta_start;

    let session_id = read_u16_be(input, &mut mp)?;
    let status = FrameStatus::from_byte(read_u8(input, &mut mp)?)?;
    let options = FrameOptions::from_u8(read_u8(input, &mut mp)?);

    let mut target = None;
    let want_target = status == FrameStatus::New
        || (status == FrameStatus::Keep
            && meta_len > 4
            && input[meta_start + 4] == MuxNetwork::UDP);
    if want_target {
        if meta_len < 8 {
            return Err(MuxError::protocol("insufficient metadata for target"));
        }
        mp = meta_start + 4;
        // J (D-54): внутреннее чтение защитное — проверка `meta_len < 8`
        // выше гарантирует границы метаданных.
        let network = MuxNetwork::from_byte(read_u8(input, &mut mp)?)?;
        let (port, address) = aeris_vless::decode_addrport(input, &mut mp)?;
        target = Some(Target {
            network,
            port,
            address,
        });
    }

    let mut source = None;
    let mut local = None;
    if status == FrameStatus::New {
        for slot in 0..2 {
            if mp >= meta_end || input[mp] == 0 {
                break;
            }
            // J (D-54): внутреннее чтение защитное — условие цикла
            // `mp < meta_end` гарантирует границу.
            let network = MuxNetwork::from_byte(read_u8(input, &mut mp)?)?;
            let (port, address) = aeris_vless::decode_addrport(input, &mut mp)?;
            let t = Target {
                network,
                port,
                address,
            };
            if slot == 0 {
                source = Some(t);
            } else {
                local = Some(t);
            }
        }
    }

    let mut global_id = None;
    if status == FrameStatus::New
        && options.has_data()
        && target
            .as_ref()
            .is_some_and(|t| t.network == MuxNetwork::Udp)
        && meta_end - mp >= 8
    {
        let mut gid = [0u8; 8];
        gid.copy_from_slice(&input[mp..mp + 8]);
        global_id = Some(gid);
    }

    // Skip any trailing metadata padding; the payload follows the metadata.
    pos = meta_end;

    let mut payload = None;
    if options.has_data() {
        let data_len = read_u16_be(input, &mut pos)? as usize;
        if pos + data_len > input.len() {
            return Err(MuxError::eof());
        }
        payload = Some(input[pos..pos + data_len].to_vec());
        pos += data_len;
    }

    Ok((
        Frame {
            session_id,
            status,
            options,
            target,
            source,
            local,
            global_id,
            payload,
        },
        pos,
    ))
}

fn read_u8(input: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= input.len() {
        return Err(MuxError::eof());
    }
    let b = input[*pos];
    *pos += 1;
    Ok(b)
}

fn read_u16_be(input: &[u8], pos: &mut usize) -> Result<u16> {
    if *pos + 2 > input.len() {
        return Err(MuxError::eof());
    }
    let v = u16::from_be_bytes([input[*pos], input[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Xray frame_test.go wire vectors (baseline f964526). targetBytes is the
    // metadata tail for TCPDestination(Domain("example.test"), 443); source and
    // local are the inbound endpoints. These are the ground truth for the codec.
    const TARGET_BYTES: &str = "000701000101bb020c6578616d706c652e74657374";
    const SOURCE_BYTES: &str = "010805017f000001";
    const LOCAL_BYTES: &str = "0213c40300000000000000000000000000000001";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn domain_target(port: u16, domain: &str) -> Target {
        Target {
            network: MuxNetwork::Tcp,
            port,
            address: aeris_vless::Address::Domain(domain.to_string()),
        }
    }

    #[test]
    fn encode_heartbeat_matches_xray_vector() {
        // "0015" + targetBytes, New status, no inbound, no data.
        let frame = Frame {
            session_id: 7,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: Some(domain_target(443, "example.test")),
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        encode_frame(&frame, &mut out).unwrap();
        let mut want = hex("0015");
        want.extend_from_slice(&hex(TARGET_BYTES));
        assert_eq!(out, want);
    }

    #[test]
    fn encode_source_only_matches_xray_vector() {
        let frame = Frame {
            session_id: 7,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: Some(domain_target(443, "example.test")),
            source: Some(Target {
                network: MuxNetwork::Tcp,
                port: 2053,
                address: aeris_vless::Address::Ipv4([127, 0, 0, 1]),
            }),
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        encode_frame(&frame, &mut out).unwrap();
        let mut want = hex("001d");
        want.extend_from_slice(&hex(TARGET_BYTES));
        want.extend_from_slice(&hex(SOURCE_BYTES));
        assert_eq!(out, want);
    }

    #[test]
    fn encode_both_endpoints_matches_xray_vector() {
        let frame = Frame {
            session_id: 7,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: Some(domain_target(443, "example.test")),
            source: Some(Target {
                network: MuxNetwork::Tcp,
                port: 2053,
                address: aeris_vless::Address::Ipv4([127, 0, 0, 1]),
            }),
            local: Some(Target {
                network: MuxNetwork::Udp,
                port: 5060,
                address: aeris_vless::Address::Ipv6([
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]),
            }),
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        encode_frame(&frame, &mut out).unwrap();
        let mut want = hex("0031");
        want.extend_from_slice(&hex(TARGET_BYTES));
        want.extend_from_slice(&hex(SOURCE_BYTES));
        want.extend_from_slice(&hex(LOCAL_BYTES));
        assert_eq!(out, want);
    }

    #[test]
    fn decode_heartbeat_roundtrips_and_leaves_payload() {
        let mut input = hex("0015");
        input.extend_from_slice(&hex(TARGET_BYTES));
        input.extend_from_slice(b"payload");
        let (frame, next) = decode_frame(&input, 0).unwrap();
        assert_eq!(next, input.len() - b"payload".len());
        assert_eq!(frame.session_id, 7);
        assert_eq!(frame.status, FrameStatus::New);
        assert!(!frame.options.has_data());
        assert_eq!(frame.target, Some(domain_target(443, "example.test")));
        assert_eq!(frame.source, None);
        assert_eq!(frame.local, None);
        assert_eq!(&input[next..], b"payload");
    }

    #[test]
    fn decode_both_endpoints_roundtrips() {
        let mut input = hex("0031");
        input.extend_from_slice(&hex(TARGET_BYTES));
        input.extend_from_slice(&hex(SOURCE_BYTES));
        input.extend_from_slice(&hex(LOCAL_BYTES));
        let (frame, next) = decode_frame(&input, 0).unwrap();
        assert_eq!(next, input.len());
        assert_eq!(
            frame.source,
            Some(Target {
                network: MuxNetwork::Tcp,
                port: 2053,
                address: aeris_vless::Address::Ipv4([127, 0, 0, 1]),
            })
        );
        assert_eq!(
            frame.local,
            Some(Target {
                network: MuxNetwork::Udp,
                port: 5060,
                address: aeris_vless::Address::Ipv6([
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]),
            })
        );
    }

    #[test]
    fn data_frame_roundtrip() {
        let payload = b"hello multiplex".to_vec();
        let frame = Frame {
            session_id: 42,
            status: FrameStatus::Keep,
            options: FrameOptions::default().with_data(),
            target: None,
            source: None,
            local: None,
            global_id: None,
            payload: Some(payload.clone()),
        };
        let mut out = Vec::new();
        encode_frame(&frame, &mut out).unwrap();
        let (decoded, next) = decode_frame(&out, 0).unwrap();
        assert_eq!(next, out.len());
        assert_eq!(decoded.session_id, 42);
        assert_eq!(decoded.status, FrameStatus::Keep);
        assert!(decoded.options.has_data());
        assert_eq!(decoded.payload, Some(payload));
    }

    #[test]
    fn sequential_frames_decode_with_correct_offsets() {
        // The real multiplexing scenario: several frames back-to-back in one
        // buffer (New + Keep-with-data + End). decode_frame must advance the
        // offset to the next frame boundary each time and round-trip every frame.
        let frames = vec![
            Frame {
                session_id: 9,
                status: FrameStatus::New,
                options: FrameOptions::default(),
                target: Some(domain_target(443, "example.test")),
                source: None,
                local: None,
                global_id: None,
                payload: None,
            },
            Frame {
                session_id: 9,
                status: FrameStatus::Keep,
                options: FrameOptions::default().with_data(),
                target: None,
                source: None,
                local: None,
                global_id: None,
                payload: Some(b"payload-chunk".to_vec()),
            },
            Frame {
                session_id: 9,
                status: FrameStatus::End,
                options: FrameOptions::default().with_error(),
                target: None,
                source: None,
                local: None,
                global_id: None,
                payload: None,
            },
        ];
        let mut buf = Vec::new();
        for f in &frames {
            encode_frame(f, &mut buf).unwrap();
        }

        let mut pos = 0;
        for (i, expected) in frames.iter().enumerate() {
            let (decoded, next) = decode_frame(&buf, pos).unwrap();
            assert_eq!(&decoded, expected, "frame {i} mismatch");
            pos = next;
        }
        assert_eq!(pos, buf.len(), "all bytes consumed exactly");
    }

    // NOTE: a New UDP frame carrying the 8-byte global_id (the "user proxy
    // request" case): кодек честно round-trit кадры с `global_id[0] == 0`
    // (входящий цикл source ломается на нулевом байте — см.
    // `udp_new_frame_with_global_id_roundtrips`). Кадры с ненулевым первым
    // байтом gid вне этого metadata-пути: оркл `FrameMetadata.Unmarshal`
    // принимает флаг `readSourceAndLocal`, который при true съел бы байты
    // gid как source-назначение; реальный Xray такие пакеты проносит
    // через отдельный `xudp.PacketReader`. Encode-сторона эммитит
    // global_id добросовестно по `FrameMetadata.WriteTo`.

    #[test]
    fn truncated_metadata_fails_closed() {
        // meta_len claims more bytes than available.
        let input = hex("00ff0007");
        assert!(decode_frame(&input, 0).is_err());
    }

    #[test]
    fn data_option_without_payload_fails_closed() {
        let frame = Frame {
            session_id: 1,
            status: FrameStatus::Keep,
            options: FrameOptions::default().with_data(),
            target: None,
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        assert!(encode_frame(&frame, &mut out).is_err());
    }

    #[test]
    fn unknown_status_fails_closed() {
        // meta_len=4, status byte = 0x7f (invalid).
        let input = hex("000400077f00");
        assert!(decode_frame(&input, 0).is_err());
    }

    // =====================================================================
    // D-54 батч 3 срез 1: статусы/сети, категории MuxError, границы длин,
    // UDP-ветки кодека, усечения внутренних чтений.
    // =====================================================================

    #[test]
    fn keepalive_status_byte_roundtrips() {
        // KeepAlive: as_byte (0x04) при encode + from_byte при decode.
        let frame = Frame {
            session_id: 5,
            status: FrameStatus::KeepAlive,
            options: FrameOptions::default(),
            target: None,
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        encode_frame(&frame, &mut out).unwrap();
        let (decoded, next) = decode_frame(&out, 0).unwrap();
        assert_eq!(next, out.len());
        assert_eq!(decoded.status, FrameStatus::KeepAlive);
        assert_eq!(decoded.session_id, 5);
    }

    #[test]
    fn unknown_network_type_fails_closed() {
        // Network-байт 0x05 в target: MuxNetwork::from_byte отклоняет.
        // meta_len=8: session(2)+status(1)+options(1)+network(1)+port(2)+
        // family(1).
        let input = hex("0008000701000501bb00");
        let err = decode_frame(&input, 0).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn mux_error_kind_display_and_source() {
        // Все три категории ошибок: kind()/Display/source().
        // UnexpectedEof: усечённое внутреннее чтение.
        let eof_err = decode_frame(&[0x00, 0x00], 0).unwrap_err();
        assert_eq!(eof_err.kind(), "unexpected-eof");
        assert_eq!(eof_err.to_string(), "unexpected end of input");
        assert!(std::error::Error::source(&eof_err).is_none());
        // Protocol: неизвестный статус-байт.
        let proto_err = decode_frame(&hex("000400077f00"), 0).unwrap_err();
        assert_eq!(proto_err.kind(), "protocol");
        assert!(proto_err.to_string().starts_with("mux protocol error: "));
        assert!(std::error::Error::source(&proto_err).is_none());
        // Vless: неизвестный семейный байт адреса (через конверсию
        // From<aeris_vless::Error>).
        let vless_err = decode_frame(&hex("0008000701000101bb05"), 0).unwrap_err();
        assert_eq!(vless_err.kind(), "vless");
        assert!(vless_err.to_string().starts_with("address decode: "));
        assert!(std::error::Error::source(&vless_err).is_some());
    }

    #[test]
    fn new_frame_requires_target() {
        // New без target: отказ до записи байтов (fail-closed).
        let frame = Frame {
            session_id: 1,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: None,
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        let err = encode_frame(&frame, &mut out).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn udp_new_frame_with_global_id_roundtrips() {
        // New UDP без inbound + данные: encode эммитит global_id после
        // target; decode восстанавливает его (цикл source ломается на
        // gid[0]==0).
        let gid = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        let target = Target {
            network: MuxNetwork::Udp,
            port: 5060,
            address: aeris_vless::Address::Ipv4([127, 0, 0, 1]),
        };
        let frame = Frame {
            session_id: 11,
            status: FrameStatus::New,
            options: FrameOptions::default().with_data(),
            target: Some(target.clone()),
            source: None,
            local: None,
            global_id: Some(gid),
            payload: Some(b"datagram".to_vec()),
        };
        let mut out = Vec::new();
        encode_frame(&frame, &mut out).unwrap();
        let (decoded, next) = decode_frame(&out, 0).unwrap();
        assert_eq!(next, out.len());
        assert_eq!(decoded.session_id, 11);
        assert_eq!(decoded.global_id, Some(gid));
        assert_eq!(decoded.payload.as_deref(), Some(&b"datagram"[..]));
        assert_eq!(decoded.target, Some(target));
    }

    #[test]
    fn udp_new_frame_without_global_id_omits_gid_bytes() {
        // New UDP без inbound и без gid: байты global_id не эммитятся
        // (ветка `if let Some(gid)` — false).
        let frame = Frame {
            session_id: 13,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: Some(Target {
                network: MuxNetwork::Udp,
                port: 5353,
                address: aeris_vless::Address::Ipv4([10, 0, 0, 1]),
            }),
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        encode_frame(&frame, &mut out).unwrap();
        // Метаданные: meta_len(2)+session(2)+status(1)+options(1)+
        // network(1)+port(2)+family(1)+ipv4(4) = 14; gid отсутствует.
        assert_eq!(out.len(), 14);
        let (decoded, next) = decode_frame(&out, 0).unwrap();
        assert_eq!(next, out.len());
        assert_eq!(decoded.global_id, None);
        assert_eq!(decoded.session_id, 13);
    }

    #[test]
    fn keep_frame_with_udp_target_roundtrips() {
        // Не-New кадр с UDP-целью: encode эммитит network+addrport после
        // options; decode детектит UDP-маркер (meta_len > 4) и
        // восстанавливает цель.
        let target = Target {
            network: MuxNetwork::Udp,
            port: 5353,
            address: aeris_vless::Address::Domain("example.test".to_string()),
        };
        let frame = Frame {
            session_id: 12,
            status: FrameStatus::Keep,
            options: FrameOptions::default().with_data(),
            target: Some(target.clone()),
            source: None,
            local: None,
            global_id: None,
            payload: Some(b"query".to_vec()),
        };
        let mut out = Vec::new();
        encode_frame(&frame, &mut out).unwrap();
        let (decoded, next) = decode_frame(&out, 0).unwrap();
        assert_eq!(next, out.len());
        assert_eq!(decoded.status, FrameStatus::Keep);
        assert_eq!(decoded.target, Some(target));
        assert_eq!(decoded.payload.as_deref(), Some(&b"query"[..]));
    }

    #[test]
    fn insufficient_metadata_for_target_fails_closed() {
        // Keep-кадр с UDP-маркером, но meta_len < 8: нехватка метаданных
        // для target. meta_len=5: session(2)+status(Keep)+options+
        // UDP-маркерный байт.
        let input = hex("00050007020002");
        let err = decode_frame(&input, 0).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn payload_length_boundary_and_overflow() {
        // Граница u16 длины payload: 65535 — ок, 65536 — отказ.
        let mk = |len: usize| Frame {
            session_id: 1,
            status: FrameStatus::Keep,
            options: FrameOptions::default().with_data(),
            target: None,
            source: None,
            local: None,
            global_id: None,
            payload: Some(vec![0u8; len]),
        };
        let mut out = Vec::new();
        encode_frame(&mk(65535), &mut out).unwrap();
        let mut out2 = Vec::new();
        let err = encode_frame(&mk(65536), &mut out2).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn truncated_payload_fails_closed() {
        // Data-опция заявляет 10 байт, доступно 3: eof.
        // meta_len=4: session(2)+status(Keep)+options(Data); далее
        // data_len=10 + 3 байт «хвоста».
        let input = hex("000400070201000a010203");
        let err = decode_frame(&input, 0).unwrap_err();
        assert_eq!(err.kind(), "unexpected-eof");
    }

    #[test]
    fn truncated_inner_reads_fail_closed() {
        // meta_len=0: чтение session_id уходит за конец (read_u16_be).
        assert!(decode_frame(&[0x00, 0x00], 0).is_err());
        // meta_len=2 в границах, но байт options отсутствует (read_u8).
        assert!(decode_frame(&hex("0002000701"), 0).is_err());
    }

    // =====================================================================
    // D-54 батч 3 срез 1 (раунд 2): региональные ветки ошибок декодера
    // и encode-позиций метаданных.
    // =====================================================================

    #[test]
    fn oversized_domain_rejected_per_encode_slot() {
        // encode_addrport отбрасывает домен > 255 байт
        // (MAX_DOMAIN_LEN); каждая позиция метаданных — отдельная
        // региональная `?`-ветка.
        let long = aeris_vless::Address::Domain("a".repeat(256));

        // Target (New).
        let frame = Frame {
            session_id: 1,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: Some(Target {
                network: MuxNetwork::Tcp,
                port: 80,
                address: long.clone(),
            }),
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        assert_eq!(encode_frame(&frame, &mut out).unwrap_err().kind(), "vless");

        // Source (New): target валиден, source — переростший домен.
        let frame = Frame {
            session_id: 1,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: Some(domain_target(80, "example.test")),
            source: Some(Target {
                network: MuxNetwork::Udp,
                port: 53,
                address: long.clone(),
            }),
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        assert_eq!(encode_frame(&frame, &mut out).unwrap_err().kind(), "vless");

        // Local (New): target+source валидны, local — переростший домен.
        let frame = Frame {
            session_id: 1,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: Some(domain_target(80, "example.test")),
            source: Some(Target {
                network: MuxNetwork::Tcp,
                port: 443,
                address: aeris_vless::Address::Ipv4([127, 0, 0, 1]),
            }),
            local: Some(Target {
                network: MuxNetwork::Tcp,
                port: 8080,
                address: long.clone(),
            }),
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        assert_eq!(encode_frame(&frame, &mut out).unwrap_err().kind(), "vless");

        // Keep с UDP-целью: переростший домен.
        let frame = Frame {
            session_id: 1,
            status: FrameStatus::Keep,
            options: FrameOptions::default(),
            target: Some(Target {
                network: MuxNetwork::Udp,
                port: 5353,
                address: long,
            }),
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        let mut out = Vec::new();
        assert_eq!(encode_frame(&frame, &mut out).unwrap_err().kind(), "vless");
    }

    #[test]
    fn truncated_header_reads_fail_closed() {
        // meta_len-поле обрезано (< 2 байт): read_u16_be отбрасывает.
        assert!(decode_frame(&[0x00], 0).is_err());
        // Статус-байт отсутствует (meta_len=2: только session-блок).
        assert!(decode_frame(&hex("00020007"), 0).is_err());
    }

    #[test]
    fn source_slot_decode_errors_fail_closed() {
        // Source-слот: неизвестный network-байт (метаданные:
        // session(2)+status(1)+options(1)+target(8)+source-network(1)).
        let input = hex("000d000701000101bb017f00000105");
        assert_eq!(decode_frame(&input, 0).unwrap_err().kind(), "protocol");
        // Source-слот: невалидный семейный байт адреса
        // (+ source-network(1)+port(2)+family(1)).
        let input = hex("0010000701000101bb017f00000101005005");
        assert_eq!(decode_frame(&input, 0).unwrap_err().kind(), "vless");
    }

    #[test]
    fn data_option_without_length_prefix_fails_closed() {
        // Data-опция, но байты data_len отсутствуют (meta_end совпадает
        // с концом входа): read_u16_be отбрасывает.
        let input = hex("000400070201");
        assert_eq!(
            decode_frame(&input, 0).unwrap_err().kind(),
            "unexpected-eof"
        );
    }
}
