//! Vision (`xtls-rprx-vision`) wire framing — PROTO-01, этап 5.
//!
//! Clean-room (D-26) reimplementation of the Xray Vision padding framing
//! (reference semantics: `proxy/proxy.go` `XtlsPadding`/`XtlsUnpadding`,
//! baseline `9729c7b`; no code transferred). Vision hides the byte-length
//! signature of the proxied payload by wrapping it in frames:
//!
//! ```text
//! frame := uuid(16) || command(1) || content_len(be16) || padding_len(be16)
//!          || content(content_len) || padding(padding_len)
//! ```
//!
//! Only the FIRST block carries the UUID prefix; subsequent blocks follow
//! immediately after the previous block ends (the receiver keeps a single
//! 5-byte header state machine once the UUID matched). `command`:
//! `0x00` Continue (another block follows), `0x01` End / `0x02` Direct
//! (stream switches to raw passthrough after this block).
//!
//! Fail-closed: UUID mismatch, an out-of-range command byte, or oversized
//! frames are protocol errors — never silent pass-through (our policy; the
//! reference passes through on UUID mismatch, which is correct for a
//! multiplexed server but not for a dedicated client that negotiated Vision).

use crate::{Error, Result};

/// Vision block command byte (reference: `proxy/proxy.go`
/// `CommandPaddingContinue/End/Direct`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisionCommand {
    /// `0x00` — another padded block follows.
    Continue,
    /// `0x01` — stream switches to raw passthrough after this block.
    End,
    /// `0x02` — raw passthrough after this block (XTLS direct variant).
    Direct,
}

impl VisionCommand {
    /// Wire byte for this command.
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Continue => 0x00,
            Self::End => 0x01,
            Self::Direct => 0x02,
        }
    }

    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0x00 => Ok(Self::Continue),
            0x01 => Ok(Self::End),
            0x02 => Ok(Self::Direct),
            other => Err(Error::protocol(format!(
                "vision: invalid command byte {other:#04x}"
            ))),
        }
    }
}

/// Maximum framed size: UUID(16) + header(5) + content + padding, bounded by
/// the reference buffer size (16 KiB) — `proxy/proxy.go` clamps
/// `paddingLen <= buf.Size - 21 - contentLen`.
pub const VISION_MAX_FRAME: usize = 16 * 1024;

/// Frame size overhead: UUID(16) + command(1) + content_len(2) +
/// padding_len(2).
pub const VISION_FRAME_OVERHEAD: usize = 21;

/// Encode one Vision uplink block. Layout parity with the reference
/// `XtlsPadding` (`proxy/proxy.go`): only the FIRST block carries the UUID
/// prefix (the reference clears `*userUUID` after the first write); every
/// block is `command(1) || content_len(be16) || padding_len(be16) ||
/// content || padding`.
///
/// # Errors
///
/// [`Error::protocol`] when `content.len()` or the total frame size exceeds
/// [`VISION_MAX_FRAME`] minus the overhead.
pub fn frame_uplink(
    uuid: &[u8; 16],
    first: bool,
    command: VisionCommand,
    content: &[u8],
    padding: &[u8],
) -> Result<Vec<u8>> {
    let content_len = u16::try_from(content.len())
        .map_err(|_| Error::protocol("vision: content exceeds u16 length"))?;
    let padding_len = u16::try_from(padding.len())
        .map_err(|_| Error::protocol("vision: padding exceeds u16 length"))?;
    let overhead = if first {
        VISION_FRAME_OVERHEAD
    } else {
        VISION_FRAME_OVERHEAD - 16
    };
    let total = overhead + content.len() + padding.len();
    if total > VISION_MAX_FRAME {
        return Err(Error::protocol("vision: frame exceeds max size"));
    }
    let mut out = Vec::with_capacity(total);
    if first {
        out.extend_from_slice(uuid);
    }
    out.push(command.to_byte());
    out.extend_from_slice(&content_len.to_be_bytes());
    out.extend_from_slice(&padding_len.to_be_bytes());
    out.extend_from_slice(content);
    out.extend_from_slice(padding);
    Ok(out)
}

/// Streaming Vision unpadding state machine (receiver side).
///
/// Feed arbitrary chunks in arrival order; plain content accumulates into the
/// caller-provided buffer. Once a block with `End`/`Direct` completes, the
/// machine switches to raw passthrough (`passthrough() == true`) and all
/// further bytes go straight to the output.
#[derive(Debug)]
pub struct VisionUnpadder {
    uuid: [u8; 16],
    state: State,
    /// Bytes buffered while a frame is partially received.
    buf: Vec<u8>,
    /// Parse offset within `buf`.
    pos: usize,
    remaining_content: u16,
    remaining_padding: u16,
    command: VisionCommand,
    done: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Waiting for the first 21 bytes (UUID + header) of the initial block.
    Initial,
    /// Parsing the 5-byte block header (command + lengths).
    Header,
    /// Consuming `remaining_content` bytes into the output.
    Content,
    /// Skipping `remaining_padding` bytes.
    Padding,
}

impl VisionUnpadder {
    /// Create an unpadder expecting the given account UUID prefix on the
    /// first block.
    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            state: State::Initial,
            buf: Vec::new(),
            pos: 0,
            remaining_content: 0,
            remaining_padding: 0,
            command: VisionCommand::Continue,
            done: false,
        }
    }

    /// `true` once an `End`/`Direct` block completed: all bytes are raw
    /// passthrough.
    pub fn passthrough(&self) -> bool {
        self.done
    }

    /// Feed received bytes; plain content is appended to `out`. Fail-closed
    /// on UUID mismatch or an invalid command byte.
    ///
    /// # Errors
    ///
    /// [`Error::protocol`] on a UUID mismatch (first block) or an out-of-range
    /// command byte.
    pub fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.done {
            out.extend_from_slice(data);
            return Ok(());
        }
        self.buf.extend_from_slice(data);
        loop {
            let available = self.buf.len() - self.pos;
            match self.state {
                State::Initial => {
                    if available < VISION_FRAME_OVERHEAD {
                        break;
                    }
                    if self.buf[self.pos..self.pos + 16] != self.uuid[..] {
                        return Err(Error::protocol("vision: uuid mismatch"));
                    }
                    self.pos += 16;
                    self.state = State::Header;
                }
                State::Header => {
                    if available < 5 {
                        break;
                    }
                    let header = &self.buf[self.pos..self.pos + 5];
                    self.command = VisionCommand::from_byte(header[0])?;
                    self.remaining_content = u16::from_be_bytes([header[1], header[2]]);
                    self.remaining_padding = u16::from_be_bytes([header[3], header[4]]);
                    self.pos += 5;
                    self.state = if self.remaining_content > 0 {
                        State::Content
                    } else {
                        State::Padding
                    };
                }
                State::Content => {
                    if available == 0 {
                        break; // need more bytes
                    }
                    let take = usize::from(self.remaining_content).min(available);
                    out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
                    self.pos += take;
                    // J (D-54 б3 с2): take <= remaining_content <= u16::MAX
                    // (оба слагаемых не превышают разрядности u16), поэтому
                    // `try_from` тотальна и ошибка недостижима.
                    self.remaining_content -= u16::try_from(take)
                        .map_err(|_| Error::protocol("vision: content overlong"))?;
                    if self.remaining_content == 0 {
                        self.state = State::Padding;
                    }
                }
                State::Padding => {
                    if available > 0 {
                        let take = usize::from(self.remaining_padding).min(available);
                        self.pos += take;
                        // J (D-54 б3 с2): та же тотальность — take <=
                        // remaining_padding <= u16::MAX.
                        self.remaining_padding -= u16::try_from(take)
                            .map_err(|_| Error::protocol("vision: padding overlong"))?;
                    }
                    if self.remaining_padding == 0 {
                        // Block complete (zero-length padding completes
                        // immediately).
                        match self.command {
                            VisionCommand::Continue => {
                                self.state = State::Header;
                            }
                            VisionCommand::End | VisionCommand::Direct => {
                                self.done = true;
                                break; // stream switches to raw passthrough
                            }
                        }
                    } else if available == 0 {
                        break; // need more bytes
                    }
                }
            }
        }
        // Drain consumed prefix.
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: [u8; 16] = [0xaa; 16];

    #[test]
    fn frame_roundtrip_end() {
        let content = b"hello vision";
        let padding = [0x5au8; 40];
        let frame =
            frame_uplink(&UUID, true, VisionCommand::End, content, &padding).expect("frame");
        let mut out = Vec::new();
        let mut unpadder = VisionUnpadder::new(UUID);
        unpadder.feed(&frame, &mut out).expect("feed");
        assert_eq!(out, content);
        assert!(unpadder.passthrough());
    }

    #[test]
    fn frame_roundtrip_continue_then_end() {
        let first =
            frame_uplink(&UUID, true, VisionCommand::Continue, b"one", &[0u8; 8]).expect("f1");
        let second = frame_uplink(&UUID, false, VisionCommand::End, b"two", &[1u8; 4]).expect("f2");
        let mut out = Vec::new();
        let mut unpadder = VisionUnpadder::new(UUID);
        unpadder.feed(&first, &mut out).expect("feed1");
        assert_eq!(out, b"one");
        assert!(!unpadder.passthrough());
        unpadder.feed(&second, &mut out).expect("feed2");
        assert_eq!(out, b"onetwo");
        assert!(unpadder.passthrough());
    }

    #[test]
    fn passthrough_after_end() {
        let frame = frame_uplink(&UUID, true, VisionCommand::End, b"x", &[0u8; 2]).expect("frame");
        let mut out = Vec::new();
        let mut unpadder = VisionUnpadder::new(UUID);
        unpadder.feed(&frame, &mut out).expect("feed");
        unpadder.feed(b"RAW-TAIL", &mut out).expect("feed raw");
        assert_eq!(out, b"xRAW-TAIL");
    }

    #[test]
    fn byte_at_a_time_chunking() {
        let frame = frame_uplink(
            &UUID,
            true,
            VisionCommand::End,
            b"chunked payload",
            &[7u8; 30],
        )
        .expect("f");
        let mut out = Vec::new();
        let mut unpadder = VisionUnpadder::new(UUID);
        for byte in &frame {
            unpadder.feed(&[*byte], &mut out).expect("feed byte");
        }
        assert_eq!(out, b"chunked payload");
        assert!(unpadder.passthrough());
    }

    #[test]
    fn uuid_mismatch_fails_closed() {
        let frame =
            frame_uplink(&[0xbb; 16], true, VisionCommand::End, b"x", &[0u8; 2]).expect("f");
        let mut out = Vec::new();
        let mut unpadder = VisionUnpadder::new(UUID);
        assert!(unpadder.feed(&frame, &mut out).is_err());
    }

    #[test]
    fn invalid_command_fails_closed() {
        let mut frame = frame_uplink(&UUID, true, VisionCommand::End, b"x", &[0u8; 2]).expect("f");
        frame[16] = 0x03; // invalid command byte
        let mut out = Vec::new();
        let mut unpadder = VisionUnpadder::new(UUID);
        assert!(unpadder.feed(&frame, &mut out).is_err());
    }

    #[test]
    fn oversized_frame_rejected() {
        let content = vec![0u8; VISION_MAX_FRAME]; // exceeds budget with overhead
        assert!(frame_uplink(&UUID, true, VisionCommand::End, &content, &[]).is_err());
    }

    #[test]
    fn zero_padding_and_zero_content_frames() {
        let frame = frame_uplink(&UUID, true, VisionCommand::End, b"", &[]).expect("f");
        let mut out = Vec::new();
        let mut unpadder = VisionUnpadder::new(UUID);
        unpadder.feed(&frame, &mut out).expect("feed");
        assert!(out.is_empty());
        assert!(unpadder.passthrough());
    }

    #[test]
    fn direct_command_roundtrip() {
        // D-54 б3 с2: Direct (0x02) — to_byte/from_byte и passthrough
        // после блока (наравне с End).
        assert_eq!(VisionCommand::Direct.to_byte(), 0x02);
        assert_eq!(
            VisionCommand::from_byte(0x02).unwrap(),
            VisionCommand::Direct
        );
        let frame = frame_uplink(&UUID, true, VisionCommand::Direct, b"x", &[0u8; 2]).expect("f");
        let mut out = Vec::new();
        let mut unpadder = VisionUnpadder::new(UUID);
        unpadder.feed(&frame, &mut out).expect("feed");
        assert_eq!(out, b"x");
        assert!(unpadder.passthrough());
    }

    #[test]
    fn oversized_content_and_padding_rejected() {
        // D-54 б3 с2: длины сверх u16 отклоняются до проверки общего
        // размера кадра.
        let content = vec![0u8; 65_536];
        assert!(frame_uplink(&UUID, true, VisionCommand::End, &content, &[]).is_err());
        let padding = vec![0u8; 65_536];
        assert!(frame_uplink(&UUID, true, VisionCommand::End, b"x", &padding).is_err());
    }
}
