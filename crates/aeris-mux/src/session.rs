//! Session-level multiplexing over a single transport: a [`Carrier`] routes
//! frames by `session_id` (New on open, Keep+Data on send, End on close) and
//! dispatches inbound frames to logical sessions.
//!
//! This is the client-side dispatch layer on top of the proven [`crate`]
//! frame codec. It is intentionally transport-agnostic and synchronous over
//! byte buffers: callers feed encoded frames in / out and route inbound
//! payloads themselves. No live Xray interop is claimed here (the reference
//! multiplex is an outbound feature; a standard Xray inbound does not
//! de-multiplex), so correctness is established by unit tests over the codec.

use std::collections::HashMap;

use crate::{
    Frame, FrameOptions, FrameStatus, MuxError, Result, Target, decode_frame, encode_frame,
};

/// Lifecycle state of a logical session on the carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// Opened (New frame emitted), accepts data.
    Open,
    /// Closed locally or remotely (End frame emitted/seen).
    Closed,
}

/// An inbound event dispatched from a decoded frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inbound {
    /// Application payload for a session.
    Data {
        /// Logical session id.
        session_id: u16,
        /// Payload bytes.
        payload: Vec<u8>,
    },
    /// A session terminated.
    Closed {
        /// Logical session id.
        session_id: u16,
        /// Whether the reference signalled an error (`Error` option bit).
        failed: bool,
    },
    /// A control frame with no payload (e.g. keepalive); ignored by routing.
    Control {
        /// Logical session id.
        session_id: u16,
    },
}

/// Routes multiplexed frames over one transport by `session_id`.
#[derive(Debug)]
pub struct Carrier {
    next_id: u16,
    sessions: HashMap<u16, SessionState>,
    out: Vec<u8>,
}

impl Default for Carrier {
    fn default() -> Self {
        Self::new()
    }
}

impl Carrier {
    /// A new carrier; session ids start at 1 (0 is reserved/never used).
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: 1,
            sessions: HashMap::new(),
            out: Vec::new(),
        }
    }

    /// Open a logical session for `target`; emits the `New` frame. Returns the
    /// assigned session id.
    pub fn open(&mut self, target: Target) -> Result<u16> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| MuxError::protocol("session id space exhausted"))?;
        let frame = Frame {
            session_id: id,
            status: FrameStatus::New,
            options: FrameOptions::default(),
            target: Some(target),
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        encode_frame(&frame, &mut self.out)?;
        self.sessions.insert(id, SessionState::Open);
        Ok(id)
    }

    /// Send application payload on an open session; emits a `Keep`+`Data`
    /// frame. Fails closed on an unknown or closed session.
    pub fn send(&mut self, session_id: u16, payload: &[u8]) -> Result<()> {
        self.require_open(session_id)?;
        let frame = Frame {
            session_id,
            status: FrameStatus::Keep,
            options: FrameOptions::default().with_data(),
            target: None,
            source: None,
            local: None,
            global_id: None,
            payload: Some(payload.to_vec()),
        };
        encode_frame(&frame, &mut self.out)
    }

    /// Close a session; emits an `End` frame (with the `Error` option when
    /// `failed`). Fails closed on an unknown session; idempotent on a closed
    /// session.
    pub fn close(&mut self, session_id: u16, failed: bool) -> Result<()> {
        let state = self
            .sessions
            .get(&session_id)
            .ok_or_else(|| MuxError::protocol("close on unknown session"))?;
        if *state == SessionState::Closed {
            return Ok(());
        }
        let mut options = FrameOptions::default();
        if failed {
            options = options.with_error();
        }
        let frame = Frame {
            session_id,
            status: FrameStatus::End,
            options,
            target: None,
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        // J (D-54): End-кадр не содержит target/payload — encode_frame
        // для него не отбрасывает; ветка защитная.
        encode_frame(&frame, &mut self.out)?;
        self.sessions.insert(session_id, SessionState::Closed);
        Ok(())
    }

    /// Take and clear the encoded output frames.
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Decode all frames in `input`, dispatching inbound events and updating
    /// session state. Returns the events in frame order.
    pub fn receive(&mut self, input: &[u8]) -> Result<Vec<Inbound>> {
        let mut events = Vec::new();
        let mut pos = 0;
        while pos < input.len() {
            let (frame, next) = decode_frame(input, pos)?;
            pos = next;
            match frame.status {
                FrameStatus::End => {
                    self.sessions.insert(frame.session_id, SessionState::Closed);
                    events.push(Inbound::Closed {
                        session_id: frame.session_id,
                        failed: frame.options.has_error(),
                    });
                }
                FrameStatus::New => {
                    self.sessions.insert(frame.session_id, SessionState::Open);
                    if frame.options.has_data() {
                        // J (D-54): после успешного decode_frame Data-
                        // опция всегда несёт payload Some — false-ветка
                        // ниже защитная (недостижима).
                        if let Some(payload) = frame.payload {
                            events.push(Inbound::Data {
                                session_id: frame.session_id,
                                payload,
                            });
                        }
                    } else {
                        events.push(Inbound::Control {
                            session_id: frame.session_id,
                        });
                    }
                }
                FrameStatus::Keep => {
                    if frame.options.has_data()
                        && let Some(payload) = frame.payload
                    {
                        events.push(Inbound::Data {
                            session_id: frame.session_id,
                            payload,
                        });
                    }
                }
                FrameStatus::KeepAlive => {
                    events.push(Inbound::Control {
                        session_id: frame.session_id,
                    });
                }
            }
        }
        Ok(events)
    }

    /// Whether a session is currently open on this carrier.
    #[must_use]
    pub fn is_open(&self, session_id: u16) -> bool {
        self.sessions.get(&session_id) == Some(&SessionState::Open)
    }

    fn require_open(&self, session_id: u16) -> Result<()> {
        match self.sessions.get(&session_id) {
            Some(SessionState::Open) => Ok(()),
            Some(SessionState::Closed) => Err(MuxError::protocol("send on closed session")),
            None => Err(MuxError::protocol("send on unknown session")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MuxNetwork;
    use aeris_vless::Address;

    fn target() -> Target {
        Target {
            network: MuxNetwork::Tcp,
            port: 443,
            address: Address::Domain("example.test".to_string()),
        }
    }

    /// Decode the carrier's output buffer into frames, asserting each decodes.
    fn decode_all(buf: &[u8]) -> Vec<Frame> {
        let mut frames = Vec::new();
        let mut pos = 0;
        while pos < buf.len() {
            let (f, next) = decode_frame(buf, pos).unwrap();
            pos = next;
            frames.push(f);
        }
        frames
    }

    #[test]
    fn open_send_close_emits_correct_frames() {
        let mut c = Carrier::new();
        let id = c.open(target()).unwrap();
        c.send(id, b"hello").unwrap();
        c.close(id, false).unwrap();
        let frames = decode_all(&c.take_output());
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].status, FrameStatus::New);
        assert_eq!(frames[0].session_id, id);
        assert_eq!(frames[1].status, FrameStatus::Keep);
        assert!(frames[1].options.has_data());
        assert_eq!(frames[1].payload.as_deref(), Some(&b"hello"[..]));
        assert_eq!(frames[2].status, FrameStatus::End);
        assert!(!frames[2].options.has_error());
    }

    #[test]
    fn send_routes_by_session_id() {
        let mut c = Carrier::new();
        let a = c.open(target()).unwrap();
        let b = c.open(target()).unwrap();
        c.send(a, b"for-a").unwrap();
        c.send(b, b"for-b").unwrap();
        let frames = decode_all(&c.take_output());
        // open A, open B, send A, send B
        assert_eq!(frames[2].session_id, a);
        assert_eq!(frames[3].session_id, b);
        assert_eq!(frames[2].payload.as_deref(), Some(&b"for-a"[..]));
        assert_eq!(frames[3].payload.as_deref(), Some(&b"for-b"[..]));
    }

    #[test]
    fn receive_dispatches_payloads_to_sessions() {
        // Build a wire buffer from one carrier, then receive on another and
        // assert payloads land on the right session ids.
        let mut sender = Carrier::new();
        let a = sender.open(target()).unwrap();
        let b = sender.open(target()).unwrap();
        sender.send(a, b"alpha").unwrap();
        sender.send(b, b"beta").unwrap();
        sender.close(a, true).unwrap();
        let wire = sender.take_output();

        let mut receiver = Carrier::new();
        let events = receiver.receive(&wire).unwrap();
        // Frames: New(a), New(b), Data(a), Data(b), End(a,failed)
        let data_events: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Inbound::Data {
                    session_id,
                    payload,
                } => Some((*session_id, payload.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            data_events,
            vec![(a, b"alpha".to_vec()), (b, b"beta".to_vec())]
        );
        // The End(a) event reports failure.
        assert!(events.iter().any(|e| matches!(
            e,
            Inbound::Closed {
                session_id,
                failed: true
            } if *session_id == a
        )));
        assert!(!receiver.is_open(a));
        assert!(receiver.is_open(b));
    }

    #[test]
    fn send_on_unknown_session_fails_closed() {
        let mut c = Carrier::new();
        assert!(c.send(999, b"x").is_err());
    }

    #[test]
    fn send_on_closed_session_fails_closed() {
        let mut c = Carrier::new();
        let id = c.open(target()).unwrap();
        c.close(id, false).unwrap();
        assert!(c.send(id, b"x").is_err());
    }

    #[test]
    fn close_idempotent_on_closed_session() {
        let mut c = Carrier::new();
        let id = c.open(target()).unwrap();
        c.close(id, false).unwrap();
        // Second close must not error and must not emit another frame.
        assert!(!c.close(id, false).is_err());
    }

    #[test]
    fn close_on_unknown_session_fails_closed() {
        let mut c = Carrier::new();
        assert!(c.close(999, false).is_err());
    }

    // =====================================================================
    // D-54 батч 3 срез 1: Default, исчерпание id, ветки receive
    // (New+Data, Keep без данных, KeepAlive).
    // =====================================================================

    #[test]
    fn carrier_default_matches_new() {
        // Default делегирует в new(): id начинается с 1.
        let mut c = Carrier::default();
        assert_eq!(c.open(target()).unwrap(), 1);
        assert!(c.is_open(1));
    }

    #[test]
    fn session_id_space_exhaustion_fails_closed() {
        // id 1..=65534 выдаются; 65535-й open переполняет next_id →
        // protocol-ошибка (fail-closed, без wraparound).
        let mut c = Carrier::new();
        for expected in 1..=65534u16 {
            assert_eq!(c.open(target()).unwrap(), expected);
        }
        let err = c.open(target()).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn receive_new_frame_with_data_yields_data_event() {
        // New + Data-опция с инлайн-payload: диспетч как Data (оркл
        // допускает payload в открывающем кадре). Carrier.open не эммитит
        // data-кадры — собираем вручную.
        let frame = Frame {
            session_id: 21,
            status: FrameStatus::New,
            options: FrameOptions::default().with_data(),
            target: Some(target()),
            source: None,
            local: None,
            global_id: None,
            payload: Some(b"inline".to_vec()),
        };
        let mut wire = Vec::new();
        encode_frame(&frame, &mut wire).unwrap();
        let mut receiver = Carrier::new();
        let events = receiver.receive(&wire).unwrap();
        assert_eq!(
            events,
            vec![Inbound::Data {
                session_id: 21,
                payload: b"inline".to_vec(),
            }]
        );
        assert!(receiver.is_open(21));
    }

    #[test]
    fn receive_keep_without_data_is_ignored() {
        // Keep-кадр без Data-бита: событий нет (роутинг игнорирует).
        // meta_len=4: session(2)+status(Keep=0x02)+options(0x00).
        let wire = vec![0x00, 0x04, 0x00, 0x09, 0x02, 0x00];
        let mut receiver = Carrier::new();
        let events = receiver.receive(&wire).unwrap();
        assert!(events.is_empty());
    }

    #[test]
    fn receive_keepalive_yields_control_event() {
        // KeepAlive-кадр: Control-событие (liveness роутингом игнорируется).
        let frame = Frame {
            session_id: 31,
            status: FrameStatus::KeepAlive,
            options: FrameOptions::default(),
            target: None,
            source: None,
            local: None,
            global_id: None,
            payload: None,
        };
        let mut wire = Vec::new();
        encode_frame(&frame, &mut wire).unwrap();
        let mut receiver = Carrier::new();
        let events = receiver.receive(&wire).unwrap();
        assert_eq!(events, vec![Inbound::Control { session_id: 31 }]);
    }

    // =====================================================================
    // D-54 батч 3 срез 1 (раунд 2): региональные ветки ошибок Carrier.
    // =====================================================================

    #[test]
    fn open_with_oversized_domain_fails_closed() {
        // encode_addrport отбрасывает домен > 255 — open() прокидывает
        // ошибку; сессия не создаётся (раунд 2: `?`-ветка encode).
        let mut c = Carrier::new();
        let oversized = Target {
            network: MuxNetwork::Tcp,
            port: 80,
            address: Address::Domain("a".repeat(256)),
        };
        let err = c.open(oversized).unwrap_err();
        assert_eq!(err.kind(), "vless");
        assert!(!c.is_open(1));
    }

    #[test]
    fn receive_invalid_wire_fails_closed() {
        // Битый статус-байт во входе — decode_frame отбрасывает,
        // receive прокидывает (раунд 2: `?`-ветка декода).
        let mut c = Carrier::new();
        let wire = vec![0x00, 0x04, 0x00, 0x09, 0x7f, 0x00];
        assert!(c.receive(&wire).is_err());
    }
}
