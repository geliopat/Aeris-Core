//! Per-client event lanes implementing the backpressure contract (§6):
//! control lane is small and immediate (overflow closes the session), bulk
//! lane drops the oldest events and counts drops. The writer thread blocks
//! on [`EventQueue::pop`]; the runtime never blocks on a slow client.
//!
//! Delivery order (D-53 resolution): [`EventQueue::pop`] serves the oldest
//! Control/Result message before any Bulk message — control events must not
//! queue behind the bulk backlog (IPC-CONTRACT §6 «control (сразу, не
//! отбрасываются)»); within equal priority the order is push order (FIFO).

use crate::contract::{ServerMessage, streams};
use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// Immediate control events (status/errors/config/session). Overflow closes.
    Control,
    /// Bulk telemetry events (traffic/aggregates). Oldest are dropped first.
    Bulk,
    /// Request responses (Result/Pong/HelloOk). Reliable; overflow closes.
    Result,
}

impl Lane {
    pub fn of(stream: &str) -> Self {
        match stream {
            streams::STATUS | streams::ERRORS | streams::CONFIG | streams::EVENTS_DROPPED => {
                Lane::Control
            }
            _ => Lane::Bulk,
        }
    }

    fn capacity(self) -> usize {
        match self {
            Lane::Control => crate::contract::CONTROL_LANE_CAPACITY,
            Lane::Bulk => crate::contract::BULK_LANE_CAPACITY,
            Lane::Result => crate::contract::RESULT_LANE_CAPACITY,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Accepted,
    /// A bulk event displaced the oldest queued event of the same stream.
    DroppedOldest,
    /// The control lane is full; the session must be closed.
    ControlOverflow,
}

#[derive(Debug, Default)]
pub struct DroppedCounters {
    per_stream: std::collections::HashMap<String, u64>,
}

impl DroppedCounters {
    pub fn record(&mut self, stream: &str) {
        *self.per_stream.entry(stream.to_owned()).or_insert(0) += 1;
    }

    pub fn take(&mut self) -> Vec<(String, u64)> {
        std::mem::take(&mut self.per_stream).into_iter().collect()
    }
}

struct Queued {
    messages: VecDeque<(Lane, ServerMessage)>,
    closed: bool,
}

/// Bounded two-lane event queue shared between the dispatch side and the
/// blocking pipe writer thread.
pub struct EventQueue {
    state: Mutex<Queued>,
    notify: Condvar,
    dropped: Mutex<DroppedCounters>,
}

impl EventQueue {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(Queued {
                messages: VecDeque::new(),
                closed: false,
            }),
            notify: Condvar::new(),
            dropped: Mutex::new(DroppedCounters::default()),
        }
    }

    pub fn push(&self, lane: Lane, message: ServerMessage) -> PushOutcome {
        let mut guard = lock(&self.state);
        if guard.closed {
            return PushOutcome::ControlOverflow;
        }
        let capacity = lane.capacity();
        if lane == Lane::Bulk {
            // Drop the oldest bulk event when the lane is saturated so the
            // control lane and the core never wait for a slow client.
            while guard
                .messages
                .iter()
                .filter(|(queued_lane, _)| *queued_lane == Lane::Bulk)
                .count()
                >= capacity
            {
                if let Some(position) = guard
                    .messages
                    .iter()
                    .position(|(queued_lane, _)| *queued_lane == Lane::Bulk)
                {
                    let (_, displaced) = guard.messages.remove(position).expect("queued");
                    let stream = stream_name(&displaced).to_owned();
                    self.dropped.lock().expect("dropped mutex").record(&stream);
                }
            }
            guard.messages.push_back((lane, message));
            self.notify.notify_one();
            PushOutcome::Accepted
        } else {
            // Control and Result lanes are reliable: saturation closes the
            // session rather than silently dropping responses or events.
            let queued = guard
                .messages
                .iter()
                .filter(|(queued_lane, _)| *queued_lane == lane)
                .count();
            if queued >= capacity {
                PushOutcome::ControlOverflow
            } else {
                guard.messages.push_back((lane, message));
                self.notify.notify_one();
                PushOutcome::Accepted
            }
        }
    }

    /// Records dropped-bulk notifications produced by displacement.
    pub fn drain_dropped(&self) -> Vec<(String, u64)> {
        let mut counters = self.dropped.lock().expect("dropped mutex");
        counters.take()
    }

    /// Blocks until a message is available or the queue is closed.
    ///
    /// Delivery order honours the backpressure contract (§6): the oldest
    /// Control/Result message is served before any Bulk message, so a
    /// control event never waits behind the bulk backlog. Within equal
    /// priority the order is push order (FIFO).
    pub fn pop(&self) -> Option<ServerMessage> {
        let mut guard = lock(&self.state);
        loop {
            // Prefer the oldest Control/Result message over any Bulk
            // message (control is immediate, §6).
            if let Some(position) = guard
                .messages
                .iter()
                .position(|(lane, _)| *lane != Lane::Bulk)
            {
                // The position came from this deque under this lock, so the
                // removal cannot fail.
                let (_, message) = guard.messages.remove(position).expect("queued");
                return Some(message);
            }
            // No reliable message queued: serve the oldest bulk (FIFO).
            if let Some((_, message)) = guard.messages.pop_front() {
                return Some(message);
            }
            if guard.closed {
                return None;
            }
            guard = self.notify.wait(guard).expect("event queue mutex");
        }
    }

    /// Wakes the writer and makes subsequent pushes fail.
    pub fn close(&self) {
        let mut guard = lock(&self.state);
        guard.closed = true;
        self.notify.notify_all();
    }
}

impl Default for EventQueue {
    fn default() -> Self {
        Self::new()
    }
}

fn stream_name(message: &ServerMessage) -> &str {
    match message {
        ServerMessage::Event { stream, .. } => stream,
        _ => "",
    }
}

/// Locks the queue state, recovering from a poisoned lock instead of
/// propagating the panic. The guarded data is a plain message deque with no
/// invariant a panicked writer could violate, so a poisoned lock here means
/// "another thread panicked elsewhere", not "the queue is corrupt" — keeping
/// the queue serviceable avoids cascading one panic into every lane user.
fn lock(state: &Mutex<Queued>) -> MutexGuard<'_, Queued> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(stream: &str, seq: u64) -> ServerMessage {
        ServerMessage::Event {
            stream: stream.to_owned(),
            seq,
            payload: serde_json::json!({ "n": seq }),
        }
    }

    #[test]
    fn control_lane_overflow_reports() {
        let queue = EventQueue::new();
        for index in 0..crate::contract::CONTROL_LANE_CAPACITY {
            assert_eq!(
                queue.push(Lane::Control, event(streams::STATUS, index as u64)),
                PushOutcome::Accepted
            );
        }
        assert_eq!(
            queue.push(Lane::Control, event(streams::STATUS, 999)),
            PushOutcome::ControlOverflow
        );
    }

    #[test]
    fn bulk_lane_drops_oldest_and_counts() {
        let queue = EventQueue::new();
        for index in 0..crate::contract::BULK_LANE_CAPACITY {
            assert_eq!(
                queue.push(Lane::Bulk, event(streams::TRAFFIC, index as u64)),
                PushOutcome::Accepted
            );
        }
        // One more: the oldest (seq 0) must be displaced and counted.
        assert_eq!(
            queue.push(Lane::Bulk, event(streams::TRAFFIC, 999)),
            PushOutcome::Accepted
        );
        let dropped = queue.drain_dropped();
        assert_eq!(dropped, vec![(streams::TRAFFIC.to_owned(), 1u64)]);
        let first = queue.pop().expect("queued");
        match first {
            ServerMessage::Event { seq, .. } => assert_eq!(seq, 1),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn default_queue_matches_new() {
        // D-54: the Default impl must behave identically to new() —
        // push/pop/close all work on a default-constructed queue.
        let queue = EventQueue::default();
        assert_eq!(
            queue.push(Lane::Control, event(streams::STATUS, 1)),
            PushOutcome::Accepted
        );
        assert!(queue.pop().is_some());
        queue.close();
        assert!(queue.pop().is_none());
    }

    #[test]
    fn bulk_displacement_counts_non_event_under_empty_stream() {
        // D-54: the stream_name fallback for non-Event messages — a
        // displaced Result in the bulk lane is counted under the empty
        // stream name without panicking (the drop accounting must stay
        // total for whatever the producers push).
        let queue = EventQueue::new();
        for index in 0..crate::contract::BULK_LANE_CAPACITY {
            assert_eq!(
                queue.push(
                    Lane::Bulk,
                    ServerMessage::result_ok(index as u64, serde_json::json!({})),
                ),
                PushOutcome::Accepted
            );
        }
        // One more non-Event push displaces the oldest Result.
        assert_eq!(
            queue.push(
                Lane::Bulk,
                ServerMessage::result_ok(999, serde_json::json!({})),
            ),
            PushOutcome::Accepted
        );
        let dropped = queue.drain_dropped();
        assert_eq!(dropped, vec![("".to_owned(), 1u64)]);
    }

    #[test]
    fn close_wakes_pop() {
        let queue = std::sync::Arc::new(EventQueue::new());
        std::thread::spawn({
            let queue = std::sync::Arc::clone(&queue);
            move || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                queue.close();
            }
        });
        queue.push(Lane::Control, event(streams::STATUS, 1));
        let first = queue.pop().expect("drained");
        assert!(matches!(first, ServerMessage::Event { seq: 1, .. }));
        assert!(queue.pop().is_none());
    }

    #[test]
    fn lane_classification() {
        assert_eq!(Lane::of(streams::STATUS), Lane::Control);
        assert_eq!(Lane::of(streams::ERRORS), Lane::Control);
        assert_eq!(Lane::of(streams::CONFIG), Lane::Control);
        assert_eq!(Lane::of(streams::TRAFFIC), Lane::Bulk);
        assert_eq!(Lane::of(streams::AGGREGATES), Lane::Bulk);
    }
}
