use crate::frame::*;

#[derive(Debug, Eq, PartialEq)]
pub struct Priority {
    stream_id: StreamId,
    dependency: StreamDependency,
}

/// Aeris fork patch (D-35): re-exported via `h2::StreamDependency` so browser
/// presets can attach an RFC 7540 §6.2 stream dependency to outgoing HEADERS
/// frames without the `unstable` feature.
#[derive(Debug, Eq, PartialEq, Clone)]
pub struct StreamDependency {
    /// The ID of the stream dependency target
    dependency_id: StreamId,

    /// The weight for the stream. The value exposed (and set) here is always in
    /// the range [0, 255], instead of [1, 256] (as defined in section 5.3.2.)
    /// so that the value fits into a `u8`.
    weight: u8,

    /// True if the stream dependency is exclusive.
    is_exclusive: bool,
}

impl Priority {
    pub fn load(head: Head, payload: &[u8]) -> Result<Self, Error> {
        let dependency = StreamDependency::load(payload)?;

        if dependency.dependency_id() == head.stream_id() {
            return Err(Error::InvalidDependencyId);
        }

        Ok(Priority {
            stream_id: head.stream_id(),
            dependency,
        })
    }
}

impl<B> From<Priority> for Frame<B> {
    fn from(src: Priority) -> Self {
        Frame::Priority(src)
    }
}

// ===== impl StreamDependency =====

impl StreamDependency {
    /// Aeris fork patch (D-35): convenience constructor for the browser
    /// preset — root-stream dependency (id 0), exclusive, given weight.
    /// Avoids exposing `frame::StreamId` alongside the crate-root
    /// `share::StreamId` re-export (distinct types).
    pub fn root_exclusive(weight: u8) -> Self {
        StreamDependency {
            dependency_id: StreamId::ZERO,
            weight,
            is_exclusive: true,
        }
    }

    /// Aeris fork patch (D-35): constructor exposed via the crate-root
    /// re-export.
    pub fn new(dependency_id: StreamId, weight: u8, is_exclusive: bool) -> Self {
        StreamDependency {
            dependency_id,
            weight,
            is_exclusive,
        }
    }

    /// Aeris fork patch (D-35): exposed via the crate-root re-export.
    pub fn load(src: &[u8]) -> Result<Self, Error> {
        if src.len() != 5 {
            return Err(Error::InvalidPayloadLength);
        }

        // Parse the stream ID and exclusive flag
        let (dependency_id, is_exclusive) = StreamId::parse(&src[..4]);

        // Read the weight
        let weight = src[4];

        Ok(StreamDependency::new(dependency_id, weight, is_exclusive))
    }

    /// Aeris fork patch (D-35): exposed via the crate-root re-export.
    pub fn dependency_id(&self) -> StreamId {
        self.dependency_id
    }

    /// Aeris fork patch (D-35): accessors needed by the HEADERS encoder.
    pub fn weight(&self) -> u8 {
        self.weight
    }

    /// Aeris fork patch (D-35): accessors needed by the HEADERS encoder.
    pub fn is_exclusive(&self) -> bool {
        self.is_exclusive
    }
}
