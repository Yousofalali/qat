//! Zero-copy rkyv mesh frames and their length-prefixed wire representation.
//!
//! A wire frame is a four-byte big-endian body length followed by the rkyv
//! archive of [`MeshFrame`]. The body is written with rkyv's `unaligned`
//! format so that [`archived_frame`] can validate and borrow any byte slice,
//! including the body of a heap-allocated length-prefixed frame whose offset
//! from the allocation start is four bytes.

use std::time::{SystemTime, UNIX_EPOCH};

use rkyv::rancor;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::MeshError;

/// Number of bytes occupied by the big-endian body length prefix.
pub const FRAME_LENGTH_PREFIX_BYTES: usize = 4;

/// Hard upper bound for an encoded frame body.
///
/// The bound protects stream readers from allocating an arbitrary buffer from
/// a hostile four-byte length prefix while leaving ample room for telemetry,
/// binary artifacts and evidence payloads.
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// A QAT mesh event frame.
///
/// The same value can be archived with rkyv, serialized with serde (for JSON
/// control planes) and carried as a payload on the local bus or a QUIC stream.
#[derive(
    Archive, RkyvSerialize, RkyvDeserialize, Serialize, Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct MeshFrame {
    /// Logical channel or subject, for example `qat/telemetry`.
    pub topic: String,
    /// Sender-assigned sequence number.
    pub sequence: u64,
    /// UTC timestamp in microseconds since the Unix epoch.
    pub timestamp_us: i64,
    /// Opaque application payload.
    pub payload: Vec<u8>,
}

impl MeshFrame {
    /// Builds a frame whose payload is the JSON encoding of `value`.
    ///
    /// The sequence number is left at `0` so a [`crate::LocalBus`] or a caller
    /// can assign it, and `timestamp_us` is set to the current UTC time.
    pub fn json<T>(topic: &str, value: &T) -> Result<Self, MeshError>
    where
        T: Serialize + ?Sized,
    {
        let payload = serde_json::to_vec(value)?;
        Ok(Self {
            topic: topic.to_owned(),
            sequence: 0,
            timestamp_us: now_micros(),
            payload,
        })
    }

    /// Decodes this frame's payload as JSON into `T`.
    pub fn json_payload<T>(&self) -> Result<T, MeshError>
    where
        T: DeserializeOwned,
    {
        Ok(serde_json::from_slice(&self.payload)?)
    }
}

/// Borrowed, validated view of an encoded frame.
///
/// All accessors read directly from the byte buffer supplied to
/// [`archived_frame`]; no strings or vectors are copied.
impl ArchivedMeshFrame {
    /// Borrows the topic string directly from the encoded buffer.
    pub fn topic(&self) -> &str {
        self.topic.as_str()
    }

    /// Reads the archived sequence number.
    pub fn sequence(&self) -> u64 {
        u64::from(self.sequence)
    }

    /// Reads the archived UTC timestamp in microseconds.
    pub fn timestamp_us(&self) -> i64 {
        i64::from(self.timestamp_us)
    }

    /// Borrows the payload bytes directly from the encoded buffer.
    pub fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }

    /// Materializes an owned [`MeshFrame`] from this archived view.
    pub fn to_frame(&self) -> Result<MeshFrame, MeshError> {
        rkyv::deserialize::<MeshFrame, rancor::Error>(self)
            .map_err(|error| MeshError::Decode(error.to_string()))
    }
}

/// Returns the current UTC time in microseconds since the Unix epoch.
pub(crate) fn now_micros() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

/// Splits a wire frame into its length prefix and validated body slice.
fn wire_body(bytes: &[u8]) -> Result<&[u8], MeshError> {
    if bytes.len() < FRAME_LENGTH_PREFIX_BYTES {
        return Err(MeshError::InvalidFrame(format!(
            "frame is {} bytes, shorter than the {FRAME_LENGTH_PREFIX_BYTES}-byte length prefix",
            bytes.len()
        )));
    }
    let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if declared > MAX_FRAME_BYTES {
        return Err(MeshError::FrameTooLarge {
            length: declared,
            max: MAX_FRAME_BYTES,
        });
    }
    let body = &bytes[FRAME_LENGTH_PREFIX_BYTES..];
    if body.len() != declared {
        return Err(MeshError::InvalidFrame(format!(
            "length prefix declares {declared} body bytes but the buffer carries {}",
            body.len()
        )));
    }
    Ok(body)
}

/// Encodes a frame as a four-byte big-endian length prefix plus its rkyv body.
pub fn encode_frame(frame: &MeshFrame) -> Result<Vec<u8>, MeshError> {
    if frame.payload.len() > MAX_FRAME_BYTES {
        return Err(MeshError::FrameTooLarge {
            length: frame.payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let body = rkyv::to_bytes::<rancor::Error>(frame)
        .map_err(|error| MeshError::Encode(error.to_string()))?;
    let body_len = body.len();
    if body_len > MAX_FRAME_BYTES {
        return Err(MeshError::FrameTooLarge {
            length: body_len,
            max: MAX_FRAME_BYTES,
        });
    }
    let prefix = u32::try_from(body_len).map_err(|_| {
        MeshError::Encode(format!(
            "frame body of {body_len} bytes does not fit its length prefix"
        ))
    })?;
    let mut wire = Vec::with_capacity(FRAME_LENGTH_PREFIX_BYTES + body_len);
    wire.extend_from_slice(&prefix.to_be_bytes());
    wire.extend_from_slice(&body);
    Ok(wire)
}

/// Validates and decodes a complete wire frame into an owned [`MeshFrame`].
pub fn decode_frame(bytes: &[u8]) -> Result<MeshFrame, MeshError> {
    let body = wire_body(bytes)?;
    rkyv::from_bytes::<MeshFrame, rancor::Error>(body)
        .map_err(|error| MeshError::Decode(error.to_string()))
}

/// Validates a complete wire frame and returns a borrowed archived view.
///
/// The returned reference borrows from `bytes`; its strings and payload slice
/// point into the same allocation, so no payload copy takes place.
pub fn archived_frame(bytes: &[u8]) -> Result<&ArchivedMeshFrame, MeshError> {
    let body = wire_body(bytes)?;
    rkyv::access::<ArchivedMeshFrame, rancor::Error>(body)
        .map_err(|error| MeshError::Archive(error.to_string()))
}
