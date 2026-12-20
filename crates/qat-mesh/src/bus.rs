//! In-process pub/sub bus built on a Tokio broadcast channel.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::broadcast;

use crate::error::MeshError;
use crate::frame::{encode_frame, now_micros, MeshFrame};

/// A local fan-out bus that carries rkyv-encoded frames as reference-counted bytes.
///
/// Each published payload becomes a [`MeshFrame`] with the bus-assigned sequence
/// and the current UTC timestamp. Subscribers receive the four-byte
/// length-prefixed rkyv wire bytes and can hand them directly to
/// [`crate::decode_frame`] or [`crate::archived_frame`]. Sequence numbers start
/// at `1`, so a freshly constructed bus reports `next_sequence() == 1`.
#[derive(Clone, Debug)]
pub struct LocalBus {
    sender: broadcast::Sender<Bytes>,
    sequence: Arc<AtomicU64>,
}

impl LocalBus {
    /// Creates a bus with room for `capacity` queued frames per subscriber.
    ///
    /// A zero capacity is raised to one because Tokio's broadcast channel
    /// cannot be constructed with a zero-sized ring buffer. The bus does not
    /// fail on a missing subscriber: publishes are retained only for active
    /// subscribers, matching normal broadcast semantics.
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(1));
        Self {
            sender,
            sequence: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Publishes `payload` under `topic` and returns the assigned sequence number.
    ///
    /// The frame is rkyv-encoded before it reaches the channel. When no
    /// subscriber exists the frame is simply dropped by the broadcast channel
    /// and the call still succeeds, returning the sequence number it used.
    pub fn publish(&self, topic: &str, payload: &[u8]) -> Result<u64, MeshError> {
        let sequence = self.sequence.fetch_add(1, Ordering::SeqCst);
        let frame = MeshFrame {
            topic: topic.to_owned(),
            sequence,
            timestamp_us: now_micros(),
            payload: payload.to_vec(),
        };
        let wire = encode_frame(&frame)?;
        // `send` only reports the absence of receivers, which is not an error
        // for a broadcast bus.
        let _ = self.sender.send(Bytes::from(wire));
        Ok(sequence)
    }

    /// Subscribes to all frames published after this call.
    pub fn subscribe(&self) -> broadcast::Receiver<Bytes> {
        self.sender.subscribe()
    }

    /// Returns the sequence number the next `publish` will attempt to use.
    ///
    /// Under concurrent publishers this is a snapshot; the value returned by a
    /// successful `publish` is authoritative for that frame.
    pub fn next_sequence(&self) -> u64 {
        self.sequence.load(Ordering::SeqCst)
    }
}
