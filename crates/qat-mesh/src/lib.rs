//! # qat-mesh
//!
//! `qat-mesh` is the transport layer of PROJECT QAT. It provides:
//!
//! * [`MeshFrame`], a rkyv-archived event frame with a four-byte big-endian
//!   length prefix on the wire;
//! * [`encode_frame`], [`decode_frame`] and the true zero-copy
//!   [`archived_frame`] accessor backed by rkyv validation;
//! * [`LocalBus`], a Tokio broadcast fan-out that carries rkyv frames as
//!   [`bytes::Bytes`];
//! * [`QuicMeshEndpoint`], a QUIC endpoint using mutual TLS with a shared
//!   rcgen-issued CA, per-node leaf certificates and ALPN `qat-mesh/1`;
//! * [`MeshConnection`] with one-way `send`/`recv` and request/response
//!   `rpc`/`accept_rpc` over length-prefixed QUIC streams.
//!
//! ## Wire format
//!
//! ```text
//! +--------------------------+-------------------------------------+
//! | body length: u32, big-end | rkyv archive of MeshFrame (body)    |
//! +--------------------------+-------------------------------------+
//! ```
//!
//! The rkyv archive uses the `unaligned` format so the body may live at any
//! offset, including four bytes into a heap allocation as produced by
//! [`encode_frame`]. Validation happens before any archived field is exposed,
//! which makes [`archived_frame`] safe for untrusted input.
//!
//! ## Quick start
//!
//! ```
//! use qat_mesh::{archived_frame, decode_frame, encode_frame, MeshFrame};
//!
//! let frame = MeshFrame {
//!     topic: "qat/telemetry".to_owned(),
//!     sequence: 7,
//!     timestamp_us: 1_700_000_000_000_000,
//!     payload: b"hello mesh".to_vec(),
//! };
//! let wire = encode_frame(&frame).expect("frame encodes");
//! assert_eq!(decode_frame(&wire).expect("frame decodes"), frame);
//!
//! let archived = archived_frame(&wire).expect("archived frame validates");
//! assert_eq!(archived.topic(), "qat/telemetry");
//! assert_eq!(archived.payload(), b"hello mesh");
//! ```

#![forbid(unsafe_code)]

mod bus;
mod error;
mod frame;
mod pki;
mod quic;

pub use bytes::Bytes;

pub use bus::LocalBus;
pub use error::MeshError;
pub use frame::{
    archived_frame, decode_frame, encode_frame, ArchivedMeshFrame, MeshFrame,
    FRAME_LENGTH_PREFIX_BYTES, MAX_FRAME_BYTES,
};
pub use quic::{MeshConnection, MeshRpcRequest, QuicMeshEndpoint, ALPN_PROTOCOL};
pub use quinn;
