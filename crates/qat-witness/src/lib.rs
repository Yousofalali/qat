//! Local witness for C2SP signed checkpoints.
//!
//! A witness keeps the latest checkpoint it accepted for each log origin.
//! A new checkpoint is cosigned only when the log signature verifies and a
//! consistency proof shows the new tree extends that stored checkpoint.
//! Cosignatures are timestamped Ed25519 checkpoint cosignatures, type 0x04,
//! as used by c2sp.org/tlog-cosignature and by Tracekit's experimental
//! witness path. They can be checked offline from the note and the witness
//! verifier key. This crate does not run a public service.

#![forbid(unsafe_code)]

pub mod merkle;
pub mod note;
pub mod witness;

pub use witness::{verify_cosigned_note, Witness, WitnessError};
