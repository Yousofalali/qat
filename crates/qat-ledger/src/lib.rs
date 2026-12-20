//! # qat-ledger — tamper-evident evidence ledger for PROJECT QAT
//!
//! `qat-ledger` is the chain-of-custody store behind QAT. Every observation,
//! inference, node, and edge is written to an append-only SQLite WAL log as a
//! signed, content-addressed record. The crate can replay deterministic
//! point-in-time snapshots and export self-contained, signed **Sijill**
//! (سجل) proof bundles in JSON or Markdown.
//!
//! ## What a record is
//!
//! A record is either a **node** ([`LedgerNode`]) or an **edge**
//! ([`LedgerEdge`]), at a one-based global `sequence` in a single hash chain.
//! Each record carries:
//!
//! * `id` and `blake3` — lowercase hex BLAKE3-256 of the canonical preimage
//!   (the content address; the two fields are equal);
//! * `sha256` — lowercase hex SHA-256 of the same canonical preimage bytes;
//! * `signature` — lowercase hex Ed25519 signature over the 32 raw BLAKE3
//!   digest bytes;
//! * `public_key` — the ledger's 32-byte Ed25519 public key in hex;
//! * `sequence` and `created_at_us` — non-decreasing Unix microseconds;
//! * for nodes: `kind` (all ten [`NodeKind`] variants), `label`, `attributes`
//!   (a sorted JSON object), `evidence`, and `parents` (full ids of earlier
//!   nodes — the parent DAG);
//! * for edges: `from`, `to` (full ids of earlier nodes), `relation`, and
//!   `evidence`.
//!
//! `evidence` is either [`EvidenceClass::Observed`] (raw fact) or
//! [`EvidenceClass::Inferred`] (derived statement), keeping the two strictly
//! apart in storage and in every proof.
//!
//! The `prev_hash` link is not a field of the public node/edge structs; it is
//! carried by [`LedgerRecord`] (the replay-log wrapper used in [`Snapshot`]
//! and [`SijillBundle`]) and stored in the `records` table. The first record
//! links to [`GENESIS_HASH`] (32 zero bytes).
//!
//! ## Canonical preimage
//!
//! The preimage is compact UTF-8 JSON with object keys sorted at every level.
//! Node records hash the object with keys
//! `attributes, created_at_us, evidence, kind, label, parents, prev_hash,
//! public_key, record_type, sequence, version`; edge records hash
//! `created_at_us, evidence, from, prev_hash, public_key, record_type,
//! relation, sequence, to, version`. `version` is `1`, `record_type` is
//! `"node"` or `"edge"`, and `kind`/`evidence` use the `snake_case`/lowercase
//! wire names. [`record_preimage`] rebuilds this text from a [`LedgerRecord`],
//! so independent verifiers do not have to trust this crate's verifier.
//!
//! ## Quick start
//!
//! ```
//! use qat_ledger::{
//!     EdgeDraft, EvidenceClass, Ledger, NodeDraft, NodeKind,
//! };
//!
//! # fn main() -> Result<(), qat_ledger::LedgerError> {
//! let ledger = Ledger::in_memory()?;
//!
//! let host = ledger.append_node(
//!     NodeDraft::new(NodeKind::Host, "web-01", EvidenceClass::Observed)
//!         .attribute("address", "10.0.0.5"),
//! )?;
//! let service = ledger.append_node(
//!     NodeDraft::new(NodeKind::Service, "sshd", EvidenceClass::Observed)
//!         .parent(&host.id)
//!         .attribute("port", 22),
//! )?;
//! let edge = ledger.append_edge(EdgeDraft::new(
//!     &service.id,
//!     &host.id,
//!     "runs_on",
//!     EvidenceClass::Inferred,
//! ))?;
//!
//! let report = ledger.verify()?;
//! assert!(report.valid);
//! assert_eq!(report.records, 3);
//! assert_eq!(report.head, edge.id);
//!
//! // Deterministic replay: the head snapshot, or a point in the past by hash.
//! let snapshot = ledger.checkout("")?;
//! assert_eq!(snapshot.node_count(), 2);
//! let earlier = ledger.checkout(&host.id[..12])?;
//! assert_eq!(earlier.record_count(), 1);
//!
//! // Signed Sijill proof: self-contained and cryptographically verifiable.
//! let proof = ledger.export_sijill("")?;
//! proof.verify_self_consistency()?; // chain check under the embedded key
//! assert!(proof.verify().is_err()); // unpinned is not a full pass
//! let trust = proof.check_trust(Some(&ledger.public_key_hex()));
//! assert!(trust.ok && trust.identity_verified);
//! proof.verify_with_public_key(&ledger.public_key_hex())?;
//! let json = proof.to_json_pretty();
//! let markdown = proof.to_markdown();
//! assert!(!json.is_empty() && !markdown.is_empty());
//! # Ok(())
//! # }
//! ```
//!
//! ## Checkout selectors
//!
//! [`Ledger::checkout`] interprets its target as follows:
//!
//! 1. empty (or whitespace) → the current head snapshot;
//! 2. `id:<hex>` or `blake3:<hex>` → full or unique-prefix record id;
//! 3. a 1..=64 character hex string → full id or unique prefix; if no record
//!    matches and the string is purely decimal, it is retried as a microsecond
//!    timestamp;
//! 4. decimal Unix microseconds → snapshot after the last record at or before
//!    that instant;
//! 5. RFC 3339 timestamp (for example `2026-12-20T13:43:00Z`) → same as (4).
//!
//! Prefix ambiguity is an error ([`LedgerError::AmbiguousCheckout`]); it is
//! never resolved arbitrarily. A timestamp checkout sets `snapshot.as_of_us`
//! to the requested instant; hash and head checkouts use the head record's
//! timestamp. A snapshot before the first record is empty with an empty `head`.
//!
//! ## Keys
//!
//! [`Ledger::open`] persists the Ed25519 key under
//! `<ledger root>/keys/ledger.ed25519`, where the ledger root is the directory
//! containing the SQLite database. For `Ledger::open("/data/qat-ledger.db")`
//! the key is `/data/keys/ledger.ed25519`; if `path` is an existing directory,
//! the database is `<path>/ledger.sqlite3` and the key is
//! `<path>/keys/ledger.ed25519`. [`Ledger::key_path`] returns the exact file.
//!
//! The key file is JSON (`format` `qat-ledger-key/1`, `algorithm` `ed25519`,
//! `secret_key` seed hex, `public_key` hex, `created_at_us`). It is created
//! atomically with `create_new` and mode `0600` on Unix. On Unix, opening a
//! ledger whose key file is readable or writable by group or other fails with
//! [`LedgerError::KeyStore`]. Reopening a ledger loads the same key, so
//! records written by earlier sessions still verify.
//! If metadata or records exist but the key file is missing,
//! [`LedgerError::KeyMissing`] is returned instead of silently minting a new
//! identity; a key file for a different key yields [`LedgerError::KeyMismatch`].
//! An existing key at the sibling location `<ledger root>/../keys/ledger.ed25519`
//! is adopted when the primary file does not exist (compatibility with the
//! original interface wording).
//!
//! [`Ledger::in_memory`] creates an ephemeral SQLite database and a fresh
//! random Ed25519 key that never touch disk (SQLite's memory journal applies
//! instead of WAL, which is a file-backed mode).
//!
//! ## Storage and tamper model
//!
//! The SQLite database runs in WAL mode with `synchronous = FULL` and a
//! five-second busy timeout. Append operations use `BEGIN IMMEDIATE`
//! transactions, so sequence, timestamp, and `prev_hash` allocation are atomic
//! across threads and across separate handles on the same file. The schema
//! (documented in `src/store.rs`) is a `meta` table and a `records` table whose
//! `body` column is an rkyv archive and whose `preimage` column is the
//! canonical JSON that was hashed and signed.
//!
//! [`Ledger::verify`] returns an [`IntegrityReport`] and reports (rather than
//! panics on) every problem it can find:
//!
//! * decoded rkyv body fields versus the row's `sequence`, `created_at_us`,
//!   `prev_hash`, `public_key`, and record type;
//! * the stored canonical preimage versus a preimage rebuilt from the content;
//! * `id`, `blake3`, and `sha256` versus recomputed BLAKE3/SHA-256 digests;
//! * each Ed25519 signature over the BLAKE3 digest using the record's key, and
//!   that key's equality with the ledger key;
//! * contiguous sequences from 1, the `prev_hash` chain from [`GENESIS_HASH`],
//!   non-decreasing timestamps, and unique ids;
//! * every node parent and every edge endpoint being a full id of an earlier
//!   node;
//! * metadata `public_key`, and the tail anchor `record_count`/`head` versus
//!   the stored rows (so deleting or appending SQL rows behind the ledger's
//!   back is detected).
//!
//! Editing any byte of any record, deleting a row, inserting a row, or editing
//! metadata therefore produces `valid == false` with diagnostics. What a
//! single-file ledger cannot detect on its own is wholesale replacement of the
//! database *and* the key file together, disclosure of the signing key, or a
//! coordinated rewrite that removes records *and* updates the metadata tail
//! anchor to a shorter valid signed prefix. Export a Sijill proof and pin its
//! head, hash, and public key out of band (or against a second ledger) so that
//! history rollback is visible.
//!
//! ## Sijill proofs
//!
//! [`Ledger::export_sijill`] / [`Ledger::write_sijill`] produce a
//! [`SijillBundle`]: the snapshot's complete replay log (with every
//! `prev_hash`), the node and edge maps, the ledger public key, the export
//! timestamp, a BLAKE3 `bundle_hash`, and an Ed25519 `signature` over the
//! canonical payload. The payload is the canonical JSON of
//! `{format, issued_at_us, ledger_public_key, snapshot}`.
//!
//! [`SijillBundle::verify_self_consistency`] re-checks the entire chain, every
//! record hash and signature, parent/endpoint references, snapshot-map
//! consistency, the head, the `as_of_us` bound, and the bundle signature
//! **without** the ledger database. `Ok` from that call is self-consistency
//! under the embedded key. [`SijillBundle::verify`] refuses to call that
//! result a full pass: it has no pin, so a self-consistent bundle returns
//! `Err`. [`SijillBundle::check_trust`] returns the machine-readable result:
//! `ok` is true only when a caller-supplied pin matches.
//! [`SijillBundle::verify_with_public_key`] additionally pins the expected
//! ledger key. [`SijillBundle::to_markdown`] renders the proof for review and
//! prints the unpinned verdict; [`SijillBundle::to_json_pretty`] is the
//! authoritative `.qat-proof` JSON form. [`verify_sijill_json`] parses a
//! `.qat-proof` document and checks self-consistency. Its `Ok` is not a full
//! pass.
//!
//! Note that self-contained verification establishes internal consistency and
//! possession of the embedded signing key, not that the key is the identity you
//! expect — use [`SijillBundle::check_trust`] or
//! [`SijillBundle::verify_with_public_key`] for that.

#![forbid(unsafe_code)]

mod canonical;
mod codec;
mod error;
mod keys;
mod ledger;
mod model;
mod sijill;
mod store;
mod verify;

pub use canonical::{canonical_json, record_preimage};
pub use codec::{decode_record_body, encode_record_body, BodyPayload, RecordBody, BODY_VERSION};
pub use error::LedgerError;
pub use keys::{KEY_FILE_NAME, KEY_FORMAT};
pub use ledger::Ledger;
pub use model::{
    EdgeDraft, EvidenceClass, IntegrityReport, LedgerEdge, LedgerNode, LedgerRecord, NodeDraft,
    NodeKind, RecordType, Snapshot, GENESIS_HASH, LEDGER_FORMAT, SCHEMA_VERSION, SIJILL_FORMAT,
};
pub use sijill::{verify_sijill_json, ProofTrustReport, SijillBundle};
