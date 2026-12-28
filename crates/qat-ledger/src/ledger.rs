//! The append-only QAT evidence ledger backed by SQLite in WAL mode.
//!
//! # Chain construction
//!
//! Records are appended one at a time under an `IMMEDIATE` SQLite transaction
//! and an in-process mutex, which makes sequence assignment, timestamp
//! monotonicity, and `prev_hash` linking atomic even with many threads sharing
//! one [`Ledger`] and safe across separate handles opened on the same file.
//!
//! For a new record the ledger:
//!
//! 1. resolves node references (full id or unique prefix) inside the write
//!    transaction so parents and edge endpoints can only point at earlier
//!    nodes;
//! 2. assigns `sequence = head.sequence + 1` and `prev_hash = head.id`
//!    (or `1` / [`GENESIS_HASH`] for an empty ledger);
//! 3. chooses `created_at_us`: an explicit draft timestamp must not be older
//!    than the head, and `None` uses the wall clock clamped to the head's
//!    timestamp;
//! 4. builds the canonical preimage, the rkyv body, the BLAKE3/SHA-256 digests,
//!    and the Ed25519 signature;
//! 5. inserts the row and updates the metadata tail anchor in the same
//!    transaction.
//!
//! A failed append rolls back and consumes no sequence number.
//!
//! # Checkout selectors
//!
//! [`Ledger::checkout`] accepts, in this order of interpretation:
//!
//! * the empty string (or whitespace) for the current head;
//! * `id:<hex>` / `blake3:<hex>` for an explicit full or unique-prefix record
//!   id (use this to select a digit-only hash prefix unambiguously);
//! * a 1..=64 character hex string, matched as a full id or unique prefix of a
//!   record id (case-insensitive). If no record matches, a purely numeric
//!   string is treated as a microsecond timestamp;
//! * a decimal integer in Unix microseconds;
//! * an RFC 3339 timestamp such as `2026-12-20T12:00:00Z` or
//!   `2026-12-20T15:00:00+03:00`.
//!
//! Timestamp checkout returns the state after the last record whose
//! `created_at_us` is at or before the requested instant; if the instant
//! precedes the first record the snapshot is empty. The snapshot's `as_of_us`
//! is the requested instant, while `head` is the id of the last included
//! record. Hash and head checkouts use the head record's timestamp as
//! `as_of_us`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, TransactionBehavior};
use serde_json::Value;

use crate::canonical::{
    blake3_digest_of, blake3_hex_of, canonical_attributes, edge_preimage, is_hex_prefix,
    node_preimage, now_us, record_preimage, sha256_hex_of,
};
use crate::codec::{decode_record_body, encode_record_body, BodyPayload, RecordBody, BODY_VERSION};
use crate::error::LedgerError;
use crate::keys::{generate_ephemeral_key, resolve_key, LedgerKey};
use crate::model::{
    EdgeDraft, IntegrityReport, LedgerEdge, LedgerNode, LedgerRecord, NodeDraft, RecordType,
    Snapshot, GENESIS_HASH,
};
use crate::sijill::SijillBundle;
use crate::store::{
    self, configure_connection, count_rows, head_id, init_schema, insert_record, last_record,
    load_meta, node_index, parse_meta, read_rows, update_tail_meta, NewRecordRow, RecordRow,
    DEFAULT_DB_FILE, KEYS_DIR,
};
use crate::verify::verify_record_sequence;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A tamper-evident, append-only evidence ledger.
///
/// `Ledger` is `Send + Sync`; methods take `&self` and serialize database
/// access through an internal mutex. Cloning is intentionally not supported:
/// share it as `Arc<Ledger>`.
pub struct Ledger {
    conn: Mutex<Connection>,
    key: LedgerKey,
    db_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
}

impl fmt::Debug for Ledger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ledger")
            .field("db_path", &self.db_path)
            .field("key_path", &self.key_path)
            .field("public_key_hex", &self.key.public_key_hex())
            .finish_non_exhaustive()
    }
}

impl Ledger {
    /// Open (or create) a file-backed ledger at `path`.
    ///
    /// * `path` names the SQLite database file. Missing parent directories are
    ///   created. If `path` already exists as a directory, the database is
    ///   `<path>/ledger.sqlite3` and the ledger root is `<path>`.
    /// * The Ed25519 key is persisted at `<ledger root>/keys/ledger.ed25519`
    ///   (for `/data/ledger.db` that is `/data/keys/ledger.ed25519`; see
    ///   [`Ledger::key_path`]). An existing key at the sibling compatibility
    ///   location `<ledger root>/../keys/ledger.ed25519` is adopted if the
    ///   primary file is absent.
    /// * The database uses SQLite WAL (`journal_mode = WAL`,
    ///   `synchronous = FULL`).
    /// * Using `":memory:"` as the path is equivalent to [`Ledger::in_memory`].
    ///
    /// An established ledger never silently rotates its key: if metadata (or
    /// any record) exists and the key file is missing, [`LedgerError::KeyMissing`]
    /// is returned; if the key file belongs to another key,
    /// [`LedgerError::KeyMismatch`] is returned.
    pub fn open(path: impl AsRef<Path>) -> Result<Ledger, LedgerError> {
        let raw = path.as_ref();
        if raw == Path::new(":memory:") {
            return Self::in_memory();
        }
        let (db_path, ledger_root) = resolve_db_path(raw)?;
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| LedgerError::io(parent, error))?;
            }
        }
        let key_dir = ledger_root.join(KEYS_DIR);

        let mut conn = Connection::open(&db_path)?;
        configure_connection(&conn, true)?;
        init_schema(&mut conn)?;

        let meta_map = load_meta(&conn)?;
        let stored_records = count_rows(&conn)?;
        let expected_public_key = meta_map.get(store::META_PUBLIC_KEY).map(String::as_str);
        let (key, selected_key_path) =
            resolve_key(&key_dir, expected_public_key, stored_records > 0)?;

        if meta_map.is_empty() {
            if stored_records > 0 {
                return Err(LedgerError::Metadata(format!(
                    "ledger {} contains {stored_records} record(s) but its metadata table is empty",
                    db_path.display()
                )));
            }
            let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            store::initialise_meta(&transaction, key.public_key_hex(), 0, "")?;
            transaction.commit()?;
        } else {
            let meta = parse_meta(&meta_map)?;
            if meta.public_key != key.public_key_hex() {
                return Err(LedgerError::KeyMismatch {
                    path: selected_key_path.clone(),
                    expected: meta.public_key,
                    actual: key.public_key_hex().to_string(),
                });
            }
        }

        Ok(Self {
            conn: Mutex::new(conn),
            key,
            db_path: Some(db_path),
            key_path: Some(selected_key_path),
        })
    }

    /// Create an ephemeral in-memory ledger with a fresh random Ed25519 key.
    ///
    /// Nothing is written to disk: the database lives in memory (SQLite's
    /// memory journal, since WAL is a file-backed mode) and the key exists
    /// only for the lifetime of the handle. Use [`Ledger::open`] for durable
    /// ledgers and WAL semantics.
    pub fn in_memory() -> Result<Ledger, LedgerError> {
        let mut conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        init_schema(&mut conn)?;
        let key = generate_ephemeral_key();
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        store::initialise_meta(&transaction, key.public_key_hex(), 0, "")?;
        transaction.commit()?;
        Ok(Self {
            conn: Mutex::new(conn),
            key,
            db_path: None,
            key_path: None,
        })
    }

    /// Create an in-memory ledger that signs with the persistent Ed25519 key
    /// stored in `key_dir/ledger.ed25519` (created on first use).
    ///
    /// The database is still in memory: no prior records are carried between
    /// transactions. Only the signing identity persists, which lets separate
    /// Aegis transactions be checked against one published public key without
    /// re-exporting earlier ledger history.
    pub fn in_memory_with_key_dir(key_dir: impl AsRef<Path>) -> Result<Ledger, LedgerError> {
        let key_dir = key_dir.as_ref();
        let (key, selected_key_path) = resolve_key(key_dir, None, false)?;
        let mut conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        init_schema(&mut conn)?;
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        store::initialise_meta(&transaction, key.public_key_hex(), 0, "")?;
        transaction.commit()?;
        Ok(Self {
            conn: Mutex::new(conn),
            key,
            db_path: None,
            key_path: Some(selected_key_path),
        })
    }

    /// Lowercase hex of the ledger's Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        self.key.public_key_hex().to_string()
    }

    /// Path of the key file backing this ledger, or `None` for an in-memory
    /// ledger.
    pub fn key_path(&self) -> Option<&Path> {
        self.key_path.as_deref()
    }

    /// Path of the SQLite database backing this ledger, or `None` for an
    /// in-memory ledger.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    /// Number of records currently stored in the ledger.
    pub fn len(&self) -> Result<usize, LedgerError> {
        let conn = self.lock_conn()?;
        count_rows(&conn)
    }

    /// Whether the ledger contains no records.
    pub fn is_empty(&self) -> Result<bool, LedgerError> {
        Ok(self.len()? == 0)
    }

    /// Id of the newest record, or `None` when the ledger is empty.
    pub fn head(&self) -> Result<Option<String>, LedgerError> {
        let conn = self.lock_conn()?;
        head_id(&conn)
    }

    /// Append a node record and return it as persisted.
    ///
    /// Validates that the label is non-empty, resolves `parents` against
    /// earlier nodes (full ids or unique prefixes), and enforces monotonic
    /// timestamps. See the module docs for the chain construction.
    pub fn append_node(&self, draft: NodeDraft) -> Result<LedgerNode, LedgerError> {
        if draft.label.trim().is_empty() {
            return Err(LedgerError::InvalidDraft(
                "node label must not be empty".to_string(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (sequence, prev_hash, last_timestamp) = next_chain_position(&transaction)?;

        let mut parents: Vec<String> = Vec::new();
        for reference in &draft.parents {
            let (resolved, _) = resolve_node_ref(&transaction, reference)?;
            if !parents.iter().any(|existing| existing == &resolved) {
                parents.push(resolved);
            }
        }

        let created_at_us = resolve_timestamp(draft.created_at_us, last_timestamp)?;
        let public_key = self.key.public_key_hex().to_string();
        let attributes_json = canonical_attributes(&draft.attributes);
        let body = RecordBody {
            version: BODY_VERSION,
            sequence,
            created_at_us,
            prev_hash: prev_hash.clone(),
            public_key: public_key.clone(),
            payload: BodyPayload::Node {
                kind: draft.kind,
                label: draft.label.clone(),
                attributes_json,
                evidence: draft.evidence,
                parents: parents.clone(),
            },
        };
        let body_bytes = encode_record_body(&body)?;
        let preimage = node_preimage(
            draft.kind,
            &draft.label,
            &draft.attributes,
            draft.evidence,
            &parents,
            sequence,
            created_at_us,
            &prev_hash,
            &public_key,
        );
        let digest = blake3_digest_of(preimage.as_bytes());
        let id = hex::encode(digest);
        let sha256 = sha256_hex_of(preimage.as_bytes());
        let signature = self.key.sign_digest_hex(&digest);

        let node = LedgerNode {
            id: id.clone(),
            kind: draft.kind,
            label: draft.label,
            attributes: draft.attributes,
            evidence: draft.evidence,
            parents,
            sequence,
            created_at_us,
            blake3: id.clone(),
            sha256,
            signature,
            public_key,
        };

        insert_record(
            &transaction,
            &NewRecordRow {
                sequence: node.sequence,
                id: &node.id,
                record_type: RecordType::Node.as_str(),
                created_at_us: node.created_at_us,
                prev_hash: &prev_hash,
                blake3: &node.blake3,
                sha256: &node.sha256,
                signature: &node.signature,
                public_key: &node.public_key,
                body: &body_bytes,
                preimage: &preimage,
            },
        )?;
        let total = count_rows(&transaction)?;
        update_tail_meta(&transaction, total, &node.id)?;
        transaction.commit()?;
        Ok(node)
    }

    /// Append an edge record and return it as persisted.
    ///
    /// Validates that the relation is non-empty and that both endpoints
    /// resolve to earlier nodes (full ids or unique prefixes). The stored
    /// `from` and `to` fields are full node ids.
    pub fn append_edge(&self, draft: EdgeDraft) -> Result<LedgerEdge, LedgerError> {
        if draft.relation.trim().is_empty() {
            return Err(LedgerError::InvalidDraft(
                "edge relation must not be empty".to_string(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (sequence, prev_hash, last_timestamp) = next_chain_position(&transaction)?;

        let (from, _) = resolve_node_ref(&transaction, &draft.from)?;
        let (to, _) = resolve_node_ref(&transaction, &draft.to)?;
        let created_at_us = resolve_timestamp(draft.created_at_us, last_timestamp)?;
        let public_key = self.key.public_key_hex().to_string();

        let body = RecordBody {
            version: BODY_VERSION,
            sequence,
            created_at_us,
            prev_hash: prev_hash.clone(),
            public_key: public_key.clone(),
            payload: BodyPayload::Edge {
                from: from.clone(),
                to: to.clone(),
                relation: draft.relation.clone(),
                evidence: draft.evidence,
            },
        };
        let body_bytes = encode_record_body(&body)?;
        let preimage = edge_preimage(
            &from,
            &to,
            &draft.relation,
            draft.evidence,
            sequence,
            created_at_us,
            &prev_hash,
            &public_key,
        );
        let digest = blake3_digest_of(preimage.as_bytes());
        let id = hex::encode(digest);
        let sha256 = sha256_hex_of(preimage.as_bytes());
        let signature = self.key.sign_digest_hex(&digest);

        let edge = LedgerEdge {
            id: id.clone(),
            from,
            to,
            relation: draft.relation,
            evidence: draft.evidence,
            sequence,
            created_at_us,
            blake3: id.clone(),
            sha256,
            signature,
            public_key,
        };

        insert_record(
            &transaction,
            &NewRecordRow {
                sequence: edge.sequence,
                id: &edge.id,
                record_type: RecordType::Edge.as_str(),
                created_at_us: edge.created_at_us,
                prev_hash: &prev_hash,
                blake3: &edge.blake3,
                sha256: &edge.sha256,
                signature: &edge.signature,
                public_key: &edge.public_key,
                body: &body_bytes,
                preimage: &preimage,
            },
        )?;
        let total = count_rows(&transaction)?;
        update_tail_meta(&transaction, total, &edge.id)?;
        transaction.commit()?;
        Ok(edge)
    }

    /// Replay a deterministic snapshot selected by `target`.
    ///
    /// See the module docs for the selector grammar. The result includes the
    /// ordered record log with every `prev_hash`, plus id-indexed node and edge
    /// maps. Checkout does not verify signatures; call [`Ledger::verify`] for
    /// tamper detection.
    pub fn checkout(&self, target: &str) -> Result<Snapshot, LedgerError> {
        let conn = self.lock_conn()?;
        let rows = read_rows(&conn)?;
        let mut records: Vec<LedgerRecord> = Vec::with_capacity(rows.len());
        for row in &rows {
            records.push(record_from_row(row)?);
        }
        let trimmed = target.trim();

        if trimmed.is_empty() {
            let as_of_us = records.last().map(LedgerRecord::created_at_us).unwrap_or(0);
            return Ok(snapshot_upto(&records, records.len(), as_of_us));
        }

        if let Some(rest) = trimmed
            .strip_prefix("blake3:")
            .or_else(|| trimmed.strip_prefix("id:"))
        {
            let prefix = rest.trim().to_ascii_lowercase();
            if !is_hex_prefix(&prefix) {
                return Err(LedgerError::InvalidCheckoutTarget(format!(
                    "hash selector {target:?} does not contain a hex prefix after id:/blake3:"
                )));
            }
            return match resolve_id_cutoff(&records, &prefix)? {
                Some((cutoff, as_of_us)) => Ok(snapshot_upto(&records, cutoff, as_of_us)),
                None => Err(LedgerError::CheckoutNotFound(target.to_string())),
            };
        }

        if is_hex_prefix(trimmed) {
            let prefix = trimmed.to_ascii_lowercase();
            if let Some((cutoff, as_of_us)) = resolve_id_cutoff(&records, &prefix)? {
                return Ok(snapshot_upto(&records, cutoff, as_of_us));
            }
            if let Some(timestamp) = parse_timestamp_target(trimmed) {
                return Ok(snapshot_for_timestamp(&records, timestamp));
            }
            return Err(LedgerError::CheckoutNotFound(target.to_string()));
        }

        if let Some(timestamp) = parse_timestamp_target(trimmed) {
            return Ok(snapshot_for_timestamp(&records, timestamp));
        }

        Err(LedgerError::InvalidCheckoutTarget(format!(
            "{target:?} is neither a record id/prefix, a microsecond timestamp, nor an RFC 3339 timestamp"
        )))
    }

    /// Verify the whole ledger: metadata tail anchor, sequence contiguity,
    /// `prev_hash` chain, rkyv body consistency, canonical preimages,
    /// BLAKE3/SHA-256 digests, Ed25519 signatures, parents, and edge
    /// endpoints.
    ///
    /// Tampering is reported as `Ok(IntegrityReport { valid: false, issues, .. })`;
    /// `Err` is reserved for failures to read the database at all. Metadata is
    /// also authenticated by the tail anchor: deleting the newest rows or
    /// altering `meta.record_count` / `meta.head` produces issues.
    pub fn verify(&self) -> Result<IntegrityReport, LedgerError> {
        let conn = self.lock_conn()?;
        let meta_map = load_meta(&conn)?;
        let rows = read_rows(&conn)?;
        let mut issues: Vec<String> = Vec::new();

        let actual_head = rows.last().map(|row| row.id.clone()).unwrap_or_default();
        match parse_meta(&meta_map) {
            Ok(meta) => {
                if meta.public_key != self.key.public_key_hex() {
                    issues.push(format!(
                        "metadata public_key {} does not match the ledger key {}",
                        meta.public_key,
                        self.key.public_key_hex()
                    ));
                }
                if meta.record_count != rows.len() {
                    issues.push(format!(
                        "metadata record_count {} does not match the {} stored record(s)",
                        meta.record_count,
                        rows.len()
                    ));
                }
                if meta.head != actual_head {
                    issues.push(format!(
                        "metadata head {:?} does not match the newest stored record id {:?}",
                        meta.head, actual_head
                    ));
                }
            }
            Err(error) => issues.push(format!("ledger metadata is missing or invalid: {error}")),
        }

        let mut decoded: Vec<LedgerRecord> = Vec::with_capacity(rows.len());
        let mut expected_prev = GENESIS_HASH.to_string();
        for (index, row) in rows.iter().enumerate() {
            let position = index as u64 + 1;
            let label = format!("record at position {position}");
            if row.sequence != position {
                issues.push(format!(
                    "{label}: stored sequence is {} instead of {position}",
                    row.sequence
                ));
            }
            if row.id != row.blake3 {
                issues.push(format!("{label}: id and blake3 columns differ"));
            }
            if row.prev_hash != expected_prev {
                issues.push(format!(
                    "{label}: prev_hash column does not link to the previous record id"
                ));
            }

            match decode_record_body(&row.body) {
                Ok(body) => {
                    if body.sequence != row.sequence {
                        issues.push(format!(
                            "{label}: rkyv body sequence {} differs from row sequence {}",
                            body.sequence, row.sequence
                        ));
                    }
                    if body.created_at_us != row.created_at_us {
                        issues.push(format!(
                            "{label}: rkyv body timestamp {} differs from row timestamp {}",
                            body.created_at_us, row.created_at_us
                        ));
                    }
                    if body.prev_hash != row.prev_hash {
                        issues.push(format!(
                            "{label}: rkyv body prev_hash differs from the row prev_hash"
                        ));
                    }
                    if body.public_key != row.public_key {
                        issues.push(format!(
                            "{label}: rkyv body public_key differs from the row public_key"
                        ));
                    }
                    match record_from_row(row) {
                        Ok(record) => {
                            if record.record_type().as_str() != row.record_type {
                                issues.push(format!(
                                    "{label}: record_type column {:?} does not match the rkyv payload {:?}",
                                    row.record_type,
                                    record.record_type().as_str()
                                ));
                            }
                            match record_preimage(&record) {
                                Ok(preimage) => {
                                    if preimage != row.preimage {
                                        issues.push(format!(
                                            "{label}: stored canonical preimage does not match the record content"
                                        ));
                                    }
                                    let computed_blake3 = blake3_hex_of(preimage.as_bytes());
                                    let computed_sha256 = sha256_hex_of(preimage.as_bytes());
                                    if row.id != computed_blake3 {
                                        issues.push(format!(
                                            "{label}: id is not the BLAKE3 digest of the canonical preimage"
                                        ));
                                    }
                                    if row.blake3 != computed_blake3 {
                                        issues.push(format!(
                                            "{label}: blake3 column does not match the canonical preimage"
                                        ));
                                    }
                                    if row.sha256 != computed_sha256 {
                                        issues.push(format!(
                                            "{label}: sha256 column does not match the canonical preimage"
                                        ));
                                    }
                                }
                                Err(error) => issues.push(format!(
                                    "{label}: cannot rebuild the canonical preimage: {error}"
                                )),
                            }
                            decoded.push(record);
                        }
                        Err(error) => issues.push(format!(
                            "{label}: rkyv record body is not structurally valid: {error}"
                        )),
                    }
                }
                Err(error) => issues.push(format!("{label}: rkyv body does not decode: {error}")),
            }
            expected_prev = row.id.clone();
        }

        issues.extend(verify_record_sequence(
            &decoded,
            Some(self.key.public_key_hex()),
        ));

        Ok(IntegrityReport::from_issues(
            rows.len(),
            actual_head,
            issues,
        ))
    }

    /// Export a signed Sijill proof bundle for the snapshot selected by
    /// `target`. The bundle is self-contained and can be verified later with
    /// [`SijillBundle::verify`] without the ledger database.
    pub fn export_sijill(&self, target: &str) -> Result<SijillBundle, LedgerError> {
        let snapshot = self.checkout(target)?;
        SijillBundle::seal(&self.key, snapshot, now_us())
    }

    /// Export a Sijill proof and write it to `path`.
    ///
    /// Files whose extension is `.md` or `.markdown` receive the Markdown
    /// rendering; every other extension (including `.qat-proof` and `.json`)
    /// receives pretty-printed JSON. Parent directories are created and the
    /// write is atomic (temporary file in the same directory, then rename).
    pub fn write_sijill(
        &self,
        target: &str,
        path: impl AsRef<Path>,
    ) -> Result<SijillBundle, LedgerError> {
        let bundle = self.export_sijill(target)?;
        let path = path.as_ref();
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .map(|value| value.to_ascii_lowercase());
        let content = match extension.as_deref() {
            Some("md") | Some("markdown") => bundle.to_markdown(),
            _ => {
                let mut json = bundle.to_json_pretty();
                json.push('\n');
                json
            }
        };
        write_file_atomic(path, content.as_bytes())?;
        Ok(bundle)
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, LedgerError> {
        self.conn.lock().map_err(|_| LedgerError::LockPoisoned)
    }

    /// Test-only access to the signing key so unit tests can re-seal tampered
    /// snapshots and prove that structural checks reject them even with a
    /// valid signature.
    #[cfg(test)]
    pub(crate) fn test_key(&self) -> &LedgerKey {
        &self.key
    }
}

fn resolve_db_path(raw: &Path) -> Result<(PathBuf, PathBuf), LedgerError> {
    if raw.as_os_str().is_empty() {
        return Err(LedgerError::InvalidPath(
            "ledger path must not be empty".to_string(),
        ));
    }
    match fs::metadata(raw) {
        Ok(metadata) if metadata.is_dir() => {
            let root = raw.to_path_buf();
            Ok((root.join(DEFAULT_DB_FILE), root))
        }
        Ok(metadata) if !metadata.is_file() => Err(LedgerError::InvalidPath(format!(
            "{} is neither a regular file nor a directory",
            raw.display()
        ))),
        _ => {
            let db = raw.to_path_buf();
            let root = db
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            Ok((db, root))
        }
    }
}

fn next_chain_position(conn: &Connection) -> Result<(u64, String, Option<i64>), LedgerError> {
    match last_record(conn)? {
        Some((sequence, id, created_at_us)) => {
            let next = sequence.checked_add(1).ok_or_else(|| {
                LedgerError::Metadata("ledger sequence counter is exhausted".to_string())
            })?;
            Ok((next, id, Some(created_at_us)))
        }
        None => Ok((1, GENESIS_HASH.to_string(), None)),
    }
}

fn resolve_timestamp(
    requested: Option<i64>,
    last_timestamp: Option<i64>,
) -> Result<i64, LedgerError> {
    match requested {
        Some(timestamp) => {
            if let Some(last) = last_timestamp {
                if timestamp < last {
                    return Err(LedgerError::NonMonotonicTimestamp {
                        requested_us: timestamp,
                        last_us: last,
                    });
                }
            }
            Ok(timestamp)
        }
        None => {
            let now = now_us();
            Ok(match last_timestamp {
                Some(last) => now.max(last),
                None => now,
            })
        }
    }
}

/// Resolve a node reference (full id or unique prefix) to its full id.
fn resolve_node_ref(conn: &Connection, reference: &str) -> Result<(String, u64), LedgerError> {
    let normalized = reference.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 64
        || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(LedgerError::NodeNotFound(reference.to_string()));
    }
    let nodes = node_index(conn)?;
    if let Some(found) = nodes.iter().find(|(id, _)| *id == normalized) {
        return Ok(found.clone());
    }
    let mut matches: Vec<(String, u64)> = nodes
        .into_iter()
        .filter(|(id, _)| id.starts_with(&normalized))
        .collect();
    match matches.len() {
        0 => Err(LedgerError::NodeNotFound(reference.to_string())),
        1 => Ok(matches.remove(0)),
        _ => Err(LedgerError::AmbiguousReference {
            reference: reference.to_string(),
            candidates: matches.into_iter().map(|(id, _)| id).collect(),
        }),
    }
}

fn resolve_id_cutoff(
    records: &[LedgerRecord],
    prefix: &str,
) -> Result<Option<(usize, i64)>, LedgerError> {
    let matches: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, record)| record.id().starts_with(prefix))
        .map(|(index, _)| index)
        .collect();
    match matches.len() {
        0 => Ok(None),
        1 => {
            let index = matches[0];
            Ok(Some((index + 1, records[index].created_at_us())))
        }
        _ => Err(LedgerError::AmbiguousCheckout {
            target: prefix.to_string(),
            candidates: matches
                .iter()
                .map(|&index| records[index].id().to_string())
                .collect(),
        }),
    }
}

fn parse_timestamp_target(target: &str) -> Option<i64> {
    if let Ok(micros) = target.parse::<i64>() {
        return Some(micros);
    }
    chrono::DateTime::parse_from_rfc3339(target)
        .ok()
        .map(|instant| instant.timestamp_micros())
}

fn snapshot_upto(records: &[LedgerRecord], cutoff: usize, as_of_us: i64) -> Snapshot {
    let included = &records[..cutoff];
    let mut nodes: BTreeMap<String, LedgerNode> = BTreeMap::new();
    let mut edges: BTreeMap<String, LedgerEdge> = BTreeMap::new();
    for record in included {
        match record {
            LedgerRecord::Node { node, .. } => {
                nodes.insert(node.id.clone(), node.clone());
            }
            LedgerRecord::Edge { edge, .. } => {
                edges.insert(edge.id.clone(), edge.clone());
            }
        }
    }
    Snapshot {
        as_of_us,
        head: included
            .last()
            .map(|record| record.id().to_string())
            .unwrap_or_default(),
        records: included.to_vec(),
        nodes,
        edges,
    }
}

fn snapshot_for_timestamp(records: &[LedgerRecord], timestamp: i64) -> Snapshot {
    let cutoff = records
        .iter()
        .rposition(|record| record.created_at_us() <= timestamp)
        .map(|index| index + 1)
        .unwrap_or(0);
    snapshot_upto(records, cutoff, timestamp)
}

/// Rebuild the public record representation from a stored row.
fn record_from_row(row: &RecordRow) -> Result<LedgerRecord, LedgerError> {
    let body = decode_record_body(&row.body)?;
    match body.payload {
        BodyPayload::Node {
            kind,
            label,
            attributes_json,
            evidence,
            parents,
        } => {
            let attributes: BTreeMap<String, Value> = serde_json::from_str(&attributes_json)
                .map_err(|error| {
                    LedgerError::Codec(format!(
                        "record {}: node attributes are not valid JSON: {error}",
                        row.sequence
                    ))
                })?;
            if canonical_attributes(&attributes) != attributes_json {
                return Err(LedgerError::Codec(format!(
                    "record {}: node attributes are not in canonical JSON form",
                    row.sequence
                )));
            }
            Ok(LedgerRecord::Node {
                prev_hash: row.prev_hash.clone(),
                node: LedgerNode {
                    id: row.id.clone(),
                    kind,
                    label,
                    attributes,
                    evidence,
                    parents,
                    sequence: row.sequence,
                    created_at_us: row.created_at_us,
                    blake3: row.blake3.clone(),
                    sha256: row.sha256.clone(),
                    signature: row.signature.clone(),
                    public_key: row.public_key.clone(),
                },
            })
        }
        BodyPayload::Edge {
            from,
            to,
            relation,
            evidence,
        } => Ok(LedgerRecord::Edge {
            prev_hash: row.prev_hash.clone(),
            edge: LedgerEdge {
                id: row.id.clone(),
                from,
                to,
                relation,
                evidence,
                sequence: row.sequence,
                created_at_us: row.created_at_us,
                blake3: row.blake3.clone(),
                sha256: row.sha256.clone(),
                signature: row.signature.clone(),
                public_key: row.public_key.clone(),
            },
        }),
    }
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), LedgerError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| LedgerError::io(parent, error))?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sijill".to_string());
    let nonce = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(LedgerError::io(&temp_path, error));
    }
    match fs::rename(&temp_path, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temp_path);
            Err(LedgerError::io(path, error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EvidenceClass, NodeKind};

    fn restrict_owner_only(path: &std::path::Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
    }

    #[test]
    fn ledger_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Ledger>();
    }

    #[test]
    fn in_memory_ledger_is_empty_and_has_an_ephemeral_key() {
        let ledger = Ledger::in_memory().expect("ledger");
        assert!(ledger.head().expect("head").is_none());
        assert_eq!(ledger.len().expect("len"), 0);
        assert!(ledger.db_path().is_none());
        assert!(ledger.key_path().is_none());
        assert_eq!(ledger.public_key_hex().len(), 64);
        let snapshot = ledger.checkout("").expect("empty checkout");
        assert!(snapshot.is_empty());
        assert_eq!(snapshot.head, "");
        assert_eq!(snapshot.as_of_us, 0);
    }

    #[test]
    fn failed_drafts_do_not_consume_sequence_numbers() {
        let ledger = Ledger::in_memory().expect("ledger");
        let empty_label = NodeDraft::new(NodeKind::Host, "   ", EvidenceClass::Observed);
        assert!(matches!(
            ledger.append_node(empty_label).expect_err("empty label"),
            LedgerError::InvalidDraft(_)
        ));
        let missing_parent =
            NodeDraft::new(NodeKind::Host, "h", EvidenceClass::Observed).parent("ab".repeat(32));
        assert!(matches!(
            ledger
                .append_node(missing_parent)
                .expect_err("missing parent"),
            LedgerError::NodeNotFound(_)
        ));
        let node = ledger
            .append_node(NodeDraft::new(NodeKind::Host, "h", EvidenceClass::Observed).at(10))
            .expect("append");
        assert_eq!(node.sequence, 1);
        assert_eq!(ledger.len().expect("len"), 1);

        assert!(matches!(
            ledger
                .append_edge(EdgeDraft::new(
                    &node.id,
                    &node.id,
                    " ",
                    EvidenceClass::Inferred
                ))
                .expect_err("empty relation"),
            LedgerError::InvalidDraft(_)
        ));
        assert!(matches!(
            ledger
                .append_node(NodeDraft::new(NodeKind::Host, "late", EvidenceClass::Observed).at(9))
                .expect_err("timestamp regression"),
            LedgerError::NonMonotonicTimestamp {
                requested_us: 9,
                last_us: 10
            }
        ));
        assert_eq!(ledger.len().expect("len"), 1);
        assert!(ledger.verify().expect("verify").valid);
    }

    #[test]
    fn reference_resolution_accepts_unique_prefixes_and_reports_ambiguity() {
        let ledger = Ledger::in_memory().expect("ledger");
        let mut nodes = Vec::new();
        for index in 0..40u64 {
            nodes.push(
                ledger
                    .append_node(
                        NodeDraft::new(
                            NodeKind::Host,
                            format!("h{index}"),
                            EvidenceClass::Observed,
                        )
                        .at(1_000 + index as i64),
                    )
                    .expect("append"),
            );
        }
        // With 40 ids over 16 first-nibble buckets there must be a collision.
        let mut by_first: BTreeMap<char, Vec<String>> = BTreeMap::new();
        for node in &nodes {
            by_first
                .entry(node.id.chars().next().expect("id"))
                .or_default()
                .push(node.id.clone());
        }
        let (prefix, ids) = by_first
            .iter()
            .find(|(_, ids)| ids.len() > 1)
            .map(|(prefix, ids)| (prefix.to_string(), ids.clone()))
            .expect("collision bucket");
        let error = ledger.checkout(&prefix).expect_err("ambiguous prefix");
        match error {
            LedgerError::AmbiguousCheckout { candidates, .. } => {
                assert_eq!(candidates.len(), ids.len());
            }
            other => panic!("unexpected error: {other}"),
        }

        // A unique prefix resolves to the same snapshot as the full id.
        // 40 random ids over 16 nibbles can (rarely) fill every bucket, so take
        // the first node and lengthen its prefix until only one node matches.
        let unique = nodes.first().expect("nodes").clone();
        let mut short = unique.id[..8].to_string();
        while nodes
            .iter()
            .filter(|node| node.id.starts_with(&short))
            .count()
            > 1
        {
            let next_len = short.len() + 1;
            short = unique.id[..next_len].to_string();
        }
        let by_prefix = ledger.checkout(&short).expect("unique prefix");
        let by_full = ledger.checkout(&unique.id).expect("full id");
        assert_eq!(by_prefix, by_full);
        assert_eq!(by_prefix.head, unique.id);

        // Ambiguous node reference in a draft.
        let error = ledger
            .append_node(
                NodeDraft::new(NodeKind::Host, "ambiguous", EvidenceClass::Observed)
                    .parent(&prefix),
            )
            .expect_err("ambiguous parent");
        assert!(matches!(error, LedgerError::AmbiguousReference { .. }));
    }

    #[test]
    fn timestamp_checkout_uses_requested_instant_and_nearest_prior_record() {
        let ledger = Ledger::in_memory().expect("ledger");
        let first = ledger
            .append_node(NodeDraft::new(NodeKind::Host, "a", EvidenceClass::Observed).at(1_000_000))
            .expect("first");
        let second = ledger
            .append_node(NodeDraft::new(NodeKind::Host, "b", EvidenceClass::Observed).at(2_000_000))
            .expect("second");

        let before = ledger.checkout("999999").expect("before first");
        assert!(before.is_empty());
        assert_eq!(before.as_of_us, 999_999);

        let at_first = ledger.checkout("1000000").expect("at first");
        assert_eq!(at_first.as_of_us, 1_000_000);
        assert_eq!(at_first.head, first.id);
        assert_eq!(at_first.record_count(), 1);

        let between = ledger.checkout("1500000").expect("between");
        assert_eq!(between.as_of_us, 1_500_000);
        assert_eq!(between.head, first.id);
        assert_eq!(between.record_count(), 1);

        let at_second = ledger.checkout("2000000").expect("at second");
        assert_eq!(at_second.head, second.id);
        assert_eq!(at_second.record_count(), 2);

        let future = ledger.checkout("9999999").expect("future");
        assert_eq!(future.as_of_us, 9_999_999);
        assert_eq!(future.head, second.id);
        assert_eq!(future.record_count(), 2);
    }

    #[test]
    fn checkout_rejects_malformed_targets() {
        let ledger = Ledger::in_memory().expect("ledger");
        ledger
            .append_node(NodeDraft::new(NodeKind::Host, "a", EvidenceClass::Observed).at(5))
            .expect("append");
        assert!(matches!(
            ledger.checkout("not-a-target").expect_err("garbage"),
            LedgerError::InvalidCheckoutTarget(_)
        ));
        assert!(matches!(
            ledger.checkout("deadbeef").expect_err("missing hash"),
            LedgerError::CheckoutNotFound(_)
        ));
        assert!(matches!(
            ledger.checkout("id:zz").expect_err("bad explicit prefix"),
            LedgerError::InvalidCheckoutTarget(_)
        ));
        assert!(matches!(
            ledger
                .checkout("id:deadbeef")
                .expect_err("missing explicit prefix"),
            LedgerError::CheckoutNotFound(_)
        ));
    }

    #[test]
    fn database_tampering_is_detected_for_every_column_class() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("ledger.sqlite");
        let key_path;
        let node_id;
        {
            let ledger = Ledger::open(&db_path).expect("open");
            key_path = ledger.key_path().expect("key path").to_path_buf();
            let node = ledger
                .append_node(
                    NodeDraft::new(NodeKind::Host, "host-a", EvidenceClass::Observed)
                        .attribute("ip", "10.0.0.1")
                        .at(1_000),
                )
                .expect("node");
            node_id = node.id;
            ledger
                .append_edge(
                    EdgeDraft::new(&node_id, &node_id, "self", EvidenceClass::Inferred).at(2_000),
                )
                .expect("edge");
            assert!(ledger.verify().expect("verify").valid);
        }
        assert!(key_path.is_file());

        let tamper_cases: [(&str, &str); 9] = [
            (
                "signature",
                "UPDATE records SET signature = ?1 WHERE sequence = 1",
            ),
            (
                "sha256",
                "UPDATE records SET sha256 = ?1 WHERE sequence = 1",
            ),
            (
                "blake3",
                "UPDATE records SET blake3 = ?1 WHERE sequence = 1",
            ),
            (
                "id",
                "UPDATE records SET id = ?1, blake3 = ?1 WHERE sequence = 1",
            ),
            ("body", "UPDATE records SET body = ?1 WHERE sequence = 1"),
            (
                "preimage",
                "UPDATE records SET preimage = ?1 WHERE sequence = 1",
            ),
            (
                "timestamp",
                "UPDATE records SET created_at_us = ?1 WHERE sequence = 1",
            ),
            (
                "prev_hash",
                "UPDATE records SET prev_hash = ?1 WHERE sequence = 2",
            ),
            (
                "public_key",
                "UPDATE records SET public_key = ?1 WHERE sequence = 1",
            ),
        ];
        for (name, sql) in tamper_cases {
            let value: rusqlite::types::Value = match name {
                "signature" => "00".repeat(64).into(),
                "sha256" => "00".repeat(32).into(),
                "blake3" | "id" => "00".repeat(32).into(),
                "body" => vec![0u8; 8].into(),
                "preimage" | "prev_hash" | "public_key" => "00".repeat(32).into(),
                "timestamp" => 777i64.into(),
                _ => unreachable!(),
            };
            let conn = rusqlite::Connection::open(&db_path).expect("raw open");
            conn.execute(sql, rusqlite::params![value]).expect("tamper");
            drop(conn);
            let ledger = Ledger::open(&db_path).expect("reopen after tamper");
            let report = ledger.verify().expect("verify after tamper");
            assert!(
                !report.valid,
                "tamper via {name} was not detected: {report:?}"
            );
            assert!(
                !report.issues.is_empty(),
                "tamper via {name} produced no issues"
            );
            ledger
                .append_node(NodeDraft::new(
                    NodeKind::Host,
                    "keep",
                    EvidenceClass::Observed,
                ))
                .expect("append still works");
            // Restore a clean copy for the next case by rebuilding the file.
            drop(ledger);
            std::fs::remove_file(&db_path).expect("remove tampered db");
            let rebuilt = Ledger::open(&db_path).expect("recreate");
            let rebuilt_node = rebuilt
                .append_node(
                    NodeDraft::new(NodeKind::Host, "host-a", EvidenceClass::Observed)
                        .attribute("ip", "10.0.0.1")
                        .at(1_000),
                )
                .expect("rebuild node");
            assert_eq!(rebuilt_node.id, node_id);
            rebuilt
                .append_edge(
                    EdgeDraft::new(&node_id, &node_id, "self", EvidenceClass::Inferred).at(2_000),
                )
                .expect("rebuild edge");
            assert!(rebuilt.verify().expect("rebuilt verify").valid);
        }
    }

    #[test]
    fn tail_truncation_and_metadata_edits_are_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("ledger.sqlite");
        {
            let ledger = Ledger::open(&db_path).expect("open");
            ledger
                .append_node(NodeDraft::new(NodeKind::Host, "one", EvidenceClass::Observed).at(10))
                .expect("one");
            ledger
                .append_node(NodeDraft::new(NodeKind::Host, "two", EvidenceClass::Observed).at(20))
                .expect("two");
        }
        let conn = rusqlite::Connection::open(&db_path).expect("raw");
        conn.execute("DELETE FROM records WHERE sequence = 2", [])
            .expect("truncate tail");
        drop(conn);
        let ledger = Ledger::open(&db_path).expect("reopen");
        let report = ledger.verify().expect("verify");
        assert!(!report.valid);
        assert_eq!(report.records, 1);
        assert!(report
            .issues
            .iter()
            .any(|issue| issue.contains("record_count")));
        drop(ledger);

        let conn = rusqlite::Connection::open(&db_path).expect("raw");
        conn.execute("UPDATE meta SET value = '0' WHERE key = 'record_count'", [])
            .expect("meta edit");
        conn.execute("UPDATE meta SET value = 'ff' WHERE key = 'head'", [])
            .expect("meta head");
        drop(conn);
        let ledger = Ledger::open(&db_path).expect("reopen");
        let report = ledger.verify().expect("verify");
        assert!(!report.valid);
        assert!(report
            .issues
            .iter()
            .any(|issue| issue.contains("metadata head")));
    }

    #[test]
    fn missing_or_swapped_key_is_rejected_on_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("ledger.sqlite");
        {
            let ledger = Ledger::open(&db_path).expect("open");
            ledger
                .append_node(NodeDraft::new(
                    NodeKind::Host,
                    "host",
                    EvidenceClass::Observed,
                ))
                .expect("append");
            assert!(ledger.key_path().expect("key path").is_file());
        }
        let key_path = dir.path().join("keys").join(crate::keys::KEY_FILE_NAME);
        let saved = std::fs::read(&key_path).expect("read key");
        std::fs::remove_file(&key_path).expect("remove key");
        assert!(matches!(
            Ledger::open(&db_path).expect_err("missing key"),
            LedgerError::KeyMissing(_)
        ));
        std::fs::write(&key_path, saved).expect("restore key");
        restrict_owner_only(&key_path);
        assert!(
            Ledger::open(&db_path)
                .expect("reopen with key")
                .verify()
                .expect("verify")
                .valid
        );

        // Replace the key with a valid key for a different identity.
        let other_dir = tempfile::tempdir().expect("other dir");
        let other = Ledger::open(other_dir.path().join("other.sqlite")).expect("other ledger");
        let other_key =
            std::fs::read(other.key_path().expect("other key")).expect("read other key");
        std::fs::write(&key_path, other_key).expect("swap key");
        restrict_owner_only(&key_path);
        assert!(matches!(
            Ledger::open(&db_path).expect_err("swapped key"),
            LedgerError::KeyMismatch { .. }
        ));
    }
}
