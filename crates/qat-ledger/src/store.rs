//! SQLite persistence layer for the ledger.
//!
//! # Schema
//!
//! ```sql
//! CREATE TABLE meta (
//!     key   TEXT PRIMARY KEY NOT NULL,
//!     value TEXT NOT NULL
//! );
//! CREATE TABLE records (
//!     sequence     INTEGER PRIMARY KEY NOT NULL,
//!     id           TEXT NOT NULL UNIQUE,
//!     record_type  TEXT NOT NULL CHECK (record_type IN ('node', 'edge')),
//!     created_at_us INTEGER NOT NULL,
//!     prev_hash    TEXT NOT NULL,
//!     blake3       TEXT NOT NULL,
//!     sha256       TEXT NOT NULL,
//!     signature    TEXT NOT NULL,
//!     public_key   TEXT NOT NULL,
//!     body         BLOB NOT NULL,
//!     preimage     TEXT NOT NULL
//! );
//! ```
//!
//! `meta` holds `schema_version`, `format`, `public_key`, `record_count`, and
//! `head`. The count and head anchor the tail of the chain inside the
//! database, so removing the newest rows is detected by [`crate::Ledger::verify`]
//! just like editing a row in the middle. `body` is the rkyv archive; `preimage`
//! is the canonical JSON text that `blake3`/`sha256`/`signature` cover.
//!
//! Connections to file-backed ledgers use `journal_mode = WAL`,
//! `synchronous = FULL`, and a five-second busy timeout.

use std::collections::BTreeMap;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension};

use crate::error::LedgerError;
use crate::model::{LEDGER_FORMAT, SCHEMA_VERSION};

/// Default database file name used when [`crate::Ledger::open`] receives an
/// existing directory.
pub(crate) const DEFAULT_DB_FILE: &str = "ledger.sqlite3";
/// Folder holding persisted key material.
pub(crate) const KEYS_DIR: &str = "keys";

pub(crate) const META_SCHEMA_VERSION: &str = "schema_version";
pub(crate) const META_FORMAT: &str = "format";
pub(crate) const META_PUBLIC_KEY: &str = "public_key";
pub(crate) const META_RECORD_COUNT: &str = "record_count";
pub(crate) const META_HEAD: &str = "head";

const SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    sequence      INTEGER PRIMARY KEY NOT NULL,
    id            TEXT NOT NULL UNIQUE,
    record_type   TEXT NOT NULL CHECK (record_type IN ('node', 'edge')),
    created_at_us INTEGER NOT NULL,
    prev_hash     TEXT NOT NULL,
    blake3        TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    signature     TEXT NOT NULL,
    public_key    TEXT NOT NULL,
    body          BLOB NOT NULL,
    preimage      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_records_created_at ON records (created_at_us);
";

/// Configure connection-level durability and concurrency settings.
pub(crate) fn configure_connection(
    conn: &Connection,
    file_backed: bool,
) -> Result<(), LedgerError> {
    conn.busy_timeout(Duration::from_millis(5_000))?;
    if file_backed {
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(LedgerError::Metadata(format!(
                "SQLite refused WAL journal mode (reported {mode:?})"
            )));
        }
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")?;
    } else {
        // In-memory databases use SQLite's memory journal; WAL is a property
        // of file-backed databases.
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")?;
    }
    Ok(())
}

/// Create the ledger tables and indexes if they do not exist yet.
pub(crate) fn init_schema(conn: &mut Connection) -> Result<(), LedgerError> {
    conn.execute_batch(SCHEMA_SQL)?;
    Ok(())
}

/// Read the whole `meta` table as a sorted key/value map.
pub(crate) fn load_meta(conn: &Connection) -> Result<BTreeMap<String, String>, LedgerError> {
    let mut statement = conn.prepare("SELECT key, value FROM meta")?;
    let mapped = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut map = BTreeMap::new();
    for entry in mapped {
        let (key, value) = entry?;
        map.insert(key, value);
    }
    Ok(map)
}

/// Parsed representation of the ledger metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Meta {
    pub schema_version: u32,
    pub format: String,
    pub public_key: String,
    pub record_count: usize,
    pub head: String,
}

fn meta_value<'a>(map: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, LedgerError> {
    map.get(key)
        .map(String::as_str)
        .ok_or_else(|| LedgerError::Metadata(format!("metadata key {key:?} is missing")))
}

/// Parse and structurally validate the metadata map.
pub(crate) fn parse_meta(map: &BTreeMap<String, String>) -> Result<Meta, LedgerError> {
    if map.is_empty() {
        return Err(LedgerError::Metadata(
            "the metadata table is empty".to_string(),
        ));
    }
    let schema_version_text = meta_value(map, META_SCHEMA_VERSION)?;
    let schema_version: u32 = schema_version_text.parse().map_err(|_| {
        LedgerError::Metadata(format!(
            "metadata schema_version {schema_version_text:?} is not an unsigned integer"
        ))
    })?;
    if schema_version != SCHEMA_VERSION {
        return Err(LedgerError::Metadata(format!(
            "unsupported ledger schema version {schema_version} (this build understands {SCHEMA_VERSION})"
        )));
    }

    let format = meta_value(map, META_FORMAT)?.to_string();
    if format != LEDGER_FORMAT {
        return Err(LedgerError::Metadata(format!(
            "unsupported ledger format {format:?} (expected {LEDGER_FORMAT:?})"
        )));
    }

    let public_key = meta_value(map, META_PUBLIC_KEY)?.to_string();
    if public_key.len() != 64 || !public_key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(LedgerError::Metadata(
            "metadata public_key is not a 64-character hex string".to_string(),
        ));
    }

    let count_text = meta_value(map, META_RECORD_COUNT)?;
    let record_count: usize = count_text.parse().map_err(|_| {
        LedgerError::Metadata(format!(
            "metadata record_count {count_text:?} is not an unsigned integer"
        ))
    })?;

    let head = meta_value(map, META_HEAD)?.to_string();

    Ok(Meta {
        schema_version,
        format,
        public_key,
        record_count,
        head,
    })
}

/// One stored row of the `records` table.
#[derive(Debug, Clone)]
pub(crate) struct RecordRow {
    pub sequence: u64,
    pub id: String,
    pub record_type: String,
    pub created_at_us: i64,
    pub prev_hash: String,
    pub blake3: String,
    pub sha256: String,
    pub signature: String,
    pub public_key: String,
    pub body: Vec<u8>,
    pub preimage: String,
}

/// Read every record in chain order.
pub(crate) fn read_rows(conn: &Connection) -> Result<Vec<RecordRow>, LedgerError> {
    let mut statement = conn.prepare(
        "SELECT sequence, id, record_type, created_at_us, prev_hash, blake3, sha256, \
         signature, public_key, body, preimage FROM records ORDER BY sequence ASC",
    )?;
    let mapped = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
            row.get::<_, String>(8)?,
            row.get::<_, Vec<u8>>(9)?,
            row.get::<_, String>(10)?,
        ))
    })?;
    let mut rows = Vec::new();
    for entry in mapped {
        let (
            sequence_raw,
            id,
            record_type,
            created_at_us,
            prev_hash,
            blake3,
            sha256,
            signature,
            public_key,
            body,
            preimage,
        ) = entry?;
        let sequence = u64::try_from(sequence_raw).map_err(|_| {
            LedgerError::Metadata(format!(
                "stored record has a negative sequence number: {sequence_raw}"
            ))
        })?;
        rows.push(RecordRow {
            sequence,
            id,
            record_type,
            created_at_us,
            prev_hash,
            blake3,
            sha256,
            signature,
            public_key,
            body,
            preimage,
        });
    }
    Ok(rows)
}

/// Number of stored records.
pub(crate) fn count_rows(conn: &Connection) -> Result<usize, LedgerError> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM records", [], |row| row.get(0))?;
    usize::try_from(count)
        .map_err(|_| LedgerError::Metadata(format!("stored record count is invalid: {count}")))
}

/// Id of the newest record, if the ledger is not empty.
pub(crate) fn head_id(conn: &Connection) -> Result<Option<String>, LedgerError> {
    let id: Option<String> = conn
        .query_row(
            "SELECT id FROM records ORDER BY sequence DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok(id)
}

/// The newest record's `(sequence, id, created_at_us)`.
pub(crate) fn last_record(conn: &Connection) -> Result<Option<(u64, String, i64)>, LedgerError> {
    let row: Option<(i64, String, i64)> = conn
        .query_row(
            "SELECT sequence, id, created_at_us FROM records ORDER BY sequence DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((sequence_raw, id, created_at_us)) => {
            let sequence = u64::try_from(sequence_raw).map_err(|_| {
                LedgerError::Metadata(format!(
                    "stored record has a negative sequence number: {sequence_raw}"
                ))
            })?;
            Ok(Some((sequence, id, created_at_us)))
        }
    }
}

/// All node ids in chain order, for prefix resolution inside a write
/// transaction.
pub(crate) fn node_index(conn: &Connection) -> Result<Vec<(String, u64)>, LedgerError> {
    let mut statement = conn.prepare(
        "SELECT id, sequence FROM records WHERE record_type = 'node' ORDER BY sequence ASC",
    )?;
    let mapped = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut nodes = Vec::new();
    for entry in mapped {
        let (id, sequence_raw) = entry?;
        let sequence = u64::try_from(sequence_raw).map_err(|_| {
            LedgerError::Metadata(format!(
                "stored record has a negative sequence number: {sequence_raw}"
            ))
        })?;
        nodes.push((id, sequence));
    }
    Ok(nodes)
}

/// Fields of a record row to insert. Borrowed so callers can keep the values
/// that are also returned in the public record structs.
pub(crate) struct NewRecordRow<'a> {
    pub sequence: u64,
    pub id: &'a str,
    pub record_type: &'a str,
    pub created_at_us: i64,
    pub prev_hash: &'a str,
    pub blake3: &'a str,
    pub sha256: &'a str,
    pub signature: &'a str,
    pub public_key: &'a str,
    pub body: &'a [u8],
    pub preimage: &'a str,
}

/// Insert one record row.
pub(crate) fn insert_record(conn: &Connection, row: &NewRecordRow<'_>) -> Result<(), LedgerError> {
    let sequence = i64::try_from(row.sequence)
        .map_err(|_| LedgerError::Metadata("sequence exceeds SQLite INTEGER range".to_string()))?;
    conn.execute(
        "INSERT INTO records (sequence, id, record_type, created_at_us, prev_hash, blake3, \
         sha256, signature, public_key, body, preimage) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            sequence,
            row.id,
            row.record_type,
            row.created_at_us,
            row.prev_hash,
            row.blake3,
            row.sha256,
            row.signature,
            row.public_key,
            row.body,
            row.preimage,
        ],
    )?;
    Ok(())
}

/// Update one metadata value, treating a missing row as a metadata error.
pub(crate) fn update_meta(conn: &Connection, key: &str, value: &str) -> Result<(), LedgerError> {
    let changed = conn.execute(
        "UPDATE meta SET value = ?1 WHERE key = ?2",
        params![value, key],
    )?;
    if changed != 1 {
        return Err(LedgerError::Metadata(format!(
            "metadata key {key:?} is missing; the ledger database is inconsistent"
        )));
    }
    Ok(())
}

/// Refresh the tail anchor (`record_count` and `head`) after an append.
pub(crate) fn update_tail_meta(
    conn: &Connection,
    record_count: usize,
    head: &str,
) -> Result<(), LedgerError> {
    update_meta(conn, META_RECORD_COUNT, &record_count.to_string())?;
    update_meta(conn, META_HEAD, head)?;
    Ok(())
}

/// Insert all metadata rows for a brand-new ledger.
pub(crate) fn initialise_meta(
    conn: &Connection,
    public_key: &str,
    record_count: usize,
    head: &str,
) -> Result<(), LedgerError> {
    let entries = [
        (META_SCHEMA_VERSION, SCHEMA_VERSION.to_string()),
        (META_FORMAT, LEDGER_FORMAT.to_string()),
        (META_PUBLIC_KEY, public_key.to_string()),
        (META_RECORD_COUNT, record_count.to_string()),
        (META_HEAD, head.to_string()),
    ];
    for (key, value) in entries {
        conn.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    }
    Ok(())
}
