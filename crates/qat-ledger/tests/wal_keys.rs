//! WAL, on-disk key persistence, path resolution, and rkyv storage tests.

use std::fs;
use std::path::{Path, PathBuf};

use qat_ledger::{
    decode_record_body, encode_record_body, BodyPayload, EvidenceClass, Ledger, LedgerError,
    NodeDraft, NodeKind, RecordType, BODY_VERSION, GENESIS_HASH, KEY_FILE_NAME, KEY_FORMAT,
};
use rusqlite::Connection;

const T0: i64 = 1_700_000_000_000_000;

fn wal_sidecar(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_os_string();
    name.push("-wal");
    PathBuf::from(name)
}

fn restrict_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[test]
fn file_ledger_uses_wal_and_persists_key_beside_the_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ledger.sqlite3");
    let expected_key_path = dir.path().join("keys").join(KEY_FILE_NAME);

    let ledger = Ledger::open(&db_path).expect("open ledger");
    assert_eq!(ledger.db_path(), Some(db_path.as_path()));
    assert_eq!(ledger.key_path(), Some(expected_key_path.as_path()));
    assert!(
        expected_key_path.is_file(),
        "key file must exist at {}",
        expected_key_path.display()
    );

    let key_bytes = fs::read(&expected_key_path).expect("read key file");
    let key_json: serde_json::Value = serde_json::from_slice(&key_bytes).expect("key file is JSON");
    assert_eq!(key_json["format"], KEY_FORMAT);
    assert_eq!(key_json["algorithm"], "ed25519");
    assert_eq!(key_json["public_key"], ledger.public_key_hex());
    let secret_hex = key_json["secret_key"].as_str().expect("secret_key string");
    assert_eq!(secret_hex.len(), 64);
    assert!(secret_hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(key_json["created_at_us"].as_i64().expect("created_at_us") > 0);

    let node = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "wal-host", EvidenceClass::Observed)
                .attribute("address", "10.1.2.3")
                .at(T0),
        )
        .expect("append node");
    assert!(ledger.verify().expect("verify").valid);

    // A second connection observes WAL mode, and the WAL sidecar exists while
    // the writer is live.
    let raw = Connection::open(&db_path).expect("raw connection");
    let mode: String = raw
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("journal_mode");
    assert_eq!(mode.to_ascii_lowercase(), "wal");
    let logged: String = raw
        .query_row("SELECT value FROM meta WHERE key = 'format'", [], |row| {
            row.get(0)
        })
        .expect("meta format");
    assert_eq!(logged, "qat-ledger/1");
    drop(raw);
    assert!(
        wal_sidecar(&db_path).is_file(),
        "expected the WAL sidecar {} while the ledger is open",
        wal_sidecar(&db_path).display()
    );

    drop(ledger);

    // Reopen: the same key is loaded, so the chain still verifies and the key
    // file is not rewritten.
    assert_eq!(
        fs::read(&expected_key_path).expect("read key after close"),
        key_bytes
    );
    let reopened = Ledger::open(&db_path).expect("reopen");
    assert_eq!(reopened.public_key_hex(), node.public_key);
    assert_eq!(reopened.key_path(), Some(expected_key_path.as_path()));
    let report = reopened.verify().expect("verify reopened");
    assert!(report.valid, "issues: {:?}", report.issues);
    assert_eq!(report.records, 1);
    assert_eq!(report.head, node.id);
    assert_eq!(reopened.head().expect("head"), Some(node.id.clone()));

    let second = reopened
        .append_node(
            NodeDraft::new(NodeKind::Service, "wal-service", EvidenceClass::Inferred).at(T0 + 1),
        )
        .expect("append after reopen");
    assert_eq!(second.sequence, 2);
    assert_eq!(second.public_key, node.public_key);
    assert_eq!(reopened.verify().expect("verify two").records, 2);

    // Deleting the key of an established ledger is refused, never repaired by
    // minting a new identity.
    drop(reopened);
    let removed = fs::read(&expected_key_path).expect("read key to remove");
    fs::remove_file(&expected_key_path).expect("remove key");
    assert!(matches!(
        Ledger::open(&db_path).expect_err("missing key must be refused"),
        LedgerError::KeyMissing(path) if path == expected_key_path
    ));
    fs::write(&expected_key_path, &removed).expect("restore key");
    restrict_owner_only(&expected_key_path);
    assert!(
        Ledger::open(&db_path)
            .expect("open restored")
            .verify()
            .expect("verify restored")
            .valid
    );
}

#[test]
fn directory_and_extensionless_paths_resolve_as_documented() {
    let dir = tempfile::tempdir().expect("tempdir");

    // An existing directory holds `ledger.sqlite3` and its own `keys/` folder.
    let root = dir.path().join("ledger-root");
    fs::create_dir_all(&root).expect("mkdir root");
    let expected_key = root.join("keys").join(KEY_FILE_NAME);
    let ledger = Ledger::open(&root).expect("open directory");
    assert_eq!(
        ledger.db_path(),
        Some(root.join("ledger.sqlite3").as_path())
    );
    assert_eq!(ledger.key_path(), Some(expected_key.as_path()));
    let node = ledger
        .append_node(NodeDraft::new(NodeKind::Host, "dir-host", EvidenceClass::Observed).at(T0))
        .expect("append");
    assert!(ledger.verify().expect("verify").valid);
    let root_key = ledger.public_key_hex();
    drop(ledger);
    assert!(root.join("ledger.sqlite3").is_file());
    assert!(expected_key.is_file());
    let reopened = Ledger::open(&root).expect("reopen directory");
    assert_eq!(reopened.public_key_hex(), root_key);
    assert_eq!(reopened.head().expect("head"), Some(node.id));

    // A non-existent path without an extension is a database file name; its
    // keys go into the `keys/` directory next to it.
    let plain = dir.path().join("plain-ledger");
    let plain_key = dir.path().join("keys").join(KEY_FILE_NAME);
    let ledger = Ledger::open(&plain).expect("open extensionless file");
    assert_eq!(ledger.db_path(), Some(plain.as_path()));
    assert_eq!(ledger.key_path(), Some(plain_key.as_path()));
    ledger
        .append_node(NodeDraft::new(NodeKind::Host, "plain-host", EvidenceClass::Observed).at(T0))
        .expect("append plain");
    drop(ledger);
    assert!(plain.is_file(), "extensionless path must be a SQLite file");
    assert!(plain_key.is_file());
    assert!(
        Ledger::open(&plain)
            .expect("reopen plain")
            .verify()
            .expect("verify plain")
            .valid
    );

    // Missing parent directories are created for both the database and keys.
    let nested = dir.path().join("deep").join("nested").join("qat-ledger.db");
    let nested_key = dir
        .path()
        .join("deep")
        .join("nested")
        .join("keys")
        .join(KEY_FILE_NAME);
    let ledger = Ledger::open(&nested).expect("open nested");
    assert_eq!(ledger.key_path(), Some(nested_key.as_path()));
    ledger
        .append_node(NodeDraft::new(NodeKind::Host, "nested-host", EvidenceClass::Observed).at(T0))
        .expect("append nested");
    assert!(ledger.verify().expect("verify nested").valid);
    drop(ledger);
    assert!(nested.is_file());
    assert!(nested_key.is_file());
}

#[test]
fn key_loss_corruption_and_substitution_are_refused_on_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ledger.sqlite3");
    let key_path = dir.path().join("keys").join(KEY_FILE_NAME);

    let ledger = Ledger::open(&db_path).expect("open");
    ledger
        .append_node(NodeDraft::new(NodeKind::Host, "key-host", EvidenceClass::Observed).at(T0))
        .expect("append");
    let public_key = ledger.public_key_hex();
    let original_key = fs::read(&key_path).expect("read key");
    drop(ledger);

    // Corrupted key file: refused with a key-store diagnostic and left intact.
    fs::write(&key_path, b"this is not a key file").expect("corrupt key");
    restrict_owner_only(&key_path);
    match Ledger::open(&db_path).expect_err("corrupt key") {
        LedgerError::KeyStore(_) => {}
        other => panic!("unexpected error: {other}"),
    }
    assert_eq!(
        fs::read(&key_path).expect("corrupt key remains"),
        b"this is not a key file"
    );

    // Valid JSON but a public key that does not match its secret seed.
    let mut record: serde_json::Value = serde_json::from_slice(&original_key).expect("key json");
    record["public_key"] = serde_json::Value::String("00".repeat(32));
    fs::write(&key_path, serde_json::to_vec(&record).expect("json")).expect("write forged key");
    restrict_owner_only(&key_path);
    assert!(matches!(
        Ledger::open(&db_path).expect_err("inconsistent key"),
        LedgerError::KeyStore(_)
    ));

    // A valid key file from a different ledger.
    let other_dir = tempfile::tempdir().expect("other tempdir");
    let other = Ledger::open(other_dir.path().join("other.sqlite3")).expect("other ledger");
    let other_key = fs::read(other.key_path().expect("other key path")).expect("read other key");
    fs::write(&key_path, &other_key).expect("swap key");
    restrict_owner_only(&key_path);
    match Ledger::open(&db_path).expect_err("swapped key") {
        LedgerError::KeyMismatch {
            expected, actual, ..
        } => {
            assert_eq!(expected, public_key);
            assert_ne!(actual, public_key);
        }
        other => panic!("unexpected error: {other}"),
    }

    // Restoring the original key restores access and integrity.
    fs::write(&key_path, &original_key).expect("restore key");
    restrict_owner_only(&key_path);
    let reopened = Ledger::open(&db_path).expect("restored");
    assert_eq!(reopened.public_key_hex(), public_key);
    assert!(reopened.verify().expect("verify").valid);

    // An in-memory ledger has no key file to lose.
    let memory = Ledger::open(":memory:").expect("memory");
    assert!(memory.key_path().is_none());
    assert!(memory.db_path().is_none());
    memory
        .append_node(NodeDraft::new(
            NodeKind::Host,
            "mem-host",
            EvidenceClass::Observed,
        ))
        .expect("append memory");
    assert!(memory.verify().expect("verify memory").valid);
}

#[test]
fn record_bodies_are_stored_as_rkyv_archives() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ledger.sqlite3");
    let ledger = Ledger::open(&db_path).expect("open");
    let node = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "rkyv-host", EvidenceClass::Observed)
                .attribute("address", "10.0.0.7")
                .attribute("tags", serde_json::json!(["edge", "prod"]))
                .at(T0),
        )
        .expect("append node");
    let edge = ledger
        .append_edge(
            qat_ledger::EdgeDraft::new(&node.id, &node.id, "loopback", EvidenceClass::Inferred)
                .at(T0 + 1_000),
        )
        .expect("append edge");
    assert!(ledger.verify().expect("verify").valid);

    let raw = Connection::open(&db_path).expect("raw connection");
    let (seq1, body1, preimage1, record_type1, public_key1): (i64, Vec<u8>, String, String, String) = raw
        .query_row(
            "SELECT sequence, body, preimage, record_type, public_key FROM records WHERE sequence = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .expect("row 1");
    assert_eq!(seq1, 1);
    assert_eq!(record_type1, RecordType::Node.as_str());
    assert_eq!(public_key1, ledger.public_key_hex());
    assert!(!body1.is_empty(), "rkyv body must be stored");
    assert_ne!(
        body1,
        preimage1.as_bytes(),
        "body blob is a binary rkyv archive, not the JSON preimage"
    );
    let decoded = decode_record_body(&body1).expect("stored body decodes");
    assert_eq!(decoded.version, BODY_VERSION);
    assert_eq!(decoded.sequence, 1);
    assert_eq!(decoded.created_at_us, T0);
    assert_eq!(decoded.prev_hash, GENESIS_HASH);
    assert_eq!(decoded.public_key, ledger.public_key_hex());
    match &decoded.payload {
        BodyPayload::Node {
            kind,
            label,
            attributes_json,
            evidence,
            parents,
        } => {
            assert_eq!(*kind, NodeKind::Host);
            assert_eq!(label, "rkyv-host");
            assert_eq!(
                attributes_json,
                r#"{"address":"10.0.0.7","tags":["edge","prod"]}"#
            );
            assert_eq!(*evidence, EvidenceClass::Observed);
            assert!(parents.is_empty());
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    assert_eq!(
        encode_record_body(&decoded).expect("re-encode"),
        body1,
        "rkyv encoding must be deterministic so the stored archive round-trips byte for byte"
    );

    let (body2, prev2): (Vec<u8>, String) = raw
        .query_row(
            "SELECT body, prev_hash FROM records WHERE sequence = 2",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("row 2");
    assert_eq!(prev2, node.id);
    let decoded_edge = decode_record_body(&body2).expect("edge body decodes");
    match &decoded_edge.payload {
        BodyPayload::Edge {
            from,
            to,
            relation,
            evidence,
        } => {
            assert_eq!(from, &node.id);
            assert_eq!(to, &node.id);
            assert_eq!(relation, "loopback");
            assert_eq!(*evidence, EvidenceClass::Inferred);
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    assert_eq!(decoded_edge.sequence, edge.sequence);

    // A truncated stored body is rejected by the checked decoder.
    assert!(decode_record_body(&body1[..body1.len() / 2]).is_err());
    assert!(decode_record_body(&[]).is_err());
}
