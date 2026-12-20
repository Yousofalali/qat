//! Tamper detection against the SQLite database, forged SQL appends, and
//! proof anchoring when the ledger files are gone.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use qat_ledger::{
    decode_record_body, encode_record_body, record_preimage, BodyPayload, EdgeDraft, EvidenceClass,
    Ledger, LedgerError, LedgerNode, LedgerRecord, NodeDraft, NodeKind, RecordBody, BODY_VERSION,
    KEY_FILE_NAME,
};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

const T0: i64 = 1_700_000_000_000_000;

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

struct Fixture {
    clean_db: Vec<u8>,
    key_bytes: Vec<u8>,
    public_key: String,
    edge_id: String,
}

fn build_fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    let db_path = dir.path().join("ledger.sqlite3");
    let ledger = Ledger::open(&db_path).expect("open fixture ledger");
    let host = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "host-a", EvidenceClass::Observed)
                .attribute("address", "10.0.0.1")
                .at(T0),
        )
        .expect("host");
    let service = ledger
        .append_node(
            NodeDraft::new(NodeKind::Service, "sshd", EvidenceClass::Observed)
                .parent(&host.id)
                .attribute("port", 22)
                .at(T0 + 1_000),
        )
        .expect("service");
    let edge = ledger
        .append_edge(
            EdgeDraft::new(&service.id, &host.id, "runs_on", EvidenceClass::Inferred)
                .at(T0 + 2_000),
        )
        .expect("edge");
    let report = ledger.verify().expect("verify fixture");
    assert!(report.valid, "issues: {:?}", report.issues);
    let public_key = ledger.public_key_hex();
    let key_path = ledger.key_path().expect("key path").to_path_buf();
    let db_path = ledger.db_path().expect("db path").to_path_buf();
    drop(ledger);
    let clean_db = fs::read(&db_path).expect("read clean db");
    let key_bytes = fs::read(&key_path).expect("read clean key");
    Fixture {
        clean_db,
        key_bytes,
        public_key,
        edge_id: edge.id,
    }
}

fn restore(fixture: &Fixture) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("case tempdir");
    let db = dir.path().join("ledger.sqlite3");
    fs::write(&db, &fixture.clean_db).expect("write clean db");
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).expect("create keys dir");
    let key_path = keys.join(KEY_FILE_NAME);
    fs::write(&key_path, &fixture.key_bytes).expect("write clean key");
    restrict_owner_only(&key_path);
    (dir, db)
}

fn assert_tamper_detected(
    fixture: &Fixture,
    label: &str,
    tamper: impl FnOnce(&Connection),
) -> qat_ledger::IntegrityReport {
    let (_dir, db) = restore(fixture);
    {
        let conn = Connection::open(&db).expect("raw connection");
        tamper(&conn);
    }
    let ledger = Ledger::open(&db).expect("open tampered ledger");
    let report = ledger.verify().expect("verify tampered ledger");
    assert!(!report.valid, "{label}: tampering was not detected");
    assert!(
        !report.issues.is_empty(),
        "{label}: tamper produced no diagnostics"
    );
    // A tampered ledger still refuses to claim validity on subsequent reads.
    assert!(!ledger.verify().expect("second verify").valid);
    report
}

#[test]
fn sql_edits_to_columns_and_rows_are_detected() {
    let fixture = build_fixture();

    let report = assert_tamper_detected(&fixture, "signature column", |conn| {
        conn.execute(
            "UPDATE records SET signature = ?1 WHERE sequence = 1",
            params!["00".repeat(64)],
        )
        .expect("tamper signature");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("signature")));

    let report = assert_tamper_detected(&fixture, "sha256 column", |conn| {
        conn.execute(
            "UPDATE records SET sha256 = ?1 WHERE sequence = 1",
            params!["00".repeat(32)],
        )
        .expect("tamper sha256");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("SHA-256") || issue.contains("sha256")));

    let report = assert_tamper_detected(&fixture, "blake3 column", |conn| {
        conn.execute(
            "UPDATE records SET blake3 = ?1 WHERE sequence = 2",
            params!["00".repeat(32)],
        )
        .expect("tamper blake3");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("blake3") || issue.contains("BLAKE3")));

    let report = assert_tamper_detected(&fixture, "id column", |conn| {
        conn.execute(
            "UPDATE records SET id = ?1 WHERE sequence = 1",
            params!["00".repeat(32)],
        )
        .expect("tamper id");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("id and blake3")));

    let report = assert_tamper_detected(&fixture, "preimage column", |conn| {
        conn.execute(
            "UPDATE records SET preimage = ?1 WHERE sequence = 1",
            params!["00".repeat(32)],
        )
        .expect("tamper preimage");
    });
    assert!(report.issues.iter().any(|issue| issue.contains("preimage")));

    let report = assert_tamper_detected(&fixture, "timestamp column", |conn| {
        conn.execute(
            "UPDATE records SET created_at_us = 0 WHERE sequence = 2",
            [],
        )
        .expect("tamper timestamp");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("timestamp") || issue.contains("goes backwards")));

    let report = assert_tamper_detected(&fixture, "prev_hash column", |conn| {
        conn.execute(
            "UPDATE records SET prev_hash = ?1 WHERE sequence = 2",
            params!["00".repeat(32)],
        )
        .expect("tamper prev_hash");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("prev_hash")));

    let report = assert_tamper_detected(&fixture, "public_key column", |conn| {
        conn.execute(
            "UPDATE records SET public_key = ?1 WHERE sequence = 1",
            params!["ab".repeat(32)],
        )
        .expect("tamper public_key");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("public_key")));

    let report = assert_tamper_detected(&fixture, "record_type column", |conn| {
        conn.execute(
            "UPDATE records SET record_type = 'edge' WHERE sequence = 1",
            [],
        )
        .expect("tamper record_type");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("record_type")));

    let report = assert_tamper_detected(&fixture, "body replay", |conn| {
        conn.execute(
            "UPDATE records SET body = (SELECT body FROM records WHERE sequence = 2) WHERE sequence = 1",
            [],
        )
        .expect("replay body");
    });
    assert!(!report.valid);
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("preimage") || issue.contains("BLAKE3")));

    let report = assert_tamper_detected(&fixture, "truncated body", |conn| {
        conn.execute(
            "UPDATE records SET body = X'00010203' WHERE sequence = 1",
            [],
        )
        .expect("truncate body");
    });
    assert!(report.issues.iter().any(|issue| issue.contains("rkyv")));

    // Deleting a middle row breaks continuation, count, and head.
    let report = assert_tamper_detected(&fixture, "delete middle row", |conn| {
        conn.execute("DELETE FROM records WHERE sequence = 2", [])
            .expect("delete middle");
    });
    assert_eq!(report.records, 2);
    assert!(!report.valid);
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("record_count") || issue.contains("sequence")));

    // Deleting the newest row is caught by the metadata tail anchor.
    let report = assert_tamper_detected(&fixture, "delete tail row", |conn| {
        conn.execute("DELETE FROM records WHERE sequence = 3", [])
            .expect("delete tail");
    });
    assert_eq!(report.records, 2);
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("record_count")));
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("metadata head")));

    // Deleting every row leaves metadata claiming records that are gone.
    let report = assert_tamper_detected(&fixture, "delete all rows", |conn| {
        conn.execute("DELETE FROM records", []).expect("delete all");
    });
    assert_eq!(report.records, 0);
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("record_count")));

    // Inserting an unknown row with a made-up id and signature.
    let report = assert_tamper_detected(&fixture, "insert fabricated row", |conn| {
        conn.execute(
            "INSERT INTO records (sequence, id, record_type, created_at_us, prev_hash, blake3, sha256, \
             signature, public_key, body, preimage) VALUES (4, ?1, 'edge', ?2, ?3, ?1, ?4, ?5, ?6, ?7, ?8)",
            params![
                "cc".repeat(32),
                T0 + 5_000,
                fixture.edge_id,
                "dd".repeat(32),
                "ee".repeat(64),
                fixture.public_key,
                vec![1u8, 2, 3, 4],
                "{}",
            ],
        )
        .expect("insert fabricated");
    });
    assert_eq!(report.records, 4);
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("record_count") || issue.contains("rkyv")));
}

#[test]
fn edits_inside_the_rkyv_body_are_detected() {
    let fixture = build_fixture();

    // Re-encode a node body with a different label and write it back.
    let report = assert_tamper_detected(&fixture, "label inside rkyv body", |conn| {
        let body: Vec<u8> = conn
            .query_row("SELECT body FROM records WHERE sequence = 1", [], |row| {
                row.get(0)
            })
            .expect("select body");
        let mut decoded = decode_record_body(&body).expect("decode body");
        if let BodyPayload::Node { label, .. } = &mut decoded.payload {
            *label = "forged-host".to_string();
        }
        let encoded = encode_record_body(&decoded).expect("encode forged body");
        conn.execute(
            "UPDATE records SET body = ?1 WHERE sequence = 1",
            params![encoded],
        )
        .expect("write forged body");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("preimage") || issue.contains("BLAKE3")));
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("signature")));

    // Change an attribute value inside the body.
    let report = assert_tamper_detected(&fixture, "attribute inside rkyv body", |conn| {
        let body: Vec<u8> = conn
            .query_row("SELECT body FROM records WHERE sequence = 1", [], |row| {
                row.get(0)
            })
            .expect("select body");
        let mut decoded = decode_record_body(&body).expect("decode body");
        if let BodyPayload::Node {
            attributes_json, ..
        } = &mut decoded.payload
        {
            *attributes_json = r#"{"address":"203.0.113.9"}"#.to_string();
        }
        let encoded = encode_record_body(&decoded).expect("encode forged body");
        conn.execute(
            "UPDATE records SET body = ?1 WHERE sequence = 1",
            params![encoded],
        )
        .expect("write forged body");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("preimage") || issue.contains("BLAKE3")));

    // Change the edge relation inside the body.
    let report = assert_tamper_detected(&fixture, "relation inside rkyv body", |conn| {
        let body: Vec<u8> = conn
            .query_row("SELECT body FROM records WHERE sequence = 3", [], |row| {
                row.get(0)
            })
            .expect("select edge body");
        let mut decoded = decode_record_body(&body).expect("decode edge body");
        if let BodyPayload::Edge { relation, .. } = &mut decoded.payload {
            *relation = "trusts".to_string();
        }
        let encoded = encode_record_body(&decoded).expect("encode forged edge body");
        conn.execute(
            "UPDATE records SET body = ?1 WHERE sequence = 3",
            params![encoded],
        )
        .expect("write forged edge body");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("preimage") || issue.contains("BLAKE3")));

    // Change only the chain position stored *inside* the rkyv body.
    let report = assert_tamper_detected(&fixture, "sequence inside rkyv body", |conn| {
        let body: Vec<u8> = conn
            .query_row("SELECT body FROM records WHERE sequence = 1", [], |row| {
                row.get(0)
            })
            .expect("select body");
        let mut decoded = decode_record_body(&body).expect("decode body");
        decoded.sequence = 99;
        let encoded = encode_record_body(&decoded).expect("encode forged body");
        conn.execute(
            "UPDATE records SET body = ?1 WHERE sequence = 1",
            params![encoded],
        )
        .expect("write forged body");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("rkyv body sequence")));

    // Change only the signer stored inside the rkyv body.
    let report = assert_tamper_detected(&fixture, "public key inside rkyv body", |conn| {
        let body: Vec<u8> = conn
            .query_row("SELECT body FROM records WHERE sequence = 1", [], |row| {
                row.get(0)
            })
            .expect("select body");
        let mut decoded = decode_record_body(&body).expect("decode body");
        decoded.public_key = "ab".repeat(32);
        let encoded = encode_record_body(&decoded).expect("encode forged body");
        conn.execute(
            "UPDATE records SET body = ?1 WHERE sequence = 1",
            params![encoded],
        )
        .expect("write forged body");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("rkyv body public_key")));

    // Change only the previous-hash field stored inside the rkyv body.
    let report = assert_tamper_detected(&fixture, "prev hash inside rkyv body", |conn| {
        let body: Vec<u8> = conn
            .query_row("SELECT body FROM records WHERE sequence = 2", [], |row| {
                row.get(0)
            })
            .expect("select body");
        let mut decoded = decode_record_body(&body).expect("decode body");
        decoded.prev_hash = "ab".repeat(32);
        let encoded = encode_record_body(&decoded).expect("encode forged body");
        conn.execute(
            "UPDATE records SET body = ?1 WHERE sequence = 2",
            params![encoded],
        )
        .expect("write forged body");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("rkyv body prev_hash")));
}

#[test]
fn forged_append_with_recomputed_hashes_is_rejected_by_signature() {
    let fixture = build_fixture();
    let (_dir, db) = restore(&fixture);

    let forged = {
        let conn = Connection::open(&db).expect("raw connection");
        let (last_sequence, last_id, last_timestamp): (i64, String, i64) = conn
            .query_row(
                "SELECT sequence, id, created_at_us FROM records ORDER BY sequence DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("last row");
        let mut node = LedgerNode {
            id: String::new(),
            kind: NodeKind::Host,
            label: "forged-host".to_string(),
            attributes: BTreeMap::new(),
            evidence: EvidenceClass::Observed,
            parents: Vec::new(),
            sequence: last_sequence as u64 + 1,
            created_at_us: last_timestamp + 1,
            blake3: String::new(),
            sha256: String::new(),
            // An attacker can compute hashes, but cannot produce this signature.
            signature: "00".repeat(64),
            public_key: fixture.public_key.clone(),
        };
        let unsigned_draft = LedgerRecord::Node {
            prev_hash: last_id.clone(),
            node: node.clone(),
        };
        let preimage = record_preimage(&unsigned_draft).expect("preimage");
        let digest = blake3::hash(preimage.as_bytes());
        node.id = hex::encode(digest.as_bytes());
        node.blake3 = node.id.clone();
        node.sha256 = hex::encode(Sha256::digest(preimage.as_bytes()));
        let record = LedgerRecord::Node {
            prev_hash: last_id.clone(),
            node: node.clone(),
        };
        assert_eq!(record_preimage(&record).expect("preimage again"), preimage);

        let body = RecordBody {
            version: BODY_VERSION,
            sequence: node.sequence,
            created_at_us: node.created_at_us,
            prev_hash: last_id.clone(),
            public_key: fixture.public_key.clone(),
            // Empty attribute map in canonical JSON form.
            payload: BodyPayload::Node {
                kind: node.kind,
                label: node.label.clone(),
                attributes_json: "{}".to_string(),
                evidence: node.evidence,
                parents: Vec::new(),
            },
        };
        let body_bytes = encode_record_body(&body).expect("encode forged body");
        conn.execute(
            "INSERT INTO records (sequence, id, record_type, created_at_us, prev_hash, blake3, sha256, \
             signature, public_key, body, preimage) VALUES (?1, ?2, 'node', ?3, ?4, ?2, ?5, ?6, ?7, ?8, ?9)",
            params![
                node.sequence as i64,
                node.id,
                node.created_at_us,
                last_id,
                node.sha256,
                node.signature,
                fixture.public_key,
                body_bytes,
                preimage,
            ],
        )
        .expect("insert forged record");
        // The attacker also advances the tail anchor so only crypto can catch this.
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'record_count'",
            params![(last_sequence + 1).to_string()],
        )
        .expect("update count");
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'head'",
            params![node.id],
        )
        .expect("update head");
        node
    };

    let ledger = Ledger::open(&db).expect("open forged ledger");
    let report = ledger.verify().expect("verify forged ledger");
    assert!(
        !report.valid,
        "a forged unsigned record must not verify: {report:?}"
    );
    assert_eq!(report.records, 4);
    assert_eq!(report.head, forged.id);
    assert!(
        report
            .issues
            .iter()
            .any(|issue| issue.contains("signature")),
        "expected a signature diagnostic, got {:?}",
        report.issues
    );
    // The forged record's hashes are internally consistent; only the Ed25519
    // signature is wrong.
    assert!(report
        .issues
        .iter()
        .all(|issue| !issue.contains("BLAKE3") && !issue.contains("SHA-256")));

    // Reusing a real signature from an earlier record does not help either.
    let (_dir2, db2) = restore(&fixture);
    {
        let conn = Connection::open(&db2).expect("raw connection");
        let real_signature: String = conn
            .query_row(
                "SELECT signature FROM records WHERE sequence = 1",
                [],
                |row| row.get(0),
            )
            .expect("real signature");
        conn.execute(
            "UPDATE records SET signature = ?1 WHERE sequence = 2",
            params![real_signature],
        )
        .expect("copy signature");
    }
    let ledger = Ledger::open(&db2).expect("open signature-copy ledger");
    let report = ledger.verify().expect("verify signature-copy ledger");
    assert!(!report.valid);
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("signature")));
}

#[test]
fn metadata_edits_are_detected() {
    let fixture = build_fixture();

    let report = assert_tamper_detected(&fixture, "record_count metadata", |conn| {
        conn.execute(
            "UPDATE meta SET value = '99' WHERE key = 'record_count'",
            [],
        )
        .expect("edit count");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("record_count")));

    let report = assert_tamper_detected(&fixture, "head metadata", |conn| {
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'head'",
            params!["ab".repeat(32)],
        )
        .expect("edit head");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("metadata head")));

    // An unknown format marker is refused while opening the database.
    let (_format_dir, format_db) = restore(&fixture);
    {
        let conn = Connection::open(&format_db).expect("raw connection");
        conn.execute(
            "UPDATE meta SET value = 'qat-ledger/0' WHERE key = 'format'",
            [],
        )
        .expect("edit format");
    }
    assert!(matches!(
        Ledger::open(&format_db).expect_err("unknown format must be refused"),
        LedgerError::Metadata(_)
    ));

    // Restoring the original count does not help when rows were removed.
    let report = assert_tamper_detected(&fixture, "truncate with stale anchor", |conn| {
        conn.execute("DELETE FROM records WHERE sequence = 3", [])
            .expect("delete tail");
    });
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.contains("metadata head")));

    // Editing meta.public_key means the key file no longer matches: opening the
    // ledger is refused outright.
    let (_dir, db) = restore(&fixture);
    {
        let conn = Connection::open(&db).expect("raw connection");
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'public_key'",
            params!["ab".repeat(32)],
        )
        .expect("edit public key");
    }
    assert!(matches!(
        Ledger::open(&db).expect_err("metadata public key mismatch must be refused"),
        LedgerError::KeyMismatch { .. }
    ));

    // Removing a required metadata row is refused as an invalid ledger.
    let (_dir2, db2) = restore(&fixture);
    {
        let conn = Connection::open(&db2).expect("raw connection");
        conn.execute("DELETE FROM meta WHERE key = 'head'", [])
            .expect("delete head metadata");
    }
    assert!(matches!(
        Ledger::open(&db2).expect_err("missing metadata must be refused"),
        LedgerError::Metadata(_)
    ));

    // Wiping the metadata table while records remain is refused too.
    let (_dir3, db3) = restore(&fixture);
    {
        let conn = Connection::open(&db3).expect("raw connection");
        conn.execute("DELETE FROM meta", []).expect("wipe metadata");
    }
    assert!(matches!(
        Ledger::open(&db3).expect_err("empty metadata must be refused"),
        LedgerError::Metadata(_)
    ));
}

#[test]
fn exported_proof_remains_verifiable_after_the_ledger_files_are_gone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ledger.sqlite3");
    let ledger = Ledger::open(&db_path).expect("open");
    let host = ledger
        .append_node(NodeDraft::new(NodeKind::Host, "anchor-host", EvidenceClass::Observed).at(T0))
        .expect("host");
    ledger
        .append_edge(
            EdgeDraft::new(&host.id, &host.id, "reports_to", EvidenceClass::Inferred).at(T0 + 1),
        )
        .expect("edge");
    let proof = ledger.export_sijill("").expect("export");
    let pinned_key = ledger.public_key_hex();
    let key_path = ledger.key_path().expect("key path").to_path_buf();
    let proof_path = dir.path().join("anchor.qat-proof");
    ledger.write_sijill("", &proof_path).expect("write proof");
    let proven_head = proof.snapshot.head.clone();
    drop(ledger);

    // Destroy the ledger database and its key: the proof is self-contained.
    fs::remove_file(&db_path).expect("delete db");
    fs::remove_file(&key_path).expect("delete key");
    assert!(!db_path.exists() && !key_path.exists());
    assert!(
        Ledger::open(&db_path).is_ok(),
        "a fresh ledger can be created at the same path"
    );
    let fresh = Ledger::open(&db_path).expect("fresh ledger");
    assert_eq!(fresh.len().expect("len"), 0);
    assert_ne!(fresh.public_key_hex(), pinned_key);

    let from_disk = fs::read_to_string(&proof_path).expect("read proof");
    let verified =
        qat_ledger::verify_sijill_json(&from_disk).expect("disk proof verifies without the ledger");
    assert_eq!(verified.snapshot.head, proven_head);
    verified
        .verify_with_public_key(&pinned_key)
        .expect("pinned proof verifies");
    assert!(verified
        .verify_with_public_key(&fresh.public_key_hex())
        .is_err());

    // The historical anchor is now visibly different from the fresh ledger's head.
    assert_ne!(
        fresh.head().expect("fresh head").unwrap_or_default(),
        proven_head
    );
}

#[test]
fn proof_head_detects_a_rolled_back_ledger_prefix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ledger.sqlite3");
    let ledger = Ledger::open(&db_path).expect("open");
    let host = ledger
        .append_node(
            NodeDraft::new(NodeKind::Host, "rollback-host", EvidenceClass::Observed).at(T0),
        )
        .expect("host");
    ledger
        .append_node(
            NodeDraft::new(
                NodeKind::Service,
                "rollback-service",
                EvidenceClass::Observed,
            )
            .parent(&host.id)
            .at(T0 + 1),
        )
        .expect("service");
    let anchored = ledger.export_sijill("").expect("export anchor");
    let anchored_head = anchored.snapshot.head.clone();
    drop(ledger);

    // Cut the newest row and rewrite the tail anchor to match: the shortened
    // chain is internally valid, so the ledger's own verify accepts it...
    {
        let conn = Connection::open(&db_path).expect("raw connection");
        conn.execute("DELETE FROM records WHERE sequence = 2", [])
            .expect("cut tail");
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'record_count'", [])
            .expect("count");
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'head'",
            params![host.id],
        )
        .expect("head");
    }
    let ledger = Ledger::open(&db_path).expect("reopen");
    assert!(ledger.verify().expect("verify shortened").valid);
    assert_eq!(ledger.head().expect("head"), Some(host.id.clone()));

    // ...but the previously exported, pinned proof still commits to the longer
    // history. An external verifier comparing the two notices immediately.
    anchored
        .verify_with_public_key(&ledger.public_key_hex())
        .expect("anchor verifies");
    assert_eq!(anchored.snapshot.head, anchored_head);
    assert_ne!(
        anchored.snapshot.head,
        ledger.head().expect("head").unwrap_or_default()
    );
    assert_eq!(anchored.snapshot.record_count(), 2);
    assert_eq!(ledger.len().expect("len"), 1);
    assert!(qat_ledger::SijillBundle::verify_json(&anchored.to_json_pretty()).is_ok());
}
