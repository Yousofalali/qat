//! Normative Tracekit vectors: canonical JSON, record signatures, Ed25519
//! acceptance, and a C2SP checkpoint with a witness cosignature.

use std::fs;
use std::path::PathBuf;

use qat_tracekit_verify::b64;
use qat_tracekit_verify::ed25519;
use qat_tracekit_verify::jcs::canonicalize;
use qat_tracekit_verify::json::{self, Value};
use qat_tracekit_verify::note::{open_note, parse_note, parse_vkey};
use qat_tracekit_verify::sha256::hex_digest;
use serde_json::Value as Json;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/tracekit/vectors")
}

#[test]
fn jcs_vectors_match_canonical_bytes_and_digest() {
    let text = fs::read_to_string(testdata().join("jcs.jsonl")).unwrap();
    let mut count = 0;
    for line in text.lines() {
        let row: Json = serde_json::from_str(line).unwrap();
        let id = row["id"].as_str().unwrap();
        let input = row["input"].as_str().unwrap();
        if let Some(error) = row.get("error").and_then(Json::as_str) {
            let parsed = json::parse(input);
            assert!(parsed.is_err(), "{id}: expected {error}");
            assert_eq!(parsed.unwrap_err().code, error, "{id}");
        } else {
            let canonical = row["canonical"].as_str().unwrap();
            let digest = row["sha256"].as_str().unwrap();
            let parsed = json::parse(input).unwrap_or_else(|error| panic!("{id}: {error:?}"));
            let got = canonicalize(&parsed);
            assert_eq!(got, canonical, "{id}");
            assert_eq!(hex_digest(got.as_bytes()), digest, "{id}");
        }
        count += 1;
    }
    assert_eq!(count, 250);
}

#[test]
fn negative_zero_is_not_an_integer_token_but_canonicalizes_to_zero() {
    let parsed = json::parse("-0").unwrap();
    assert!(parsed.as_int().is_none());
    assert_eq!(canonicalize(&parsed), "0");
}

#[test]
fn signature_vectors_accept_and_reject_as_marked() {
    let text = fs::read_to_string(testdata().join("sig_v2.jsonl")).unwrap();
    let mut count = 0;
    for line in text.lines() {
        let row: Json = serde_json::from_str(line).unwrap();
        let id = row["id"].as_str().unwrap();
        if let Some(valid) = row.get("valid").and_then(Json::as_bool) {
            let public = hex::decode(row["public"].as_str().unwrap()).unwrap();
            let message = row["msg"].as_str().unwrap().as_bytes();
            let signature = hex::decode(row["sig"].as_str().unwrap()).unwrap();
            let ok = ed25519::verify(&public, message, &signature).is_ok();
            assert_eq!(ok, valid, "{id}");
        } else {
            let event = json::parse(&row["event"].to_string()).unwrap();
            let canonical = canonicalize(&event);
            let record = &row["record"];
            let hash = record["hash"].as_str().unwrap();
            assert_eq!(
                hash,
                format!("sha256:{}", hex_digest(canonical.as_bytes())),
                "{id}"
            );
            assert_eq!(
                row["message"].as_str().unwrap(),
                signature_message(record, &event),
                "{id}"
            );
            let public = hex::decode(row["public"].as_str().unwrap()).unwrap();
            let signature = b64::decode(record["sig"].as_str().unwrap(), true).unwrap();
            ed25519::verify(
                &public,
                row["message"].as_str().unwrap().as_bytes(),
                &signature,
            )
            .unwrap_or_else(|error| panic!("{id}: {error}"));
        }
        count += 1;
    }
    assert_eq!(count, 15);
}

fn signature_message(record: &Json, event: &Value) -> String {
    let message = json::parse(
        &serde_json::json!({
            "alg": record["alg"],
            "hash": record["hash"],
            "kid": record["kid"],
            "log_id": event.get("log_id").and_then(Value::as_str).unwrap(),
            "prev_hash": event.get("prev_hash").and_then(Value::as_str).unwrap(),
            "run_id": event.get("run_id").and_then(Value::as_str).unwrap(),
            "run_prev_hash": event.get("run_prev_hash").and_then(Value::as_str).unwrap(),
            "run_seq": event.get("run_seq").and_then(Value::as_int).unwrap(),
            "seq": event.get("seq").and_then(Value::as_int).unwrap(),
            "t": "tracekit.record.v2",
            "tenant": event.get("tenant").and_then(Value::as_str).unwrap(),
        })
        .to_string(),
    )
    .unwrap();
    canonicalize(&message)
}

#[test]
fn checkpoint_vector_opens_with_the_log_key_and_witness() {
    let row: Json =
        serde_json::from_slice(&fs::read(testdata().join("c2sp_checkpoint.public.json")).unwrap())
            .unwrap();
    let note = parse_note(row["note"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(note.text, row["text"].as_str().unwrap());
    let log = parse_vkey(row["log_vkey"].as_str().unwrap()).unwrap();
    let witness = parse_vkey(row["wit_vkey"].as_str().unwrap()).unwrap();
    let opened = open_note(&note, &[log], &[witness]);
    assert!(opened.problems.is_empty(), "{:?}", opened.problems);
    assert!(opened.log_signed);
    assert_eq!(opened.cosignatures.len(), 1);
}
