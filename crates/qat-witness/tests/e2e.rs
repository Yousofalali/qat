use std::fs;

use base64::Engine;
use ed25519_dalek::SigningKey;
use qat_witness::merkle::{consistency_proof, leaf_hash, root};
use qat_witness::note::{checkpoint_text, format_vkey, sign_checkpoint};
use qat_witness::{verify_cosigned_note, Witness, WitnessError};
use serde_json::Value;

const ORIGIN: &str = "qat.example/log";
const WITNESS: &str = "qat.example/witness";

fn log_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn leaves(count: usize) -> Vec<[u8; 32]> {
    (0..count)
        .map(|index| leaf_hash(format!("leaf-{index}").as_bytes()))
        .collect()
}

fn signed_note(tree: &[[u8; 32]]) -> String {
    let text = checkpoint_text(ORIGIN, tree.len() as u64, &root(tree));
    sign_checkpoint(&text, ORIGIN, &log_key())
}

fn request(old: u64, proof: &[[u8; 32]], note: &str) -> Vec<u8> {
    let mut body = format!("old {old}\n");
    for hash in proof {
        body.push_str(&base64::engine::general_purpose::STANDARD.encode(hash));
        body.push('\n');
    }
    body.push('\n');
    body.push_str(note);
    body.into_bytes()
}

fn witness() -> Witness {
    let mut witness = Witness::new(WITNESS, [9u8; 32]);
    let public = log_key().verifying_key().to_bytes();
    witness
        .add_log(&format_vkey(ORIGIN, 0x01, &public))
        .unwrap();
    witness
}

#[test]
fn cosign_then_verify_offline_and_refuse_a_split_view() {
    let mut witness = witness();
    let first = leaves(1);
    let first_note = signed_note(&first);
    let line = witness
        .add_checkpoint_at(&request(0, &[], &first_note), 1_700_000_000)
        .unwrap();
    let cosigned = format!("{first_note}{line}");
    let log_vkey = format_vkey(ORIGIN, 0x01, &log_key().verifying_key().to_bytes());
    let timestamp =
        verify_cosigned_note(cosigned.as_bytes(), &log_vkey, &witness.verifier_key()).unwrap();
    assert_eq!(timestamp, 1_700_000_000);

    let grown = leaves(3);
    let grown_note = signed_note(&grown);
    let proof = consistency_proof(&grown, 1);
    let grown_line = witness
        .add_checkpoint_at(&request(1, &proof, &grown_note), 1_700_000_100)
        .unwrap();
    let grown_cosigned = format!("{grown_note}{grown_line}");
    verify_cosigned_note(
        grown_cosigned.as_bytes(),
        &log_vkey,
        &witness.verifier_key(),
    )
    .unwrap();

    let mut tampered = grown_cosigned.clone().into_bytes();
    let last = tampered.len() - 2;
    tampered[last] ^= 0x01;
    let refused = verify_cosigned_note(&tampered, &log_vkey, &witness.verifier_key());
    assert!(refused.is_err(), "tampered cosignature must fail");

    let fork = leaves(4);
    let mut forked = fork.clone();
    forked[0] = leaf_hash(b"other-leaf");
    let fork_note = signed_note(&forked);
    let fork_proof = consistency_proof(&fork, 3);
    let split = witness.add_checkpoint_at(&request(3, &fork_proof, &fork_note), 1_700_000_200);
    assert!(
        matches!(split, Err(WitnessError::Unprocessable(_))),
        "{split:?}"
    );
}

#[test]
fn stale_old_size_is_a_conflict_and_a_bad_log_signature_is_refused() {
    let mut witness = witness();
    let first_note = signed_note(&leaves(1));
    witness
        .add_checkpoint_at(&request(0, &[], &first_note), 1)
        .unwrap();
    let again = witness.add_checkpoint_at(&request(0, &[], &first_note), 2);
    assert_eq!(again, Err(WitnessError::Conflict { stored_size: 1 }));

    let grown = leaves(2);
    let text = checkpoint_text(ORIGIN, grown.len() as u64, &root(&grown));
    let bad_note = sign_checkpoint(&text, ORIGIN, &SigningKey::from_bytes(&[3u8; 32]));
    let refused =
        witness.add_checkpoint_at(&request(1, &consistency_proof(&grown, 1), &bad_note), 3);
    assert!(
        matches!(refused, Err(WitnessError::Forbidden(_))),
        "{refused:?}"
    );
}

#[test]
fn published_tracekit_checkpoint_cosignature_verifies_offline() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/c2sp_checkpoint.public.json");
    let row: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let timestamp = verify_cosigned_note(
        row["note"].as_str().unwrap().as_bytes(),
        row["log_vkey"].as_str().unwrap(),
        row["wit_vkey"].as_str().unwrap(),
    )
    .unwrap();
    assert!(timestamp > 0);

    let mut edited = row["note"].as_str().unwrap().as_bytes().to_vec();
    let root_line = edited
        .windows(2)
        .position(|window| window == b"\nM")
        .unwrap();
    edited[root_line + 1] ^= 0x01;
    let refused = verify_cosigned_note(
        &edited,
        row["log_vkey"].as_str().unwrap(),
        row["wit_vkey"].as_str().unwrap(),
    );
    assert!(refused.is_err(), "edited checkpoint body must fail");
}

#[test]
fn cosign_requires_state_and_remembers_the_checkpoint() {
    let bin = env!("CARGO_BIN_EXE_qat-witness");
    let dir = std::env::temp_dir().join(format!("qat-witness-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state.json");
    let seed = "09".repeat(32);
    let log_vkey = format_vkey(ORIGIN, 0x01, &log_key().verifying_key().to_bytes());
    let note = signed_note(&leaves(1));
    let body = request(0, &[], &note);

    let missing = std::process::Command::new(bin)
        .args([
            "cosign",
            "--name",
            WITNESS,
            "--seed",
            &seed,
            "--log-vkey",
            &log_vkey,
        ])
        .stdin(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let first = run_cosign(bin, &seed, &log_vkey, &state, &body);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let again = run_cosign(bin, &seed, &log_vkey, &state, &body);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&again.stderr).trim(), "1");
    let _ = fs::remove_dir_all(&dir);
}

fn run_cosign(
    bin: &str,
    seed: &str,
    log_vkey: &str,
    state: &std::path::Path,
    body: &[u8],
) -> std::process::Output {
    use std::io::Write;
    let mut child = std::process::Command::new(bin)
        .args([
            "cosign",
            "--name",
            WITNESS,
            "--seed",
            seed,
            "--log-vkey",
            log_vkey,
            "--state",
            state.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(body).unwrap();
    child.wait_with_output().unwrap()
}
