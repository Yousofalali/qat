//! Deterministic SOFTWARE-ONLY test attester for reproduction fixtures.
//! This is not a TEE and provides no hardware-rooted evidence.
//!
//! Usage:
//!   cargo run -p qat-attest --example software_demo_attester -- --out-dir DIR
//! Writes token.cbor, binding.json, trust-key.hex, nonce.hex, measurement.hex
//! and subject-digest.hex. The issuer string ends in `.invalid`.

use std::fs;
use std::path::PathBuf;

use qat_attest::{appraise, export_binding, AppraisalPolicy};

#[path = "../tests/common/mod.rs"]
mod common;
use common::{FixtureClaims, SoftwareAttester, TokenTag};

fn main() {
    let mut out_dir = PathBuf::from(".");
    let mut now = 1_800_000_000i64;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--out-dir" => {
                out_dir = PathBuf::from(args.get(index + 1).expect("--out-dir value"));
                index += 2;
            }
            "--now" => {
                now = args
                    .get(index + 1)
                    .expect("--now value")
                    .parse()
                    .expect("unix seconds");
                index += 2;
            }
            other => panic!("unknown argument {other}"),
        }
    }
    fs::create_dir_all(&out_dir).expect("create output directory");

    // Deterministic, published test material. Never use these values as keys.
    let nonce = vec![0x11u8; 32];
    let measurement = vec![0x22u8; 32];
    let subject_digest = vec![0x33u8; 32];
    let attester = SoftwareAttester::es256([7u8; 32]);
    let claims = FixtureClaims::valid(now, &nonce, &measurement, &subject_digest);
    let token = attester.sign_token(&claims, TokenTag::Tag61);
    let trust_key = attester.trust_key();
    let policy =
        AppraisalPolicy::new(&nonce, &measurement, &subject_digest, now).with_require_secure(true);
    let appraisal = appraise(&token, &trust_key, &policy);
    assert!(
        appraisal.is_appraised(),
        "software fixture appraisal failed: {:?}",
        appraisal.issues
    );
    let binding = export_binding(&appraisal, &token, &policy).expect("approved binding");

    fs::write(out_dir.join("token.cbor"), &token).expect("write token.cbor");
    fs::write(
        out_dir.join("software-es256.binding.json"),
        serde_json::to_string_pretty(&binding).expect("binding json") + "\n",
    )
    .expect("write software-es256.binding.json");
    fs::write(
        out_dir.join("trust-key.hex"),
        format!("{}\n", attester.public_key_hex()),
    )
    .expect("write trust-key.hex");
    fs::write(
        out_dir.join("nonce.hex"),
        format!("{}\n", hex::encode(&nonce)),
    )
    .expect("write nonce.hex");
    fs::write(
        out_dir.join("measurement.hex"),
        format!("{}\n", hex::encode(&measurement)),
    )
    .expect("write measurement.hex");
    fs::write(
        out_dir.join("subject-digest.hex"),
        format!("{}\n", hex::encode(&subject_digest)),
    )
    .expect("write subject-digest.hex");
    println!(
        "SOFTWARE TEST ATTESTATION (NOT HARDWARE TEE): wrote {} / {} bytes token to {}",
        attester.public_key_hex(),
        token.len(),
        out_dir.display()
    );
}
