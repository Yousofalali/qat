//! Experimental QAT TPM 2.0 hardware-resident signing tool (Windows TBS).
//!
//! This tool creates an RSA-2048 signing key as a TPM child object under the
//! Endorsement Key (`fixedTPM`, `fixedParent`, `sensitiveDataOrigin`), saves
//! only the TPM-wrapped key blobs, and asks the TPM to sign SHA-256 digests.
//! The private key never exists as ordinary local key material. Verification
//! is offline with the exported child public key.
//!
//! Honest boundary: this is hardware-resident key creation and signing. It
//! does not yet capture/verify a TPM quote (PCRs, nonce, AK credential,
//! vendor endorsement chain) or remote attestation evidence.

use std::env;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use crumpet::convert::*;
use crumpet::tbs::*;
use crumpet::tpm::commands::*;
use crumpet::tpm::constants::*;
use crumpet::win_dynamic::TbsDyn;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const SCHEMA_KEY: &str = "qat-tpm.child-key/1";
const SCHEMA_ATTESTATION: &str = "qat-tpm.hardware-signature/1";
const CHILD_AUTH: &[u8] = b"";

#[derive(Serialize, Deserialize)]
struct ChildKeyFile {
    schema: String,
    created_unix: u64,
    key_origin: String,
    child_public_pem: String,
    child_modulus_sha256: String,
    ek_public_pem: Option<String>,
    ek_modulus_sha256: Option<String>,
    ek_cert_sha256: Option<String>,
    ek_cert_b64: Option<String>,
    in_private_b64: String,
    in_public_b64: String,
}

#[derive(Serialize, Deserialize)]
struct HardwareAttestation {
    schema: String,
    status: String,
    created_unix: u64,
    input_sha256: String,
    input_bytes: u64,
    signature_algorithm: String,
    signature_b64: String,
    child_public_pem: String,
    child_modulus_sha256: String,
    ek_public_pem: Option<String>,
    ek_modulus_sha256: Option<String>,
    ek_cert_sha256: Option<String>,
    key_origin: String,
    tpm_key_attributes: TpmAttributes,
    claim: String,
    limits: String,
}

#[derive(Serialize, Deserialize)]
struct TpmAttributes {
    fixed_tpm: bool,
    fixed_parent: bool,
    sensitive_data_origin: bool,
    user_with_auth: bool,
    sign_encrypt: bool,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn read_args() -> Vec<String> {
    env::args().skip(1).collect()
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

fn fail(message: &str) -> ! {
    eprintln!("qat-tpm: {message}");
    std::process::exit(2);
}

fn ek_material(
    tbs: &impl Tbs,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let ek_pem = match try_read_ek(tbs, EK_RSA_PERSISTENT_HANDLE) {
        Ok(EkPublic::Rsa { modulus, exponent }) => {
            let pem = rsa_public_key_to_pem(&modulus, exponent).ok();
            let hash = sha256_hex(&modulus);
            (pem, Some(hash))
        }
        _ => (None, None),
    };
    let cert = read_nv_data(tbs, EK_RSA_CERT_NV_INDEX).ok();
    let cert_sha = cert.as_ref().map(|der| sha256_hex(der));
    let cert_b64 = cert.as_ref().map(|der| B64.encode(der));
    (ek_pem.0, ek_pem.1, cert_sha, cert_b64)
}

fn cmd_info() -> Result<(), Box<dyn Error>> {
    let tbs = TbsDyn::open()?;
    let (ek_pem, ek_mod, ek_cert_sha, ek_cert_b64) = ek_material(&tbs);
    let info = serde_json::json!({
        "schema": "qat-tpm.info/1",
        "status": "experimental-tpm2",
        "tpm_present": true,
        "tpm_version": "2.0",
        "ek_public_pem": ek_pem,
        "ek_modulus_sha256": ek_mod,
        "ek_cert_sha256": ek_cert_sha,
        "ek_cert_b64": ek_cert_b64,
        "note": "Read via Windows TBS. The EK certificate is returned but its vendor endorsement chain is not appraised by this experimental tool."
    });
    println!("{}", serde_json::to_string_pretty(&info)?);
    Ok(())
}

fn cmd_create_key(state_dir: &Path, force: bool) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(state_dir)?;
    let key_path = state_dir.join("tpm-child-key.json");
    if key_path.exists() && !force {
        return Err("state_dir/tpm-child-key.json already exists; pass --force to replace".into());
    }
    let tbs = TbsDyn::open()?;
    let (ek_pem, ek_mod, ek_cert_sha, ek_cert_b64) = ek_material(&tbs);
    let (in_private, in_public) =
        create_child_under_ek(&tbs, EK_RSA_PERSISTENT_HANDLE, CHILD_AUTH)?;
    let child_pub = parse_tpm2b_public(&in_public)?;
    let (child_pem, child_mod_hash) = match child_pub {
        EkPublic::Rsa { modulus, exponent } => {
            let pem = rsa_public_key_to_pem(&modulus, exponent)?;
            (pem, sha256_hex(&modulus))
        }
        _ => return Err("TPM returned a non-RSA child key".into()),
    };
    let key = ChildKeyFile {
        schema: SCHEMA_KEY.to_string(),
        created_unix: now_unix(),
        key_origin: "TPM2_Create child under RSA EK (fixedTPM, fixedParent, sensitiveDataOrigin)"
            .to_string(),
        child_public_pem: child_pem,
        child_modulus_sha256: child_mod_hash,
        ek_public_pem: ek_pem,
        ek_modulus_sha256: ek_mod,
        ek_cert_sha256: ek_cert_sha,
        ek_cert_b64,
        in_private_b64: B64.encode(&in_private),
        in_public_b64: B64.encode(&in_public),
    };
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let mut file = options.open(&key_path)?;
    file.write_all(serde_json::to_string_pretty(&key)?.as_bytes())?;
    file.write_all(b"\n")?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "key_file": key_path,
            "schema": SCHEMA_KEY,
            "child_modulus_sha256": key.child_modulus_sha256,
            "ek_cert_sha256": key.ek_cert_sha256,
            "key_origin": key.key_origin
        })
    );
    Ok(())
}

fn load_key(state_dir: &Path) -> Result<ChildKeyFile, Box<dyn Error>> {
    let path = state_dir.join("tpm-child-key.json");
    let text = fs::read_to_string(&path)?;
    let key: ChildKeyFile = serde_json::from_str(&text)?;
    if key.schema != SCHEMA_KEY {
        return Err("unexpected TPM child key schema".into());
    }
    Ok(key)
}

fn cmd_sign(state_dir: &Path, input: &Path, out: &Path) -> Result<(), Box<dyn Error>> {
    let key = load_key(state_dir)?;
    let data = fs::read(input)?;
    let digest_hex = sha256_hex(&data);
    let in_private = B64.decode(&key.in_private_b64)?;
    let in_public = B64.decode(&key.in_public_b64)?;
    let tbs = TbsDyn::open()?;
    let handle = load_child_under_ek(&tbs, EK_RSA_PERSISTENT_HANDLE, &in_private, &in_public)?;
    let signature = sign_with_child_key(&tbs, handle, CHILD_AUTH, &data)?;
    let _ = flush_context(&tbs, handle);
    // Verify locally with the exported public key before emitting the record.
    let rsa_pub = RsaPublicKey::from_public_key_pem(&key.child_public_pem)?;
    let verifying = VerifyingKey::<Sha256>::new(rsa_pub);
    let sig = RsaSignature::try_from(signature.as_slice())?;
    verifying.verify(&data, &sig)?;
    let attestation = HardwareAttestation {
        schema: SCHEMA_ATTESTATION.to_string(),
        status: "experimental-tpm2-hardware-signature".to_string(),
        created_unix: now_unix(),
        input_sha256: digest_hex.clone(),
        input_bytes: data.len() as u64,
        signature_algorithm: "RSASSA-PKCS1-v1_5-SHA256".to_string(),
        signature_b64: B64.encode(&signature),
        child_public_pem: key.child_public_pem.clone(),
        child_modulus_sha256: key.child_modulus_sha256.clone(),
        ek_public_pem: key.ek_public_pem.clone(),
        ek_modulus_sha256: key.ek_modulus_sha256.clone(),
        ek_cert_sha256: key.ek_cert_sha256.clone(),
        key_origin: key.key_origin.clone(),
        tpm_key_attributes: TpmAttributes {
            fixed_tpm: true,
            fixed_parent: true,
            sensitive_data_origin: true,
            user_with_auth: true,
            sign_encrypt: true,
        },
        claim: "Signature was produced by a TPM-resident RSA-2048 child signing key created under the Endorsement Key via Windows TBS; private key material was not exported as plaintext.".to_string(),
        limits: "Hardware-resident signing only. No TPM quote/PCR freshness, AK credential, vendor endorsement-chain appraisal, anti-replay nonce, or remote attestation is included by this tool.".to_string(),
    };
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out, serde_json::to_vec_pretty(&attestation)?)?;
    fs::write(out.with_extension("json.sig"), &signature)?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "attestation": out,
            "input_sha256": digest_hex,
            "signature_bytes": signature.len(),
            "child_modulus_sha256": key.child_modulus_sha256
        })
    );
    Ok(())
}

fn cmd_verify(attestation: &Path, input: &Path) -> Result<(), Box<dyn Error>> {
    let record: HardwareAttestation = serde_json::from_slice(&fs::read(attestation)?)?;
    if record.schema != SCHEMA_ATTESTATION {
        return Err("unexpected attestation schema".into());
    }
    let data = fs::read(input)?;
    if sha256_hex(&data) != record.input_sha256 || data.len() as u64 != record.input_bytes {
        return Err("input bytes do not match attestation digest/size".into());
    }
    let rsa_pub = RsaPublicKey::from_public_key_pem(&record.child_public_pem)?;
    // Never echo an unvalidated signer fingerprint: derive it from the key that
    // actually verifies the signature and require the record to match.
    let modulus_sha256 = sha256_hex(&rsa_pub.n().to_bytes_be());
    if record.child_modulus_sha256 != modulus_sha256 {
        return Err(format!(
            "recorded child_modulus_sha256 does not match the embedded public key (recorded {}, computed {})",
            record.child_modulus_sha256, modulus_sha256
        )
        .into());
    }
    let verifying = VerifyingKey::<Sha256>::new(rsa_pub);
    let sig_bytes = B64.decode(&record.signature_b64)?;
    let sig = RsaSignature::try_from(sig_bytes.as_slice())?;
    verifying.verify(&data, &sig)?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "verified": true,
            "schema": record.schema,
            "input_sha256": record.input_sha256,
            "signature_algorithm": record.signature_algorithm,
            "child_modulus_sha256": modulus_sha256,
            "ek_cert_sha256": record.ek_cert_sha256,
            "limits": record.limits
        })
    );
    Ok(())
}

fn main() {
    let args = read_args();
    let command = args.first().map(String::as_str).unwrap_or("");
    let result: Result<(), Box<dyn Error>> = match command {
        "info" => cmd_info(),
        "create-key" => {
            let state =
                flag_value(&args, "--state-dir").unwrap_or_else(|| fail("--state-dir required"));
            cmd_create_key(Path::new(&state), args.iter().any(|a| a == "--force"))
        }
        "sign" => {
            let state =
                flag_value(&args, "--state-dir").unwrap_or_else(|| fail("--state-dir required"));
            let input = flag_value(&args, "--input").unwrap_or_else(|| fail("--input required"));
            let out = flag_value(&args, "--out").unwrap_or_else(|| fail("--out required"));
            cmd_sign(Path::new(&state), Path::new(&input), Path::new(&out))
        }
        "verify" => {
            let attestation = flag_value(&args, "--attestation")
                .unwrap_or_else(|| fail("--attestation required"));
            let input = flag_value(&args, "--input").unwrap_or_else(|| fail("--input required"));
            cmd_verify(Path::new(&attestation), Path::new(&input))
        }
        _ => {
            eprintln!("usage: qat-tpm <info|create-key|sign|verify> ...");
            eprintln!("  info");
            eprintln!("  create-key --state-dir DIR [--force]");
            eprintln!("  sign --state-dir DIR --input FILE --out ATTESTATION.json");
            eprintln!("  verify --attestation ATTESTATION.json --input FILE");
            std::process::exit(2);
        }
    };
    if let Err(error) = result {
        eprintln!("qat-tpm: {error}");
        std::process::exit(1);
    }
}
