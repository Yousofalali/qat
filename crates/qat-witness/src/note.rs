//! C2SP signed notes, checkpoints, and type 0x04 cosignatures.

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

const MAX_NOTE: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VKey {
    pub name: String,
    pub key_id: [u8; 4],
    pub key_type: u8,
    pub public: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root: [u8; 32],
    pub text: String,
    pub signatures: Vec<NoteSignature>,
}

#[derive(Debug, Clone)]
pub struct NoteSignature {
    pub name: String,
    pub key_id: [u8; 4],
    pub blob: Vec<u8>,
}

pub fn parse_vkey(text: &str) -> Result<VKey, String> {
    let mut parts = text.trim().splitn(3, '+');
    let name = parts
        .next()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "vkey has no name".to_string())?;
    check_name(name)?;
    let id_hex = parts
        .next()
        .ok_or_else(|| "vkey has no key id".to_string())?;
    let material = parts
        .next()
        .ok_or_else(|| "vkey has no key material".to_string())?;
    if id_hex.len() != 8
        || !id_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("vkey key id is not 8 lowercase hex digits".to_string());
    }
    let id_bytes = hex::decode(id_hex).map_err(|_| "vkey key id is not hex".to_string())?;
    let raw = decode_b64(material)?;
    if raw.len() != 33 {
        return Err("vkey key material is not a type byte and a 32-byte key".to_string());
    }
    let key_type = raw[0];
    let mut public = [0u8; 32];
    public.copy_from_slice(&raw[1..]);
    let mut key_id = [0u8; 4];
    key_id.copy_from_slice(&id_bytes);
    if key_id_of(name, key_type, &public) != key_id {
        return Err("vkey key id does not match the name, type and key".to_string());
    }
    Ok(VKey {
        name: name.to_string(),
        key_id,
        key_type,
        public,
    })
}

pub fn format_vkey(name: &str, key_type: u8, public: &[u8; 32]) -> String {
    let key_id = key_id_of(name, key_type, public);
    let mut material = Vec::with_capacity(33);
    material.push(key_type);
    material.extend_from_slice(public);
    format!(
        "{name}+{}+{}",
        hex::encode(key_id),
        base64::engine::general_purpose::STANDARD.encode(material)
    )
}

pub fn key_id_of(name: &str, key_type: u8, public: &[u8; 32]) -> [u8; 4] {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update([0x0a, key_type]);
    hasher.update(public);
    let hash = hasher.finalize();
    [hash[0], hash[1], hash[2], hash[3]]
}

pub fn parse_checkpoint(bytes: &[u8]) -> Result<Checkpoint, String> {
    if bytes.len() > MAX_NOTE {
        return Err("checkpoint note is larger than 1 MiB".to_string());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "checkpoint note is not UTF-8".to_string())?;
    if text.bytes().any(|b| b < 0x20 && b != b'\n') {
        return Err("checkpoint note contains a control character".to_string());
    }
    let split = text
        .rfind("\n\n")
        .ok_or_else(|| "checkpoint note has no signature block".to_string())?;
    let body = &text[..split + 1];
    let rest = &text[split + 2..];
    let mut lines = body.split_terminator('\n');
    let origin = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or_else(|| "checkpoint origin is missing".to_string())?
        .to_string();
    check_name(&origin)?;
    let size_line = lines
        .next()
        .ok_or_else(|| "checkpoint tree size is missing".to_string())?;
    let root_line = lines
        .next()
        .ok_or_else(|| "checkpoint root is missing".to_string())?;
    for extension in lines {
        if extension.is_empty() {
            return Err("checkpoint extension line is empty".to_string());
        }
    }
    let tree_size = parse_size(size_line)?;
    let root_bytes = decode_b64(root_line)?;
    if root_bytes.len() != 32 {
        return Err("checkpoint root is not 32 bytes".to_string());
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_bytes);
    if rest.is_empty() || !rest.ends_with('\n') {
        return Err("checkpoint signature block must end with a newline".to_string());
    }
    let mut signatures = Vec::new();
    for line in rest.split_terminator('\n') {
        if signatures.len() >= 64 {
            return Err("checkpoint has more than 64 signature lines".to_string());
        }
        signatures.push(parse_signature_line(line)?);
    }
    Ok(Checkpoint {
        origin,
        tree_size,
        root,
        text: body.to_string(),
        signatures,
    })
}

pub fn verify_log_signature(note: &Checkpoint, key: &VKey) -> Result<(), String> {
    if key.key_type != 0x01 {
        return Err("log verifier key is not type 0x01".to_string());
    }
    if key.name != note.origin {
        return Err("log verifier key name does not match the checkpoint origin".to_string());
    }
    let signature = note
        .signatures
        .iter()
        .find(|signature| signature.name == key.name && signature.key_id == key.key_id)
        .ok_or_else(|| "checkpoint has no signature from the log key".to_string())?;
    verify_ed25519(&key.public, note.text.as_bytes(), &signature.blob)
}

pub fn cosignature_line(
    note: &Checkpoint,
    name: &str,
    signing: &SigningKey,
    timestamp: u64,
) -> Result<String, String> {
    check_name(name)?;
    let public = signing.verifying_key().to_bytes();
    let key_id = key_id_of(name, 0x04, &public);
    let message = cosignature_message(note, timestamp);
    let signature = signing.sign(message.as_bytes());
    let mut blob = Vec::with_capacity(76);
    blob.extend_from_slice(&key_id);
    blob.extend_from_slice(&timestamp.to_be_bytes());
    blob.extend_from_slice(&signature.to_bytes());
    Ok(format!(
        "— {name} {}\n",
        base64::engine::general_purpose::STANDARD.encode(blob)
    ))
}

pub fn verify_cosignature(note: &Checkpoint, key: &VKey) -> Result<u64, String> {
    if key.key_type != 0x04 {
        return Err("witness verifier key is not type 0x04".to_string());
    }
    let signature = note
        .signatures
        .iter()
        .find(|signature| signature.name == key.name && signature.key_id == key.key_id)
        .ok_or_else(|| "note has no cosignature from the witness key".to_string())?;
    if signature.blob.len() != 72 {
        return Err("witness cosignature is malformed".to_string());
    }
    let mut timestamp_bytes = [0u8; 8];
    timestamp_bytes.copy_from_slice(&signature.blob[..8]);
    let timestamp = u64::from_be_bytes(timestamp_bytes);
    let message = cosignature_message(note, timestamp);
    verify_ed25519(&key.public, message.as_bytes(), &signature.blob[8..])?;
    Ok(timestamp)
}

pub fn sign_checkpoint(text: &str, origin: &str, signing: &SigningKey) -> String {
    let public = signing.verifying_key().to_bytes();
    let key_id = key_id_of(origin, 0x01, &public);
    let signature = signing.sign(text.as_bytes());
    let mut blob = Vec::with_capacity(68);
    blob.extend_from_slice(&key_id);
    blob.extend_from_slice(&signature.to_bytes());
    format!(
        "{text}\n— {origin} {}\n",
        base64::engine::general_purpose::STANDARD.encode(blob)
    )
}

pub fn checkpoint_text(origin: &str, tree_size: u64, root: &[u8; 32]) -> String {
    format!(
        "{origin}\n{tree_size}\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(root)
    )
}

fn cosignature_message(note: &Checkpoint, timestamp: u64) -> String {
    format!("cosignature/v1\ntime {timestamp}\n{}", note.text)
}

fn parse_signature_line(line: &str) -> Result<NoteSignature, String> {
    let rest = line
        .strip_prefix("— ")
        .ok_or_else(|| "signature line does not start with an em dash".to_string())?;
    let (name, blob_b64) = rest
        .rsplit_once(' ')
        .ok_or_else(|| "signature line has no signature".to_string())?;
    check_name(name)?;
    let blob = decode_b64(blob_b64)?;
    if blob.len() < 5 {
        return Err("signature blob is shorter than a key id and a signature".to_string());
    }
    let mut key_id = [0u8; 4];
    key_id.copy_from_slice(&blob[..4]);
    Ok(NoteSignature {
        name: name.to_string(),
        key_id,
        blob: blob[4..].to_vec(),
    })
}

fn parse_size(line: &str) -> Result<u64, String> {
    if line.is_empty() || (line.len() > 1 && line.starts_with('0')) {
        return Err("checkpoint tree size has a leading zero".to_string());
    }
    if !line.bytes().all(|b| b.is_ascii_digit()) {
        return Err("checkpoint tree size is not a decimal integer".to_string());
    }
    line.parse()
        .map_err(|_| "checkpoint tree size is out of range".to_string())
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 255 {
        return Err("key name length is invalid".to_string());
    }
    if name
        .chars()
        .any(|ch| ch == '+' || ch.is_whitespace() || ch.is_control())
    {
        return Err("key name contains a space, plus, or control character".to_string());
    }
    Ok(())
}

fn decode_b64(text: &str) -> Result<Vec<u8>, String> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| "base64 is invalid".to_string())?;
    if base64::engine::general_purpose::STANDARD.encode(&decoded) != text {
        return Err("base64 is not canonical".to_string());
    }
    Ok(decoded)
}

fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), String> {
    if signature.len() != 64 {
        return Err("signature is not 64 bytes".to_string());
    }
    let key = VerifyingKey::from_bytes(public)
        .map_err(|_| "public key is not a canonical Edwards point".to_string())?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(signature);
    let signature = Signature::from_bytes(&sig_bytes);
    key.verify_strict(message, &signature)
        .map_err(|_| "Ed25519 signature does not verify".to_string())
}
