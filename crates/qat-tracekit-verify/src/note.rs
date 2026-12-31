//! C2SP signed notes and tlog-checkpoint / tlog-cosignature lines.

use crate::b64;
use crate::ed25519;
use crate::sha256::digest;

const MAX_NOTE: usize = 1024 * 1024;
const MAX_SIGS: usize = 64;

#[derive(Debug, Clone)]
pub struct VKey {
    pub name: String,
    pub key_id: [u8; 4],
    pub key_type: u8,
    pub public: Vec<u8>,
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
    // The key material is standard base64, which may itself contain '+'.
    // Split only the name and the key id off the front.
    let mut parts = text.splitn(3, '+');
    let name = parts
        .next()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "vkey has no name".to_string())?
        .to_string();
    let id_hex = parts
        .next()
        .ok_or_else(|| "vkey has no key id".to_string())?;
    let material = parts
        .next()
        .ok_or_else(|| "vkey has no key material".to_string())?;
    if id_hex.len() != 8
        || !id_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("vkey key id is not 8 lowercase hex digits".to_string());
    }
    let id_bytes = hex::decode(id_hex).map_err(|_| "vkey key id is not hex".to_string())?;
    let raw = b64::decode(material, true)?;
    if raw.is_empty() {
        return Err("vkey key material is empty".to_string());
    }
    let key_type = raw[0];
    let public = raw[1..].to_vec();
    let mut key_id = [0u8; 4];
    key_id.copy_from_slice(&id_bytes);
    let expected = key_id_of(&name, key_type, &public);
    if expected != key_id {
        return Err("vkey key id does not match the name, type and key".to_string());
    }
    Ok(VKey {
        name,
        key_id,
        key_type,
        public,
    })
}

pub fn key_id_of(name: &str, key_type: u8, public: &[u8]) -> [u8; 4] {
    let mut input = Vec::with_capacity(name.len() + 2 + public.len());
    input.extend_from_slice(name.as_bytes());
    input.push(0x0a);
    input.push(key_type);
    input.extend_from_slice(public);
    let hash = digest(&input);
    [hash[0], hash[1], hash[2], hash[3]]
}

pub fn parse_note(bytes: &[u8]) -> Result<Checkpoint, String> {
    if bytes.len() > MAX_NOTE {
        return Err("checkpoint note is larger than 1 MiB".to_string());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "checkpoint note is not UTF-8".to_string())?;
    let split = text
        .find("\n\n")
        .ok_or_else(|| "checkpoint note has no signature block".to_string())?;
    let body = &text[..split + 1]; // includes the newline after the root
    let rest = &text[split + 2..];
    if !body.ends_with('\n') {
        return Err("checkpoint text must end with a newline".to_string());
    }
    let mut lines = body.split_terminator('\n');
    let origin = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or_else(|| "checkpoint origin is missing".to_string())?
        .to_string();
    let size_line = lines
        .next()
        .ok_or_else(|| "checkpoint tree size is missing".to_string())?;
    let root_line = lines
        .next()
        .ok_or_else(|| "checkpoint root is missing".to_string())?;
    if lines.next().is_some() {
        return Err("checkpoint text has extra lines".to_string());
    }
    if size_line.is_empty() || (size_line.len() > 1 && size_line.starts_with('0')) {
        return Err("checkpoint tree size has a leading zero".to_string());
    }
    if !size_line.bytes().all(|b| b.is_ascii_digit()) {
        return Err("checkpoint tree size is not a decimal integer".to_string());
    }
    let tree_size: u64 = size_line
        .parse()
        .map_err(|_| "checkpoint tree size is out of range".to_string())?;
    let root_bytes = b64::decode(root_line, true)?;
    if root_bytes.len() != 32 {
        return Err("checkpoint root is not 32 bytes".to_string());
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_bytes);

    let mut signatures = Vec::new();
    if !rest.is_empty() {
        if !rest.ends_with('\n') {
            return Err("checkpoint signature block must end with a newline".to_string());
        }
        for line in rest.split_terminator('\n') {
            if signatures.len() >= MAX_SIGS {
                return Err("checkpoint has more than 64 signature lines".to_string());
            }
            signatures.push(parse_signature_line(line)?);
        }
    }
    Ok(Checkpoint {
        origin,
        tree_size,
        root,
        text: body.to_string(),
        signatures,
    })
}

fn parse_signature_line(line: &str) -> Result<NoteSignature, String> {
    // U+2014 EM DASH, then space.
    let prefix = "— ";
    let rest = line
        .strip_prefix(prefix)
        .ok_or_else(|| "signature line does not start with an em dash".to_string())?;
    let (name, blob_b64) = rest
        .rsplit_once(' ')
        .ok_or_else(|| "signature line has no signature".to_string())?;
    if name.is_empty() {
        return Err("signature line has an empty key name".to_string());
    }
    let blob = b64::decode(blob_b64, true)?;
    if blob.len() < 4 {
        return Err("signature blob is shorter than a key id".to_string());
    }
    let mut key_id = [0u8; 4];
    key_id.copy_from_slice(&blob[..4]);
    Ok(NoteSignature {
        name: name.to_string(),
        key_id,
        blob: blob[4..].to_vec(),
    })
}

/// Result of opening a note against pinned keys.
#[derive(Debug, Default)]
pub struct OpenedNote {
    pub log_signed: bool,
    pub cosignatures: Vec<Cosignature>,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Cosignature {
    pub name: String,
    pub timestamp: u64,
}

pub fn open_note(note: &Checkpoint, log_keys: &[VKey], witnesses: &[VKey]) -> OpenedNote {
    let mut opened = OpenedNote::default();
    let mut seen: Vec<(String, [u8; 4])> = Vec::new();
    for signature in &note.signatures {
        let pinned_log = log_keys
            .iter()
            .find(|key| key.name == signature.name && key.key_id == signature.key_id);
        let pinned_witness = witnesses
            .iter()
            .find(|key| key.name == signature.name && key.key_id == signature.key_id);
        if pinned_log.is_none() && pinned_witness.is_none() {
            continue;
        }
        let identity = (signature.name.clone(), signature.key_id);
        if seen.contains(&identity) {
            opened
                .problems
                .push(format!("key {} signed the note twice", signature.name));
            continue;
        }
        seen.push(identity);
        if let Some(key) = pinned_log {
            match verify_log_line(key, note, signature) {
                Ok(()) => {
                    if key.name == note.origin {
                        opened.log_signed = true;
                    }
                }
                Err(reason) => opened.problems.push(reason),
            }
        } else if let Some(key) = pinned_witness {
            match verify_witness_line(key, note, signature) {
                Ok(timestamp) => opened.cosignatures.push(Cosignature {
                    name: key.name.clone(),
                    timestamp,
                }),
                Err(reason) => opened.problems.push(reason),
            }
        }
    }
    if !opened.log_signed {
        opened
            .problems
            .push("no pinned log key named after the origin signed the note".to_string());
    }
    opened
}

fn verify_log_line(key: &VKey, note: &Checkpoint, signature: &NoteSignature) -> Result<(), String> {
    if key.key_type != 0x01 {
        return Err(format!("pinned log key {} is not type 0x01", key.name));
    }
    if key.public.len() != 32 {
        return Err(format!("pinned log key {} is not 32 bytes", key.name));
    }
    ed25519::verify(&key.public, note.text.as_bytes(), &signature.blob)
        .map_err(|reason| format!("log signature of {}: {reason}", key.name))
}

fn verify_witness_line(
    key: &VKey,
    note: &Checkpoint,
    signature: &NoteSignature,
) -> Result<u64, String> {
    if key.key_type != 0x04 {
        return Err(format!("pinned witness {} is not type 0x04", key.name));
    }
    if key.public.len() != 32 || signature.blob.len() != 72 {
        return Err(format!("witness cosignature of {} is malformed", key.name));
    }
    let mut timestamp_bytes = [0u8; 8];
    timestamp_bytes.copy_from_slice(&signature.blob[..8]);
    let timestamp = u64::from_be_bytes(timestamp_bytes);
    let mut message = Vec::new();
    message.extend_from_slice(b"cosignature/v1\ntime ");
    message.extend_from_slice(timestamp.to_string().as_bytes());
    message.push(b'\n');
    message.extend_from_slice(note.text.as_bytes());
    ed25519::verify(&key.public, &message, &signature.blob[8..])
        .map_err(|reason| format!("witness cosignature of {}: {reason}", key.name))?;
    Ok(timestamp)
}

/// Rename a log vkey to another origin, recomputing the key id. Used for
/// registry notes, which the same log key signs under the registry origin.
pub fn rename_vkey(key: &VKey, name: &str) -> VKey {
    VKey {
        name: name.to_string(),
        key_id: key_id_of(name, key.key_type, &key.public),
        key_type: key.key_type,
        public: key.public.clone(),
    }
}
