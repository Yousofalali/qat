//! Stateful witness: one stored checkpoint per log origin.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

use crate::merkle::{empty_root, verify_consistency};
use crate::note::{
    cosignature_line, parse_checkpoint, parse_vkey, verify_cosignature, verify_log_signature,
    Checkpoint, VKey,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessError {
    BadRequest(String),
    Forbidden(String),
    UnknownOrigin,
    Conflict { stored_size: u64 },
    Unprocessable(String),
}

impl std::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(detail) | Self::Forbidden(detail) | Self::Unprocessable(detail) => {
                write!(f, "{detail}")
            }
            Self::UnknownOrigin => write!(f, "checkpoint origin is not configured"),
            Self::Conflict { stored_size } => {
                write!(f, "old size does not match the stored size {stored_size}")
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Stored {
    tree_size: u64,
    root: [u8; 32],
}

pub struct Witness {
    name: String,
    signing: SigningKey,
    logs: BTreeMap<String, VKey>,
    stored: BTreeMap<String, Stored>,
}

impl Witness {
    pub fn new(name: &str, seed: [u8; 32]) -> Self {
        Self {
            name: name.to_string(),
            signing: SigningKey::from_bytes(&seed),
            logs: BTreeMap::new(),
            stored: BTreeMap::new(),
        }
    }

    pub fn verifier_key(&self) -> String {
        crate::note::format_vkey(&self.name, 0x04, &self.signing.verifying_key().to_bytes())
    }

    pub fn add_log(&mut self, vkey: &str) -> Result<(), String> {
        let key = parse_vkey(vkey)?;
        if key.key_type != 0x01 {
            return Err("log verifier key is not type 0x01".to_string());
        }
        self.logs.insert(key.name.clone(), key);
        Ok(())
    }

    pub fn load_state(&mut self, path: &Path) -> Result<(), String> {
        if !path.exists() {
            return Ok(());
        }
        let value: Value = serde_json::from_slice(
            &fs::read(path).map_err(|error| format!("cannot read state: {error}"))?,
        )
        .map_err(|error| format!("state JSON: {error}"))?;
        let object = value
            .as_object()
            .ok_or_else(|| "state is not an object".to_string())?;
        for (origin, entry) in object {
            let tree_size = entry
                .get("tree_size")
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("state for {origin} has no tree_size"))?;
            let root_b64 = entry
                .get("root")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("state for {origin} has no root"))?;
            let root_bytes = base64::engine::general_purpose::STANDARD
                .decode(root_b64)
                .map_err(|_| format!("state root for {origin} is not base64"))?;
            if root_bytes.len() != 32 {
                return Err(format!("state root for {origin} is not 32 bytes"));
            }
            let mut root = [0u8; 32];
            root.copy_from_slice(&root_bytes);
            self.stored
                .insert(origin.clone(), Stored { tree_size, root });
        }
        Ok(())
    }

    pub fn save_state(&self, path: &Path) -> Result<(), String> {
        let mut object = serde_json::Map::new();
        for (origin, stored) in &self.stored {
            object.insert(
                origin.clone(),
                json!({
                    "tree_size": stored.tree_size,
                    "root": base64::engine::general_purpose::STANDARD.encode(stored.root),
                }),
            );
        }
        let body = serde_json::to_vec_pretty(&Value::Object(object))
            .map_err(|error| format!("state JSON: {error}"))?;
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, body).map_err(|error| format!("cannot write state: {error}"))?;
        fs::rename(&temporary, path).map_err(|error| format!("cannot replace state: {error}"))
    }

    /// Handle one `add-checkpoint` body. On success the new checkpoint is
    /// stored before the cosignature line is returned.
    pub fn add_checkpoint(&mut self, request: &[u8]) -> Result<String, WitnessError> {
        self.add_checkpoint_at(request, now_seconds())
    }

    pub fn add_checkpoint_at(
        &mut self,
        request: &[u8],
        timestamp: u64,
    ) -> Result<String, WitnessError> {
        let parsed = parse_request(request)?;
        let note =
            parse_checkpoint(parsed.checkpoint.as_bytes()).map_err(WitnessError::BadRequest)?;
        let Some(log_key) = self.logs.get(&note.origin) else {
            return Err(WitnessError::UnknownOrigin);
        };
        verify_log_signature(&note, log_key).map_err(WitnessError::Forbidden)?;
        if note.tree_size == 0 && note.root != empty_root() {
            return Err(WitnessError::Unprocessable(
                "size-zero checkpoint root is not the empty-tree hash".to_string(),
            ));
        }
        if parsed.old_size > note.tree_size {
            return Err(WitnessError::BadRequest(
                "old size is larger than the checkpoint size".to_string(),
            ));
        }
        let stored = self.stored.get(&note.origin);
        let stored_size = stored.map(|item| item.tree_size).unwrap_or(0);
        if parsed.old_size != stored_size {
            return Err(WitnessError::Conflict { stored_size });
        }
        if parsed.old_size == 0 {
            if !parsed.proof.is_empty() {
                return Err(WitnessError::Unprocessable(
                    "consistency proof must be empty when the old size is zero".to_string(),
                ));
            }
        } else {
            let previous =
                stored.expect("stored size is non-zero only when a checkpoint is stored");
            verify_consistency(
                parsed.old_size,
                note.tree_size,
                &previous.root,
                &note.root,
                &parsed.proof,
            )
            .map_err(WitnessError::Unprocessable)?;
        }
        let line = cosignature_line(&note, &self.name, &self.signing, timestamp)
            .map_err(WitnessError::BadRequest)?;
        self.stored.insert(
            note.origin.clone(),
            Stored {
                tree_size: note.tree_size,
                root: note.root,
            },
        );
        Ok(line)
    }
}

/// Verify the log signature and the witness cosignature on a note.
pub fn verify_cosigned_note(
    note: &[u8],
    log_vkey: &str,
    witness_vkey: &str,
) -> Result<u64, String> {
    let checkpoint = parse_checkpoint(note)?;
    let log = parse_vkey(log_vkey)?;
    let witness = parse_vkey(witness_vkey)?;
    verify_log_signature(&checkpoint, &log)?;
    verify_cosignature(&checkpoint, &witness)
}

struct Request {
    old_size: u64,
    proof: Vec<[u8; 32]>,
    checkpoint: String,
}

fn parse_request(request: &[u8]) -> Result<Request, WitnessError> {
    let text = std::str::from_utf8(request)
        .map_err(|_| WitnessError::BadRequest("request is not UTF-8".to_string()))?;
    let Some(split) = text.find("\n\n") else {
        return Err(WitnessError::BadRequest(
            "request has no checkpoint".to_string(),
        ));
    };
    let head = &text[..split];
    let checkpoint = text[split + 2..].to_string();
    let mut lines = head.split('\n');
    let old_line = lines.next().unwrap_or("");
    let old_size = old_line
        .strip_prefix("old ")
        .ok_or_else(|| WitnessError::BadRequest("request has no old size".to_string()))
        .and_then(|size| {
            if size.is_empty()
                || (size.len() > 1 && size.starts_with('0'))
                || !size.bytes().all(|b| b.is_ascii_digit())
            {
                Err(WitnessError::BadRequest(
                    "old size is not a decimal integer".to_string(),
                ))
            } else {
                size.parse()
                    .map_err(|_| WitnessError::BadRequest("old size is out of range".to_string()))
            }
        })?;
    let mut proof = Vec::new();
    for line in lines {
        if proof.len() >= 63 {
            return Err(WitnessError::BadRequest(
                "consistency proof has more than 63 hashes".to_string(),
            ));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(line)
            .map_err(|_| {
                WitnessError::BadRequest("consistency proof hash is not base64".to_string())
            })?;
        if base64::engine::general_purpose::STANDARD.encode(&bytes) != line || bytes.len() != 32 {
            return Err(WitnessError::BadRequest(
                "consistency proof hash is not 32 canonical base64 bytes".to_string(),
            ));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        proof.push(hash);
    }
    Ok(Request {
        old_size,
        proof,
        checkpoint,
    })
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Re-export so callers can name the parsed checkpoint type.
pub type ParsedCheckpoint = Checkpoint;
