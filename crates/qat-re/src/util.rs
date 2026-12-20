//! Small deterministic helpers shared across `qat-re` modules.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use chrono::{SecondsFormat, Utc};
use sha2::{Digest, Sha256};

use crate::error::ReError;

/// Current UTC instant formatted as RFC 3339 with microsecond precision.
pub fn now_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Lowercase hexadecimal SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Bytes copied out of an input path so later tool opens cannot observe a
/// replacement of the original file.
#[derive(Debug)]
pub struct InputSnapshot {
    /// Path the caller asked to analyze.
    pub original: std::path::PathBuf,
    /// Temporary file that holds the bytes that were hashed and authorized.
    pub path: std::path::PathBuf,
    /// SHA-256 of [`Self::path`].
    pub sha256: String,
    /// Byte length of [`Self::path`].
    pub size: u64,
}

impl Drop for InputSnapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Copy `path` to a private temporary file and hash the copy.
pub fn snapshot_input(path: &Path) -> Result<InputSnapshot, ReError> {
    let original = crate::process::validate_input_file(path)?;
    let bytes = std::fs::read(&original)?;
    let sha256 = sha256_hex(&bytes);
    let size = bytes.len() as u64;
    static NEXT_SNAPSHOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let nonce = NEXT_SNAPSHOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "qat-re-snap-{}-{nonce}-{sha256}",
        std::process::id()
    ));
    std::fs::write(&path, &bytes)?;
    let (copied_sha, copied_size) = sha256_file(&path)?;
    if copied_sha != sha256 || copied_size != size {
        let _ = std::fs::remove_file(&path);
        return Err(ReError::PathRejected(
            "snapshot digest changed while copying the input".to_string(),
        ));
    }
    Ok(InputSnapshot {
        original,
        path,
        sha256,
        size,
    })
}

/// Stream a file through SHA-256 and return `(lowercase hex, byte length)`.
pub fn sha256_file(path: &Path) -> Result<(String, u64), ReError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total.saturating_add(read as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Truncate a string for evidence fields without splitting a UTF-8 scalar.
pub fn excerpt(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

/// Trim trailing whitespace and drop a lone final closing brace from a block.
pub(crate) fn trim_block_text(lines: &[&str]) -> String {
    let mut end = lines.len();
    while end > 0 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    if end > 0 && lines[end - 1].trim() == "}" {
        end -= 1;
        while end > 0 && lines[end - 1].trim().is_empty() {
            end -= 1;
        }
    }
    lines[..end]
        .iter()
        .map(|line| line.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}
