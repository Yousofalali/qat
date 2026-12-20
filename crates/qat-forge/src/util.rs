//! Internal helpers shared by the forge modules: digesting, timestamps and
//! bounded text handling.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::ForgeError;

/// Lowercase hexadecimal SHA-256 over arbitrary bytes.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Current UTC instant as Unix microseconds.
pub(crate) fn now_us() -> i64 {
    chrono::Utc::now().timestamp_micros()
}

/// Render Unix microseconds as RFC 3339 UTC with microsecond precision.
pub(crate) fn rfc3339_utc(us: i64) -> String {
    match chrono::DateTime::<chrono::Utc>::from_timestamp_micros(us) {
        Some(stamp) => stamp.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        None => format!("{us}us"),
    }
}

/// Truncate on a character boundary and append an ellipsis when clipped.
pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(max_chars).collect();
    clipped.push_str("...[truncated]");
    clipped
}

/// Read a regular file while refusing paths that are not files and enforcing
/// a hard byte ceiling so a hostile path cannot exhaust memory.
pub(crate) fn read_limited(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ForgeError> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(ForgeError::InvalidInput(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > max_bytes {
        return Err(ForgeError::InvalidInput(format!(
            "{} is {} bytes, above the {} byte limit",
            path.display(),
            metadata.len(),
            max_bytes
        )));
    }
    Ok(std::fs::read(path)?)
}

/// SHA-256 of a file's exact bytes.
pub(crate) fn sha256_file(path: &Path) -> Result<String, ForgeError> {
    let bytes = read_limited(path, 256 * 1024 * 1024)?;
    Ok(sha256_hex(&bytes))
}
