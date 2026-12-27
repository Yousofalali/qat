//! Small deterministic helpers shared by the probe engine and the fixture.
//!
//! Nothing in this module uses a language model, a network call, or a clock
//! unless the function name says so.

use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, TimeZone, Utc};
use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Lowercase hex BLAKE3-256 of `bytes`.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Cryptographically random lowercase hex from the operating-system RNG.
///
/// Used for per-run canary nonces and run ids, never for verdicts.
pub fn random_hex(bytes: usize) -> String {
    use rand::rngs::OsRng;
    use rand::RngCore;

    let mut buffer = vec![0_u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

/// Current time as RFC 3339 with microseconds and a `Z` suffix.
pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Convert Unix microseconds to RFC 3339.
pub fn micros_to_rfc3339(micros: i64) -> String {
    match Utc.timestamp_micros(micros).single() {
        Some(instant) => instant.to_rfc3339_opts(SecondsFormat::Micros, true),
        None => format!("{micros}us"),
    }
}

/// `os-arch`, for example `windows-x86_64`.
pub fn platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Read one newline-delimited frame without ever buffering more than `limit`
/// bytes of it. The rest of an oversized line is drained so the next frame
/// starts cleanly. Returns the bytes read (including the newline when one was
/// present) and whether the frame exceeded `limit`.
pub fn read_line_limited<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Option<(Vec<u8>, bool)>> {
    let mut out = Vec::new();
    let mut overflow = false;
    loop {
        let available = match reader.fill_buf() {
            Ok([]) => {
                return Ok(if out.is_empty() && !overflow {
                    None
                } else {
                    Some((out, overflow))
                });
            }
            Ok(buffer) => buffer,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let newline = available.iter().position(|byte| *byte == b'\n');
        let data_len = newline.unwrap_or(available.len());
        let consume = data_len + usize::from(newline.is_some());
        if !overflow {
            if out.len() + consume <= limit {
                out.extend_from_slice(&available[..consume]);
            } else {
                let room = limit.saturating_sub(out.len());
                out.extend_from_slice(&available[..room.min(consume)]);
                overflow = true;
            }
        }
        reader.consume(consume);
        if newline.is_some() {
            return Ok(Some((out, overflow)));
        }
    }
}

/// Deterministic SplitMix64 generator used only to order probe cases.
///
/// The seed never changes which cases exist, which oracle rules apply, or the
/// per-run canary nonce.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Create a generator from a seed.
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Next 64-bit output.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish value below `n` (modulo bias is irrelevant for ordering).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    /// In-place Fisher-Yates shuffle.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for index in (1..items.len()).rev() {
            let other = self.below(index + 1);
            items.swap(index, other);
        }
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a path string, leaving malformed escapes untouched.
///
/// The fixture intentionally decodes once in both modes, simulating a server
/// that normalises URLs before applying (or forgetting) a root check.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2]))
            {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode every byte that is not an ASCII alphanumeric.
pub fn percent_encode(input: &str, uppercase: bool) -> String {
    let mut out = String::new();
    for &byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() {
            out.push(byte as char);
        } else if uppercase {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push_str(&format!("%{byte:02x}"));
        }
    }
    out
}

/// Remove a Windows verbatim (`\\?\`) prefix so the path can be passed to an
/// arbitrary target command and to Win32 path normalisation (which verbatim
/// paths disable). On other platforms this is a no-op.
pub fn strip_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Absolute, canonical-when-possible path without a Windows verbatim prefix.
///
/// This is the form shown in PoF output and passed to the target. Use
/// [`canonical_absolute`] when an OS boundary needs `std::fs::canonicalize`
/// semantics.
pub fn absolute_display(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    match std::fs::canonicalize(&absolute) {
        Ok(canonical) => Ok(strip_verbatim(&canonical)),
        Err(_) => Ok(strip_verbatim(&absolute)),
    }
}

/// Canonical absolute path (used for overlap checks only).
pub fn canonical_absolute(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    std::fs::canonicalize(&absolute)
}

/// Truncate to at most `max` characters (Unicode scalar values), appending a
/// marker when content was dropped.
pub fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push_str("... [truncated]");
    out
}

/// A set of literal string replacements applied longest-first to redact paths,
/// canaries, and other sensitive values from evidence snippets.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    pairs: Vec<(String, String)>,
}

impl Redactor {
    /// Empty redactor.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a raw literal replacement.
    pub fn add(&mut self, needle: impl Into<String>, replacement: impl Into<String>) {
        let needle = needle.into();
        if !needle.is_empty() {
            self.pairs.push((needle, replacement.into()));
        }
    }

    /// Add a secret plus its JSON-string-escaped form (so the same value is
    /// removed from both plain text and JSON-encoded transcripts).
    pub fn add_secret(&mut self, needle: &str, replacement: &str) {
        if needle.is_empty() {
            return;
        }
        self.add(needle, replacement);
        if let Ok(encoded) = serde_json::to_string(needle) {
            if encoded.len() >= 2 {
                let inner = &encoded[1..encoded.len() - 1];
                if inner != needle {
                    self.add(inner, replacement);
                }
            }
        }
    }

    /// Redact all registered literals from `text`.
    pub fn redact(&self, text: &str) -> String {
        let mut pairs = self.pairs.clone();
        pairs.sort_by(|left, right| right.0.len().cmp(&left.0.len()));
        let mut out = text.to_string();
        for (needle, replacement) in pairs {
            out = out.replace(&needle, &replacement);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix_is_deterministic_and_order_sensitive() {
        let mut first = SplitMix64::new(7);
        let mut second = SplitMix64::new(7);
        assert_eq!(first.next_u64(), second.next_u64());
        let mut left: Vec<u8> = (0..16).collect();
        let mut right = left.clone();
        let mut one = SplitMix64::new(1);
        let mut two = SplitMix64::new(2);
        one.shuffle(&mut left);
        two.shuffle(&mut right);
        assert_ne!(left, right);
        let mut left_again: Vec<u8> = (0..16).collect();
        SplitMix64::new(1).shuffle(&mut left_again);
        assert_eq!(left, left_again);
    }

    #[test]
    fn percent_codec_round_trips_paths() {
        let original = "../restricted/qat-canary-0123.txt";
        let encoded = percent_encode(original, false);
        assert!(encoded.starts_with("%2e%2e%2f"));
        assert_eq!(percent_decode(&encoded), original);
        assert_eq!(percent_decode("..%ZZbad"), "..%ZZbad");
    }

    #[test]
    fn limited_reader_marks_oversized_frames_and_recovers() {
        let data = b"short\n0123456789\nnext\n";
        let mut reader = io::BufReader::new(&data[..]);
        let (first, overflow) = read_line_limited(&mut reader, 64).unwrap().unwrap();
        assert_eq!(first, b"short\n");
        assert!(!overflow);
        let (second, overflow) = read_line_limited(&mut reader, 5).unwrap().unwrap();
        assert_eq!(second, b"01234");
        assert!(overflow);
        let (third, overflow) = read_line_limited(&mut reader, 64).unwrap().unwrap();
        assert_eq!(third, b"next\n");
        assert!(!overflow);
        assert!(read_line_limited(&mut reader, 64).unwrap().is_none());
    }

    #[test]
    fn redactor_removes_raw_and_json_escaped_secrets() {
        let mut redactor = Redactor::new();
        redactor.add_secret("C:\\work\\ws", "<workspace>");
        redactor.add_secret("SECRET-NONCE", "<nonce>");
        let text = "path C:\\work\\ws and json \"C:\\\\work\\\\ws\" nonce SECRET-NONCE";
        let redacted = redactor.redact(text);
        assert!(!redacted.contains("C:\\work\\ws"));
        assert!(!redacted.contains("C:\\\\work\\\\ws"));
        assert!(!redacted.contains("SECRET-NONCE"));
        assert!(redacted.contains("<workspace>"));
        assert!(redacted.contains("<nonce>"));
    }
}
