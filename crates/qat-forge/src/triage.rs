//! Crash classification, signature normalisation and fault identity.
//!
//! The signature is the dedupe key for a fuzz campaign and the predicate that
//! decides whether a replay actually re-produced the same fault. It follows
//! the discipline captured in the forge triage notes: a crash is identified by
//! its class plus the top normalised stack frame (function, file, line); when
//! a target prints no stack at all, the normalised diagnostic line stands in
//! for the frame. Addresses, PIDs, column numbers and temporary directory
//! prefixes are stripped so two runs of the same defect collide while a crash
//! at a different line or in a different class does not.

use serde::{Deserialize, Serialize};

use crate::util::{sha256_hex, truncate_chars};

/// Coarse crash class derived from the exit status, timeout flag and stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashCategory {
    /// Memory-safety fault: access violation, ASan report, segfault, UAF...
    AccessViolation,
    /// Stack exhaustion (recursion overflow, ASan stack-overflow).
    StackOverflow,
    /// Explicit abort / assert / stack-smashing failure.
    Abort,
    /// The campaign's per-execution timeout expired.
    Timeout,
    /// Non-zero exit without a more specific diagnostic.
    NonZeroExit,
    /// No signal of a crash (zero exit, no timeout, unrecognised output).
    Unknown,
}

impl CrashCategory {
    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            CrashCategory::AccessViolation => "access_violation",
            CrashCategory::StackOverflow => "stack_overflow",
            CrashCategory::Abort => "abort",
            CrashCategory::Timeout => "timeout",
            CrashCategory::NonZeroExit => "non_zero_exit",
            CrashCategory::Unknown => "unknown",
        }
    }

    /// Parse a lowercase wire name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "access_violation" => Some(CrashCategory::AccessViolation),
            "stack_overflow" => Some(CrashCategory::StackOverflow),
            "abort" => Some(CrashCategory::Abort),
            "timeout" => Some(CrashCategory::Timeout),
            "non_zero_exit" => Some(CrashCategory::NonZeroExit),
            "unknown" => Some(CrashCategory::Unknown),
            _ => None,
        }
    }
}

impl std::fmt::Display for CrashCategory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Raw observation supplied to the triage classifier.
///
/// `stderr` is the only text used for classification; `stdout` is retained so
/// callers can forward the full evidence object to the ledger if desired.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashEvidence {
    /// Process exit code (`None` when the process was terminated by a signal
    /// or killed after a timeout).
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Whether the campaign timeout expired.
    #[serde(default)]
    pub timed_out: bool,
    /// Captured standard output (diagnostic context, not classified).
    #[serde(default)]
    pub stdout: String,
    /// Captured standard error (the primary classifier input).
    #[serde(default)]
    pub stderr: String,
    /// SHA-256 of the exact input that produced the observation, when known.
    #[serde(default)]
    pub input_sha256: Option<String>,
}

impl From<&str> for CrashEvidence {
    fn from(stderr: &str) -> Self {
        CrashEvidence {
            stderr: stderr.to_string(),
            ..CrashEvidence::default()
        }
    }
}

impl From<String> for CrashEvidence {
    fn from(stderr: String) -> Self {
        CrashEvidence {
            stderr,
            ..CrashEvidence::default()
        }
    }
}

impl From<&CrashEvidence> for CrashEvidence {
    fn from(evidence: &CrashEvidence) -> Self {
        evidence.clone()
    }
}

/// Normalised crash identity consumed by dedupe, ledger records and replay
/// verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashSignature {
    /// Lowercase SHA-256 over `category` and the fault identity (top frame or
    /// normalised summary). Equal hashes imply [`same_fault`].
    pub hash: String,
    /// Coarse crash class.
    pub category: CrashCategory,
    /// Normalised primary diagnostic line (addresses and PIDs removed).
    pub summary: String,
    /// Normalised stack frames, innermost first when the format implies it.
    pub frames: Vec<String>,
}

impl CrashSignature {
    /// Top normalised frame, when the target emitted one.
    pub fn top_frame(&self) -> Option<&str> {
        self.frames.first().map(String::as_str)
    }

    /// The identity string hashed into [`CrashSignature::hash`]: the top frame
    /// when present, otherwise the normalised summary.
    pub fn fault_identity(&self) -> String {
        fault_identity(&self.summary, &self.frames)
    }

    /// True when both signatures describe the same defect (same class and
    /// same top frame / summary identity).
    pub fn same_fault(&self, other: &CrashSignature) -> bool {
        same_fault(self, other)
    }
}

/// Same-fault predicate: class equality plus identity equality, where identity
/// is the top normalised frame (falling back to the summary when there are no
/// frames).
pub fn same_fault(left: &CrashSignature, right: &CrashSignature) -> bool {
    left.category == right.category && left.fault_identity() == right.fault_identity()
}

fn fault_identity(summary: &str, frames: &[String]) -> String {
    match frames.first() {
        Some(top) => format!("frame:{top}"),
        None => format!("summary:{summary}"),
    }
}

/// Stateless crash triage and signature logic.
#[derive(Debug, Clone, Copy, Default)]
pub struct CrashTriage;

impl CrashTriage {
    /// Classify raw evidence and produce its deterministic signature.
    pub fn classify(evidence: &CrashEvidence) -> CrashSignature {
        Self::classify_stderr(&evidence.stderr, evidence.exit_code, evidence.timed_out)
    }

    /// Convenience form for callers that only hold stderr, the exit code and
    /// the timeout flag.
    pub fn classify_stderr(
        stderr: &str,
        exit_code: Option<i32>,
        timed_out: bool,
    ) -> CrashSignature {
        let category = classify_category(stderr, exit_code, timed_out);
        let summary = select_summary(stderr, category, exit_code, timed_out);
        let mut frames = extract_frames(stderr);
        frames.truncate(32);
        let identity = fault_identity(&summary, &frames);
        let material = format!("qat-forge-crash-v1\n{}\n{}", category.as_str(), identity);
        CrashSignature {
            hash: sha256_hex(material.as_bytes()),
            category,
            summary,
            frames,
        }
    }

    /// Classify from the exit code alone, when it is unambiguous.
    pub fn classify_exit_code(exit_code: Option<i32>) -> Option<CrashCategory> {
        let code = exit_code?;
        let unsigned = code as u32;
        if unsigned == 0xC000_0005 || code == 139 || code == -11 {
            return Some(CrashCategory::AccessViolation);
        }
        if unsigned == 0xC000_00FD || code == -1_073_741_571 {
            return Some(CrashCategory::StackOverflow);
        }
        if unsigned == 0xC000_0409
            || code == -1_073_740_791
            || code == 134
            || code == -6
            || code == 3
        {
            return Some(CrashCategory::Abort);
        }
        if code != 0 {
            return Some(CrashCategory::NonZeroExit);
        }
        None
    }

    /// Collapse signatures to the first occurrence of each distinct fault,
    /// preserving input order.
    pub fn dedupe(signatures: &[CrashSignature]) -> Vec<CrashSignature> {
        let mut unique: Vec<CrashSignature> = Vec::new();
        for signature in signatures {
            if !unique
                .iter()
                .any(|existing| same_fault(existing, signature))
            {
                unique.push(signature.clone());
            }
        }
        unique
    }

    /// True when the two signatures describe the same fault.
    pub fn same_fault(left: &CrashSignature, right: &CrashSignature) -> bool {
        same_fault(left, right)
    }
}

fn classify_category(stderr: &str, exit_code: Option<i32>, timed_out: bool) -> CrashCategory {
    if timed_out {
        return CrashCategory::Timeout;
    }
    let lowered = stderr.to_ascii_lowercase();
    if lowered.contains("stack overflow")
        || lowered.contains("stack-overflow")
        || lowered.contains("stackoverflowerror")
        || lowered.contains("stack exhausted")
        || lowered.contains("maximum call stack size exceeded")
    {
        return CrashCategory::StackOverflow;
    }
    let memory_markers = [
        "addresssanitizer",
        "segmentation fault",
        "access violation",
        "0xc0000005",
        "sigsegv",
        "heap-buffer-overflow",
        "stack-buffer-overflow",
        "global-buffer-overflow",
        "use-after-free",
        "double-free",
        "double free",
        "null pointer",
        "invalid read",
        "invalid write",
        "bus error",
        "sigbus",
    ];
    if memory_markers.iter().any(|marker| lowered.contains(marker)) {
        return CrashCategory::AccessViolation;
    }
    let abort_markers = [
        "abort",
        "assertion",
        "sigabrt",
        "assert failed",
        "stack smashing",
    ];
    if abort_markers.iter().any(|marker| lowered.contains(marker)) {
        return CrashCategory::Abort;
    }
    CrashTriage::classify_exit_code(exit_code).unwrap_or(CrashCategory::Unknown)
}

fn select_summary(
    stderr: &str,
    category: CrashCategory,
    exit_code: Option<i32>,
    timed_out: bool,
) -> String {
    if timed_out {
        return "timed out before completion".to_string();
    }
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let mut chosen: Option<&str> = None;
    if stderr.contains("Traceback (most recent call last)") {
        chosen = lines.last().copied();
    }
    if chosen.is_none() {
        let selectors: [&[&str]; 4] = [
            &["addresssanitizer"],
            &[
                "runtimeerror",
                "error:",
                "fatal",
                "panic",
                "exception",
                "segmentation fault",
                "access violation",
                "assertion",
                "stack overflow",
                "stack smashing",
                "abort",
            ],
            &["error", "failed", "failure"],
            &[],
        ];
        for markers in selectors {
            if markers.is_empty() {
                chosen = lines.first().copied();
                break;
            }
            if let Some(line) = lines.iter().find(|line| {
                let lowered = line.to_ascii_lowercase();
                markers.iter().any(|marker| lowered.contains(marker))
            }) {
                chosen = Some(line);
                break;
            }
        }
    }
    match chosen {
        Some(line) => normalize_summary(line),
        None => match category {
            CrashCategory::AccessViolation => "access violation".to_string(),
            CrashCategory::StackOverflow => "stack overflow".to_string(),
            CrashCategory::Abort => "aborted".to_string(),
            CrashCategory::Timeout => "timed out before completion".to_string(),
            CrashCategory::NonZeroExit => match exit_code {
                Some(code) => format!("non-zero exit code {code}"),
                None => "non-zero exit without diagnostic".to_string(),
            },
            CrashCategory::Unknown => "unknown crash".to_string(),
        },
    }
}

fn basename(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    normalized
        .rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or(&normalized)
        .to_string()
}

/// Find a `path:line[:column]` token inside a frame string.
fn parse_file_line(token: &str) -> Option<(String, u32)> {
    let cleaned = token.trim_matches(|ch: char| {
        matches!(ch, ',' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'')
    });
    if cleaned.is_empty() || cleaned.starts_with("0x") || cleaned.starts_with("0X") {
        return None;
    }
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() < 2 {
        return None;
    }
    let mut end = parts.len();
    let all_digits =
        |part: &&str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if end >= 2 && all_digits(&parts[end - 1]) && all_digits(&parts[end - 2]) {
        end -= 1;
    }
    let line_text = *parts.get(end - 1)?;
    if !all_digits(&line_text) {
        return None;
    }
    let line_number: u32 = line_text.parse().ok()?;
    let path = parts[..end - 1].join(":");
    if path.len() < 2 {
        return None;
    }
    Some((path, line_number))
}

fn normalize_frame_symbols(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let normalized: Vec<String> = collapsed
        .split(' ')
        .map(|token| {
            let trimmed = token.trim_end_matches([',', ';', ')']);
            let suffix = &token[trimmed.len()..];
            if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
                format!("0xADDR{suffix}")
            } else {
                token.to_string()
            }
        })
        .collect();
    truncate_chars(&normalized.join(" "), 300)
}

/// Parse an ASan / gdb style frame line (`#0 0x... in func file.c:27:5`).
fn parse_native_frame(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('#')?;
    let digits_end = rest
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits_end == 0 {
        return None;
    }
    let number = &rest[..digits_end];
    let mut remainder = rest[digits_end..].trim();
    if let Some(space) = remainder.find(char::is_whitespace) {
        let first = &remainder[..space];
        if first.starts_with("0x") || first.starts_with("0X") {
            remainder = remainder[space..].trim();
        }
    } else if remainder.starts_with("0x") || remainder.starts_with("0X") {
        remainder = "";
    }
    if let Some(stripped) = remainder.strip_prefix("in ") {
        remainder = stripped.trim();
    } else if let Some(stripped) = remainder.strip_prefix("at ") {
        remainder = stripped.trim();
    }

    let mut function_part = String::new();
    let mut location_part = remainder;
    if let Some(at_index) = remainder.rfind(" at ") {
        let tail = remainder[at_index + 4..].trim();
        if tail
            .split_whitespace()
            .any(|token| parse_file_line(token).is_some())
        {
            function_part = remainder[..at_index].trim().to_string();
            location_part = tail;
        }
    }
    let tokens: Vec<&str> = location_part.split_whitespace().collect();
    if let Some(position) = tokens
        .iter()
        .position(|token| parse_file_line(token).is_some())
    {
        let (path, line_number) = parse_file_line(tokens[position])?;
        let mut function = function_part;
        if function.is_empty() {
            function = tokens[..position].join(" ");
        }
        let function = function.trim();
        let function = if function.is_empty() {
            "<unknown>"
        } else {
            function
        };
        return Some(format!("{function} @ {}:{}", basename(&path), line_number));
    }
    let cleaned = normalize_frame_symbols(remainder);
    if cleaned.is_empty() {
        None
    } else {
        Some(format!("#{number} {cleaned}"))
    }
}

/// Parse a Python traceback frame line.
fn parse_python_frame(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("File \"")?;
    let quote_end = rest.find('"')?;
    let path = &rest[..quote_end];
    let after = &rest[quote_end + 1..];
    let marker = ", line ";
    let marker_index = after.find(marker)?;
    let after_line = &after[marker_index + marker.len()..];
    let digits: String = after_line
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    let line_number: u32 = digits.parse().ok()?;
    let function = after_line
        .find(" in ")
        .map(|index| after_line[index + 4..].trim())
        .filter(|name| !name.is_empty())
        .unwrap_or("<module>");
    Some(format!("{function} @ {}:{}", basename(path), line_number))
}

fn extract_frames(stderr: &str) -> Vec<String> {
    let traceback = stderr.contains("Traceback (most recent call last)");
    let mut native: Vec<String> = Vec::new();
    let mut python: Vec<String> = Vec::new();
    for line in stderr.lines() {
        if let Some(frame) = parse_python_frame(line) {
            python.push(frame);
        } else if let Some(frame) = parse_native_frame(line) {
            native.push(frame);
        }
    }
    let mut frames = if traceback {
        let mut ordered = python;
        ordered.reverse();
        ordered.extend(native);
        ordered
    } else {
        native.extend(python);
        native
    };
    let mut unique: Vec<String> = Vec::new();
    for frame in frames.drain(..) {
        if !unique.contains(&frame) {
            unique.push(frame);
        }
    }
    unique
}

fn normalize_summary(line: &str) -> String {
    let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut normalized: Vec<String> = Vec::with_capacity(collapsed.split(' ').count());
    for token in collapsed.split(' ') {
        let trimmed = token.trim_end_matches([',', ';', ')']);
        let suffix = &token[trimmed.len()..];
        if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
            normalized.push(format!("0xADDR{suffix}"));
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("==") {
            let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            if !digits.is_empty() && rest[digits.len()..].starts_with("==") {
                normalized.push(format!("==PID=={}{suffix}", &rest[digits.len() + 2..]));
                continue;
            }
        }
        normalized.push(token.to_string());
    }
    truncate_chars(&normalized.join(" "), 240)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASAN_A: &str = "==111==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011 at pc 0x000000401234 bp 0x7ffc1111 sp 0x7ffc2222
READ of size 9 at 0x602000000011 thread T0
    #0 0x401234 in copy_name /src/parser.c:27:5
    #1 0x401111 in main /src/main.c:12:3
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/parser.c:27 in copy_name
";

    const ASAN_B: &str = "==999==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000099 at pc 0x000000409999 bp 0x7ffc9999 sp 0x7ffc8888
READ of size 9 at 0x602000000099 thread T0
    #0 0x409999 in copy_name /src/parser.c:27:7
    #1 0x408888 in helper /src/other.c:4:1
    #2 0x401111 in main /src/main.c:12:3
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/parser.c:27 in copy_name
";

    #[test]
    fn asan_variants_with_different_addresses_are_the_same_fault() {
        let first = CrashTriage::classify_stderr(ASAN_A, Some(1), false);
        let second = CrashTriage::classify_stderr(ASAN_B, Some(1), false);
        assert_eq!(first.category, CrashCategory::AccessViolation);
        assert_eq!(first.frames[0], "copy_name @ parser.c:27");
        assert_eq!(second.frames[0], "copy_name @ parser.c:27");
        assert!(first.same_fault(&second));
        assert_eq!(first.hash, second.hash);
        assert!(first.summary.contains("0xADDR"));
        assert!(!first.summary.contains("0x602000000011"));
        assert!(!first.summary.contains("==111=="));
    }

    #[test]
    fn different_line_or_class_is_not_the_same_fault() {
        let original = CrashTriage::classify_stderr(ASAN_A, Some(1), false);
        let moved = ASAN_A.replace("parser.c:27:5", "parser.c:28:5");
        let relocated = CrashTriage::classify_stderr(&moved, Some(1), false);
        assert!(!original.same_fault(&relocated));
        assert_ne!(original.hash, relocated.hash);

        let timeout = CrashTriage::classify_stderr(ASAN_A, None, true);
        assert_eq!(timeout.category, CrashCategory::Timeout);
        assert!(!original.same_fault(&timeout));
    }

    #[test]
    fn classifies_stack_overflow_abort_timeout_nonzero_and_unknown() {
        let stack = CrashTriage::classify_stderr(
            "AddressSanitizer: stack-overflow on address 0x7ffe0000\n    #0 0x1 in recurse /src/a.c:3:1\n",
            Some(1),
            false,
        );
        assert_eq!(stack.category, CrashCategory::StackOverflow);
        assert_eq!(stack.frames[0], "recurse @ a.c:3");

        let abort = CrashTriage::classify_stderr(
            "Assertion failed: size < 8, file buffer.c, line 42\n",
            None,
            false,
        );
        assert_eq!(abort.category, CrashCategory::Abort);
        assert_eq!(
            CrashTriage::classify_exit_code(Some(134)),
            Some(CrashCategory::Abort)
        );
        assert_eq!(
            CrashTriage::classify_exit_code(Some(0xC000_0409_u32 as i32)),
            Some(CrashCategory::Abort)
        );

        let timeout = CrashTriage::classify_stderr("", None, true);
        assert_eq!(timeout.category, CrashCategory::Timeout);

        let nonzero = CrashTriage::classify_stderr("boom\n", Some(7), false);
        assert_eq!(nonzero.category, CrashCategory::NonZeroExit);

        let unknown = CrashTriage::classify_stderr("", Some(0), false);
        assert_eq!(unknown.category, CrashCategory::Unknown);
        assert_eq!(unknown.summary, "unknown crash");
    }

    #[test]
    fn windows_exit_codes_map_to_specific_classes() {
        assert_eq!(
            CrashTriage::classify_exit_code(Some(-1_073_741_819)),
            Some(CrashCategory::AccessViolation)
        );
        assert_eq!(
            CrashTriage::classify_exit_code(Some(0xC000_0005_u32 as i32)),
            Some(CrashCategory::AccessViolation)
        );
        assert_eq!(
            CrashTriage::classify_exit_code(Some(0xC000_00FD_u32 as i32)),
            Some(CrashCategory::StackOverflow)
        );
        assert_eq!(
            CrashTriage::classify_exit_code(Some(139)),
            Some(CrashCategory::AccessViolation)
        );
        assert_eq!(CrashTriage::classify_exit_code(Some(0)), None);
    }

    #[test]
    fn python_traceback_is_normalised_with_innermost_frame_first() {
        let stderr = "Traceback (most recent call last):\n  File \"C:\\\\tmp\\\\fixture.py\", line 9, in <module>\n    run()\n  File \"C:\\\\tmp\\\\fixture.py\", line 4, in run\n    raise RuntimeError(\"planted\")\nRuntimeError: planted crash\n";
        let signature = CrashTriage::classify_stderr(stderr, Some(1), false);
        assert_eq!(signature.category, CrashCategory::NonZeroExit);
        assert_eq!(signature.frames[0], "run @ fixture.py:4");
        assert_eq!(signature.frames[1], "<module> @ fixture.py:9");
        assert_eq!(signature.summary, "RuntimeError: planted crash");
        assert!(signature.hash.len() == 64);
    }

    #[test]
    fn dedupe_keeps_first_occurrence_and_collapses_asan_variants() {
        let a = CrashTriage::classify_stderr(ASAN_A, Some(1), false);
        let b = CrashTriage::classify_stderr(ASAN_B, Some(1), false);
        let other = CrashTriage::classify_stderr(
            "#0 0x1 in decode /src/decoder.c:99:1\nAddressSanitizer: SEGV\n",
            Some(1),
            false,
        );
        let deduped = CrashTriage::dedupe(&[a.clone(), b, other.clone(), a.clone()]);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0], a);
        assert_eq!(deduped[1], other);
    }
}
