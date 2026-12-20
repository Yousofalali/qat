//! Source patch synthesis, unified-diff application and honest before/after
//! verification.
//!
//! [`PatchSynthesizer::synthesize`] rewrites the unsafe call identified by a
//! [`TaintFinding`] into a bounded equivalent (`strcpy` → `snprintf`, and
//! siblings) and produces a real unified diff plus explicit preconditions.
//! [`PatchSynthesizer::verify_patch`] applies the diff, writes the original and
//! patched sources into a scratch directory, executes a caller-supplied build
//! and reproducer command for both sides with hard timeouts, and reports:
//!
//! * [`PatchStatus::Verified`] — the baseline reproduced a crash and the
//!   patched source built and exited cleanly under the same command;
//! * [`PatchStatus::Failed`] — the diff does not apply, the patched source
//!   failed to build, or it still crashes; and
//! * [`PatchStatus::Inconclusive`] — no reproducer was supplied, the baseline
//!   did not crash, or the baseline could not be built, so nothing was proven.
//!
//! A `Verified` verdict is therefore only ever emitted after commands actually
//! ran; without a [`VerifyPlan`] the result is always `Inconclusive`.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::ForgeError;
use crate::process::run_process;
use crate::taint::{locate_call, TaintFinding};
use crate::triage::{CrashEvidence, CrashSignature, CrashTriage};
use crate::util::{now_us, sha256_hex, truncate_chars};

/// Number of context lines included on each side of a hunk.
pub const DIFF_CONTEXT: usize = 3;

/// One line inside a unified-diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLine {
    /// Unchanged context line.
    Context(String),
    /// Line removed from the original.
    Removed(String),
    /// Line added to the patched source.
    Added(String),
}

/// One `@@` hunk. Start positions are one-based, except that an empty range
/// (`len == 0`) uses the line after which the insertion happens, matching the
/// unified-diff convention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    /// First old line of the hunk (or insertion point when `old_len == 0`).
    pub old_start: usize,
    /// Number of old lines covered.
    pub old_len: usize,
    /// First new line of the hunk (or insertion point when `new_len == 0`).
    pub new_start: usize,
    /// Number of new lines covered.
    pub new_len: usize,
    /// Hunk body lines in order.
    pub lines: Vec<DiffLine>,
}

/// A real unified diff between two texts, with exact line-based application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedDiff {
    /// Old file label.
    pub old_path: String,
    /// New file label.
    pub new_path: String,
    /// Hunks in ascending order.
    pub hunks: Vec<DiffHunk>,
    /// Whether the original text ended with a newline. Recorded by
    /// [`UnifiedDiff::from_sources`] so `apply` can reproduce the exact text
    /// even when the final-newline state changes; `None` after parsing means
    /// "inherit from the source being patched".
    #[serde(default)]
    pub old_final_newline: Option<bool>,
    /// Whether the patched text ends with a newline (see
    /// [`UnifiedDiff::old_final_newline`]).
    #[serde(default)]
    pub new_final_newline: Option<bool>,
}

impl UnifiedDiff {
    /// Compute a unified diff (three lines of context) between two texts.
    pub fn from_sources(
        old_path: impl Into<String>,
        new_path: impl Into<String>,
        original: &str,
        patched: &str,
    ) -> UnifiedDiff {
        let old_lines = split_source_lines(original);
        let new_lines = split_source_lines(patched);
        let ops = diff_ops(&old_lines, &new_lines);
        let hunks = build_hunks(&ops);
        UnifiedDiff {
            old_path: old_path.into(),
            new_path: new_path.into(),
            hunks,
            old_final_newline: Some(original.ends_with('\n')),
            new_final_newline: Some(patched.ends_with('\n')),
        }
    }

    /// True when the diff contains no hunks (both texts are identical).
    pub fn is_empty(&self) -> bool {
        self.hunks.is_empty()
    }

    /// Render the diff in standard `--- a/...` / `+++ b/...` / `@@` form.
    pub fn render(&self) -> String {
        if self.hunks.is_empty() {
            return String::new();
        }
        let mut rendered = String::new();
        rendered.push_str(&format!("--- a/{}\n", self.old_path));
        rendered.push_str(&format!("+++ b/{}\n", self.new_path));
        for hunk in &self.hunks {
            rendered.push_str(&format!(
                "@@ -{},{} +{},{} @@\n",
                hunk.old_start, hunk.old_len, hunk.new_start, hunk.new_len
            ));
            for line in &hunk.lines {
                match line {
                    DiffLine::Context(text) => {
                        rendered.push(' ');
                        rendered.push_str(text);
                        rendered.push('\n');
                    }
                    DiffLine::Removed(text) => {
                        rendered.push('-');
                        rendered.push_str(text);
                        rendered.push('\n');
                    }
                    DiffLine::Added(text) => {
                        rendered.push('+');
                        rendered.push_str(text);
                        rendered.push('\n');
                    }
                }
            }
        }
        rendered
    }

    /// Parse a unified diff produced by [`UnifiedDiff::render`] (or a
    /// compatible `@@ -a,b +c,d @@` diff).
    pub fn parse(text: &str) -> Result<UnifiedDiff, ForgeError> {
        let body = text.strip_suffix('\n').unwrap_or(text);
        let lines: Vec<&str> = body.split('\n').collect();
        let mut old_path = String::new();
        let mut new_path = String::new();
        let mut hunks: Vec<DiffHunk> = Vec::new();
        let mut index = 0usize;
        while index < lines.len() && lines[index].is_empty() {
            index += 1;
        }
        if index < lines.len() && lines[index].starts_with("--- ") {
            old_path = normalize_diff_path(&lines[index][4..]);
            index += 1;
        }
        if index < lines.len() && lines[index].starts_with("+++ ") {
            new_path = normalize_diff_path(&lines[index][4..]);
            index += 1;
        }
        while index < lines.len() {
            let header = lines[index];
            if header.is_empty() {
                index += 1;
                continue;
            }
            let Some((old_start, old_len, new_start, new_len)) = parse_hunk_header(header) else {
                return Err(ForgeError::InvalidDiff(format!(
                    "expected a @@ hunk header at diff line {}, found {header:?}",
                    index + 1
                )));
            };
            index += 1;
            let mut hunk_lines: Vec<DiffLine> = Vec::new();
            let mut old_count = 0usize;
            let mut new_count = 0usize;
            while index < lines.len() {
                let current = lines[index];
                if current.starts_with("@@ ") || current.starts_with("--- ") {
                    break;
                }
                if current.starts_with('\\') {
                    // "\ No newline at end of file" marker; newline shape is
                    // preserved from the original text by apply().
                    index += 1;
                    continue;
                }
                if let Some(rest) = current.strip_prefix(' ') {
                    hunk_lines.push(DiffLine::Context(rest.to_string()));
                    old_count += 1;
                    new_count += 1;
                } else if let Some(rest) = current.strip_prefix('+') {
                    hunk_lines.push(DiffLine::Added(rest.to_string()));
                    new_count += 1;
                } else if let Some(rest) = current.strip_prefix('-') {
                    hunk_lines.push(DiffLine::Removed(rest.to_string()));
                    old_count += 1;
                } else {
                    return Err(ForgeError::InvalidDiff(format!(
                        "unexpected hunk line at diff line {}: {current:?}",
                        index + 1
                    )));
                }
                index += 1;
            }
            if old_count != old_len || new_count != new_len {
                return Err(ForgeError::InvalidDiff(format!(
                    "hunk header at diff line {} declares -{old_len} +{new_len} but body has -{old_count} +{new_count}",
                    index
                )));
            }
            hunks.push(DiffHunk {
                old_start,
                old_len,
                new_start,
                new_len,
                lines: hunk_lines,
            });
        }
        Ok(UnifiedDiff {
            old_path,
            new_path,
            hunks,
            old_final_newline: None,
            new_final_newline: None,
        })
    }

    /// Apply this diff to `original`, returning the patched text. Context and
    /// removed lines are checked exactly; a mismatch is an error.
    pub fn apply(&self, original: &str) -> Result<String, ForgeError> {
        let old_lines = split_source_lines(original);
        let mut output: Vec<String> = Vec::new();
        let mut cursor = 0usize;
        for (hunk_index, hunk) in self.hunks.iter().enumerate() {
            let target = if hunk.old_len == 0 {
                hunk.old_start
            } else {
                hunk.old_start.checked_sub(1).ok_or_else(|| {
                    ForgeError::InvalidDiff(format!("hunk {} starts at line zero", hunk_index + 1))
                })?
            };
            if target < cursor || target > old_lines.len() {
                return Err(ForgeError::InvalidDiff(format!(
                    "hunk {} starts at old line {} outside the source (next expected line {})",
                    hunk_index + 1,
                    hunk.old_start,
                    cursor + 1
                )));
            }
            output.extend(
                old_lines[cursor..target]
                    .iter()
                    .map(|line| line.to_string()),
            );
            let mut old_index = target;
            let mut seen_old = 0usize;
            let mut seen_new = 0usize;
            for line in &hunk.lines {
                match line {
                    DiffLine::Context(text) => {
                        if old_index >= old_lines.len() || old_lines[old_index] != text {
                            return Err(ForgeError::InvalidDiff(format!(
                                "hunk {} context mismatch at old line {}",
                                hunk_index + 1,
                                old_index + 1
                            )));
                        }
                        output.push(text.clone());
                        old_index += 1;
                        seen_old += 1;
                        seen_new += 1;
                    }
                    DiffLine::Removed(text) => {
                        if old_index >= old_lines.len() || old_lines[old_index] != text {
                            return Err(ForgeError::InvalidDiff(format!(
                                "hunk {} removal mismatch at old line {}",
                                hunk_index + 1,
                                old_index + 1
                            )));
                        }
                        old_index += 1;
                        seen_old += 1;
                    }
                    DiffLine::Added(text) => {
                        output.push(text.clone());
                        seen_new += 1;
                    }
                }
            }
            if seen_old != hunk.old_len || seen_new != hunk.new_len {
                return Err(ForgeError::InvalidDiff(format!(
                    "hunk {} body covers -{seen_old} +{seen_new}, header declares -{} +{}",
                    hunk_index + 1,
                    hunk.old_len,
                    hunk.new_len
                )));
            }
            cursor = old_index;
        }
        output.extend(old_lines[cursor..].iter().map(|line| line.to_string()));
        let mut result = output.join("\n");
        let ends_with_newline = self
            .new_final_newline
            .unwrap_or_else(|| original.ends_with('\n'));
        if ends_with_newline && !output.is_empty() {
            result.push('\n');
        }
        Ok(result)
    }
}

impl std::fmt::Display for UnifiedDiff {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.render())
    }
}

fn split_source_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    body.split('\n').collect()
}

#[derive(Debug, Clone)]
enum EditOp {
    Equal(String),
    Delete(String),
    Insert(String),
}

fn diff_ops(old: &[&str], new: &[&str]) -> Vec<EditOp> {
    let mut prefix = 0usize;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < old.len() - prefix
        && suffix < new.len() - prefix
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let old_middle = &old[prefix..old.len() - suffix];
    let new_middle = &new[prefix..new.len() - suffix];
    let mut ops: Vec<EditOp> = Vec::new();
    for line in &old[..prefix] {
        ops.push(EditOp::Equal(line.to_string()));
    }
    ops.extend(diff_lcs(old_middle, new_middle));
    for line in &old[old.len() - suffix..] {
        ops.push(EditOp::Equal(line.to_string()));
    }
    ops
}

fn diff_lcs(old: &[&str], new: &[&str]) -> Vec<EditOp> {
    let old_len = old.len();
    let new_len = new.len();
    if old_len == 0 {
        return new
            .iter()
            .map(|line| EditOp::Insert(line.to_string()))
            .collect();
    }
    if new_len == 0 {
        return old
            .iter()
            .map(|line| EditOp::Delete(line.to_string()))
            .collect();
    }
    // Guard the quadratic table for very large inputs: fall back to a correct
    // (if non-minimal) delete-all/insert-all replacement of the middle.
    if old_len.saturating_mul(new_len) > 4_000_000 {
        let mut ops: Vec<EditOp> = old
            .iter()
            .map(|line| EditOp::Delete(line.to_string()))
            .collect();
        ops.extend(new.iter().map(|line| EditOp::Insert(line.to_string())));
        return ops;
    }
    let columns = new_len + 1;
    let mut table = vec![0u32; (old_len + 1) * columns];
    for i in (0..old_len).rev() {
        for j in (0..new_len).rev() {
            table[i * columns + j] = if old[i] == new[j] {
                table[(i + 1) * columns + j + 1] + 1
            } else {
                table[(i + 1) * columns + j].max(table[i * columns + j + 1])
            };
        }
    }
    let mut ops: Vec<EditOp> = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < old_len && j < new_len {
        if old[i] == new[j] {
            ops.push(EditOp::Equal(old[i].to_string()));
            i += 1;
            j += 1;
        } else if table[(i + 1) * columns + j] >= table[i * columns + j + 1] {
            ops.push(EditOp::Delete(old[i].to_string()));
            i += 1;
        } else {
            ops.push(EditOp::Insert(new[j].to_string()));
            j += 1;
        }
    }
    while i < old_len {
        ops.push(EditOp::Delete(old[i].to_string()));
        i += 1;
    }
    while j < new_len {
        ops.push(EditOp::Insert(new[j].to_string()));
        j += 1;
    }
    ops
}

fn build_hunks(ops: &[EditOp]) -> Vec<DiffHunk> {
    let change_positions: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, op)| !matches!(op, EditOp::Equal(_)))
        .map(|(index, _)| index)
        .collect();
    if change_positions.is_empty() {
        return Vec::new();
    }
    let mut old_before = vec![0usize; ops.len() + 1];
    let mut new_before = vec![0usize; ops.len() + 1];
    for (index, op) in ops.iter().enumerate() {
        let old_step = usize::from(matches!(op, EditOp::Equal(_) | EditOp::Delete(_)));
        let new_step = usize::from(matches!(op, EditOp::Equal(_) | EditOp::Insert(_)));
        old_before[index + 1] = old_before[index] + old_step;
        new_before[index + 1] = new_before[index] + new_step;
    }
    let mut hunks = Vec::new();
    let mut cursor = 0usize;
    while cursor < change_positions.len() {
        let first = change_positions[cursor];
        let mut last = first;
        let mut next = cursor + 1;
        while next < change_positions.len() && change_positions[next] <= last + 2 * DIFF_CONTEXT + 1
        {
            last = change_positions[next];
            next += 1;
        }
        let start = first.saturating_sub(DIFF_CONTEXT);
        let end = (last + DIFF_CONTEXT + 1).min(ops.len());
        let old_len = old_before[end] - old_before[start];
        let new_len = new_before[end] - new_before[start];
        let old_start = if old_len == 0 {
            old_before[start]
        } else {
            old_before[start] + 1
        };
        let new_start = if new_len == 0 {
            new_before[start]
        } else {
            new_before[start] + 1
        };
        let lines = ops[start..end]
            .iter()
            .map(|op| match op {
                EditOp::Equal(text) => DiffLine::Context(text.clone()),
                EditOp::Delete(text) => DiffLine::Removed(text.clone()),
                EditOp::Insert(text) => DiffLine::Added(text.clone()),
            })
            .collect();
        hunks.push(DiffHunk {
            old_start,
            old_len,
            new_start,
            new_len,
            lines,
        });
        cursor = next;
    }
    hunks
}

fn normalize_diff_path(raw: &str) -> String {
    let trimmed = raw.split('\t').next().unwrap_or(raw).trim();
    let trimmed = trimmed.trim_matches('"');
    trimmed
        .strip_prefix("a/")
        .or_else(|| trimmed.strip_prefix("b/"))
        .unwrap_or(trimmed)
        .to_string()
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let ranges = rest.split(" @@").next()?;
    let (old_range, new_range) = ranges.split_once(" +")?;
    let (old_start, old_len) = parse_range(old_range)?;
    let (new_start, new_len) = parse_range(new_range)?;
    Some((old_start, old_len, new_start, new_len))
}

fn parse_range(text: &str) -> Option<(usize, usize)> {
    match text.split_once(',') {
        Some((start, len)) => Some((start.parse().ok()?, len.parse().ok()?)),
        None => Some((text.parse().ok()?, 1)),
    }
}

/// A source patch proposal derived from a taint finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchProposal {
    /// File the patch targets.
    pub file: String,
    /// SHA-256 of the original source bytes.
    pub original_sha256: String,
    /// Original source text.
    pub original: String,
    /// Patched source text.
    pub patched: String,
    /// Real unified diff from `original` to `patched`.
    pub unified_diff: UnifiedDiff,
    /// Why the rewrite is expected to remove the unsafe flow.
    pub rationale: String,
    /// Honest confidence in `[0, 1]`; higher for semantics-preserving rewrites.
    pub confidence: f32,
    /// Conditions that must hold for the rewrite to be sound.
    pub preconditions: Vec<String>,
}

impl PatchProposal {
    /// The rendered unified-diff text.
    pub fn unified_diff_text(&self) -> String {
        self.unified_diff.render()
    }
}

/// A command template used by [`VerifyPlan`]. `{source}`, `{binary}` and
/// `{output}` are substitution markers filled with side-specific paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCommand {
    /// Executable to launch.
    pub program: String,
    /// Arguments, possibly containing substitution markers.
    pub args: Vec<String>,
    /// Environment overrides (for example a compiler PATH or vcvars block).
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

impl ToolCommand {
    /// Build a command without environment overrides.
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        ToolCommand {
            program: program.into(),
            args,
            env: Vec::new(),
        }
    }

    /// Attach environment overrides.
    pub fn with_env(mut self, env: Vec<(String, String)>) -> Self {
        self.env = env;
        self
    }
}

/// How to reproduce the defect before and after applying the patch.
///
/// Both commands run in the same scratch workspace for the original source
/// and for the patched source. `{source}` expands to that side's source file,
/// and `{binary}`/`{output}` expand to the side's binary path (built by
/// `build` when one is supplied). With no `run` command, verification is
/// always `Inconclusive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyPlan {
    /// Optional compile step producing `{binary}` from `{source}`.
    pub build: Option<ToolCommand>,
    /// Reproducer command; stdin is `input` and the timeout is `timeout_ms`.
    pub run: Option<ToolCommand>,
    /// Bytes written to the reproducer's stdin.
    pub input: Vec<u8>,
    /// Per-execution timeout in milliseconds.
    pub timeout_ms: u64,
}

impl Default for VerifyPlan {
    fn default() -> Self {
        VerifyPlan {
            build: None,
            run: None,
            input: Vec::new(),
            timeout_ms: 10_000,
        }
    }
}

impl VerifyPlan {
    /// Start a plan with no commands (add them with [`VerifyPlan::with_build`]
    /// and [`VerifyPlan::with_run`]).
    pub fn new(input: Vec<u8>, timeout_ms: u64) -> Self {
        VerifyPlan {
            build: None,
            run: None,
            input,
            timeout_ms,
        }
    }

    /// Attach a build command.
    pub fn with_build(mut self, build: ToolCommand) -> Self {
        self.build = Some(build);
        self
    }

    /// Attach a reproducer command.
    pub fn with_run(mut self, run: ToolCommand) -> Self {
        self.run = Some(run);
        self
    }
}

/// Outcome of one executed side (before or after).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    /// Exit code, or `None` when killed by a signal / timeout.
    pub exit_code: Option<i32>,
    /// Whether the run expired its timeout.
    pub timed_out: bool,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
    /// Signature when the run crashed, else `None`.
    pub signature: Option<CrashSignature>,
    /// Wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
}

impl RunOutcome {
    /// A run counts as a crash when it timed out or exited non-zero.
    pub fn crashed(&self) -> bool {
        self.timed_out || self.exit_code != Some(0)
    }
}

/// Honest three-state verdict of [`PatchSynthesizer::verify_patch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchStatus {
    /// The baseline reproduced a crash and the patched source exited cleanly
    /// under executed commands.
    Verified,
    /// The diff does not apply, the patched source failed to build, or it
    /// still crashes.
    Failed,
    /// The plan could not prove the patch (no reproducer, no baseline crash,
    /// baseline build failure).
    Inconclusive,
}

impl PatchStatus {
    /// Stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            PatchStatus::Verified => "verified",
            PatchStatus::Failed => "failed",
            PatchStatus::Inconclusive => "inconclusive",
        }
    }
}

/// Result of a before/after verification run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchVerification {
    /// Three-state verdict.
    pub status: PatchStatus,
    /// Baseline execution, when it ran.
    pub before: Option<RunOutcome>,
    /// Patched execution, when it ran.
    pub after: Option<RunOutcome>,
    /// Human-readable explanation of the verdict.
    pub detail: String,
    /// Executed checks and their observed results.
    pub checks: Vec<String>,
    /// UTC timestamp of the verification (Unix microseconds).
    pub verified_at_us: i64,
}

impl PatchVerification {
    /// True only for an executed positive verification.
    pub fn is_verified(&self) -> bool {
        self.status == PatchStatus::Verified
    }
}

/// Stateless source patch synthesizer.
#[derive(Debug, Clone, Copy, Default)]
pub struct PatchSynthesizer;

impl PatchSynthesizer {
    /// Rewrite the unsafe sink call referenced by `finding` in `source`.
    ///
    /// Only sinks with a sound, generic bounded rewrite are supported. Command
    /// execution sinks (`system`, `popen`, `execl`) intentionally return
    /// [`ForgeError::UnsupportedPatch`]: there is no sound mechanical rewrite
    /// for an arbitrary command string, and proposing one would be dishonest.
    pub fn synthesize(source: &str, finding: &TaintFinding) -> Result<PatchProposal, ForgeError> {
        let file = if finding.file.is_empty() {
            "source.c".to_string()
        } else {
            finding.file.clone()
        };
        if source.is_empty() {
            return Err(ForgeError::UnsupportedPatch(
                "source is empty; nothing to rewrite".to_string(),
            ));
        }
        if finding.line == 0 {
            return Err(ForgeError::UnsupportedPatch(
                "finding line must be one-based".to_string(),
            ));
        }
        let site = locate_call(source, finding.line, &finding.sink).ok_or_else(|| {
            ForgeError::UnsupportedPatch(format!(
                "no {}() call was found on {}:{}",
                finding.sink, file, finding.line
            ))
        })?;
        let argument = |index: usize| -> Result<String, ForgeError> {
            site.args
                .get(index)
                .map(|(start, end)| source[*start..*end].trim().to_string())
                .ok_or_else(|| {
                    ForgeError::UnsupportedPatch(format!(
                        "{}() at {}:{} has no argument {index}",
                        finding.sink, file, finding.line
                    ))
                })
        };

        let mut preconditions: Vec<String> = Vec::new();
        let replacement: String;
        let rationale: String;
        let confidence: f32;
        match finding.sink.as_str() {
            "strcpy" => {
                let destination = argument(0)?;
                let source_arg = argument(1)?;
                if destination.is_empty() || source_arg.is_empty() {
                    return Err(ForgeError::UnsupportedPatch(
                        "strcpy() arguments are empty".to_string(),
                    ));
                }
                replacement =
                    format!("snprintf({destination}, sizeof({destination}), \"%s\", {source_arg})");
                rationale = format!(
                    "CWE-120: replace the unbounded strcpy() into {destination} with snprintf() bounded by sizeof({destination}), preserving NUL termination."
                );
                confidence = 0.86;
                preconditions.push(format!(
                    "{destination} is a writable character array so sizeof({destination}) is its capacity"
                ));
                preconditions.push(format!("{source_arg} is NUL-terminated"));
                preconditions.push("<stdio.h> is included for snprintf()".to_string());
            }
            "strcat" => {
                let destination = argument(0)?;
                let source_arg = argument(1)?;
                replacement = format!(
                    "snprintf({destination} + strlen({destination}), sizeof({destination}) - strlen({destination}), \"%s\", {source_arg})"
                );
                rationale = format!(
                    "CWE-120: append into the remaining capacity of {destination} instead of calling unbounded strcat()."
                );
                confidence = 0.78;
                preconditions.push(format!(
                    "{destination} is a writable, NUL-terminated character array and strlen({destination}) < sizeof({destination})"
                ));
                preconditions.push(format!("{source_arg} is NUL-terminated"));
                preconditions.push(
                    "<stdio.h> and <string.h> are included for snprintf() and strlen()".to_string(),
                );
            }
            "sprintf" | "vsprintf" => {
                let destination = argument(0)?;
                let format = argument(1)?;
                let function = if finding.sink == "sprintf" {
                    "snprintf"
                } else {
                    "vsnprintf"
                };
                let mut call = format!("{function}({destination}, sizeof({destination}), {format}");
                for index in 2..site.args.len() {
                    call.push_str(", ");
                    call.push_str(&argument(index)?);
                }
                call.push(')');
                replacement = call;
                rationale = format!(
                    "CWE-134/CWE-120: add the destination capacity to the variadic format call so {destination} cannot overflow."
                );
                confidence = 0.85;
                preconditions.push(format!(
                    "{destination} is a writable character array so sizeof({destination}) is its capacity"
                ));
                preconditions.push(format!(
                    "the format string {format} and arguments remain unchanged"
                ));
                preconditions.push("<stdio.h> is included for the bounded variant".to_string());
            }
            "memcpy" => {
                let destination = argument(0)?;
                let source_arg = argument(1)?;
                let length = argument(2)?;
                replacement = format!(
                    "memcpy({destination}, {source_arg}, (({length}) < sizeof({destination}) ? ({length}) : sizeof({destination})))"
                );
                rationale = format!(
                    "CWE-120: clamp the memcpy() length to sizeof({destination}) so the destination cannot overflow; copies larger than the capacity are truncated."
                );
                confidence = 0.55;
                preconditions.push(format!(
                    "{destination} is a writable character array so sizeof({destination}) is its capacity"
                ));
                preconditions.push(format!(
                    "truncating a copy longer than sizeof({destination}) is acceptable to the caller"
                ));
                preconditions.push(format!(
                    "the length expression {length} and the source expression are free of side effects"
                ));
            }
            other => {
                return Err(ForgeError::UnsupportedPatch(format!(
                    "no sound generic rewrite is defined for the {other}() sink at {file}:{}; a command-execution sink needs an application-specific allowlist or argument validation",
                    finding.line
                )));
            }
        }

        let mut patched = String::with_capacity(source.len() + replacement.len());
        patched.push_str(&source[..site.call_start]);
        patched.push_str(&replacement);
        patched.push_str(&source[site.call_end..]);
        if patched == source {
            return Err(ForgeError::UnsupportedPatch(
                "the synthesized replacement is identical to the original source".to_string(),
            ));
        }
        let unified_diff = UnifiedDiff::from_sources(file.clone(), file.clone(), source, &patched);
        let applied = unified_diff.apply(source)?;
        if applied != patched {
            return Err(ForgeError::InvalidDiff(
                "synthesized unified diff does not round-trip to the patched source".to_string(),
            ));
        }
        Ok(PatchProposal {
            file,
            original_sha256: sha256_hex(source.as_bytes()),
            original: source.to_string(),
            patched,
            unified_diff,
            rationale,
            confidence,
            preconditions,
        })
    }

    /// Execute the before/after verification described by `plan`.
    ///
    /// Nothing is claimed without an executed command: absent a `run` command
    /// (or with a baseline that does not crash) the verdict is
    /// [`PatchStatus::Inconclusive`].
    pub fn verify_patch(
        proposal: &PatchProposal,
        plan: &VerifyPlan,
    ) -> Result<PatchVerification, ForgeError> {
        let verified_at_us = now_us();
        let mut checks: Vec<String> = Vec::new();
        let failed = |detail: String, checks: Vec<String>| PatchVerification {
            status: PatchStatus::Failed,
            before: None,
            after: None,
            detail,
            checks,
            verified_at_us,
        };
        let inconclusive = |detail: String, checks: Vec<String>| PatchVerification {
            status: PatchStatus::Inconclusive,
            before: None,
            after: None,
            detail,
            checks,
            verified_at_us,
        };

        if sha256_hex(proposal.original.as_bytes()) != proposal.original_sha256 {
            return Ok(failed(
                "original_sha256 does not match proposal.original".to_string(),
                checks,
            ));
        }
        let applied = match proposal.unified_diff.apply(&proposal.original) {
            Ok(text) => text,
            Err(error) => {
                return Ok(failed(
                    format!("unified diff does not apply to the original source: {error}"),
                    checks,
                ));
            }
        };
        if applied != proposal.patched {
            return Ok(failed(
                "applying the unified diff does not reproduce proposal.patched".to_string(),
                checks,
            ));
        }
        checks.push("diff_applies=true".to_string());
        if proposal.original == proposal.patched {
            return Ok(failed(
                "proposal is a no-op: original and patched sources are identical".to_string(),
                checks,
            ));
        }
        let Some(run_command) = plan.run.as_ref() else {
            return Ok(inconclusive(
                "no reproducer command was supplied; nothing was executed".to_string(),
                checks,
            ));
        };
        if plan.build.is_none() && command_uses_marker(run_command, "{binary}") {
            return Ok(inconclusive(
                "the run command references {binary} but the plan has no build command".to_string(),
                checks,
            ));
        }

        let workspace = tempfile::tempdir()?;
        let file_name = Path::new(&proposal.file)
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("source.c");
        let before_dir = workspace.path().join("before");
        let after_dir = workspace.path().join("after");
        std::fs::create_dir_all(&before_dir)?;
        std::fs::create_dir_all(&after_dir)?;
        let before_source = before_dir.join(file_name);
        let after_source = after_dir.join(file_name);
        std::fs::write(&before_source, &proposal.original)?;
        std::fs::write(&after_source, &applied)?;
        let binary_name = if cfg!(windows) {
            "qat_patch_binary.exe"
        } else {
            "qat_patch_binary"
        };
        let before_binary = before_dir.join(binary_name);
        let after_binary = after_dir.join(binary_name);

        let before_side = run_side(
            &before_source,
            &before_binary,
            plan,
            workspace.path(),
            run_command,
        )?;
        if let Some(build_ok) = before_side.build_ok {
            checks.push(format!("before_build={build_ok}"));
        }
        if before_side.build_ok == Some(false) {
            let mut verification = inconclusive(
                format!(
                    "baseline source failed to build, so the defect could not be reproduced: {}",
                    before_side.build_detail
                ),
                checks,
            );
            verification.before = before_side.outcome;
            return Ok(verification);
        }
        let after_side = run_side(
            &after_source,
            &after_binary,
            plan,
            workspace.path(),
            run_command,
        )?;
        if let Some(build_ok) = after_side.build_ok {
            checks.push(format!("after_build={build_ok}"));
        }
        if after_side.build_ok == Some(false) {
            let mut verification = failed(
                format!(
                    "patched source failed to build: {}",
                    after_side.build_detail
                ),
                checks,
            );
            verification.before = before_side.outcome;
            verification.after = after_side.outcome;
            return Ok(verification);
        }
        let (Some(before_outcome), Some(after_outcome)) = (before_side.outcome, after_side.outcome)
        else {
            return Ok(inconclusive(
                "the reproducer did not run for both sides".to_string(),
                checks,
            ));
        };
        let before_crashed = before_outcome.crashed();
        let after_crashed = after_outcome.crashed();
        checks.push(format!("before_crashed={before_crashed}"));
        checks.push(format!("after_crashed={after_crashed}"));

        let status = if !before_crashed {
            PatchStatus::Inconclusive
        } else if after_crashed {
            PatchStatus::Failed
        } else {
            PatchStatus::Verified
        };
        let detail = match status {
            PatchStatus::Verified => format!(
                "baseline crashed with exit {:?}; patched source exited 0 under the same reproducer (input {} bytes)",
                before_outcome.exit_code,
                plan.input.len()
            ),
            PatchStatus::Failed => {
                let same = match (&before_outcome.signature, &after_outcome.signature) {
                    (Some(left), Some(right)) if left.same_fault(right) => {
                        "the same fault signature persists"
                    }
                    _ => "the patched program still crashes, with a different signature",
                };
                format!(
                    "baseline crashed with exit {:?}; patched source also crashed with exit {:?}: {same}",
                    before_outcome.exit_code, after_outcome.exit_code
                )
            }
            PatchStatus::Inconclusive => format!(
                "baseline did not reproduce a crash (exit {:?}); the patch was not proven",
                before_outcome.exit_code
            ),
        };
        Ok(PatchVerification {
            status,
            before: Some(before_outcome),
            after: Some(after_outcome),
            detail,
            checks,
            verified_at_us,
        })
    }
}

fn command_uses_marker(command: &ToolCommand, marker: &str) -> bool {
    command.program.contains(marker) || command.args.iter().any(|arg| arg.contains(marker))
}

fn expand_command(command: &ToolCommand, source: &Path, binary: &Path) -> ToolCommand {
    let source_text = source.to_string_lossy();
    let binary_text = binary.to_string_lossy();
    let expand = |text: &str| -> String {
        text.replace("{source}", &source_text)
            .replace("{binary}", &binary_text)
            .replace("{output}", &binary_text)
    };
    ToolCommand {
        program: expand(&command.program),
        args: command.args.iter().map(|arg| expand(arg)).collect(),
        env: command.env.clone(),
    }
}

struct SideExecution {
    build_ok: Option<bool>,
    build_detail: String,
    outcome: Option<RunOutcome>,
}

fn run_side(
    source: &Path,
    binary: &Path,
    plan: &VerifyPlan,
    workspace: &Path,
    run_command: &ToolCommand,
) -> Result<SideExecution, ForgeError> {
    let mut build_ok: Option<bool> = None;
    let mut build_detail = String::new();
    if let Some(build) = &plan.build {
        let expanded = expand_command(build, source, binary);
        let arguments: Vec<OsString> = expanded.args.iter().map(OsString::from).collect();
        let build_output = run_process(
            Path::new(&expanded.program),
            &arguments,
            Some(workspace),
            &expanded.env,
            None,
            Duration::from_secs(120),
        )?;
        let succeeded = build_output.exit_code == Some(0)
            && !build_output.timed_out
            && (!command_uses_marker(build, "{binary}") && !command_uses_marker(build, "{output}")
                || binary.is_file());
        build_ok = Some(succeeded);
        build_detail = format!(
            "exit {:?}; {}{}",
            build_output.exit_code,
            String::from_utf8_lossy(&build_output.stdout),
            String::from_utf8_lossy(&build_output.stderr)
        );
        build_detail = truncate_chars(&build_detail, 512);
        if !succeeded {
            return Ok(SideExecution {
                build_ok,
                build_detail,
                outcome: None,
            });
        }
    }

    let expanded = expand_command(run_command, source, binary);
    let arguments: Vec<OsString> = expanded.args.iter().map(OsString::from).collect();
    let timeout = Duration::from_millis(plan.timeout_ms.max(1));
    let output = run_process(
        Path::new(&expanded.program),
        &arguments,
        Some(workspace),
        &expanded.env,
        Some(&plan.input),
        timeout,
    )?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let crashed = output.crashed();
    let signature = if crashed {
        Some(CrashTriage::classify(&CrashEvidence {
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            stdout: stdout.clone(),
            stderr: stderr.clone(),
            input_sha256: None,
        }))
    } else {
        None
    };
    Ok(SideExecution {
        build_ok,
        build_detail,
        outcome: Some(RunOutcome {
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            stdout,
            stderr,
            signature,
            elapsed_ms: output.elapsed_ms,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::taint::TaintAuditor;

    #[test]
    fn unified_diff_round_trips_multi_line_edits() {
        let original = "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n";
        let patched = "alpha\nbeta-prime\ngamma\ndelta\nepsilon\nzeta\neta\ninserted\ntheta\n";
        let diff = UnifiedDiff::from_sources("old.c", "new.c", original, patched);
        assert!(!diff.is_empty());
        assert_eq!(diff.apply(original).expect("apply"), patched);
        let rendered = diff.render();
        assert!(rendered.starts_with("--- a/old.c\n+++ b/new.c\n"));
        assert!(rendered.contains("-beta\n"));
        assert!(rendered.contains("+beta-prime\n"));
        assert!(rendered.contains("+inserted\n"));
        let parsed = UnifiedDiff::parse(&rendered).expect("parse");
        assert_eq!(parsed.old_path, "old.c");
        assert_eq!(parsed.new_path, "new.c");
        assert_eq!(parsed.apply(original).expect("re-apply"), patched);
    }

    #[test]
    fn unified_diff_handles_insertions_deletions_and_identical_text() {
        let original = "one\ntwo\nthree\nfour\nfive\n";
        let patched = "one\nthree\nfour\nfive\nsix\n";
        let diff = UnifiedDiff::from_sources("a.txt", "a.txt", original, patched);
        assert_eq!(diff.apply(original).expect("apply"), patched);
        assert_eq!(
            UnifiedDiff::parse(&diff.render())
                .expect("parse")
                .apply(original)
                .expect("apply parsed"),
            patched
        );

        let identical = UnifiedDiff::from_sources("a.txt", "a.txt", original, original);
        assert!(identical.is_empty());
        assert_eq!(identical.render(), "");
        assert_eq!(identical.apply(original).expect("no-op apply"), original);

        let empty_to_text = UnifiedDiff::from_sources("e.txt", "e.txt", "", "hello\n");
        assert_eq!(empty_to_text.apply("").expect("from empty"), "hello\n");
    }

    #[test]
    fn unified_diff_rejects_tampered_context_or_source() {
        let original = "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n";
        let patched = "alpha\nbeta-prime\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n";
        let diff = UnifiedDiff::from_sources("old.c", "new.c", original, patched);
        let other = original.replace("delta", "DELTA");
        assert!(matches!(
            diff.apply(&other),
            Err(ForgeError::InvalidDiff(_))
        ));
        let mut corrupted = diff.clone();
        for hunk in &mut corrupted.hunks {
            for line in &mut hunk.lines {
                if let DiffLine::Context(text) = line {
                    if text == "gamma" {
                        *text = "GAMMA".to_string();
                    }
                }
            }
        }
        assert!(matches!(
            corrupted.apply(original),
            Err(ForgeError::InvalidDiff(_))
        ));
        assert!(matches!(
            UnifiedDiff::parse("not a diff\n"),
            Err(ForgeError::InvalidDiff(_))
        ));
    }

    fn finding_at(source: &str, line: usize) -> TaintFinding {
        let report = TaintAuditor::audit_source(source, "target.c");
        report
            .findings
            .into_iter()
            .find(|finding| finding.line == line)
            .expect("expected a finding on the requested line")
    }

    #[test]
    fn strcpy_finding_becomes_a_bounded_snprintf_diff() {
        let source =
            "void copy(int argc, char **argv) {\n    char buf[64];\n    strcpy(buf, argv[1]);\n}\n";
        let finding = finding_at(source, 3);
        let proposal = PatchSynthesizer::synthesize(source, &finding).expect("synthesize");
        assert!(proposal
            .patched
            .contains("snprintf(buf, sizeof(buf), \"%s\", argv[1])"));
        assert_eq!(proposal.original_sha256, sha256_hex(source.as_bytes()));
        assert_eq!(
            proposal.unified_diff.apply(source).expect("apply"),
            proposal.patched
        );
        assert_eq!(proposal.unified_diff_text(), proposal.unified_diff.render());
        assert!(proposal.confidence > 0.6);
        assert!(!proposal.preconditions.is_empty());
        assert!(proposal.rationale.contains("CWE-120"));
        assert!(proposal.patched.contains("char buf[64];"));
        assert!(proposal
            .patched
            .contains("void copy(int argc, char **argv) {"));
    }

    #[test]
    fn strcat_sprintf_and_memcpy_get_distinct_bounded_rewrites() {
        let cat_source = "void append(char *argv[]) {\n    char buf[32] = \"x\";\n    strcat(buf, argv[1]);\n}\n";
        let cat = PatchSynthesizer::synthesize(cat_source, &finding_at(cat_source, 3))
            .expect("strcat patch");
        assert!(cat
            .patched
            .contains("snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), \"%s\", argv[1])"));
        assert_eq!(
            cat.unified_diff.apply(cat_source).expect("apply"),
            cat.patched
        );

        let fmt_source =
            "void show(char *argv[]) {\n    char buf[48];\n    sprintf(buf, \"%s\", argv[1]);\n}\n";
        let fmt = PatchSynthesizer::synthesize(fmt_source, &finding_at(fmt_source, 3))
            .expect("sprintf patch");
        assert!(fmt
            .patched
            .contains("snprintf(buf, sizeof(buf), \"%s\", argv[1])"));
        assert_eq!(
            fmt.unified_diff.apply(fmt_source).expect("apply"),
            fmt.patched
        );

        let mem_source =
            "void raw(char *argv[]) {\n    char buf[16];\n    memcpy(buf, argv[1], 256);\n}\n";
        let mem = PatchSynthesizer::synthesize(mem_source, &finding_at(mem_source, 3))
            .expect("memcpy patch");
        assert!(mem
            .patched
            .contains("memcpy(buf, argv[1], ((256) < sizeof(buf) ? (256) : sizeof(buf)))"));
        assert!(mem.confidence < fmt.confidence);
        assert_eq!(
            mem.unified_diff.apply(mem_source).expect("apply"),
            mem.patched
        );
    }

    #[test]
    fn command_execution_sinks_are_not_mechanically_rewritten() {
        let source = "void run(char *argv[]) {\n    system(argv[1]);\n}\n";
        let finding = finding_at(source, 2);
        let error = PatchSynthesizer::synthesize(source, &finding).expect_err("must refuse");
        assert!(matches!(error, ForgeError::UnsupportedPatch(_)));
        assert!(error.to_string().contains("system"));
    }

    #[test]
    fn verification_without_an_executed_plan_is_inconclusive() {
        let source =
            "void copy(int argc, char **argv) {\n    char buf[64];\n    strcpy(buf, argv[1]);\n}\n";
        let proposal =
            PatchSynthesizer::synthesize(source, &finding_at(source, 3)).expect("synthesize");
        let verification =
            PatchSynthesizer::verify_patch(&proposal, &VerifyPlan::default()).expect("verify");
        assert_eq!(verification.status, PatchStatus::Inconclusive);
        assert!(!verification.is_verified());
        assert!(verification.before.is_none());
        assert!(verification.after.is_none());
        assert!(verification.detail.contains("nothing was executed"));
    }

    #[test]
    fn tampered_diff_is_failed_without_running() {
        let source =
            "void copy(int argc, char **argv) {\n    char buf[64];\n    strcpy(buf, argv[1]);\n}\n";
        let mut proposal =
            PatchSynthesizer::synthesize(source, &finding_at(source, 3)).expect("synthesize");
        proposal.patched = proposal.patched.replace("snprintf", "snprintf /*changed*/");
        let plan = VerifyPlan::new(b"x".to_vec(), 500).with_run(ToolCommand::new(
            "python",
            vec!["-c".to_string(), "raise SystemExit(1)".to_string()],
        ));
        let verification = PatchSynthesizer::verify_patch(&proposal, &plan).expect("verify");
        assert_eq!(verification.status, PatchStatus::Failed);
        assert!(verification.detail.contains("does not reproduce"));
    }
}
