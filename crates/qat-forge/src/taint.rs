//! Intraprocedural taint auditor for C-like source.
//!
//! The auditor is a deterministic, dependency-free source analysis written
//! for the forge pipeline: it tokenises a translation unit, isolates function
//! bodies, and tracks attacker-controlled data from explicit sources through
//! assignments into dangerous sinks, while honouring two classes of
//! sanitiser:
//!
//! * **ctype whitelists** — a guarded character variable constrained by
//!   `isdigit` / `isalpha` / `isalnum` / `isxdigit` (and the other `ctype.h`
//!   predicates) is treated as sanitised inside the guarded region, and so is
//!   a copy of that variable; and
//! * **explicit length bounds** — enclosing `if` guards (or early-exit
//!   guards) of the form `strlen(src) < sizeof(dst)`, `n <= sizeof(dst)`,
//!   `n < sizeof(dst)` prove that a copy into a known local array capacity
//!   cannot overflow, and make the sink non-findings.
//!
//! It is deliberately *intraprocedural and heuristic*: no preprocessor
//! expansion, no interprocedural summaries, no alias analysis beyond simple
//! variable-to-variable propagation. [`TaintCoverage::complete`] is therefore
//! always `false`; a clean report is not a proof of safety.
//!
//! The analysis is clean-room: the design follows the evidence discipline
//! recorded in the QAT triage notes (sources, propagation, sanitiser barriers
//! and line-accurate sinks) and contains no third-party source.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ForgeError;
use crate::util::{read_limited, sha256_hex};

/// Largest source file the auditor will read from disk.
pub const MAX_SOURCE_BYTES: u64 = 8 * 1024 * 1024;

/// Severity assigned to a confirmed taint flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Low-impact finding.
    Low,
    /// Medium-impact finding.
    Medium,
    /// High-impact memory-safety finding.
    High,
    /// Critical command-execution finding.
    Critical,
}

impl Severity {
    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// One taint flow from a source expression into a sink call.
///
/// `line` is the one-based line of the sink callee token, `source` names the
/// source family (`argv`, `getenv`, `fgets`, ...), `sink` names the callee,
/// and `variable` is the variable that carries the taint at the sink (or the
/// source call name when the sink argument is a direct `getenv(...)` call).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintFinding {
    /// Source file (or the synthetic name supplied to the auditor).
    pub file: String,
    /// One-based line number of the sink call.
    pub line: usize,
    /// Source family that introduced the taint.
    pub source: String,
    /// Sink callee name.
    pub sink: String,
    /// Variable carrying the taint at the sink.
    pub variable: String,
    /// Human-readable propagation chain and location evidence.
    pub evidence: String,
    /// Severity derived from the sink class.
    pub severity: Severity,
}

/// Honest description of what the audit did and did not cover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintCoverage {
    /// Analysis scope: always `"intraprocedural"` for this auditor.
    pub scope: String,
    /// Number of function bodies located and audited.
    pub functions_analyzed: usize,
    /// Number of source lines scanned.
    pub lines_scanned: usize,
    /// False unless a future interprocedural analysis proves exhaustiveness.
    pub complete: bool,
    /// Explicit limitations of this run.
    pub notes: Vec<String>,
}

/// Result of auditing one source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintReport {
    /// File name recorded in findings.
    pub file: String,
    /// Lowercase SHA-256 of the exact source bytes.
    pub sha256: String,
    /// Deterministically ordered findings.
    pub findings: Vec<TaintFinding>,
    /// Coverage and limitation notes.
    pub coverage: TaintCoverage,
}

/// Stateless entry point for the C-like taint auditor.
#[derive(Debug, Clone, Copy, Default)]
pub struct TaintAuditor;

impl TaintAuditor {
    /// Audit `source` and attribute findings to `filename`.
    ///
    /// The analysis is deterministic: identical input always yields an
    /// identical report, including ordering and hashes.
    pub fn audit_source(source: &str, filename: &str) -> TaintReport {
        let tokens = lex(source);
        let regions = find_function_regions(&tokens);
        let mut findings: Vec<TaintFinding> = Vec::new();
        let mut functions_analyzed = 0usize;
        let mut notes = vec![
            "intraprocedural: taint is tracked within one function body at a time".to_string(),
            "no preprocessor expansion; function-like macros are analysed as calls".to_string(),
            "pointer aliasing, struct fields and arrays are approximated by base identifier"
                .to_string(),
            "ctype whitelists apply to simple character variables and copies of them".to_string(),
            "length barriers come from enclosing if-guards and early-exit if-guards".to_string(),
        ];

        if regions.is_empty() {
            let sizes = collect_array_sizes(&tokens);
            let mut walker = Walker {
                file: filename,
                sizes: &sizes,
                findings: Vec::new(),
            };
            let mut state = State::default();
            walker.walk(&tokens, &mut state, &Guard::default());
            findings = walker.findings;
            notes.push(
                "no function definition was located; the whole translation unit was audited as one region"
                    .to_string(),
            );
        } else {
            for region in &regions {
                let body = &tokens[region.body_start..region.body_end];
                let sizes = collect_array_sizes(body);
                let mut walker = Walker {
                    file: filename,
                    sizes: &sizes,
                    findings: Vec::new(),
                };
                let mut state = State::default();
                walker.walk(body, &mut state, &Guard::default());
                findings.extend(walker.findings);
                functions_analyzed += 1;
            }
        }

        findings.sort_by(|left, right| {
            (left.line, left.sink.as_str(), left.variable.as_str()).cmp(&(
                right.line,
                right.sink.as_str(),
                right.variable.as_str(),
            ))
        });
        findings.dedup_by(|left, right| {
            left.line == right.line && left.sink == right.sink && left.variable == right.variable
        });

        TaintReport {
            file: filename.to_string(),
            sha256: sha256_hex(source.as_bytes()),
            findings,
            coverage: TaintCoverage {
                scope: "intraprocedural".to_string(),
                functions_analyzed,
                lines_scanned: source.lines().count().max(1),
                complete: false,
                notes,
            },
        }
    }

    /// Read `path` (bounded by [`MAX_SOURCE_BYTES`]) and audit it.
    pub fn audit_path(path: impl AsRef<Path>) -> Result<TaintReport, ForgeError> {
        let path = path.as_ref();
        let bytes = read_limited(path, MAX_SOURCE_BYTES)?;
        let source = String::from_utf8(bytes).map_err(|error| {
            ForgeError::InvalidInput(format!(
                "{} is not valid UTF-8 source: {error}",
                path.display()
            ))
        })?;
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("source.c");
        Ok(Self::audit_source(&source, filename))
    }
}

/// Byte span of one function call located by [`locate_call`].
pub(crate) struct CallSite {
    pub(crate) call_start: usize,
    pub(crate) call_end: usize,
    pub(crate) args: Vec<(usize, usize)>,
}

/// Locate the first call to `sink` whose callee token sits on `line` and
/// return its byte span plus top-level argument spans. Used by the patch
/// synthesizer so replacements preserve the exact surrounding source text.
pub(crate) fn locate_call(source: &str, line: usize, sink: &str) -> Option<CallSite> {
    let tokens = lex(source);
    for index in 0..tokens.len() {
        let token = &tokens[index];
        if token.kind != TokKind::Ident || token.line != line || token.text != sink {
            continue;
        }
        if !tokens
            .get(index + 1)
            .map(|next| next.text == "(")
            .unwrap_or(false)
        {
            continue;
        }
        let close = matching_close(&tokens, index + 1)?;
        let mut args = Vec::new();
        for part in split_top_level(&tokens[index + 2..close], ",") {
            match (part.first(), part.last()) {
                (Some(first), Some(last)) => args.push((first.start, last.end)),
                _ => args.push((token.end, token.end)),
            }
        }
        return Some(CallSite {
            call_start: token.start,
            call_end: tokens[close].end,
            args,
        });
    }
    None
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokKind {
    Ident,
    Number,
    Str,
    Char,
    Punct,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    text: String,
    line: usize,
    start: usize,
    end: usize,
}

const PUNCTUATORS_3: [&str; 4] = ["<<=", ">>=", "...", "->*"];
const PUNCTUATORS_2: [&str; 21] = [
    "==", "!=", "<=", ">=", "&&", "||", "->", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=",
    "^=", "<<", ">>", "::", "##",
];

fn is_ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

fn is_ident_continue(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric()
}

fn lex(source: &str) -> Vec<Token> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    let mut line = 1usize;
    let mut at_line_start = true;

    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\n' {
            line += 1;
            index += 1;
            at_line_start = true;
            continue;
        }
        if byte == b' ' || byte == b'\t' || byte == b'\r' || byte == 0x0c || byte == 0x0b {
            index += 1;
            continue;
        }
        // Line comment.
        if byte == b'/' && bytes.get(index + 1) == Some(&b'/') {
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        // Block comment.
        if byte == b'/' && bytes.get(index + 1) == Some(&b'*') {
            index += 2;
            while index < bytes.len() {
                if bytes[index] == b'\n' {
                    line += 1;
                }
                if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                    index += 2;
                    break;
                }
                index += 1;
            }
            at_line_start = false;
            continue;
        }
        // Preprocessor directive: skip the whole logical line.
        if byte == b'#' && at_line_start {
            while index < bytes.len() {
                if bytes[index] == b'\\' && bytes.get(index + 1) == Some(&b'\n') {
                    line += 1;
                    index += 2;
                    continue;
                }
                if bytes[index] == b'\\'
                    && bytes.get(index + 1) == Some(&b'\r')
                    && bytes.get(index + 2) == Some(&b'\n')
                {
                    line += 1;
                    index += 3;
                    continue;
                }
                if bytes[index] == b'\n' {
                    line += 1;
                    index += 1;
                    break;
                }
                index += 1;
            }
            at_line_start = true;
            continue;
        }

        at_line_start = false;
        let start = index;
        let start_line = line;

        if is_ident_start(byte) {
            index += 1;
            while index < bytes.len() && is_ident_continue(bytes[index]) {
                index += 1;
            }
            tokens.push(Token {
                kind: TokKind::Ident,
                text: source[start..index].to_string(),
                line: start_line,
                start,
                end: index,
            });
            continue;
        }

        if byte.is_ascii_digit() {
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric()
                    || bytes[index] == b'.'
                    || bytes[index] == b'_')
            {
                index += 1;
            }
            tokens.push(Token {
                kind: TokKind::Number,
                text: source[start..index].to_string(),
                line: start_line,
                start,
                end: index,
            });
            continue;
        }

        if byte == b'"' || byte == b'\'' {
            let quote = byte;
            index += 1;
            while index < bytes.len() {
                let current = bytes[index];
                if current == b'\\' {
                    index += 2;
                    if index > bytes.len() {
                        index = bytes.len();
                    }
                    continue;
                }
                if current == b'\n' {
                    line += 1;
                    index += 1;
                    continue;
                }
                index += 1;
                if current == quote {
                    break;
                }
            }
            tokens.push(Token {
                kind: if quote == b'"' {
                    TokKind::Str
                } else {
                    TokKind::Char
                },
                text: source[start..index].to_string(),
                line: start_line,
                start,
                end: index,
            });
            continue;
        }

        // Punctuators, longest match first.
        let remaining = &source[index..];
        let mut matched = 0usize;
        for candidate in PUNCTUATORS_3.iter().chain(PUNCTUATORS_2.iter()) {
            if remaining.starts_with(candidate) {
                matched = candidate.len();
                break;
            }
        }
        if matched == 0 {
            matched = source[index..]
                .chars()
                .next()
                .map(|ch| ch.len_utf8())
                .unwrap_or(1);
        }
        index += matched;
        tokens.push(Token {
            kind: TokKind::Punct,
            text: source[start..index].to_string(),
            line: start_line,
            start,
            end: index,
        });
    }

    tokens
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

fn matching_close(tokens: &[Token], open: usize) -> Option<usize> {
    let opener = tokens.get(open)?.text.as_str();
    let closer = match opener {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        _ => return None,
    };
    let mut depth = 0i32;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        if token.text == opener {
            depth += 1;
        } else if token.text == closer {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn strip_outer_parens(mut tokens: &[Token]) -> &[Token] {
    loop {
        if tokens.len() >= 2 && tokens[0].text == "(" {
            if let Some(close) = matching_close(tokens, 0) {
                if close == tokens.len() - 1 {
                    tokens = &tokens[1..tokens.len() - 1];
                    continue;
                }
            }
        }
        break;
    }
    tokens
}

fn split_top_level<'a>(tokens: &'a [Token], separator: &str) -> Vec<&'a [Token]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for (index, token) in tokens.iter().enumerate() {
        match token.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        if depth == 0 && token.text == separator {
            parts.push(&tokens[start..index]);
            start = index + 1;
        }
    }
    parts.push(&tokens[start..]);
    parts
}

fn has_top_level(tokens: &[Token], separator: &str) -> bool {
    let mut depth = 0i32;
    for token in tokens {
        match token.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        if depth == 0 && token.text == separator {
            return true;
        }
    }
    false
}

fn is_type_word(word: &str) -> bool {
    matches!(
        word,
        "char"
            | "unsigned"
            | "signed"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "void"
            | "size_t"
            | "ssize_t"
            | "uint8_t"
            | "int8_t"
            | "uint16_t"
            | "int16_t"
            | "uint32_t"
            | "int32_t"
            | "uint64_t"
            | "int64_t"
            | "wchar_t"
            | "bool"
            | "_Bool"
            | "const"
            | "volatile"
            | "restrict"
            | "struct"
            | "union"
            | "enum"
    )
}

fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "bool"
            | "_Bool"
            | "NULL"
            | "true"
            | "false"
    )
}

fn is_cast_type(tokens: &[Token]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    let mut has_type_word = false;
    for token in tokens {
        if token.kind == TokKind::Ident && is_type_word(&token.text) {
            has_type_word = true;
            continue;
        }
        if matches!(token.text.as_str(), "*" | "const" | "volatile" | "restrict") {
            continue;
        }
        return false;
    }
    has_type_word
}

fn strip_leading_cast(tokens: &[Token]) -> &[Token] {
    if tokens.len() < 3 || tokens[0].text != "(" {
        return tokens;
    }
    let Some(close) = matching_close(tokens, 0) else {
        return tokens;
    };
    if close + 1 >= tokens.len() {
        return tokens;
    }
    if is_cast_type(&tokens[1..close]) {
        &tokens[close + 1..]
    } else {
        tokens
    }
}

fn strip_casts(mut tokens: &[Token]) -> &[Token] {
    tokens = strip_outer_parens(tokens);
    for _ in 0..8 {
        let stripped = strip_leading_cast(tokens);
        if stripped.len() == tokens.len() {
            break;
        }
        tokens = strip_outer_parens(stripped);
    }
    tokens
}

/// First meaningful identifier of an expression (skipping casts, `&`, `*`).
fn base_ident(expression: &[Token]) -> Option<String> {
    let mut tokens = strip_casts(expression);
    let mut index = 0usize;
    while index < tokens.len() && matches!(tokens[index].text.as_str(), "&" | "*" | "+" | "-" | "!")
    {
        index += 1;
    }
    tokens = &tokens[index..];
    let token = tokens.first()?;
    if token.kind == TokKind::Ident && !is_keyword(&token.text) {
        Some(token.text.clone())
    } else {
        None
    }
}

/// Identifier declared or assigned by the left-hand side of an assignment.
/// Handles declarations (`char *p = ...`, `size_t n = ...`, `struct box b =`)
/// as well as plain and dereferenced lvalues.
fn assignment_target(expression: &[Token]) -> Option<String> {
    let mut tokens = expression;
    loop {
        let token = tokens.first()?;
        if token.kind == TokKind::Ident && is_type_word(&token.text) {
            if matches!(token.text.as_str(), "struct" | "union" | "enum") {
                // Skip the tag that follows the keyword.
                tokens = tokens.get(2..)?;
            } else {
                tokens = &tokens[1..];
            }
            continue;
        }
        if matches!(token.text.as_str(), "*" | "&" | "(" | ")") {
            tokens = &tokens[1..];
            continue;
        }
        break;
    }
    let token = tokens.first()?;
    if token.kind == TokKind::Ident && !is_keyword(&token.text) {
        Some(token.text.clone())
    } else {
        None
    }
}

/// True when the left-hand side writes only part of a variable (an array
/// element, a struct field, a dereferenced pointer) instead of overwriting the
/// whole variable. Partial writes must not clear an existing taint on the
/// containing variable.
fn is_partial_lvalue(expression: &[Token]) -> bool {
    if expression
        .iter()
        .any(|token| matches!(token.text.as_str(), "[" | "." | "->"))
    {
        return true;
    }
    let has_type_word = expression
        .iter()
        .any(|token| token.kind == TokKind::Ident && is_type_word(&token.text));
    if has_type_word {
        return false;
    }
    matches!(
        expression.first().map(|token| token.text.as_str()),
        Some("*") | Some("(")
    )
}

fn parse_int_literal(text: &str) -> Option<u64> {
    let trimmed = text.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        trimmed.parse::<u64>().ok()
    } else {
        None
    }
}

fn eval_atom(tokens: &[Token], sizes: &HashMap<String, usize>) -> Option<u64> {
    if tokens.len() == 1 && tokens[0].kind == TokKind::Number {
        return parse_int_literal(&tokens[0].text);
    }
    if tokens.len() >= 4 && tokens[0].text == "sizeof" && tokens[1].text == "(" {
        let close = matching_close(tokens, 1)?;
        if close == tokens.len() - 1 {
            let key = base_ident(&tokens[2..close])?;
            return sizes.get(&key).map(|value| *value as u64);
        }
    }
    if tokens.len() == 2 && tokens[0].text == "sizeof" {
        let key = base_ident(&tokens[1..])?;
        return sizes.get(&key).map(|value| *value as u64);
    }
    // C-style numeric suffix on sizeof results is not valid; explicit casts
    // such as `(size_t)64` are handled by evaluating the trailing expression.
    let stripped = strip_outer_parens(tokens);
    if stripped.len() != tokens.len() {
        return eval_atom(stripped, sizes);
    }
    None
}

/// Evaluate a constant array-capacity expression: an integer literal,
/// `sizeof(name)` or a `+`/`-` combination thereof.
fn eval_limit(tokens: &[Token], sizes: &HashMap<String, usize>) -> Option<u64> {
    let tokens = strip_outer_parens(tokens);
    if tokens.is_empty() {
        return None;
    }
    if let Some(value) = eval_atom(tokens, sizes) {
        return Some(value);
    }
    let mut depth = 0i32;
    for (index, token) in tokens.iter().enumerate() {
        match token.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        if depth == 0 && index > 0 && (token.text == "+" || token.text == "-") {
            let left = eval_limit(&tokens[..index], sizes)?;
            let right = eval_limit(&tokens[index + 1..], sizes)?;
            return if token.text == "+" {
                left.checked_add(right)
            } else {
                left.checked_sub(right)
            };
        }
    }
    None
}

fn is_sizeof_of(tokens: &[Token], name: &str) -> bool {
    let tokens = strip_outer_parens(tokens);
    if tokens.len() >= 4 && tokens[0].text == "sizeof" && tokens[1].text == "(" {
        if let Some(close) = matching_close(tokens, 1) {
            if close == tokens.len() - 1 {
                return base_ident(&tokens[2..close]).as_deref() == Some(name);
            }
        }
    }
    if tokens.len() == 2 && tokens[0].text == "sizeof" {
        return base_ident(&tokens[1..]).as_deref() == Some(name);
    }
    false
}

/// `strlen(v)` or `strlen(v[i])` → base identifier.
fn strlen_subject(tokens: &[Token]) -> Option<String> {
    let tokens = strip_outer_parens(tokens);
    if tokens.len() >= 4
        && tokens[0].kind == TokKind::Ident
        && tokens[0].text == "strlen"
        && tokens[1].text == "("
    {
        let close = matching_close(tokens, 1)?;
        if close == tokens.len() - 1 {
            return base_ident(&tokens[2..close]);
        }
    }
    None
}

/// A simple identifier used as a comparison subject (`n`, `(n)`).
fn simple_ident_leaf(tokens: &[Token]) -> Option<String> {
    let tokens = strip_casts(tokens);
    if tokens.len() == 1 && tokens[0].kind == TokKind::Ident && !is_keyword(&tokens[0].text) {
        Some(tokens[0].text.clone())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Guard facts
// ---------------------------------------------------------------------------

const CTYPE_SANITIZERS: [&str; 11] = [
    "isdigit", "isxdigit", "isalpha", "isalnum", "isspace", "isblank", "islower", "isupper",
    "isprint", "isgraph", "ispunct",
];

fn is_ctype_sanitizer(name: &str) -> bool {
    CTYPE_SANITIZERS.contains(&name)
}

fn is_zero_literal(tokens: &[Token]) -> bool {
    let tokens = strip_outer_parens(tokens);
    tokens.len() == 1
        && tokens[0].kind == TokKind::Number
        && parse_int_literal(&tokens[0].text) == Some(0)
}

#[derive(Debug, Clone, Default)]
struct Guard {
    /// Variables proven to be constrained by a ctype whitelist predicate.
    sanitized: BTreeSet<String>,
    /// Upper bounds: `"strlen:<var>"` is the maximum allowed `strlen(var)`;
    /// `"len:<var>"` is the maximum allowed numeric value of `<var>`.
    bounds: BTreeMap<String, u64>,
}

impl Guard {
    fn merge(&self, other: &Guard) -> Guard {
        let mut merged = self.clone();
        merged.sanitized.extend(other.sanitized.iter().cloned());
        for (key, value) in &other.bounds {
            merged
                .bounds
                .entry(key.clone())
                .and_modify(|existing| *existing = (*existing).min(*value))
                .or_insert(*value);
        }
        merged
    }

    fn add_bound(&mut self, key: String, maximum: u64) {
        self.bounds
            .entry(key)
            .and_modify(|existing| *existing = (*existing).min(maximum))
            .or_insert(maximum);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubjectKind {
    StrLen,
    Value,
}

fn subject_from(tokens: &[Token]) -> Option<(SubjectKind, String)> {
    if let Some(ident) = strlen_subject(tokens) {
        return Some((SubjectKind::StrLen, ident));
    }
    if let Some(ident) = simple_ident_leaf(tokens) {
        return Some((SubjectKind::Value, ident));
    }
    None
}

fn invert_comparison(operator: &str) -> &'static str {
    match operator {
        "<" => ">=",
        "<=" => ">",
        ">" => "<=",
        ">=" => "<",
        "==" => "!=",
        "!=" => "==",
        _ => "!=",
    }
}

fn find_comparison(tokens: &[Token]) -> Option<(usize, String)> {
    let mut depth = 0i32;
    for (index, token) in tokens.iter().enumerate() {
        match token.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        if depth == 0 && matches!(token.text.as_str(), "<" | "<=" | ">" | ">=" | "==" | "!=") {
            return Some((index, token.text.clone()));
        }
    }
    None
}

/// Turn a comparison into an upper-bound fact. Returns the bound key and the
/// maximum permitted value when the comparison implies an upper bound.
fn upper_bound_from_comparison(
    left: &[Token],
    operator: &str,
    right: &[Token],
    sizes: &HashMap<String, usize>,
) -> Option<(String, u64)> {
    if let Some((kind, ident)) = subject_from(left) {
        let limit = eval_limit(right, sizes)?;
        let maximum = match operator {
            "<" => limit.checked_sub(1)?,
            "<=" | "==" => limit,
            _ => return None,
        };
        let key = match kind {
            SubjectKind::StrLen => format!("strlen:{ident}"),
            SubjectKind::Value => format!("len:{ident}"),
        };
        return Some((key, maximum));
    }
    if let Some((kind, ident)) = subject_from(right) {
        let limit = eval_limit(left, sizes)?;
        let flipped = invert_comparison(operator);
        let maximum = match flipped {
            "<" => limit.checked_sub(1)?,
            "<=" | "==" => limit,
            _ => return None,
        };
        let key = match kind {
            SubjectKind::StrLen => format!("strlen:{ident}"),
            SubjectKind::Value => format!("len:{ident}"),
        };
        return Some((key, maximum));
    }
    None
}

/// Extract the simple variable constrained by a ctype predicate call.
fn ctype_predicate_subject(tokens: &[Token]) -> Option<String> {
    let tokens = strip_outer_parens(tokens);
    if tokens.len() < 4 {
        return None;
    }
    if tokens[0].kind != TokKind::Ident
        || !is_ctype_sanitizer(&tokens[0].text)
        || tokens[1].text != "("
    {
        return None;
    }
    let close = matching_close(tokens, 1)?;
    if close != tokens.len() - 1 {
        return None;
    }
    simple_ident_leaf(&tokens[2..close])
}

fn facts_from_piece(piece: &[Token], sizes: &HashMap<String, usize>, negate: bool) -> Guard {
    let mut tokens = strip_outer_parens(piece);
    let mut negated = negate;
    while !tokens.is_empty() && tokens[0].text == "!" {
        negated = !negated;
        tokens = strip_outer_parens(&tokens[1..]);
    }
    let mut guard = Guard::default();

    if let Some(subject) = ctype_predicate_subject(tokens) {
        if !negated {
            guard.sanitized.insert(subject);
        }
        return guard;
    }

    if let Some((index, operator)) = find_comparison(tokens) {
        let left = &tokens[..index];
        let right = &tokens[index + 1..];
        // `isdigit(c) != 0` / `isdigit(c) == 0` forms.
        if let Some(subject) = ctype_predicate_subject(left) {
            if is_zero_literal(right) {
                let effective_negated = if operator == "==" { !negated } else { negated };
                if !effective_negated {
                    guard.sanitized.insert(subject);
                }
                return guard;
            }
        }
        if let Some(subject) = ctype_predicate_subject(right) {
            if is_zero_literal(left) {
                let effective_negated = if operator == "==" { !negated } else { negated };
                if !effective_negated {
                    guard.sanitized.insert(subject);
                }
                return guard;
            }
        }
        let effective = if negated {
            invert_comparison(&operator)
        } else {
            operator.as_str()
        };
        if let Some((key, maximum)) = upper_bound_from_comparison(left, effective, right, sizes) {
            guard.add_bound(key, maximum);
        }
    }
    guard
}

fn facts_from_condition(tokens: &[Token], sizes: &HashMap<String, usize>) -> Guard {
    let tokens = strip_outer_parens(tokens);
    if has_top_level(tokens, "||") {
        return Guard::default();
    }
    let mut guard = Guard::default();
    for piece in split_top_level(tokens, "&&") {
        guard = guard.merge(&facts_from_piece(piece, sizes, false));
    }
    guard
}

fn facts_from_negated_condition(tokens: &[Token], sizes: &HashMap<String, usize>) -> Guard {
    let tokens = strip_outer_parens(tokens);
    if has_top_level(tokens, "&&") {
        return Guard::default();
    }
    let mut guard = Guard::default();
    for piece in split_top_level(tokens, "||") {
        guard = guard.merge(&facts_from_piece(piece, sizes, true));
    }
    guard
}

// ---------------------------------------------------------------------------
// Taint state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Origin {
    source: String,
    source_line: usize,
    variable: String,
    path: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct State {
    taint: BTreeMap<String, Origin>,
    clean: BTreeSet<String>,
}

impl State {
    fn merge(&self, other: &State) -> State {
        let mut merged = self.clone();
        for (key, origin) in &other.taint {
            if !merged.taint.contains_key(key) {
                merged.taint.insert(key.clone(), origin.clone());
            }
            merged.clean.remove(key);
        }
        for key in &other.clean {
            if !merged.taint.contains_key(key) {
                merged.clean.insert(key.clone());
            }
        }
        merged
    }
}

fn extend_origin(mut origin: Origin, target: &str) -> Origin {
    if origin
        .path
        .last()
        .map(|last| last != target)
        .unwrap_or(true)
    {
        origin.path.push(target.to_string());
    }
    origin.variable = target.to_string();
    origin
}

fn direct_origin(source: &str, line: usize, variable: &str) -> Origin {
    Origin {
        source: source.to_string(),
        source_line: line,
        variable: variable.to_string(),
        path: vec![variable.to_string()],
    }
}

/// Taint of an expression: the first tainted identifier, direct source call or
/// `argv` reference found outside `sizeof` and ctype-predicate arguments.
fn expr_taint(tokens: &[Token], state: &State) -> Option<Origin> {
    let mut index = 0usize;
    while index < tokens.len() {
        let token = &tokens[index];
        if token.kind == TokKind::Ident {
            let member_access =
                index > 0 && (tokens[index - 1].text == "." || tokens[index - 1].text == "->");
            if !member_access {
                let next_is_open = tokens
                    .get(index + 1)
                    .map(|t| t.text == "(")
                    .unwrap_or(false);
                if token.text == "sizeof" {
                    if next_is_open {
                        if let Some(close) = matching_close(tokens, index + 1) {
                            index = close + 1;
                            continue;
                        }
                    } else {
                        index += 2;
                        continue;
                    }
                }
                if is_ctype_sanitizer(&token.text) && next_is_open {
                    if let Some(close) = matching_close(tokens, index + 1) {
                        index = close + 1;
                        continue;
                    }
                }
                if let Some(origin) = state.taint.get(&token.text) {
                    return Some(origin.clone());
                }
                if token.text == "argv" && !state.clean.contains("argv") {
                    return Some(direct_origin("argv", token.line, "argv"));
                }
                if token.text == "getenv" && next_is_open {
                    return Some(direct_origin("getenv", token.line, "getenv"));
                }
                if is_outparam_source(&token.text) && next_is_open {
                    return Some(direct_origin(&token.text, token.line, &token.text));
                }
            }
        }
        index += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// Sink / source tables
// ---------------------------------------------------------------------------

fn is_sink(name: &str) -> bool {
    matches!(
        name,
        "strcpy" | "strcat" | "sprintf" | "vsprintf" | "memcpy" | "system" | "popen" | "execl"
    )
}

fn is_outparam_source(name: &str) -> bool {
    matches!(name, "gets" | "fgets" | "scanf" | "recv" | "read" | "fread")
}

fn is_bounded_copy(name: &str) -> bool {
    matches!(
        name,
        "snprintf"
            | "vsnprintf"
            | "strncpy"
            | "strncat"
            | "strlcpy"
            | "strlcat"
            | "strcpy_s"
            | "strncpy_s"
            | "strcat_s"
            | "memcpy_s"
    )
}

fn calls_terminator(tokens: &[Token]) -> bool {
    for (index, token) in tokens.iter().enumerate() {
        if token.kind == TokKind::Ident
            && matches!(
                token.text.as_str(),
                "exit" | "_exit" | "abort" | "quick_exit" | "ExitProcess"
            )
            && tokens
                .get(index + 1)
                .map(|next| next.text == "(")
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Function regions, locals and arrays
// ---------------------------------------------------------------------------

struct FunctionRegion {
    body_start: usize,
    body_end: usize,
}

fn find_function_regions(tokens: &[Token]) -> Vec<FunctionRegion> {
    let mut regions = Vec::new();
    let mut depth = 0i32;
    let mut index = 0usize;
    while index < tokens.len() {
        let token = &tokens[index];
        if token.text == "{" {
            if depth == 0 && index > 0 && tokens[index - 1].text == ")" {
                if let Some(close) = matching_close(tokens, index) {
                    regions.push(FunctionRegion {
                        body_start: index + 1,
                        body_end: close,
                    });
                    index = close + 1;
                    continue;
                }
            }
            depth += 1;
            index += 1;
            continue;
        }
        if token.text == "}" {
            depth = (depth - 1).max(0);
            index += 1;
            continue;
        }
        index += 1;
    }
    regions
}

fn collect_array_sizes(tokens: &[Token]) -> HashMap<String, usize> {
    let mut sizes = HashMap::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if tokens[index].kind == TokKind::Ident && is_type_word(&tokens[index].text) {
            let mut cursor = index + 1;
            while cursor < tokens.len()
                && ((tokens[cursor].kind == TokKind::Ident && is_type_word(&tokens[cursor].text))
                    || matches!(tokens[cursor].text.as_str(), "*" | "const" | "volatile"))
            {
                cursor += 1;
            }
            if cursor + 1 < tokens.len()
                && tokens[cursor].kind == TokKind::Ident
                && tokens[cursor + 1].text == "["
            {
                if let Some(close) = matching_close(tokens, cursor + 1) {
                    let inner = &tokens[cursor + 2..close];
                    if inner.len() == 1 && inner[0].kind == TokKind::Number {
                        if let Some(value) = parse_int_literal(&inner[0].text) {
                            if value > 0 && value <= 64 * 1024 * 1024 {
                                sizes.insert(tokens[cursor].text.clone(), value as usize);
                            }
                        }
                    }
                    index = close + 1;
                    continue;
                }
            }
        }
        index += 1;
    }
    sizes
}

fn end_of_statement(tokens: &[Token], start: usize) -> usize {
    if start >= tokens.len() {
        return start;
    }
    if tokens[start].text == "{" {
        return matching_close(tokens, start)
            .map(|close| close + 1)
            .unwrap_or(tokens.len());
    }
    if tokens[start].text == "if"
        && tokens
            .get(start + 1)
            .map(|token| token.text == "(")
            .unwrap_or(false)
    {
        if let Some(close) = matching_close(tokens, start + 1) {
            let mut end = end_of_statement(tokens, close + 1);
            if end < tokens.len() && tokens[end].text == "else" {
                end = end_of_statement(tokens, end + 1);
            }
            return end;
        }
    }
    let mut depth = 0i32;
    let mut index = start;
    while index < tokens.len() {
        match tokens[index].text.as_str() {
            "(" | "[" => depth += 1,
            ")" | "]" => depth -= 1,
            "{" if depth == 0 => return index,
            ";" if depth <= 0 => return index + 1,
            _ => {}
        }
        index += 1;
    }
    index
}

fn find_assignment(tokens: &[Token]) -> Option<(usize, &'static str)> {
    let mut depth = 0i32;
    for (index, token) in tokens.iter().enumerate() {
        match token.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        if depth != 0 || token.kind != TokKind::Punct {
            continue;
        }
        let operator = match token.text.as_str() {
            "=" => "=",
            "+=" => "+=",
            "-=" => "-=",
            "*=" => "*=",
            "/=" => "/=",
            "%=" => "%=",
            "&=" => "&=",
            "|=" => "|=",
            "^=" => "^=",
            "<<=" => "<<=",
            ">>=" => ">>=",
            _ => continue,
        };
        return Some((index, operator));
    }
    None
}

// ---------------------------------------------------------------------------
// Walker
// ---------------------------------------------------------------------------

struct Walker<'a> {
    file: &'a str,
    sizes: &'a HashMap<String, usize>,
    findings: Vec<TaintFinding>,
}

impl<'a> Walker<'a> {
    fn walk(&mut self, statements: &'a [Token], state: &mut State, guard: &Guard) -> bool {
        let mut active = guard.clone();
        let mut index = 0usize;
        while index < statements.len() {
            let token = &statements[index];
            if token.text == ";" || token.text == "}" || token.text == "else" {
                index += 1;
                continue;
            }
            if token.text == "{" {
                let Some(close) = matching_close(statements, index) else {
                    break;
                };
                let exits = self.walk(&statements[index + 1..close], state, &active);
                index = close + 1;
                if exits {
                    return true;
                }
                continue;
            }
            if token.text == "if"
                && statements
                    .get(index + 1)
                    .map(|next| next.text == "(")
                    .unwrap_or(false)
            {
                let Some(close) = matching_close(statements, index + 1) else {
                    break;
                };
                let condition = &statements[index + 2..close];
                self.scan_calls(condition, state, &active);
                let body_start = close + 1;
                if body_start >= statements.len() {
                    break;
                }
                let body_end = end_of_statement(statements, body_start);
                let body = &statements[body_start..body_end];
                let mut after = body_end;
                let else_slice: Option<&'a [Token]> =
                    if after < statements.len() && statements[after].text == "else" {
                        let else_start = after + 1;
                        if else_start >= statements.len() {
                            None
                        } else {
                            let else_end = end_of_statement(statements, else_start);
                            after = else_end;
                            Some(&statements[else_start..else_end])
                        }
                    } else {
                        None
                    };

                let facts = facts_from_condition(condition, self.sizes);
                let negated_facts = facts_from_negated_condition(condition, self.sizes);
                let true_guard = active.merge(&facts);
                let false_guard = active.merge(&negated_facts);

                let mut body_state = state.clone();
                let body_exits = self.walk(body, &mut body_state, &true_guard);
                let (else_exits, else_state) = match else_slice {
                    Some(branch) => {
                        let mut branch_state = state.clone();
                        let exits = self.walk(branch, &mut branch_state, &false_guard);
                        (exits, branch_state)
                    }
                    None => (false, state.clone()),
                };

                if body_exits && else_exits {
                    return true;
                }
                if body_exits {
                    *state = else_state;
                    active = false_guard;
                } else if else_exits {
                    *state = body_state;
                    active = true_guard;
                } else {
                    *state = body_state.merge(&else_state);
                }
                index = after;
                continue;
            }
            let end = end_of_statement(statements, index);
            if end <= index {
                index += 1;
                continue;
            }
            let statement = &statements[index..end];
            let exits = self.analyze_statement(statement, state, &active);
            index = end;
            if exits {
                return true;
            }
        }
        false
    }

    fn analyze_statement(
        &mut self,
        statement: &'a [Token],
        state: &mut State,
        guard: &Guard,
    ) -> bool {
        if statement.is_empty() {
            return false;
        }
        self.scan_calls(statement, state, guard);
        if let Some((operator_index, operator)) = find_assignment(statement) {
            let left = &statement[..operator_index];
            let right = &statement[operator_index + 1..];
            if let Some(key) = assignment_target(left) {
                self.apply_assignment(
                    &key,
                    right,
                    operator == "=",
                    is_partial_lvalue(left),
                    state,
                    guard,
                );
            }
        }
        let first = statement[0].text.as_str();
        first == "return" || calls_terminator(statement)
    }

    fn apply_assignment(
        &mut self,
        key: &str,
        right: &'a [Token],
        simple: bool,
        partial: bool,
        state: &mut State,
        guard: &Guard,
    ) {
        match expr_taint(right, state) {
            Some(origin) => {
                if guard.sanitized.contains(&origin.variable) || guard.sanitized.contains(key) {
                    if !partial {
                        state.taint.remove(key);
                        state.clean.insert(key.to_string());
                    }
                    return;
                }
                if partial && state.taint.contains_key(key) {
                    // A partial overwrite does not remove taint that already
                    // reaches other elements of the same variable.
                    return;
                }
                let next = extend_origin(origin, key);
                state.clean.remove(key);
                state.taint.insert(key.to_string(), next);
            }
            None => {
                if simple && !partial {
                    state.taint.remove(key);
                    state.clean.insert(key.to_string());
                }
            }
        }
    }

    fn make_finding(
        &self,
        sink: &str,
        line: usize,
        origin: &Origin,
        severity: Severity,
    ) -> TaintFinding {
        let chain = if origin.path.is_empty() {
            origin.variable.clone()
        } else {
            origin.path.join(" -> ")
        };
        let evidence = format!(
            "{chain} flows into {sink}() at {}:{}; taint source '{}' first observed at line {}",
            self.file, line, origin.source, origin.source_line
        );
        TaintFinding {
            file: self.file.to_string(),
            line,
            source: origin.source.clone(),
            sink: sink.to_string(),
            variable: origin.variable.clone(),
            evidence,
            severity,
        }
    }

    fn push_finding(&mut self, finding: TaintFinding) {
        let duplicate = self.findings.iter().any(|existing| {
            existing.line == finding.line
                && existing.sink == finding.sink
                && existing.variable == finding.variable
        });
        if !duplicate {
            self.findings.push(finding);
        }
    }

    fn is_sanitized(&self, origin: &Origin, guard: &Guard) -> bool {
        guard.sanitized.contains(&origin.variable)
    }

    fn mark_tainted(&self, destination: Option<&str>, origin: &Origin, state: &mut State) {
        let Some(destination) = destination else {
            return;
        };
        if is_keyword(destination) {
            return;
        }
        let next = extend_origin(origin.clone(), destination);
        state.clean.remove(destination);
        state.taint.insert(destination.to_string(), next);
    }

    fn array_capacity(&self, destination: Option<&str>) -> Option<u64> {
        let key = destination?;
        self.sizes.get(key).map(|value| *value as u64)
    }

    fn copy_is_bounded(
        &self,
        destination: Option<&str>,
        source_tokens: &[Token],
        origin: &Origin,
        guard: &Guard,
    ) -> bool {
        let Some(capacity) = self.array_capacity(destination) else {
            return false;
        };
        if let Some(maximum) = guard.bounds.get(&format!("strlen:{}", origin.variable)) {
            if maximum.saturating_add(1) <= capacity {
                return true;
            }
        }
        if let Some(base) = base_ident(source_tokens) {
            if let Some(maximum) = guard.bounds.get(&format!("strlen:{base}")) {
                if maximum.saturating_add(1) <= capacity {
                    return true;
                }
            }
        }
        false
    }

    fn memcpy_is_bounded(
        &self,
        destination: Option<&str>,
        length_tokens: &[Token],
        guard: &Guard,
    ) -> bool {
        let Some(key) = destination else {
            return false;
        };
        let length_tokens = strip_outer_parens(length_tokens);
        if is_sizeof_of(length_tokens, key) {
            return true;
        }
        let capacity = self.array_capacity(destination);
        if let (Some(capacity), Some(length)) = (capacity, eval_limit(length_tokens, self.sizes)) {
            if length <= capacity {
                return true;
            }
        }
        if let Some(subject) = strlen_subject(length_tokens) {
            if let (Some(capacity), Some(maximum)) =
                (capacity, guard.bounds.get(&format!("strlen:{subject}")))
            {
                return maximum.saturating_add(1) <= capacity;
            }
            return false;
        }
        if let Some(subject) = simple_ident_leaf(length_tokens) {
            if let (Some(capacity), Some(maximum)) =
                (capacity, guard.bounds.get(&format!("len:{subject}")))
            {
                return *maximum <= capacity;
            }
        }
        false
    }

    fn scan_calls(&mut self, statement: &'a [Token], state: &mut State, guard: &Guard) {
        let mut index = 0usize;
        while index < statement.len() {
            let token = &statement[index];
            let next_is_open = statement
                .get(index + 1)
                .map(|next| next.text == "(")
                .unwrap_or(false);
            if token.kind == TokKind::Ident && next_is_open {
                let member_access = index > 0
                    && (statement[index - 1].text == "." || statement[index - 1].text == "->");
                if member_access {
                    index += 1;
                    continue;
                }
                let Some(close) = matching_close(statement, index + 1) else {
                    index += 1;
                    continue;
                };
                let name = token.text.as_str();
                let line = token.line;
                let arguments: Vec<&'a [Token]> =
                    split_top_level(&statement[index + 2..close], ",");
                if is_sink(name) {
                    self.check_sink(name, &arguments, line, guard, state);
                } else if is_outparam_source(name) {
                    self.mark_source_targets(name, &arguments, line, state);
                } else if is_bounded_copy(name) {
                    self.propagate_bounded_copy(&arguments, state);
                }
            }
            index += 1;
        }
    }

    fn mark_source_targets(
        &self,
        name: &str,
        arguments: &[&'a [Token]],
        line: usize,
        state: &mut State,
    ) {
        let targets: Vec<&'a [Token]> = match name {
            "gets" | "fgets" | "fread" => arguments.iter().take(1).copied().collect(),
            "recv" | "read" => arguments.iter().skip(1).take(1).copied().collect(),
            "scanf" => arguments.iter().skip(1).copied().collect(),
            _ => Vec::new(),
        };
        for target in targets {
            let Some(key) = base_ident(target) else {
                continue;
            };
            if matches!(key.as_str(), "stdin" | "stdout" | "stderr" | "NULL") {
                continue;
            }
            let origin = direct_origin(name, line, &key);
            state.clean.remove(&key);
            state.taint.insert(key, origin);
        }
    }

    fn propagate_bounded_copy(&self, arguments: &[&'a [Token]], state: &mut State) {
        if arguments.len() < 2 {
            return;
        }
        let Some(destination) = base_ident(arguments[0]) else {
            return;
        };
        for argument in &arguments[1..] {
            if let Some(origin) = expr_taint(argument, state) {
                self.mark_tainted(Some(&destination), &origin, state);
                break;
            }
        }
    }

    fn check_sink(
        &mut self,
        name: &str,
        arguments: &[&'a [Token]],
        line: usize,
        guard: &Guard,
        state: &mut State,
    ) {
        match name {
            "strcpy" | "strcat" => {
                if arguments.len() < 2 {
                    return;
                }
                let destination = base_ident(arguments[0]);
                let Some(origin) = expr_taint(arguments[1], state) else {
                    return;
                };
                let sanitized = self.is_sanitized(&origin, guard);
                let bounded = name == "strcpy"
                    && self.copy_is_bounded(destination.as_deref(), arguments[1], &origin, guard);
                if !sanitized && !bounded {
                    let finding = self.make_finding(name, line, &origin, Severity::High);
                    self.push_finding(finding);
                }
                if !sanitized {
                    self.mark_tainted(destination.as_deref(), &origin, state);
                }
            }
            "sprintf" | "vsprintf" => {
                if arguments.len() < 2 {
                    return;
                }
                let destination = base_ident(arguments[0]);
                let capacity = self.array_capacity(destination.as_deref());
                let mut propagation: Option<Origin> = None;
                let mut unsafe_origin: Option<Origin> = None;
                for argument in &arguments[1..] {
                    let Some(origin) = expr_taint(argument, state) else {
                        continue;
                    };
                    if self.is_sanitized(&origin, guard) {
                        continue;
                    }
                    if propagation.is_none() {
                        propagation = Some(origin.clone());
                    }
                    let bounded = capacity
                        .and_then(|cap| {
                            guard
                                .bounds
                                .get(&format!("strlen:{}", origin.variable))
                                .map(|maximum| maximum.saturating_add(1) <= cap)
                        })
                        .unwrap_or(false);
                    if !bounded && unsafe_origin.is_none() {
                        unsafe_origin = Some(origin);
                    }
                }
                if let Some(origin) = &unsafe_origin {
                    let finding = self.make_finding(name, line, origin, Severity::High);
                    self.push_finding(finding);
                }
                if let Some(origin) = propagation {
                    self.mark_tainted(destination.as_deref(), &origin, state);
                }
            }
            "memcpy" => {
                if arguments.len() < 3 {
                    return;
                }
                let destination = base_ident(arguments[0]);
                let source_origin = expr_taint(arguments[1], state);
                let length_origin = expr_taint(arguments[2], state);
                if source_origin.is_none() && length_origin.is_none() {
                    return;
                }
                let bounded = self.memcpy_is_bounded(destination.as_deref(), arguments[2], guard);
                let source_unsafe = source_origin
                    .as_ref()
                    .map(|origin| !self.is_sanitized(origin, guard))
                    .unwrap_or(false)
                    && !bounded;
                let length_unsafe = length_origin
                    .as_ref()
                    .map(|origin| !self.is_sanitized(origin, guard))
                    .unwrap_or(false)
                    && !bounded;
                if source_unsafe || length_unsafe {
                    let origin = if source_unsafe {
                        source_origin.as_ref()
                    } else {
                        length_origin.as_ref()
                    };
                    if let Some(origin) = origin {
                        let finding = self.make_finding("memcpy", line, origin, Severity::High);
                        self.push_finding(finding);
                    }
                }
                if let Some(origin) = &source_origin {
                    if !self.is_sanitized(origin, guard) {
                        self.mark_tainted(destination.as_deref(), origin, state);
                    }
                }
            }
            "system" | "popen" | "execl" => {
                for argument in arguments {
                    let Some(origin) = expr_taint(argument, state) else {
                        continue;
                    };
                    if self.is_sanitized(&origin, guard) {
                        continue;
                    }
                    let finding = self.make_finding(name, line, &origin, Severity::Critical);
                    self.push_finding(finding);
                    break;
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VULNERABLE: &str = r#"#include <string.h>
#include <stdlib.h>

void direct(int argc, char **argv) {
    char buf[64];
    strcpy(buf, argv[1]);
}

void propagated(int argc, char **argv) {
    char *p = argv[1];
    char out[32];
    strcpy(out, p);
}

void environment(void) {
    char *cmd = getenv("QAT_CMD");
    system(cmd);
}

void stream(void) {
    char line[128];
    char out[32];
    fgets(line, sizeof(line), stdin);
    strcpy(out, line);
}

void network(int fd) {
    char in[256];
    char out[32];
    recv(fd, in, sizeof(in), 0);
    sprintf(out, "%s", in);
}

void length(int argc, char **argv) {
    char buf[16];
    memcpy(buf, argv[1], 256);
}

void command(int argc, char **argv) {
    execl("/bin/sh", "sh", "-c", argv[1], (char *)0);
}
"#;

    const CLEAN: &str = r#"#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

void bounded(int argc, char **argv) {
    char buf[64];
    if (strlen(argv[1]) < sizeof(buf)) {
        strcpy(buf, argv[1]);
    }
}

void early(int argc, char **argv) {
    char buf[64];
    if (strlen(argv[1]) >= sizeof(buf)) {
        return;
    }
    strcpy(buf, argv[1]);
}

void formatted(int argc, char **argv) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", argv[1]);
}

void fixed_copy(int argc, char **argv) {
    char buf[16];
    memcpy(buf, argv[1], sizeof(buf));
}

void counted(int argc, char **argv) {
    char buf[64];
    size_t n = strlen(argv[1]);
    if (n < sizeof(buf)) {
        memcpy(buf, argv[1], n);
    }
}

void constant_length(int argc, char **argv) {
    char buf[16];
    memcpy(buf, argv[1], 4);
}

void overwritten(int argc, char **argv) {
    char *p = argv[1];
    p = "safe";
    char buf[32];
    strcpy(buf, p);
}

void digit_pick(int argc, char **argv) {
    char c = argv[1][0];
    char choice[2];
    if (!isdigit((unsigned char)c)) {
        return;
    }
    choice[0] = c;
    choice[1] = '\0';
    system(choice);
}

void literal_only(void) {
    char buf[16];
    strcpy(buf, "literal");
    system("true");
}
"#;

    #[test]
    fn finds_direct_and_propagated_taint_with_exact_lines() {
        let report = TaintAuditor::audit_source(VULNERABLE, "vulnerable.c");
        assert_eq!(report.file, "vulnerable.c");
        assert_eq!(report.sha256.len(), 64);
        assert!(!report.coverage.complete);
        assert_eq!(report.coverage.scope, "intraprocedural");
        assert_eq!(report.coverage.functions_analyzed, 7);
        assert_eq!(report.findings.len(), 7, "{:#?}", report.findings);

        let expectations: [(usize, &str, &str, &str, Severity); 7] = [
            (6, "strcpy", "argv", "argv", Severity::High),
            (12, "strcpy", "argv", "p", Severity::High),
            (17, "system", "getenv", "cmd", Severity::Critical),
            (24, "strcpy", "fgets", "line", Severity::High),
            (31, "sprintf", "recv", "in", Severity::High),
            (36, "memcpy", "argv", "argv", Severity::High),
            (40, "execl", "argv", "argv", Severity::Critical),
        ];
        for (finding, (line, sink, source, variable, severity)) in
            report.findings.iter().zip(expectations)
        {
            assert_eq!(finding.line, line, "finding: {finding:#?}");
            assert_eq!(finding.sink, sink, "finding: {finding:#?}");
            assert_eq!(finding.source, source, "finding: {finding:#?}");
            assert_eq!(finding.variable, variable, "finding: {finding:#?}");
            assert_eq!(finding.severity, severity, "finding: {finding:#?}");
            assert!(finding.evidence.contains(sink));
            assert!(finding.evidence.contains("flows into"));
            assert_eq!(finding.file, "vulnerable.c");
        }
        assert!(report.findings[1].evidence.contains("argv -> p"));
        assert!(report.findings[2].evidence.contains("getenv -> cmd"));
    }

    #[test]
    fn clean_bounded_sanitised_and_overwritten_code_has_no_findings() {
        let report = TaintAuditor::audit_source(CLEAN, "clean.c");
        assert!(
            report.findings.is_empty(),
            "unexpected findings: {:#?}",
            report.findings
        );
        assert_eq!(report.coverage.functions_analyzed, 9);
    }

    #[test]
    fn length_guard_is_scoped_to_the_guarded_branch() {
        let source = r#"void guarded(int argc, char **argv) {
    char buf[64];
    if (strlen(argv[1]) < sizeof(buf)) {
        strcpy(buf, argv[1]);
    }
    strcpy(buf, argv[1]);
}
"#;
        let report = TaintAuditor::audit_source(source, "guard.c");
        assert_eq!(report.findings.len(), 1, "{:#?}", report.findings);
        assert_eq!(report.findings[0].line, 6);
        assert_eq!(report.findings[0].sink, "strcpy");
    }

    #[test]
    fn ctype_guard_only_sanitises_the_guarded_variable() {
        let source = r#"void unrelated(int argc, char **argv) {
    char c = argv[1][0];
    char buf[32];
    if (!isdigit((unsigned char)c)) return;
    strcpy(buf, argv[1]);
}
"#;
        let report = TaintAuditor::audit_source(source, "unrelated.c");
        assert_eq!(report.findings.len(), 1, "{:#?}", report.findings);
        assert_eq!(report.findings[0].line, 5);
        assert_eq!(report.findings[0].variable, "argv");
    }

    #[test]
    fn comments_and_string_literals_are_not_executable_sinks() {
        let source = r#"#include <string.h>
/* strcpy(buf, argv[1]); system(argv[1]); */
void decoy(int argc, char **argv) {
    const char *text = "system(argv[1])";
    char buf[16];
    (void)text;
    snprintf(buf, sizeof(buf), "%s", "safe");
}
// strcpy(buf, argv[1]);
"#;
        let report = TaintAuditor::audit_source(source, "decoy.c");
        assert!(
            report.findings.is_empty(),
            "unexpected findings: {:#?}",
            report.findings
        );
    }

    #[test]
    fn scanf_and_fread_sources_taint_their_destination_buffers() {
        let source = r#"void reads(int argc, char **argv) {
    char a[32];
    char b[32];
    char out[16];
    scanf("%31s", a);
    fread(b, 1, 32, stdin);
    strcpy(out, a);
    strcat(out, b);
}
"#;
        let report = TaintAuditor::audit_source(source, "reads.c");
        assert_eq!(report.findings.len(), 2, "{:#?}", report.findings);
        assert_eq!(report.findings[0].line, 7);
        assert_eq!(report.findings[0].source, "scanf");
        assert_eq!(report.findings[0].variable, "a");
        assert_eq!(report.findings[1].line, 8);
        assert_eq!(report.findings[1].source, "fread");
        assert_eq!(report.findings[1].sink, "strcat");
        assert_eq!(report.findings[1].variable, "b");
    }

    #[test]
    fn report_is_deterministic_and_carries_source_digest() {
        let first = TaintAuditor::audit_source(VULNERABLE, "vulnerable.c");
        let second = TaintAuditor::audit_source(VULNERABLE, "vulnerable.c");
        assert_eq!(first, second);
        assert_eq!(first.sha256, sha256_hex(VULNERABLE.as_bytes()));
    }

    #[test]
    fn bare_snippet_without_a_function_is_still_audited() {
        let report =
            TaintAuditor::audit_source("char buf[16];\nstrcpy(buf, argv[1]);\n", "snippet.c");
        assert_eq!(report.findings.len(), 1, "{:#?}", report.findings);
        assert_eq!(report.findings[0].line, 2);
        assert_eq!(report.findings[0].sink, "strcpy");
        assert_eq!(report.coverage.functions_analyzed, 0);
        assert!(!report.coverage.complete);
    }
}
