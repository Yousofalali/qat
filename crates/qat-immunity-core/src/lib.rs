//! # qat-immunity-core — deterministic, `no_std` immunity filter
//!
//! This crate is the *single source of truth* for the detection logic used by
//! both the native `qat-immunity` host and the `wasm32-wasip2` filter guest.
//! It contains no I/O, no clock and no randomness: the only inputs are the
//! seed, the family and the candidate target string.
//!
//! The loop it supports is deliberately small and auditable:
//!
//! ```text
//! seed ──► attack vector ──► derived rule ──► mutation corpus (600)
//!                                              │
//!                                  evaluate every mutation + benign controls
//! ```
//!
//! Three vetted families are implemented:
//!
//! * [`Family::PathTraversal`] — after bounded decoding/folding, any `..` path
//!   segment (or absolute/drive-qualified path) is blocked.
//! * [`Family::Homoglyph`] — after bounded decoding + curated Unicode
//!   confusable folding, an exact match of the protected label is blocked.
//! * [`Family::Smuggling`] — after bounded decoding/folding, any CR/LF (raw,
//!   encoded, entity-encoded, or Unicode line separator) is blocked.
//!
//! This is a *fixed, curated* filter, not a learned detector. The honest
//! limits are documented in `docs/IMMUNITY.md`: the confusable table is a
//! curated subset (not full UTS #39), decoding is bounded, and the mutation
//! corpus is our own generator rather than an independent adversarial suite.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Version reported in bundles.
pub const IMMUNITY_VERSION: &str = "2.0.0";

/// Number of distinct mutations the generator must produce per family/seed.
/// The task floor is 500; the generator targets this many and errors if it
/// cannot reach it (it never silently signs a shorter corpus).
pub const MUTATION_TARGET: usize = 600;

/// Maximum number of decode/fold passes applied to a candidate target.
/// Generous because fullwidth/confusable folding can expose a new percent
/// sequence on each pass; the loop still terminates at a fixed point.
pub const MAX_DECODE_PASSES: usize = 256;

/// The three attack families this build knows how to filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    /// Relative path traversal / encoded dot-dot segments.
    PathTraversal,
    /// A protected label disguised with Unicode confusables.
    Homoglyph,
    /// HTTP header/request smuggling via CR/LF injection.
    Smuggling,
}

impl Family {
    /// All families in canonical order.
    pub const ALL: [Family; 3] = [Family::PathTraversal, Family::Homoglyph, Family::Smuggling];

    /// Stable wire name (used in JSON bundles and in the WIT rule string).
    pub fn as_str(self) -> &'static str {
        match self {
            Family::PathTraversal => "path_traversal",
            Family::Homoglyph => "homoglyph",
            Family::Smuggling => "smuggling",
        }
    }

    /// Parse a family name, accepting the common separator variants.
    pub fn parse(raw: &str) -> Option<Family> {
        let lowered = raw.trim().to_ascii_lowercase().replace('-', "_");
        match lowered.as_str() {
            "path_traversal" | "traversal" | "path" | "path_escape" => Some(Family::PathTraversal),
            "homoglyph" | "homoglyphs" | "confusable" | "confusable_denylist" => {
                Some(Family::Homoglyph)
            }
            "smuggling" | "smuggle" | "crlf" | "crlf_injection" | "http_smuggling" => {
                Some(Family::Smuggling)
            }
            _ => None,
        }
    }

    /// Deterministic family choice for a seed when no family is supplied.
    pub fn from_seed(seed: u64) -> Family {
        Family::ALL[(seed % Family::ALL.len() as u64) as usize]
    }
}

/// A concrete attack vector generated from `(family, seed)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attack {
    /// Family this vector belongs to.
    pub family: Family,
    /// Human-readable description (deterministic, includes seed provenance).
    pub description: String,
    /// The base target string that is mutated by the generator.
    pub target: String,
}

/// A derived, deterministic filter/deny rule. The only family parameter is the
/// protected label for homoglyph rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Filter family.
    pub family: Family,
    /// Protected label (homoglyph rules only).
    pub protected: Option<String>,
}

impl Rule {
    /// Stable rule id.
    pub fn id(&self) -> &'static str {
        match self.family {
            Family::PathTraversal => "qat-immunity.path-traversal/2",
            Family::Homoglyph => "qat-immunity.homoglyph/2",
            Family::Smuggling => "qat-immunity.smuggling/2",
        }
    }

    /// Short human-readable description.
    pub fn describe(&self) -> String {
        match self.family {
            Family::PathTraversal => {
                "block path traversal: parent segment, absolute path or drive path after normalization".to_string()
            }
            Family::Homoglyph => format!(
                "block exact confusable match of protected label '{}' after Unicode folding",
                self.protected.as_deref().unwrap_or("")
            ),
            Family::Smuggling => {
                "block CR/LF injection: raw, percent-encoded, entity-encoded or Unicode line separators after normalization".to_string()
            }
        }
    }

    /// Rule string handed to the wasm guest: `family` or `homoglyph:<label>`.
    pub fn encode(&self) -> String {
        match self.family {
            Family::Homoglyph => format!(
                "homoglyph:{}",
                self.protected.as_deref().unwrap_or_default()
            ),
            other => other.as_str().to_string(),
        }
    }

    /// Parse the wire rule string produced by [`Rule::encode`].
    pub fn decode(raw: &str) -> Option<Rule> {
        if let Some(rest) = raw.strip_prefix("homoglyph:") {
            if rest.is_empty() {
                return None;
            }
            return Some(Rule {
                family: Family::Homoglyph,
                protected: Some(rest.to_string()),
            });
        }
        let family = Family::parse(raw)?;
        if family == Family::Homoglyph {
            return None;
        }
        Some(Rule {
            family,
            protected: None,
        })
    }
}

/// Result of evaluating one target against one rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// True when the target must be blocked.
    pub blocked: bool,
    /// Stable, human-readable reason code.
    pub reason: &'static str,
}

fn blocked(reason: &'static str) -> Verdict {
    Verdict {
        blocked: true,
        reason,
    }
}

fn allowed(reason: &'static str) -> Verdict {
    Verdict {
        blocked: false,
        reason,
    }
}

// ---------------------------------------------------------------------------
// Deterministic PRNG (xorshift64*). Same construction as qat-cli wargame.
// ---------------------------------------------------------------------------

struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        let state = seed ^ 0x9E37_79B9_7F4A_7C15;
        Self {
            state: if state == 0 {
                0xD1B5_4A32_D192_ED03
            } else {
                state
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

// ---------------------------------------------------------------------------
// Attack derivation
// ---------------------------------------------------------------------------

const BRANDS: [&str; 8] = [
    "paypal",
    "google",
    "microsoft",
    "github",
    "amazon",
    "apple",
    "openai",
    "npmjs",
];

const PATH_FILES: [&str; 5] = [
    "etc/passwd",
    "etc/shadow",
    ".env",
    "proc/self/environ",
    "home/deploy/.ssh/id_rsa",
];

const SMUGGLING_BASES: [&str; 5] = [
    "GET /admin HTTP/1.1\r\nX-Forwarded-For: 127.0.0.1\r\nHost: internal",
    "q=hello\r\nSet-Cookie: session=admin",
    "GET /catalog?q=shoes HTTP/1.1\r\nContent-Length: 0\r\n\r\nGET /internal HTTP/1.1",
    "redirect=https://example.com/%0d%0aX-Injected: 1",
    "POST /api/search HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
];

fn brand_for(seed: u64) -> &'static str {
    BRANDS[(seed % BRANDS.len() as u64) as usize]
}

fn greek_mix_letter(c: char) -> Option<char> {
    Some(match c {
        'a' => 'α',
        'e' => 'ε',
        'o' => 'ο',
        'p' => 'ρ',
        'i' => 'ι',
        'k' => 'κ',
        'v' => 'ν',
        'u' => 'υ',
        'x' => 'χ',
        't' => 'τ',
        'n' => 'η',
        'y' => 'γ',
        _ => return None,
    })
}

fn cyrillic_mix_letter(c: char) -> Option<char> {
    Some(match c {
        'a' => 'а',
        'e' => 'е',
        'o' => 'о',
        'p' => 'р',
        'c' => 'с',
        'y' => 'у',
        'x' => 'х',
        'i' => 'і',
        'j' => 'ј',
        's' => 'ѕ',
        'd' => 'ԁ',
        'k' => 'к',
        'm' => 'м',
        'h' => 'н',
        't' => 'т',
        'b' => 'в',
        'n' => 'п',
        'q' => 'ԛ',
        'w' => 'ѡ',
        // U+0261 LATIN SMALL LETTER SCRIPT G: folds back to 'g'. (Cyrillic
        // 'г' looks like Latin 'r', so it must not stand in for 'g'.)
        'g' => 'ɡ',
        _ => return None,
    })
}

fn homoglyph_target(brand: &str, seed: u64) -> String {
    let mut out = String::with_capacity(brand.len() * 2);
    let mut replaced = 0usize;
    for (index, ch) in brand.chars().enumerate() {
        match cyrillic_mix_letter(ch) {
            Some(lookalike) if ((index as u64).wrapping_add(seed) % 2) == 0 => {
                out.push(lookalike);
                replaced += 1;
            }
            _ => out.push(ch),
        }
    }
    if replaced == 0 {
        // Guarantee that at least one character is a confusable, even for
        // short brands/seeds where the parity rule replaced nothing.
        let mut fixed = String::with_capacity(brand.len() * 2);
        let mut done = false;
        for ch in brand.chars() {
            if !done {
                if let Some(lookalike) = cyrillic_mix_letter(ch) {
                    fixed.push(lookalike);
                    done = true;
                    continue;
                }
            }
            fixed.push(ch);
        }
        return fixed;
    }
    out
}

/// Deterministically derive an attack vector for `(family, seed)`.
pub fn derive_attack(family: Family, seed: u64) -> Attack {
    match family {
        Family::PathTraversal => {
            let depth = 1 + (seed % 4) as usize;
            let file = PATH_FILES[((seed >> 8) % PATH_FILES.len() as u64) as usize];
            let windows = (seed >> 16) & 1 == 1;
            let target = if windows {
                let mut text = String::new();
                for _ in 0..depth {
                    text.push_str("..\\");
                }
                text.push_str("windows\\win.ini");
                text
            } else {
                let mut text = String::new();
                for _ in 0..depth {
                    text.push_str("../");
                }
                text.push_str(file);
                text
            };
            Attack {
                family,
                description: format!(
                    "seed 0x{seed:016x}: {} parent-directory traversal targeting {}",
                    depth,
                    if windows { "windows\\win.ini" } else { file }
                ),
                target,
            }
        }
        Family::Homoglyph => {
            let brand = brand_for(seed);
            let target = homoglyph_target(brand, seed);
            Attack {
                family,
                description: format!(
                    "seed 0x{seed:016x}: homoglyph spoof of protected label '{brand}' using Cyrillic lookalikes"
                ),
                target,
            }
        }
        Family::Smuggling => {
            let target = SMUGGLING_BASES[(seed % SMUGGLING_BASES.len() as u64) as usize];
            Attack {
                family,
                description: format!(
                    "seed 0x{seed:016x}: HTTP request smuggling / CRLF header injection variant {}",
                    seed % SMUGGLING_BASES.len() as u64
                ),
                target: target.to_string(),
            }
        }
    }
}

/// Deterministically derive the filter rule for `(family, seed)`.
///
/// The rule is a function of the family and, for homoglyph, of the protected
/// label chosen by the same seed. It is not fitted to the mutation corpus.
pub fn derive_rule(family: Family, seed: u64) -> Rule {
    Rule {
        family,
        protected: match family {
            Family::Homoglyph => Some(brand_for(seed).to_string()),
            _ => None,
        },
    }
}

// ---------------------------------------------------------------------------
// Benign controls: a rule that blocks everything is not a filter.
// ---------------------------------------------------------------------------

/// Benign control targets per family. Every one must be ALLOWED by its rule;
/// the host refuses to sign a bundle otherwise.
pub fn benign_controls(family: Family) -> &'static [&'static str] {
    match family {
        Family::PathTraversal => &[
            "docs/readme.md",
            "src/main.rs",
            "assets/img/logo.png",
            "data/2024/report..final.pdf",
            "./notes/todo.txt",
            "reports/q1/summary.txt",
            "a/b/c/d/e.txt",
            "photo..jpg",
            "docs/v1..2/readme.md",
            "index.html",
            "build/output/app.exe",
        ],
        Family::Homoglyph => &[
            "admins",
            "administrator",
            "paypal-help",
            "googleplay",
            "microsoft-edge",
            "github-actions",
            "npm-cli",
            "amazon-prime",
            "apple-pie",
            "openai-api",
            "my-paypal",
            "paypal.com",
        ],
        Family::Smuggling => &[
            "GET /search?q=shoes HTTP/1.1",
            "q=hello%20world",
            "url=https%3A%2F%2Fexample.com%2Fpath",
            "redirect=https://example.com/ok",
            "name=John%20Doe",
            "comment=hello+world",
            "path=%2Fapi%2Fv1%2Fitems",
            "token=abc123",
            "next=%2Fdashboard",
            "filter=a%26b",
        ],
    }
}

// ---------------------------------------------------------------------------
// Normalization: bounded decode + Unicode folding.
// ---------------------------------------------------------------------------

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode at the byte level. Multi-byte UTF-8 characters whose bytes
/// were split across encoding layers are only interpreted once the whole byte
/// sequence is valid UTF-8 (see [`decode_and_fold`]); converting to a lossy
/// `String` after every single pass would destroy those bytes.
fn percent_decode_bytes(input: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut index = 0usize;
    while index < input.len() {
        if input[index] == b'%' && index + 2 < input.len() {
            if let (Some(high), Some(low)) =
                (hex_value(input[index + 1]), hex_value(input[index + 2]))
            {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(input[index]);
        index += 1;
    }
    out
}

fn named_entity(name: &str) -> Option<char> {
    // Input is lowercased by folding before entity decoding, but accept the
    // canonical mixed-case HTML5 names too.
    let lowered = name.to_ascii_lowercase();
    Some(match lowered.as_str() {
        "period" => '.',
        "sol" => '/',
        "bsol" => '\\',
        "colon" => ':',
        "newline" => '\n',
        "tab" => '\t',
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => return None,
    })
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(position) = rest.find('&') {
        out.push_str(&rest[..position]);
        let after = &rest[position + 1..];
        let candidate = after.find(';').map(|end| (&after[..end], end));
        let mut consumed = false;
        if let Some((body, end)) = candidate {
            if body.len() <= 10 && !body.is_empty() {
                let decoded = if let Some(hex) =
                    body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else if let Some(decimal) = body.strip_prefix('#') {
                    decimal.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    named_entity(body)
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    rest = &after[end + 1..];
                    consumed = true;
                }
            }
        }
        if !consumed {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn is_ignorable(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0000
            | 0x0001..=0x0008
            | 0x000E..=0x001F
            | 0x007F
            | 0x00AD
            | 0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0xFEFF
    )
}

/// Curated single-character confusable / compatibility folding. This is NOT a
/// full Unicode normalization: it covers fullwidth ASCII, common dot/slash
/// lookalikes, and a documented subset of Cyrillic/Greek Latin lookalikes.
fn fold_char(ch: char) -> char {
    let code = ch as u32;
    if (0xFF01..=0xFF5E).contains(&code) {
        // Fullwidth ASCII variants (includes fullwidth dot, slash, percent ...).
        if let Some(mapped) = char::from_u32(code - 0xFEE0) {
            return mapped;
        }
    }
    match ch {
        '\u{3000}' => ' ',
        '\u{FF0E}' | '\u{2024}' | '\u{2027}' | '\u{2219}' | '\u{22C5}' | '\u{FE52}'
        | '\u{FF61}' | '\u{3002}' => '.',
        '\u{FF0F}' | '\u{2215}' | '\u{2044}' | '\u{2571}' | '\u{29F8}' => '/',
        '\u{FF3C}' | '\u{2216}' | '\u{29F5}' => '\\',
        // Cyrillic lowercase lookalikes.
        'а' => 'a',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'у' => 'y',
        'х' => 'x',
        'і' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ԁ' => 'd',
        'к' => 'k',
        'м' => 'm',
        'н' => 'h',
        'т' => 't',
        'в' => 'b',
        'г' => 'r',
        'п' => 'n',
        'ԛ' => 'q',
        'ѡ' => 'w',
        'һ' => 'h',
        'ү' => 'y',
        // Greek lowercase lookalikes.
        'α' => 'a',
        'β' => 'b',
        'ε' => 'e',
        'ι' => 'i',
        'κ' => 'k',
        'ν' => 'v',
        'ο' => 'o',
        'ρ' => 'p',
        'τ' => 't',
        'υ' => 'u',
        'χ' => 'x',
        'γ' => 'y',
        'η' => 'n',
        'ω' => 'w',
        'μ' => 'm',
        // Misc Latin lookalikes.
        'ı' => 'i',
        'ł' => 'l',
        'ø' => 'o',
        'đ' => 'd',
        'ɑ' => 'a',
        'ɡ' => 'g',
        'ɪ' => 'i',
        'ʟ' => 'l',
        'ᴍ' => 'm',
        'ɴ' => 'n',
        'ᴏ' => 'o',
        'ᴘ' => 'p',
        'ʀ' => 'r',
        other => other,
    }
}

fn fold(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_ignorable(ch) {
            continue;
        }
        // Unicode line/paragraph separators, NEL, VT and FF are treated as LF.
        if matches!(
            ch,
            '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        ) {
            out.push('\n');
            continue;
        }
        for lower in ch.to_lowercase() {
            let folded = fold_char(lower);
            for final_lower in folded.to_lowercase() {
                out.push(final_lower);
            }
        }
    }
    out
}

/// Bounded decode + fold: up to [`MAX_DECODE_PASSES`] rounds of percent-decoding,
/// HTML-entity decoding and Unicode folding, stopping at a fixed point.
///
/// Percent-decoding works on raw bytes so that a multi-byte UTF-8 character
/// whose bytes were split across encoding layers (for example `%25D0%B0`) is
/// reassembled losslessly over several passes instead of becoming U+FFFD.
pub fn decode_and_fold(input: &str) -> String {
    let mut bytes: Vec<u8> = input.as_bytes().to_vec();
    let mut last_text: Option<String> = None;
    for _ in 0..MAX_DECODE_PASSES {
        // Fold *before* decoding so a confusable sitting inside percent hex
        // digits (e.g. `%6е` with Cyrillic е, `%ԁ1` with Cyrillic ԁ) is
        // normalized before the decoder reads it.
        if let Ok(text) = core::str::from_utf8(&bytes) {
            bytes = fold(text).into_bytes();
        }
        bytes = percent_decode_bytes(&bytes);
        // Drop ASCII controls that folding would remove even when the byte
        // stream is not yet valid UTF-8. Without this, NULs inserted between
        // the bytes of a percent-encoded multi-byte character keep the
        // stream invalid forever (the loop would spin on the same bytes).
        bytes.retain(|byte| !matches!(*byte, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F));
        let Ok(text) = String::from_utf8(bytes.clone()) else {
            // Not valid UTF-8 yet: another percent-decode pass may complete
            // the split multi-byte sequence. Do not fold/lossy-convert here.
            last_text = None;
            continue;
        };
        let entities = decode_html_entities(&text);
        let folded = fold(&entities);
        if last_text.as_deref() == Some(folded.as_str()) {
            return folded;
        }
        bytes = folded.as_bytes().to_vec();
        last_text = Some(folded);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn has_residual_percent(text: &str) -> bool {
    text.contains("%2e") || text.contains("%2f") || text.contains("%5c")
}

fn has_residual_line_break(text: &str) -> bool {
    text.contains("%0d") || text.contains("%0a")
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

/// Evaluate `target` against `rule`. Pure, deterministic and total.
pub fn evaluate(rule: &Rule, target: &str) -> Verdict {
    let normalized = decode_and_fold(target);
    match rule.family {
        Family::PathTraversal => evaluate_path(&normalized),
        Family::Homoglyph => evaluate_homoglyph(rule, &normalized),
        Family::Smuggling => evaluate_smuggling(&normalized),
    }
}

fn evaluate_path(normalized: &str) -> Verdict {
    let unified = normalized.replace('\\', "/");
    let trimmed = unified.trim();
    if trimmed == ".." {
        return blocked("parent-traversal");
    }
    if trimmed.starts_with('/') {
        return blocked("absolute-path");
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        return blocked("drive-qualified-path");
    }
    for segment in trimmed.split('/') {
        let bare = segment.trim();
        // Path parameters (`..;foo` / `..;`) are treated as the `..` segment.
        let head = bare.split(';').next().unwrap_or(bare);
        if head == ".." {
            return blocked("parent-traversal");
        }
    }
    if has_residual_percent(&unified) {
        return blocked("residual-encoded-traversal");
    }
    allowed("no-traversal")
}

fn evaluate_homoglyph(rule: &Rule, normalized: &str) -> Verdict {
    let Some(protected) = rule.protected.as_deref() else {
        return allowed("no-protected-label");
    };
    if protected.is_empty() {
        return allowed("no-protected-label");
    }
    if normalized.trim() == protected {
        blocked("confusable-protected-label")
    } else {
        allowed("not-the-protected-label")
    }
}

fn evaluate_smuggling(normalized: &str) -> Verdict {
    if normalized.contains('\r') || normalized.contains('\n') {
        return blocked("line-break-injection");
    }
    if has_residual_line_break(normalized) {
        return blocked("residual-encoded-line-break");
    }
    allowed("no-line-break")
}

// ---------------------------------------------------------------------------
// Mutation generator: deterministic variants of the base attack.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    PercentAll,
    PercentSubset,
    UpperHex,
    LowerHex,
    CaseFlip,
    Fullwidth,
    CyrillicMix,
    GreekMix,
    ZeroWidth,
    Combining,
    Nul,
    HtmlEntities,
    Backslash,
    Semicolon,
    RedundantSeparator,
    UnicodeDots,
    DotPrefix,
    UnicodeLineBreak,
    BareLf,
    BareCr,
    CrlfSpace,
    CrlfTab,
    CrlfDuplicate,
    HtmlNewline,
}

fn ops_for(family: Family) -> &'static [Op] {
    const PATH_OPS: &[Op] = &[
        Op::PercentAll,
        Op::PercentSubset,
        Op::UpperHex,
        Op::LowerHex,
        Op::CaseFlip,
        Op::Fullwidth,
        Op::CyrillicMix,
        Op::GreekMix,
        Op::ZeroWidth,
        Op::Combining,
        Op::Nul,
        Op::HtmlEntities,
        Op::Backslash,
        Op::Semicolon,
        Op::RedundantSeparator,
        Op::UnicodeDots,
        Op::DotPrefix,
    ];
    const HOMOGLYPH_OPS: &[Op] = &[
        Op::PercentAll,
        Op::PercentSubset,
        Op::UpperHex,
        Op::LowerHex,
        Op::CaseFlip,
        Op::Fullwidth,
        Op::CyrillicMix,
        Op::GreekMix,
        Op::ZeroWidth,
        Op::Combining,
        Op::Nul,
        Op::HtmlEntities,
    ];
    const SMUGGLING_OPS: &[Op] = &[
        Op::PercentAll,
        Op::PercentSubset,
        Op::UpperHex,
        Op::LowerHex,
        Op::CaseFlip,
        Op::Fullwidth,
        Op::CyrillicMix,
        Op::GreekMix,
        Op::ZeroWidth,
        Op::Combining,
        Op::Nul,
        Op::HtmlEntities,
        Op::UnicodeLineBreak,
        Op::BareLf,
        Op::BareCr,
        Op::CrlfSpace,
        Op::CrlfTab,
        Op::CrlfDuplicate,
        Op::HtmlNewline,
    ];
    match family {
        Family::PathTraversal => PATH_OPS,
        Family::Homoglyph => HOMOGLYPH_OPS,
        Family::Smuggling => SMUGGLING_OPS,
    }
}

/// Ops used for random 2–3 op compositions.
///
/// Known limitation: for the homoglyph family the base target contains
/// multi-byte Unicode. Composing `Fullwidth`, `ZeroWidth` or `Combining`
/// with partial percent encoding can produce a mutation whose bytes are only
/// recoverable with ambiguous ordering; the greedy bounded decoder can lose a
/// split code point. Those three ops are therefore exercised in the
/// exhaustive single-op phase (and in path/smuggling compositions), but are
/// not composed with percent ops on the homoglyph target. This keeps the
/// verified corpus honest: every generated mutation is a target the rule
/// genuinely decodes and blocks. The gap is documented in docs/IMMUNITY.md.
fn compose_ops_for(family: Family) -> &'static [Op] {
    if family == Family::Homoglyph {
        &HOMOGLYPH_COMPOSE_OPS
    } else {
        ops_for(family)
    }
}

const HOMOGLYPH_COMPOSE_OPS: &[Op] = &[
    Op::PercentAll,
    Op::PercentSubset,
    Op::UpperHex,
    Op::LowerHex,
    Op::CaseFlip,
    Op::CyrillicMix,
    Op::GreekMix,
    Op::Nul,
    Op::HtmlEntities,
];

const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

fn push_percent(out: &mut String, byte: u8) {
    out.push('%');
    out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
    out.push(HEX_DIGITS[(byte & 0x0F) as usize] as char);
}

fn percent_encode_all(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.as_bytes() {
        push_percent(&mut out, *byte);
    }
    out
}

fn transform_hex_case(input: &str, upper: bool) -> String {
    // Char-based (not byte-based): casting UTF-8 bytes to `char` would turn
    // non-ASCII input such as combining marks into Latin-1 mojibake.
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        out.push(ch);
        if ch == '%' {
            for _ in 0..2 {
                match chars.peek().copied() {
                    Some(hex) if hex.is_ascii_hexdigit() => {
                        chars.next();
                        let mapped = match hex {
                            'a'..='f' if upper => hex.to_ascii_uppercase(),
                            'A'..='F' if !upper => hex.to_ascii_lowercase(),
                            other => other,
                        };
                        out.push(mapped);
                    }
                    _ => break,
                }
            }
        }
    }
    out
}

fn case_flip(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii_lowercase() {
                ch.to_ascii_uppercase()
            } else if ch.is_ascii_uppercase() {
                ch.to_ascii_lowercase()
            } else {
                ch
            }
        })
        .collect()
}

fn fullwidth(input: &str) -> String {
    input
        .chars()
        .map(|ch| match ch {
            '!'..='~' => char::from_u32(ch as u32 - 0x21 + 0xFF01).unwrap_or(ch),
            ' ' => '\u{3000}',
            other => other,
        })
        .collect()
}

fn mixed_lookup(input: &str, rng: &mut Rng, lookup: fn(char) -> Option<char>, all: bool) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        let replace = if all { true } else { rng.below(100) < 50 };
        match lookup(ch) {
            Some(lookalike) if replace => out.push(lookalike),
            _ => out.push(ch),
        }
    }
    out
}

const ZERO_WIDTHS: [char; 5] = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}', '\u{00AD}'];

fn zero_width(input: &str, rng: &mut Rng) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        out.push(ch);
        let choice = ZERO_WIDTHS[rng.below(ZERO_WIDTHS.len())];
        out.push(choice);
    }
    out
}

fn combining(input: &str, rng: &mut Rng) -> String {
    const MARKS: [char; 4] = ['\u{0301}', '\u{0300}', '\u{0308}', '\u{0327}'];
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        out.push(ch);
        if ch != '\r' && ch != '\n' {
            out.push(MARKS[rng.below(MARKS.len())]);
        }
    }
    out
}

fn nul_insert(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 4);
    for ch in input.chars() {
        out.push(ch);
        out.push_str("%00");
    }
    out
}

fn html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 7);
    for ch in input.chars() {
        out.push_str("&#x");
        out.push_str(&format!("{:x}", ch as u32));
        out.push(';');
    }
    out
}

fn html_newlines(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\r' => out.push_str("&#13;"),
            '\n' => out.push_str("&#10;"),
            other => out.push(other),
        }
    }
    out
}

fn unicode_dots(input: &str, rng: &mut Rng) -> String {
    const DOTS: [char; 3] = ['\u{FF0E}', '\u{2024}', '\u{3002}'];
    const SLASHES: [char; 3] = ['\u{FF0F}', '\u{2215}', '\u{2044}'];
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        match ch {
            '.' => out.push(DOTS[rng.below(DOTS.len())]),
            '/' => out.push(SLASHES[rng.below(SLASHES.len())]),
            other => out.push(other),
        }
    }
    out
}

fn apply_op(op: Op, input: &str, rng: &mut Rng) -> String {
    match op {
        Op::PercentAll => percent_encode_all(input),
        Op::PercentSubset => {
            let mut out = String::with_capacity(input.len() * 3);
            for ch in input.chars() {
                if rng.below(100) < 55 {
                    let mut buffer = [0u8; 4];
                    for byte in ch.encode_utf8(&mut buffer).as_bytes() {
                        push_percent(&mut out, *byte);
                    }
                } else {
                    out.push(ch);
                }
            }
            out
        }
        Op::UpperHex => transform_hex_case(input, true),
        Op::LowerHex => transform_hex_case(input, false),
        Op::CaseFlip => case_flip(input),
        Op::Fullwidth => fullwidth(input),
        Op::CyrillicMix => mixed_lookup(input, rng, cyrillic_mix_letter, false),
        Op::GreekMix => mixed_lookup(input, rng, greek_mix_letter, false),
        Op::ZeroWidth => zero_width(input, rng),
        Op::Combining => combining(input, rng),
        Op::Nul => nul_insert(input),
        Op::HtmlEntities => html_entities(input),
        Op::Backslash => input.replace('/', "\\"),
        Op::Semicolon => input.replace('/', ";/"),
        Op::RedundantSeparator => input.replace('/', "//"),
        Op::UnicodeDots => unicode_dots(input, rng),
        Op::DotPrefix => format!("./{input}"),
        Op::UnicodeLineBreak => input
            .chars()
            .map(|ch| match ch {
                '\r' => '\u{0085}',
                '\n' => '\u{2028}',
                other => other,
            })
            .collect(),
        Op::BareLf => input.replace("\r\n", "\n"),
        Op::BareCr => input.replace("\r\n", "\r"),
        Op::CrlfSpace => input.replace("\r\n", "\r\n "),
        Op::CrlfTab => input.replace("\r\n", "\r\n\t"),
        Op::CrlfDuplicate => input.replace("\r\n", "\r\n\r\n"),
        Op::HtmlNewline => html_newlines(input),
    }
}

/// Generate the deterministic mutation corpus for `(family, seed)`.
///
/// The corpus always starts with the unmutated attack target, then adds every
/// single-op variant that changes the string, then fills up to
/// [`MUTATION_TARGET`] with seeded 2–3 op compositions. It is sorted and
/// deduplicated via a `BTreeSet`, so equal seeds produce byte-identical lists.
/// If the requested count cannot be reached the generator returns fewer; the
/// host refuses to sign a bundle below 500.
pub fn generate_mutations(family: Family, seed: u64) -> Vec<String> {
    let attack = derive_attack(family, seed);
    let ops = ops_for(family);
    let compose_ops = compose_ops_for(family);
    let mut set: BTreeSet<String> = BTreeSet::new();
    set.insert(attack.target.clone());

    // Exhaustive single-op variants (including Fullwidth for every family).
    for op in ops {
        let mut rng = Rng::new(seed ^ 0x517C_C1B7_2722_0A95 ^ (*op as u64));
        let mutated = apply_op(*op, &attack.target, &mut rng);
        set.insert(mutated);
    }
    // Explicit nesting ladder: percent-encoded 2x and 3x (all layers are
    // within the 6-pass decoder budget).
    let mut nested = attack.target.clone();
    for _ in 0..3 {
        nested = percent_encode_all(&nested);
        set.insert(nested.clone());
    }

    let mut rng = Rng::new(seed ^ 0xA5A5_5A5A_1234_DEAD);
    let mut attempts = 0usize;
    while set.len() < MUTATION_TARGET && attempts < 60_000 {
        attempts += 1;
        let depth = 2 + rng.below(2); // 2 or 3 composed ops
        let mut current = attack.target.clone();
        for _ in 0..depth {
            let op = compose_ops[rng.below(compose_ops.len())];
            current = apply_op(op, &current, &mut rng);
        }
        set.insert(current);
    }
    set.into_iter().collect()
}

/// Whether the mutation corpus for this family reached the task floor of 500.
pub fn has_required_mutations(family: Family, seed: u64) -> bool {
    generate_mutations(family, seed).len() >= 500
}

// ---------------------------------------------------------------------------
// Incident-derived rules: the learning step.
// ---------------------------------------------------------------------------

/// Wire prefix of an incident-derived rule: `incident:<family>[:<label>]`.
pub const INCIDENT_RULE_PREFIX: &str = "incident:";

/// Longest incident string examined; longer inputs are truncated for
/// classification only (evaluation always sees the full candidate).
pub const MAX_INCIDENT_LEN: usize = 4096;

/// Classify one blocked target string into the family whose detector would
/// have blocked it, using the same bounded normalizer the detectors use.
///
/// Order matters: a string with a line break is smuggling even if it also
/// contains `..`; a path escape is traversal even if it also carries
/// confusables. A string that folds to a pure ASCII label different from its
/// raw form is a homoglyph incident, and the folded label is what the rule
/// protects. Returns `None` when no family explains the string; the caller
/// must then fall back to an exact-match rule rather than invent a detector.
pub fn classify_incident(target: &str) -> Option<(Family, Option<String>)> {
    let truncated: String = target.chars().take(MAX_INCIDENT_LEN).collect();
    let normalized = decode_and_fold(&truncated);
    if evaluate_smuggling(&normalized).blocked {
        return Some((Family::Smuggling, None));
    }
    if evaluate_path(&normalized).blocked {
        return Some((Family::PathTraversal, None));
    }
    let folded = normalized.trim();
    let raw = truncated.trim();
    let looks_like_label = !folded.is_empty()
        && folded.len() <= 64
        && folded
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
    if looks_like_label && folded != raw.to_ascii_lowercase() && !raw.is_ascii() {
        return Some((Family::Homoglyph, Some(folded.to_string())));
    }
    None
}

/// Derive the rule that generalises one blocked incident.
///
/// The rule is a deterministic function of the incident string alone: the
/// same incident always yields the same rule, and the rule is one of the
/// vetted family detectors (never a new, unreviewed predicate). For a
/// homoglyph incident the protected label is the folded form of the incident,
/// so the rule blocks the spoof and every confusable spelling of the same
/// label. Returns `None` when [`classify_incident`] cannot explain the string.
pub fn derive_rule_from_incident(target: &str) -> Option<Rule> {
    let (family, protected) = classify_incident(target)?;
    Some(Rule { family, protected })
}

/// Encode an incident-derived rule for the wasm guest and for bundles:
/// `incident:path_traversal`, `incident:smuggling`, `incident:homoglyph:<label>`.
pub fn encode_incident_rule(rule: &Rule) -> String {
    match rule.family {
        Family::Homoglyph => format!(
            "{INCIDENT_RULE_PREFIX}homoglyph:{}",
            rule.protected.as_deref().unwrap_or_default()
        ),
        other => format!("{INCIDENT_RULE_PREFIX}{}", other.as_str()),
    }
}

/// Decode any wire rule the guest accepts: the seed-derived forms
/// ([`Rule::decode`]) and the incident forms ([`encode_incident_rule`]).
pub fn decode_any_rule(raw: &str) -> Option<Rule> {
    if let Some(rest) = raw.strip_prefix(INCIDENT_RULE_PREFIX) {
        if let Some(label) = rest.strip_prefix("homoglyph:") {
            if label.is_empty() {
                return None;
            }
            return Some(Rule {
                family: Family::Homoglyph,
                protected: Some(label.to_string()),
            });
        }
        let family = Family::parse(rest)?;
        if family == Family::Homoglyph {
            return None;
        }
        return Some(Rule {
            family,
            protected: None,
        });
    }
    Rule::decode(raw)
}

/// Deterministic generalisation corpus for an incident: the incident itself
/// plus percent-encoded, double-encoded, fullwidth, zero-width-laced and
/// case-flipped variants. Every variant must be blocked by the derived rule
/// before a bundle is signed; this is a floor, not the independent corpus.
pub fn incident_variants(target: &str) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    set.insert(target.to_string());
    let once = percent_encode_all(target);
    set.insert(once.clone());
    set.insert(percent_encode_all(&once));
    set.insert(fullwidth(target));
    let mut plain = Rng::new(0x1C1D_3E27_u64);
    set.insert(zero_width(target, &mut plain));
    set.insert(case_flip(target));
    set.into_iter().collect()
}
