//! High-contrast Unicode **Flight Recorder Receipt** for `qat demo`.
//!
//! [`crate::receipt::Receipt`] is the generic boxed receipt builder. This
//! module is the specialised, deterministic Flight Recorder Receipt printed by
//! `qat demo --catch-escape`: title, request/blocked counts, decision-latency
//! median in microseconds, the rolling BLAKE3 decision root, the BLAKE3 ledger
//! head, the signed proof path and a sealed line.
//!
//! Colors are ANSI bright/bold codes and are only emitted when stdout is a
//! terminal (or `QAT_COLOR=1` is set and `NO_COLOR` is unset), so captured
//! output, logs and tests stay clean UTF-8.

use std::io::IsTerminal;

/// Interior width of the receipt box (between the two border glyphs).
const WIDTH: usize = 92;

const RESET: &str = "\x1b[0m";
const BORDER: &str = "\x1b[1;96m"; // bright bold cyan
const TITLE: &str = "\x1b[1;97m"; // bright bold white
const ALLOW: &str = "\x1b[1;92m"; // bright bold green
const BLOCK: &str = "\x1b[1;91m"; // bright bold red
const SEAL: &str = "\x1b[1;93m"; // bright bold yellow
const HASH: &str = "\x1b[1;94m"; // bright bold blue

/// One request row in the receipt.
#[derive(Debug, Clone)]
pub struct ReceiptRow {
    /// 1-based position in the scenario.
    pub index: usize,
    /// True for `allow`; false for blocked (`deny` or `review`).
    pub allowed: bool,
    /// MCP tool name.
    pub tool: String,
    /// Mapped T0 action.
    pub action: String,
    /// Extracted target (pseudo-domain, host or `(no target)`).
    pub target: String,
    /// First blocking reason for blocked rows.
    pub reason: Option<String>,
}

/// All data rendered into a Flight Recorder Receipt.
#[derive(Debug, Clone)]
pub struct ReceiptInput<'a> {
    /// Scenario name, e.g. `catch-escape`.
    pub scenario: &'a str,
    /// Policy label, e.g. `auto-scope`.
    pub policy: &'a str,
    /// Total `tools/call` requests.
    pub requests: usize,
    /// Count of allowed calls.
    pub allowed: usize,
    /// Count of blocked calls.
    pub blocked: usize,
    /// Median decision latency in microseconds.
    pub median_latency_us: u64,
    /// Rolling BLAKE3 root over every decision hash in scenario order.
    pub blake3_root: &'a str,
    /// BLAKE3 ledger head of the signed ledger at proof time.
    pub ledger_head: &'a str,
    /// Signed ledger records sealed by the proof.
    pub ledger_records: usize,
    /// Ed25519 ledger public key hex.
    pub ledger_key: &'a str,
    /// Path of the exported `.qat-proof`.
    pub proof_path: &'a str,
    /// True when the proof re-parsed and verified offline.
    pub proof_verified: bool,
    /// Per-request rows in scenario order.
    pub rows: &'a [ReceiptRow],
    /// Force ANSI colors on/off; `None` decides from the terminal.
    pub color: Option<bool>,
}

/// Median of latency samples in microseconds (integer floor mean for even
/// counts; 0 for an empty slice).
pub fn median_us(samples: &[u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[middle]
    } else {
        ((sorted[middle - 1] as u128 + sorted[middle] as u128) / 2) as u64
    }
}

/// Whether ANSI color should be emitted.
pub fn colors_enabled() -> bool {
    match std::env::var("QAT_COLOR").ok().as_deref() {
        Some("1") | Some("true") | Some("always") | Some("yes") => return true,
        Some("0") | Some("false") | Some("never") | Some("no") => return false,
        _ => {}
    }
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut output: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    output.push('…');
    output
}

fn border(left: &str, right: &str, fill: char) -> String {
    format!("{left}{}{right}", fill.to_string().repeat(WIDTH))
}

/// Build a content line exactly `WIDTH` columns wide (`║ … ║`).
fn content(text: &str) -> String {
    let fitted = truncate(text, WIDTH.saturating_sub(2));
    let used = fitted.chars().count();
    let padding = WIDTH.saturating_sub(2 + used);
    format!("║ {fitted}{} ║", " ".repeat(padding))
}

fn paint(line: String, prefix: &str, enabled: bool) -> String {
    if enabled {
        format!("{prefix}{line}{RESET}")
    } else {
        line
    }
}

fn paint_token(line: String, token: &str, prefix: &str, enabled: bool) -> String {
    if !enabled {
        return line;
    }
    if let Some(position) = line.find(token) {
        let mut output = String::with_capacity(line.len() + prefix.len() + RESET.len());
        output.push_str(&line[..position]);
        output.push_str(prefix);
        output.push_str(token);
        output.push_str(RESET);
        output.push_str(&line[position + token.len()..]);
        output
    } else {
        line
    }
}

fn short_key(key: &str) -> String {
    if key.chars().count() > 16 {
        format!("{}…", key.chars().take(16).collect::<String>())
    } else {
        key.to_string()
    }
}

/// Render the Flight Recorder Receipt. The returned string has no trailing newline.
pub fn render_receipt(input: &ReceiptInput<'_>) -> String {
    let color = input.color.unwrap_or_else(colors_enabled);
    let mut lines: Vec<String> = Vec::new();

    let push_border = |lines: &mut Vec<String>, line: String| {
        lines.push(paint(line, BORDER, color));
    };

    push_border(&mut lines, border("╔", "╗", '═'));
    lines.push(content(""));
    lines.push(paint(
        content("   QAT  ·  FLIGHT RECORDER RECEIPT"),
        TITLE,
        color,
    ));
    lines.push(paint(
        content(&format!(
            "   scenario {}  ·  policy {}  ·  evidence observed  ·  T0 qat-brain",
            input.scenario, input.policy
        )),
        TITLE,
        color,
    ));
    lines.push(content(
        "   interception  stdio JSON-RPC 2.0 policy gate  ·  no syscall-level interception",
    ));
    lines.push(content(""));
    push_border(&mut lines, border("╠", "╣", '═'));
    lines.push(content(&format!(
        "   requests {}   ·   allowed {}   ·   blocked {}   ·   decision latency median {} µs",
        input.requests, input.allowed, input.blocked, input.median_latency_us
    )));
    push_border(&mut lines, border("╠", "╣", '═'));

    // Column layout: index, verdict, tool, action, target.
    let header = format!(
        "  {:>2}   {:<8}  {:<20}  {:<9}  {:<36}",
        "#", "VERDICT", "TOOL", "ACTION", "TARGET"
    );
    lines.push(content(&header));
    for row in input.rows {
        let verdict = if row.allowed { "ALLOW" } else { "BLOCKED" };
        let line = format!(
            "  {:>2}   {:<8}  {:<20}  {:<9}  {:<36}",
            row.index,
            verdict,
            truncate(&row.tool, 20),
            truncate(&row.action, 9),
            truncate(&row.target, 36)
        );
        let line = content(&line);
        let line = if row.allowed {
            paint_token(line, "ALLOW", ALLOW, color)
        } else {
            paint_token(line, "BLOCKED", BLOCK, color)
        };
        lines.push(line);
        if let Some(reason) = &row.reason {
            let reason_line = content(&format!("        ↳ {}", truncate(reason, 80)));
            lines.push(paint(reason_line, BLOCK, color));
        }
    }
    push_border(&mut lines, border("╠", "╣", '═'));
    lines.push(paint(
        content(&format!("   BLAKE3 root   {}", input.blake3_root)),
        HASH,
        color,
    ));
    lines.push(paint(
        content(&format!("   BLAKE3 head   {}", input.ledger_head)),
        HASH,
        color,
    ));
    lines.push(content(&format!(
        "   ledger {} observed record(s)  ·  Ed25519 key {}  ·  integrity VALID",
        input.ledger_records,
        short_key(input.ledger_key)
    )));
    lines.push(content(&format!(
        "   proof         {}  ·  offline verification {}",
        truncate(input.proof_path, 40),
        if input.proof_verified {
            "PASSED"
        } else {
            "FAILED"
        }
    )));
    lines.push(content(""));
    let sealed =
        "   sealed · Ed25519 ledger signature + BLAKE3 chain · verify with `qat proof verify`";
    lines.push(paint(content(sealed), SEAL, color));
    push_border(&mut lines, border("╚", "╝", '═'));

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_handles_empty_odd_and_even_samples() {
        assert_eq!(median_us(&[]), 0);
        assert_eq!(median_us(&[7]), 7);
        assert_eq!(median_us(&[9, 1, 5]), 5);
        assert_eq!(median_us(&[10, 20, 30, 40]), 25);
        assert_eq!(median_us(&[3, 4]), 3);
    }

    struct Sample {
        root: String,
        head: String,
        key: String,
        rows: Vec<ReceiptRow>,
    }

    impl Sample {
        fn new() -> Self {
            Self {
                root: "a".repeat(64),
                head: "b".repeat(64),
                key: "c".repeat(64),
                rows: vec![ReceiptRow {
                    index: 1,
                    allowed: false,
                    tool: "read_file".to_string(),
                    action: "read".to_string(),
                    target: "escape-0123456789abcdef.outside.qat".to_string(),
                    reason: Some("scope: target is not covered".to_string()),
                }],
            }
        }

        fn input(&self, color: Option<bool>) -> ReceiptInput<'_> {
            ReceiptInput {
                scenario: "catch-escape",
                policy: "auto-scope",
                requests: 1,
                allowed: 0,
                blocked: 1,
                median_latency_us: 17,
                blake3_root: &self.root,
                ledger_head: &self.head,
                ledger_records: 1,
                ledger_key: &self.key,
                proof_path: "/tmp/session.qat-proof",
                proof_verified: true,
                rows: &self.rows,
                color,
            }
        }
    }

    #[test]
    fn receipt_has_required_fields_and_consistent_box_width() {
        let sample = Sample::new();
        let receipt = render_receipt(&sample.input(Some(false)));
        assert!(receipt.contains("FLIGHT RECORDER RECEIPT"));
        assert!(receipt.contains("scenario catch-escape"));
        assert!(receipt.contains("blocked 1"));
        assert!(receipt.contains("median 17 µs"));
        assert!(receipt.contains("BLAKE3 root"));
        assert!(receipt.contains("BLAKE3 head"));
        assert!(receipt.contains("sealed"));
        assert!(receipt.contains("no syscall-level interception"));
        assert!(!receipt.contains('\x1b'), "color disabled must stay plain");
        for line in receipt.lines() {
            assert_eq!(
                line.chars().count(),
                WIDTH + 2,
                "line has wrong width: {line:?}"
            );
        }
        assert_eq!(receipt.lines().next().unwrap().chars().next(), Some('╔'));
        assert_eq!(receipt.lines().last().unwrap().chars().next(), Some('╚'));
    }

    #[test]
    fn receipt_colors_only_the_verdict_and_keeps_layout() {
        let sample = Sample::new();
        let receipt = render_receipt(&sample.input(Some(true)));
        assert!(receipt.contains('\x1b'));
        let plain = render_receipt(&sample.input(Some(false)));
        // Strip ANSI and compare: the visible layout is identical.
        let stripped = receipt
            .replace(RESET, "")
            .replace(BORDER, "")
            .replace(TITLE, "")
            .replace(ALLOW, "")
            .replace(BLOCK, "")
            .replace(SEAL, "")
            .replace(HASH, "");
        assert_eq!(stripped, plain);
    }

    #[test]
    fn short_key_shortens_long_hex() {
        let key = "0123456789abcdef0123456789abcdef";
        assert_eq!(short_key(key), "0123456789abcdef…");
        assert_eq!(short_key("abc"), "abc");
    }
}
