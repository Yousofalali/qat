//! Control-flow and call-graph extraction from zword typed-C pseudocode.
//!
//! zword emits structured C for most functions. When its structuring step leaves
//! a function unstructured it prints blocks as `L_<hex>:` labels and transfers
//! as `goto L_<hex>;`, with unresolved indirect destinations recorded in a
//! trailing `/* inferred destinations: ... */` comment. Direct calls appear as
//! ordinary C calls (`take(&local)`), generic calls as `call(0x...)`. This
//! module derives a block graph and a caller/callee graph from exactly that
//! text; it never invents a node that is not present in the pseudocode.

use serde::{Deserialize, Serialize};

/// One basic block recovered from zword pseudocode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfgBlock {
    /// Zero-based order of appearance in the pseudocode.
    pub id: usize,
    /// Label printed by zword (`L_<hex>`) or `entry` for a single structured block.
    pub label: String,
    /// Virtual address parsed from the label, when the label carries one.
    pub address: Option<String>,
    /// Pseudocode lines that belong to this block, without the label line.
    pub text: String,
    /// Labels reached by `goto`, inferred indirect destinations, or fallthrough.
    pub successors: Vec<String>,
}

/// Control-flow graph derived from one function's pseudocode.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cfg {
    /// Label of the entry block (`entry` or the first `L_*` label).
    pub entry: Option<String>,
    /// Blocks in printed order.
    pub blocks: Vec<CfgBlock>,
}

/// A directed call-graph edge derived from pseudocode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallEdge {
    /// Enclosing function name.
    pub caller: String,
    /// Callee name, `sub_<hex>` for `call(0x...)`, or `indirect(<expr>)`.
    pub callee: String,
    /// True for generic `call(...)` edges whose target was not a direct name.
    pub inferred: bool,
}

/// Caller/callee graph for one decompiled function.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallGraph {
    /// The caller first, then callees in first-seen order.
    pub nodes: Vec<String>,
    /// Deduplicated edges in first-seen order.
    pub edges: Vec<CallEdge>,
}

impl Cfg {
    /// Build a CFG from zword pseudocode.
    ///
    /// * Labeled output: each `L_<hex>:` starts a block; `goto` targets,
    ///   `jump_indirect` inferred destinations, and non-terminal fallthrough are
    ///   recorded as successors.
    /// * Structured output without labels: one block named `entry`.
    pub fn from_pseudocode(pseudocode: &str, address: Option<&str>) -> Self {
        let lines: Vec<&str> = pseudocode.lines().collect();
        let mut labels: Vec<(usize, String, String)> = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            if let Some((label, inline)) = split_label(line) {
                labels.push((index, label, inline.trim().to_string()));
            }
        }

        if labels.is_empty() {
            let text = pseudocode.trim();
            if text.is_empty() {
                return Cfg::default();
            }
            return Cfg {
                entry: Some("entry".to_string()),
                blocks: vec![CfgBlock {
                    id: 0,
                    label: "entry".to_string(),
                    address: address.map(ToString::to_string),
                    text: text.to_string(),
                    successors: Vec::new(),
                }],
            };
        }

        let mut blocks: Vec<CfgBlock> = Vec::new();
        let first_label_line = labels[0].0;

        // Content before the first label: drop the function signature and a
        // lone entry trampoline `goto L_x;`; keep real statements as an entry block.
        let preamble: Vec<&str> = lines[..first_label_line].to_vec();
        let (preamble_text, preamble_goto) = preamble_block(&preamble);
        let mut entry_block: Option<usize> = None;
        if !preamble_text.is_empty() {
            let label = "entry".to_string();
            let successors = successor_labels(&preamble_text, &label);
            entry_block = Some(blocks.len());
            blocks.push(CfgBlock {
                id: blocks.len(),
                label,
                address: address.map(ToString::to_string),
                text: preamble_text,
                successors,
            });
        }

        let mut next_label_after_preamble = preamble_goto;
        for (position, (line_index, label, inline)) in labels.iter().enumerate() {
            let end = labels
                .get(position + 1)
                .map(|(index, _, _)| *index)
                .unwrap_or(lines.len());
            let mut body: Vec<&str> = Vec::new();
            if !inline.is_empty() {
                body.push(inline.as_str());
            }
            body.extend_from_slice(&lines[line_index + 1..end]);
            let is_last = position + 1 == labels.len();
            let text = if is_last {
                crate::util::trim_block_text(&body)
            } else {
                body.iter()
                    .map(|line| line.trim_end())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .trim()
                    .to_string()
            };
            let mut successors = successor_labels(&text, label);
            if !is_last && block_falls_through(&text) {
                // Fallthrough to the next printed block.
                let next = labels[position + 1].1.clone();
                if !successors.contains(&next) {
                    successors.push(next);
                }
            }
            blocks.push(CfgBlock {
                id: blocks.len(),
                label: label.clone(),
                address: label_address(label),
                text,
                successors,
            });
            if next_label_after_preamble.is_none() && entry_block.is_none() {
                next_label_after_preamble = Some(label.clone());
            }
        }

        let entry = if entry_block.is_some() {
            Some("entry".to_string())
        } else {
            next_label_after_preamble
        };

        Cfg { entry, blocks }
    }

    /// Find a block by label.
    pub fn block(&self, label: &str) -> Option<&CfgBlock> {
        self.blocks.iter().find(|block| block.label == label)
    }

    /// True when nothing was extracted (for example a `not_found` answer).
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Labels reachable in one step from `label`.
    pub fn successors_of(&self, label: &str) -> &[String] {
        self.block(label)
            .map(|block| block.successors.as_slice())
            .unwrap_or(&[])
    }
}

impl CallGraph {
    /// Extract direct and generic calls from `pseudocode` attributed to `caller`.
    ///
    /// Comments and string literals are removed before scanning. C keywords and
    /// zword's `__`-prefixed intrinsic helpers are not program functions and are
    /// not emitted as callees. The caller is always the first node when any
    /// pseudocode is present.
    pub fn from_pseudocode(pseudocode: &str, caller: &str) -> Self {
        let caller_name = if caller.trim().is_empty() {
            "entry".to_string()
        } else {
            caller.trim().to_string()
        };
        let mut graph = CallGraph::default();
        if pseudocode.trim().is_empty() {
            return graph;
        }
        graph.nodes.push(caller_name.clone());

        let sanitized = sanitize_c(pseudocode);
        let scan_start = sanitized.find('{').map(|index| index + 1).unwrap_or(0);
        let scan = &sanitized[scan_start..];
        let bytes = scan.as_bytes();
        let mut index = 0usize;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte == b'_' || byte.is_ascii_alphabetic() {
                let start = index;
                index += 1;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric()
                        || bytes[index] == b'_'
                        || bytes[index] == b'$')
                {
                    index += 1;
                }
                let ident = &scan[start..index];
                let mut probe = index;
                while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
                    probe += 1;
                }
                if probe < bytes.len() && bytes[probe] == b'(' {
                    if ident == "call" {
                        if let Some(close) = matching_paren(scan, probe) {
                            let argument = scan[probe + 1..close].trim();
                            let callee = generic_call_target(argument);
                            graph.push_edge(&caller_name, &callee, true);
                        }
                    } else if !is_language_keyword(ident) && !is_zword_intrinsic(ident) {
                        graph.push_edge(&caller_name, ident, false);
                    }
                }
                continue;
            }
            index += 1;
        }
        graph
    }

    fn push_edge(&mut self, caller: &str, callee: &str, inferred: bool) {
        let callee = callee.trim();
        if callee.is_empty() {
            return;
        }
        if !self.nodes.iter().any(|node| node == callee) {
            self.nodes.push(callee.to_string());
        }
        let edge = CallEdge {
            caller: caller.to_string(),
            callee: callee.to_string(),
            inferred,
        };
        if !self.edges.contains(&edge) {
            self.edges.push(edge);
        }
    }

    /// Add a known edge (used when merging callers/callees answers from zword).
    pub fn add_edge(&mut self, caller: &str, callee: &str, inferred: bool) {
        if !self.nodes.iter().any(|node| node == caller) {
            self.nodes.push(caller.to_string());
        }
        self.push_edge(caller, callee, inferred);
    }

    /// Callees recorded for `caller`.
    pub fn callees_of(&self, caller: &str) -> Vec<&str> {
        self.edges
            .iter()
            .filter(|edge| edge.caller == caller)
            .map(|edge| edge.callee.as_str())
            .collect()
    }

    /// Callers recorded for `callee`.
    pub fn callers_of(&self, callee: &str) -> Vec<&str> {
        self.edges
            .iter()
            .filter(|edge| edge.callee == callee)
            .map(|edge| edge.caller.as_str())
            .collect()
    }

    /// True when nothing was extracted.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.edges.is_empty()
    }
}

fn split_label(line: &str) -> Option<(String, &str)> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix("L_")?;
    let colon = rest.find(':')?;
    let hex = &rest[..colon];
    if hex.is_empty() || !hex.chars().all(|character| character.is_ascii_hexdigit()) {
        return None;
    }
    Some((
        format!("L_{}", hex.to_ascii_lowercase()),
        &rest[colon + 1..],
    ))
}

fn normalize_label(token: &str) -> Option<String> {
    let token = token.trim().trim_end_matches(';').trim();
    let rest = token.strip_prefix("L_")?;
    if rest.is_empty() || !rest.chars().all(|character| character.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("L_{}", rest.to_ascii_lowercase()))
}

fn label_address(label: &str) -> Option<String> {
    label
        .strip_prefix("L_")
        .map(|hex| format!("0x{}", hex.to_ascii_lowercase()))
}

fn signature_like(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.ends_with('{') || !trimmed.contains('(') || trimmed.contains(';') {
        return false;
    }
    let first_word = trimmed.split_whitespace().next().unwrap_or("");
    !matches!(
        first_word,
        "if" | "for" | "while" | "switch" | "do" | "else"
    )
}

fn preamble_block(lines: &[&str]) -> (String, Option<String>) {
    let mut content: Vec<&str> = Vec::new();
    let mut signature_seen = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !signature_seen && signature_like(trimmed) {
            signature_seen = true;
            continue;
        }
        content.push(line);
    }
    if content.is_empty() {
        return (String::new(), None);
    }
    let sanitized = sanitize_c(&content.join("\n"));
    let gotos = goto_targets(&sanitized);
    if gotos.len() == 1
        && !content.iter().any(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("goto ") && trimmed != "{" && trimmed != "}"
        })
    {
        return (String::new(), gotos.into_iter().next());
    }
    let text = content
        .iter()
        .map(|line| line.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string();
    let entry_goto = gotos.into_iter().next();
    (text, entry_goto)
}

fn successor_labels(text: &str, own_label: &str) -> Vec<String> {
    let sanitized = sanitize_c(text);
    let mut successors: Vec<String> = Vec::new();
    for target in goto_targets(&sanitized) {
        if target != own_label && !successors.contains(&target) {
            successors.push(target);
        }
    }
    for target in indirect_targets(text) {
        if target != own_label && !successors.contains(&target) {
            successors.push(target);
        }
    }
    successors
}

fn goto_targets(sanitized: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut cursor = 0usize;
    while let Some(relative) = sanitized[cursor..].find("goto") {
        let position = cursor + relative;
        let boundary_ok = sanitized[..position]
            .chars()
            .next_back()
            .map(|character| !(character.is_ascii_alphanumeric() || character == '_'))
            .unwrap_or(true);
        let after = &sanitized[position + 4..];
        let bytes = after.as_bytes();
        let mut probe = 0usize;
        while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
            probe += 1;
        }
        if boundary_ok && probe > 0 {
            let start = probe;
            while probe < bytes.len()
                && (bytes[probe].is_ascii_alphanumeric() || bytes[probe] == b'_')
            {
                probe += 1;
            }
            if let Some(label) = normalize_label(&after[start..probe]) {
                if !targets.contains(&label) {
                    targets.push(label);
                }
            }
        }
        cursor = position + 4;
    }
    targets
}

fn indirect_targets(text: &str) -> Vec<String> {
    let marker = "inferred destinations:";
    let mut targets = Vec::new();
    for line in text.lines() {
        let Some(position) = line.find(marker) else {
            continue;
        };
        let rest = &line[position + marker.len()..];
        let end = rest.find("*/").unwrap_or(rest.len());
        for token in rest[..end].split(',') {
            if let Some(label) = normalize_label(token) {
                if !targets.contains(&label) {
                    targets.push(label);
                }
            }
        }
    }
    targets
}

/// Heuristic: does control fall out of the end of this block?
fn block_falls_through(text: &str) -> bool {
    let sanitized = sanitize_c(text);
    let Some(last_raw) = sanitized.lines().rev().find(|line| !line.trim().is_empty()) else {
        return true;
    };
    let last = last_raw.trim();
    if last.ends_with('}') {
        return true;
    }
    let statement = last.trim_end_matches(';').trim();
    if statement.is_empty() {
        return true;
    }
    if !goto_targets(last).is_empty() {
        let conditional =
            statement.starts_with("if") || statement.contains("if (") || statement.contains("if(");
        return conditional;
    }
    !(statement.starts_with("return")
        || statement == "break"
        || statement == "continue"
        || statement.starts_with("jump_indirect")
        || statement.starts_with("jump_unrecovered")
        || statement.starts_with("x86_syscall")
        || statement.starts_with("aarch64_syscall")
        || statement.starts_with("arm32_syscall")
        || statement.starts_with("mips_syscall")
        || statement.starts_with("riscv_syscall"))
}

/// Replace comments with spaces and the contents of string/char literals with
/// spaces so call and label discovery never fires on prose.
pub(crate) fn sanitize_c(text: &str) -> String {
    let characters: Vec<char> = text.chars().collect();
    let length = characters.len();
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < length {
        let current = characters[index];
        if current == '/' && index + 1 < length && characters[index + 1] == '/' {
            index += 2;
            while index < length && characters[index] != '\n' {
                index += 1;
            }
            out.push(' ');
        } else if current == '/' && index + 1 < length && characters[index + 1] == '*' {
            index += 2;
            while index + 1 < length && !(characters[index] == '*' && characters[index + 1] == '/')
            {
                if characters[index] == '\n' {
                    out.push('\n');
                }
                index += 1;
            }
            index = (index + 2).min(length);
            out.push(' ');
        } else if current == '"' || current == '\'' {
            let quote = current;
            out.push(' ');
            index += 1;
            while index < length {
                if characters[index] == '\\' {
                    index += 2;
                    continue;
                }
                if characters[index] == quote {
                    index += 1;
                    break;
                }
                if characters[index] == '\n' {
                    out.push('\n');
                }
                index += 1;
            }
            out.push(' ');
        } else {
            out.push(current);
            index += 1;
        }
    }
    out
}

fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

fn generic_call_target(argument: &str) -> String {
    let compact = argument.split_whitespace().collect::<Vec<_>>().join(" ");
    if let Some(hex) = compact.strip_prefix("0x") {
        if !hex.is_empty() && hex.chars().all(|character| character.is_ascii_hexdigit()) {
            return format!("sub_{}", hex.to_ascii_lowercase());
        }
    }
    if compact.is_empty() {
        "call".to_string()
    } else {
        format!("indirect({})", crate::util::excerpt(&compact, 64))
    }
}

fn is_language_keyword(identifier: &str) -> bool {
    matches!(
        identifier,
        "if" | "else"
            | "while"
            | "for"
            | "do"
            | "switch"
            | "case"
            | "return"
            | "sizeof"
            | "_Alignof"
            | "alignof"
            | "typeof"
            | "defined"
            | "goto"
            | "static"
            | "const"
            | "volatile"
            | "restrict"
            | "inline"
            | "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "unsigned"
            | "signed"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
            | "_Bool"
            | "_Static_assert"
            | "offsetof"
            | "va_arg"
            | "va_start"
            | "va_end"
            | "function"
    )
}

fn is_zword_intrinsic(identifier: &str) -> bool {
    identifier.starts_with("__")
        || matches!(
            identifier,
            "jump_indirect"
                | "jump_unrecovered"
                | "unknown_block"
                | "unknown_value"
                | "live_in"
                | "phi"
                | "x86_syscall"
                | "aarch64_syscall"
                | "arm32_syscall"
                | "mips_syscall"
                | "riscv_syscall"
                | "syscall"
                | "memory"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_removes_comments_and_literals_but_keeps_newlines() {
        let text = "v = foo(1); // bar(2)\n/* baz(3)\nqux(4) */ x = \"str()\";\n'c'";
        let clean = sanitize_c(text);
        assert!(!clean.contains("bar"));
        assert!(!clean.contains("baz"));
        assert!(!clean.contains("qux"));
        assert!(!clean.contains("str()"));
        assert!(clean.contains("foo(1)"));
        assert!(clean.contains("x ="));
    }
}
