//! Box-drawing receipts for human-facing CLI output.
//!
//! The renderer is deliberately plain: no ANSI colour, no terminal probing, so
//! a receipt can be pasted into a log or an evidence file unchanged. Values
//! are wrapped at a fixed width; every rendered line has the same visual
//! width, so the box stays closed.

/// Maximum number of characters of content inside the box borders.
const MAX_CONTENT: usize = 100;
/// Minimum number of characters of content inside the box borders.
const MIN_CONTENT: usize = 68;

enum Line {
    Divider,
    Row { label: String, value: String },
    Note(String),
    Blank,
}

/// A small builder for a boxed receipt.
pub struct Receipt {
    title: String,
    subtitle: Option<String>,
    lines: Vec<Line>,
}

impl Receipt {
    /// Start a receipt with a title shown in the header.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            subtitle: None,
            lines: Vec::new(),
        }
    }

    /// Set the single header subtitle line.
    pub fn subtitle(&mut self, text: impl Into<String>) -> &mut Self {
        self.subtitle = Some(text.into());
        self
    }

    /// Draw a horizontal divider inside the box.
    pub fn divider(&mut self) -> &mut Self {
        self.lines.push(Line::Divider);
        self
    }

    /// Add a `label  value` row. Long values wrap onto continuation lines.
    pub fn row(&mut self, label: &str, value: impl Into<String>) -> &mut Self {
        self.lines.push(Line::Row {
            label: label.to_string(),
            value: value.into(),
        });
        self
    }

    /// Add an unlabelled line of text.
    pub fn note(&mut self, text: impl Into<String>) -> &mut Self {
        self.lines.push(Line::Note(text.into()));
        self
    }

    /// Add an empty line.
    pub fn blank(&mut self) -> &mut Self {
        self.lines.push(Line::Blank);
        self
    }

    /// Render the complete receipt, including a trailing newline.
    pub fn render(&self) -> String {
        let label_width = self
            .lines
            .iter()
            .filter_map(|line| match line {
                Line::Row { label, .. } => Some(display_width(label)),
                _ => None,
            })
            .max()
            .unwrap_or(0)
            .min(14);

        let mut content: Vec<String> = Vec::new();
        content.push(format!("  {}", sanitize(&self.title)));
        if let Some(subtitle) = &self.subtitle {
            for chunk in wrap_text(&sanitize(subtitle), MAX_CONTENT.saturating_sub(2)) {
                content.push(format!("  {chunk}"));
            }
        }
        for line in &self.lines {
            match line {
                Line::Divider => content.push(DIVIDER_MARKER.to_string()),
                Line::Blank => content.push(String::new()),
                Line::Note(text) => {
                    for chunk in wrap_text(&sanitize(text), MAX_CONTENT.saturating_sub(2)) {
                        content.push(format!("  {chunk}"));
                    }
                }
                Line::Row { label, value } => {
                    let label = sanitize(label);
                    let value = sanitize(value);
                    let prefix = format!(
                        "  {}{}  ",
                        label,
                        " ".repeat(label_width.saturating_sub(display_width(&label)))
                    );
                    let value_width = MAX_CONTENT.saturating_sub(display_width(&prefix)).max(16);
                    let chunks = wrap_text(&value, value_width);
                    let indent = " ".repeat(display_width(&prefix));
                    for (index, chunk) in chunks.iter().enumerate() {
                        if index == 0 {
                            content.push(format!("{prefix}{chunk}"));
                        } else {
                            content.push(format!("{indent}{chunk}"));
                        }
                    }
                }
            }
        }

        let width = content
            .iter()
            .filter(|line| line.as_str() != DIVIDER_MARKER)
            .map(|line| display_width(line))
            .max()
            .unwrap_or(MIN_CONTENT)
            .max(MIN_CONTENT);
        let inner = width + 4;
        let mut out = String::new();
        out.push('╭');
        out.push_str(&"─".repeat(inner));
        out.push_str("╮\n");
        for line in &content {
            if line.as_str() == DIVIDER_MARKER {
                out.push('├');
                out.push_str(&"─".repeat(inner));
                out.push_str("┤\n");
            } else {
                let pad = width.saturating_sub(display_width(line));
                out.push_str("│  ");
                out.push_str(line);
                out.push_str(&" ".repeat(pad));
                out.push_str("  │\n");
            }
        }
        out.push('╰');
        out.push_str(&"─".repeat(inner));
        out.push_str("╯\n");
        out
    }
}

const DIVIDER_MARKER: &str = "\u{0}divider";

fn display_width(text: &str) -> usize {
    text.chars().count()
}

fn sanitize(text: &str) -> String {
    text.replace('\r', " ")
        .replace('\t', " ")
        .replace('\u{0}', "")
        .chars()
        .map(|ch| {
            if ch.is_control() && ch != '\n' {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

/// Wrap text to at most `width` characters per line.
///
/// Explicit newlines start a new line. Whitespace-delimited words are kept
/// together when they fit; a word longer than the width (a hash, a long path)
/// is hard-split.
fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let words: Vec<&str> = raw_line.split_whitespace().collect();
        if words.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut current = String::new();
        for word in words {
            let word_width = display_width(word);
            if current.is_empty() {
                if word_width <= width {
                    current.push_str(word);
                } else {
                    let chars: Vec<char> = word.chars().collect();
                    for chunk in chars.chunks(width) {
                        let piece: String = chunk.iter().collect();
                        if piece.chars().count() == width {
                            lines.push(piece);
                        } else {
                            current = piece;
                        }
                    }
                }
            } else if display_width(&current) + 1 + word_width <= width {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(std::mem::take(&mut current));
                if word_width <= width {
                    current.push_str(word);
                } else {
                    let chars: Vec<char> = word.chars().collect();
                    for chunk in chars.chunks(width) {
                        let piece: String = chunk.iter().collect();
                        if piece.chars().count() == width {
                            lines.push(piece);
                        } else {
                            current = piece;
                        }
                    }
                }
            }
        }
        if !current.is_empty() {
            lines.push(current);
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_lines_all_have_the_same_width() {
        let mut receipt = Receipt::new("QAT · TEST RECEIPT");
        receipt.subtitle("a subtitle that is short");
        receipt.divider();
        receipt.row("verdict", "VERIFIED");
        receipt.row("root hash", "a".repeat(64));
        receipt.row(
            "long value",
            "this is a deliberately long value that has to wrap across several lines to stay inside the receipt",
        );
        receipt.note("qat proof verify demo.qat-proof");
        let text = receipt.render();
        let widths: Vec<usize> = text
            .lines()
            .filter(|line| !line.starts_with('├'))
            .map(display_width)
            .collect();
        assert!(widths.len() > 6);
        assert!(
            widths.windows(2).all(|pair| pair[0] == pair[1]),
            "ragged receipt: {text}"
        );
        assert!(text.contains("VERIFIED"));
        assert!(text.contains(&"a".repeat(64)));
        assert!(text.starts_with('╭'));
        assert!(text.trim_end().ends_with('╯'));
    }

    #[test]
    fn receipt_escapes_control_characters_and_newlines() {
        let mut receipt = Receipt::new("QAT · CONTROL");
        receipt.row("value", "line one\nline two\twith tab");
        let text = receipt.render();
        // Every content line inside the box is still a single line; the value
        // wrap starts a continuation row rather than breaking the border.
        assert!(text.contains("line one"));
        assert!(text.contains("line two with tab"));
        assert!(!text.contains('\t'));
    }

    #[test]
    fn wrap_text_keeps_short_text_intact_and_hard_splits_long_tokens() {
        assert_eq!(wrap_text("hello world", 40), vec!["hello world"]);
        let wrapped = wrap_text(&"x".repeat(25), 10);
        assert_eq!(wrapped, vec!["xxxxxxxxxx", "xxxxxxxxxx", "xxxxx"]);
        assert_eq!(wrap_text("", 10), vec![""]);
    }
}
