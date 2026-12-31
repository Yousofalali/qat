//! Parsing and fingerprinting of the target command.
//!
//! QAT Probe never invokes a shell for `--target`. The command line is split
//! into an argv vector and passed directly to `std::process::Command` (or to
//! `qat-sandbox`). A quoted argument is required for paths containing spaces.
//!
//! Quoting rules (deliberately small and documented):
//!
//! * whitespace outside quotes separates arguments;
//! * `'...'` is literal (no escapes);
//! * inside `"..."`, `\\` becomes `\` and `\"` becomes `"`; every other
//!   backslash is literal (so `"C:\servers\mcp.exe"` works on Windows);
//! * outside quotes, a backslash is literal (so unquoted `C:\servers\mcp.exe`
//!   works too).

use anyhow::{bail, Result};
use qat_ledger::canonical_json;
use serde_json::json;

use crate::util::sha256_hex;

/// A parsed target argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetCommand {
    /// Program name or path.
    pub program: String,
    /// Arguments after the program.
    pub args: Vec<String>,
}

impl TargetCommand {
    /// Parse a command line into argv without invoking a shell.
    pub fn parse(input: &str) -> Result<Self> {
        let mut args: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut in_token = false;
        let mut quote: Option<char> = None;
        let mut chars = input.chars().peekable();

        while let Some(character) = chars.next() {
            match quote {
                Some(active) => {
                    if character == active {
                        quote = None;
                    } else if active == '"' && character == '\\' {
                        match chars.peek().copied() {
                            Some('\\') | Some('"') => {
                                current.push(chars.next().expect("peeked character"));
                            }
                            _ => current.push('\\'),
                        }
                    } else {
                        current.push(character);
                    }
                }
                None => {
                    if character.is_whitespace() {
                        if in_token {
                            args.push(std::mem::take(&mut current));
                            in_token = false;
                        }
                    } else if character == '"' || character == '\'' {
                        quote = Some(character);
                        in_token = true;
                    } else {
                        current.push(character);
                        in_token = true;
                    }
                }
            }
        }
        if quote.is_some() {
            bail!("unterminated quote in --target command");
        }
        if in_token {
            args.push(current);
        }
        if args.is_empty() {
            bail!("--target command is empty");
        }
        let program = args.remove(0);
        if program.is_empty() {
            bail!("--target command has an empty program");
        }
        Ok(Self { program, args })
    }

    /// SHA-256 over the canonical JSON of `{schema, program, args}`.
    ///
    /// The digest binds the exact argv, not the shell spelling. It is recorded
    /// in the PoF and in the signed ledger so a second party can tell whether
    /// a claimed reproduction used the same target invocation.
    pub fn digest(&self) -> String {
        let value = json!({
            "schema": "qat-probe.command/1",
            "program": self.program,
            "args": self.args,
        });
        sha256_hex(canonical_json(&value).as_bytes())
    }

    /// A redacted description safe for the publishable projection.
    pub fn redacted(&self) -> String {
        let program = std::path::Path::new(&self.program)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "<target-program>".to_string());
        if self.args.is_empty() {
            program
        } else {
            format!("{program} <{} args redacted>", self.args.len())
        }
    }

    /// Rebuild a command line from argv using the quoting rules above.
    pub fn to_command_line(program: &str, args: &[String]) -> String {
        let mut parts = Vec::with_capacity(args.len() + 1);
        parts.push(shell_quote(program));
        for arg in args {
            parts.push(shell_quote(arg));
        }
        parts.join(" ")
    }
}

/// Quote one argv element so [`TargetCommand::parse`] returns it unchanged.
pub fn shell_quote(value: &str) -> String {
    let needs_quotes = value.is_empty()
        || value
            .chars()
            .any(|character| character.is_whitespace() || character == '"' || character == '\'');
    if !needs_quotes {
        return value.to_string();
    }
    let mut out = String::from("\"");
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_quoted_commands() {
        let parsed = TargetCommand::parse("server --mode hardened --root '/tmp/a b'").unwrap();
        assert_eq!(parsed.program, "server");
        assert_eq!(
            parsed.args,
            vec!["--mode", "hardened", "--root", "/tmp/a b"]
        );

        let windows =
            TargetCommand::parse(r#""C:\Program Files\mcp.exe" --root "C:\work\ws""#).unwrap();
        assert_eq!(windows.program, r"C:\Program Files\mcp.exe");
        assert_eq!(windows.args, vec!["--root", r"C:\work\ws"]);
    }

    #[test]
    fn unquoted_backslashes_are_literal() {
        let parsed = TargetCommand::parse(r"C:\servers\mcp.exe --mode vulnerable").unwrap();
        assert_eq!(parsed.program, r"C:\servers\mcp.exe");
        assert_eq!(parsed.args, vec!["--mode", "vulnerable"]);
    }

    #[test]
    fn generated_commands_round_trip() {
        let program = r"C:\Users\some one\qat\qat-probe-fixture.exe";
        let args = vec![
            "--mode".to_string(),
            "vulnerable".to_string(),
            "--root".to_string(),
            r"C:\Users\some one\ws\public\".to_string(),
            "quote\"here".to_string(),
        ];
        let line = TargetCommand::to_command_line(program, &args);
        let parsed = TargetCommand::parse(&line).unwrap();
        assert_eq!(parsed.program, program);
        assert_eq!(parsed.args, args);
    }

    #[test]
    fn digest_depends_on_argv_not_spelling() {
        let one = TargetCommand::parse("tool --flag 'a b'").unwrap();
        let two = TargetCommand::parse("tool   --flag   \"a b\"").unwrap();
        let three = TargetCommand::parse("tool --flag 'a c'").unwrap();
        assert_eq!(one.digest(), two.digest());
        assert_ne!(one.digest(), three.digest());
        assert_eq!(one.digest().len(), 64);
    }

    #[test]
    fn rejects_empty_and_unterminated_commands() {
        assert!(TargetCommand::parse("   ").is_err());
        assert!(TargetCommand::parse("tool 'unterminated").is_err());
    }

    #[test]
    fn redaction_hides_arguments_and_directories() {
        let parsed =
            TargetCommand::parse("C:\\tools\\server.exe --token hunter2 --root /tmp/ws").unwrap();
        let redacted = parsed.redacted();
        assert_eq!(redacted, "server.exe <4 args redacted>");
        assert!(!redacted.contains("hunter2"));
    }
}
