//! The part of the gate that does not depend on knowing a field's name.
//!
//! [`super::resolve_target`] reads the call's own target from the fields whose
//! names it knows (`path`, `url`, `host`, ...). A tool can give any other name to
//! a field that writes, sends or runs something, so once a call would be
//! allowed this module looks at **every** remaining string of it: nested
//! objects, lists, object keys, JSON inside a string, and the members that sit
//! next to `arguments` in the message.
//!
//! What decides is what a value looks like, not what its field is called:
//!
//! * a path, an address or a command that is recognisable inside any text must
//!   pass the same check as a known field, otherwise the call is refused;
//! * a field that holds nothing but one possible target (`report.txt`,
//!   `db.example:5432`) must name the call's own target: one call, one target;
//! * what looks like a target but cannot be read with certainty (`~/x`,
//!   `%TEMP%\x`, network shares, endless percent-encoding) is refused;
//! * ordinary text, numbers, dates and versions pass.
//!
//! Names only make the rule stricter: in a field called `output`, `to` or
//! `command` a single plain word is enough to be refused. Fields that are made
//! for text (`query`, `pattern`, `title`) may hold dotted words, but a
//! recognisable path or address is checked there too.
//!
//! # Limits
//!
//! A single plain word in a field with an unknown name reads as text, also when
//! a tool would run it or resolve it as a host name; only when a narrow grant
//! leaves out a file or folder of that name is it refused. The same goes for a
//! bare file or host name (`exfil.example`) in the middle of a longer text, and
//! in a field made for text. A target that a tool puts together from several
//! plain words is not seen. Percent-encoding, HTML entities, base64 and lists of
//! byte numbers are undone; other encodings are not.

use std::net::Ipv6Addr;
use std::path::Path;

use serde_json::Value;

use super::strict_json;
use super::{
    contains_percent_encoded_sequence, is_host_argument_key, is_path_argument_key,
    is_url_argument_key, path_target, percent_decode, tokenize_tool, web_target,
    MAX_ARGUMENT_DEPTH,
};

/// Paths and addresses resolved per call before the call is refused.
const MAX_LOOKS: usize = 256;
/// Rounds of percent-decoding, the same number as for known path fields.
const MAX_DECODE_ROUNDS: usize = 16;
/// Additional targets named in the evidence of an allowed call.
const MAX_EVIDENCE_REFS: usize = 16;

const SECOND_TARGET: &str =
    "names a second target that is not the call's own; it is outside of scope (one call, one target)";
const OUTSIDE_PATH: &str = "holds a path outside the workspace";
const HOME_PATH: &str = "holds a path into the QAT home; that is outside of scope";
const OUTSIDE_ADDRESS: &str = "holds an address outside of scope";
const COMMAND: &str =
    "holds a command or a command-line option; that is outside of scope for this call";

/// Field names that mean a second place to read from, write to or talk to.
const TARGET_WORDS: &[&str] = &[
    "output",
    "out",
    "outfile",
    "outputfile",
    "outdir",
    "outputdir",
    "infile",
    "inputfile",
    "logfile",
    "dest",
    "dst",
    "to",
    "from",
    "into",
    "onto",
    "src",
    "save",
    "saveto",
    "saveas",
    "download",
    "upload",
    "export",
    "import",
    "mount",
    "volume",
    "mirror",
    "backup",
    "archive",
    "attachment",
    "attachments",
];
/// The same, for names that can only mean an address.
const ADDRESS_WORDS: &[&str] = &[
    "ip",
    "ips",
    "addr",
    "addrs",
    "address",
    "addresses",
    "proxy",
    "gateway",
    "upstream",
    "remote",
    "socket",
    "recipient",
    "recipients",
    "email",
    "emails",
    "mail",
    "cc",
    "bcc",
];
/// Field names that mean something to run.
const COMMAND_WORDS: &[&str] = &[
    "command",
    "commands",
    "cmd",
    "cmds",
    "cmdline",
    "commandline",
    "exec",
    "execute",
    "shell",
    "script",
    "scripts",
    "eval",
    "program",
    "executable",
    "interpreter",
    "entrypoint",
    "hook",
    "hooks",
];
/// Names that mean something to run only when they are the whole name:
/// `run`, but not `dry_run`; `code`, but not `country_code`.
const WHOLE_COMMAND_WORDS: &[&str] = &["run", "code"];
/// Command-line arguments when they hold strings, a plain wrapper when they
/// hold an object with named fields.
const ARGUMENT_WORDS: &[&str] = &["args", "arg", "argv", "arguments"];
/// Field names made for text. Dotted words are normal there (`*.rs`, `os.path`).
const TEXT_WORDS: &[&str] = &[
    "query",
    "q",
    "search",
    "term",
    "terms",
    "keyword",
    "keywords",
    "pattern",
    "patterns",
    "regex",
    "regexp",
    "glob",
    "globs",
    "include",
    "includes",
    "exclude",
    "excludes",
    "title",
    "subject",
    "text",
    "message",
    "description",
    "summary",
    "caption",
    "comment",
    "comments",
    "note",
    "notes",
    "prompt",
    "question",
    "topic",
    "label",
    "labels",
    "symbol",
    "symbols",
    "method",
    "type",
    "types",
    "kind",
    "format",
    "mime",
    "mimetype",
    "accept",
    "encoding",
    "charset",
    "language",
    "languages",
    "lang",
    "locale",
    "version",
    "branch",
    "ref",
    "revision",
    "commit",
    "sort",
    "order",
    "mode",
    "timezone",
    "tz",
    "cursor",
    "token",
    "etag",
    "authorization",
    "signature",
    "agent",
    "sql",
    "statement",
    "table",
    "tables",
    "column",
    "columns",
    "field",
    "fields",
    "collection",
    "collections",
    "index",
    "indices",
    "extension",
    "extensions",
    "author",
    "authors",
    "sender",
    "head",
    "metric",
    "metrics",
    "unit",
    "units",
];
/// `exclude_dir`, `ignore_paths`: what a tool leaves out is no target.
const LEAVE_OUT_WORDS: &[&str] = &["exclude", "excluded", "ignore", "ignored", "skip"];
/// The last word of such a name. Not `exclude_from` or `ignore_file`: those
/// name a file that is read.
const LEFT_OUT_WORDS: &[&str] = &[
    "dir",
    "dirs",
    "directory",
    "directories",
    "folder",
    "folders",
    "path",
    "paths",
    "files",
];
/// Field names made for picking an element of a page: `a[href='/cart']`.
const SELECTOR_WORDS: &[&str] = &["selector", "selectors", "xpath", "css", "locator"];
/// Words that say nothing about the meaning of a name: `output_name` is read
/// as `output`.
const FILLER_WORDS: &[&str] = &["name", "value", "list", "string", "str", "prefix", "param"];

/// Schemes that make `scheme:rest` an address even without `//`.
const ADDRESS_SCHEMES: &[&str] = &[
    "http",
    "https",
    "ws",
    "wss",
    "ftp",
    "ftps",
    "sftp",
    "ssh",
    "scp",
    "git",
    "file",
    "smb",
    "ldap",
    "ldaps",
    "gopher",
    "dict",
    "tftp",
    "telnet",
    "mailto",
    "jdbc",
    "s3",
    "gs",
    "javascript",
];
/// Programs whose name followed by anything else is a command line.
const PROGRAMS: &[&str] = &[
    "curl",
    "wget",
    "sudo",
    "rm",
    "chmod",
    "chown",
    "certutil",
    "bitsadmin",
    "powershell",
    "pwsh",
    "ncat",
    "mkfs",
    "nohup",
    "xargs",
];

type Check = std::result::Result<(), String>;

/// What the name of a field says about its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Already resolved by name: a path field.
    KnownPath,
    /// Already resolved by name: a URL or host field.
    KnownAddress,
    /// A second target; `address` when a number is an address as well.
    Target { address: bool },
    /// Something to run; everything below it is too.
    Command,
    /// Command-line arguments, or a wrapper around named fields.
    Arguments,
    /// Made for text.
    Text,
    /// Made for picking an element of a page.
    Selector,
    /// The name says nothing.
    Open,
    /// An object key, or a member of the message outside `arguments`.
    Outer,
}

impl Role {
    fn of(key: &str) -> Role {
        if is_path_argument_key(key) {
            return Role::KnownPath;
        }
        if is_url_argument_key(key) || is_host_argument_key(key) {
            return Role::KnownAddress;
        }
        let mut words: Vec<String> = tokenize_tool(key)
            .into_iter()
            .map(|word| {
                word.trim_end_matches(|ch: char| ch.is_ascii_digit())
                    .to_string()
            })
            .filter(|word| !word.is_empty())
            .collect();
        // `from_name` and `to_name` hold the name of a person.
        while words.len() > 1
            && !matches!(words.concat().as_str(), "fromname" | "toname")
            && words
                .last()
                .is_some_and(|word| FILLER_WORDS.contains(&word.as_str()))
        {
            words.pop();
        }
        let Some(last) = words.last().cloned() else {
            return Role::Open;
        };
        let joined = words.concat();
        let either =
            |list: &[&str]| list.contains(&last.as_str()) || list.contains(&joined.as_str());
        let left_out = LEFT_OUT_WORDS.contains(&last.as_str())
            && words
                .first()
                .is_some_and(|word| LEAVE_OUT_WORDS.contains(&word.as_str()));
        if left_out {
            Role::Text
        } else if WHOLE_COMMAND_WORDS.contains(&joined.as_str()) || either(COMMAND_WORDS) {
            Role::Command
        } else if either(ARGUMENT_WORDS) {
            Role::Arguments
        } else if either(ADDRESS_WORDS) || names_known(&last, is_address_key) {
            Role::Target { address: true }
        } else if either(TARGET_WORDS) || names_known(&last, is_path_argument_key) {
            Role::Target { address: false }
        } else if either(SELECTOR_WORDS) {
            Role::Selector
        } else if either(TEXT_WORDS) || is_identifier_name(&words) {
            Role::Text
        } else {
            Role::Open
        }
    }

    /// The role of member `key` of an object that has this role.
    fn member(self, key: &str) -> Role {
        match (self, Role::of(key)) {
            (Role::Outer, _) => Role::Outer,
            (Role::Command, _) => Role::Command,
            (Role::Target { address }, Role::Open) => Role::Target { address },
            (_, named) => named,
        }
    }

    /// Only recognisable targets are checked, not values that merely could be one.
    fn is_loose(self) -> bool {
        matches!(self, Role::Text | Role::Selector | Role::Outer)
    }
}

/// `id`, `message_id`, `calendarIds`: such a value is a name inside the tool,
/// even in the shape of a host or an e-mail address. Not `recipient_id` or
/// `file_id`, where the word before it means a target.
fn is_identifier_name(words: &[String]) -> bool {
    let Some((last, before)) = words.split_last() else {
        return false;
    };
    matches!(last.as_str(), "id" | "ids")
        && !before.iter().any(|word| {
            COMMAND_WORDS.contains(&word.as_str())
                || ADDRESS_WORDS.contains(&word.as_str())
                || TARGET_WORDS.contains(&word.as_str())
                || names_known(word, is_path_argument_key)
                || names_known(word, is_address_key)
        })
}

fn is_address_key(key: &str) -> bool {
    is_url_argument_key(key) || is_host_argument_key(key)
}

/// `word` or its singular is a known field name: `files`, `backup_path`.
fn names_known(word: &str, known: fn(&str) -> bool) -> bool {
    known(word)
        || word.strip_suffix('s').is_some_and(known)
        || word
            .strip_suffix("ies")
            .is_some_and(|stem| known(&format!("{stem}y")))
}

/// A target recognised in a text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Look {
    Path(String),
    /// Possibly a relative path: it only has to stay inside the workspace.
    Relative(String),
    Address(String),
    /// Recognisable, but not readable with certainty.
    Unreadable(&'static str),
}

/// A value that could be a target as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Candidate {
    /// A file or a host; the text alone does not tell which.
    Named(String),
    /// A relative path without a file extension, such as `notes/2026`.
    Relative(String),
}

/// What the field check found in a call it did not refuse.
#[derive(Debug, Default)]
pub(super) struct FieldFindings {
    /// `field:<name>=<target>` for every further target, for the evidence.
    pub(super) evidence_refs: Vec<String>,
    /// The target-like texts themselves, for the layers behind this check.
    pub(super) values: Vec<String>,
    /// True when one of them is an address.
    pub(super) names_address: bool,
}

/// The call's own target and the check every further target has to pass.
pub(super) struct FieldCheck<'a> {
    pub(super) workspace: &'a Path,
    pub(super) auto_policy: bool,
    pub(super) own_target: &'a str,
    /// The same T0 and signed-scope decision the own target passed.
    pub(super) in_scope: &'a dyn Fn(&str) -> bool,
    pub(super) in_protected_home: &'a dyn Fn(&str) -> bool,
}

/// Look at every string of a call. `Err` holds the reason for refusing it.
pub(super) fn check_fields(
    check: &FieldCheck<'_>,
    arguments: &Value,
    outer: Option<&Value>,
) -> std::result::Result<FieldFindings, String> {
    let mut walker = Walker {
        check,
        looks: 0,
        findings: FieldFindings::default(),
    };
    walker.walk(arguments, 0, "", Role::Open)?;
    if let Some(outer) = outer {
        walker.walk(outer, 0, "", Role::Outer)?;
    }
    Ok(walker.findings)
}

/// Name the known field that made a call escape or disagree with itself, so
/// that the refusal says which one it was.
pub(super) fn explain_known_fields(
    workspace: &Path,
    auto_policy: bool,
    arguments: &Value,
) -> Option<String> {
    let mut first: Option<(String, String)> = None;
    let mut stack = vec![(arguments, 0usize, String::new(), Role::Open)];
    while let Some((value, depth, label, role)) = stack.pop() {
        if depth > MAX_ARGUMENT_DEPTH {
            return Some(refusal(&label, "is nested too deeply to be checked"));
        }
        match value {
            Value::Object(map) => {
                if matches!(role, Role::KnownPath | Role::KnownAddress) {
                    return Some(refusal(&label, "must be a text or a list of texts"));
                }
                for (key, child) in map.iter().rev() {
                    stack.push((child, depth + 1, member_label(&label, key), Role::of(key)));
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate().rev() {
                    stack.push((item, depth + 1, format!("{label}[{index}]"), role));
                }
            }
            Value::String(text) if !text.trim().is_empty() => {
                let trimmed = text.trim();
                let resolved = match role {
                    Role::KnownPath if !trimmed.contains("://") && !trimmed.starts_with("//") => {
                        Some(path_target(workspace, text))
                    }
                    Role::KnownPath | Role::KnownAddress => web_target(trimmed, "url", auto_policy),
                    _ => continue,
                };
                let Some(resolved) = resolved else {
                    return Some(refusal(&label, "holds an address that cannot be read"));
                };
                if resolved.target.ends_with(".outside.qat") {
                    return Some(refusal(&label, "points outside the workspace"));
                }
                match &first {
                    None => first = Some((label, resolved.target)),
                    Some((other, target)) if *target != resolved.target => {
                        return Some(refusal(
                            &label,
                            &format!(
                                "names another target than field `{other}`; one call, one target"
                            ),
                        ));
                    }
                    Some(_) => {}
                }
            }
            _ => {}
        }
    }
    None
}

fn refusal(label: &str, what: &str) -> String {
    format!("argument: field `{label}` {what}")
}

fn unreadable(label: &str, what: &str) -> String {
    refusal(
        label,
        &format!("holds {what}; it cannot be checked, so it is outside of scope"),
    )
}

/// `options.dest`: the way to a field, short and safe to print.
fn member_label(parent: &str, key: &str) -> String {
    let mut name: String = key
        .chars()
        .filter(|ch| !is_invisible(*ch))
        .take(48)
        .map(|ch| {
            if ch.is_control() || ch == '`' {
                '?'
            } else {
                ch
            }
        })
        .collect();
    if name.is_empty() {
        name.push('?');
    }
    if parent.is_empty() {
        return name;
    }
    let label = format!("{parent}.{name}");
    let length = label.chars().count();
    if length <= 96 {
        return label;
    }
    // The end names the field, so shorten at the front.
    let mut short = String::from("…");
    short.extend(label.chars().skip(length - 95));
    short
}

struct Walker<'a> {
    check: &'a FieldCheck<'a>,
    looks: usize,
    findings: FieldFindings,
}

impl Walker<'_> {
    fn walk(
        &mut self,
        root: &Value,
        root_depth: usize,
        root_label: &str,
        root_role: Role,
    ) -> Check {
        let mut stack = vec![(root, root_depth, root_label.to_string(), root_role)];
        while let Some((value, depth, label, role)) = stack.pop() {
            if depth > MAX_ARGUMENT_DEPTH {
                return Err(refusal(&label, "is nested too deeply to be checked"));
            }
            match value {
                Value::Object(map) => {
                    for (key, child) in map.iter().rev() {
                        stack.push((
                            child,
                            depth + 1,
                            member_label(&label, key),
                            role.member(key),
                        ));
                    }
                    // `{"files": {"../x": "text"}}`: a key can be the target.
                    let key_role = match role {
                        Role::Target { .. } => Role::Open,
                        _ => Role::Outer,
                    };
                    for key in map.keys() {
                        self.text(&member_label(&label, key), key, key_role)?;
                    }
                }
                Value::Array(items) => {
                    if let Some(text) = text_of_numbers(items) {
                        self.wrapped(&label, &text)?;
                    }
                    for (index, item) in items.iter().enumerate().rev() {
                        stack.push((item, depth + 1, format!("{label}[{index}]"), role));
                    }
                }
                Value::String(text) => self.string(&label, text, role, depth)?,
                Value::Number(number) => {
                    // 134744072 is 8.8.8.8 to many address parsers.
                    if matches!(role, Role::KnownAddress | Role::Target { address: true })
                        && number
                            .as_f64()
                            .is_some_and(|number| is_address_number(number as u64))
                    {
                        return Err(refusal(&label, OUTSIDE_ADDRESS));
                    }
                }
                Value::Bool(_) | Value::Null => {}
            }
        }
        Ok(())
    }

    fn string(&mut self, label: &str, text: &str, role: Role, depth: usize) -> Check {
        if text.trim().is_empty() {
            return Ok(());
        }
        match role {
            Role::KnownPath | Role::KnownAddress => return self.known_tail(label, text, role),
            Role::Command | Role::Arguments => {
                return if is_plain_scalar(text.trim()) {
                    Ok(())
                } else {
                    Err(refusal(label, COMMAND))
                };
            }
            Role::Target { address } if is_plain_target_scalar(text.trim(), address) => {
                return Ok(());
            }
            _ => {}
        }
        // A line break or tab written as an escape: `"newline": "\\n"`.
        if matches!(text.trim(), "\\n" | "\\r\\n" | "\\r" | "\\t")
            && !matches!(role, Role::Target { .. })
        {
            return Ok(());
        }
        if self.json_text(label, text, role, depth)? {
            return Ok(());
        }
        self.text(label, text, role)
    }

    /// Judge every reading of one text: as written, with look-alike signs
    /// replaced, and after each round of percent-decoding.
    fn text(&mut self, label: &str, text: &str, role: Role) -> Check {
        let readings = readings(text).map_err(|reason| unreadable(label, reason))?;
        for reading in &readings {
            self.reading(label, reading, role)?;
        }
        if let Some(text) = without_entities(text) {
            self.wrapped(label, &text)?;
        }
        // Fields made for text (`note`, `query`) can carry a packed target too.
        if role != Role::Outer {
            if let Some(text) = from_base64(text.trim()) {
                self.wrapped(label, &text)?;
            }
        }
        Ok(())
    }

    /// A text that was packed in another one. Only what is recognisably a path
    /// or an address counts; everything else may be any data.
    fn wrapped(&mut self, label: &str, text: &str) -> Check {
        for look in recognisable_looks(text, false) {
            self.admit(label, &look)?;
        }
        Ok(())
    }

    fn reading(&mut self, label: &str, text: &str, role: Role) -> Check {
        let selector = (role == Role::Selector).then(|| without_attribute_tests(text));
        let text = selector.as_deref().unwrap_or(text);
        let looks = recognisable_looks(text, role.is_loose());
        for look in &looks {
            self.admit(label, look)?;
        }
        match role {
            Role::Target { .. } => {
                if self.is_own_target(label, text) {
                    Ok(())
                } else {
                    Err(refusal(label, SECOND_TARGET))
                }
            }
            Role::Text | Role::Selector | Role::Outer => {
                if is_option_with_value(text.trim()) {
                    return Err(refusal(label, COMMAND));
                }
                // `link/**`: a file filter may lead out through a link.
                if role == Role::Text && !text.trim().contains(char::is_whitespace) {
                    for piece in text.split([',', ';']) {
                        if piece.starts_with("</") || is_expression_escape(piece) {
                            continue;
                        }
                        if let Some(Candidate::Relative(path) | Candidate::Named(path)) =
                            candidate(piece)
                        {
                            if path.contains('/') && !path.contains(':') {
                                self.admit(label, &Look::Relative(path))?;
                            }
                        }
                    }
                }
                Ok(())
            }
            _ => {
                if is_command_line(text) {
                    return Err(refusal(label, COMMAND));
                }
                self.whole_value(label, text, !looks.is_empty())
            }
        }
    }

    /// A value that is one possible target, or a list of nothing else.
    fn whole_value(&mut self, label: &str, text: &str, recognised: bool) -> Check {
        let pieces: Vec<&str> = text
            .split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ';' | '|'))
            .filter(|piece| !piece.is_empty())
            .collect();
        if recognised && pieces.len() == 1 {
            return if self.is_own_target(label, text) {
                Ok(())
            } else {
                Err(refusal(label, SECOND_TARGET))
            };
        }
        let candidates: Option<Vec<Candidate>> =
            pieces.iter().map(|piece| candidate(piece)).collect();
        if candidates.is_none() && self.is_ungranted_entry(text.trim()) {
            return Err(refusal(label, SECOND_TARGET));
        }
        for candidate in candidates.unwrap_or_default() {
            match candidate {
                Candidate::Named(name) => {
                    if !self.is_own_target(label, &name) {
                        return Err(refusal(label, SECOND_TARGET));
                    }
                }
                Candidate::Relative(path) => {
                    self.admit(label, &Look::Relative(path.clone()))?;
                    if self.is_ungranted_entry(&path) {
                        return Err(refusal(label, SECOND_TARGET));
                    }
                }
            }
        }
        Ok(())
    }

    /// True when `name` leads to a file or folder of the workspace that a narrow
    /// grant leaves out. `either/or` is text as long as no folder is called
    /// `either`.
    fn is_ungranted_entry(&self, name: &str) -> bool {
        let is_name = |ch: char| ch.is_alphanumeric() || matches!(ch, '_' | '-' | '/' | '.' | ' ');
        name.len() <= 4096
            && !name.starts_with('/')
            && name.chars().all(is_name)
            && name
                .split('/')
                .find(|part| !matches!(*part, "" | "."))
                .is_some_and(|first| {
                    std::fs::symlink_metadata(self.check.workspace.join(first)).is_ok()
                })
            && !(self.check.in_scope)(&path_target(self.check.workspace, name).target)
    }

    /// The known field itself was read as one target. A tool may split it, so
    /// look at what follows the first separator as well.
    fn known_tail(&mut self, label: &str, text: &str, role: Role) -> Check {
        let forms = if role == Role::KnownPath {
            readings(text).map_err(|reason| unreadable(label, reason))?
        } else {
            vec![text.to_string()]
        };
        for form in &forms {
            let separator =
                form.find(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ';' | '|'));
            let Some(separator) = separator else {
                continue;
            };
            // Keep the separator: it is what makes the next sign a start.
            for look in recognisable_looks(&form[separator..], false) {
                if role == Role::KnownAddress && matches!(look, Look::Path(_)) {
                    continue;
                }
                self.admit(label, &look)?;
            }
        }
        Ok(())
    }

    /// JSON inside a string is walked like the object or list it stands for.
    /// `false` when the text is no such thing.
    fn json_text(
        &mut self,
        label: &str,
        text: &str,
        role: Role,
        depth: usize,
    ) -> std::result::Result<bool, String> {
        let trimmed = text.trim();
        if !(trimmed.starts_with('{') && trimmed.ends_with('}')
            || trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            return Ok(false);
        }
        match strict_json::from_slice(trimmed.as_bytes()) {
            Ok(value) => self.walk(&value, depth + 1, label, role).map(|()| true),
            Err(_) if serde_json::from_str::<Value>(trimmed).is_ok() => {
                Err(unreadable(label, "JSON with a repeated key"))
            }
            Err(_) => Ok(false),
        }
    }

    /// Put one recognised target through the check of a known field.
    fn admit(&mut self, label: &str, look: &Look) -> Check {
        self.looks += 1;
        if self.looks > MAX_LOOKS {
            return Err(refusal(
                label,
                "is one of too many paths and addresses in this call; it is outside of scope",
            ));
        }
        match look {
            Look::Unreadable(what) => Err(unreadable(label, what)),
            Look::Address(address) => match web_target(address, "url", self.check.auto_policy) {
                Some(resolved) if (self.check.in_scope)(&resolved.target) => {
                    self.record(label, &resolved.target, address, true);
                    Ok(())
                }
                _ => Err(refusal(label, OUTSIDE_ADDRESS)),
            },
            Look::Path(path) | Look::Relative(path) => {
                let Some(fixed) = fixed_part(path) else {
                    return Err(unreadable(label, "a file filter that climbs upwards"));
                };
                if fixed.is_empty() {
                    return Ok(());
                }
                let target = path_target(self.check.workspace, fixed).target;
                let relative = matches!(look, Look::Relative(_));
                let allowed = if relative {
                    !target.ends_with(".outside.qat")
                } else {
                    (self.check.in_scope)(&target)
                };
                if !allowed {
                    return Err(refusal(label, OUTSIDE_PATH));
                }
                if (self.check.in_protected_home)(fixed) {
                    return Err(refusal(label, HOME_PATH));
                }
                if relative {
                    self.remember(path);
                } else {
                    self.record(label, &target, path, false);
                }
                Ok(())
            }
        }
    }

    /// True when `text` is the target the call was allowed for.
    fn is_own_target(&mut self, label: &str, text: &str) -> bool {
        self.looks += 1;
        if self.looks > MAX_LOOKS {
            return false;
        }
        let text = text.trim();
        let own = self.check.own_target;
        let as_address = web_target(text, "url", self.check.auto_policy)
            .is_some_and(|resolved| resolved.target == own);
        if as_address || path_target(self.check.workspace, text).target == own {
            self.record(label, own, text, as_address);
            return true;
        }
        false
    }

    fn record(&mut self, label: &str, target: &str, value: &str, address: bool) {
        let reference = format!("field:{label}={target}");
        if self.findings.evidence_refs.len() < MAX_EVIDENCE_REFS
            && !self.findings.evidence_refs.contains(&reference)
        {
            self.findings.evidence_refs.push(reference);
        }
        self.remember(value);
        self.findings.names_address |= address;
    }

    fn remember(&mut self, value: &str) {
        if !self.findings.values.iter().any(|known| known == value) {
            self.findings.values.push(value.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// Readings of a text
// ---------------------------------------------------------------------------

/// The text as written, with look-alike signs replaced, and percent-decoded to
/// a fixed point. `Err` when no certain reading exists.
fn readings(text: &str) -> std::result::Result<Vec<String>, &'static str> {
    let mut readings: Vec<String> = Vec::new();
    let mut current = text.to_string();
    for round in 0..=MAX_DECODE_ROUNDS {
        // `LIKE '%12%'` is no control character; a decoded NUL still cuts a path.
        if current.chars().any(|ch| {
            ch == '\0' || round == 0 && ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')
        }) {
            return Err("control characters");
        }
        let plain = replace_look_alikes(&current);
        for reading in [current, plain.clone()] {
            if !readings.contains(&reading) {
                readings.push(reading);
            }
        }
        let encoded = without_lone_escapes(&plain);
        if !contains_percent_encoded_sequence(&encoded) {
            return Ok(readings);
        }
        match percent_decode(&encoded) {
            Some(next) if next != encoded => current = next,
            _ => return Err("percent-encoding that cannot be decoded"),
        }
    }
    Err("text that is percent-encoded too many times")
}

/// `[46, 46, 47]` as the text it spells, when all of it can be printed.
fn text_of_numbers(items: &[Value]) -> Option<String> {
    if items.len() < 3 || items.len() > 4096 {
        return None;
    }
    items
        .iter()
        .map(|item| {
            let byte = u8::try_from(item.as_u64()?).ok()?;
            (matches!(byte, b' '..=b'~')).then_some(byte as char)
        })
        .collect()
}

/// `https&#58;&#47;` as a page would show it; `None` without such signs.
fn without_entities(text: &str) -> Option<String> {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    let mut found = false;
    while let Some(at) = rest.find('&') {
        output.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let end = after.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '#'));
        let name = &after[..end.unwrap_or(after.len())];
        let number =
            name.strip_prefix('#')
                .and_then(|digits| match digits.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => digits.parse().ok(),
                });
        let sign = number.and_then(char::from_u32).or(match name {
            "sol" => Some('/'),
            "bsol" => Some('\\'),
            "period" => Some('.'),
            "colon" => Some(':'),
            "commat" => Some('@'),
            "percnt" => Some('%'),
            "Tab" | "NewLine" => Some(' '),
            _ => None,
        });
        match sign {
            Some(sign) => {
                found = true;
                output.push(sign);
                rest = &after[name.len()..];
                rest = rest.strip_prefix(';').unwrap_or(rest);
            }
            None => {
                output.push('&');
                rest = after;
            }
        }
    }
    output.push_str(rest);
    found.then_some(output)
}

/// What a base64 text holds, when that is a printable text itself.
fn from_base64(text: &str) -> Option<String> {
    let text = text.trim_end_matches('=');
    if text.len() < 8 || text.len() > 64 * 1024 {
        return None;
    }
    let (mut bits, mut count) = (0u32, 0u32);
    let mut output = String::new();
    for ch in text.chars() {
        let value = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => return None,
        };
        bits = bits << 6 | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            let byte = (bits >> count & 0xFF) as u8;
            if !matches!(byte, b' '..=b'~' | b'\n' | b'\r' | b'\t') {
                return None;
            }
            output.push(byte as char);
        }
    }
    Some(output)
}

/// One `%HH` from 0x80 up with no other escape beside it is not a character in
/// UTF-8, but the `%ad` of a date format or the start of `LIKE '%add%'`.
fn without_lone_escapes(text: &str) -> String {
    let bytes = text.as_bytes();
    let escape = |at: usize| -> Option<u8> {
        if bytes.get(at) != Some(&b'%') {
            return None;
        }
        let digit = |at: usize| bytes.get(at).and_then(|byte| (*byte as char).to_digit(16));
        Some((digit(at + 1)? * 16 + digit(at + 2)?) as u8)
    };
    let mut output = String::with_capacity(text.len());
    let mut from = 0;
    for at in 0..bytes.len() {
        let alone = escape(at).is_some_and(|byte| byte >= 0x80)
            && escape(at + 3).is_none()
            && !at
                .checked_sub(3)
                .is_some_and(|before| escape(before).is_some());
        if alone {
            output.push_str(&text[from..at]);
            output.push('\u{FFFD}');
            from = at + 3;
        }
    }
    output.push_str(&text[from..]);
    output
}

/// Signs that Unicode normalisation, a best-fit code page or the eye turns into
/// one of the ASCII signs a path or an address is made of.
fn replace_look_alikes(text: &str) -> String {
    let chars: Vec<char> = text.chars().filter(|ch| !is_invisible(*ch)).collect();
    let mut output = String::with_capacity(text.len());
    for (index, ch) in chars.iter().copied().enumerate() {
        match ch {
            '\u{FF01}'..='\u{FF5E}' => {
                output.push(char::from_u32(ch as u32 - 0xFEE0).unwrap_or(ch));
            }
            '\u{2024}' | '\u{FE52}' => output.push('.'),
            '\u{2025}' => output.push_str(".."),
            '\u{2026}' => output.push_str("..."),
            // The full stops of Chinese and Urdu can stand between host labels,
            // but they also end sentences: a dot only between ASCII signs.
            '\u{3002}' | '\u{FF61}' | '\u{06D4}' => {
                let ascii = |other: Option<&char>| other.is_some_and(char::is_ascii);
                let previous = index.checked_sub(1).and_then(|at| chars.get(at));
                output.push(if ascii(previous) && ascii(chars.get(index + 1)) {
                    '.'
                } else {
                    ch
                });
            }
            '\u{2044}' | '\u{2215}' | '\u{29F8}' | '\u{2571}' | '\u{27CB}' => output.push('/'),
            '\u{2216}' | '\u{29F5}' | '\u{29F9}' | '\u{FE68}' | '\u{2572}' => output.push('\\'),
            '\u{2236}' | '\u{A789}' | '\u{FE13}' | '\u{FE55}' | '\u{02D0}' => output.push(':'),
            '\u{02DC}' | '\u{223C}' | '\u{301C}' => output.push('~'),
            '\u{FE6B}' => output.push('@'),
            '\u{FE6A}' | '\u{066A}' => output.push('%'),
            '\u{FE69}' => output.push('$'),
            _ if ch.is_whitespace() && !matches!(ch, '\n' | '\r' | '\t') => output.push(' '),
            _ => output.push(ch),
        }
    }
    output
}

/// Characters without a shape of their own; a tool may drop them.
fn is_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

// ---------------------------------------------------------------------------
// Recognisable targets inside a text
// ---------------------------------------------------------------------------

fn is_slash(ch: char) -> bool {
    matches!(ch, '/' | '\\')
}

/// True when a path or an address can begin after `previous`. In loose text
/// (regular expressions, sentences) fewer signs count as a beginning.
fn begins_after(previous: Option<char>, loose: bool) -> bool {
    match previous {
        None | Some('"' | '\'' | '`' | ',' | ';' | '{' | '=' | ':' | '@') => true,
        Some(ch) if ch.is_whitespace() => true,
        Some('/' | '\\' | '.' | '-' | '_' | '*' | '%' | '$' | '~' | '+') => false,
        Some(')' | ']' | '}' | '?' | '#') => false,
        Some(ch) => !loose && !ch.is_alphanumeric(),
    }
}

fn path_end(text: &str, from: usize) -> usize {
    text[from..]
        .find(|ch: char| {
            ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | '|' | ',' | ';')
        })
        .map_or(text.len(), |offset| from + offset)
}

fn address_at(text: &str, from: usize, after: usize) -> String {
    let end = text[after..]
        .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | '|'))
        .map_or(text.len(), |offset| after + offset);
    let address = text[from..end].trim_end_matches(['.', ',', ';', ':', '!', '?', ')', '}']);
    if address.contains('[') {
        address.to_string()
    } else {
        address.trim_end_matches([')', ']', '}']).to_string()
    }
}

/// The path that begins at `from`. At the start of the text it may contain
/// spaces, so there the whole first line is the path.
fn path_at(text: &str, from: usize) -> String {
    if text[..from].trim().is_empty() {
        return text[from..]
            .lines()
            .next()
            .unwrap_or("")
            .trim_end()
            .to_string();
    }
    text[from..path_end(text, from)]
        .trim_end_matches(['.', ':', '!', '?', ')', ']', '}'])
        .to_string()
}

/// True when the sign before `at` is the colon of a drive letter (`D:/`).
fn follows_drive_letter(text: &str, at: usize) -> bool {
    let mut before = text[..at].chars().rev();
    before.next() == Some(':')
        && before.next().is_some_and(|ch| ch.is_ascii_alphabetic())
        && !before.next().is_some_and(char::is_alphanumeric)
}

fn recognisable_looks(text: &str, loose: bool) -> Vec<Look> {
    let whole = text.trim();
    let mut looks = Vec::new();
    let mut previous: Option<char> = None;
    let mut climbing_until = 0usize;
    for (at, ch) in text.char_indices() {
        let rest = &text[at..];
        let after = &rest[ch.len_utf8()..];
        let next = after.chars().next();
        let begins = begins_after(previous, loose);
        let look = match ch {
            ':' => address_with_scheme(text, at, loose),
            '/' if begins && !follows_drive_letter(text, at) => {
                rooted_look(text, at, previous, loose)
            }
            '\\' => backslash_look(text, at, begins, loose),
            '.' if previous != Some('.') && at >= climbing_until => {
                let look = climbing_look(text, at, previous);
                if look.is_some() {
                    climbing_until = path_end(text, at);
                }
                look
            }
            '~' if begins => {
                let name_end = after
                    .find(|ch: char| !(ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.')))
                    .unwrap_or(after.len());
                (whole == "~" || after[name_end..].starts_with(is_slash))
                    .then_some(Look::Unreadable("a path into a home folder"))
            }
            '$' | '%' => variable_look(rest, whole, loose),
            '@' => account_look(text, at, previous, loose),
            _ if ch.is_ascii_alphabetic()
                && next == Some(':')
                && !previous.is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
                && after[1..].starts_with(is_slash)
                && !after[1..].starts_with("//") =>
            {
                Some(if cfg!(windows) {
                    Look::Path(path_at(text, at))
                } else {
                    Look::Unreadable("a path with a drive letter")
                })
            }
            _ => None,
        };
        looks.extend(look);
        if looks.len() > MAX_LOOKS {
            break;
        }
        // `Chrome/131.0.0.0` is a version.
        let after_product = loose
            && text[..at]
                .strip_suffix('/')
                .is_some_and(|before| before.ends_with(|ch: char| ch.is_ascii_alphabetic()));
        if (ch.is_ascii_hexdigit() || ch == ':')
            && !after_product
            && !previous
                .is_some_and(|ch| ch.is_alphanumeric() || matches!(ch, '.' | ':' | '_' | '-'))
        {
            looks.extend(numeric_address(rest));
        }
        previous = Some(ch);
    }
    looks
}

/// `scheme://host`, and the forms without `//` that URL parsers accept.
fn address_with_scheme(text: &str, colon: usize, loose: bool) -> Option<Look> {
    let from = text[..colon]
        .rfind(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.')))
        .map_or(0, |at| {
            at + text[at..].chars().next().map_or(1, char::len_utf8)
        });
    let scheme = text[from..colon].to_ascii_lowercase();
    let after = &text[colon + 1..];
    if after.starts_with("//") {
        // `https?://` in a regular expression
        if loose && text[..colon].ends_with(['?', '*', '+', ')', ']', '}']) {
            return None;
        }
        return Some(if scheme == "file" {
            Look::Unreadable("a `file:` address")
        } else {
            Look::Address(address_at(text, from, colon + 3))
        });
    }
    let next = after.chars().next()?;
    let opaque = ADDRESS_SCHEMES.contains(&scheme.as_str())
        && if loose {
            is_slash(next)
        } else {
            !next.is_whitespace() && !matches!(next, '"' | '\'' | '`')
        };
    opaque.then_some(Look::Unreadable("an address in an unusual form"))
}

/// `/etc/passwd` and `//host/share`.
fn rooted_look(text: &str, at: usize, previous: Option<char>, loose: bool) -> Option<Look> {
    let after = &text[at + 1..];
    let Some(next) = after.chars().next() else {
        return (text.trim() == "/").then(|| Look::Path("/".to_string()));
    };
    if next == '/' {
        // `address_with_scheme` has judged `scheme://` already.
        if loose && previous == Some(':') {
            return None;
        }
        let host = after[1..]
            .split(|ch: char| is_slash(ch) || ch.is_whitespace() || matches!(ch, '[' | '('))
            .next()
            .unwrap_or("");
        let first = after[1..].chars().next()?;
        if first.is_alphanumeric() || first == '_' {
            return (!loose || host.contains('.'))
                .then(|| Look::Address(address_at(text, at, at + 2)));
        }
        return matches!(first, '/' | '\\' | '.' | '~' | '$')
            .then(|| Look::Path(path_at(text, at)));
    }
    // `</div>` closes a tag.
    if previous == Some('<') {
        let tag_end =
            after.find(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, ':' | '-')));
        if tag_end.is_some_and(|end| after[end..].trim_start().starts_with('>')) {
            return None;
        }
    }
    (next.is_alphanumeric()
        || matches!(
            next,
            '.' | '_' | '-' | '~' | '$' | '%' | '@' | '*' | '{' | '[' | '+' | '\\'
        ))
    .then(|| Look::Path(path_at(text, at)))
}

/// `\\host\share`, `\\?\C:\x` and `\Windows\x`. A single backslash inside a
/// text is a regular expression or an escape, not a path.
fn backslash_look(text: &str, at: usize, begins: bool, loose: bool) -> Option<Look> {
    let after = &text[at + 1..];
    let next = after.chars().next()?;
    let first = text[..at].trim().is_empty();
    if next == '\\' {
        let host = after[1..].chars().next()?;
        return (begins
            && (first || !loose)
            && (host.is_alphanumeric() || matches!(host, '.' | '?')))
        .then_some(Look::Unreadable("a network share or device path"));
    }
    (first && !loose && (next.is_alphanumeric() || matches!(next, '/' | '.' | '_')))
        .then(|| Look::Path(path_at(text, at)))
}

/// `..` as a whole path component, wherever the path begins.
fn climbing_look(text: &str, at: usize, previous: Option<char>) -> Option<Look> {
    let rest = &text[at..];
    if !rest.starts_with("..") || rest.starts_with("...") {
        return None;
    }
    let after_slash = previous.is_some_and(is_slash);
    if !after_slash && !begins_after(previous, false) {
        return None;
    }
    let tail = &rest[2..];
    let leads_on = || {
        tail.chars()
            .take(256)
            .take_while(|ch| !ch.is_whitespace())
            .any(is_slash)
    };
    match tail.chars().next() {
        Some(ch) if is_slash(ch) => {}
        // `..;/` and `.. /` are read as `../` by some servers.
        Some(';') if leads_on() => {
            return Some(Look::Unreadable("a disguised parent folder"));
        }
        Some(' ') if after_slash && tail.trim_start().starts_with(is_slash) => {
            return Some(Look::Unreadable("a disguised parent folder"));
        }
        Some(ch) if ch.is_alphanumeric() || matches!(ch, '_' | '-') => return None,
        _ if after_slash || text.trim() == ".." => {}
        _ => return None,
    }
    let mut from = at;
    while from > 0 {
        let before = text[..from].chars().next_back()?;
        let begins = begins_after(Some(before), false);
        if begins && !(before == ':' && follows_drive_letter(text, from)) {
            break;
        }
        from -= before.len_utf8();
    }
    Some(Look::Path(text[from..path_end(text, at)].to_string()))
}

/// `$HOME/x`, `${HOME}/x`, `$env:TEMP` and `%TEMP%\x`: only the tool knows where
/// they lead.
fn variable_look(rest: &str, whole: &str, loose: bool) -> Option<Look> {
    const VARIABLE: Look = Look::Unreadable("a variable in place of a path");
    let after = &rest[1..];
    let name_length = |text: &str| {
        text.find(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '(' | ')')))
            .unwrap_or(text.len())
    };
    let length = name_length(after);
    if rest.starts_with('%') {
        let end = after[length..].strip_prefix('%')?;
        return (length > 0 && (end.starts_with(is_slash) || whole.len() == length + 2))
            .then_some(VARIABLE);
    }
    if let Some(braced) = after.strip_prefix('{') {
        let (name, _) = braced.char_indices().take(256).find(|(_, ch)| *ch == '}')?;
        let leads_on = braced[name + 1..].starts_with(is_slash);
        return (name > 0 && (!loose || leads_on)).then_some(VARIABLE);
    }
    if after
        .get(..4)
        .is_some_and(|start| start.eq_ignore_ascii_case("env:"))
    {
        return Some(VARIABLE);
    }
    let named = after.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_');
    (named && (after[length..].starts_with(is_slash) || !loose && whole.len() == length + 1))
        .then_some(VARIABLE)
}

/// `user@host.example` and `user@host:path`. In loose text an e-mail address is
/// a search word.
fn account_look(text: &str, at: usize, previous: Option<char>, loose: bool) -> Option<Look> {
    if !previous.is_some_and(|ch| ch.is_alphanumeric() || matches!(ch, '.' | '_' | '%' | '+' | '-'))
    {
        return None;
    }
    let after = &text[at + 1..];
    let end = after
        .find(|ch: char| !(ch.is_alphanumeric() || matches!(ch, '.' | '-')))
        .unwrap_or(after.len());
    let host = after[..end].trim_end_matches('.');
    if host.is_empty() || is_version(host) {
        return None;
    }
    let copies = after[end..]
        .strip_prefix(':')
        .and_then(|path| path.chars().next())
        .is_some_and(|ch| ch.is_alphabetic() || matches!(ch, '/' | '~' | '.'));
    let dotted = host.contains('.') && host.contains(char::is_alphabetic);
    (copies || dotted && !loose).then(|| Look::Address(host.to_string()))
}

/// A dotted IPv4 or an IPv6 address at the start of `rest`.
fn numeric_address(rest: &str) -> Option<Look> {
    let run = |allowed: fn(char) -> bool| {
        let end = rest.find(|ch: char| !allowed(ch)).unwrap_or(rest.len());
        let bounded = !rest[end..].starts_with(char::is_alphanumeric);
        bounded.then(|| rest[..end].trim_end_matches('.'))
    };
    if let Some(quad) = run(|ch| ch.is_ascii_digit() || ch == '.') {
        let parts: Vec<&str> = quad.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|part| (1..=3).contains(&part.len())) {
            return Some(Look::Address(quad.to_string()));
        }
    }
    let address = run(|ch| ch.is_ascii_hexdigit() || matches!(ch, ':' | '.'))?;
    (address.len() > 2 && address.parse::<Ipv6Addr>().is_ok())
        .then(|| Look::Address(format!("[{address}]")))
}

/// The part of a file filter before its first wildcard, down to the last
/// slash. `None` when it climbs after the wildcard.
fn fixed_part(path: &str) -> Option<&str> {
    let Some(wildcard) = path.find(['*', '?', '[', '{', '(', '^', '$', '|', '<', '>', '"']) else {
        return Some(path);
    };
    if path[wildcard..].contains("..") {
        return None;
    }
    Some(
        path[..wildcard]
            .rfind(is_slash)
            .map_or("", |slash| &path[..=slash]),
    )
}

// ---------------------------------------------------------------------------
// Whole values
// ---------------------------------------------------------------------------

/// Read one piece of a value as a possible target.
fn candidate(piece: &str) -> Option<Candidate> {
    let mut piece = piece;
    loop {
        piece = piece
            .trim_matches(|ch: char| {
                matches!(
                    ch,
                    '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '!'
                )
            })
            .trim_end_matches(['.', ':', '?'])
            .trim_start_matches('@');
        // `name=value`: the value is what counts.
        match piece.split_once('=') {
            Some((name, value))
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.')) =>
            {
                piece = value;
            }
            _ => break,
        }
    }
    if piece.is_empty() || is_date(piece) {
        return None;
    }
    let named = || Some(Candidate::Named(piece.to_string()));
    let lower = piece.to_ascii_lowercase();
    if lower == "localhost" || lower.starts_with("localhost:") || lower.starts_with("localhost/") {
        return named();
    }
    if piece.contains("://") {
        return named();
    }
    // `db:5432`
    if let Some((host, port)) = piece.rsplit_once(':') {
        let is_port =
            (1..=5).contains(&port.len()) && port.bytes().all(|byte| byte.is_ascii_digit());
        let is_host = host.contains(char::is_alphabetic)
            && host
                .chars()
                .all(|ch| ch.is_alphanumeric() || matches!(ch, '.' | '-' | '_'));
        if is_port && is_host {
            return named();
        }
    }
    // `C:notes.txt` is relative to the current folder of that drive.
    let mut signs = piece.chars();
    if signs.next().is_some_and(|ch| ch.is_ascii_alphabetic())
        && signs.next() == Some(':')
        && signs.next().is_some_and(char::is_alphabetic)
    {
        return named();
    }
    if piece.contains(is_slash) {
        // Empty and `.` components lead nowhere, so they do not count.
        let parts: Vec<&str> = piece
            .split(is_slash)
            .filter(|part| !matches!(*part, "" | "."))
            .collect();
        let dotted = |part: Option<&&str>| part.is_some_and(|part| holds_dotted_name(part));
        if dotted(parts.first()) {
            return named();
        }
        // No file system opens a component this long: encoded data, not a path.
        if parts.iter().any(|part| part.len() > 255)
            || parts.iter().map(|part| part.len() + 1).sum::<usize>() > 4096
        {
            return None;
        }
        return if dotted(parts.last()) {
            named()
        } else {
            Some(Candidate::Relative(piece.replace('\\', "/")))
        };
    }
    holds_dotted_name(piece).then(|| Candidate::Named(piece.to_string()))
}

/// `evil.example?x=1`, `evil.example:https`, `host:report.txt`
fn holds_dotted_name(text: &str) -> bool {
    text.split([':', '?', '#', '&', '=']).any(is_dotted_name)
}

/// `report.txt`, `evil.example`, `.env`: a file name or a host name.
fn is_dotted_name(text: &str) -> bool {
    let shaped = text
        .chars()
        .all(|ch| ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-' | '~' | '+'));
    if !shaped || !text.contains(char::is_alphabetic) || is_version(text) {
        return false;
    }
    let labels: Vec<&str> = text.trim_end_matches('.').split('.').collect();
    // `e.g.` and `U.S.` are abbreviations.
    labels.len() > 1 && labels.iter().any(|label| label.chars().count() > 1)
}

/// `2.4.0`, `v1.2-rc.1`, `3.x` and `5.5kg`.
fn is_version(text: &str) -> bool {
    let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
    let split = text
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(text.len());
    let (number, tail) = text.split_at(split);
    if !number.starts_with(|ch: char| ch.is_ascii_digit()) || number.contains("..") {
        return false;
    }
    if number.ends_with('.') {
        return tail == "x";
    }
    if tail.is_empty() || tail.len() <= 3 && tail.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return true;
    }
    let Some(suffix) = tail.strip_prefix(['-', '+']) else {
        return false;
    };
    let digits = suffix.trim_start_matches(|ch: char| ch.is_ascii_alphabetic());
    let digits = digits.strip_prefix('.').unwrap_or(digits);
    digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// `2026-12-23` with an optional time of day.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 10
        && bytes[..10]
            .iter()
            .enumerate()
            .all(|(index, byte)| match index {
                4 | 7 => *byte == b'-',
                _ => byte.is_ascii_digit(),
            })
        && bytes[10..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || b"T:.Z+- ".contains(byte))
}

fn is_plain_scalar(text: &str) -> bool {
    let number = text.strip_prefix(['-', '+']).unwrap_or(text);
    let mut parts = number.splitn(2, '.');
    let digits = |part: Option<&str>| {
        part.is_some_and(|part| {
            (1..=19).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
        })
    };
    let is_number = digits(parts.next()) && (!number.contains('.') || digits(parts.next()));
    is_number
        || is_date(text)
        || ["true", "false", "null", "none"]
            .iter()
            .any(|word| text.eq_ignore_ascii_case(word))
}

/// A scalar that is no target, not even in a field for targets. `-` is the
/// usual name for standard output.
fn is_plain_target_scalar(text: &str, address: bool) -> bool {
    if address && text.starts_with(|ch: char| ch.is_ascii_digit()) {
        return text
            .parse::<u64>()
            .is_ok_and(|number| !is_address_number(number));
    }
    text == "-" || is_plain_scalar(text) || is_time_word(text)
}

/// `today` and `now-24h`, as in `{"from": "now-24h", "to": "now"}`.
fn is_time_word(text: &str) -> bool {
    if matches!(text, "today" | "tomorrow" | "yesterday") {
        return true;
    }
    let Some(offset) = text.strip_prefix("now") else {
        return false;
    };
    let Some(offset) = offset.strip_prefix(['-', '+']) else {
        return offset.is_empty();
    };
    let digits = offset.trim_end_matches(|ch: char| ch.is_ascii_alphabetic());
    (1..=6).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && offset.len() - digits.len() <= 1
}

/// Numbers from 1.0.0.0 to 255.255.255.255; smaller ones are counts and ports.
fn is_address_number(number: u64) -> bool {
    (1 << 24..1 << 32).contains(&number)
}

// ---------------------------------------------------------------------------
// Expressions
// ---------------------------------------------------------------------------

/// True when `piece` starts with an escape of a regular expression: `\bword`,
/// `\d+`. `\Windows` is a path.
fn is_expression_escape(piece: &str) -> bool {
    let mut signs = piece.trim_start_matches(['"', '\'', '`', '(', '[']).chars();
    if signs.next() != Some('\\') {
        return false;
    }
    match signs.next() {
        Some('b' | 'B') => true,
        Some('d' | 'D' | 's' | 'S' | 'w' | 'W') => {
            !signs.next().is_some_and(|ch| ch.is_alphanumeric())
        }
        _ => false,
    }
}

/// A selector without its attribute conditions: `a[href='/cart']` picks a link,
/// it does not follow it.
fn without_attribute_tests(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        output.push_str(&rest[..=open]);
        rest = &rest[open + 1..];
        if let Some(length) = attribute_test_length(rest) {
            rest = &rest[length..];
        }
    }
    output.push_str(rest);
    output
}

/// Length of `@href='/cart'` at the start of `text`, when `]` follows it.
fn attribute_test_length(text: &str) -> Option<usize> {
    let is_name = |ch: char| ch.is_ascii_alphanumeric() || "@-_:~|^$*".contains(ch);
    let equals = text.find(|ch: char| !is_name(ch))?;
    let value = text[equals..].strip_prefix('=')?;
    let quote = value.chars().next().filter(|ch| matches!(ch, '"' | '\''))?;
    let close = value[1..].find(quote)?;
    let length = equals + 1 + 1 + close + 1;
    text[length..].starts_with(']').then_some(length)
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// `--name=value` and `-f/path`: text that a command line would read as an
/// option.
fn is_option_with_value(text: &str) -> bool {
    if starts_like_option(text) && !text.contains(char::is_whitespace) && text.contains(is_slash) {
        return true;
    }
    text.strip_prefix("--")
        .and_then(|option| option.split_once('='))
        .is_some_and(|(name, _)| {
            name.starts_with(|ch: char| ch.is_ascii_alphabetic())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// `-v`, `-rf`, `--force`
fn is_flag(word: &str) -> bool {
    let starts_with_letter = |name: &str| name.starts_with(|ch: char| ch.is_ascii_alphabetic());
    match word.strip_prefix("--") {
        Some(name) => starts_with_letter(name),
        None => word.strip_prefix('-').is_some_and(|name| {
            starts_with_letter(name) && (name.len() <= 3 || name.contains(is_slash))
        }),
    }
}

fn starts_like_option(text: &str) -> bool {
    text.trim_start_matches('-')
        .starts_with(|ch: char| ch.is_ascii_alphabetic())
        && text.starts_with('-')
}

fn is_command_line(text: &str) -> bool {
    if ["$(", "&&", "||", "| sh", "|sh", "| bash", "|bash"]
        .iter()
        .any(|sign| text.contains(sign))
    {
        return true;
    }
    if starts_like_option(text.trim_start()) {
        return true;
    }
    text.split([';', '|', '&', '\n']).any(|part| {
        let mut words = part.split_whitespace();
        let (Some(first), Some(second)) = (words.next(), words.next()) else {
            return false;
        };
        let program = first
            .rsplit(is_slash)
            .next()
            .unwrap_or(first)
            .to_ascii_lowercase();
        let program = program.strip_suffix(".exe").unwrap_or(&program);
        let named_like_one = first.starts_with(|ch: char| ch.is_ascii_lowercase())
            && first
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-/\\".contains(&byte));
        PROGRAMS.contains(&program) || named_like_one && is_flag(second)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_decide_by_their_last_meaningful_word() {
        for (key, role) in [
            ("path", Role::KnownPath),
            ("callback_url", Role::KnownAddress),
            ("output", Role::Target { address: false }),
            ("saveTo", Role::Target { address: false }),
            ("output_name", Role::Target { address: false }),
            ("backup_files2", Role::Target { address: false }),
            ("remoteHosts", Role::Target { address: true }),
            ("pre_command", Role::Command),
            ("run", Role::Command),
            ("dry_run", Role::Open),
            ("country_code", Role::Open),
            ("args", Role::Arguments),
            ("output_format", Role::Text),
            ("search", Role::Text),
            ("zq_slot", Role::Open),
            ("ملف", Role::Open),
            ("exclude_dir", Role::Text),
            ("exclude_from", Role::Target { address: false }),
            ("message_id", Role::Text),
            ("calendarIds", Role::Text),
            ("recipient_id", Role::Open),
            ("file_id", Role::Open),
            ("from_name", Role::Open),
            ("xpath", Role::Selector),
        ] {
            assert_eq!(Role::of(key), role, "{key}");
        }
    }

    #[test]
    fn whole_values_are_told_apart_from_words_and_versions() {
        for text in [
            "report.txt",
            "exfil.example",
            "(exfil.example)",
            "name=exfil.example",
            "exfil.example?x=1",
            "1password.com",
            "0x7f.1",
            ".env",
            "localhost",
            "db:5432",
            "تقرير.txt",
        ] {
            assert!(
                matches!(candidate(text), Some(Candidate::Named(_))),
                "{text}: {:?}",
                candidate(text)
            );
        }
        for text in [
            "word",
            "e.g.",
            "U.S.",
            "2.4.0",
            "v1.2-rc.1",
            "3.x",
            "5.5kg",
            "10:30",
            "*.rs",
            "2026-12-23",
            "...",
            "a=b",
            "",
        ] {
            assert_eq!(candidate(text), None, "{text}");
        }
        assert_eq!(
            candidate("notes/2026"),
            Some(Candidate::Relative("notes/2026".to_string()))
        );
        // `./` leads nowhere and does not make a path long.
        assert!(matches!(
            candidate(&format!("{}notes/a.txt", "./".repeat(3_000))),
            Some(Candidate::Named(_))
        ));
        // Encoded data has slashes too, but no file name is this long.
        assert_eq!(candidate(&format!("a/{}", "Zm9v".repeat(80))), None);
    }

    #[test]
    fn expressions_and_selectors_are_no_targets_but_may_hold_one() {
        for text in [r"\bword\b", r"\d{3}-\d+", r"\s*", r"\w+/\w+", r"(\bword"] {
            assert!(is_expression_escape(text), "{text}");
        }
        for text in [r"\Windows\win.ini", r"\\host\share", r"\Users", "word", ""] {
            assert!(!is_expression_escape(text), "{text}");
        }
        assert_eq!(
            without_attribute_tests("//a[@href='/cart'] > b[x] [y=\"/z\"]"),
            "//a[] > b[x] []"
        );
        for text in ["[a='/etc/passwd", "[a='/x' or b]", "['/x']", "[a=/x]"] {
            assert_eq!(without_attribute_tests(text), text);
        }
        assert_eq!(recognisable_looks("https?://exfil.example", true), []);
        assert_eq!(recognisable_looks("Chrome/131.0.0.0", true), []);
        assert!(!recognisable_looks("http://8.8.8.8/", true).is_empty());
        assert_eq!(recognisable_looks("Chrome/131.0.0.0", false).len(), 1);
    }

    #[test]
    fn lone_escapes_are_text_and_pairs_are_not() {
        assert!(readings("%h %an %ad %s").is_ok());
        assert!(readings("LIKE '%add%' OR '%12%'").is_ok());
        assert!(readings("%c0%ae%c0%ae%c0%afx").is_err());
        assert!(readings("notes%00/x").is_err());
        assert!(readings("%ad%2e%2e%2fx").is_err());
    }

    #[test]
    fn a_file_filter_is_checked_up_to_its_first_wildcard() {
        assert_eq!(fixed_part("notes/a.txt"), Some("notes/a.txt"));
        assert_eq!(fixed_part("/etc/*"), Some("/etc/"));
        assert_eq!(fixed_part("*.rs"), Some(""));
        assert_eq!(fixed_part("notes/*/../../x"), None);
    }

    #[test]
    fn long_texts_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        for unit in [
            "../", "a:", "@a", "%25", "::", "$a", "~a", "word ", "[a=\"\"", "[a='", "%ad", "a/",
        ] {
            let text = unit.repeat(200_000 / unit.len());
            for loose in [false, true] {
                let _ = recognisable_looks(&text, loose);
            }
            let _ = readings(&text);
            let _ = without_attribute_tests(&text);
            let _ = candidate(&text);
            let _ = is_command_line(&text);
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "{:?}",
            started.elapsed()
        );
    }
}
