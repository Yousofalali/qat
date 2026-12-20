//! Tool operations: the host-side reference semantics that every synthesized
//! guest must reproduce, plus the deterministic expression language used by
//! the `custom_expression` operation.
//!
//! These functions are the *specification* used to build sandbox test cases.
//! The guest source emitted by [`crate::TemplateSynthesizer`] implements the
//! same algorithms without `std`; a mismatch makes the sandbox test fail and
//! the tool is never mounted.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::RsiError;

/// Longest accepted tool / skill name.
pub const MAX_TOOL_NAME_LEN: usize = 48;
/// Longest accepted tool version.
pub const MAX_VERSION_LEN: usize = 32;
/// JSON nesting depth cap shared by the host and generated guests.
pub const MAX_JSON_DEPTH: usize = 128;

/// Validate a tool (and skill) name: `[a-z][a-z0-9_-]{0,47}`.
///
/// The name is used as a directory component and as part of a Cargo package
/// name, so anything outside this alphabet is rejected rather than escaped.
pub fn validate_tool_name(name: &str) -> Result<(), RsiError> {
    if name.is_empty() {
        return Err(RsiError::InvalidToolName(
            "name must not be empty".to_string(),
        ));
    }
    if name.len() > MAX_TOOL_NAME_LEN {
        return Err(RsiError::InvalidToolName(format!(
            "name `{name}` is {} bytes, limit is {MAX_TOOL_NAME_LEN}",
            name.len()
        )));
    }
    let mut chars = name.chars();
    let first = chars.next().expect("checked non-empty");
    if !first.is_ascii_lowercase() {
        return Err(RsiError::InvalidToolName(format!(
            "name `{name}` must start with an ASCII lowercase letter"
        )));
    }
    if let Some(bad) =
        chars.find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-' || *c == '_'))
    {
        return Err(RsiError::InvalidToolName(format!(
            "name `{name}` contains unsupported character `{bad}` (allowed: a-z, 0-9, '-', '_')"
        )));
    }
    Ok(())
}

/// Validate a tool version: starts with a digit, `[0-9A-Za-z.+-]`, at most 32
/// characters. Deliberately lenient enough for `0.1.0`, `1.0.0-rc.1` and
/// `2026.12.20`.
pub fn validate_version(version: &str) -> Result<(), RsiError> {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        return Err(RsiError::InvalidVersion(format!(
            "version must be 1..={MAX_VERSION_LEN} characters, got `{version}`"
        )));
    }
    let first = version.chars().next().expect("checked non-empty");
    if !first.is_ascii_digit() {
        return Err(RsiError::InvalidVersion(format!(
            "version `{version}` must start with an ASCII digit"
        )));
    }
    if let Some(bad) = version
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '+'))
    {
        return Err(RsiError::InvalidVersion(format!(
            "version `{version}` contains unsupported character `{bad}`"
        )));
    }
    Ok(())
}

/// One caller-supplied input/output example. `expected_output` may be omitted
/// for the built-in operations; the host reference semantics then derive it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Example {
    /// Input passed to the tool's `run` export.
    pub input: String,
    /// Expected output, including the `error: ...` convention for invalid
    /// input. Derived from the host reference semantics when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_output: Option<String>,
}

impl Example {
    /// Example with an explicit expected output.
    pub fn new(input: impl Into<String>, expected_output: impl Into<String>) -> Self {
        Self {
            input: input.into(),
            expected_output: Some(expected_output.into()),
        }
    }

    /// Example whose expected output is derived from the operation semantics.
    pub fn input(input: impl Into<String>) -> Self {
        Self {
            input: input.into(),
            expected_output: None,
        }
    }
}

/// A concrete sandbox assertion: run `input` through the guest and require
/// exactly `expected`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCase {
    /// Input passed to the tool's `run` export.
    pub input: String,
    /// Exact expected output string.
    pub expected: String,
}

impl TestCase {
    /// Build a test case from an input and its exact expected output.
    pub fn new(input: impl Into<String>, expected: impl Into<String>) -> Self {
        Self {
            input: input.into(),
            expected: expected.into(),
        }
    }
}

/// The set of operations QAT can synthesize deterministically, plus the
/// free-form expression language. The same enum is accepted by the DeepSeek
/// worker as a specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolOperation {
    /// Decode hex (optional `0x` prefix) to UTF-8 text.
    HexDecode,
    /// Encode input UTF-8 bytes as lowercase hex.
    HexEncode,
    /// Parse `key = value` lines into a compact, key-sorted JSON object.
    KeyValueParse,
    /// Parse JSON and re-emit compact canonical JSON with sorted object keys.
    JsonNormalize,
    /// Evaluate a QAT string expression over the input.
    CustomExpression {
        /// Expression source, e.g. `upper(trim(input))`.
        expression: String,
    },
}

impl ToolOperation {
    /// Stable wire name.
    pub fn kind(&self) -> &'static str {
        match self {
            ToolOperation::HexDecode => "hex_decode",
            ToolOperation::HexEncode => "hex_encode",
            ToolOperation::KeyValueParse => "key_value_parse",
            ToolOperation::JsonNormalize => "json_normalize",
            ToolOperation::CustomExpression { .. } => "custom_expression",
        }
    }

    /// Human-readable semantics used in the DeepSeek prompt and in emitted
    /// skill documentation.
    pub fn description(&self) -> String {
        match self {
            ToolOperation::HexDecode => {
                "Decode a hex string (surrounding whitespace and an optional `0x`/`0X` prefix are ignored) into UTF-8 text. On odd-length hex, an invalid hex digit, or non-UTF-8 decoded bytes, return `error: <reason>` where the reasons are exactly `odd number of hex digits`, `invalid hex digit`, and `decoded bytes are not valid UTF-8`.".to_string()
            }
            ToolOperation::HexEncode => {
                "Encode the input's UTF-8 bytes as lowercase hexadecimal (two characters per byte; empty input yields empty output).".to_string()
            }
            ToolOperation::KeyValueParse => {
                "Parse lines of `key = value` pairs into a compact JSON object with lexicographically sorted keys and string values. Trim whitespace around keys and values, skip blank lines and lines whose first non-whitespace character is `#`, split each remaining line at the first `=`, and let later duplicate keys win. Malformed lines return exactly `error: line N is missing '='` or `error: line N has an empty key` (N is the 1-based line number). JSON strings use minimal escaping.".to_string()
            }
            ToolOperation::JsonNormalize => {
                "Parse JSON (RFC 8259) and re-emit compact canonical JSON: object keys sorted lexicographically (last duplicate wins), no insignificant whitespace, numbers preserved exactly as written in the input, strings re-escaped minimally with non-ASCII characters kept as UTF-8. Any syntax error or trailing garbage returns exactly `error: invalid JSON`; nesting deeper than 128 returns exactly `error: JSON nesting too deep`.".to_string()
            }
            ToolOperation::CustomExpression { expression } => format!(
                "Evaluate the expression `{expression}` on the input string and return the resulting string. Expression grammar: `input`, a double-quoted string literal (escapes \\\" \\\\ \\n \\r \\t), or a call. Functions: upper(s), lower(s), trim(s), reverse(s), hex_encode(s), hex_decode(s), len(s) -> integer, concat(a, b, ...) (two or more strings), replace(subject, from, to), prefix(text, affix) prepends the affix, suffix(text, affix) appends the affix, slice(subject, start, end) with integer bounds. Integer expressions are only valid as slice bounds. Runtime failures return `error: <reason>`: hex_decode uses the same messages as hex_decode; invalid slice bounds return `error: invalid slice bounds`."
            ),
        }
    }

    /// Validate operation-specific inputs (currently the expression syntax).
    pub fn validate(&self) -> Result<(), RsiError> {
        match self {
            ToolOperation::CustomExpression { expression } => {
                let parsed = Expr::parse(expression)?;
                parsed.validate()
            }
            _ => Ok(()),
        }
    }

    /// Host reference semantics. `Err` carries the message that the guest is
    /// expected to emit as `error: <message>`.
    pub fn evaluate(&self, input: &str) -> Result<String, String> {
        match self {
            ToolOperation::HexDecode => decode_hex_text(input),
            ToolOperation::HexEncode => Ok(encode_hex_text(input)),
            ToolOperation::KeyValueParse => parse_key_values(input),
            ToolOperation::JsonNormalize => normalize_json(input),
            ToolOperation::CustomExpression { expression } => {
                let parsed = Expr::parse(expression).map_err(|error| error.to_string())?;
                parsed.validate().map_err(|error| error.to_string())?;
                parsed.evaluate_text(input)
            }
        }
    }

    /// Host reference semantics formatted exactly like the guest's public
    /// output: `Ok(value)` becomes `value`, `Err(message)` becomes
    /// `error: <message>`.
    pub fn evaluate_output(&self, input: &str) -> String {
        match self.evaluate(input) {
            Ok(value) => value,
            Err(message) => format!("error: {message}"),
        }
    }

    /// Default inputs exercised by the sandbox for this operation. They cover
    /// the success path and the documented error paths.
    pub fn default_example_inputs(&self) -> Vec<&'static str> {
        match self {
            ToolOperation::HexDecode => vec!["68656c6c6f", "0x516174", "zz", ""],
            ToolOperation::HexEncode => vec!["hello", "QAT", ""],
            ToolOperation::KeyValueParse => {
                vec!["b=2\na = 1\n# comment\n", "key=a=b", "bad line", "=orphan"]
            }
            ToolOperation::JsonNormalize => vec![
                "{\"b\":1,\"a\":[true,null,\"x\"]}",
                " {\n \"z\": -0.50e+2, \"a\": {\"y\": \"\\u0041\"}\n} ",
                "{bad",
                "{\"a\":1 \"b\":2}",
            ],
            ToolOperation::CustomExpression { .. } => vec!["", "QAT", "  Mixed Case  "],
        }
    }
}

impl fmt::Display for ToolOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ToolOperation::CustomExpression { expression } => {
                write!(formatter, "custom_expression({expression})")
            }
            other => formatter.write_str(other.kind()),
        }
    }
}

/// Build the merged sandbox test suite for a request: caller examples first
/// (keeping caller-supplied expectations), then the operation's default
/// examples for inputs not already covered.
pub fn merge_test_cases(
    operation: &ToolOperation,
    examples: &[Example],
) -> Result<Vec<TestCase>, RsiError> {
    operation.validate()?;
    let mut cases: Vec<TestCase> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |input: &str, expected: Option<&String>| {
        if !seen.insert(input.to_string()) {
            return;
        }
        let expected = match expected {
            Some(value) => value.clone(),
            None => operation.evaluate_output(input),
        };
        cases.push(TestCase {
            input: input.to_string(),
            expected,
        });
    };
    for example in examples {
        push(&example.input, example.expected_output.as_ref());
    }
    for input in operation.default_example_inputs() {
        push(input, None);
    }
    Ok(cases)
}

// ---------------------------------------------------------------------------
// Hex helpers (reference semantics; mirrored by generated guest code)
// ---------------------------------------------------------------------------

/// Decode one ASCII hex digit to its nibble value.
pub fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Encode bytes as lowercase hexadecimal.
pub fn encode_hex_text(input: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(input.len() * 2);
    for &byte in input.as_bytes() {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Decode a hex string to UTF-8 text.
pub fn decode_hex_text(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let raw = digits.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err("odd number of hex digits".to_string());
    }
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    let mut index = 0;
    while index < raw.len() {
        let high = hex_nibble(raw[index]).ok_or_else(|| "invalid hex digit".to_string())?;
        let low = hex_nibble(raw[index + 1]).ok_or_else(|| "invalid hex digit".to_string())?;
        bytes.push((high << 4) | low);
        index += 2;
    }
    String::from_utf8(bytes).map_err(|_| "decoded bytes are not valid UTF-8".to_string())
}

// ---------------------------------------------------------------------------
// JSON escaping and canonicalization (reference semantics)
// ---------------------------------------------------------------------------

/// Append a JSON-quoted, minimally escaped copy of `value` to `output`.
pub fn escape_json_string_into(output: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{08}' => output.push_str("\\b"),
            '\u{0c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                output.push_str("\\u00");
                output.push(HEX[((other as u32 >> 4) & 0x0f) as usize] as char);
                output.push(HEX[((other as u32) & 0x0f) as usize] as char);
            }
            other => output.push(other),
        }
    }
    output.push('"');
}

// ---------------------------------------------------------------------------
// key=value parser (reference semantics)
// ---------------------------------------------------------------------------

/// Parse `key = value` lines into a compact, key-sorted JSON object.
pub fn parse_key_values(input: &str) -> Result<String, String> {
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    for (index, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some(pair) => pair,
            None => return Err(format!("line {} is missing '='", index + 1)),
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(format!("line {} has an empty key", index + 1));
        }
        entries.insert(key.to_string(), value.trim().to_string());
    }
    let mut output = String::new();
    output.push('{');
    for (index, (key, value)) in entries.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        escape_json_string_into(&mut output, key);
        output.push(':');
        escape_json_string_into(&mut output, value);
    }
    output.push('}');
    Ok(output)
}

// ---------------------------------------------------------------------------
// JSON canonicalizer (reference semantics)
// ---------------------------------------------------------------------------

/// Host-side JSON value used by the canonicalizer. Numbers keep their exact
/// lexical token so normalization never loses precision.
#[derive(Debug, Clone, PartialEq)]
enum HostJson {
    Null,
    Bool(bool),
    Number(String),
    Text(String),
    Array(Vec<HostJson>),
    Object(BTreeMap<String, HostJson>),
}

struct HostJsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl<'a> HostJsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            position: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn skip_whitespace(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
                self.position += 1;
            } else {
                break;
            }
        }
    }

    fn parse_document(mut self) -> Result<HostJson, String> {
        self.skip_whitespace();
        let value = self.parse_value()?;
        self.skip_whitespace();
        if self.position != self.bytes.len() {
            return Err("invalid JSON".to_string());
        }
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<HostJson, String> {
        match self.peek() {
            Some(b'n') => {
                self.expect_literal("null")?;
                Ok(HostJson::Null)
            }
            Some(b't') => {
                self.expect_literal("true")?;
                Ok(HostJson::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal("false")?;
                Ok(HostJson::Bool(false))
            }
            Some(b'"') => Ok(HostJson::Text(self.parse_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-') | Some(b'0'..=b'9') => Ok(HostJson::Number(self.parse_number()?)),
            _ => Err("invalid JSON".to_string()),
        }
    }

    fn expect_literal(&mut self, literal: &str) -> Result<(), String> {
        if self.input[self.position..].starts_with(literal) {
            self.position += literal.len();
            Ok(())
        } else {
            Err("invalid JSON".to_string())
        }
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.position += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("invalid JSON".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => return Err("invalid JSON".to_string()),
        }
        if self.peek() == Some(b'.') {
            self.position += 1;
            let fraction_start = self.position;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
            if self.position == fraction_start {
                return Err("invalid JSON".to_string());
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.position += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.position += 1;
            }
            let exponent_start = self.position;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
            if self.position == exponent_start {
                return Err("invalid JSON".to_string());
            }
        }
        Ok(self.input[start..self.position].to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.position + 4 > self.bytes.len() {
            return Err("invalid JSON".to_string());
        }
        let mut value: u16 = 0;
        for offset in 0..4 {
            let nibble = hex_nibble(self.bytes[self.position + offset])
                .ok_or_else(|| "invalid JSON".to_string())?;
            value = (value << 4) | nibble as u16;
        }
        self.position += 4;
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.position += 1; // opening quote
        let mut output = String::new();
        loop {
            let character = self.input[self.position..]
                .chars()
                .next()
                .ok_or_else(|| "invalid JSON".to_string())?;
            match character {
                '"' => {
                    self.position += 1;
                    return Ok(output);
                }
                '\\' => {
                    self.position += 1;
                    let escape = self.input[self.position..]
                        .chars()
                        .next()
                        .ok_or_else(|| "invalid JSON".to_string())?;
                    self.position += escape.len_utf8();
                    match escape {
                        '"' => output.push('"'),
                        '\\' => output.push('\\'),
                        '/' => output.push('/'),
                        'b' => output.push('\u{08}'),
                        'f' => output.push('\u{0c}'),
                        'n' => output.push('\n'),
                        'r' => output.push('\r'),
                        't' => output.push('\t'),
                        'u' => {
                            let first = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&first) {
                                if self.peek() != Some(b'\\') {
                                    return Err("invalid JSON".to_string());
                                }
                                self.position += 1;
                                if self.peek() != Some(b'u') {
                                    return Err("invalid JSON".to_string());
                                }
                                self.position += 1;
                                let second = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err("invalid JSON".to_string());
                                }
                                let code = 0x10000
                                    + (((first as u32) - 0xD800) << 10)
                                    + ((second as u32) - 0xDC00);
                                let decoded = char::from_u32(code)
                                    .ok_or_else(|| "invalid JSON".to_string())?;
                                output.push(decoded);
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err("invalid JSON".to_string());
                            } else {
                                let decoded = char::from_u32(first as u32)
                                    .ok_or_else(|| "invalid JSON".to_string())?;
                                output.push(decoded);
                            }
                        }
                        _ => return Err("invalid JSON".to_string()),
                    }
                }
                other => {
                    if (other as u32) < 0x20 {
                        return Err("invalid JSON".to_string());
                    }
                    output.push(other);
                    self.position += other.len_utf8();
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<HostJson, String> {
        self.position += 1;
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep".to_string());
        }
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            self.depth -= 1;
            return Ok(HostJson::Array(values));
        }
        loop {
            self.skip_whitespace();
            values.push(self.parse_value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.position += 1;
                    self.skip_whitespace();
                    if self.peek() == Some(b']') {
                        return Err("invalid JSON".to_string());
                    }
                }
                Some(b']') => {
                    self.position += 1;
                    break;
                }
                _ => return Err("invalid JSON".to_string()),
            }
        }
        self.depth -= 1;
        Ok(HostJson::Array(values))
    }

    fn parse_object(&mut self) -> Result<HostJson, String> {
        self.position += 1;
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep".to_string());
        }
        let mut entries: BTreeMap<String, HostJson> = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            self.depth -= 1;
            return Ok(HostJson::Object(entries));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err("invalid JSON".to_string());
            }
            let key = self.parse_string()?;
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                return Err("invalid JSON".to_string());
            }
            self.position += 1;
            self.skip_whitespace();
            let value = self.parse_value()?;
            entries.insert(key, value);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.position += 1;
                    self.skip_whitespace();
                    if self.peek() == Some(b'}') {
                        return Err("invalid JSON".to_string());
                    }
                }
                Some(b'}') => {
                    self.position += 1;
                    break;
                }
                _ => return Err("invalid JSON".to_string()),
            }
        }
        self.depth -= 1;
        Ok(HostJson::Object(entries))
    }
}

fn write_host_json(output: &mut String, value: &HostJson) {
    match value {
        HostJson::Null => output.push_str("null"),
        HostJson::Bool(true) => output.push_str("true"),
        HostJson::Bool(false) => output.push_str("false"),
        HostJson::Number(number) => output.push_str(number),
        HostJson::Text(text) => escape_json_string_into(output, text),
        HostJson::Array(values) => {
            output.push('[');
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_host_json(output, item);
            }
            output.push(']');
        }
        HostJson::Object(entries) => {
            output.push('{');
            for (index, (key, value)) in entries.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                escape_json_string_into(output, key);
                output.push(':');
                write_host_json(output, value);
            }
            output.push('}');
        }
    }
}

/// Parse JSON and re-emit compact canonical JSON.
pub fn normalize_json(input: &str) -> Result<String, String> {
    let value = HostJsonParser::new(input).parse_document()?;
    let mut output = String::new();
    write_host_json(&mut output, &value);
    Ok(output)
}

// ---------------------------------------------------------------------------
// QAT expression language
// ---------------------------------------------------------------------------

/// A parsed expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// The tool input string.
    Input,
    /// A string literal.
    Str(String),
    /// An integer literal (valid only where an integer is expected).
    Int(i64),
    /// A function call.
    Call {
        /// Function name.
        name: String,
        /// Argument expressions in source order.
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExprKind {
    Text,
    Int,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    Int(i64),
    LParen,
    RParen,
    Comma,
}

/// Supported expression functions, for diagnostics and prompts.
pub const EXPRESSION_FUNCTIONS: &[&str] = &[
    "upper",
    "lower",
    "trim",
    "reverse",
    "hex_encode",
    "hex_decode",
    "len",
    "concat",
    "replace",
    "prefix",
    "suffix",
    "slice",
];

fn tokenize(source: &str) -> Result<Vec<Token>, RsiError> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if character.is_whitespace() {
            index += 1;
            continue;
        }
        match character {
            '(' => {
                tokens.push(Token::LParen);
                index += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                index += 1;
            }
            ',' => {
                tokens.push(Token::Comma);
                index += 1;
            }
            '"' => {
                index += 1;
                let mut text = String::new();
                let mut closed = false;
                while index < chars.len() {
                    let current = chars[index];
                    index += 1;
                    match current {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => {
                            if index >= chars.len() {
                                return Err(RsiError::Expression(
                                    "unterminated escape in string literal".to_string(),
                                ));
                            }
                            let escaped = chars[index];
                            index += 1;
                            match escaped {
                                '"' => text.push('"'),
                                '\\' => text.push('\\'),
                                'n' => text.push('\n'),
                                'r' => text.push('\r'),
                                't' => text.push('\t'),
                                other => {
                                    return Err(RsiError::Expression(format!(
                                        "unsupported string escape `\\{other}`"
                                    )))
                                }
                            }
                        }
                        other => text.push(other),
                    }
                }
                if !closed {
                    return Err(RsiError::Expression(
                        "unterminated string literal".to_string(),
                    ));
                }
                tokens.push(Token::Str(text));
            }
            '0'..='9' => {
                let start = index;
                while index < chars.len() && chars[index].is_ascii_digit() {
                    index += 1;
                }
                let raw: String = chars[start..index].iter().collect();
                let value: i64 = raw.parse().map_err(|_| {
                    RsiError::Expression(format!("integer literal `{raw}` is out of range"))
                })?;
                tokens.push(Token::Int(value));
            }
            other if other.is_ascii_alphabetic() || other == '_' => {
                let start = index;
                while index < chars.len()
                    && (chars[index].is_ascii_alphanumeric() || chars[index] == '_')
                {
                    index += 1;
                }
                let name: String = chars[start..index].iter().collect();
                tokens.push(Token::Ident(name));
            }
            other => {
                return Err(RsiError::Expression(format!(
                    "unexpected character `{other}` at character index {index}"
                )))
            }
        }
    }
    Ok(tokens)
}

struct ExprParser {
    tokens: Vec<Token>,
    position: usize,
}

impl ExprParser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.position)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.position).cloned();
        if token.is_some() {
            self.position += 1;
        }
        token
    }

    fn parse_expr(&mut self) -> Result<Expr, RsiError> {
        let token = self
            .next()
            .ok_or_else(|| RsiError::Expression("unexpected end of expression".to_string()))?;
        match token {
            Token::Str(text) => Ok(Expr::Str(text)),
            Token::Int(value) => Ok(Expr::Int(value)),
            Token::Ident(name) => {
                if name == "input" {
                    if matches!(self.peek(), Some(Token::LParen)) {
                        return Err(RsiError::Expression(
                            "`input` is a value, not a function".to_string(),
                        ));
                    }
                    return Ok(Expr::Input);
                }
                if !matches!(self.peek(), Some(Token::LParen)) {
                    return Err(RsiError::Expression(format!(
                        "unknown identifier `{name}`; the only value identifier is `input`"
                    )));
                }
                self.position += 1; // consume '('
                let mut args = Vec::new();
                if matches!(self.peek(), Some(Token::RParen)) {
                    self.position += 1;
                    return Ok(Expr::Call { name, args });
                }
                loop {
                    args.push(self.parse_expr()?);
                    match self.next() {
                        Some(Token::Comma) => continue,
                        Some(Token::RParen) => break,
                        _ => {
                            return Err(RsiError::Expression(format!(
                                "expected `,` or `)` in call to `{name}`"
                            )))
                        }
                    }
                }
                Ok(Expr::Call { name, args })
            }
            Token::LParen => Err(RsiError::Expression(
                "unexpected `(`; only function calls are supported".to_string(),
            )),
            Token::RParen => Err(RsiError::Expression("unexpected `)`".to_string())),
            Token::Comma => Err(RsiError::Expression("unexpected `,`".to_string())),
        }
    }
}

fn validate_expr_node(expr: &Expr, allow_int: bool) -> Result<ExprKind, RsiError> {
    match expr {
        Expr::Input | Expr::Str(_) => Ok(ExprKind::Text),
        Expr::Int(_) => {
            if allow_int {
                Ok(ExprKind::Int)
            } else {
                Err(RsiError::Expression(
                    "integer literals are only valid where an integer is expected (slice bounds)"
                        .to_string(),
                ))
            }
        }
        Expr::Call { name, args } => {
            let arity = |expected: usize| -> Result<(), RsiError> {
                if args.len() == expected {
                    Ok(())
                } else {
                    Err(RsiError::Expression(format!(
                        "`{name}` expects {expected} argument(s), got {}",
                        args.len()
                    )))
                }
            };
            let expect_text = |arg: &Expr| -> Result<(), RsiError> {
                let kind = validate_expr_node(arg, false)?;
                if kind == ExprKind::Text {
                    Ok(())
                } else {
                    Err(RsiError::Expression(format!(
                        "`{name}` expects a string argument"
                    )))
                }
            };
            match name.as_str() {
                "upper" | "lower" | "trim" | "reverse" | "hex_encode" | "hex_decode" => {
                    arity(1)?;
                    expect_text(&args[0])?;
                    Ok(ExprKind::Text)
                }
                "len" => {
                    arity(1)?;
                    expect_text(&args[0])?;
                    Ok(ExprKind::Int)
                }
                "concat" => {
                    if args.len() < 2 {
                        return Err(RsiError::Expression(format!(
                            "`concat` expects at least 2 arguments, got {}",
                            args.len()
                        )));
                    }
                    for arg in args {
                        expect_text(arg)?;
                    }
                    Ok(ExprKind::Text)
                }
                "replace" => {
                    arity(3)?;
                    for arg in args {
                        expect_text(arg)?;
                    }
                    Ok(ExprKind::Text)
                }
                "prefix" | "suffix" => {
                    arity(2)?;
                    for arg in args {
                        expect_text(arg)?;
                    }
                    Ok(ExprKind::Text)
                }
                "slice" => {
                    arity(3)?;
                    expect_text(&args[0])?;
                    for bound in &args[1..] {
                        let kind = validate_expr_node(bound, true)?;
                        if kind != ExprKind::Int {
                            return Err(RsiError::Expression(
                                "`slice` bounds must be integers".to_string(),
                            ));
                        }
                    }
                    Ok(ExprKind::Text)
                }
                other => Err(RsiError::Expression(format!(
                    "unknown function `{other}`; supported: {}",
                    EXPRESSION_FUNCTIONS.join(", ")
                ))),
            }
        }
    }
}

impl Expr {
    /// Parse an expression. Does not validate function names/arity; call
    /// [`Expr::validate`] before evaluating or generating code.
    pub fn parse(source: &str) -> Result<Expr, RsiError> {
        let tokens = tokenize(source)?;
        if tokens.is_empty() {
            return Err(RsiError::Expression("expression is empty".to_string()));
        }
        let mut parser = ExprParser {
            tokens,
            position: 0,
        };
        let expr = parser.parse_expr()?;
        if parser.position != parser.tokens.len() {
            return Err(RsiError::Expression(
                "unexpected tokens after expression".to_string(),
            ));
        }
        Ok(expr)
    }

    /// Validate function names, arity, argument types, and that the top-level
    /// expression produces a string (the WIT `run` export returns a string).
    pub fn validate(&self) -> Result<(), RsiError> {
        let kind = validate_expr_node(self, false)?;
        if kind != ExprKind::Text {
            return Err(RsiError::Expression(
                "the top-level expression must produce a string; `len` returns an integer"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Evaluate the parsed expression on `input`. Assumes validation passed.
    pub fn evaluate_value(&self, input: &str) -> Result<ExprValue, String> {
        match self {
            Expr::Input => Ok(ExprValue::Str(input.to_string())),
            Expr::Str(text) => Ok(ExprValue::Str(text.clone())),
            Expr::Int(value) => Ok(ExprValue::Int(*value)),
            Expr::Call { name, args } => {
                let values = args
                    .iter()
                    .map(|arg| arg.evaluate_value(input))
                    .collect::<Result<Vec<_>, _>>()?;
                evaluate_call(name, values)
            }
        }
    }

    /// Evaluate and require a string result.
    pub fn evaluate_text(&self, input: &str) -> Result<String, String> {
        match self.evaluate_value(input)? {
            ExprValue::Str(text) => Ok(text),
            ExprValue::Int(_) => Err(
                "the top-level expression must produce a string; `len` returns an integer"
                    .to_string(),
            ),
        }
    }
}

/// Runtime value of an expression node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprValue {
    /// A string value.
    Str(String),
    /// An integer value (`len` or a slice bound).
    Int(i64),
}

fn expect_string(value: ExprValue, function: &str) -> Result<String, String> {
    match value {
        ExprValue::Str(text) => Ok(text),
        ExprValue::Int(_) => Err(format!("`{function}` expects a string argument")),
    }
}

/// Apply an expression function to already-evaluated arguments.
pub fn evaluate_call(name: &str, mut values: Vec<ExprValue>) -> Result<ExprValue, String> {
    match name {
        "upper" => Ok(ExprValue::Str(
            expect_string(values.remove(0), name)?.to_uppercase(),
        )),
        "lower" => Ok(ExprValue::Str(
            expect_string(values.remove(0), name)?.to_lowercase(),
        )),
        "trim" => {
            let text = expect_string(values.remove(0), name)?;
            Ok(ExprValue::Str(text.trim().to_string()))
        }
        "reverse" => {
            let text = expect_string(values.remove(0), name)?;
            Ok(ExprValue::Str(text.chars().rev().collect()))
        }
        "hex_encode" => {
            let text = expect_string(values.remove(0), name)?;
            Ok(ExprValue::Str(encode_hex_text(&text)))
        }
        "hex_decode" => {
            let text = expect_string(values.remove(0), name)?;
            Ok(ExprValue::Str(decode_hex_text(&text)?))
        }
        "len" => {
            let text = expect_string(values.remove(0), name)?;
            Ok(ExprValue::Int(text.len() as i64))
        }
        "concat" => {
            let mut output = String::new();
            for value in values {
                output.push_str(&expect_string(value, name)?);
            }
            Ok(ExprValue::Str(output))
        }
        "replace" => {
            let subject = expect_string(values.remove(0), name)?;
            let from = expect_string(values.remove(0), name)?;
            let to = expect_string(values.remove(0), name)?;
            Ok(ExprValue::Str(subject.replace(&from, &to)))
        }
        "prefix" => {
            let first = expect_string(values.remove(0), name)?;
            let second = expect_string(values.remove(0), name)?;
            Ok(ExprValue::Str(format!("{second}{first}")))
        }
        "suffix" => {
            let first = expect_string(values.remove(0), name)?;
            let second = expect_string(values.remove(0), name)?;
            Ok(ExprValue::Str(format!("{first}{second}")))
        }
        "slice" => {
            let subject = expect_string(values.remove(0), name)?;
            let start = match values.remove(0) {
                ExprValue::Int(value) => value,
                ExprValue::Str(_) => return Err("`slice` bounds must be integers".to_string()),
            };
            let end = match values.remove(0) {
                ExprValue::Int(value) => value,
                ExprValue::Str(_) => return Err("`slice` bounds must be integers".to_string()),
            };
            if start < 0 || end < start {
                return Err("invalid slice bounds".to_string());
            }
            let start = start as usize;
            let end = end as usize;
            if end > subject.len()
                || !subject.is_char_boundary(start)
                || !subject.is_char_boundary(end)
            {
                return Err("invalid slice bounds".to_string());
            }
            Ok(ExprValue::Str(subject[start..end].to_string()))
        }
        other => Err(format!("unknown function `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_versions_are_strict() {
        assert!(validate_tool_name("hex-decode_2").is_ok());
        assert!(validate_tool_name("Hex").is_err());
        assert!(validate_tool_name("../escape").is_err());
        assert!(validate_tool_name("").is_err());
        assert!(validate_version("0.1.0").is_ok());
        assert!(validate_version("1.0.0-rc.1").is_ok());
        assert!(validate_version("v1").is_err());
    }

    #[test]
    fn hex_decode_matches_reference_cases() {
        assert_eq!(decode_hex_text("68656c6c6f").unwrap(), "hello");
        assert_eq!(decode_hex_text("0x516174").unwrap(), "Qat");
        assert_eq!(decode_hex_text("  6869  ").unwrap(), "hi");
        assert_eq!(decode_hex_text("").unwrap(), "");
        assert_eq!(decode_hex_text("zz").unwrap_err(), "invalid hex digit");
        assert_eq!(
            decode_hex_text("abc").unwrap_err(),
            "odd number of hex digits"
        );
        assert_eq!(
            decode_hex_text("ff").unwrap_err(),
            "decoded bytes are not valid UTF-8"
        );
        assert_eq!(encode_hex_text("QAT"), "514154");
    }

    #[test]
    fn key_value_parser_is_canonical_and_reports_line_numbers() {
        assert_eq!(
            parse_key_values("b=2\na = 1\n# comment\n").unwrap(),
            "{\"a\":\"1\",\"b\":\"2\"}"
        );
        assert_eq!(
            parse_key_values("key=a=b\nkey=a\"b\\c\n").unwrap(),
            "{\"key\":\"a\\\"b\\\\c\"}"
        );
        assert_eq!(
            parse_key_values("ok=1\nbad line").unwrap_err(),
            "line 2 is missing '='"
        );
        assert_eq!(
            parse_key_values("=orphan").unwrap_err(),
            "line 1 has an empty key"
        );
    }

    #[test]
    fn json_normalizer_sorts_keys_and_preserves_numbers() {
        assert_eq!(
            normalize_json("{\"b\":1,\"a\":[true,null,\"x\"]}").unwrap(),
            "{\"a\":[true,null,\"x\"],\"b\":1}"
        );
        assert_eq!(
            normalize_json(" {\n \"z\": -0.50e+2, \"a\": {\"y\": \"\\u0041\"}\n} ").unwrap(),
            "{\"a\":{\"y\":\"A\"},\"z\":-0.50e+2}"
        );
        assert_eq!(normalize_json("\"\\ud83d\\ude00\"").unwrap(), "\"😀\"");
        assert_eq!(normalize_json("{bad").unwrap_err(), "invalid JSON");
        assert_eq!(normalize_json("{} trailing").unwrap_err(), "invalid JSON");
        assert_eq!(normalize_json("01").unwrap_err(), "invalid JSON");
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert_eq!(normalize_json(&deep).unwrap_err(), "JSON nesting too deep");
        let shallow = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert!(normalize_json(&shallow).is_ok());
    }

    #[test]
    fn expression_parser_validates_types_and_evaluates() {
        let expr = Expr::parse("upper(trim(input))").unwrap();
        expr.validate().unwrap();
        assert_eq!(expr.evaluate_text("  qat  ").unwrap(), "QAT");

        let expr = Expr::parse("concat(prefix(input, \"-\"), hex_encode(\"A\"))").unwrap();
        expr.validate().unwrap();
        assert_eq!(expr.evaluate_text("x").unwrap(), "-x41");

        let expr = Expr::parse("suffix(input, \"!\")").unwrap();
        assert_eq!(expr.evaluate_text("hi").unwrap(), "hi!");

        let expr = Expr::parse("slice(reverse(input), 1, 3)").unwrap();
        expr.validate().unwrap();
        assert_eq!(expr.evaluate_text("abcdef").unwrap(), "ed");

        let expr = Expr::parse("replace(input, \"a\", \"o\")").unwrap();
        assert_eq!(expr.evaluate_text("banana").unwrap(), "bonono");

        let expr = Expr::parse("hex_decode(input)").unwrap();
        assert_eq!(expr.evaluate_text("516174").unwrap(), "Qat");
        assert_eq!(expr.evaluate_text("zz").unwrap_err(), "invalid hex digit");

        let expr = Expr::parse("len(input)").unwrap();
        assert!(expr.validate().is_err(), "top-level integer is rejected");

        let expr = Expr::parse("slice(input, 0, len(input))").unwrap();
        expr.validate().unwrap();
        assert_eq!(expr.evaluate_text("ok").unwrap(), "ok");

        assert!(Expr::parse("unknown(input)").unwrap().validate().is_err());
        assert!(Expr::parse("upper()").unwrap().validate().is_err());
        assert!(Expr::parse("upper(input").is_err());
        assert!(Expr::parse("\"unterminated").is_err());
        assert!(Expr::parse("1").unwrap().validate().is_err());
        assert!(Expr::parse("slice(input, \"a\", 2)")
            .unwrap()
            .validate()
            .is_err());
    }

    #[test]
    fn merged_test_cases_keep_caller_expectations_first() {
        let request_examples = vec![Example::new("6869", "hi")];
        let cases = merge_test_cases(&ToolOperation::HexDecode, &request_examples).unwrap();
        assert_eq!(cases[0], TestCase::new("6869", "hi"));
        assert!(cases.iter().any(|case| case.input == "zz"));
        assert_eq!(
            cases
                .iter()
                .find(|case| case.input == "zz")
                .unwrap()
                .expected,
            "error: invalid hex digit"
        );
        assert_eq!(cases.len(), 5);
    }
}
