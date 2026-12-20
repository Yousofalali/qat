//! Deterministic template synthesizer.
//!
//! Generates a complete `#![no_std]` WIT guest for the built-in operations and
//! for the QAT expression language. The generated code is plain Rust with no
//! dependencies beyond `core`/`alloc`; the ABI scaffold is taken verbatim from
//! `rsi-tool-template/src/lib.rs` so the on-disk template and generated guests
//! cannot drift.

use crate::builder::{template_body_span, TEMPLATE_LIB_RS};
use crate::error::RsiError;
use crate::operations::{Expr, ToolOperation};
use crate::synthesizer::{
    SynthesisBackend, SynthesisFuture, SynthesisOutcome, SynthesisRequest, Synthesizer,
};

const HELP_HEX: &str = r#"
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub fn hex_encode_text(input: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(input.len() * 2);
    for &byte in input.as_bytes() {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

pub fn hex_decode_text(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    let digits = if let Some(rest) = trimmed.strip_prefix("0x") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("0X") {
        rest
    } else {
        trimmed
    };
    let raw = digits.as_bytes();
    if raw.len() % 2 != 0 {
        return Err(String::from("odd number of hex digits"));
    }
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    let mut index = 0;
    while index < raw.len() {
        let high = match hex_nibble(raw[index]) {
            Some(value) => value,
            None => return Err(String::from("invalid hex digit")),
        };
        let low = match hex_nibble(raw[index + 1]) {
            Some(value) => value,
            None => return Err(String::from("invalid hex digit")),
        };
        bytes.push((high << 4) | low);
        index += 2;
    }
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(_) => Err(String::from("decoded bytes are not valid UTF-8")),
    }
}
"#;

const HELP_JSON_ESCAPE: &str = r#"
fn escape_json_string_into(output: &mut String, value: &str) {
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
"#;

const HELP_KEY_VALUE: &str = r#"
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
        entries.insert(String::from(key), String::from(value.trim()));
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
"#;

const HELP_JSON: &str = r#"
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Text(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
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

    fn parse_document(mut self) -> Result<JsonValue, String> {
        self.skip_whitespace();
        let value = self.parse_value()?;
        self.skip_whitespace();
        if self.position != self.bytes.len() {
            return Err(String::from("invalid JSON"));
        }
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        match self.peek() {
            Some(b'n') => {
                self.expect_literal("null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.expect_literal("true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal("false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'"') => Ok(JsonValue::Text(self.parse_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-') | Some(b'0'..=b'9') => Ok(JsonValue::Number(self.parse_number()?)),
            _ => Err(String::from("invalid JSON")),
        }
    }

    fn expect_literal(&mut self, literal: &str) -> Result<(), String> {
        if self.input[self.position..].starts_with(literal) {
            self.position += literal.len();
            Ok(())
        } else {
            Err(String::from("invalid JSON"))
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
                    return Err(String::from("invalid JSON"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => return Err(String::from("invalid JSON")),
        }
        if self.peek() == Some(b'.') {
            self.position += 1;
            let fraction_start = self.position;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
            if self.position == fraction_start {
                return Err(String::from("invalid JSON"));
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
                return Err(String::from("invalid JSON"));
            }
        }
        Ok(String::from(&self.input[start..self.position]))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.position + 4 > self.bytes.len() {
            return Err(String::from("invalid JSON"));
        }
        let mut value: u16 = 0;
        let mut offset = 0;
        while offset < 4 {
            let nibble = match hex_nibble(self.bytes[self.position + offset]) {
                Some(value) => value,
                None => return Err(String::from("invalid JSON")),
            };
            value = (value << 4) | nibble as u16;
            offset += 1;
        }
        self.position += 4;
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.position += 1;
        let mut output = String::new();
        loop {
            let character = match self.input[self.position..].chars().next() {
                Some(character) => character,
                None => return Err(String::from("invalid JSON")),
            };
            match character {
                '"' => {
                    self.position += 1;
                    return Ok(output);
                }
                '\\' => {
                    self.position += 1;
                    let escape = match self.input[self.position..].chars().next() {
                        Some(character) => character,
                        None => return Err(String::from("invalid JSON")),
                    };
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
                                    return Err(String::from("invalid JSON"));
                                }
                                self.position += 1;
                                if self.peek() != Some(b'u') {
                                    return Err(String::from("invalid JSON"));
                                }
                                self.position += 1;
                                let second = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(String::from("invalid JSON"));
                                }
                                let code = 0x10000
                                    + (((first as u32) - 0xD800) << 10)
                                    + ((second as u32) - 0xDC00);
                                match char::from_u32(code) {
                                    Some(decoded) => output.push(decoded),
                                    None => return Err(String::from("invalid JSON")),
                                }
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(String::from("invalid JSON"));
                            } else {
                                match char::from_u32(first as u32) {
                                    Some(decoded) => output.push(decoded),
                                    None => return Err(String::from("invalid JSON")),
                                }
                            }
                        }
                        _ => return Err(String::from("invalid JSON")),
                    }
                }
                other => {
                    if (other as u32) < 0x20 {
                        return Err(String::from("invalid JSON"));
                    }
                    output.push(other);
                    self.position += other.len_utf8();
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.position += 1;
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting too deep"));
        }
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(values));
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
                        return Err(String::from("invalid JSON"));
                    }
                }
                Some(b']') => {
                    self.position += 1;
                    break;
                }
                _ => return Err(String::from("invalid JSON")),
            }
        }
        self.depth -= 1;
        Ok(JsonValue::Array(values))
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.position += 1;
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting too deep"));
        }
        let mut entries: BTreeMap<String, JsonValue> = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(String::from("invalid JSON"));
            }
            let key = self.parse_string()?;
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                return Err(String::from("invalid JSON"));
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
                        return Err(String::from("invalid JSON"));
                    }
                }
                Some(b'}') => {
                    self.position += 1;
                    break;
                }
                _ => return Err(String::from("invalid JSON")),
            }
        }
        self.depth -= 1;
        Ok(JsonValue::Object(entries))
    }
}

fn write_json(output: &mut String, value: &JsonValue) {
    match value {
        JsonValue::Null => output.push_str("null"),
        JsonValue::Bool(true) => output.push_str("true"),
        JsonValue::Bool(false) => output.push_str("false"),
        JsonValue::Number(number) => output.push_str(number),
        JsonValue::Text(text) => escape_json_string_into(output, text),
        JsonValue::Array(values) => {
            output.push('[');
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_json(output, item);
            }
            output.push(']');
        }
        JsonValue::Object(entries) => {
            output.push('{');
            for (index, (key, value)) in entries.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                escape_json_string_into(output, key);
                output.push(':');
                write_json(output, value);
            }
            output.push('}');
        }
    }
}

pub fn normalize_json(input: &str) -> Result<String, String> {
    let value = JsonParser::new(input).parse_document()?;
    let mut output = String::new();
    write_json(&mut output, &value);
    Ok(output)
}
"#;

const HELP_EXPRESSION: &str = r#"
#[derive(Clone)]
enum ExprValue {
    Str(String),
    Int(i64),
}

fn expect_string(value: ExprValue, function: &str) -> Result<String, String> {
    match value {
        ExprValue::Str(text) => Ok(text),
        ExprValue::Int(_) => Err(format!("`{function}` expects a string argument")),
    }
}

fn op_upper(value: ExprValue) -> Result<ExprValue, String> {
    Ok(ExprValue::Str(expect_string(value, "upper")?.to_uppercase()))
}

fn op_lower(value: ExprValue) -> Result<ExprValue, String> {
    Ok(ExprValue::Str(expect_string(value, "lower")?.to_lowercase()))
}

fn op_trim(value: ExprValue) -> Result<ExprValue, String> {
    let text = expect_string(value, "trim")?;
    Ok(ExprValue::Str(String::from(text.trim())))
}

fn op_reverse(value: ExprValue) -> Result<ExprValue, String> {
    let text = expect_string(value, "reverse")?;
    Ok(ExprValue::Str(text.chars().rev().collect()))
}

fn op_hex_encode(value: ExprValue) -> Result<ExprValue, String> {
    let text = expect_string(value, "hex_encode")?;
    Ok(ExprValue::Str(hex_encode_text(&text)))
}

fn op_hex_decode(value: ExprValue) -> Result<ExprValue, String> {
    let text = expect_string(value, "hex_decode")?;
    Ok(ExprValue::Str(hex_decode_text(&text)?))
}

fn op_len(value: ExprValue) -> Result<ExprValue, String> {
    let text = expect_string(value, "len")?;
    Ok(ExprValue::Int(text.len() as i64))
}

fn op_concat(first: ExprValue, second: ExprValue) -> Result<ExprValue, String> {
    let mut left = expect_string(first, "concat")?;
    let right = expect_string(second, "concat")?;
    left.push_str(&right);
    Ok(ExprValue::Str(left))
}

fn op_replace(subject: ExprValue, from: ExprValue, to: ExprValue) -> Result<ExprValue, String> {
    let subject = expect_string(subject, "replace")?;
    let from = expect_string(from, "replace")?;
    let to = expect_string(to, "replace")?;
    Ok(ExprValue::Str(subject.replace(&from, &to)))
}

fn op_slice(subject: ExprValue, start_value: ExprValue, end_value: ExprValue) -> Result<ExprValue, String> {
    let subject = expect_string(subject, "slice")?;
    let start = match start_value {
        ExprValue::Int(value) => value,
        ExprValue::Str(_) => return Err(String::from("`slice` bounds must be integers")),
    };
    let end = match end_value {
        ExprValue::Int(value) => value,
        ExprValue::Str(_) => return Err(String::from("`slice` bounds must be integers")),
    };
    if start < 0 || end < start {
        return Err(String::from("invalid slice bounds"));
    }
    let start = start as usize;
    let end = end as usize;
    if end > subject.len()
        || !subject.is_char_boundary(start)
        || !subject.is_char_boundary(end)
    {
        return Err(String::from("invalid slice bounds"));
    }
    Ok(ExprValue::Str(String::from(&subject[start..end])))
}
"#;

const RUN_SUCCESS: &str = "        match RESULT {\n            Ok(value) => value,\n            Err(message) => qat_helpers::fail(&message),\n        }";

/// Deterministic offline synthesizer for the built-in operations.
#[derive(Debug, Clone, Copy, Default)]
pub struct TemplateSynthesizer;

impl TemplateSynthesizer {
    /// Create the deterministic synthesizer.
    pub fn new() -> Self {
        Self
    }

    /// Whether this operation can be generated without a model. All variants
    /// of [`ToolOperation`] are supported.
    pub fn supports(operation: &ToolOperation) -> bool {
        matches!(
            operation,
            ToolOperation::HexDecode
                | ToolOperation::HexEncode
                | ToolOperation::KeyValueParse
                | ToolOperation::JsonNormalize
                | ToolOperation::CustomExpression { .. }
        )
    }

    /// Render the complete guest source for `request`.
    pub fn render_source(&self, request: &SynthesisRequest) -> Result<String, RsiError> {
        request.validate()?;
        let (helpers, extra, run_body): (Vec<&str>, String, String) = match &request.operation {
            ToolOperation::HexDecode => (
                vec![HELP_HEX],
                String::new(),
                RUN_SUCCESS.replace("RESULT", "qat_helpers::hex_decode_text(&input)"),
            ),
            ToolOperation::HexEncode => (
                vec![HELP_HEX],
                String::new(),
                "        qat_helpers::hex_encode_text(&input)".to_string(),
            ),
            ToolOperation::KeyValueParse => (
                vec![HELP_JSON_ESCAPE, HELP_KEY_VALUE],
                String::new(),
                RUN_SUCCESS.replace("RESULT", "qat_helpers::parse_key_values(&input)"),
            ),
            ToolOperation::JsonNormalize => (
                vec![HELP_HEX, HELP_JSON_ESCAPE, HELP_JSON],
                String::new(),
                RUN_SUCCESS.replace("RESULT", "qat_helpers::normalize_json(&input)"),
            ),
            ToolOperation::CustomExpression { expression } => {
                let parsed = Expr::parse(expression)?;
                parsed.validate()?;
                let eval_code = expression_eval_code(&parsed)?;
                (
                    vec![HELP_HEX, HELP_EXPRESSION],
                    eval_code,
                    RUN_SUCCESS.replace("RESULT", "qat_helpers::eval(&input)"),
                )
            }
        };
        assemble_source(&helpers, &extra, &run_body)
    }

    /// Synchronous synthesis entry point (the trait implementation wraps this
    /// in an immediately-ready future).
    pub fn synthesize_blocking(
        &self,
        request: &SynthesisRequest,
    ) -> Result<SynthesisOutcome, RsiError> {
        let source = self.render_source(request)?;
        Ok(SynthesisOutcome {
            tool_name: request.tool_name.clone(),
            version: request.version.clone(),
            operation: request.operation.clone(),
            source,
            backend: SynthesisBackend::Template,
            model: None,
            fallback_reason: None,
            notes: vec![
                "deterministic template backend; no model was contacted".to_string(),
                format!(
                    "generated source for operation `{}` from host-verified semantics",
                    request.operation.kind()
                ),
            ],
        })
    }
}

impl Synthesizer for TemplateSynthesizer {
    fn name(&self) -> &'static str {
        "template"
    }

    fn synthesize<'a>(&'a self, request: &'a SynthesisRequest) -> SynthesisFuture<'a> {
        Box::pin(async move { self.synthesize_blocking(request) })
    }
}

fn assemble_source(helpers: &[&str], extra: &str, run_body: &str) -> Result<String, RsiError> {
    let (start, end) = template_body_span()?;
    let prefix = &TEMPLATE_LIB_RS[..start];
    let suffix = &TEMPLATE_LIB_RS[end..];

    let mut module = String::new();
    module.push_str("#[allow(dead_code, unused_imports)]\nmod qat_helpers {\n");
    module.push_str("    use alloc::collections::BTreeMap;\n");
    module.push_str("    use alloc::format;\n");
    module.push_str("    use alloc::string::String;\n");
    module.push_str("    use alloc::vec::Vec;\n\n");
    module.push_str("    const MAX_JSON_DEPTH: usize = 128;\n\n");
    module.push_str(
        "    pub fn fail(message: &str) -> String {\n        let mut output = String::from(\"error: \");\n        output.push_str(message);\n        output\n    }\n\n",
    );
    for helper in helpers {
        module.push_str(helper);
        module.push('\n');
    }
    if !extra.is_empty() {
        module.push_str(extra);
        module.push('\n');
    }
    module.push_str("}\n\n");

    let body = format!(
        "{module}struct Tool;\n\nimpl Guest for Tool {{\n    fn run(input: String) -> String {{\n{run_body}\n    }}\n}}\n\nexport!(Tool);\n"
    );
    Ok(format!("{prefix}{body}{suffix}"))
}

fn allocate(counter: &mut usize) -> usize {
    let id = *counter;
    *counter += 1;
    id
}

fn emit_expression(
    expr: &Expr,
    statements: &mut Vec<String>,
    counter: &mut usize,
) -> Result<usize, RsiError> {
    match expr {
        Expr::Input => {
            let id = allocate(counter);
            statements.push(format!("let n{id} = ExprValue::Str(String::from(input));"));
            Ok(id)
        }
        Expr::Str(text) => {
            let id = allocate(counter);
            statements.push(format!(
                "let n{id} = ExprValue::Str(String::from({text:?}));"
            ));
            Ok(id)
        }
        Expr::Int(value) => {
            let id = allocate(counter);
            statements.push(format!("let n{id} = ExprValue::Int({value}i64);"));
            Ok(id)
        }
        Expr::Call { name, args } => {
            let mut ids = Vec::with_capacity(args.len());
            for argument in args {
                ids.push(emit_expression(argument, statements, counter)?);
            }
            let id = allocate(counter);
            match name.as_str() {
                "upper" => statements.push(format!("let n{id} = op_upper(n{})?;", ids[0])),
                "lower" => statements.push(format!("let n{id} = op_lower(n{})?;", ids[0])),
                "trim" => statements.push(format!("let n{id} = op_trim(n{})?;", ids[0])),
                "reverse" => statements.push(format!("let n{id} = op_reverse(n{})?;", ids[0])),
                "hex_encode" => {
                    statements.push(format!("let n{id} = op_hex_encode(n{})?;", ids[0]))
                }
                "hex_decode" => {
                    statements.push(format!("let n{id} = op_hex_decode(n{})?;", ids[0]))
                }
                "len" => statements.push(format!("let n{id} = op_len(n{})?;", ids[0])),
                "concat" => {
                    let mut current = ids[0];
                    for &right in &ids[1..] {
                        let temporary = allocate(counter);
                        statements.push(format!(
                            "let n{temporary} = op_concat(n{current}, n{right})?;"
                        ));
                        current = temporary;
                    }
                    statements.push(format!("let n{id} = n{current};"));
                }
                "prefix" => {
                    statements.push(format!("let n{id} = op_concat(n{}, n{})?;", ids[1], ids[0]))
                }
                "suffix" => {
                    statements.push(format!("let n{id} = op_concat(n{}, n{})?;", ids[0], ids[1]))
                }
                "replace" => statements.push(format!(
                    "let n{id} = op_replace(n{}, n{}, n{})?;",
                    ids[0], ids[1], ids[2]
                )),
                "slice" => statements.push(format!(
                    "let n{id} = op_slice(n{}, n{}, n{})?;",
                    ids[0], ids[1], ids[2]
                )),
                other => {
                    return Err(RsiError::Expression(format!(
                        "unknown function `{other}` cannot be generated"
                    )))
                }
            }
            Ok(id)
        }
    }
}

fn expression_eval_code(expr: &Expr) -> Result<String, RsiError> {
    let mut statements = Vec::new();
    let mut counter = 0usize;
    let root = emit_expression(expr, &mut statements, &mut counter)?;
    let mut code = String::new();
    code.push_str("    pub fn eval(input: &str) -> Result<String, String> {\n");
    for statement in &statements {
        code.push_str("        ");
        code.push_str(statement);
        code.push('\n');
    }
    code.push_str(&format!("        match n{root} {{\n"));
    code.push_str("            ExprValue::Str(value) => Ok(value),\n");
    code.push_str(
        "            ExprValue::Int(_) => Err(String::from(\"the top-level expression must produce a string; `len` returns an integer\")),\n",
    );
    code.push_str("        }\n    }\n");
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::Example;

    fn rendered(operation: ToolOperation) -> String {
        let request = SynthesisRequest::new("demo-tool", "demo description", operation);
        // `include_str!` embeds the checkout's line endings. GitHub's Windows
        // runners check text files out with CRLF, so normalise before making
        // exact LF-based assertions about the top of the generated source.
        TemplateSynthesizer::new()
            .render_source(&request)
            .expect("template synthesis")
            .replace("\r\n", "\n")
    }

    #[test]
    fn generated_source_keeps_scaffold_and_markers_removed() {
        let source = rendered(ToolOperation::HexDecode);
        assert!(source.starts_with("#![no_std]\n#![no_main]"));
        assert!(source.contains("cabi_realloc"));
        assert!(source.contains("wit_bindgen::generate!"));
        assert!(source.contains("export!(Tool);"));
        assert!(!source.contains("QAT:TOOL-BODY"));
        assert!(source.contains("mod qat_helpers"));
        assert!(source.contains("qat_helpers::hex_decode_text(&input)"));
    }

    #[test]
    fn every_operation_renders_its_helpers() {
        let kv = rendered(ToolOperation::KeyValueParse);
        assert!(kv.contains("parse_key_values"));
        assert!(!kv.contains("normalize_json"));
        let json = rendered(ToolOperation::JsonNormalize);
        assert!(json.contains("normalize_json"));
        assert!(json.contains("MAX_JSON_DEPTH"));
        let hex = rendered(ToolOperation::HexEncode);
        assert!(hex.contains("hex_encode_text(&input)"));
        let expression = rendered(ToolOperation::CustomExpression {
            expression: "upper(trim(input))".to_string(),
        });
        assert!(expression.contains("pub fn eval(input: &str)"));
        assert!(expression.contains("op_upper"));
        assert!(expression.contains("op_trim"));
        assert!(expression.contains("qat_helpers::eval(&input)"));
    }

    #[test]
    fn expression_codegen_emits_unique_temporaries_and_literals() {
        let source = rendered(ToolOperation::CustomExpression {
            expression: "concat(\"a\\\"b\\n\", replace(input, \"x\", \"y\"))".to_string(),
        });
        assert!(source.contains("String::from(\"a\\\"b\\n\")"));
        assert!(source.contains("op_replace(n1, n2, n3)?"));
        assert!(source.contains("op_concat("));
        // n0 is the literal, n1 input, n2 and n3 literals, n4 replace, n5 concat.
        assert!(source.contains("let n4 = op_replace(n1, n2, n3)?;"));
    }

    #[test]
    fn invalid_expression_is_rejected_before_generation() {
        let request = SynthesisRequest::new(
            "bad-expr",
            "bad",
            ToolOperation::CustomExpression {
                expression: "upper(".to_string(),
            },
        );
        let error = TemplateSynthesizer::new().render_source(&request);
        assert!(error.is_err());
    }

    #[test]
    fn synthesis_outcome_reports_template_backend_honestly() {
        let request = SynthesisRequest::new(
            "kv-tool",
            "parse key value lines",
            ToolOperation::KeyValueParse,
        )
        .with_example(Example::new("a=1", "{\"a\":\"1\"}"));
        let outcome = TemplateSynthesizer::new()
            .synthesize_blocking(&request)
            .unwrap();
        assert_eq!(outcome.backend, SynthesisBackend::Template);
        assert!(outcome.model.is_none());
        assert!(outcome.fallback_reason.is_none());
        assert!(outcome.source.contains("parse_key_values"));
    }
}
