//! Strict JSON, as Tracekit format v2 section 1 requires of every JSON text a
//! verifier reads. The parser keeps whether each number was written as an
//! integer token, because the event schema treats `1.0` as a non-integer.

use std::collections::BTreeSet;

/// A parsed JSON value. Object keys are unique; order is the input order.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

/// A JSON number. `int_token` is true when the token had no fraction or exponent.
#[derive(Debug, Clone, PartialEq)]
pub struct Number {
    pub value: f64,
    pub int_token: bool,
    pub raw: String,
}

impl Value {
    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object()?
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Integer value when the token was written as an integer and fits in i64.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Number(number) if number.int_token => {
                // `-0` is an integer token whose value is zero, but it is not
                // the canonical spelling of that integer. Fields that must be
                // integers reject it.
                if number.raw == "-0" {
                    return None;
                }
                let value = number.value;
                if value >= i64::MIN as f64 && value <= i64::MAX as f64 && value.fract() == 0.0 {
                    Some(value as i64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(flag) => Some(*flag),
            _ => None,
        }
    }
}

/// Why a JSON text was rejected. Codes match the format's strict-parser table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub code: &'static str,
    pub message: String,
}

impl JsonError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

const MAX_DEPTH: usize = 128;
const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0;

/// Parse one JSON text. The whole input must be exactly one value.
pub fn parse(input: &str) -> Result<Value, JsonError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::new(
            "syntax",
            "trailing data after the JSON value",
        ));
    }
    Ok(value)
}

/// Parse bytes that must be UTF-8.
pub fn parse_bytes(input: &[u8]) -> Result<Value, JsonError> {
    let text = std::str::from_utf8(input)
        .map_err(|_| JsonError::new("invalid_utf8", "input is not valid UTF-8"))?;
    parse(text)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while let Some(byte) = self.bytes.get(self.pos) {
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, JsonError> {
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", Value::Null),
            Some(b't') => self.parse_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", Value::Bool(false)),
            Some(b'"') => Ok(Value::String(self.parse_string()?)),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-') if self.bytes.get(self.pos..self.pos + 9) == Some(b"-Infinity") => Err(
                JsonError::new("non_finite", "NaN and Infinity are not JSON numbers"),
            ),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(b'N') | Some(b'I') => Err(JsonError::new(
                "non_finite",
                "NaN and Infinity are not JSON numbers",
            )),
            Some(_) => Err(JsonError::new("syntax", "unexpected character")),
            None => Err(JsonError::new("syntax", "unexpected end of input")),
        }
    }

    fn parse_literal(&mut self, literal: &[u8], value: Value) -> Result<Value, JsonError> {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Ok(value)
        } else if literal == b"null" {
            Err(JsonError::new("syntax", "invalid literal"))
        } else {
            Err(JsonError::new("syntax", "invalid literal"))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, JsonError> {
        let depth = depth + 1;
        if depth > MAX_DEPTH {
            return Err(JsonError::new("depth", "nesting deeper than 128"));
        }
        self.pos += 1; // [
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Value::Array(items)),
                _ => return Err(JsonError::new("syntax", "expected ',' or ']'")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, JsonError> {
        let depth = depth + 1;
        if depth > MAX_DEPTH {
            return Err(JsonError::new("depth", "nesting deeper than 128"));
        }
        self.pos += 1; // {
        self.skip_ws();
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::new("syntax", "object key must be a string"));
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(JsonError::new("duplicate_key", "duplicate object key"));
            }
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(JsonError::new("syntax", "expected ':'"));
            }
            self.skip_ws();
            let value = self.parse_value(depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Value::Object(entries)),
                _ => return Err(JsonError::new("syntax", "expected ',' or '}'")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let byte = self
                .bump()
                .ok_or_else(|| JsonError::new("syntax", "unterminated string"))?;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| JsonError::new("syntax", "unterminated escape"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&unit) {
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(JsonError::new(
                                        "lone_surrogate",
                                        "lone UTF-16 surrogate",
                                    ));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(JsonError::new(
                                        "lone_surrogate",
                                        "lone UTF-16 surrogate",
                                    ));
                                }
                                let scalar = 0x10000
                                    + (((unit - 0xD800) as u32) << 10)
                                    + (low - 0xDC00) as u32;
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    JsonError::new("lone_surrogate", "invalid surrogate pair")
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                return Err(JsonError::new(
                                    "lone_surrogate",
                                    "lone UTF-16 surrogate",
                                ));
                            } else {
                                let ch = char::from_u32(unit as u32).ok_or_else(|| {
                                    JsonError::new("syntax", "invalid unicode escape")
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(JsonError::new("syntax", "invalid escape")),
                    }
                }
                b if b < 0x20 => {
                    return Err(JsonError::new("syntax", "unescaped control character"));
                }
                b if b < 0x80 => out.push(b as char),
                _ => {
                    // Multi-byte UTF-8: the input was already validated as UTF-8.
                    let start = self.pos - 1;
                    let width = utf8_width(byte);
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err(JsonError::new("invalid_utf8", "truncated UTF-8"));
                    }
                    let text = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| JsonError::new("invalid_utf8", "invalid UTF-8"))?;
                    out.push_str(text);
                    self.pos = end;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let mut value = 0u16;
        for _ in 0..4 {
            let byte = self
                .bump()
                .ok_or_else(|| JsonError::new("syntax", "truncated unicode escape"))?;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(JsonError::new("syntax", "invalid unicode escape")),
            };
            value = (value << 4) | u16::from(digit);
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Value, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::new("syntax", "leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::new("syntax", "invalid number")),
        }
        let mut int_token = true;
        if self.peek() == Some(b'.') {
            int_token = false;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new("syntax", "fraction needs a digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            int_token = false;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new("syntax", "exponent needs a digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JsonError::new("syntax", "invalid number"))?
            .to_string();
        if int_token {
            let digits = raw.trim_start_matches('-');
            if digits.len() > 16 {
                return Err(JsonError::new(
                    "int_range",
                    "integer token longer than 16 digits",
                ));
            }
            let value: f64 = raw
                .parse()
                .map_err(|_| JsonError::new("syntax", "invalid number"))?;
            if value.abs() > MAX_SAFE_INT {
                return Err(JsonError::new(
                    "int_range",
                    "integer token above 2^53-1 in magnitude",
                ));
            }
            return Ok(Value::Number(Number {
                value,
                int_token: true,
                raw,
            }));
        }
        let value: f64 = raw
            .parse()
            .map_err(|_| JsonError::new("syntax", "invalid number"))?;
        if !value.is_finite() {
            return Err(JsonError::new("non_finite", "number overflows to infinity"));
        }
        Ok(Value::Number(Number {
            value,
            int_token: false,
            raw,
        }))
    }
}

fn utf8_width(byte: u8) -> usize {
    if byte & 0b1110_0000 == 0b1100_0000 {
        2
    } else if byte & 0b1111_0000 == 0b1110_0000 {
        3
    } else if byte & 0b1111_1000 == 0b1111_0000 {
        4
    } else {
        1
    }
}
