//! JSON parsing that refuses an object with the same key twice.
//!
//! The proxy decides on the parsed message but forwards the original line.
//! `serde_json` keeps the last of two equal keys, other parsers keep the first,
//! so with `{"path": "../x", "path": "notes/todo.txt"}` the gate and the server
//! could read two different calls. Such a line has no single meaning and is
//! handled like any other malformed line.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// Parse one complete JSON value; a repeated key is an error.
pub(super) fn from_slice(input: &[u8]) -> serde_json::Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let value = UniqueKeys.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

struct UniqueKeys;

impl<'de> DeserializeSeed<'de> for UniqueKeys {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without repeated keys")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut list = Vec::new();
        while let Some(item) = items.next_element_seed(UniqueKeys)? {
            list.push(item);
        }
        Ok(Value::Array(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = members.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom("an object has the same key twice"));
            }
            object.insert(key, members.next_value_seed(UniqueKeys)?);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_ordinary_json_like_serde_json() {
        let text =
            r#" {"a": [1, -2, 0.5, 1e3, null, true, "x\n\u00e9"], "b": {"a": {}}, "c": []} "#;
        assert_eq!(
            from_slice(text.as_bytes()).expect("parse"),
            serde_json::from_str::<Value>(text).expect("parse with serde_json")
        );
        assert_eq!(
            from_slice(b"18446744073709551615").unwrap(),
            json!(u64::MAX)
        );
    }

    #[test]
    fn refuses_repeated_keys_at_every_depth_and_trailing_text() {
        for text in [
            r#"{"path": "../x", "path": "notes/todo.txt"}"#,
            r#"{"a": [{"b": {"c": 1, "c": 1}}]}"#,
            r#"{"path": 1, "p\u0061th": 2}"#,
        ] {
            let error = from_slice(text.as_bytes()).expect_err(text);
            assert!(error.to_string().contains("same key twice"), "{error}");
        }
        assert!(from_slice(b"{} {}").is_err());
        assert!(from_slice(b"{\"a\": }").is_err());
    }
}
