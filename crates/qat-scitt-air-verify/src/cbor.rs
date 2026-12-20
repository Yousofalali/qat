//! CBOR decoder for the subset used by COSE_Sign1 AgentInteractionRecords.
//! Definite lengths only. Maps keep insertion order and reject duplicate keys.

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Uint(u64),
    Nint(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Tag(u64, Box<Value>),
    Null,
}

pub fn decode(bytes: &[u8]) -> Result<Value, String> {
    let mut cursor = Cursor { bytes, pos: 0 };
    let value = cursor.value()?;
    if cursor.pos != bytes.len() {
        return Err("trailing CBOR bytes".to_string());
    }
    Ok(value)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn value(&mut self) -> Result<Value, String> {
        let initial = self.byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            0 => Ok(Value::Uint(self.argument(additional)?)),
            1 => {
                let value = self.argument(additional)?;
                let signed =
                    -1i64 - i64::try_from(value).map_err(|_| "negative integer overflow")?;
                Ok(Value::Nint(signed))
            }
            2 => {
                let len = self.length(additional)?;
                Ok(Value::Bytes(self.take(len)?.to_vec()))
            }
            3 => {
                let len = self.length(additional)?;
                let text = std::str::from_utf8(self.take(len)?)
                    .map_err(|_| "CBOR text is not UTF-8".to_string())?;
                Ok(Value::Text(text.to_string()))
            }
            4 => {
                let len = self.length(additional)?;
                // Each item needs at least one byte, so a count past the
                // remaining input cannot be satisfied and must not reserve.
                if len > self.bytes.len().saturating_sub(self.pos) {
                    return Err("CBOR array length exceeds the remaining input".to_string());
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.value()?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len = self.length(additional)?;
                if len > self.bytes.len().saturating_sub(self.pos) / 2 {
                    return Err("CBOR map length exceeds the remaining input".to_string());
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    let key = self.value()?;
                    if items.iter().any(|(existing, _)| existing == &key) {
                        return Err("duplicate CBOR map key".to_string());
                    }
                    let value = self.value()?;
                    items.push((key, value));
                }
                Ok(Value::Map(items))
            }
            6 => {
                let tag = self.argument(additional)?;
                Ok(Value::Tag(tag, Box::new(self.value()?)))
            }
            7 if additional == 22 => Ok(Value::Null),
            _ => Err(format!("unsupported CBOR major type {major}")),
        }
    }

    fn argument(&mut self, additional: u8) -> Result<u64, String> {
        match additional {
            n if n < 24 => Ok(u64::from(n)),
            24 => Ok(u64::from(self.byte()?)),
            25 => {
                let bytes = self.take(2)?;
                Ok(u64::from(u16::from_be_bytes([bytes[0], bytes[1]])))
            }
            26 => {
                let bytes = self.take(4)?;
                Ok(u64::from(u32::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ])))
            }
            27 => {
                let bytes = self.take(8)?;
                Ok(u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]))
            }
            _ => Err("indefinite CBOR length".to_string()),
        }
    }

    fn length(&mut self, additional: u8) -> Result<usize, String> {
        usize::try_from(self.argument(additional)?).map_err(|_| "CBOR length overflow".to_string())
    }

    fn byte(&mut self) -> Result<u8, String> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "truncated CBOR".to_string())?;
        self.pos += 1;
        Ok(byte)
    }

    fn take(&mut self, len: usize) -> Result<&[u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "CBOR length overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated CBOR".to_string())?;
        self.pos = end;
        Ok(slice)
    }
}

pub fn map_get<'a>(map: &'a [(Value, Value)], key: &Value) -> Option<&'a Value> {
    map.iter()
        .find(|(item, _)| item == key)
        .map(|(_, value)| value)
}

pub fn encode_sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // array(4)
    out.push(0x84);
    write_text(&mut out, "Signature1");
    write_bytes(&mut out, protected);
    write_bytes(&mut out, &[]);
    write_bytes(&mut out, payload);
    out
}

fn write_text(out: &mut Vec<u8>, text: &str) {
    write_len(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_len(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

fn write_len(out: &mut Vec<u8>, major: u8, len: usize) {
    let major = major << 5;
    if len < 24 {
        out.push(major | len as u8);
    } else if len < 256 {
        out.push(major | 24);
        out.push(len as u8);
    } else if len < 65536 {
        out.push(major | 25);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(major | 26);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}
