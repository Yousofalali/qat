//! Standard base64. Checkpoint notes and vkeys require the canonical encoding
//! (RFC 4648, with padding, unused bits zero). Other bundle fields accept the
//! standard alphabet with padding.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let b0 = bytes[index];
        let b1 = bytes.get(index + 1).copied();
        let b2 = bytes.get(index + 2).copied();
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        match (b1, b2) {
            (Some(b1), Some(b2)) => {
                out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                out.push(ALPHABET[(b2 & 0x3f) as usize] as char);
            }
            (Some(b1), None) => {
                out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(ALPHABET[((b1 & 0x0f) << 2) as usize] as char);
                out.push('=');
            }
            _ => {
                out.push(ALPHABET[((b0 & 0x03) << 4) as usize] as char);
                out.push('=');
                out.push('=');
            }
        }
        index += 3;
    }
    out
}

/// Decode standard base64 with padding. `canonical` also requires that the
/// unused bits of the last quantum are zero and that re-encoding matches.
pub fn decode(text: &str, canonical: bool) -> Result<Vec<u8>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if text.len() % 4 != 0 {
        return Err("base64 length is not a multiple of 4".to_string());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut index = 0;
    while index < bytes.len() {
        let chunk = &bytes[index..index + 4];
        let last = index + 4 == bytes.len();
        let pad = chunk.iter().rev().take_while(|b| **b == b'=').count();
        if pad > 2 || (!last && pad > 0) {
            return Err("invalid base64 padding".to_string());
        }
        let mut values = [0u8; 4];
        for (slot, byte) in chunk.iter().enumerate() {
            if *byte == b'=' {
                if slot < 4 - pad {
                    return Err("invalid base64 padding".to_string());
                }
                values[slot] = 0;
            } else {
                values[slot] = decode_digit(*byte)?;
            }
        }
        out.push((values[0] << 2) | (values[1] >> 4));
        if pad < 2 {
            out.push((values[1] << 4) | (values[2] >> 2));
        }
        if pad < 1 {
            out.push((values[2] << 6) | values[3]);
        }
        if canonical {
            if pad == 2 && values[1] & 0x0f != 0 {
                return Err("non-canonical base64".to_string());
            }
            if pad == 1 && values[2] & 0x03 != 0 {
                return Err("non-canonical base64".to_string());
            }
        }
        index += 4;
    }
    if canonical && encode(&out) != text {
        return Err("non-canonical base64".to_string());
    }
    Ok(out)
}

fn decode_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid base64 character".to_string()),
    }
}
