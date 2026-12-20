//! Human-friendly TTL parsing.

use crate::error::ScopeError;

/// Microseconds in one second; the time unit used by every token timestamp.
pub(crate) const MICROS_PER_SECOND: i64 = 1_000_000;

/// Largest TTL, in seconds, whose microsecond representation fits an `i64`.
pub(crate) const MAX_TTL_SECS: i64 = i64::MAX / MICROS_PER_SECOND;

/// Parse a TTL expression into a positive number of seconds.
///
/// Accepted syntax is a positive decimal integer followed by an optional,
/// case-insensitive unit suffix:
///
/// | suffix | meaning          |
/// |--------|------------------|
/// | `s`    | seconds          |
/// | `m`    | minutes (60 s)   |
/// | `h`    | hours (3600 s)   |
/// | `d`    | days (86 400 s)  |
///
/// A bare integer is treated as seconds. Surrounding whitespace and whitespace
/// between the number and its suffix are ignored. Compound expressions such as
/// `1h30m`, fractional values, signs, and zero are rejected, as is any value
/// that cannot be represented as `i64` microseconds.
///
/// ```
/// use qat_scope::parse_ttl;
/// assert_eq!(parse_ttl("45s").unwrap(), 45);
/// assert_eq!(parse_ttl("5m").unwrap(), 300);
/// assert_eq!(parse_ttl("2h").unwrap(), 7_200);
/// assert_eq!(parse_ttl("1d").unwrap(), 86_400);
/// assert!(parse_ttl("0s").is_err());
/// ```
pub fn parse_ttl(raw: &str) -> Result<i64, ScopeError> {
    let input = raw.trim();
    let invalid = |reason: &str| ScopeError::InvalidTtl {
        input: raw.to_string(),
        reason: reason.to_string(),
    };

    if input.is_empty() {
        return Err(invalid("TTL is empty"));
    }

    let (digits, multiplier): (&str, u64) = match input.as_bytes().last() {
        Some(b's' | b'S') => (&input[..input.len() - 1], 1),
        Some(b'm' | b'M') => (&input[..input.len() - 1], 60),
        Some(b'h' | b'H') => (&input[..input.len() - 1], 3_600),
        Some(b'd' | b'D') => (&input[..input.len() - 1], 86_400),
        Some(byte) if byte.is_ascii_digit() => (input, 1),
        _ => {
            return Err(invalid(
                "expected a positive integer followed by s, m, h, or d",
            ))
        }
    };

    let digits = digits.trim();
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid(
            "expected a positive integer followed by s, m, h, or d",
        ));
    }

    let value: u64 = digits
        .parse()
        .map_err(|_| invalid("TTL magnitude does not fit in 64 bits"))?;
    if value == 0 {
        return Err(invalid("TTL must be greater than zero"));
    }
    let seconds = value
        .checked_mul(multiplier)
        .ok_or_else(|| invalid("TTL magnitude is out of range"))?;
    if seconds > MAX_TTL_SECS as u64 {
        return Err(invalid(
            "TTL is too large to be represented as i64 microseconds",
        ));
    }
    Ok(seconds as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_suffix() {
        assert_eq!(parse_ttl("1s").expect("s"), 1);
        assert_eq!(parse_ttl("2m").expect("m"), 120);
        assert_eq!(parse_ttl("3h").expect("h"), 10_800);
        assert_eq!(parse_ttl("4d").expect("d"), 345_600);
    }

    #[test]
    fn boundary_values_are_enforced() {
        assert_eq!(parse_ttl(" 7d ").expect("padded"), 604_800);
        assert_eq!(parse_ttl("15M").expect("uppercase"), 900);
        assert_eq!(parse_ttl("30").expect("bare seconds"), 30);
        assert_eq!(
            parse_ttl(&format!("{}s", MAX_TTL_SECS)).expect("max"),
            MAX_TTL_SECS
        );
        assert!(parse_ttl(&format!("{}s", MAX_TTL_SECS as u128 + 1)).is_err());
    }

    #[test]
    fn rejects_malformed_ttls() {
        for bad in [
            "",
            "  ",
            "s",
            "m",
            "abc",
            "10x",
            "1.5h",
            "1h30m",
            "-1m",
            "+5s",
            "0s",
            "0d",
            "1w",
            "10ms",
            "1 2m",
            "999999999999999999999999999d",
        ] {
            assert!(parse_ttl(bad).is_err(), "{bad:?} should be rejected");
        }
    }
}
