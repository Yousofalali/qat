//! Minimal IP/CIDR matching used by policy checks (no external dependency).

use std::net::IpAddr;

/// True when `ip` is inside `cidr` (`10.0.0.0/8`, `192.168.1.4`, `::1/128`).
/// A bare address is treated as a host route. Malformed input never matches.
pub fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let cidr = cidr.trim();
    let (base, prefix) = match cidr.split_once('/') {
        Some((base, prefix)) => match prefix.parse::<u32>() {
            Ok(prefix) => (base, Some(prefix)),
            Err(_) => return false,
        },
        None => (cidr, None),
    };
    let Ok(base) = base.parse::<IpAddr>() else {
        return false;
    };
    // An IPv4-mapped IPv6 address is compared as IPv4.
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    match (base, ip) {
        (IpAddr::V4(base), IpAddr::V4(ip)) => {
            let prefix = prefix.unwrap_or(32);
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(base) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(base), IpAddr::V6(ip)) => {
            let prefix = prefix.unwrap_or(128);
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(base) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

/// True for `127.0.0.0/8`, `::1` and IPv4-mapped loopback.
pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.is_loopback())
            .unwrap_or_else(|| v6.is_loopback()),
        IpAddr::V4(v4) => v4.is_loopback(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching_is_exact_and_rejects_garbage() {
        assert!(cidr_contains("10.0.0.0/8", "10.200.3.4".parse().unwrap()));
        assert!(!cidr_contains("10.0.0.0/8", "11.0.0.1".parse().unwrap()));
        assert!(cidr_contains("192.168.1.4", "192.168.1.4".parse().unwrap()));
        assert!(!cidr_contains(
            "192.168.1.4",
            "192.168.1.5".parse().unwrap()
        ));
        assert!(cidr_contains("0.0.0.0/0", "8.8.8.8".parse().unwrap()));
        assert!(cidr_contains(
            "2001:db8::/32",
            "2001:db8::1".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "2001:db8::/32",
            "2001:db9::1".parse().unwrap()
        ));
        assert!(cidr_contains(
            "10.0.0.0/8",
            "::ffff:10.1.1.1".parse().unwrap()
        ));
        assert!(!cidr_contains("10.0.0.0/33", "10.0.0.1".parse().unwrap()));
        assert!(!cidr_contains("not-a-cidr", "10.0.0.1".parse().unwrap()));
        assert!(!cidr_contains("10.0.0.0/x", "10.0.0.1".parse().unwrap()));
        assert!(!cidr_contains("::1", "127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn loopback_includes_mapped_addresses() {
        assert!(is_loopback("127.9.9.9".parse().unwrap()));
        assert!(is_loopback("::1".parse().unwrap()));
        assert!(is_loopback("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback("10.0.0.1".parse().unwrap()));
    }
}
