//! Clean-room DNS wire-format codec used by the UDP sinkhole.
//!
//! Only the subset needed for a DNS sinkhole is implemented: a query parser
//! (with bounded compression-pointer following) and response builders for
//! NXDOMAIN, sinkhole A, REFUSED, SERVFAIL, FORMERR and NOTIMP. The codec
//! enforces RFC 1035 label/length limits and rejects non-printable labels
//! rather than silently mangling them.
//!
//! No upstream code was copied (DNSObelisk is AGPL-3.0); the implementation
//! is clean-room from the wire format in RFC 1035.

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::error::DnsError;

/// Size of the fixed DNS header.
pub const DNS_HEADER_LEN: usize = 12;
/// Maximum length of a textual domain name (RFC 1035 §2.3.4).
pub const MAX_NAME_LEN: usize = 253;
/// Maximum length of one label.
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum number of compression-pointer jumps followed while decoding one name.
pub const MAX_POINTER_JUMPS: usize = 32;

/// DNS record type: IPv4 address.
pub const TYPE_A: u16 = 1;
/// DNS record type: name server.
pub const TYPE_NS: u16 = 2;
/// DNS record type: canonical name.
pub const TYPE_CNAME: u16 = 5;
/// DNS record type: start of authority.
pub const TYPE_SOA: u16 = 6;
/// DNS record type: pointer.
pub const TYPE_PTR: u16 = 12;
/// DNS record type: mail exchange.
pub const TYPE_MX: u16 = 15;
/// DNS record type: text.
pub const TYPE_TXT: u16 = 16;
/// DNS record type: IPv6 address.
pub const TYPE_AAAA: u16 = 28;
/// DNS record type: service.
pub const TYPE_SRV: u16 = 33;
/// DNS record type: service binding.
pub const TYPE_SVCB: u16 = 64;
/// DNS record type: HTTPS binding.
pub const TYPE_HTTPS: u16 = 65;
/// DNS record type: any.
pub const TYPE_ANY: u16 = 255;
/// DNS record type: certification authority authorization.
pub const TYPE_CAA: u16 = 257;
/// DNS class: Internet.
pub const CLASS_IN: u16 = 1;

/// DNS response code: no error.
pub const RCODE_NOERROR: u8 = 0;
/// DNS response code: format error.
pub const RCODE_FORMERR: u8 = 1;
/// DNS response code: server failure.
pub const RCODE_SERVFAIL: u8 = 2;
/// DNS response code: non-existent domain.
pub const RCODE_NXDOMAIN: u8 = 3;
/// DNS response code: not implemented.
pub const RCODE_NOTIMP: u8 = 4;
/// DNS response code: refused.
pub const RCODE_REFUSED: u8 = 5;

/// Parse a DNS record type name (or `TYPE<n>` / plain number) to its code.
pub fn qtype_code(name: &str) -> Option<u16> {
    let upper = name.trim().to_ascii_uppercase();
    let code = match upper.as_str() {
        "A" => TYPE_A,
        "NS" => TYPE_NS,
        "CNAME" => TYPE_CNAME,
        "SOA" => TYPE_SOA,
        "PTR" => TYPE_PTR,
        "MX" => TYPE_MX,
        "TXT" => TYPE_TXT,
        "AAAA" => TYPE_AAAA,
        "SRV" => TYPE_SRV,
        "SVCB" => TYPE_SVCB,
        "HTTPS" => TYPE_HTTPS,
        "ANY" | "*" => TYPE_ANY,
        "CAA" => TYPE_CAA,
        _ => {
            let numeric = upper.strip_prefix("TYPE").unwrap_or(upper.as_str());
            return numeric.parse::<u16>().ok();
        }
    };
    Some(code)
}

/// Render a DNS record type code as its common mnemonic (`A`, `AAAA`, `TXT`,
/// …) or `TYPE<n>` for unknown codes.
pub fn qtype_name(qtype: u16) -> String {
    match qtype {
        TYPE_A => "A".to_string(),
        TYPE_NS => "NS".to_string(),
        TYPE_CNAME => "CNAME".to_string(),
        TYPE_SOA => "SOA".to_string(),
        TYPE_PTR => "PTR".to_string(),
        TYPE_MX => "MX".to_string(),
        TYPE_TXT => "TXT".to_string(),
        TYPE_AAAA => "AAAA".to_string(),
        TYPE_SRV => "SRV".to_string(),
        TYPE_SVCB => "SVCB".to_string(),
        TYPE_HTTPS => "HTTPS".to_string(),
        TYPE_ANY => "ANY".to_string(),
        TYPE_CAA => "CAA".to_string(),
        other => format!("TYPE{other}"),
    }
}

/// A parsed DNS query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuery {
    /// Transaction id echoed in the response.
    pub id: u16,
    /// Raw header flags (the RD bit is copied into responses).
    pub flags: u16,
    /// Query name as decoded, without the trailing root dot, original case kept.
    pub qname: String,
    /// Numeric query type.
    pub qtype: u16,
    /// Query class (normally [`CLASS_IN`]).
    pub qclass: u16,
}

impl DnsQuery {
    /// Query type mnemonic.
    pub fn qtype_name(&self) -> String {
        qtype_name(self.qtype)
    }

    /// True when the query has the recursion-desired bit set.
    pub fn recursion_desired(&self) -> bool {
        self.flags & 0x0100 != 0
    }
}

impl fmt::Display for DnsQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} (id={:#06x})",
            self.qname,
            self.qtype_name(),
            if self.qclass == CLASS_IN {
                "IN".to_string()
            } else {
                format!("CLASS{}", self.qclass)
            },
            self.id
        )
    }
}

fn read_u16(packet: &[u8], offset: usize) -> Result<u16, DnsError> {
    let bytes = packet
        .get(offset..offset + 2)
        .ok_or(DnsError::PacketTooShort(packet.len()))?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Decode a possibly compressed DNS name starting at `offset`.
///
/// Returns the labels (in order, original case) and the offset immediately
/// after the name *at the original position* (so callers can continue with
/// the question's QTYPE/QCLASS). Compression pointers are followed with a
/// jump budget and loop detection; labels must be printable ASCII and at most
/// 63 bytes, and the decoded textual name may not exceed 253 characters.
pub fn parse_name(packet: &[u8], offset: usize) -> Result<(Vec<String>, usize), DnsError> {
    if offset >= packet.len() {
        return Err(DnsError::NameTruncated(offset));
    }
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut visited: Vec<usize> = Vec::new();
    let mut name_len = 0usize;

    loop {
        let length = *packet.get(pos).ok_or(DnsError::NameTruncated(pos))?;
        match length & 0xC0 {
            0x00 => {
                if length == 0 {
                    let end = pos + 1;
                    return Ok((labels, next_offset.unwrap_or(end)));
                }
                let len = length as usize;
                if len > MAX_LABEL_LEN {
                    return Err(DnsError::LabelTooLong(len));
                }
                let start = pos + 1;
                let bytes = packet
                    .get(start..start + len)
                    .ok_or(DnsError::NameTruncated(pos))?;
                if let Some(bad) = bytes
                    .iter()
                    .find(|byte| !(0x21..=0x7E).contains(*byte) || **byte == b'.')
                {
                    return Err(DnsError::InvalidLabel(format!(
                        "label byte {bad:#04x} at offset {start}"
                    )));
                }
                let label = String::from_utf8(bytes.to_vec())
                    .map_err(|_| DnsError::InvalidLabel("label is not UTF-8".to_string()))?;
                name_len += label.len() + 1;
                if name_len > MAX_NAME_LEN {
                    return Err(DnsError::NameTooLong);
                }
                labels.push(label);
                pos = start + len;
            }
            0xC0 => {
                let low = packet.get(pos + 1).ok_or(DnsError::NameTruncated(pos))?;
                let pointer = (usize::from(length & 0x3F) << 8) | usize::from(*low);
                if pointer >= packet.len() {
                    return Err(DnsError::InvalidPointer(pointer));
                }
                if next_offset.is_none() {
                    next_offset = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS || visited.contains(&pointer) {
                    return Err(DnsError::CompressionLoop);
                }
                visited.push(pointer);
                pos = pointer;
            }
            _ => {
                return Err(DnsError::InvalidLabel(format!(
                    "reserved label type bits {length:#04x} at offset {pos}"
                )));
            }
        }
    }
}

/// Parse a DNS query packet.
///
/// Requires a standard query (QR=0, opcode 0) with exactly one question.
/// Compression pointers in the question are followed with loop protection.
pub fn parse_query(packet: &[u8]) -> Result<DnsQuery, DnsError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::PacketTooShort(packet.len()));
    }
    let id = read_u16(packet, 0)?;
    let flags = read_u16(packet, 2)?;
    let qdcount = read_u16(packet, 4)?;
    if flags & 0x8000 != 0 {
        return Err(DnsError::NotAQuery);
    }
    let opcode = ((flags >> 11) & 0x0F) as u8;
    if opcode != 0 {
        return Err(DnsError::UnsupportedOpcode(opcode));
    }
    if qdcount != 1 {
        return Err(DnsError::QuestionCount(qdcount));
    }
    let (labels, after_name) = parse_name(packet, DNS_HEADER_LEN)?;
    if after_name + 4 > packet.len() {
        return Err(DnsError::QuestionTruncated);
    }
    let qtype = read_u16(packet, after_name)?;
    let qclass = read_u16(packet, after_name + 2)?;
    Ok(DnsQuery {
        id,
        flags,
        qname: labels.join("."),
        qtype,
        qclass,
    })
}

/// Validate and encode a textual name as DNS wire labels (no compression).
///
/// A single trailing dot is accepted and stripped; embedded empty labels,
/// labels longer than 63 bytes, names longer than 253 characters and
/// non-printable / dot-containing label bytes are rejected.
pub fn encode_name(name: &str) -> Result<Vec<u8>, DnsError> {
    let trimmed = name.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err(DnsError::InvalidName(
            name.to_string(),
            "empty name".to_string(),
        ));
    }
    if trimmed.len() > MAX_NAME_LEN {
        return Err(DnsError::NameTooLong);
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(DnsError::InvalidName(
                name.to_string(),
                "empty label".to_string(),
            ));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(DnsError::LabelTooLong(label.len()));
        }
        if !label
            .bytes()
            .all(|byte| (0x21..=0x7E).contains(&byte) && byte != b'.')
        {
            return Err(DnsError::InvalidName(
                name.to_string(),
                "labels must be printable ASCII without dots".to_string(),
            ));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

/// Build a standard recursive DNS query.
///
/// Flags are `0x0100` (RD). QCLASS is IN and QDCOUNT is 1.
pub fn build_query(id: u16, qname: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    let wire_name = encode_name(qname)?;
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + wire_name.len() + 4);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&wire_name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(out)
}

fn question_wire(query: &DnsQuery) -> Vec<u8> {
    let mut out = if query.qname.is_empty() {
        vec![0u8]
    } else {
        encode_name(&query.qname).unwrap_or_else(|_| vec![0u8])
    };
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());
    out
}

fn response_flags(query_flags: u16, rcode: u8) -> u16 {
    // QR=1, AA=1 (the sinkhole is authoritative for its answers), RD copied,
    // RA=0, Z=0, rcode in the low four bits.
    0x8000 | 0x0400 | (query_flags & 0x0100) | (u16::from(rcode) & 0x000F)
}

#[allow(clippy::too_many_arguments)]
fn write_response(
    id: u16,
    query_flags: u16,
    rcode: u8,
    question: &[u8],
    answers: &[u8],
    authority: &[u8],
    ancount: u16,
    nscount: u16,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(DNS_HEADER_LEN + question.len() + answers.len() + authority.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&response_flags(query_flags, rcode).to_be_bytes());
    out.extend_from_slice(&if question.is_empty() { 0u16 } else { 1u16 }.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&nscount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question);
    out.extend_from_slice(answers);
    out.extend_from_slice(authority);
    out
}

/// Build a minimal error response from a raw (possibly malformed) packet.
///
/// Copies the transaction id and RD bit when at least the id is present and
/// sends the given rcode with zero questions. Returns `None` when the packet
/// is too short to even carry a transaction id.
pub fn build_error_response_from_packet(packet: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if packet.len() < 2 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let query_flags = if packet.len() >= 4 {
        u16::from_be_bytes([packet[2], packet[3]])
    } else {
        0
    };
    Some(write_response(id, query_flags, rcode, &[], &[], &[], 0, 0))
}

/// Build an empty response (no answer/authority records) with `rcode`.
pub fn build_empty_response(query: &DnsQuery, rcode: u8) -> Vec<u8> {
    let question = question_wire(query);
    write_response(query.id, query.flags, rcode, &question, &[], &[], 0, 0)
}

/// Build a REFUSED response: this sinkhole is not a recursive resolver and
/// has no upstream configured for the allowed name.
pub fn build_refused_response(query: &DnsQuery) -> Vec<u8> {
    build_empty_response(query, RCODE_REFUSED)
}

/// Build a SERVFAIL response (upstream forwarding failed).
pub fn build_servfail_response(query: &DnsQuery) -> Vec<u8> {
    build_empty_response(query, RCODE_SERVFAIL)
}

/// Build a NOTIMP response for an unsupported opcode.
pub fn build_notimp_response(query: &DnsQuery) -> Vec<u8> {
    build_empty_response(query, RCODE_NOTIMP)
}

fn soa_answer(ttl: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    // Owner name: compression pointer to the question name at offset 12.
    out.extend_from_slice(&0xC00Cu16.to_be_bytes());
    out.extend_from_slice(&TYPE_SOA.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    let rdata_len_offset = out.len();
    out.extend_from_slice(&0u16.to_be_bytes());
    let rdata_start = out.len();
    out.extend_from_slice(&encode_name("ns.qat-sinkhole.invalid").unwrap_or_else(|_| vec![0]));
    out.extend_from_slice(
        &encode_name("hostmaster.qat-sinkhole.invalid").unwrap_or_else(|_| vec![0]),
    );
    out.extend_from_slice(&1u32.to_be_bytes()); // serial
    out.extend_from_slice(&3600u32.to_be_bytes()); // refresh
    out.extend_from_slice(&600u32.to_be_bytes()); // retry
    out.extend_from_slice(&86_400u32.to_be_bytes()); // expire
    out.extend_from_slice(&ttl.to_be_bytes()); // negative-cache minimum
    let rdata_len = (out.len() - rdata_start) as u16;
    out[rdata_len_offset..rdata_len_offset + 2].copy_from_slice(&rdata_len.to_be_bytes());
    out
}

fn a_answer(ipv4: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&0xC00Cu16.to_be_bytes());
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ipv4.octets());
    out
}

/// Build an authoritative NXDOMAIN response with an SOA in the authority
/// section carrying the explicit negative-cache TTL.
pub fn build_nxdomain_response(query: &DnsQuery, ttl: u32) -> Vec<u8> {
    let question = question_wire(query);
    let authority = soa_answer(ttl);
    write_response(
        query.id,
        query.flags,
        RCODE_NXDOMAIN,
        &question,
        &[],
        &authority,
        0,
        1,
    )
}

/// Build a sinkhole response.
///
/// For `A` (and `ANY`) queries the answer is a single `A` record pointing at
/// `ipv4` with the given TTL. For other query types the response is NODATA
/// (NOERROR, zero answers) with an SOA so the client can cache the absence of
/// that record type; a sinkhole never forges AAAA/CNAME/TXT data.
pub fn build_sinkhole_response(query: &DnsQuery, ipv4: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let question = question_wire(query);
    if query.qtype == TYPE_A || query.qtype == TYPE_ANY {
        let answer = a_answer(ipv4, ttl);
        write_response(
            query.id,
            query.flags,
            RCODE_NOERROR,
            &question,
            &answer,
            &[],
            1,
            0,
        )
    } else {
        let authority = soa_answer(ttl);
        write_response(
            query.id,
            query.flags,
            RCODE_NOERROR,
            &question,
            &[],
            &authority,
            0,
            1,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_build_and_parse_round_trip() {
        let packet = build_query(0xBEEF, "ExAmPle.COM", TYPE_AAAA).expect("build");
        let query = parse_query(&packet).expect("parse");
        assert_eq!(query.id, 0xBEEF);
        assert_eq!(query.qname, "ExAmPle.COM");
        assert_eq!(query.qtype, TYPE_AAAA);
        assert_eq!(query.qtype_name(), "AAAA");
        assert_eq!(query.qclass, CLASS_IN);
        assert!(query.recursion_desired());
        assert_eq!(query.flags & 0x8000, 0);
    }

    #[test]
    fn trailing_dot_is_accepted_and_stripped() {
        let with_dot = build_query(1, "example.com.", TYPE_A).expect("build");
        let without = build_query(1, "example.com", TYPE_A).expect("build");
        assert_eq!(with_dot, without);
        assert_eq!(parse_query(&with_dot).unwrap().qname, "example.com");
    }

    #[test]
    fn malformed_queries_are_rejected() {
        assert!(matches!(
            parse_query(&[0u8; 8]),
            Err(DnsError::PacketTooShort(8))
        ));

        let mut response = build_query(5, "example.com", TYPE_A).unwrap();
        response[2] |= 0x80; // QR=1
        assert!(matches!(parse_query(&response), Err(DnsError::NotAQuery)));

        let mut opcode = build_query(5, "example.com", TYPE_A).unwrap();
        opcode[2] = 0x08; // opcode 1 (IQUERY)
        assert!(matches!(
            parse_query(&opcode),
            Err(DnsError::UnsupportedOpcode(1))
        ));

        let mut zero_questions = build_query(5, "example.com", TYPE_A).unwrap();
        zero_questions[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(matches!(
            parse_query(&zero_questions),
            Err(DnsError::QuestionCount(0))
        ));

        let mut two_questions = build_query(5, "example.com", TYPE_A).unwrap();
        two_questions[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(matches!(
            parse_query(&two_questions),
            Err(DnsError::QuestionCount(2))
        ));

        let mut truncated = build_query(5, "example.com", TYPE_A).unwrap();
        truncated.truncate(truncated.len() - 3);
        assert!(matches!(
            parse_query(&truncated),
            Err(DnsError::QuestionTruncated) | Err(DnsError::PacketTooShort(_))
        ));
    }

    #[test]
    fn label_and_name_limits_are_enforced() {
        let long_label = "a".repeat(64);
        assert!(matches!(
            build_query(1, &format!("{long_label}.example.com"), TYPE_A),
            Err(DnsError::LabelTooLong(64))
        ));
        assert!(build_query(1, &"a".repeat(63), TYPE_A).is_ok());

        let mut labels: Vec<String> = (0..5).map(|_| "a".repeat(50)).collect();
        labels.push("com".to_string());
        let too_long = labels.join(".");
        assert!(too_long.len() > MAX_NAME_LEN);
        assert!(matches!(
            build_query(1, &too_long, TYPE_A),
            Err(DnsError::NameTooLong)
        ));

        assert!(matches!(
            build_query(1, "a..example.com", TYPE_A),
            Err(DnsError::InvalidName(_, _))
        ));
        assert!(matches!(
            build_query(1, "", TYPE_A),
            Err(DnsError::InvalidName(_, _))
        ));
        assert!(matches!(
            build_query(1, "bad label.example.com", TYPE_A),
            Err(DnsError::InvalidName(_, _))
        ));
    }

    #[test]
    fn compression_pointers_are_followed() {
        let mut packet = vec![0u8; 12];
        // Offset 12: label "a" then pointer to offset 20.
        packet.extend_from_slice(&[1, b'a', 0xC0, 0x14]);
        // Offsets 16..20: filler.
        packet.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(packet.len(), 20);
        // Offset 20: "example.com".
        packet.extend_from_slice(&encode_name("example.com").unwrap());
        let (labels, next) = parse_name(&packet, 12).expect("name parses");
        assert_eq!(labels.join("."), "a.example.com");
        assert_eq!(next, 16);
    }

    #[test]
    fn compression_loops_and_bad_pointers_are_rejected() {
        let mut packet = vec![0u8; 12];
        packet.extend_from_slice(&[0xC0, 0x0C]); // points at itself
        assert!(matches!(
            parse_name(&packet, 12),
            Err(DnsError::CompressionLoop)
        ));

        let mut out_of_range = vec![0u8; 12];
        out_of_range.extend_from_slice(&[0xC0, 0xFF]);
        assert!(matches!(
            parse_name(&out_of_range, 12),
            Err(DnsError::InvalidPointer(_))
        ));

        let mut reserved = vec![0u8; 12];
        reserved.extend_from_slice(&[0x40, 0x00]);
        assert!(matches!(
            parse_name(&reserved, 12),
            Err(DnsError::InvalidLabel(_))
        ));
    }

    #[test]
    fn nxdomain_response_has_soa_and_copies_question() {
        let packet = build_query(0x1234, "secrets.example.com", TYPE_TXT).unwrap();
        let query = parse_query(&packet).unwrap();
        let response = build_nxdomain_response(&query, 42);
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x8000, 0x8000, "QR set");
        assert_eq!(flags & 0x000F, u16::from(RCODE_NXDOMAIN));
        assert_eq!(&response[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(u16::from_be_bytes([response[8], response[9]]), 1);
        // Question is echoed verbatim (header 12 bytes + question bytes).
        assert_eq!(&response[12..12 + packet.len() - 12], &packet[12..]);
        // Locate the SOA record owner pointer and TTL in the authority section.
        let authority_start = packet.len();
        assert_eq!(
            &response[authority_start..authority_start + 2],
            &[0xC0, 0x0C]
        );
        assert_eq!(
            u16::from_be_bytes([response[authority_start + 2], response[authority_start + 3]]),
            TYPE_SOA
        );
        let ttl = u32::from_be_bytes([
            response[authority_start + 6],
            response[authority_start + 7],
            response[authority_start + 8],
            response[authority_start + 9],
        ]);
        assert_eq!(ttl, 42);
    }

    #[test]
    fn sinkhole_response_answers_a_with_ipv4() {
        let packet = build_query(7, "evil.example", TYPE_A).unwrap();
        let query = parse_query(&packet).unwrap();
        let response = build_sinkhole_response(&query, Ipv4Addr::LOCALHOST, 30);
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x000F, 0);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert_eq!(u16::from_be_bytes([response[8], response[9]]), 0);
        let answer = &response[packet.len()..];
        assert_eq!(&answer[0..2], &[0xC0, 0x0C]);
        assert_eq!(u16::from_be_bytes([answer[2], answer[3]]), TYPE_A);
        assert_eq!(
            u32::from_be_bytes([answer[6], answer[7], answer[8], answer[9]]),
            30
        );
        assert_eq!(u16::from_be_bytes([answer[10], answer[11]]), 4);
        assert_eq!(&answer[12..16], &[127, 0, 0, 1]);
    }

    #[test]
    fn sinkhole_response_for_aaaa_is_nodata() {
        let packet = build_query(8, "evil.example", TYPE_AAAA).unwrap();
        let query = parse_query(&packet).unwrap();
        let response = build_sinkhole_response(&query, Ipv4Addr::LOCALHOST, 30);
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x000F, 0);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(u16::from_be_bytes([response[8], response[9]]), 1);
    }

    #[test]
    fn error_responses_echo_id_and_rcode() {
        let packet = build_query(0xABCD, "example.com", TYPE_A).unwrap();
        let response = build_error_response_from_packet(&packet, RCODE_FORMERR).unwrap();
        assert_eq!(&response[0..2], &[0xAB, 0xCD]);
        assert_eq!(response[3] & 0x0F, RCODE_FORMERR);
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 0);
        assert!(build_error_response_from_packet(&[1u8], RCODE_FORMERR).is_none());

        let query = parse_query(&packet).unwrap();
        let refused = build_refused_response(&query);
        assert_eq!(refused[3] & 0x0F, RCODE_REFUSED);
        let servfail = build_servfail_response(&query);
        assert_eq!(servfail[3] & 0x0F, RCODE_SERVFAIL);
    }

    #[test]
    fn qtype_names_round_trip() {
        for (name, code) in [
            ("A", TYPE_A),
            ("AAAA", TYPE_AAAA),
            ("TXT", TYPE_TXT),
            ("HTTPS", TYPE_HTTPS),
            ("ANY", TYPE_ANY),
            ("TYPE65", TYPE_HTTPS),
        ] {
            assert_eq!(qtype_code(name), Some(code), "name {name}");
        }
        assert_eq!(qtype_name(65), "HTTPS");
        assert_eq!(qtype_name(9999), "TYPE9999");
        assert_eq!(qtype_code("not-a-type"), None);
    }
}
