//! Clean-room user-space DNS sinkhole for PROJECT QAT.
//!
//! This module combines three production pieces:
//!
//! * [`wire`] — DNS query parsing (with bounded compression-pointer
//!   handling) and response building for NXDOMAIN-with-SOA, sinkhole `A`,
//!   REFUSED, SERVFAIL, FORMERR and NOTIMP;
//! * [`policy`] — deterministic [`DnsSinkPolicy`] with explicit allow/block
//!   suffix tables, lexical heuristics (long label, entropy, hex/base32
//!   payloads, label count) and the [`DnsVerdict`] vocabulary;
//! * [`server`] — the real UDP [`DnsSinkhole`] listener with bounded hit
//!   retention, counters, an optional synchronous hit recorder and graceful
//!   stop.
//!
//! The DNSObelisk triage informed the *behaviour* (NXDOMAIN sinkhole, lexical
//! features, suspicious label heuristics) but the code is clean-room: the
//! upstream project is AGPL-3.0 and nothing was copied from it. The default
//! sinkhole answer is NXDOMAIN with an explicit TTL (via SOA), never a forged
//! address; a policy must opt into `A 127.0.0.1` explicitly.
//!
//! Everything here runs on Windows and Linux as an ordinary user-space UDP
//! server and honestly reports `enforced = false` for kernel semantics: it is
//! a resolver-facing sinkhole, not a kernel DNS hook. Linux kernel/TC
//! integration is out of scope for this crate.

pub mod policy;
pub mod server;
pub mod wire;

pub use policy::{
    hit_for_query, BlockResponse, CompiledDnsPolicy, DnsDecision, DnsFeatures, DnsHit,
    DnsSinkPolicy, DnsVerdict, SuffixTable, DEFAULT_HIGH_ENTROPY_THRESHOLD,
    DEFAULT_LONG_LABEL_THRESHOLD, DEFAULT_MAX_HITS, DEFAULT_MAX_LABELS, DEFAULT_MAX_PACKET_BYTES,
    DEFAULT_MIN_ENTROPY_LABEL_LEN, DEFAULT_NXDOMAIN_TTL,
};
pub use server::{response_rcode, udp_dns_exchange, DnsHitRecorder, DnsSinkhole, DnsSinkholeStats};
pub use wire::{
    build_empty_response, build_error_response_from_packet, build_notimp_response,
    build_nxdomain_response, build_query, build_refused_response, build_servfail_response,
    build_sinkhole_response, encode_name, parse_name, parse_query, qtype_code, qtype_name,
    DnsQuery, CLASS_IN, DNS_HEADER_LEN, MAX_LABEL_LEN, MAX_NAME_LEN, RCODE_FORMERR, RCODE_NOERROR,
    RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA, TYPE_ANY,
    TYPE_CAA, TYPE_CNAME, TYPE_HTTPS, TYPE_MX, TYPE_NS, TYPE_PTR, TYPE_SOA, TYPE_SRV, TYPE_SVCB,
    TYPE_TXT,
};
