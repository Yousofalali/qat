//! # qat-ring0 — kernel enforcement policy and active deception for PROJECT QAT
//!
//! `qat-ring0` is the host-neutral orchestration crate for QAT's Ring-0
//! layer. It combines:
//!
//! * a **BPF-LSM policy compiler and evaluator** (re-exported from the
//!   companion `qat-ring0-ebpf` workspace member, which builds on Windows):
//!   [`BpfLsmPolicy`], [`BpfRule`], [`LsmHook`], [`BpfAction`], a
//!   deterministic SHA-256 policy id, clean-room eBPF-LSM C generation
//!   ([`render_ebpf_source`]) and the default-deny [`PolicyEvaluator`];
//! * a **real UDP DNS sinkhole** ([`DnsSinkhole`]): RFC 1035 wire parsing,
//!   explicit allow/block suffix tables, suspicious label/entropy heuristics,
//!   NXDOMAIN-with-SOA or opt-in `A 127.0.0.1` responses, bounded hits and
//!   graceful stop;
//! * a **real loopback HTTP decoy mesh** ([`DecoyMesh`]): admin/env/actuator
//!   lures, freshly minted honeytokens, adaptive severity/persona selection,
//!   bounded [`TrapHit`] records and graceful stop;
//! * [`Ring0Engine`]: policy-for-crash generation, `SyscallEvent` ledger nodes
//!   for emitted policies, `DecoyNode` ledger nodes for observed hits and bus
//!   announcements on `qat.ring0.policy` / `qat.ring0.trap`.
//!
//! ## Honest capability (Windows)
//!
//! Kernel enforcement requires Linux BPF-LSM. [`probe`] returns
//! [`EnforcementCapability::Unsupported`] on Windows and every
//! [`PolicyDecision`] carries `enforced = false` with backend `"advisory"`.
//! The aya loader and eBPF object build live behind
//! `#[cfg(target_os = "linux")]` in `qat-ring0-ebpf`; they are **not** runtime
//! verified in this repository's Windows build environment (no WSL2 / Linux
//! host, no clang/libbpf). Do not read `Full` or a rendered eBPF source as
//! proof that hooks were attached.
//!
//! ## Evidence discipline
//!
//! Emitted policies are ledger `SyscallEvent` nodes with
//! [`EvidenceClass::Inferred`](qat_core_lib::ledger::EvidenceClass::Inferred);
//! DNS/HTTP hits are `DecoyNode` nodes with `Observed`. Hit nodes are parented
//! to the most recently emitted policy node when one exists.
//!
//! ## Attribution
//!
//! The policy vocabulary and precedence follow the Aegis-BPF (Apache-2.0) and
//! DNSObelisk (AGPL-3.0, behavioural reference only) triage notes; all code is
//! clean-room. No upstream source, credentials or binaries are included.
//!
//! ## License carve-out
//!
//! This crate is Apache-2.0. The eBPF kernel program source returned by
//! [`render_ebpf_source`] (and the static program in
//! `qat-ring0-ebpf/bpf/qat_lsm.bpf.c`) is **GPL-2.0-only**; see
//! `qat-ring0-ebpf/bpf/README.md` and `bpf/LICENSE.GPL-2.0`. `emit_policy`
//! stores only the SHA-256 of the rendered source in the ledger, not the
//! source itself.

#![forbid(unsafe_code)]

pub mod decoy;
pub mod dns;
pub mod engine;
pub mod error;

/// Re-export of the cross-platform BPF-LSM policy crate (`qat-ring0-ebpf`), so
/// `qat_ring0::policy::BpfLsmPolicy` and `qat_ring0::policy::render_ebpf_source`
/// resolve without a second import.
pub use qat_ring0_ebpf as policy;

pub use decoy::{
    build_response, find_header_end, normalize_path, parse_request_head, percent_decode_path,
    read_request, reason_phrase, response_status, DecoyManager, DecoyMesh, DecoyPolicy,
    DecoyTemplate, Honeytoken, HoneytokenKind, HttpError, HttpRequest, HttpRequestHead, LureSpec,
    TrapHit, TrapHitRecorder, TrapSeverity, CREDENTIAL_HEADERS, CREDENTIAL_QUERY_PARAMS,
    DECOY_PERSONAS, REDACTED_HEADER_VALUE, REDACTED_QUERY_VALUE,
};
pub use dns::{
    build_empty_response, build_error_response_from_packet, build_notimp_response,
    build_nxdomain_response, build_query, build_refused_response, build_servfail_response,
    build_sinkhole_response, encode_name, hit_for_query, parse_name, parse_query, qtype_code,
    qtype_name, response_rcode, udp_dns_exchange, BlockResponse, CompiledDnsPolicy, DnsDecision,
    DnsFeatures, DnsHit, DnsHitRecorder, DnsQuery, DnsSinkPolicy, DnsSinkhole, DnsSinkholeStats,
    DnsVerdict, SuffixTable, CLASS_IN, DNS_HEADER_LEN, MAX_LABEL_LEN, MAX_NAME_LEN, RCODE_FORMERR,
    RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA,
    TYPE_ANY, TYPE_CAA, TYPE_CNAME, TYPE_HTTPS, TYPE_MX, TYPE_NS, TYPE_PTR, TYPE_SOA, TYPE_SRV,
    TYPE_SVCB, TYPE_TXT,
};
pub use engine::{
    PolicyAnnouncement, Ring0Engine, TrapAnnouncement, DEFAULT_POLICY_TTL_US, RING0_SCHEMA_VERSION,
    TOPIC_POLICY, TOPIC_TRAP, TOPIC_TRAP_DNS, TOPIC_TRAP_HTTP,
};
pub use error::{DecoyError, DnsError, Ring0Error};
pub use qat_ring0_ebpf::{
    is_absolute_path_prefix, is_sha256_hex, now_unix_us, policy_for_binary, probe, probe_report,
    render_ebpf_source, rendered_source_sha256, sha256_hex, try_render_ebpf_source, BpfAction,
    BpfLsmPolicy, BpfRule, CapabilityReport, EnforcementCapability, EvaluatorError, LsmHook,
    PolicyDecision, PolicyError, PolicyEvaluator, PolicyRequest, POLICY_SCHEMA_VERSION,
    STATIC_BPF_SOURCE, SUPPORTED_POLICY_VERSION,
};
