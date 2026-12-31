//! Active-deception HTTP decoy mesh for PROJECT QAT.
//!
//! The mesh is a **real loopback HTTP listener** serving admin/env/actuator
//! lures with freshly minted honeytokens, adaptive severity/persona selection
//! and bounded hit retention. It is user-space only: it does not claim kernel
//! enforcement and is not exposed externally unless a policy explicitly opts
//! in with `allow_non_loopback`.
//!
//! * [`policy`] — [`DecoyPolicy`], [`DecoyTemplate`], [`TrapSeverity`],
//!   [`Honeytoken`], [`TrapHit`] and the fixed persona allowlist;
//! * [`http`] — strict, bounded HTTP/1.x request parsing and response
//!   serialisation;
//! * [`mesh`] — [`DecoyMesh`] (alias [`DecoyManager`]) with `bind`/`start`/
//!   `local_addr`/`hits`/`stop` and optional synchronous hit recorder.
//!
//! Adaptive responses use the optional [`qat_core_lib::router::HybridRouter`]
//! only when it reports a usable cloud route; the model may pick one of the
//! fixed persona labels, while bodies remain deterministic local templates.
//! When no cloud route is available the hit records `local-template` and no
//! model is claimed.

pub mod http;
pub mod mesh;
pub mod policy;
mod templates;

pub use http::{
    build_response, find_header_end, normalize_path, parse_request_head, percent_decode_path,
    read_request, reason_phrase, response_status, HttpError, HttpRequest, HttpRequestHead,
};
pub use mesh::{DecoyMesh, TrapHitRecorder};
pub use policy::{
    is_credential_header, is_credential_query_param, redact_credential_headers,
    redact_credential_query, DecoyPolicy, DecoyTemplate, Honeytoken, HoneytokenKind, LureSpec,
    TrapHit, TrapSeverity, CREDENTIAL_HEADERS, CREDENTIAL_QUERY_PARAMS, DECOY_PERSONAS,
    DEFAULT_CLOUD_TIMEOUT_MS, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_HITS, DEFAULT_REPEAT_ESCALATION_THRESHOLD,
    DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_SERVER_NAME, REDACTED_HEADER_VALUE, REDACTED_QUERY_VALUE,
};

/// Alias kept for the Wave 1 interface wording (`DecoyMesh` / `DecoyManager`).
pub type DecoyManager = DecoyMesh;
