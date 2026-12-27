//! # QAT Oracle — signed human-finality escalation for AI agents
//!
//! QAT Oracle records a **signed request** from an agent that wants a human
//! decision, and a **signed response** from a local human operator. Both
//! receipts are plain JSON with Ed25519 signatures and SHA-256 domain-separated
//! digests. Requests and responses are durable files under
//! `<home>/oracle/{requests,responses}`; the decision can be verified offline
//! with pinned public keys and no network or Oracle home.
//!
//! ## What this is
//!
//! * [`Request`] (`qat-oracle.request/1`) — signed by a **request-service**
//!   Ed25519 key. It binds the question, action digest, context digest, risk
//!   label (`R0`–`R3`), queue (`bench-os`), requester, TTL, and request id.
//! * [`Response`] (`qat-oracle.response/1`) — signed by a **separate operator**
//!   Ed25519 key. It binds the complete request digest, the action digest, the
//!   final decision (`approved` or `denied`), operator name, operator role,
//!   reason, and decision time.
//! * [`verify_receipt`] — offline verification with pinned keys or
//!   self-consistent (unpinned) verification. Every check and issue is
//!   reported, and the difference between pinned and unpinned is explicit.
//! * [`mcp::serve_stdio`] — a small MCP stdio server exposing
//!   `human.escalate_signed` (plus the `human_escalate_signed` compatibility
//!   alias), `human_get_decision`, and `human_verify_decision`.
//!
//! ## What this is not
//!
//! This is a **local, single-operator prototype**, not a human-oracle network.
//! There is no quorum, stake, slashing, SLA, trusted timestamp, transparency
//! log, hardware attestation, key rotation/revocation, encryption, or proof
//! that the operator is human, competent, authorized, or uncompromised. Both
//! private keys are unencrypted software seeds on the local filesystem; anyone
//! who can read `<home>/oracle/keys` can sign requests or decisions. The MCP
//! server has no tool that signs decisions, but it is not a security boundary
//! against a process that can invoke the CLI or read the keys. A receipt is
//! bearer evidence for a bound request, not a single-use token. Read
//! `docs/ORACLE.md` for the full threat model and limits.
//!
//! A signed human decision is **not proof of competence**.
//!
//! ## Quick look
//!
//! ```no_run
//! use qat_oracle::{
//!     create_request, now_unix, respond_request, verify_receipt, Escalation, KeyPins,
//!     OperatorStatement, OracleHome, Risk, Decision,
//! };
//!
//! let home = OracleHome::new("demo-home");
//! home.init().unwrap();
//! let request = create_request(
//!     &home,
//!     Escalation::new("Deploy build 123?", serde_json::json!({"build": 123}), Risk::R2),
//!     now_unix(),
//! )
//! .unwrap();
//! let pins = home.pinned_keys().unwrap();
//! let operator_key = home.load_operator_key().unwrap();
//! let response = respond_request(
//!     &home,
//!     &request,
//!     &OperatorStatement::new(Decision::Approved, "Dana", "bench owner", "Reviewed and approved"),
//!     &home.service_public_key().unwrap(),
//!     now_unix(),
//! )
//! .unwrap();
//! let report = verify_receipt(&request, &response, &KeyPins::Pinned(pins), now_unix());
//! assert!(report.valid);
//! ```

#![forbid(unsafe_code)]

pub mod canonical;
pub mod error;
pub mod keys;
pub mod mcp;
pub mod model;
pub mod ops;
pub mod store;
pub mod verify;

pub use canonical::{
    action_digest, canonical_json, context_digest, sha256_hex, ACTION_DIGEST_DOMAIN,
    CONTEXT_DIGEST_DOMAIN, REQUEST_DIGEST_DOMAIN,
};
pub use error::{OracleError, Result};
pub use keys::{
    generate_signing_key, key_matches_hex, parse_signing_key_hex, parse_verifying_key_hex,
    public_key_hex, sign_hex, verify_hex, verifying_key_hex, OPERATOR_KEY_FILE, OPERATOR_PUB_FILE,
    SERVICE_KEY_FILE, SERVICE_PUB_FILE,
};
pub use mcp::{
    mcp_tool_name_is_legal, serve_stdio, tool_definitions, tool_names, MCP_LATEST_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSIONS, MCP_SERVER_NAME, TOOL_ESCALATE, TOOL_ESCALATE_ALIAS, TOOL_GET_DECISION,
    TOOL_VERIFY_DECISION,
};
pub use model::{
    build_request, build_response, format_unix, is_digest, is_valid_request_id, new_request_id,
    now_unix, validate_request_id, Decision, Escalation, OperatorStatement, Request, Response,
    Risk, DEFAULT_TTL_SECONDS, MAX_ACTION_BYTES, MAX_CONTEXT_BYTES, MAX_OPERATOR_NAME_BYTES,
    MAX_OPERATOR_ROLE_BYTES, MAX_QUESTION_BYTES, MAX_REASON_BYTES, MAX_REQUESTER_BYTES,
    MAX_TTL_SECONDS, MIN_TTL_SECONDS, ORACLE_QUEUE, REQUEST_ID_PREFIX, REQUEST_SCHEMA,
    RESPONSE_SCHEMA,
};
pub use ops::{
    create_request, respond_request, status_report, status_report_with_pins, verify_files,
    verify_stored, StatusReport, STATUS_DISCLAIMER,
};
pub use store::{
    default_home, init_home, load_receipt_files, load_request_file, load_response_file, InitReport,
    OracleHome, ReceiptPair, MAX_RECEIPT_BYTES,
};
pub use verify::{
    known_check_names, verify_receipt, verify_request_only, Check, Issue, KeyPins, PinnedKeys,
    VerificationReport, DISCLAIMER_PINNED, DISCLAIMER_SELF_CONSISTENT, ISSUE_DECISION_AFTER_EXPIRY,
    ISSUE_DECISION_BEFORE_REQUEST, ISSUE_REQUEST_EXPIRED, ISSUE_REQUEST_NOT_YET_VALID,
};
