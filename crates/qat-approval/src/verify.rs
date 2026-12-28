//! Verification of an approval ticket against an action envelope.
//!
//! [`verify_ticket`] performs every stateless check. [`verify_and_consume`]
//! additionally claims the envelope's single-use id in a
//! [`SingleUseRegistry`] and is the function dispatch paths must call.
//!
//! **Scope.** This module verifies digests and the ticket only. It never sees
//! raw arguments, target observations, policy state, or the bytes that are
//! actually dispatched: `arguments_digest`, `target_state_digest`, and
//! `policy_digest` are opaque commitments supplied in the envelope. The
//! caller must recompute them from the exact outbound payload and freshly
//! observed target state, dispatch exactly those canonical bytes, and must
//! not treat a successful verification as proof that any of that happened.

use ed25519_dalek::VerifyingKey;

use crate::digest::Digest;
use crate::envelope::ActionEnvelope;
use crate::error::ApprovalError;
use crate::registry::{Claim, SingleUseRegistry};
use crate::ticket::ApprovalTicket;
use crate::validate::validate_nonce;

/// Evidence that an [`ApprovalTicket`] matched an [`ActionEnvelope`] at a
/// verified time.
///
/// Produced by [`verify_ticket`] (stateless) and [`verify_and_consume`]
/// (single-use enforced).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApproval {
    /// Single-use identifier shared by envelope and ticket.
    pub single_use_id: String,
    /// Digest of the presented envelope; equal to the ticket's bound digest.
    pub approval_digest: Digest,
    /// Nonce the ticket was verified against.
    pub nonce: String,
    /// Exclusive upper bound of the ticket's validity window (Unix seconds).
    pub ticket_expires_at_unix: i64,
    /// Verification timestamp supplied by the caller (Unix seconds).
    pub verified_at_unix: i64,
}

/// Verify a ticket against an envelope, pinned approver key, expected nonce,
/// and verification time, **without** consuming the single-use id.
///
/// Checks run in this fixed order; the first failure is returned:
///
/// 1. [`ActionEnvelope::validate`] — schema, field formats and sizes, envelope window/TTL.
/// 2. [`ApprovalTicket::validate`] — schema, field formats and sizes, ticket window, signature format.
/// 3. `expected_nonce` format (16..=128 ASCII bytes from `[A-Za-z0-9_-]`).
/// 4. Ed25519 signature over [`ApprovalTicket::signing_bytes`] with `verifying_key`.
/// 5. `single_use_id` equality between ticket and envelope
///    ([`ApprovalError::SingleUseIdMismatch`]).
/// 6. Recomputed [`ActionEnvelope::approval_digest`] equality with the ticket's
///    bound digest ([`ApprovalError::DigestMismatch`]). Any change to any
///    envelope field — operation, server, tool, arguments digest, target state
///    digest, side-effect class, recipient, limits, postcondition, policy
///    digest, or timestamps — lands here.
/// 7. `nonce` equality with `expected_nonce` ([`ApprovalError::NonceMismatch`]).
/// 8. Ticket expiry does not exceed envelope expiry ([`ApprovalError::TicketOutlivesEnvelope`]).
/// 9. Time window checks, with half-open validity `[issued, expires)`:
///    `now >= envelope.issued_at_unix` ([`ApprovalError::EnvelopeNotYetValid`]),
///    `now < envelope.expires_at_unix` ([`ApprovalError::EnvelopeExpired`]),
///    `now >= ticket.issued_at_unix` ([`ApprovalError::TicketNotYetValid`]),
///    `now < ticket.expires_at_unix` ([`ApprovalError::TicketExpired`]).
///
/// # Warning
///
/// This function is stateless: it does not consult a single-use registry and
/// therefore cannot detect replay. Calling it twice for the same ticket returns
/// `Ok` twice. Dispatch paths must call [`verify_and_consume`].
pub fn verify_ticket(
    envelope: &ActionEnvelope,
    ticket: &ApprovalTicket,
    verifying_key: &VerifyingKey,
    expected_nonce: &str,
    now_unix: i64,
) -> Result<VerifiedApproval, ApprovalError> {
    // 1-2. Structural validation of both artifacts.
    envelope.validate()?;
    ticket.validate()?;
    // 3. Caller-supplied nonce must itself be well formed.
    validate_nonce("expected_nonce", expected_nonce)?;

    // 4. Authenticate the ticket before trusting any of its fields.
    ticket.verify_signature(verifying_key)?;

    // 5. Ticket and envelope must name the same single-use id.
    if ticket.single_use_id != envelope.single_use_id {
        return Err(ApprovalError::SingleUseIdMismatch {
            ticket_single_use_id: ticket.single_use_id.clone(),
            envelope_single_use_id: envelope.single_use_id.clone(),
        });
    }

    // 6. The presented envelope must hash to the exact digest the ticket binds.
    let envelope_digest = envelope.approval_digest()?;
    if ticket.approval_digest != envelope_digest {
        return Err(ApprovalError::DigestMismatch {
            ticket_digest: ticket.approval_digest.to_string(),
            envelope_digest: envelope_digest.to_string(),
        });
    }

    // 7. The ticket must answer the exact approval challenge nonce.
    if ticket.nonce != expected_nonce {
        return Err(ApprovalError::NonceMismatch);
    }

    // 8. A ticket may not extend the validity of the envelope it approves.
    if ticket.expires_at_unix > envelope.expires_at_unix {
        return Err(ApprovalError::TicketOutlivesEnvelope {
            ticket_expires_at_unix: ticket.expires_at_unix,
            envelope_expires_at_unix: envelope.expires_at_unix,
        });
    }

    // 9. Time window checks; valid on [issued_at_unix, expires_at_unix).
    if now_unix < envelope.issued_at_unix {
        return Err(ApprovalError::EnvelopeNotYetValid {
            issued_at_unix: envelope.issued_at_unix,
            now_unix,
        });
    }
    if now_unix >= envelope.expires_at_unix {
        return Err(ApprovalError::EnvelopeExpired {
            expires_at_unix: envelope.expires_at_unix,
            now_unix,
        });
    }
    if now_unix < ticket.issued_at_unix {
        return Err(ApprovalError::TicketNotYetValid {
            issued_at_unix: ticket.issued_at_unix,
            now_unix,
        });
    }
    if now_unix >= ticket.expires_at_unix {
        return Err(ApprovalError::TicketExpired {
            expires_at_unix: ticket.expires_at_unix,
            now_unix,
        });
    }

    Ok(VerifiedApproval {
        single_use_id: envelope.single_use_id.clone(),
        approval_digest: envelope_digest,
        nonce: ticket.nonce.clone(),
        ticket_expires_at_unix: ticket.expires_at_unix,
        verified_at_unix: now_unix,
    })
}

/// Verify a ticket exactly like [`verify_ticket`] and then atomically claim
/// the envelope's single-use id in `registry`.
///
/// The registry is consulted only after every stateless check has passed, so a
/// forged, expired, or mismatched attempt cannot burn a legitimate approval;
/// conversely, a crash after a successful claim burns the approval by design
/// (fail closed — re-issue a new approval instead of reusing the old one).
///
/// Returns [`ApprovalError::TicketReplayed`] when the single-use id was
/// already claimed, and [`ApprovalError::Registry`] when the backend fails.
pub fn verify_and_consume<R: SingleUseRegistry + ?Sized>(
    envelope: &ActionEnvelope,
    ticket: &ApprovalTicket,
    verifying_key: &VerifyingKey,
    expected_nonce: &str,
    now_unix: i64,
    registry: &R,
) -> Result<VerifiedApproval, ApprovalError> {
    let verified = verify_ticket(envelope, ticket, verifying_key, expected_nonce, now_unix)?;
    match registry
        .claim(&verified.single_use_id)
        .map_err(|error| ApprovalError::Registry(error.to_string()))?
    {
        Claim::Fresh => Ok(verified),
        Claim::Replay => Err(ApprovalError::TicketReplayed {
            single_use_id: verified.single_use_id,
        }),
    }
}
