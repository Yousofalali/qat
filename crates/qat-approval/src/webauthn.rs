//! Experimental WebAuthn assertion verification for exact-call approvals.
//!
//! This module verifies a **single WebAuthn `webauthn.get` assertion** against
//! a pinned credential public key, RP ID, origin and the approval digest. It
//! covers ES256 (P-256, ASN.1 DER signature) and EdDSA (Ed25519, 64-byte
//! signature) assertions, user-present/user-verified flags and signature
//! counter regression.
//!
//! It is a verifier building block, not a full WebAuthn relying party: it does
//! not perform registration/attestation, discover credentials, talk to a
//! browser, manage a credential registry, or prove that a human understood
//! what they approved. Credential registry/role/audience policy and durable
//! sign-count storage remain the caller's responsibility. This code has not
//! been independently reviewed and makes no conformance claim.
//!
//! The expected `clientDataJSON.challenge` is exactly the unpadded base64url
//! encoding of the raw 32-byte approval digest. Any audience or gate context
//! must therefore already be committed inside that digest (the CLI binds its
//! `--audience` flag to the signed `envelope.server` field); a free-standing
//! caller-supplied audience string is only a policy check, not a signature
//! binding.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::digest::Digest;

const MAX_ENCODED_CREDENTIAL_ID: usize = 1368;
const MAX_ENCODED_CLIENT_DATA: usize = 8192;
const MAX_ENCODED_AUTH_DATA: usize = 16384;
const MAX_ENCODED_SIGNATURE: usize = 1024;

/// Signature algorithm pinned for a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebAuthnAlgorithm {
    /// ECDSA P-256 with SHA-256 and an ASN.1 DER signature.
    #[serde(rename = "ES256")]
    Es256,
    /// Ed25519 with a raw 64-byte signature.
    #[serde(rename = "EdDSA")]
    EdDsa,
}

/// A browser/authenticator assertion in base64url-no-padding transport form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnAssertion {
    /// Credential identifier selected by the authenticator.
    pub credential_id_b64url: String,
    /// `clientDataJSON` bytes, base64url without padding.
    pub client_data_json_b64url: String,
    /// `authenticatorData` bytes, base64url without padding.
    pub authenticator_data_b64url: String,
    /// Assertion signature, base64url without padding.
    pub signature_b64url: String,
}

/// Expected values pinned by the relying party / approval gate.
#[derive(Debug, Clone, Copy)]
pub struct WebAuthnExpectations<'a> {
    /// Approval digest the assertion must answer.
    pub approval_digest: &'a Digest,
    /// Relying-party ID whose SHA-256 must equal authenticatorData[0..32].
    pub rp_id: &'a str,
    /// Exact expected `clientDataJSON.origin`.
    pub origin: &'a str,
    /// Expected credential id (decoded bytes).
    pub credential_id: &'a [u8],
    /// Pinned algorithm for this credential.
    pub algorithm: WebAuthnAlgorithm,
    /// Pinned public key: 65-byte uncompressed SEC1 for ES256, 32 bytes for EdDSA.
    pub public_key: &'a [u8],
    /// Last accepted signature counter (0 when unknown/unsupported).
    pub previous_sign_count: u32,
    /// Require the user-verified flag.
    pub require_user_verification: bool,
}

/// Verified assertion facts. Returned only after every check passes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWebAuthnAssertion {
    /// Algorithm that verified.
    pub algorithm: WebAuthnAlgorithm,
    /// Approval digest encoded in the verified challenge.
    pub approval_digest: String,
    /// Credential id bytes (lowercase hex).
    pub credential_id_hex: String,
    /// Signature counter from authenticatorData.
    pub sign_count: u32,
    /// User-present flag.
    pub user_present: bool,
    /// User-verified flag.
    pub user_verified: bool,
    /// True when the counter is nonzero or previous counter was nonzero.
    pub counter_supported: bool,
}

/// Failure modes for assertion verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebAuthnError {
    /// A field was empty, malformed or oversized.
    #[error("malformed WebAuthn field `{field}`: {reason}")]
    MalformedField {
        /// Field that failed validation.
        field: &'static str,
        /// Human-readable reason.
        reason: String,
    },
    /// A base64url value was not canonical unpadded encoding.
    #[error("invalid base64url in `{field}`")]
    InvalidBase64 {
        /// Field that was not canonical base64url.
        field: &'static str,
    },
    /// clientDataJSON was not valid or had unexpected fields.
    #[error("invalid clientDataJSON: {0}")]
    InvalidClientData(String),
    /// The assertion type was not `webauthn.get`.
    #[error("unexpected WebAuthn type")]
    WrongType,
    /// The challenge did not equal base64url(raw32(approval_digest)).
    #[error("WebAuthn challenge mismatch")]
    ChallengeMismatch,
    /// Origin did not exactly match the pinned origin.
    #[error("WebAuthn origin mismatch")]
    OriginMismatch,
    /// Cross-origin flag was set or missing.
    #[error("cross-origin assertions are not accepted")]
    CrossOrigin,
    /// authenticatorData was shorter than 37 bytes.
    #[error("authenticatorData too short")]
    AuthDataTooShort,
    /// RP ID hash did not match pinned RP ID.
    #[error("WebAuthn RP ID hash mismatch")]
    RpIdMismatch,
    /// User-present flag missing.
    #[error("user-present flag missing")]
    UserNotPresent,
    /// User-verified flag missing when required.
    #[error("user-verified flag missing")]
    UserNotVerified,
    /// Signature counter did not increase over a previously nonzero value.
    #[error("signature counter regression")]
    CounterRegression,
    /// Credential id did not match pinned credential.
    #[error("credential id mismatch")]
    CredentialMismatch,
    /// Pinned public key was malformed for its algorithm.
    #[error("invalid pinned public key: {0}")]
    InvalidPublicKey(String),
    /// Signature bytes were malformed or did not verify.
    #[error("WebAuthn signature invalid")]
    InvalidSignature,
}

fn decode(field: &'static str, encoded: &str, max_len: usize) -> Result<Vec<u8>, WebAuthnError> {
    if encoded.is_empty() || encoded.len() > max_len || encoded.contains('=') {
        return Err(WebAuthnError::MalformedField {
            field,
            reason: format!("must be non-empty unpadded base64url of at most {max_len} chars"),
        });
    }
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| WebAuthnError::InvalidBase64 { field })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

/// Verify one assertion against pinned expectations.
pub fn verify_webauthn_assertion(
    assertion: &WebAuthnAssertion,
    expected: &WebAuthnExpectations<'_>,
) -> Result<VerifiedWebAuthnAssertion, WebAuthnError> {
    if expected.rp_id.is_empty() || expected.origin.is_empty() {
        return Err(WebAuthnError::MalformedField {
            field: "expectations",
            reason: "rp_id and origin must be non-empty".into(),
        });
    }
    let credential_id = decode(
        "credential_id_b64url",
        &assertion.credential_id_b64url,
        MAX_ENCODED_CREDENTIAL_ID,
    )?;
    if credential_id != expected.credential_id {
        return Err(WebAuthnError::CredentialMismatch);
    }
    let client_raw = decode(
        "client_data_json_b64url",
        &assertion.client_data_json_b64url,
        MAX_ENCODED_CLIENT_DATA,
    )?;
    let auth_raw = decode(
        "authenticator_data_b64url",
        &assertion.authenticator_data_b64url,
        MAX_ENCODED_AUTH_DATA,
    )?;
    let signature = decode(
        "signature_b64url",
        &assertion.signature_b64url,
        MAX_ENCODED_SIGNATURE,
    )?;

    let client: ClientData = serde_json::from_slice(&client_raw)
        .map_err(|error| WebAuthnError::InvalidClientData(error.to_string()))?;
    if client.kind != "webauthn.get" {
        return Err(WebAuthnError::WrongType);
    }
    if client.cross_origin {
        return Err(WebAuthnError::CrossOrigin);
    }
    if client.origin != expected.origin {
        return Err(WebAuthnError::OriginMismatch);
    }
    let digest_text = expected.approval_digest.as_str();
    let raw_digest =
        hex::decode(&digest_text[7..]).map_err(|_| WebAuthnError::ChallengeMismatch)?;
    if raw_digest.len() != 32 || client.challenge != URL_SAFE_NO_PAD.encode(&raw_digest) {
        return Err(WebAuthnError::ChallengeMismatch);
    }
    if auth_raw.len() < 37 {
        return Err(WebAuthnError::AuthDataTooShort);
    }
    let rp_hash = Sha256::digest(expected.rp_id.as_bytes());
    if auth_raw[..32] != rp_hash[..] {
        return Err(WebAuthnError::RpIdMismatch);
    }
    let flags = auth_raw[32];
    let user_present = flags & 0x01 != 0;
    let user_verified = flags & 0x04 != 0;
    if !user_present {
        return Err(WebAuthnError::UserNotPresent);
    }
    if expected.require_user_verification && !user_verified {
        return Err(WebAuthnError::UserNotVerified);
    }
    let sign_count = u32::from_be_bytes([auth_raw[33], auth_raw[34], auth_raw[35], auth_raw[36]]);
    if expected.previous_sign_count > 0 && sign_count <= expected.previous_sign_count {
        return Err(WebAuthnError::CounterRegression);
    }

    let client_hash = Sha256::digest(&client_raw);
    let mut signed = Vec::with_capacity(auth_raw.len() + 32);
    signed.extend_from_slice(&auth_raw);
    signed.extend_from_slice(&client_hash);
    let verified = match expected.algorithm {
        WebAuthnAlgorithm::Es256 => {
            if expected.public_key.len() != 65 || expected.public_key.first() != Some(&0x04) {
                return Err(WebAuthnError::InvalidPublicKey(
                    "ES256 requires a 65-byte uncompressed SEC1 point".into(),
                ));
            }
            let key = P256VerifyingKey::from_sec1_bytes(expected.public_key)
                .map_err(|error| WebAuthnError::InvalidPublicKey(error.to_string()))?;
            let sig =
                P256Signature::from_der(&signature).map_err(|_| WebAuthnError::InvalidSignature)?;
            key.verify(&signed, &sig)
                .map_err(|_| WebAuthnError::InvalidSignature)?;
            true
        }
        WebAuthnAlgorithm::EdDsa => {
            let raw: [u8; 32] = expected.public_key.try_into().map_err(|_| {
                WebAuthnError::InvalidPublicKey("EdDSA requires 32 raw bytes".into())
            })?;
            let key = Ed25519VerifyingKey::from_bytes(&raw)
                .map_err(|error| WebAuthnError::InvalidPublicKey(error.to_string()))?;
            let sig = Ed25519Signature::from_slice(&signature)
                .map_err(|_| WebAuthnError::InvalidSignature)?;
            key.verify_strict(&signed, &sig)
                .map_err(|_| WebAuthnError::InvalidSignature)?;
            true
        }
    };
    debug_assert!(verified);
    Ok(VerifiedWebAuthnAssertion {
        algorithm: expected.algorithm,
        approval_digest: digest_text.to_string(),
        credential_id_hex: hex::encode(&credential_id),
        sign_count,
        user_present,
        user_verified,
        counter_supported: sign_count > 0 || expected.previous_sign_count > 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;

    struct Fixture {
        assertion: WebAuthnAssertion,
        digest: Digest,
        credential_id: Vec<u8>,
        es256_pub: Vec<u8>,
        ed_pub: Vec<u8>,
    }

    fn fixture(algorithm: WebAuthnAlgorithm) -> Fixture {
        let digest = Digest::sha256(b"exact call approval bytes");
        let raw = hex::decode(&digest.as_str()[7..]).unwrap();
        let rp = "gate.example";
        let origin = "https://gate.example";
        let credential_id = b"qat-cred-07".to_vec();
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
            URL_SAFE_NO_PAD.encode(&raw),
            origin
        );
        let mut auth = Vec::new();
        auth.extend_from_slice(&Sha256::digest(rp.as_bytes()));
        auth.push(0x05); // UP + UV
        auth.extend_from_slice(&7u32.to_be_bytes());
        let mut message = auth.clone();
        message.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let es_signer = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let es_sig: P256Signature = es_signer.sign(&message);
        let es256_pub = es_signer
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let ed_signer = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let ed_sig = ed_signer.sign(&message);
        let ed_pub = ed_signer.verifying_key().to_bytes().to_vec();
        let sig = match algorithm {
            WebAuthnAlgorithm::Es256 => es_sig.to_der().as_bytes().to_vec(),
            WebAuthnAlgorithm::EdDsa => ed_sig.to_bytes().to_vec(),
        };
        Fixture {
            assertion: WebAuthnAssertion {
                credential_id_b64url: URL_SAFE_NO_PAD.encode(&credential_id),
                client_data_json_b64url: URL_SAFE_NO_PAD.encode(client.as_bytes()),
                authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth),
                signature_b64url: URL_SAFE_NO_PAD.encode(&sig),
            },
            digest,
            credential_id,
            es256_pub,
            ed_pub,
        }
    }

    fn check_assertion(
        f: &Fixture,
        assertion: &WebAuthnAssertion,
        alg: WebAuthnAlgorithm,
    ) -> Result<VerifiedWebAuthnAssertion, WebAuthnError> {
        let pubkey = match alg {
            WebAuthnAlgorithm::Es256 => &f.es256_pub,
            WebAuthnAlgorithm::EdDsa => &f.ed_pub,
        };
        verify_webauthn_assertion(
            assertion,
            &WebAuthnExpectations {
                approval_digest: &f.digest,
                rp_id: "gate.example",
                origin: "https://gate.example",
                credential_id: &f.credential_id,
                algorithm: alg,
                public_key: pubkey,
                previous_sign_count: 3,
                require_user_verification: true,
            },
        )
    }
    fn check(
        f: &Fixture,
        alg: WebAuthnAlgorithm,
    ) -> Result<VerifiedWebAuthnAssertion, WebAuthnError> {
        check_assertion(f, &f.assertion, alg)
    }

    #[test]
    fn es256_assertion_verifies_and_reports_flags() {
        let f = fixture(WebAuthnAlgorithm::Es256);
        let out = check(&f, WebAuthnAlgorithm::Es256).unwrap();
        assert_eq!(out.sign_count, 7);
        assert!(out.user_present && out.user_verified && out.counter_supported);
    }

    #[test]
    fn eddsa_assertion_verifies() {
        let f = fixture(WebAuthnAlgorithm::EdDsa);
        let out = check(&f, WebAuthnAlgorithm::EdDsa).unwrap();
        assert_eq!(out.algorithm, WebAuthnAlgorithm::EdDsa);
        assert_eq!(out.sign_count, 7);
    }

    #[test]
    fn wrong_origin_challenge_and_credential_reject() {
        let f = fixture(WebAuthnAlgorithm::Es256);
        let mut bad = f.assertion.clone();
        let client = String::from_utf8(
            URL_SAFE_NO_PAD
                .decode(&bad.client_data_json_b64url)
                .unwrap(),
        )
        .unwrap();
        bad.client_data_json_b64url = URL_SAFE_NO_PAD.encode(
            client
                .replace("https://gate.example", "https://evil.example")
                .as_bytes(),
        );
        assert_eq!(
            check_assertion(&f, &bad, WebAuthnAlgorithm::Es256).unwrap_err(),
            WebAuthnError::OriginMismatch
        );

        let mut bad = f.assertion.clone();
        let old_challenge = URL_SAFE_NO_PAD.encode(hex::decode(&f.digest.as_str()[7..]).unwrap());
        let new_challenge = URL_SAFE_NO_PAD
            .encode(hex::decode(&Digest::sha256(b"different call").as_str()[7..]).unwrap());
        let client = String::from_utf8(
            URL_SAFE_NO_PAD
                .decode(&bad.client_data_json_b64url)
                .unwrap(),
        )
        .unwrap();
        bad.client_data_json_b64url =
            URL_SAFE_NO_PAD.encode(client.replace(&old_challenge, &new_challenge).as_bytes());
        assert_eq!(
            check_assertion(&f, &bad, WebAuthnAlgorithm::Es256).unwrap_err(),
            WebAuthnError::ChallengeMismatch
        );

        let mut bad = f.assertion.clone();
        bad.credential_id_b64url = URL_SAFE_NO_PAD.encode(b"other-cred");
        assert_eq!(
            check_assertion(&f, &bad, WebAuthnAlgorithm::Es256).unwrap_err(),
            WebAuthnError::CredentialMismatch
        );
    }

    #[test]
    fn missing_uv_is_rejected_when_required() {
        let f = fixture(WebAuthnAlgorithm::Es256);
        let mut auth = URL_SAFE_NO_PAD
            .decode(&f.assertion.authenticator_data_b64url)
            .unwrap();
        auth[32] = 0x01;
        let bad = WebAuthnAssertion {
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth),
            ..f.assertion.clone()
        };
        assert_eq!(
            check_assertion(&f, &bad, WebAuthnAlgorithm::Es256).unwrap_err(),
            WebAuthnError::UserNotVerified
        );
    }

    #[test]
    fn signature_mutation_and_counter_regression_reject() {
        let f = fixture(WebAuthnAlgorithm::Es256);
        let mut sig = URL_SAFE_NO_PAD
            .decode(&f.assertion.signature_b64url)
            .unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        let bad = WebAuthnAssertion {
            signature_b64url: URL_SAFE_NO_PAD.encode(&sig),
            ..f.assertion.clone()
        };
        assert_eq!(
            check_assertion(&f, &bad, WebAuthnAlgorithm::Es256).unwrap_err(),
            WebAuthnError::InvalidSignature
        );
        let err = verify_webauthn_assertion(
            &f.assertion,
            &WebAuthnExpectations {
                approval_digest: &f.digest,
                rp_id: "gate.example",
                origin: "https://gate.example",
                credential_id: &f.credential_id,
                algorithm: WebAuthnAlgorithm::Es256,
                public_key: &f.es256_pub,
                previous_sign_count: 7,
                require_user_verification: true,
            },
        )
        .unwrap_err();
        assert_eq!(err, WebAuthnError::CounterRegression);
    }

    #[test]
    fn algorithm_confusion_and_rp_mismatch_reject() {
        let f = fixture(WebAuthnAlgorithm::Es256);
        assert_eq!(
            check(&f, WebAuthnAlgorithm::EdDsa).unwrap_err(),
            WebAuthnError::InvalidSignature
        );
        let mut auth = URL_SAFE_NO_PAD
            .decode(&f.assertion.authenticator_data_b64url)
            .unwrap();
        auth[0] ^= 0x01;
        let bad = WebAuthnAssertion {
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth),
            ..f.assertion.clone()
        };
        assert_eq!(
            check_assertion(&f, &bad, WebAuthnAlgorithm::Es256).unwrap_err(),
            WebAuthnError::RpIdMismatch
        );
    }
}
