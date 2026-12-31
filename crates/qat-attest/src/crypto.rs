use std::fmt;
use std::path::Path;

use coset::iana;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{AttestError, Result};
use crate::hexbytes::decode_hex_nonempty;
use crate::sha256_hex;

/// COSE signature algorithms accepted by this appraiser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttestationAlgorithm {
    /// COSE ES256: ECDSA over P-256 with SHA-256 (COSE algorithm -7).
    Es256,
    /// COSE EdDSA: Ed25519 (COSE algorithm -8).
    EdDsa,
}

impl AttestationAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "es256",
            Self::EdDsa => "eddsa",
        }
    }

    pub fn cose_algorithm(self) -> iana::Algorithm {
        match self {
            Self::Es256 => iana::Algorithm::ES256,
            Self::EdDsa => iana::Algorithm::EdDSA,
        }
    }
}

impl fmt::Display for AttestationAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone)]
enum VerifyingMaterial {
    Es256(P256VerifyingKey),
    EdDsa(Ed25519VerifyingKey),
}

/// A caller-pinned attestation verification key.
///
/// The canonical public-key bytes hashed into [`TrustKey::fingerprint`] are:
/// - ES256: 65-byte uncompressed SEC1 point (`0x04 || X || Y`);
/// - EdDSA: 32-byte Ed25519 public key.
#[derive(Clone)]
pub struct TrustKey {
    algorithm: AttestationAlgorithm,
    public_key: Vec<u8>,
    fingerprint: String,
    verifying: VerifyingMaterial,
}

impl fmt::Debug for TrustKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustKey")
            .field("algorithm", &self.algorithm)
            .field("public_key_hex", &hex::encode(&self.public_key))
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl TrustKey {
    /// Load a pinned key from hex or from a text file containing hex.
    ///
    /// If `spec` names an existing file, its trimmed contents are used;
    /// otherwise `spec` itself is treated as hex. An optional `0x` prefix and
    /// surrounding whitespace are accepted.
    pub fn from_hex_or_file(algorithm: AttestationAlgorithm, spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(AttestError::new("trust key is empty"));
        }
        let path = Path::new(trimmed);
        let material = if path.is_file() {
            let text = std::fs::read_to_string(path).map_err(|error| {
                AttestError::new(format!(
                    "cannot read trust key file {}: {error}",
                    path.display()
                ))
            })?;
            decode_hex_nonempty(&text)?
        } else {
            decode_hex_nonempty(trimmed)?
        };
        Self::from_bytes(algorithm, &material)
    }

    /// Load a pinned key from hex text.
    pub fn from_hex(algorithm: AttestationAlgorithm, key_hex: &str) -> Result<Self> {
        let bytes = decode_hex_nonempty(key_hex)?;
        Self::from_bytes(algorithm, &bytes)
    }

    /// Load a pinned key from bytes.
    ///
    /// For ES256, 65-byte uncompressed SEC1, 33-byte compressed SEC1 and
    /// 64-byte raw `X || Y` public keys are accepted. For EdDSA, exactly 32
    /// bytes are accepted.
    pub fn from_bytes(algorithm: AttestationAlgorithm, bytes: &[u8]) -> Result<Self> {
        match algorithm {
            AttestationAlgorithm::Es256 => {
                let sec1 = if bytes.len() == 64 {
                    let mut encoded = Vec::with_capacity(65);
                    encoded.push(0x04);
                    encoded.extend_from_slice(bytes);
                    encoded
                } else {
                    bytes.to_vec()
                };
                let verifying = P256VerifyingKey::from_sec1_bytes(&sec1).map_err(|error| {
                    AttestError::new(format!("invalid ES256 P-256 public key: {error}"))
                })?;
                let point = verifying.to_sec1_point(false);
                let public_key = point.as_ref().to_vec();
                if public_key.len() != 65 || public_key.first() != Some(&0x04) {
                    return Err(AttestError::new(
                        "internal error: P-256 public key is not uncompressed SEC1",
                    ));
                }
                let fingerprint = sha256_hex(&public_key);
                Ok(Self {
                    algorithm,
                    public_key,
                    fingerprint,
                    verifying: VerifyingMaterial::Es256(verifying),
                })
            }
            AttestationAlgorithm::EdDsa => {
                let key_bytes: [u8; 32] = bytes.try_into().map_err(|_| {
                    AttestError::new(format!(
                        "invalid EdDSA public key length {}: expected 32 bytes",
                        bytes.len()
                    ))
                })?;
                let verifying = Ed25519VerifyingKey::from_bytes(&key_bytes).map_err(|error| {
                    AttestError::new(format!("invalid Ed25519 public key: {error}"))
                })?;
                let public_key = verifying.to_bytes().to_vec();
                let fingerprint = sha256_hex(&public_key);
                Ok(Self {
                    algorithm,
                    public_key,
                    fingerprint,
                    verifying: VerifyingMaterial::EdDsa(verifying),
                })
            }
        }
    }

    pub fn algorithm(&self) -> AttestationAlgorithm {
        self.algorithm
    }

    /// Canonical public-key bytes (65 bytes for ES256, 32 bytes for EdDSA).
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.public_key)
    }

    /// Lowercase SHA-256 hex digest of the canonical public-key bytes.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Verify a COSE_Sign1 signature over `tbs` (the Sig_structure bytes).
    pub fn verify_cose_signature(&self, tbs: &[u8], signature: &[u8]) -> bool {
        match &self.verifying {
            VerifyingMaterial::Es256(key) => {
                let Ok(signature) = P256Signature::from_slice(signature) else {
                    return false;
                };
                key.verify(tbs, &signature).is_ok()
            }
            VerifyingMaterial::EdDsa(key) => {
                let Ok(signature) = Ed25519Signature::from_slice(signature) else {
                    return false;
                };
                key.verify_strict(tbs, &signature).is_ok()
            }
        }
    }
}
