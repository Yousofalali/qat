//! Ed25519 verification under the strict rules Tracekit format v2 section 4
//! states: `S < L`, a canonical public key that is not of small order, and the
//! cofactorless equation.

use ed25519_dalek::{Signature, VerifyingKey};

/// Verify `signature` over `message` with the 32-byte public key.
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    if public.len() != 32 {
        return Err("public key is not 32 bytes".to_string());
    }
    if signature.len() != 64 {
        return Err("signature is not 64 bytes".to_string());
    }
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(public);
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(signature);

    if !scalar_is_canonical(&sig_bytes[32..]) {
        return Err("signature S is not below the group order".to_string());
    }
    let key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| "public key is not a canonical Edwards point".to_string())?;
    if key.is_weak() {
        return Err("public key is of small order".to_string());
    }
    // `verify_strict` is the cofactorless check and also rejects a non-canonical
    // R and a small-order R.
    let signature = Signature::from_bytes(&sig_bytes);
    key.verify_strict(message, &signature)
        .map_err(|_| "Ed25519 signature does not verify".to_string())
}

/// `S` must be strictly less than the Ed25519 group order L.
fn scalar_is_canonical(s: &[u8]) -> bool {
    // L = 2^252 + 27742317777372353535851937790883648493
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    for index in (0..32).rev() {
        if s[index] < L[index] {
            return true;
        }
        if s[index] > L[index] {
            return false;
        }
    }
    false
}
