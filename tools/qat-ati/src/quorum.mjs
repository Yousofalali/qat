import crypto from 'node:crypto';
import { canonicalize, b64 } from '../lib/canonical.mjs';

/**
 * m-of-n quorum governance for signed artifacts (STH, verdicts, releases).
 * Distinct signers sign the same canonical digest; a verifier requires a
 * threshold of distinct valid signatures. This is the governance primitive
 * for the multi-agent mesh and witness federation.
 */
export function quorumSign(digestHex, keyId, privatePem) {
  return { key_id: keyId, signature_b64: b64(crypto.sign(null, Buffer.from(digestHex, 'hex'), privatePem)) };
}

export function quorumVerify(digestHex, sigs, pubsById, threshold) {
  const seen = new Set();
  let valid = 0;
  const detail = [];
  for (const sig of sigs) {
    if (seen.has(sig.key_id)) { detail.push(sig.key_id + ': duplicate'); continue; }
    seen.add(sig.key_id);
    const pem = pubsById[sig.key_id];
    if (!pem) { detail.push(sig.key_id + ': unknown key'); continue; }
    try {
      const ok = crypto.verify(null, Buffer.from(digestHex, 'hex'), pem, Buffer.from(sig.signature_b64, 'base64'));
      if (ok) { valid++; detail.push(sig.key_id + ': valid'); } else { detail.push(sig.key_id + ': bad signature'); }
    } catch (e) { detail.push(sig.key_id + ': error ' + e.message); }
  }
  return { quorum: valid >= threshold, valid_signatures: valid, required: threshold, detail };
}

export function digestOf(value) {
  return crypto.createHash('sha256').update(canonicalize(value)).digest('hex');
}
